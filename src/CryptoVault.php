<?php

declare(strict_types=1);

namespace App;

/**
 * CryptoVault — Authenticated symmetric protection for patient medical records.
 *
 * Replaces the legacy AES-128-ECB routine (Hidden Flaws F & G) with
 * AES-256-GCM (AEAD). GCM binds a per-message 96-bit IV and a 128-bit
 * authentication tag to the ciphertext, so any tampering with the stored
 * blob is mathematically detectable at decrypt time.
 *
 * Wire format produced by encrypt() (before Base64):
 *
 *   [ 12-byte IV ][ 16-byte TAG ][ ciphertext ... ]
 *   \___________/ \____________/ \_______________/
 *      nonce         auth tag         payload
 *
 * The whole structure is Base64-encoded for safe transport/storage.
 */
final class CryptoVault
{
    private const CIPHER  = 'aes-256-gcm';
    private const IV_LEN  = 12; // 96 bits — the NIST-recommended nonce length for GCM
    private const TAG_LEN = 16; // 128-bit authentication tag
    private const KEY_LEN = 32; // 256-bit key

    private string $key;

    /**
     * @param string $key Raw 32-byte (256-bit) key material.
     * @throws \InvalidArgumentException if the key is the wrong size.
     */
    public function __construct(string $key)
    {
        if (strlen($key) !== self::KEY_LEN) {
            throw new \InvalidArgumentException(
                'AES-256-GCM requires a 32-byte key; received ' . strlen($key) . ' bytes.'
            );
        }
        $this->key = $key;
    }

    /**
     * Convenience constructor: build the vault from a Base64-encoded key,
     * which is how APP_ENCRYPTION_KEY is stored in the .env file.
     */
    public static function fromBase64Key(string $base64Key): self
    {
        $raw = base64_decode($base64Key, true);
        if ($raw === false) {
            throw new \InvalidArgumentException('APP_ENCRYPTION_KEY is not valid Base64.');
        }
        return new self($raw);
    }

    /**
     * Encrypt plaintext and return a Base64 string that packs IV + tag + ciphertext.
     *
     * A fresh, cryptographically random IV is generated for every call. This is
     * what defeats ECB-style pattern leakage: identical plaintexts now encrypt
     * to completely different ciphertexts because the nonce differs each time.
     */
    public function encrypt(string $plaintext): string
    {
        // Fresh 96-bit nonce per message — never reuse an (key, IV) pair under GCM.
        $iv  = random_bytes(self::IV_LEN);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,   // return raw bytes, not Base64 (we encode the whole blob ourselves)
            $iv,
            $tag,               // populated by-reference with the 16-byte auth tag
            '',                 // no additional authenticated data (AAD) in this design
            self::TAG_LEN
        );

        if ($ciphertext === false) {
            throw new CryptoException('Encryption failed at the OpenSSL layer.');
        }

        // Serialize: IV first (fixed 12 bytes), then TAG (fixed 16 bytes), then ciphertext.
        return base64_encode($iv . $tag . $ciphertext);
    }

    /**
     * Decrypt a Base64 blob produced by encrypt().
     *
     * The interpreter's execution flow is deliberately routed through explicit
     * length checks and a false-return check so that a tampered payload lands in
     * a controlled CryptoException — an isolated failure state — rather than
     * silently returning false and being treated as valid data.
     *
     * @throws CryptoException on malformed input or AEAD authentication failure.
     */
    public function decrypt(string $encoded): string
    {
        $raw = base64_decode($encoded, true);
        if ($raw === false) {
            throw new CryptoException('Payload is not valid Base64.');
        }

        // The blob must be large enough to hold at least the IV and the tag.
        if (strlen($raw) < self::IV_LEN + self::TAG_LEN) {
            throw new CryptoException('Payload too short to contain a valid IV and authentication tag.');
        }

        // Slice the three components back out of the serialized stream.
        $iv         = substr($raw, 0, self::IV_LEN);
        $tag        = substr($raw, self::IV_LEN, self::TAG_LEN);
        $ciphertext = substr($raw, self::IV_LEN + self::TAG_LEN);

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag                // GCM verifies this tag; mismatch => false
        );

        // openssl_decrypt returns false when the tag does not authenticate.
        // We convert that into a typed exception: the caller MUST NOT proceed.
        if ($plaintext === false) {
            throw new CryptoException(
                'AEAD authentication failed: the ciphertext, IV, or tag has been tampered with.'
            );
        }

        return $plaintext;
    }
}
