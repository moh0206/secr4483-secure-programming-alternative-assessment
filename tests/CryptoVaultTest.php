<?php

declare(strict_types=1);

namespace Tests;

use App\CryptoVault;
use App\CryptoException;
use PHPUnit\Framework\TestCase;

/**
 * Verifies the two crypto runtime states the assessment requires:
 *   (1) an untampered cryptographic lifecycle, and
 *   (2) a tampered ciphertext execution path that throws an AEAD exception.
 */
final class CryptoVaultTest extends TestCase
{
    private CryptoVault $vault;

    protected function setUp(): void
    {
        // Deterministic 32-byte key for testing only — NOT a production key.
        $this->vault = new CryptoVault(str_repeat("\x01", 32));
    }

    /** Assertion 1: encrypt -> decrypt returns the original plaintext. */
    public function testUntamperedRoundTripReturnsOriginalPlaintext(): void
    {
        $plaintext = 'DIAGNOSIS: Stage-2 Carcinoma. DOSAGE: Morphine 5mg.';

        $encoded = $this->vault->encrypt($plaintext);
        $decoded = $this->vault->decrypt($encoded);

        $this->assertSame($plaintext, $decoded);
    }

    /**
     * Assertion 2: flipping a single byte of the ciphertext must break the
     * authentication tag and raise a CryptoException (isolated failure state).
     */
    public function testTamperedCiphertextThrowsAeadException(): void
    {
        $encoded = $this->vault->encrypt('controlled-substance-dispense-token');

        // Corrupt the last byte of the raw blob, then re-encode.
        $raw = base64_decode($encoded, true);
        $last = strlen($raw) - 1;
        $raw[$last] = chr(ord($raw[$last]) ^ 0xFF);
        $tampered = base64_encode($raw);

        $this->expectException(CryptoException::class);
        $this->vault->decrypt($tampered);
    }

    /** Same plaintext encrypts to different ciphertexts (defeats ECB pattern leakage). */
    public function testIdenticalPlaintextsProduceDifferentCiphertexts(): void
    {
        $plaintext = 'DIAGNOSIS: Acute Type-2 Diabetes.';

        $a = $this->vault->encrypt($plaintext);
        $b = $this->vault->encrypt($plaintext);

        $this->assertNotSame($a, $b);
    }

    /** A truncated/short payload is rejected before reaching OpenSSL. */
    public function testShortPayloadThrowsException(): void
    {
        $this->expectException(CryptoException::class);
        $this->vault->decrypt(base64_encode('too-short'));
    }
}
