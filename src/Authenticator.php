<?php

declare(strict_types=1);

namespace App;

/**
 * Authenticator — Staff key validation and credential storage.
 *
 * Fixes two legacy defects in auth.php:
 *   - Hidden Flaw D: byte-length bound check (strlen) replaced with a
 *     character-length check (mb_strlen), so multi-byte payloads are measured
 *     by the semantic unit the limit actually intends (characters, not bytes).
 *   - Hidden Flaw E: MD5 replaced with Argon2id, a memory-hard, time-hard
 *     password hash that resists GPU/ASIC offline cracking pipelines.
 */
final class Authenticator
{
    /** Maximum credential length, measured in CHARACTERS (not bytes). */
    public const MAX_KEY_CHARS = 256;

    /**
     * Argon2id cost parameters.
     *   memory_cost — kibibytes of RAM each hash must occupy (memory-hardness).
     *   time_cost   — number of iterations (time-hardness).
     *   threads     — degree of internal parallelism.
     * These force an attacker to spend real RAM + time PER guess, which is what
     * collapses the throughput of scale-out parallel cracking rigs.
     */
    private const ARGON2_OPTIONS = [
        'memory_cost' => 65536, // 64 MiB
        'time_cost'   => 4,
        'threads'     => 2,
    ];

    /**
     * Character-length boundary check (multi-byte safe).
     *
     * strlen() counts BYTES: a 256-character UTF-8 string of multi-byte
     * glyphs can measure 500-700+ bytes, so a byte-based limit enforces a
     * different, inconsistent boundary than intended. mb_strlen() counts
     * CHARACTERS, enforcing the limit the specification actually means.
     */
    public function withinBounds(string $input): bool
    {
        return mb_strlen($input, 'UTF-8') <= self::MAX_KEY_CHARS;
    }

    /**
     * Produce an Argon2id hash for storage in staff_credentials.auth_key_hash.
     * Each call embeds a fresh random salt, so identical keys hash differently.
     */
    public function hash(string $key): string
    {
        return password_hash($key, PASSWORD_ARGON2ID, self::ARGON2_OPTIONS);
    }

    /**
     * Constant-time verification of a submitted key against a stored hash.
     * password_verify() internally guards against timing side channels.
     */
    public function verify(string $key, string $hash): bool
    {
        return password_verify($key, $hash);
    }

    /**
     * True if a stored hash was produced with weaker parameters (or a legacy
     * algorithm) and should be transparently re-hashed on next successful login.
     */
    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_ARGON2ID, self::ARGON2_OPTIONS);
    }
}
