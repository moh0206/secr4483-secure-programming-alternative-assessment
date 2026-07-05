<?php

declare(strict_types=1);

namespace Tests;

use App\Authenticator;
use PHPUnit\Framework\TestCase;

/**
 * Verifies credential-hash integrity (assessment assertion 3) and proves the
 * byte-length vs character-length distinction that fixed Hidden Flaw D.
 */
final class AuthenticatorTest extends TestCase
{
    private Authenticator $auth;

    protected function setUp(): void
    {
        $this->auth = new Authenticator();
    }

    /** Assertion 3: correct key verifies against its Argon2id hash; wrong key does not. */
    public function testArgon2idHashVerifiesCorrectKeyAndRejectsWrong(): void
    {
        $key  = 'S3cure-Staff-Key!';
        $hash = $this->auth->hash($key);

        // Confirm the stored hash is genuinely Argon2id, not a legacy digest.
        $this->assertStringStartsWith('$argon2id$', $hash);

        $this->assertTrue($this->auth->verify($key, $hash));
        $this->assertFalse($this->auth->verify('wrong-key', $hash));
    }

    /**
     * The character-length check accepts 256 multi-byte characters even though
     * their BYTE length far exceeds 256 — proving the fix measures the correct
     * semantic unit. A byte-based strlen() check would have wrongly rejected it.
     */
    public function testBoundCheckUsesCharacterLengthNotByteLength(): void
    {
        // 'あ' is 3 bytes in UTF-8. 256 of them = 256 characters, 768 bytes.
        $payload256 = str_repeat('あ', 256);

        $this->assertSame(256, mb_strlen($payload256, 'UTF-8'));
        $this->assertGreaterThan(256, strlen($payload256)); // byte count would exceed the limit
        $this->assertTrue($this->auth->withinBounds($payload256));

        // 257 characters must be rejected.
        $this->assertFalse($this->auth->withinBounds(str_repeat('あ', 257)));
    }
}
