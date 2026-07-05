<?php

declare(strict_types=1);

namespace App;

/**
 * Raised whenever the cryptographic lifecycle enters an unsafe state:
 * malformed payloads, or — critically — an AEAD authentication-tag mismatch.
 *
 * Throwing a typed exception lets callers trap the failure in an isolated
 * runtime state instead of silently proceeding on a false/empty value.
 */
final class CryptoException extends \RuntimeException
{
}
