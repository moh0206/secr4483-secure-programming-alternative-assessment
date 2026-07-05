<?php

declare(strict_types=1);

/**
 * crypto_vault.php (REFACTORED) — Patient Medical Records Symmetric Protection.
 *
 * Fixes:
 *   - Hidden Flaw F (AES-128-ECB pattern leakage): replaced with AES-256-GCM
 *     (AEAD) via the CryptoVault class. Each record uses a fresh random IV.
 *   - Hidden Flaw G (hardcoded key): the key is loaded from the environment
 *     (APP_ENCRYPTION_KEY in .env), never embedded in source.
 *
 * The "runtime trap" from the legacy comment is defused: IV, tag, and
 * ciphertext are packed/unpacked deterministically inside CryptoVault, and any
 * authentication failure is caught as a CryptoException instead of crashing.
 */

require __DIR__ . '/../bootstrap.php';

use App\CryptoVault;
use App\CryptoException;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit('Method Not Allowed.');
}

header('Content-Type: application/json; charset=utf-8');

$payload = $_POST['payload'] ?? '';
$action  = $_POST['action']  ?? 'encrypt'; // 'encrypt' | 'decrypt'

// Load the 32-byte key from the environment — no hardcoded secret.
$base64Key = $_ENV['APP_ENCRYPTION_KEY'] ?? '';
if ($base64Key === '') {
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Encryption key is not configured.']);
    exit;
}

$vault = CryptoVault::fromBase64Key($base64Key);

try {
    if ($action === 'decrypt') {
        $result = $vault->decrypt($payload);
        echo json_encode(['status' => 'unvaulted', 'data' => $result]);
    } else {
        $result = $vault->encrypt($payload);
        echo json_encode(['status' => 'vaulted', 'data' => $result]);
    }
} catch (CryptoException $e) {
    // Isolated failure state: a tampered payload lands here, not in a crash.
    http_response_code(422);
    echo json_encode(['status' => 'rejected', 'message' => $e->getMessage()]);
}
