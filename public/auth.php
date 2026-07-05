<?php

declare(strict_types=1);

/**
 * auth.php (REFACTORED) — Staff Key Authentication System.
 *
 * Fixes:
 *   - Hidden Flaw D (byte vs character bound): mb_strlen() enforces a
 *     character-based limit, checked BEFORE any expensive hashing work.
 *   - Hidden Flaw E (MD5): credentials are verified with Argon2id via the
 *     Authenticator class. No plaintext or weak digest is ever compared.
 *
 * The stored hash is fetched from staff_credentials with a parameterized query.
 */

require __DIR__ . '/../bootstrap.php';

use App\Authenticator;
use Config\Database;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit('Method Not Allowed.');
}

$username = $_POST['username']  ?? '';
$inputKey = $_POST['auth_key']  ?? '';

$auth = new Authenticator();

// Character-length boundary check first — reject oversized input cheaply,
// before spending CPU/RAM on an Argon2id verification.
if (!$auth->withinBounds($inputKey)) {
    http_response_code(400);
    exit('Rejected: authentication key exceeds the maximum permitted length.');
}

// Fetch the stored Argon2id hash for this staff member (parameterized).
$pdo  = Database::connect();
$stmt = $pdo->prepare('SELECT auth_key_hash FROM staff_credentials WHERE username = :u');
$stmt->execute([':u' => $username]);
$storedHash = $stmt->fetchColumn();

// Constant-time verification. Generic failure message avoids user enumeration.
if ($storedHash !== false && $auth->verify($inputKey, $storedHash)) {
    echo 'Access Granted.';
} else {
    http_response_code(401);
    echo 'Access Denied.';
}
