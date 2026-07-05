<?php

declare(strict_types=1);

/**
 * seed_credentials.php — Utility to (re)generate Argon2id hashes for staff keys.
 *
 * Run from the project root:   php seed_credentials.php
 *
 * It prints ready-to-paste SQL UPDATE statements. Use this if you change the
 * seed passwords or want to prove the hashes in schema.sql were freshly made.
 * This is a developer helper and is NOT part of the runtime request path.
 */

require __DIR__ . '/vendor/autoload.php';

use App\Authenticator;

$auth = new Authenticator();

$staff = [
    'dr_faizal'   => 'testkey123',
    'dr_sharifah' => 'doctorsecret',
];

echo "-- Generated Argon2id credential hashes\n";
foreach ($staff as $username => $plainKey) {
    $hash = $auth->hash($plainKey);
    $verify = $auth->verify($plainKey, $hash) ? 'OK' : 'FAIL';

    printf(
        "UPDATE staff_credentials SET auth_key_hash = '%s' WHERE username = '%s'; -- verify: %s\n",
        $hash,
        $username,
        $verify
    );
}
