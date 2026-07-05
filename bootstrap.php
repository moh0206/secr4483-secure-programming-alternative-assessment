<?php

declare(strict_types=1);

/**
 * bootstrap.php — Shared runtime initialization for the public endpoints.
 * Loads the Composer autoloader and the .env environment file.
 */

require __DIR__ . '/vendor/autoload.php';

// Load environment variables from .env into $_ENV / getenv().
// safeLoad() does not error if .env is absent (e.g. in some CI contexts).
$dotenv = Dotenv\Dotenv::createImmutable(__DIR__);
$dotenv->safeLoad();
