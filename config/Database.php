<?php

declare(strict_types=1);

namespace Config;

use PDO;

/**
 * Database — Central PDO connection factory.
 *
 * Credentials are read from the environment ($_ENV), which is populated from
 * the gitignored .env file. Nothing is hardcoded. The app connects with a
 * least-privilege account (medic_app), NOT the root account the legacy code
 * inadvertently used.
 */
final class Database
{
    public static function connect(): PDO
    {
        $host = $_ENV['DB_HOST'] ?? '127.0.0.1';
        $port = $_ENV['DB_PORT'] ?? '3306';
        $name = $_ENV['DB_NAME'] ?? 'medic_vault_db';
        $user = $_ENV['DB_USER'] ?? 'medic_app';
        $pass = $_ENV['DB_PASS'] ?? '';

        $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";

        $options = [
            // Surface errors as exceptions instead of silent false returns.
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            // Force real server-side prepared statements (no client-side emulation),
            // so bound parameters are never interpolated into the SQL string.
            PDO::ATTR_EMULATE_PREPARES   => false,
        ];

        return new PDO($dsn, $user, $pass, $options);
    }
}
