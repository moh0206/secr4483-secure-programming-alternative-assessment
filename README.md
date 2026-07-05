# HealthVault-API Secure Refactoring — SECR4483 Alternative Assessment

Post-incident secure refactoring of three compromised legacy PHP files
(`search.php`, `auth.php`, `crypto_vault.php`) from the MediChain / E-MedicVault
breach case study.

## What was fixed

| File | Legacy defect | Remediation |
|------|---------------|-------------|
| `search.php` | SQL Injection, Reflected XSS | PDO parameterized query + `htmlspecialchars()` output encoding |
| `auth.php` | byte-length bound check, MD5 hashing | `mb_strlen()` character bound + Argon2id |
| `crypto_vault.php` | AES-128-ECB, hardcoded key | AES-256-GCM (AEAD) + key loaded from `.env` |

## Layout

```
config/Database.php          PDO connection factory (reads .env, least-privilege account)
src/CryptoVault.php          AES-256-GCM encrypt/decrypt (IV+tag+ciphertext serialization)
src/CryptoException.php       typed exception for AEAD / crypto failures
src/Authenticator.php        Argon2id hashing + character-length bound check
public/*.php                 refactored request endpoints
legacy/*.php                 original vulnerable files (kept for before/after comparison)
tests/*.php                  PHPUnit assertions
sql/schema.sql               official schema + seed data (legacy MD5 = "before" state)
sql/migrate_to_argon2id.sql  remediation: upgrades the MD5 hashes to Argon2id
```

## Setup

1. `composer install`
2. Copy `.env.example` to `.env`, set `DB_*`, and generate an AES-256 key:
   `php -r "echo base64_encode(random_bytes(32)), PHP_EOL;"`
3. Import the official schema (creates the DB + legacy MD5 seed data):
   `mysql -u root < sql/schema.sql`
4. Apply the Argon2id remediation so `auth.php` can authenticate:
   `mysql -u root < sql/migrate_to_argon2id.sql`
5. (Recommended) Create the least-privilege app account instead of connecting as root —
   uncomment the `medic_app` `CREATE USER`/`GRANT` block in `sql/migrate_to_argon2id.sql`,
   set a strong password, and point `DB_USER`/`DB_PASS` in `.env` at it.
6. Run the tests: `./vendor/bin/phpunit`

## Test credentials (auth.php)

| Username | Key |
|----------|-----|
| `dr_faizal` | `testkey123` |
| `dr_sharifah` | `doctorsecret` |
