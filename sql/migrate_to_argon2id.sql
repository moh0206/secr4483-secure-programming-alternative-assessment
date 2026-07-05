-- =====================================================================
-- SECR4483 SECURE PROGRAMMING: ALTERNATIVE ASSESSMENT
-- REMEDIATION MIGRATION: MD5 -> Argon2id  (target DB: medic_vault_db)
-- =====================================================================
-- Run this AFTER importing the official schema.sql.
--
-- The official schema seeds staff_credentials with legacy MD5 digests
-- (the documented "before" / breach state). This script replaces those
-- weak digests with modern Argon2id hashes so the refactored auth.php
-- authenticates against a memory-hard, salted credential store.
--
-- Argon2id parameters used to generate the hashes below (matches
-- App\Authenticator::ARGON2_OPTIONS):
--     memory_cost = 65536 (64 MiB), time_cost = 4, threads = 2
--
-- Plaintext keys (for testing auth.php only):
--     dr_faizal   -> 'testkey123'
--     dr_sharifah -> 'doctorsecret'
-- Regenerate/verify these hashes any time with:  php seed_credentials.php
-- =====================================================================

USE `medic_vault_db`;

UPDATE `staff_credentials`
   SET `auth_key_hash` = '$argon2id$v=19$m=65536,t=4,p=2$RUFuZHQxSmRCaHlyNnRjbw$4xIvE9dhil4RXsHUnYDEXShGluGmPATSVhHir/b7yjI'
 WHERE `username` = 'dr_faizal';

UPDATE `staff_credentials`
   SET `auth_key_hash` = '$argon2id$v=19$m=65536,t=4,p=2$Zmg4d3FFTlY0UWJvdWQ2YQ$P5fYAUqjQT7DnjL/g4rA88Ks97RbEBlmFOpZOVeAc1Y'
 WHERE `username` = 'dr_sharifah';

-- Verify the migration landed (both should now show an $argon2id$ prefix):
--   SELECT username, LEFT(auth_key_hash, 10) AS algo FROM staff_credentials;

-- =====================================================================
-- OPTIONAL: LEAST-PRIVILEGE APPLICATION ACCOUNT
-- The legacy code connected as root. Create a scoped account and point
-- DB_USER/DB_PASS in .env at it. Uncomment and set a strong password.
-- (Laragon quick path: skip this and use DB_USER=root, DB_PASS= empty.)
-- =====================================================================
-- CREATE USER IF NOT EXISTS 'medic_app'@'localhost' IDENTIFIED BY 'change_me_strong_password';
-- GRANT SELECT, INSERT, UPDATE ON `medic_vault_db`.* TO 'medic_app'@'localhost';
-- FLUSH PRIVILEGES;

-- =====================================================================
-- END OF SCRIPT
-- =====================================================================
