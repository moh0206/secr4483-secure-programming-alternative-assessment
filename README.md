# HealthVault-API — Security Audit & Secure Refactor

A security audit and hardening of a deliberately vulnerable PHP health-records API.
Seven flaws across three source files are traced from root cause to exploit chain,
refactored at the interpreter boundary, and verified with an automated PHPUnit suite.

Coursework for **SECR4483 Secure Programming**, Universiti Teknologi Malaysia (2026).

---

## The Scenario

The exercise models a breach of a medical records system: patient data exfiltrated and
sold, staff credentials cracked offline, forged clinician accounts approving controlled-
substance dispensations, and drug dosages altered in the database.

The work covers three parts — identifying *why* each flaw is exploitable at runtime,
refactoring the code so the exploit chain breaks structurally rather than by pattern
matching, and proving the fixes hold with tests and live payloads.

---

## Vulnerability Inventory

| # | File | Vulnerability | CWE |
|---|------|---------------|-----|
| A | `search.php` | SQL injection — user input concatenated into the query string | CWE-89 |
| B | `search.php` | Reflected XSS — keyword echoed into HTML unencoded | CWE-79 |
| C | `search.php` | Reflected XSS — same flaw in the "no records" branch | CWE-79 |
| D | `auth.php` | Bound check on byte length (`strlen`) instead of character length | CWE-1284 |
| E | `auth.php` | MD5 credential hashing — fast, unsalted, reversible | CWE-916 / CWE-327 |
| F | `crypto_vault.php` | AES-128-ECB — deterministic, leaks plaintext patterns | CWE-327 |
| G | `crypto_vault.php` | Hardcoded encryption key | CWE-321 / CWE-798 |

---

## Exploit Chain

The breach is not seven independent bugs — it is one chain where each flaw enables the
next. Notably, `auth.php` contains no injection bug of its own; its protection failed
because `search.php` leaked the credential store.

| Stage | Flaw | Cascading result |
|-------|------|------------------|
| 1 | A — SQL injection | Attacker input rewrites the query structure; arbitrary reads across the schema |
| 2 | A + root DB privileges | Full database dump, including `staff_credentials` |
| 3 | E — MD5 hashing | Dumped digests cracked offline at GPU speed; plaintext staff keys recovered |
| 4 | Recovered credentials | Ghost "Physician" accounts authenticate and approve dispensations |
| 5 | F + G — ECB + hardcoded key | "Encrypted" records trivially decryptable and pattern-leaking |
| 6 | A (write path) | Injection escalated to `UPDATE` — clinical records altered |

---

## Refactoring: Before and After

**SQL injection (Flaw A)** — the legacy query arrives at the database as one flat
string, so the parser cannot distinguish attacker input from command. The refactor
sends template and parameter over separate channels, with `EMULATE_PREPARES=false`
forcing real server-side prepares so nothing is assembled client-side.

```php
// Legacy — input compiled as part of the command
$sql = "SELECT id, name, illness_history FROM patient_records
        WHERE name LIKE '%" . $keyword . "%'";

// Refactored — input bound as data only
$stmt = $pdo->prepare('SELECT id, name, illness_history FROM patient_records
                       WHERE name LIKE :kw');
$stmt->execute(['%' . $keyword . '%']);
```

**Reflected XSS (Flaws B, C)** — the legacy `echo` is context-agnostic, so `<script>`
parses as live markup. Encoding is applied at the point of use, because what counts as
safe depends on the destination context:

```php
$f = ENT_QUOTES | ENT_HTML5;
$k = htmlspecialchars($keyword, $f, 'UTF-8');
```

**Byte vs character bound (Flaw D)** — `strlen()` counts bytes, `mb_strlen()` counts
characters. Under UTF-8 a character may be 1–4 bytes, so 256 multi-byte characters
occupy 768 bytes and desync from the intended limit. The check now measures the
semantic unit the spec means, and runs before any hashing.

**Credential hashing (Flaw E)** — MD5 is fast and unsalted, allowing billions of
offline guesses per second. Replaced with **Argon2id** (64 MiB memory, time cost 4,
2 threads), whose memory-hardness collapses parallel cracking throughput.

**Cryptography (Flaws F, G)** — ECB encrypts each block independently, so identical
plaintext blocks always yield identical ciphertext; two patients sharing a diagnosis
produce matching blocks. Replaced with **AES-256-GCM**, giving confidentiality via
CTR-mode encryption and integrity via a 128-bit authentication tag in one operation.
A fresh `random_bytes(12)` nonce is generated per message — GCM's security collapses
if a (key, IV) pair is ever reused. The key moved out of source into `.env`.

**Privilege reduction** — the legacy connection ran as `root`. The application now
connects as `medic_app` with `SELECT`/`INSERT`/`UPDATE` only; `DELETE`, `DROP` and
`GRANT` are denied, containing the blast radius if an entry point is ever breached.

---

## Ciphertext Serialization

Encryption concatenates fixed-length components ahead of the ciphertext, then base64-
encodes the whole blob. Fixed lengths and leading placement let the decoder locate the
IV and tag deterministically without delimiters.

| Component | Offset | Length | Purpose |
|-----------|--------|--------|---------|
| IV / nonce | 0–11 | 12 bytes | Per-message randomizer; identical plaintexts encrypt differently |
| Auth tag | 12–27 | 16 bytes | GMAC over the ciphertext; tampering fails verification at decrypt |
| Ciphertext | 28–end | variable | AES-256-GCM encrypted payload |

On decrypt: base64 decode (strict) → length guard (≥ 28 bytes) → slice at fixed offsets
→ authenticate. When the tag fails, `openssl_decrypt()` returns `false`, which is
converted into a typed `CryptoException` so the caller lands in an isolated failure
state (HTTP 422). It never proceeds on unauthenticated data, and never becomes an
unhandled crash.

---

## Secrets Management

| Item | In git? | Rationale |
|------|---------|-----------|
| DB host/port/name/user/password | No | Credentials live outside source and its history |
| `APP_ENCRYPTION_KEY` | No | The 32-byte AES key is never committed — a public repo cannot leak it |
| `.env.example` | Yes | Documents required keys with placeholder values, keeping the project reproducible |
| `/vendor/` | No | Rebuilt deterministically via `composer install` |

`bootstrap.php` loads `.env` at runtime via `Dotenv::createImmutable(...)->safeLoad()`.
In the legacy version the encryption key was hardcoded — it would have leaked on the
first push.

---

## Verification

**PHPUnit — 6 tests, 11 assertions, all passing** (PHP 8.3, PHPUnit 11.5):

| Test | What it asserts |
|------|-----------------|
| Untampered round trip | Encrypt → decrypt returns the original plaintext |
| Tampered ciphertext | A single flipped byte raises `CryptoException` |
| Identical plaintexts | The same input yields different ciphertext (semantic security) |
| Short payload | Undersized blobs are rejected by the length guard |
| Argon2id verification | Correct key verifies, wrong key is rejected |
| Bound check | Enforcement uses character length, not byte length |

The tampered-ciphertext test passes *because* an exception is thrown — a controlled,
expected security response trapped by `expectException`, as opposed to an unhandled
interpreter crash.

**Live payloads** against the running application:

| Payload | Legacy behaviour | Refactored result |
|---------|------------------|-------------------|
| `' OR '1'='1` | Compiled as SQL; records bypass | Bound as a literal value — HTTP 200, no injection |
| `<script>alert(1)</script>` | Parsed as live markup | Returned as HTML entities, inert |
| Flipped ciphertext byte | Silently accepted (ECB has no integrity check) | GCM tag fails → HTTP 422 |

```bash
./vendor/bin/phpunit --testdox
```

---

## Design Rationale

A blocklist or WAF approach matches known-bad strings and can be evaded with novel
encodings. Parameterization and output encoding instead change *where input is allowed
to go* — structurally confining it to the data plane in SQL, or rendering it as inert
text in HTML. There is nothing to evade, because the payload never reaches an
interpreter that would execute it.

The audit also maps each failure to Malaysia's **Personal Data Protection Act 2010**,
principally the Section 9 security principle, covering both unauthorized disclosure and
unauthorized modification of health records.

---

## Project Structure

```
config/     Application and database configuration
legacy/     Original vulnerable implementation, retained for comparison
public/     Web-accessible entry point
sql/        Database schema and seed data
src/        Refactored, hardened application code
tests/      PHPUnit suite (Authenticator, CryptoVault)
```

---

## Running Locally

**Requirements:** PHP 8.3+, Composer, MySQL/MariaDB

```bash
git clone https://github.com/moh0206/healthvault-api-secure-refactor.git
cd healthvault-api-secure-refactor
composer install

cp .env.example .env          # add DB credentials and a 32-byte encryption key
mysql -u <user> -p <database> < sql/schema.sql

php -S localhost:8000 -t public
```

Exercising the endpoints:

```bash
# Patient search
curl "http://localhost:8000/search.php?keyword=<term>"

# Encrypt / decrypt a record
curl -i -X POST "http://localhost:8000/crypto_vault.php" \
  --data-urlencode "action=encrypt" \
  --data-urlencode "payload=<record text>"
```

---

## ⚠️ Note

This is academic coursework. The code in `legacy/` is **intentionally vulnerable** and
must never be deployed, reused, or exposed to any network. The refactored version
demonstrates secure-coding practice in a teaching context and has not been audited for
production use.

---

## References

Fixes follow the OWASP SQL Injection Prevention, Cross-Site Scripting Prevention, and
Password Storage cheat sheets; NIST SP 800-38D (GCM/GMAC); and MITRE CWE definitions
for each identified flaw.

---

**Author:** Mohamed Ali Mohamed Ali Abouelela
Network and Security Engineering, Universiti Teknologi Malaysia
