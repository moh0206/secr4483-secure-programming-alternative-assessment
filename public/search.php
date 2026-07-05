<?php

declare(strict_types=1);

/**
 * search.php (REFACTORED) — Patient & Medical Record Search Proxy.
 *
 * Fixes:
 *   - Hidden Flaw A (SQL Injection): raw string concatenation replaced with a
 *     PDO parameterized query. User input is bound as DATA, never compiled as
 *     part of the SQL command.
 *   - Hidden Flaws B & C (Reflected XSS): every value echoed into the HTML
 *     response is passed through htmlspecialchars() — context-aware output
 *     encoding for the HTML body context.
 */

require __DIR__ . '/../bootstrap.php';

use Config\Database;

// Null-coalesce guards against an undefined 'keyword' parameter.
$keyword = $_GET['keyword'] ?? '';

$pdo = Database::connect();

// Parameterized query: :kw is a bound placeholder. The wildcards are applied
// to the VALUE, so the % and _ never become part of the SQL command plane.
$stmt = $pdo->prepare(
    'SELECT id, name, illness_history
       FROM patient_records
      WHERE name LIKE :kw'
);
$stmt->execute([':kw' => '%' . $keyword . '%']);
$rows = $stmt->fetchAll();

header('Content-Type: text/html; charset=utf-8');

// Encode ONCE for the HTML body context. ENT_QUOTES neutralizes both single
// and double quotes; the explicit UTF-8 charset prevents encoding-based bypass.
$flags = ENT_QUOTES | ENT_HTML5;
$safeKeyword = htmlspecialchars($keyword, $flags, 'UTF-8');

if ($rows) {
    foreach ($rows as $row) {
        $name = htmlspecialchars($row['name'], $flags, 'UTF-8');
        $hist = htmlspecialchars($row['illness_history'], $flags, 'UTF-8');

        echo "<div>Result found for keyword: {$safeKeyword}<br>";
        echo "Patient: {$name} | History: {$hist}</div><hr>";
    }
} else {
    echo "No records found for: {$safeKeyword}";
}
