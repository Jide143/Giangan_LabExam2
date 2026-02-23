<?php
/**
 * db.php – Secure Database Connection
 * ─────────────────────────────────────────────────────────────────────────────
 * Security improvements:
 *   - Credentials isolated as constants (move to .env / outside web root in production)
 *   - mysqli exception mode enabled: errors never silently ignored
 *   - Real error is logged server-side; only a generic message reaches the user
 *   - utf8mb4 charset explicitly enforced
 * ─────────────────────────────────────────────────────────────────────────────
 */

// ── Database credentials ──────────────────────────────────────────────────────
// In production: store these in environment variables, NOT hard-coded here.
define('DB_HOST', 'localhost');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_NAME', 'infosec_lab');

// Enable MySQLi exceptions so every DB error throws instead of returning false
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {
    $conn = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
    $conn->set_charset('utf8mb4');
} catch (mysqli_sql_exception $e) {
    // Log the real error for the developer; never expose internals to the user
    error_log('[DB CONNECTION ERROR] ' . $e->getMessage());
    http_response_code(500);
    die('A system error occurred. Please contact the administrator.');
}

