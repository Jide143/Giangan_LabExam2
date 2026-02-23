<?php
/**
 * setup_password.php – One-Time Admin Password Initializer
 * ─────────────────────────────────────────────────────────────────────────────
 * Run this script ONCE after importing infosec_lab.sql to set a properly
 * bcrypt-hashed password for the admin account.
 *
 * Steps:
 *   1. Import infosec_lab.sql into MySQL/MariaDB.
 *   2. Open this file in a browser (e.g. http://localhost/setup_password.php).
 *   3. The script will INSERT or UPDATE the admin user with a bcrypt hash.
 *   4. ⚠ DELETE this file immediately after running it.
 *
 * Security note:
 *   password_hash() uses bcrypt (PASSWORD_BCRYPT) with a random salt by
 *   default. Each call produces a different hash – this is by design and is
 *   perfectly safe. password_verify() handles the comparison correctly.
 * ─────────────────────────────────────────────────────────────────────────────
 */

// ── Change these before running in production! ────────────────────────────────
define('ADMIN_USERNAME', 'admin');
define('ADMIN_PASSWORD', 'admin123');   // ← Use a strong password in production

// ─────────────────────────────────────────────────────────────────────────────
require_once 'db.php';

$hashed = password_hash(ADMIN_PASSWORD, PASSWORD_DEFAULT);

// INSERT or UPDATE the admin user (upsert via ON DUPLICATE KEY)
$stmt = $conn->prepare(
    "INSERT INTO users (username, password)
     VALUES (?, ?)
     ON DUPLICATE KEY UPDATE password = VALUES(password)"
);
$stmt->bind_param('ss', $admin_user, $hashed);
$admin_user = ADMIN_USERNAME;

if ($stmt->execute()) {
    echo "<h2 style='color:green;'>&#10003; Password set successfully!</h2>";
    echo "<p><strong>Username:</strong> <code>" .
         htmlspecialchars(ADMIN_USERNAME, ENT_QUOTES, 'UTF-8') . "</code></p>";
    echo "<p><strong>Password:</strong> <code>" .
         htmlspecialchars(ADMIN_PASSWORD, ENT_QUOTES, 'UTF-8') . "</code></p>";
    echo "<p><strong>Bcrypt hash:</strong><br><code style='word-break:break-all;'>" .
         htmlspecialchars($hashed, ENT_QUOTES, 'UTF-8') . "</code></p>";
    echo "<hr><p style='color:red;'><strong>&#9888; Delete this file immediately!</strong></p>";
} else {
    echo "<h2 style='color:red;'>&#10007; Failed to set password. Check DB connection.</h2>";
}

$stmt->close();
