<?php
/**
 * login.php – Secured Login Page
 * ─────────────────────────────────────────────────────────────────────────────
 * Security fixes applied:
 *   [V01] SQL Injection      → prepared statement with bind_param()
 *   [V02] Plaintext password → password_verify() against bcrypt hash
 *   [V03] Session fixation   → session_regenerate_id(true) on login
 *   [V04] CSRF               → synchronizer token pattern
 *   [V05] XSS                → all output wrapped in e() / htmlspecialchars()
 *   [V06] Username enum.     → single generic error message
 *   [V07] Input validation   → empty + length checks before DB query
 *   [V08] Secure session cfg → configure_session() (HttpOnly, SameSite)
 * ─────────────────────────────────────────────────────────────────────────────
 */
require_once 'helpers.php';
configure_session();
session_start();

require_once 'db.php';

// Already logged in → redirect to role-appropriate dashboard
if (isset($_SESSION['user'])) {
    $dest = ($_SESSION['role'] ?? '') === 'admin' ? 'dashboard.php' : 'student_dashboard.php';
    header('Location: ' . $dest);
    exit();
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])) {

    // ── [V04] CSRF validation ─────────────────────────────────────────────────
    if (!validate_csrf()) {
        $error = 'Invalid request. Please try again.';
    } else {
        // ── [V07] Input retrieval & basic validation ──────────────────────────
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';

        if ($username === '' || $password === '') {
            $error = 'Username and password are required.';
        } elseif (strlen($username) > 100 || strlen($password) > 255) {
            $error = 'Invalid credentials.';
        } else {
            // ── [V01] Prepared statement – prevents SQL Injection ─────────────
            $stmt = $conn->prepare('SELECT id, username, password, role FROM users WHERE username = ?');
            $stmt->bind_param('s', $username);
            $stmt->execute();
            $result = $stmt->get_result();

            if ($result->num_rows === 1) {
                $user = $result->fetch_assoc();

                // ── [V02] password_verify() – prevents plaintext comparison ───
                if (password_verify($password, $user['password'])) {
                    // ── [V03] Regenerate session ID – prevents session fixation
                    session_regenerate_id(true);

                    $_SESSION['user']          = $user['username'];
                    $_SESSION['user_id']       = (int)$user['id'];
                    $_SESSION['role']          = $user['role'];
                    $_SESSION['last_activity'] = time();

                    $stmt->close();
                    regenerate_csrf();
                    $dest = $user['role'] === 'admin' ? 'dashboard.php' : 'student_dashboard.php';
                    header('Location: ' . $dest);
                    exit();
                }
            }
            $stmt->close();

            // ── [V06] Generic error – prevents username enumeration ───────────
            $error = 'Invalid username or password.';
        }
    }

    // Rotate CSRF token after every POST (single-use token)
    regenerate_csrf();
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login – InfoSec Lab</title>
    <link rel="stylesheet" href="style.css">
</head>
<body class="login-page">

<div class="login-card">

    <!-- Brand logo -->
    <div class="login-logo">
        <div class="logo-icon">
            <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
                <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/>
            </svg>
        </div>
        <h1>InfoSec Lab</h1>
        <p>Student Management System</p>
    </div>

    <?php if ($error !== ''): ?>
        <div class="alert alert-error">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" style="flex-shrink:0;margin-top:1px"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/></svg>
            <?= e($error) ?>
        </div>
    <?php endif; ?>

    <?php if (isset($_GET['timeout'])): ?>
        <div class="alert alert-info">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" style="flex-shrink:0;margin-top:1px"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/></svg>
            Your session has expired. Please log in again.
        </div>
    <?php endif; ?>

    <form method="POST" action="login.php">
        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">

        <div class="form-group">
            <label for="username">Username</label>
            <div class="input-wrap">
                <span class="input-icon">
                    <svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 12c2.7 0 4.8-2.1 4.8-4.8S14.7 2.4 12 2.4 7.2 4.5 7.2 7.2 9.3 12 12 12zm0 2.4c-3.2 0-9.6 1.6-9.6 4.8v2.4h19.2v-2.4c0-3.2-6.4-4.8-9.6-4.8z"/></svg>
                </span>
                <input type="text" id="username" name="username" placeholder="Enter your username"
                       maxlength="100" required autocomplete="username">
            </div>
        </div>

        <div class="form-group">
            <label for="password">Password</label>
            <div class="input-wrap">
                <span class="input-icon">
                    <svg viewBox="0 0 24 24" fill="currentColor"><path d="M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z"/></svg>
                </span>
                <input type="password" id="password" name="password" placeholder="Enter your password"
                       maxlength="255" required autocomplete="current-password">
            </div>
        </div>

        <button type="submit" name="login" class="btn btn-primary btn-full" style="margin-top:4px">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M11 7L9.6 8.4l2.6 2.6H2v2h10.2l-2.6 2.6L11 17l5-5-5-5zm9 12h-8v2h8c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2h-8v2h8v14z"/></svg>
            Sign In
        </button>
    </form>

</div>

</body>
</html>
