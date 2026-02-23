<?php
/**
 * logout.php – Secure Session Termination
 * ─────────────────────────────────────────────────────────────────────────────
 * Security improvements:
 *   - session_unset() clears all $_SESSION variables server-side
 *   - Session cookie is explicitly expired on the client
 *   - session_destroy() removes the server-side session record
 *   - Prevents session resume after logout
 * ─────────────────────────────────────────────────────────────────────────────
 */
require_once 'helpers.php';
configure_session();
session_start();

// Step 1: clear all session variables from the global array
session_unset();

// Step 2: expire the session cookie on the client browser
if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(
        session_name(),
        '',
        time() - 42000,
        $params['path'],
        $params['domain'],
        $params['secure'],
        $params['httponly']
    );
}

// Step 3: destroy the server-side session data
session_destroy();

header('Location: login.php');
exit();
