<?php
/**
 * helpers.php
 * ─────────────────────────────────────────────────────────────────────────────
 * Shared security helper functions for InfoSec Lab 2.
 *
 * Security improvements applied:
 *   - Centralized, reusable session validation (DRY principle)
 *   - CSRF token generation & timing-safe validation via hash_equals()
 *   - Session timeout enforcement (30 minutes default)
 *   - Secure session cookie configuration (HttpOnly, SameSite)
 *   - Safe HTML output escaping wrapper to prevent XSS
 * ─────────────────────────────────────────────────────────────────────────────
 */

/**
 * Configure secure session cookie settings.
 * MUST be called BEFORE session_start().
 */
function configure_session(): void
{
    ini_set('session.cookie_httponly',  '1');   // Prevent JS from accessing the session cookie (XSS mitigation)
    ini_set('session.cookie_secure',    '0');   // ⚠ Set to '1' when deployed over HTTPS
    ini_set('session.use_strict_mode',  '1');   // Reject uninitialized session IDs (session fixation mitigation)
    ini_set('session.cookie_samesite',  'Lax'); // Block cross-site cookie sending (CSRF mitigation at cookie level)
    ini_set('session.use_only_cookies', '1');   // Prevent session ID leaking through URL parameters
}

/**
 * Enforce authentication and session timeout.
 * Redirects to login.php if the user is not authenticated or the session
 * has been idle longer than $timeout_seconds (default: 30 minutes).
 */
function require_auth(int $timeout_seconds = 1800): void
{
    if (!isset($_SESSION['user']) || !isset($_SESSION['user_id'])) {
        header('Location: login.php');
        exit();
    }

    if (isset($_SESSION['last_activity']) &&
        (time() - $_SESSION['last_activity']) > $timeout_seconds) {
        session_unset();
        session_destroy();
        header('Location: login.php?timeout=1');
        exit();
    }

    // Refresh last-activity timestamp on every authenticated request
    $_SESSION['last_activity'] = time();
}

/**
 * Enforce authentication AND a specific role.
 * Accepts one or more allowed roles. Redirects to login if not authenticated,
 * or to dashboard with a forbidden error if the role does not match.
 *
 * Usage:  require_role('admin');
 *         require_role('admin', 'student');
 */
function require_role(string ...$roles): void
{
    require_auth();

    if (!in_array($_SESSION['role'] ?? '', $roles, true)) {
        // Redirect each role to their own dashboard with a forbidden notice
        $dest = ($_SESSION['role'] ?? '') === 'admin' ? 'dashboard.php' : 'student_dashboard.php';
        header('Location: ' . $dest . '?forbidden=1');
        exit();
    }
}

/**
 * Return the current CSRF token, generating a cryptographically
 * random one if none exists yet.
 */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/**
 * Validate the CSRF token submitted via POST.
 * Uses hash_equals() to prevent timing-based side-channel attacks.
 */
function validate_csrf(): bool
{
    return isset($_POST['csrf_token'])
        && isset($_SESSION['csrf_token'])
        && hash_equals($_SESSION['csrf_token'], (string)$_POST['csrf_token']);
}

/**
 * Regenerate (rotate) the CSRF token.
 * Call this after every form submission (success or failure) so each
 * token is single-use.
 */
function regenerate_csrf(): void
{
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

/**
 * Safely escape a value for HTML output context.
 * Prevents Cross-Site Scripting (XSS) by converting special characters
 * to their HTML entity equivalents.
 *
 * Usage:  echo e($untrustedValue);
 */
function e(mixed $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
