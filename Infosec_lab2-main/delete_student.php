<?php
/**
 * delete_student.php – Secured Student Deletion Endpoint
 * ─────────────────────────────────────────────────────────────────────────────
 * Security fixes applied:
 *   [V01] SQL Injection       → prepared statement with bind_param()
 *   [V09] Missing access ctrl → require_auth() (was completely missing!)
 *   [V10] IDOR via GET        → only POST accepted; GET redirects away
 *   [V04] CSRF                → CSRF token validated before any action
 *   [V07] Input validation    → integer cast + range check on id
 *   [V08] Secure session      → configure_session()
 * ─────────────────────────────────────────────────────────────────────────────
 */
require_once 'helpers.php';
configure_session();
session_start();

require_once 'db.php';

// ── [V09] Access control – admin only ───────────────────────────────────────
require_role('admin');

// ── [V10] Reject GET – deletion must come via POST form only ───────────────────
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: dashboard.php');
    exit();
}

// ── [V04] CSRF validation ─────────────────────────────────────────────────
if (!validate_csrf()) {
    header('Location: dashboard.php?error=invalid_request');
    exit();
}

// ── [V07] Input validation ────────────────────────────────────────────────
$id = (int)($_POST['id'] ?? 0);

if ($id <= 0) {
    header('Location: dashboard.php?error=invalid_id');
    exit();
}

// ── [V01] Prepared statement – prevents SQL Injection ───────────────────────
$stmt = $conn->prepare('DELETE FROM students WHERE id = ?');
$stmt->bind_param('i', $id);
$stmt->execute();
$stmt->close();

// Rotate CSRF token after destructive action
regenerate_csrf();

header('Location: dashboard.php');
exit();
