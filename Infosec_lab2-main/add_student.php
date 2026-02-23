<?php
/**
 * add_student.php – Secured Add-Student Form
 * ─────────────────────────────────────────────────────────────────────────────
 * Security fixes applied:
 *   [V01] SQL Injection       → prepared statement with bind_param()
 *   [V05] XSS                 → all output wrapped in e()
 *   [V09] Missing access ctrl → require_auth()
 *   [V04] CSRF                → synchronizer token pattern
 *   [V07] Input validation    → empty, length, email-format, duplicate checks
 *   [V11] DB redundancy       → course_id FK replaces free-text course fields
 *   [V08] Secure session      → configure_session()
 * ─────────────────────────────────────────────────────────────────────────────
 */
require_once 'helpers.php';
configure_session();
session_start();

require_once 'db.php';

// ── [V09] Access control + session timeout – admin only ─────────────────────
require_role('admin');

$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['add'])) {

    // ── [V04] CSRF validation ─────────────────────────────────────────────────
    if (!validate_csrf()) {
        $errors[] = 'Invalid request. Please try again.';
    } else {
        // ── [V07] Input retrieval & sanitization ──────────────────────────────
        $student_id = trim($_POST['student_id'] ?? '');
        $fullname   = trim($_POST['fullname']   ?? '');
        $email      = trim($_POST['email']      ?? '');
        $course_id  = (int)($_POST['course_id'] ?? 0);

        // ── Validation rules ──────────────────────────────────────────────────────
        if ($student_id === '')                                $errors[] = 'Student ID is required.';
        elseif (strlen($student_id) > 50)                     $errors[] = 'Student ID must be ≤ 50 characters.';
        if ($fullname === '')                                  $errors[] = 'Full name is required.';
        elseif (strlen($fullname) > 100)                      $errors[] = 'Full name must be ≤ 100 characters.';
        if ($email === '')                                     $errors[] = 'Email is required.';
        elseif (!filter_var($email, FILTER_VALIDATE_EMAIL))   $errors[] = 'Invalid email format.';
        elseif (strlen($email) > 100)                         $errors[] = 'Email must be ≤ 100 characters.';
        if ($course_id <= 0)                                  $errors[] = 'Please select a valid course.';

        // ── Duplicate student_id / email check ──────────────────────────────────
        if (empty($errors)) {
            $chk = $conn->prepare('SELECT id FROM students WHERE student_id = ? OR email = ?');
            $chk->bind_param('ss', $student_id, $email);
            $chk->execute();
            $chk->store_result();
            if ($chk->num_rows > 0) {
                $errors[] = 'A student with this Student ID or email already exists.';
            }
            $chk->close();
        }

        // ── [V01] Insert with prepared statement ────────────────────────────────
        if (empty($errors)) {
            $stmt = $conn->prepare(
                'INSERT INTO students (student_id, fullname, email, course_id) VALUES (?, ?, ?, ?)'
            );
            $stmt->bind_param('sssi', $student_id, $fullname, $email, $course_id);
            $stmt->execute();
            $stmt->close();
            regenerate_csrf();
            header('Location: dashboard.php');
            exit();
        }
    }

    regenerate_csrf();
}

// ── Fetch courses for select dropdown ────────────────────────────────────────────
$courses = $conn->query('SELECT id, course_code, course_name FROM courses ORDER BY course_name');
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Add Student – InfoSec Lab</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>

<!-- Top navigation -->
<nav class="topnav">
    <div class="topnav-inner">
        <a class="topnav-brand" href="dashboard.php">
            <div class="brand-icon">
                <svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
                    <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/>
                </svg>
            </div>
            InfoSec Lab
        </a>
        <div class="topnav-right">
            <div class="user-chip">
                <div class="avatar"><?= e(strtoupper(substr($_SESSION['user'], 0, 1))) ?></div>
                <?= e($_SESSION['user']) ?>
            </div>
            <a href="logout.php" class="btn btn-ghost" style="padding:7px 14px;font-size:13px;">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><path d="M17 7l-1.41 1.41L18.17 11H8v2h10.17l-2.58 2.58L17 17l5-5zM4 5h8V3H4c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h8v-2H4V5z"/></svg>
                Logout
            </a>
        </div>
    </div>
</nav>

<div class="page-wrap">
    <div class="page-header">
        <div>
            <h2>Add New Student</h2>
            <p>Fill in the details below to enroll a student</p>
        </div>
        <a href="dashboard.php" class="btn btn-ghost">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor"><path d="M20 11H7.83l5.59-5.59L12 4l-8 8 8 8 1.41-1.41L7.83 13H20v-2z"/></svg>
            Back to Dashboard
        </a>
    </div>

    <div style="display:flex;justify-content:center;">
    <div class="form-card">

        <?php if (!empty($errors)): ?>
            <div class="alert alert-error">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" style="flex-shrink:0;margin-top:2px"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/></svg>
                <div>
                    <strong>Please fix the following:</strong>
                    <ul>
                        <?php foreach ($errors as $err): ?>
                            <li><?= e($err) ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            </div>
        <?php endif; ?>

        <form method="POST" action="add_student.php">
            <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">

            <div class="form-grid">

                <div class="form-row">
                    <div class="form-group">
                        <label for="student_id">Student ID</label>
                        <div class="input-wrap">
                            <span class="input-icon">
                                <svg viewBox="0 0 24 24" fill="currentColor"><path d="M20 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V6c0-1.1-.9-2-2-2zm0 14H4V6h16v12zM6 10h2v2H6zm0 4h8v2H6zm4-4h8v2h-8z"/></svg>
                            </span>
                            <input type="text" id="student_id" name="student_id"
                                   placeholder="e.g. 2024-00001" maxlength="50" required
                                   value="<?= e($_POST['student_id'] ?? '') ?>">
                        </div>
                    </div>

                    <div class="form-group">
                        <label for="fullname">Full Name</label>
                        <div class="input-wrap">
                            <span class="input-icon">
                                <svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 12c2.7 0 4.8-2.1 4.8-4.8S14.7 2.4 12 2.4 7.2 4.5 7.2 7.2 9.3 12 12 12zm0 2.4c-3.2 0-9.6 1.6-9.6 4.8v2.4h19.2v-2.4c0-3.2-6.4-4.8-9.6-4.8z"/></svg>
                            </span>
                            <input type="text" id="fullname" name="fullname"
                                   placeholder="First and last name" maxlength="100" required
                                   value="<?= e($_POST['fullname'] ?? '') ?>">
                        </div>
                    </div>
                </div>

                <div class="form-group">
                    <label for="email">Email Address</label>
                    <div class="input-wrap">
                        <span class="input-icon">
                            <svg viewBox="0 0 24 24" fill="currentColor"><path d="M20 4H4c-1.1 0-2 .9-2 2v12c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V6c0-1.1-.9-2-2-2zm0 4l-8 5-8-5V6l8 5 8-5v2z"/></svg>
                        </span>
                        <input type="email" id="email" name="email"
                               placeholder="student@example.com" maxlength="100" required
                               value="<?= e($_POST['email'] ?? '') ?>">
                    </div>
                </div>

                <div class="form-group">
                    <label for="course_id">Course</label>
                    <select id="course_id" name="course_id" required>
                        <option value="">— Select a course —</option>
                        <?php while ($c = $courses->fetch_assoc()): ?>
                            <option value="<?= e($c['id']) ?>"
                                <?= (isset($_POST['course_id']) && (int)$_POST['course_id'] === (int)$c['id']) ? 'selected' : '' ?>>
                                <?= e($c['course_code'] . ' – ' . $c['course_name']) ?>
                            </option>
                        <?php endwhile; ?>
                    </select>
                </div>

            </div><!-- /.form-grid -->

            <hr class="divider">

            <div class="form-actions">
                <button type="submit" name="add" class="btn btn-primary">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6v2z"/></svg>
                    Enroll Student
                </button>
                <a href="dashboard.php" class="btn btn-ghost">Cancel</a>
            </div>

        </form>
    </div><!-- /.form-card -->
    </div><!-- /.center-wrap -->
</div><!-- /.page-wrap -->

</body>
</html>
