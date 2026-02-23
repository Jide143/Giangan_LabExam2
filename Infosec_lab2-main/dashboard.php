<?php
/**
 * dashboard.php – Secured Dashboard
 * ─────────────────────────────────────────────────────────────────────────────
 * Security fixes applied:
 *   [V05] XSS                → all output wrapped in e() / htmlspecialchars()
 *   [V09] Missing access ctrl → require_auth() enforces login + session timeout
 *   [V04] CSRF               → CSRF token embedded in every delete form
 *   [V10] IDOR via GET delete → delete uses POST form, not a plain href link
 *   [V11] DB redundancy      → JOIN with courses table (normalized schema)
 *   [V08] Secure session     → configure_session()
 * ─────────────────────────────────────────────────────────────────────────────
 */
require_once 'helpers.php';
configure_session();
session_start();

require_once 'db.php';

// ── [V09] Access control + session timeout – admin only ─────────────────────
require_role('admin');

// ── [V11] JOIN with normalized courses table ──────────────────────────────────
$result = $conn->query(
    "SELECT s.id, s.student_id, s.fullname, s.email,
            c.course_name, c.course_description, s.created_at
     FROM   students s
     LEFT   JOIN courses c ON s.course_id = c.id
     ORDER  BY s.id DESC"
);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard – InfoSec Lab</title>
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

    <!-- Page header -->
    <div class="page-header">
        <div>
            <h2>Student Records</h2>
            <p>Manage and view all enrolled students</p>
        </div>
        <a href="add_student.php" class="btn btn-primary">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M19 3H5c-1.1 0-2 .9-2 2v14c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2V5c0-1.1-.9-2-2-2zm-2 10h-4v4h-2v-4H7v-2h4V7h2v4h4v2z"/></svg>
            Add Student
        </a>
    </div>

    <!-- Stats row -->
    <?php
        $total      = $result->num_rows;
        $courseCount = $conn->query('SELECT COUNT(*) AS c FROM courses')->fetch_assoc()['c'];
    ?>
    <div class="stats-row">
        <div class="stat-card">
            <div class="stat-icon blue">
                <svg viewBox="0 0 24 24" fill="currentColor"><path d="M16 11c1.66 0 2.99-1.34 2.99-3S17.66 5 16 5c-1.66 0-3 1.34-3 3s1.34 3 3 3zm-8 0c1.66 0 2.99-1.34 2.99-3S9.66 5 8 5C6.34 5 5 6.34 5 8s1.34 3 3 3zm0 2c-2.33 0-7 1.17-7 3.5V19h14v-2.5c0-2.33-4.67-3.5-7-3.5zm8 0c-.29 0-.62.02-.97.05 1.16.84 1.97 1.97 1.97 3.45V19h6v-2.5c0-2.33-4.67-3.5-7-3.5z"/></svg>
            </div>
            <div class="stat-info">
                <div class="stat-value"><?= $total ?></div>
                <div class="stat-label">Total Students</div>
            </div>
        </div>
        <div class="stat-card">
            <div class="stat-icon green">
                <svg viewBox="0 0 24 24" fill="currentColor"><path d="M5 13.18v4L12 21l7-3.82v-4L12 17l-7-3.82zM12 3L1 9l11 6 9-4.91V17h2V9L12 3z"/></svg>
            </div>
            <div class="stat-info">
                <div class="stat-value"><?= $courseCount ?></div>
                <div class="stat-label">Courses Offered</div>
            </div>
        </div>
        <div class="stat-card">
            <div class="stat-icon amber">
                <svg viewBox="0 0 24 24" fill="currentColor"><path d="M11.99 2C6.47 2 2 6.48 2 12s4.47 10 9.99 10C17.52 22 22 17.52 22 12S17.52 2 11.99 2zM12 20c-4.42 0-8-3.58-8-8s3.58-8 8-8 8 3.58 8 8-3.58 8-8 8zm.5-13H11v6l5.25 3.15.75-1.23-4.5-2.67V7z"/></svg>
            </div>
            <div class="stat-info">
                <div class="stat-value"><?= date('M j') ?></div>
                <div class="stat-label">Today</div>
            </div>
        </div>
    </div>

    <!-- Error / forbidden alert -->
    <?php if (isset($_GET['error']) || isset($_GET['forbidden'])): ?>
        <div class="alert alert-error" style="margin-bottom:20px;">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" style="flex-shrink:0;margin-top:1px"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/></svg>
            <?php if (isset($_GET['forbidden'])): ?>
                You do not have permission to access that page.
            <?php else: ?>
                <?= e(match($_GET['error']) {
                    'invalid_request' => 'Invalid request detected.',
                    'invalid_id'      => 'Invalid student record.',
                    default           => 'An error occurred.'
                }) ?>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <!-- Student table card -->
    <div class="card">
        <div class="card-header">
            <h3>All Students</h3>
            <span style="font-size:13px;color:var(--text-muted);"><?= $total ?> record<?= $total !== 1 ? 's' : '' ?></span>
        </div>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th style="width:50px">#</th>
                        <th>Student ID</th>
                        <th>Full Name</th>
                        <th>Email</th>
                        <th>Course</th>
                        <th>Enrolled</th>
                        <th style="width:90px">Action</th>
                    </tr>
                </thead>
                <tbody>
                <?php if ($total === 0): ?>
                    <tr class="empty-row">
                        <td colspan="7">
                            <span class="empty-icon">🎓</span>
                            No students enrolled yet.<br>
                            <a href="add_student.php" style="margin-top:6px;display:inline-block;">Add the first student →</a>
                        </td>
                    </tr>
                <?php else: ?>
                    <?php
                        $courseColors = ['BSIT'=>'badge-blue','BSCS'=>'badge-green','BSIS'=>'badge-amber','BSCPE'=>'badge-gray'];
                        while ($row = $result->fetch_assoc()):
                            $code = explode(' – ', $row['course_name'] ?? '')[0] ?? '';
                            $badgeClass = $courseColors[$code] ?? 'badge-gray';
                    ?>
                    <tr>
                        <td class="col-id"><?= e($row['id']) ?></td>
                        <td class="col-sid"><?= e($row['student_id']) ?></td>
                        <td class="col-name"><?= e($row['fullname']) ?></td>
                        <td class="col-email"><?= e($row['email']) ?></td>
                        <td>
                            <span class="badge <?= $badgeClass ?>">
                                <?= e($row['course_name'] ?? 'N/A') ?>
                            </span>
                        </td>
                        <td style="color:var(--text-muted);font-size:13px;"><?= e(date('M j, Y', strtotime($row['created_at']))) ?></td>
                        <td>
                            <form method="POST" action="delete_student.php"
                                  onsubmit="return confirm('Delete <?= e(addslashes($row['fullname'])) ?>?');"
                                  style="display:inline;">
                                <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                                <input type="hidden" name="id" value="<?= e($row['id']) ?>">
                                <button type="submit" class="btn-delete">
                                    <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor"><path d="M6 19c0 1.1.9 2 2 2h8c1.1 0 2-.9 2-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>
                                    Delete
                                </button>
                            </form>
                        </td>
                    </tr>
                    <?php endwhile; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>

</div><!-- /.page-wrap -->

</body>
</html>
