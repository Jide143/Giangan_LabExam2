<?php
/**
 * backup.php – Admin Database Backup Utility
 * ─────────────────────────────────────────────────────────────────────────────
 * Triggers a mysqldump of the infosec_lab database and streams it as a
 * downloadable .sql file directly to the authenticated admin's browser.
 *
 * Security:
 *   - Protected by require_auth() — unauthenticated users are redirected.
 *   - File is streamed directly; it is never written to the web root.
 *   - DB credentials are read from db.php constants (not hard-coded here).
 *
 * Usage:
 *   Log in as admin → visit http://localhost/backup.php → download starts.
 *
 * Production note:
 *   For scheduled server-side backups use a cron job / Task Scheduler entry:
 *     mysqldump -u root -p[pass] infosec_lab > /secure/backups/db_YYYYMMDD.sql
 *   Store backups OUTSIDE the web root and replicate offsite.
 * ─────────────────────────────────────────────────────────────────────────────
 */
require_once 'helpers.php';
configure_session();
session_start();

require_once 'db.php';

// ── Access control – admin only ───────────────────────────────────────────────
require_auth();

// ── Locate mysqldump ──────────────────────────────────────────────────────────
// Adjust the path for your environment if mysqldump is not on PATH.
// Windows XAMPP example: 'C:\\xampp\\mysql\\bin\\mysqldump'
$mysqldump   = 'mysqldump';
$backup_name = 'infosec_lab_backup_' . date('Ymd_His') . '.sql';

// ── Build the shell command ───────────────────────────────────────────────────
// NOTE: For production, use a MySQL option file (.my.cnf) instead of passing
// the password on the command line to avoid it appearing in process listings.
$command = sprintf(
    '%s --host=%s --user=%s --password=%s --single-transaction --routines --events %s',
    escapeshellarg($mysqldump),
    escapeshellarg(DB_HOST),
    escapeshellarg(DB_USER),
    escapeshellarg(DB_PASS),
    escapeshellarg(DB_NAME)
);

// ── Stream output as a file download ─────────────────────────────────────────
header('Content-Type: application/octet-stream');
header('Content-Disposition: attachment; filename="' . $backup_name . '"');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');

passthru($command);
exit();
