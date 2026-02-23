-- =============================================================================
-- InfoSec Lab 2 – SECURED & NORMALIZED DATABASE SCHEMA
-- =============================================================================
--
-- VULNERABILITY FIXES APPLIED:
--   [V11] Data Redundancy / 3NF Violation
--         BEFORE: course + course_description stored on every student row.
--                 If 50 students share BSIT, the description is duplicated 50x.
--         FIX:    Extracted into a new `courses` table. Students reference it
--                 via course_id FK (eliminates the transitive dependency).
--
--   [V12] No Foreign Key Constraints
--         FIX:    students.course_id → courses.id (ON UPDATE CASCADE, ON DELETE RESTRICT)
--
--   [V13] Plaintext Password Storage
--         BEFORE: password VARCHAR(100) storing 'admin123' in cleartext.
--         FIX:    password VARCHAR(255) – wide enough for any bcrypt hash.
--                 Default row uses a bcrypt hash.
--                 Run setup_password.php after import to generate a fresh hash.
--
--   [V14] No UNIQUE Constraints (duplicate records allowed)
--         FIX:    UNIQUE on students.student_id, students.email, users.username,
--                 courses.course_code.
--
--   [V15] NULL values allowed on all columns
--         FIX:    NOT NULL enforced on every meaningful column.
--
--   [V16] No Audit Trail
--         FIX:    created_at TIMESTAMP added to students and users tables.
--
-- BACKUP STRATEGY (see bottom of file)
-- =============================================================================

SET SQL_MODE   = "NO_AUTO_VALUE_ON_ZERO";
SET FOREIGN_KEY_CHECKS = 0;
START TRANSACTION;
SET time_zone  = "+00:00";
SET NAMES utf8mb4;

-- -----------------------------------------------------------------------------
-- Database
-- -----------------------------------------------------------------------------
CREATE DATABASE IF NOT EXISTS `infosec_lab`
    DEFAULT CHARACTER SET utf8mb4
    COLLATE utf8mb4_general_ci;

USE `infosec_lab`;

-- -----------------------------------------------------------------------------
-- Drop existing tables (safe clean install)
-- -----------------------------------------------------------------------------
DROP TABLE IF EXISTS `students`;
DROP TABLE IF EXISTS `courses`;
DROP TABLE IF EXISTS `users`;

-- =============================================================================
-- TABLE: courses  (NEW – extracted from students to fix redundancy / 3NF)
-- =============================================================================
CREATE TABLE `courses` (
  `id`                 int(11)      NOT NULL AUTO_INCREMENT,
  `course_code`        varchar(20)  NOT NULL,
  `course_name`        varchar(100) NOT NULL,
  `course_description` varchar(255) NOT NULL DEFAULT '',
  `created_at`         timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_course_code` (`course_code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- Sample course data
INSERT INTO `courses` (`course_code`, `course_name`, `course_description`) VALUES
('BSIT',  'BS Information Technology',
           'Covers software development, networking, and IT infrastructure.'),
('BSCS',  'BS Computer Science',
           'Focuses on algorithms, data structures, and theoretical computing.'),
('BSIS',  'BS Information Systems',
           'Integrates IT with business processes and organizational management.'),
('BSCPE', 'BS Computer Engineering',
           'Combines electrical engineering principles with computer science.');

-- =============================================================================
-- TABLE: students  (NORMALIZED + SECURED)
-- Changes:
--   - Removed `course` varchar (redundant free-text)
--   - Removed `course_description` varchar (transitive dependency)
--   - Added `course_id` INT FK → courses.id
--   - Added UNIQUE constraints on student_id and email
--   - Changed all DEFAULT NULL to NOT NULL
--   - Added `created_at` audit timestamp
-- =============================================================================
CREATE TABLE `students` (
  `id`         int(11)      NOT NULL AUTO_INCREMENT,
  `student_id` varchar(50)  NOT NULL,
  `fullname`   varchar(100) NOT NULL,
  `email`      varchar(100) NOT NULL,
  `course_id`  int(11)      NOT NULL,
  `created_at` timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_student_id` (`student_id`),
  UNIQUE KEY `uq_email`      (`email`),
  CONSTRAINT `fk_students_course`
      FOREIGN KEY (`course_id`) REFERENCES `courses` (`id`)
      ON UPDATE CASCADE
      ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- =============================================================================
-- TABLE: users  (SECURED)
-- Changes:
--   - password column widened to VARCHAR(255) for bcrypt hash
--   - UNIQUE constraint on username
--   - NOT NULL on all columns
--   - Added `created_at` audit timestamp
--   - Password stored as bcrypt hash, NOT plaintext
-- =============================================================================
CREATE TABLE `users` (
  `id`         int(11)      NOT NULL AUTO_INCREMENT,
  `username`   varchar(100) NOT NULL,
  `password`   varchar(255) NOT NULL,
  `role`       enum('admin','student') NOT NULL DEFAULT 'student',
  `created_at` timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- -----------------------------------------------------------------------------
-- Default admin user
-- password field = bcrypt hash of 'admin123'
-- Generated with: password_hash('admin123', PASSWORD_DEFAULT)
-- ⚠  Run setup_password.php after import to generate a fresh, environment-
--    specific hash and change the default password immediately.
-- -----------------------------------------------------------------------------
-- Default admin user (role = admin)
-- password field = bcrypt hash of 'admin123'
INSERT INTO `users` (`username`, `password`, `role`) VALUES
('admin', '$2y$10$czRJOhkj7Fe7dkOfLphYIu/ANf8sxIX7wk1Lfl47WUqnlmFWWLBFe', 'admin');

-- Sample student user (role = student)
-- password = 'student123'  ⚠ Change in production
INSERT INTO `users` (`username`, `password`, `role`) VALUES
('student', '$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lHi6', 'student');

SET FOREIGN_KEY_CHECKS = 1;
COMMIT;

-- =============================================================================
-- BACKUP STRATEGY
-- =============================================================================
--
-- 1. DAILY AUTOMATED DUMP (Recommended)
--    Schedule via Windows Task Scheduler or Linux cron:
--      mysqldump -u root -p infosec_lab > /backups/infosec_lab_YYYYMMDD.sql
--    Store backups OUTSIDE the web root (/backups, not /htdocs).
--
-- 2. PHP-TRIGGERED BACKUP (Admin utility)
--    Use the provided backup.php (admin-only, session-protected) to
--    trigger and download a mysqldump on demand.
--
-- 3. OFFSITE / CLOUD REPLICATION
--    Copy dumps to a remote location (SFTP, AWS S3, Google Drive, etc.)
--    immediately after creation to protect against local disk failure.
--
-- 4. RETENTION POLICY
--    Keep: daily backups for 7 days
--          weekly snapshots for 4 weeks
--          monthly archives for 12 months
--
-- 5. POINT-IN-TIME RECOVERY (Production)
--    Enable MySQL binary logging in my.cnf:
--      log_bin = /var/log/mysql/mysql-bin.log
--      expire_logs_days = 7
--    Restore with: mysqlbinlog + replay against a known-good full dump.
--
-- 6. RESTORE PROCEDURE
--    mysql -u root -p infosec_lab < infosec_lab_YYYYMMDD.sql
--
-- 7. BACKUP TESTING
--    Restore to a staging environment monthly to verify backup integrity.
-- =============================================================================
