<?php
/**
 * Oasis File Manager — Database-Backed Security & Audit Module
 * Tech4Youth Mini Project | Batch B
 *
 * Manages persistent account lockout (5 failed attempts -> permanent lock
 * until administrator unlock) and unified audit logging (SQLite + activity.log).
 */

if (!defined('OASIS_MAX_LOGIN_ATTEMPTS')) {
    define('OASIS_MAX_LOGIN_ATTEMPTS', 5);
}

/**
 * Get a singleton PDO connection to the SQLite security database.
 * Initializes schema and directory protection on first call.
 *
 * @return PDO
 */
function oasis_get_security_db() {
    static $pdo = null;
    if ($pdo !== null) {
        return $pdo;
    }

    $data_dir = __DIR__ . '/data';
    if (!is_dir($data_dir)) {
        @mkdir($data_dir, 0750, true);
    }
    $htaccess = $data_dir . '/.htaccess';
    if (!file_exists($htaccess)) {
        @file_put_contents(
            $htaccess,
            "# Deny all direct web access to the data directory\nOrder allow,deny\nDeny from all\n<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
        );
    }

    $db_path = $data_dir . '/oasis_security.db';
    $pdo = new PDO('sqlite:' . $db_path);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('PRAGMA busy_timeout = 5000;');
    $pdo->exec('PRAGMA journal_mode = WAL;');

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS user_security (
            username TEXT PRIMARY KEY,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            is_locked INTEGER NOT NULL DEFAULT 0,
            locked_at TEXT NULL,
            last_failed_at TEXT NULL,
            last_failed_ip TEXT NULL,
            unlocked_by TEXT NULL,
            unlocked_at TEXT NULL,
            updated_at TEXT NOT NULL
        );
    ");

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            actor TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NULL
        );
    ");

    return $pdo;
}

/**
 * Sanitize a single-line log token to prevent log injection.
 *
 * @param string $value
 * @return string
 */
function oasis_sanitize_log_value($value) {
    return trim(str_replace(["\r", "\n", "\t"], ' ', (string) $value));
}

/**
 * Resolve the client IP address safely.
 *
 * @return string
 */
function oasis_client_ip() {
    return isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '127.0.0.1';
}

/**
 * Log an action to both logs/activity.log and SQLite audit_logs table.
 *
 * @param string      $action
 * @param string      $target
 * @param string|null $actor_override
 * @return void
 */
function oasis_audit_log($action, $target = '', $actor_override = null) {
    $log_dir  = __DIR__ . '/logs';
    $log_file = $log_dir . '/activity.log';

    if (!is_dir($log_dir)) {
        @mkdir($log_dir, 0750, true);
        @file_put_contents($log_dir . '/.htaccess', "Deny from all\n");
    }

    $user = $actor_override !== null
        ? $actor_override
        : (isset($_SESSION['filemanager']['logged']) ? $_SESSION['filemanager']['logged'] : 'guest');

    $user      = oasis_sanitize_log_value($user ?: 'guest');
    $ip        = oasis_sanitize_log_value(oasis_client_ip());
    $action    = oasis_sanitize_log_value($action);
    $target    = oasis_sanitize_log_value($target);
    $timestamp = date('Y-m-d H:i:s');

    $entry = "[{$timestamp}] USER:{$user} IP:{$ip} ACTION:{$action}"
        . ($target !== '' ? " TARGET:{$target}" : '') . PHP_EOL;
    @file_put_contents($log_file, $entry, FILE_APPEND | LOCK_EX);

    try {
        $pdo = oasis_get_security_db();
        $stmt = $pdo->prepare(
            'INSERT INTO audit_logs (created_at, actor, ip_address, action, target) VALUES (?, ?, ?, ?, ?)'
        );
        $stmt->execute([$timestamp, $user, $ip, $action, $target]);
    } catch (Throwable $e) {
        // File audit log already written; avoid breaking app flow if DB write fails
    }
}

/**
 * Ensure all configured user accounts exist in user_security table.
 *
 * @param array $auth_users
 * @return void
 */
function oasis_sync_known_users(array $auth_users) {
    if (empty($auth_users)) {
        return;
    }
    $pdo = oasis_get_security_db();
    $now = date('Y-m-d H:i:s');
    $stmt = $pdo->prepare(
        'INSERT OR IGNORE INTO user_security (username, failed_attempts, is_locked, updated_at) VALUES (?, 0, 0, ?)'
    );
    foreach (array_keys($auth_users) as $uname) {
        $uname = trim((string) $uname);
        if ($uname !== '') {
            $stmt->execute([$uname, $now]);
        }
    }
}

/**
 * Fetch security status for a specific username.
 *
 * @param string $username
 * @return array
 */
function oasis_get_account_status($username) {
    $username = trim((string) $username);
    $default = [
        'username'        => $username,
        'failed_attempts' => 0,
        'is_locked'       => false,
        'locked_at'       => null,
        'last_failed_at'  => null,
        'last_failed_ip'  => null,
        'unlocked_by'     => null,
        'unlocked_at'     => null,
        'updated_at'      => null,
    ];
    if ($username === '') {
        return $default;
    }

    $pdo = oasis_get_security_db();
    $stmt = $pdo->prepare('SELECT * FROM user_security WHERE username = ? LIMIT 1');
    $stmt->execute([$username]);
    $row = $stmt->fetch();
    if (!$row) {
        return $default;
    }

    $row['failed_attempts'] = (int) $row['failed_attempts'];
    $row['is_locked']       = ((int) $row['is_locked'] === 1) || ($row['failed_attempts'] >= OASIS_MAX_LOGIN_ATTEMPTS);
    return $row;
}

/**
 * Check if a user account is permanently locked in the database.
 *
 * @param string $username
 * @return bool
 */
function oasis_is_account_locked($username) {
    $username = trim((string) $username);
    if ($username === '') {
        return false;
    }
    $status = oasis_get_account_status($username);
    return !empty($status['is_locked']);
}

/**
 * Record a failed login attempt in the database.
 * Immediately locks the account on reaching OASIS_MAX_LOGIN_ATTEMPTS (5).
 *
 * @param string $username
 * @return array{failed_attempts:int,is_locked:bool,just_locked:bool}
 */
function oasis_record_failed_login($username) {
    $username = trim((string) $username);
    if ($username === '') {
        $username = 'unknown';
    }

    $pdo = oasis_get_security_db();
    $now = date('Y-m-d H:i:s');
    $ip  = oasis_client_ip();

    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare('SELECT failed_attempts, is_locked FROM user_security WHERE username = ? LIMIT 1');
        $stmt->execute([$username]);
        $row = $stmt->fetch();

        if (!$row) {
            $attempts    = 1;
            $already_locked = false;
            $is_locked   = ($attempts >= OASIS_MAX_LOGIN_ATTEMPTS) ? 1 : 0;
            $just_locked = ($is_locked === 1);
            $ins = $pdo->prepare(
                'INSERT INTO user_security (username, failed_attempts, is_locked, locked_at, last_failed_at, last_failed_ip, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)'
            );
            $ins->execute([
                $username,
                $attempts,
                $is_locked,
                $just_locked ? $now : null,
                $now,
                $ip,
                $now,
            ]);
        } else {
            $already_locked = ((int) $row['is_locked'] === 1);
            if ($already_locked) {
                $attempts    = (int) $row['failed_attempts'];
                $is_locked   = 1;
                $just_locked = false;
                $upd = $pdo->prepare(
                    'UPDATE user_security SET last_failed_at = ?, last_failed_ip = ?, updated_at = ? WHERE username = ?'
                );
                $upd->execute([$now, $ip, $now, $username]);
            } else {
                $attempts    = (int) $row['failed_attempts'] + 1;
                $is_locked   = ($attempts >= OASIS_MAX_LOGIN_ATTEMPTS) ? 1 : 0;
                $just_locked = ($is_locked === 1);
                $upd = $pdo->prepare(
                    'UPDATE user_security
                     SET failed_attempts = ?, is_locked = ?, locked_at = COALESCE(locked_at, ?),
                         last_failed_at = ?, last_failed_ip = ?, updated_at = ?
                     WHERE username = ?'
                );
                $upd->execute([
                    $attempts,
                    $is_locked,
                    $just_locked ? $now : null,
                    $now,
                    $ip,
                    $now,
                    $username,
                ]);
            }
        }
        $pdo->commit();
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }

    if ($already_locked) {
        oasis_audit_log('LOGIN_BLOCKED', 'user=' . $username . ' reason=account_locked', 'guest');
    } else {
        oasis_audit_log(
            'LOGIN_FAILED',
            'user=' . $username . ' attempt=' . $attempts . '/' . OASIS_MAX_LOGIN_ATTEMPTS,
            'guest'
        );
        if ($just_locked) {
            oasis_audit_log(
                'ACCOUNT_LOCKED',
                'user=' . $username . ' reason=max_failed_attempts(' . OASIS_MAX_LOGIN_ATTEMPTS . ')',
                'system'
            );
        }
    }

    return [
        'failed_attempts' => $attempts,
        'is_locked'       => ($is_locked === 1),
        'just_locked'     => $just_locked,
    ];
}

/**
 * Record an attempted login against an already-locked account (even with valid password).
 *
 * @param string $username
 * @return void
 */
function oasis_record_locked_login_attempt($username) {
    $username = trim((string) $username);
    if ($username === '') {
        return;
    }
    $pdo = oasis_get_security_db();
    $now = date('Y-m-d H:i:s');
    $ip  = oasis_client_ip();

    $stmt = $pdo->prepare(
        'UPDATE user_security SET last_failed_at = ?, last_failed_ip = ?, updated_at = ? WHERE username = ?'
    );
    $stmt->execute([$now, $ip, $now, $username]);

    oasis_audit_log('LOGIN_BLOCKED', 'user=' . $username . ' reason=account_locked', 'guest');
}

/**
 * Reset failed login counter for an unlocked account upon successful login.
 * Never resets a locked account.
 *
 * @param string $username
 * @return void
 */
function oasis_reset_login_attempts($username) {
    $username = trim((string) $username);
    if ($username === '') {
        return;
    }
    $pdo = oasis_get_security_db();
    $now = date('Y-m-d H:i:s');
    $stmt = $pdo->prepare(
        'UPDATE user_security SET failed_attempts = 0, updated_at = ? WHERE username = ? AND is_locked = 0'
    );
    $stmt->execute([$now, $username]);
}

/**
 * Check whether a logged-in user is an authorized administrator.
 *
 * @param string $username
 * @param array  $auth_users
 * @param array  $readonly_users
 * @return bool
 */
function oasis_is_admin_user($username, array $auth_users, array $readonly_users) {
    $username = trim((string) $username);
    if ($username === '' || !isset($auth_users[$username])) {
        return false;
    }
    if (in_array($username, $readonly_users, true)) {
        return false;
    }
    if (oasis_is_account_locked($username)) {
        return false;
    }
    return $username === 'admin';
}

/**
 * Unlock a locked user account. Restricted strictly to administrators.
 *
 * @param string $target_username
 * @param string $admin_username
 * @param array  $auth_users
 * @param array  $readonly_users
 * @return bool
 */
function oasis_unlock_account($target_username, $admin_username, array $auth_users, array $readonly_users) {
    $target_username = trim((string) $target_username);
    $admin_username  = trim((string) $admin_username);

    if (!oasis_is_admin_user($admin_username, $auth_users, $readonly_users)) {
        oasis_audit_log(
            'UNAUTHORIZED_UNLOCK',
            'target=' . $target_username . ' actor=' . ($admin_username ?: 'guest'),
            $admin_username ?: 'guest'
        );
        return false;
    }

    if ($target_username === '') {
        return false;
    }

    $pdo = oasis_get_security_db();
    $now = date('Y-m-d H:i:s');
    $stmt = $pdo->prepare(
        'UPDATE user_security
         SET failed_attempts = 0, is_locked = 0, locked_at = NULL,
             unlocked_by = ?, unlocked_at = ?, updated_at = ?
         WHERE username = ?'
    );
    $stmt->execute([$admin_username, $now, $now, $target_username]);

    if ($stmt->rowCount() > 0) {
        oasis_audit_log(
            'ACCOUNT_UNLOCKED',
            'user=' . $target_username . ' unlocked_by=' . $admin_username,
            $admin_username
        );
        return true;
    }
    return false;
}

/**
 * Return all tracked user security records (synced with configured users).
 *
 * @param array $auth_users
 * @return array
 */
function oasis_get_all_user_security(array $auth_users) {
    oasis_sync_known_users($auth_users);
    $pdo = oasis_get_security_db();
    $stmt = $pdo->query('SELECT * FROM user_security ORDER BY is_locked DESC, username ASC');
    $rows = $stmt->fetchAll();
    foreach ($rows as &$row) {
        $row['failed_attempts'] = (int) $row['failed_attempts'];
        $row['is_locked']       = ((int) $row['is_locked'] === 1) || ($row['failed_attempts'] >= OASIS_MAX_LOGIN_ATTEMPTS);
    }
    return $rows;
}
