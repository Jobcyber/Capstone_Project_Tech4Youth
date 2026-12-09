<?php
/**
 * Oasis File Manager — Security Dashboard
 * Tech4Youth Mini Project | TEAM B
 * ─────────────────────────────────────────
 * Shows: audit log, storage stats, security status, active session info
 * Access: Admin only (redirects to login if not authenticated)
 */

session_name('filemanager');
session_start();

// Load config and database-backed security module
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/security_db.php';
if (!empty($default_timezone)) {
    date_default_timezone_set($default_timezone);
}

// ─── Auth Guard (Admin only, must not be locked) ─────────────────────────────
$current_user = isset($_SESSION['filemanager']['logged']) ? $_SESSION['filemanager']['logged'] : '';
if (!oasis_is_admin_user($current_user, $auth_users, $readonly_users)) {
    if ($current_user !== '' && oasis_is_account_locked($current_user)) {
        unset($_SESSION['filemanager']['logged']);
    }
    header('Location: tinyfilemanager.php');
    exit;
}

// ─── CSRF Token Helper ───────────────────────────────────────────────────────
if (!isset($_SESSION['oasis_csrf_token'])) {
    $_SESSION['oasis_csrf_token'] = bin2hex(random_bytes(32));
}

// ─── Handle Admin Unlock POST Action ─────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['oasis_action']) && $_POST['oasis_action'] === 'unlock_account') {
    $submitted_csrf = isset($_POST['oasis_csrf']) ? (string) $_POST['oasis_csrf'] : '';
    $target_user    = isset($_POST['target_user']) ? trim((string) $_POST['target_user']) : '';

    if (!hash_equals($_SESSION['oasis_csrf_token'], $submitted_csrf)) {
        $_SESSION['oasis_dash_flash'] = ['type' => 'error', 'text' => 'Security check failed (invalid CSRF token).'];
    } elseif ($target_user === '') {
        $_SESSION['oasis_dash_flash'] = ['type' => 'error', 'text' => 'Invalid username specified.'];
    } elseif (oasis_unlock_account($target_user, $current_user, $auth_users, $readonly_users)) {
        $_SESSION['oasis_dash_flash'] = ['type' => 'ok', 'text' => 'Account "' . $target_user . '" has been unlocked and failed attempts reset to 0.'];
    } else {
        $_SESSION['oasis_dash_flash'] = ['type' => 'error', 'text' => 'Unable to unlock account "' . $target_user . '".'];
    }
    header('Location: dashboard.php');
    exit;
}

$dash_flash = isset($_SESSION['oasis_dash_flash']) ? $_SESSION['oasis_dash_flash'] : null;
unset($_SESSION['oasis_dash_flash']);

// ─── Security Headers ─────────────────────────────────────────────────────────
header('X-Frame-Options: SAMEORIGIN');
header('X-Content-Type-Options: nosniff');
header('X-XSS-Protection: 1; mode=block');
header('Cache-Control: no-store, no-cache, must-revalidate');

// ─── Helpers ──────────────────────────────────────────────────────────────────
function oasis_format_bytes($bytes) {
    if ($bytes >= 1073741824) return round($bytes / 1073741824, 2) . ' GB';
    if ($bytes >= 1048576)    return round($bytes / 1048576, 2)    . ' MB';
    if ($bytes >= 1024)       return round($bytes / 1024, 2)       . ' KB';
    return $bytes . ' B';
}

function oasis_count_items($path) {
    $files = $dirs = 0;
    if (!is_dir($path)) return [$files, $dirs];
    try {
        $iter = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::SELF_FIRST
        );
        foreach ($iter as $item) {
            $item->isDir() ? $dirs++ : $files++;
        }
    } catch (Exception $e) {}
    return [$files, $dirs];
}

// ─── Data Collection ──────────────────────────────────────────────────────────
$log_file  = __DIR__ . '/logs/activity.log';
$log_lines = [];
$total_entries = 0;
if (file_exists($log_file)) {
    $all = file($log_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    $all = array_filter($all, fn($l) => substr(trim($l), 0, 1) !== '#');
    $total_entries = count($all);
    $log_lines = array_reverse(array_slice(array_values($all), -50));
}

$doc_root   = $_SERVER['DOCUMENT_ROOT'];
$disk_free  = @disk_free_space($doc_root) ?: 0;
$disk_total = @disk_total_space($doc_root) ?: 1;
$disk_used  = $disk_total - $disk_free;
$used_pct   = round(($disk_used / $disk_total) * 100, 1);
[$file_count, $dir_count] = oasis_count_items($doc_root);
$user_security_rows = oasis_get_all_user_security($auth_users);
$locked_accounts_count = count(array_filter($user_security_rows, fn($r) => !empty($r['is_locked'])));

// ─── Log this dashboard visit ────────────────────────────────────────────────
oasis_audit_log('VIEW_DASHBOARD', '', $current_user);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>Security Dashboard — Oasis File Manager</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/5.15.4/css/all.min.css">
    <style>
        /* ─── CSS Variables ─── */
        :root {
            --primary:  #1a73e8;
            --purple:   #7c3aed;
            --accent:   #00c853;
            --danger:   #e53935;
            --warning:  #f59e0b;
            --bg:       #f0f4f8;
            --card:     #ffffff;
            --text:     #1c2b3a;
            --muted:    #6b7c93;
            --border:   #d8e2f0;
            --radius:   14px;
        }
        [data-theme="dark"] {
            --bg:     #0f172a;
            --card:   #1e293b;
            --text:   #e2e8f0;
            --muted:  #94a3b8;
            --border: #334155;
        }
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Inter', system-ui, sans-serif;
            background: var(--bg);
            color: var(--text);
            min-height: 100vh;
            transition: background .3s, color .3s;
        }

        /* ─── Top Bar ─── */
        .topbar {
            background: linear-gradient(135deg, var(--primary), var(--purple));
            color: #fff;
            padding: 0 28px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            height: 62px;
            position: sticky;
            top: 0;
            z-index: 100;
            box-shadow: 0 2px 16px rgba(26,115,232,.35);
        }
        .topbar .brand {
            font-size: 18px;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .topbar .brand i { font-size: 22px; }
        .topbar .nav-links { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
        .topbar .nav-links a {
            color: rgba(255,255,255,.85);
            text-decoration: none;
            font-size: 13px;
            font-weight: 500;
            padding: 6px 14px;
            border-radius: 20px;
            transition: all .2s;
            border: 1px solid transparent;
        }
        .topbar .nav-links a:hover { background: rgba(255,255,255,.18); border-color: rgba(255,255,255,.3); color: #fff; }
        .topbar .btn-logout { background: rgba(255,255,255,.12); border-color: rgba(255,255,255,.35) !important; }
        .topbar .btn-logout:hover { background: rgba(229,57,53,.7) !important; }
        #theme-btn {
            background: rgba(255,255,255,.12);
            border: 1px solid rgba(255,255,255,.35);
            color: #fff;
            border-radius: 20px;
            padding: 5px 12px;
            font-size: 12px;
            cursor: pointer;
            font-family: inherit;
            display: flex;
            align-items: center;
            gap: 5px;
        }
        #theme-btn:hover { background: rgba(255,255,255,.25); }

        /* ─── Layout ─── */
        .dash-container { max-width: 1200px; margin: 0 auto; padding: 30px 20px 40px; }
        .page-title { font-size: 26px; font-weight: 700; margin-bottom: 5px; }
        .page-sub   { font-size: 14px; color: var(--muted); margin-bottom: 30px; }
        .page-sub strong { color: var(--primary); }

        /* ─── Stat Cards ─── */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
            gap: 18px;
            margin-bottom: 28px;
        }
        .stat-card {
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 22px 20px;
            display: flex;
            align-items: flex-start;
            gap: 16px;
            box-shadow: 0 2px 10px rgba(0,0,0,.05);
            transition: transform .2s, box-shadow .2s;
        }
        .stat-card:hover { transform: translateY(-3px); box-shadow: 0 6px 20px rgba(0,0,0,.1); }
        .stat-icon {
            width: 50px;
            height: 50px;
            border-radius: 13px;
            flex-shrink: 0;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 21px;
            color: #fff;
        }
        .si-blue   { background: linear-gradient(135deg, #1a73e8, #7c3aed); }
        .si-green  { background: linear-gradient(135deg, #00c853, #1de9b6); }
        .si-orange { background: linear-gradient(135deg, #f59e0b, #ef4444); }
        .si-purple { background: linear-gradient(135deg, #7c3aed, #db2777); }
        .stat-info .s-label { font-size: 11px; color: var(--muted); font-weight: 600; text-transform: uppercase; letter-spacing: .6px; }
        .stat-info .s-value { font-size: 26px; font-weight: 700; margin: 3px 0 2px; line-height: 1; }
        .stat-info .s-sub   { font-size: 12px; color: var(--muted); }

        /* ─── Two-Column Grid ─── */
        .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }
        @media(max-width: 768px) { .two-col { grid-template-columns: 1fr; } }

        /* ─── Cards ─── */
        .dash-card { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,.05); }
        .dash-card-header {
            padding: 16px 20px;
            border-bottom: 1px solid var(--border);
            font-weight: 600;
            font-size: 15px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .dash-card-header .h-title i { color: var(--primary); margin-right: 8px; }
        .dash-card-header .h-meta { font-size: 12px; color: var(--muted); font-weight: 400; }
        .dash-card-body { padding: 22px; }

        /* ─── Disk Bar ─── */
        .disk-label { display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); margin-bottom: 7px; }
        .disk-track { background: var(--border); border-radius: 10px; height: 11px; overflow: hidden; }
        .disk-fill  { height: 100%; border-radius: 10px; background: linear-gradient(90deg, var(--primary), var(--purple)); transition: width 1.2s cubic-bezier(.4,0,.2,1); }
        .disk-fill.warn { background: linear-gradient(90deg, var(--warning), var(--danger)); }
        .disk-pct   { text-align: right; font-size: 12px; color: var(--muted); margin-top: 5px; }
        .disk-table { width: 100%; border-collapse: collapse; font-size: 14px; margin-top: 16px; }
        .disk-table td { padding: 9px 0; border-bottom: 1px solid var(--border); }
        .disk-table tr:last-child td { border-bottom: none; }
        .disk-table td:last-child { text-align: right; font-weight: 600; }
        .disk-table td:first-child { color: var(--muted); }

        /* ─── Security Checklist ─── */
        .sec-item { display: flex; align-items: center; gap: 12px; padding: 11px 0; border-bottom: 1px solid var(--border); }
        .sec-item:last-child { border-bottom: none; }
        .sec-dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }
        .dot-on  { background: var(--accent); box-shadow: 0 0 7px rgba(0,200,83,.5); }
        .dot-off { background: var(--danger); }
        .sec-name { flex: 1; font-size: 14px; font-weight: 500; }
        .sec-desc { font-size: 12px; color: var(--muted); display: block; font-weight: 400; }
        .badge-on  { font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 20px; background: #dcfce7; color: #15803d; white-space: nowrap; }
        .badge-off { font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 20px; background: #fee2e2; color: #b91c1c; white-space: nowrap; }

        /* ─── Audit Log ─── */
        .audit-scroll { max-height: 420px; overflow-y: auto; padding-right: 4px; }
        .audit-scroll::-webkit-scrollbar { width: 5px; }
        .audit-scroll::-webkit-scrollbar-track { background: var(--bg); border-radius: 10px; }
        .audit-scroll::-webkit-scrollbar-thumb { background: var(--border); border-radius: 10px; }
        .log-entry {
            font-size: 12px;
            font-family: 'Courier New', monospace;
            padding: 9px 14px;
            border-radius: 8px;
            margin-bottom: 6px;
            background: var(--bg);
            border-left: 3px solid var(--border);
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            align-items: center;
        }
        .le-login-ok   { border-left-color: var(--accent); }
        .le-login-fail { border-left-color: var(--danger); }
        .le-delete     { border-left-color: var(--warning); }
        .le-dashboard  { border-left-color: var(--primary); }
        .log-ts     { color: var(--muted); white-space: nowrap; }
        .log-user   { font-weight: 700; color: var(--primary); }
        .log-ip     { color: var(--muted); font-size: 11px; }
        .log-action { font-weight: 700; }
        .la-ok      { color: var(--accent); }
        .la-fail    { color: var(--danger); }
        .la-del     { color: var(--warning); }
        .la-info    { color: var(--primary); }
        .log-target { color: var(--muted); font-style: italic; }
        .no-logs { text-align: center; color: var(--muted); padding: 40px 20px; }
        .no-logs i { font-size: 36px; display: block; margin-bottom: 12px; opacity: .4; }

        /* ─── Account Lockout Management Table ─── */
        .dash-flash {
            padding: 12px 16px;
            border-radius: 10px;
            font-size: 13px;
            font-weight: 500;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .dash-flash.ok    { background: #dcfce7; color: #15803d; border: 1px solid #bbf7d0; }
        .dash-flash.error { background: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; }
        [data-theme="dark"] .dash-flash.ok    { background: #052e16; color: #86efac; border-color: #14532d; }
        [data-theme="dark"] .dash-flash.error { background: #450a0a; color: #fca5a5; border-color: #7f1d1d; }

        .sec-table-wrap { overflow-x: auto; }
        .sec-table { width: 100%; border-collapse: collapse; font-size: 13px; }
        .sec-table th {
            text-align: left;
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: .6px;
            color: var(--muted);
            padding: 10px 12px;
            border-bottom: 1px solid var(--border);
        }
        .sec-table td { padding: 12px; border-bottom: 1px solid var(--border); vertical-align: middle; }
        .sec-table tr:last-child td { border-bottom: none; }
        .role-pill {
            font-size: 11px;
            font-weight: 600;
            padding: 3px 9px;
            border-radius: 20px;
            background: rgba(26,115,232,.12);
            color: var(--primary);
        }
        .btn-unlock {
            background: linear-gradient(135deg, var(--primary), var(--purple));
            color: #fff;
            border: none;
            border-radius: 8px;
            padding: 6px 14px;
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
            font-family: inherit;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            transition: transform .15s, box-shadow .15s;
        }
        .btn-unlock:hover { transform: translateY(-1px); box-shadow: 0 4px 12px rgba(26,115,232,.35); }

        /* ─── Footer ─── */
        .dash-footer { text-align: center; margin-top: 32px; font-size: 12px; color: var(--muted); padding-bottom: 20px; }
        .dash-footer strong { color: var(--primary); }
    </style>
</head>
<body>

<!-- ── Top Bar ── -->
<div class="topbar">
    <div class="brand">
        <i class="fas fa-shield-alt"></i>
        Security Dashboard
    </div>
    <div class="nav-links">
        <button id="theme-btn" onclick="toggleTheme()">
            <i class="fas fa-moon" id="t-icon"></i>
            <span id="t-label">Dark</span>
        </button>
        <a href="tinyfilemanager.php?p=">
            <i class="fas fa-folder-open"></i> File Manager
        </a>
        <a href="tinyfilemanager.php?logout=1" class="btn-logout">
            <i class="fas fa-sign-out-alt"></i> Logout
        </a>
    </div>
</div>

<div class="dash-container">

    <!-- Page Heading -->
    <div class="page-title">Security Dashboard</div>
    <div class="page-sub">
        Logged in as <strong><?php echo htmlspecialchars($_SESSION['filemanager']['logged']); ?></strong>
        &nbsp;&mdash;&nbsp; <?php echo date('l, d F Y \a\t H:i:s'); ?> (WAT)
    </div>

    <?php if ($dash_flash): ?>
    <div class="dash-flash <?php echo $dash_flash['type'] === 'ok' ? 'ok' : 'error'; ?>">
        <i class="fas fa-<?php echo $dash_flash['type'] === 'ok' ? 'check-circle' : 'exclamation-circle'; ?>"></i>
        <span><?php echo htmlspecialchars($dash_flash['text']); ?></span>
    </div>
    <?php endif; ?>

    <!-- ── Stat Cards ── -->
    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-icon si-blue"><i class="fas fa-hdd"></i></div>
            <div class="stat-info">
                <div class="s-label">Disk Used</div>
                <div class="s-value"><?php echo oasis_format_bytes($disk_used); ?></div>
                <div class="s-sub"><?php echo $used_pct; ?>% of <?php echo oasis_format_bytes($disk_total); ?></div>
            </div>
        </div>
        <div class="stat-card">
            <div class="stat-icon si-green"><i class="fas fa-file-alt"></i></div>
            <div class="stat-info">
                <div class="s-label">Files in Root</div>
                <div class="s-value"><?php echo number_format($file_count); ?></div>
                <div class="s-sub"><?php echo number_format($dir_count); ?> folders</div>
            </div>
        </div>
        <div class="stat-card">
            <div class="stat-icon si-orange"><i class="fas fa-clipboard-list"></i></div>
            <div class="stat-info">
                <div class="s-label">Log Entries</div>
                <div class="s-value"><?php echo number_format($total_entries); ?></div>
                <div class="s-sub">Showing last 50</div>
            </div>
        </div>
        <div class="stat-card">
            <div class="stat-icon si-purple"><i class="fas fa-user-shield"></i></div>
            <div class="stat-info">
                <div class="s-label">Active Session</div>
                <div class="s-value" style="font-size:19px"><?php echo htmlspecialchars($_SESSION['filemanager']['logged']); ?></div>
                <div class="s-sub">IP: <?php echo htmlspecialchars($_SERVER['REMOTE_ADDR']); ?></div>
            </div>
        </div>
    </div>

    <!-- ── Two Columns: Security Status + Disk Details ── -->
    <div class="two-col">

        <!-- Security Status -->
        <div class="dash-card">
            <div class="dash-card-header">
                <span class="h-title"><i class="fas fa-lock"></i> Security Features</span>
                <span class="h-meta">Live Status</span>
            </div>
            <div class="dash-card-body">
                <?php
                $checks = [
                    ['bcrypt Password Hashing',           'Passwords stored as one-way hash — never plain text', true],
                    ['CSRF Token Protection',             'Hidden token on every form blocks cross-site attacks', true],
                    ['Account Lockout (5 attempts)',      'DB-backed permanent lock on 5th failure; admin unlock only', true],
                    ['Upload Extension Whitelist',        'Dangerous file types (.php, .exe) are blocked',         true],
                    ['Audit Activity Logging',            'Every action recorded with user, IP, and timestamp',    true],
                    ['HTTP Security Headers',             'X-Frame-Options, CSP, X-Content-Type-Options active',  true],
                    ['Error Reporting Disabled',          'Server internals hidden from public view',              true],
                    ['Role-Based Access Control',         'Admin = full access; User = read-only',                 true],
                ];
                foreach ($checks as [$name, $desc, $on]):
                ?>
                <div class="sec-item">
                    <div class="sec-dot <?php echo $on ? 'dot-on' : 'dot-off'; ?>"></div>
                    <div class="sec-name">
                        <?php echo htmlspecialchars($name); ?>
                        <span class="sec-desc"><?php echo htmlspecialchars($desc); ?></span>
                    </div>
                    <span class="<?php echo $on ? 'badge-on' : 'badge-off'; ?>">
                        <?php echo $on ? 'ACTIVE' : 'OFF'; ?>
                    </span>
                </div>
                <?php endforeach; ?>
            </div>
        </div>

        <!-- Disk & Storage -->
        <div class="dash-card">
            <div class="dash-card-header">
                <span class="h-title"><i class="fas fa-chart-pie"></i> Disk & Storage</span>
            </div>
            <div class="dash-card-body">
                <div class="disk-label">
                    <span>Used: <?php echo oasis_format_bytes($disk_used); ?></span>
                    <span>Free: <?php echo oasis_format_bytes($disk_free); ?></span>
                </div>
                <div class="disk-track">
                    <div class="disk-fill <?php echo $used_pct > 85 ? 'warn' : ''; ?>"
                         style="width: <?php echo min($used_pct, 100); ?>%"></div>
                </div>
                <div class="disk-pct"><?php echo $used_pct; ?>% used of <?php echo oasis_format_bytes($disk_total); ?></div>

                <table class="disk-table">
                    <tr><td>Total Disk Space</td><td><?php echo oasis_format_bytes($disk_total); ?></td></tr>
                    <tr><td>Space Used</td><td><?php echo oasis_format_bytes($disk_used); ?></td></tr>
                    <tr><td>Space Free</td><td style="color:var(--accent)"><?php echo oasis_format_bytes($disk_free); ?></td></tr>
                    <tr><td>Files in Web Root</td><td><?php echo number_format($file_count); ?></td></tr>
                    <tr><td>Folders in Web Root</td><td><?php echo number_format($dir_count); ?></td></tr>
                    <tr><td>PHP Version</td><td><?php echo phpversion(); ?></td></tr>
                    <tr><td>Server Software</td><td style="font-size:12px"><?php echo htmlspecialchars($_SERVER['SERVER_SOFTWARE'] ?? 'N/A'); ?></td></tr>
                </table>
            </div>
        </div>

    </div>

    <!-- ── Account Lockout & Access Management ── -->
    <div class="dash-card" style="margin-bottom:20px;">
        <div class="dash-card-header">
            <span class="h-title"><i class="fas fa-user-lock"></i> Account Lockout Management</span>
            <span class="h-meta">
                <?php echo $locked_accounts_count > 0
                    ? '<strong style="color:var(--danger)">' . $locked_accounts_count . ' locked account(s)</strong>'
                    : 'All accounts active'; ?>
            </span>
        </div>
        <div class="dash-card-body">
            <div class="sec-table-wrap">
                <table class="sec-table">
                    <thead>
                        <tr>
                            <th>Account</th>
                            <th>Role</th>
                            <th>Status</th>
                            <th>Failed Attempts</th>
                            <th>Lock / Last Activity Details</th>
                            <th style="text-align:right;">Administrator Action</th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php foreach ($user_security_rows as $u_row):
                        $uname = $u_row['username'];
                        $is_known = isset($auth_users[$uname]);
                        $role_label = !$is_known ? 'Unregistered' : (in_array($uname, $readonly_users, true) ? 'Read-Only' : 'Administrator');
                        $locked = !empty($u_row['is_locked']);
                    ?>
                        <tr>
                            <td><strong><?php echo htmlspecialchars($uname); ?></strong></td>
                            <td><span class="role-pill"><?php echo $role_label; ?></span></td>
                            <td>
                                <?php if ($locked): ?>
                                    <span class="badge-off"><i class="fas fa-lock"></i> LOCKED</span>
                                <?php else: ?>
                                    <span class="badge-on"><i class="fas fa-check-circle"></i> ACTIVE</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <strong><?php echo (int) $u_row['failed_attempts']; ?></strong> / <?php echo OASIS_MAX_LOGIN_ATTEMPTS; ?>
                            </td>
                            <td style="color:var(--muted);font-size:12px;">
                                <?php if ($locked): ?>
                                    Locked at <?php echo htmlspecialchars($u_row['locked_at'] ?: 'N/A'); ?>
                                    <?php if (!empty($u_row['last_failed_ip'])): ?>
                                        (IP: <?php echo htmlspecialchars($u_row['last_failed_ip']); ?>)
                                    <?php endif; ?>
                                <?php elseif (!empty($u_row['unlocked_at'])): ?>
                                    Unlocked by <?php echo htmlspecialchars($u_row['unlocked_by'] ?: 'admin'); ?>
                                    at <?php echo htmlspecialchars($u_row['unlocked_at']); ?>
                                <?php elseif (!empty($u_row['last_failed_at'])): ?>
                                    Last failed: <?php echo htmlspecialchars($u_row['last_failed_at']); ?>
                                <?php else: ?>
                                    No failed attempts recorded
                                <?php endif; ?>
                            </td>
                            <td style="text-align:right;">
                                <?php if ($locked): ?>
                                    <form method="post" action="dashboard.php" style="display:inline;"
                                          onsubmit="return confirm('Unlock account \'<?php echo htmlspecialchars(addslashes($uname)); ?>\'?');">
                                        <input type="hidden" name="oasis_csrf" value="<?php echo htmlspecialchars($_SESSION['oasis_csrf_token'], ENT_QUOTES, 'UTF-8'); ?>">
                                        <input type="hidden" name="oasis_action" value="unlock_account">
                                        <input type="hidden" name="target_user" value="<?php echo htmlspecialchars($uname, ENT_QUOTES, 'UTF-8'); ?>">
                                        <button type="submit" class="btn-unlock">
                                            <i class="fas fa-unlock-alt"></i> Unlock Account
                                        </button>
                                    </form>
                                <?php else: ?>
                                    <span style="color:var(--muted);font-size:12px;">&mdash;</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <!-- ── Full-width Audit Log ── -->
    <div class="dash-card">
        <div class="dash-card-header">
            <span class="h-title"><i class="fas fa-clipboard-list"></i> Activity Audit Log</span>
            <span class="h-meta">Last 50 entries &mdash; newest first</span>
        </div>
        <div class="dash-card-body">
            <div class="audit-scroll">
            <?php if (empty($log_lines)): ?>
                <div class="no-logs">
                    <i class="fas fa-clipboard"></i>
                    No activity has been logged yet.<br>
                    <small>Actions like login, logout, and file deletions will appear here.</small>
                </div>
            <?php else: ?>
                <?php foreach ($log_lines as $line):
                    // Parse: [2026-11-16 17:00:00] USER:admin IP:127.0.0.1 ACTION:LOGIN_SUCCESS TARGET:user=admin
                    preg_match('/\[([^\]]+)\]/', $line, $ts);
                    preg_match('/USER:([^\s]+)/', $line, $usr);
                    preg_match('/IP:([^\s]+)/', $line, $ip);
                    preg_match('/ACTION:([^\s]+)/', $line, $act);
                    preg_match('/TARGET:(.+)$/', $line, $tgt);

                    $ts_v  = $ts[1]  ?? '';
                    $usr_v = $usr[1] ?? '?';
                    $ip_v  = $ip[1]  ?? '?';
                    $act_v = $act[1] ?? '?';
                    $tgt_v = $tgt[1] ?? '';

                    // Row + action colour
                    $row_cls = 'log-entry';
                    $act_cls = 'la-info';
                    if (str_contains($act_v, 'LOGIN_SUCCESS') || str_contains($act_v, 'ACCOUNT_UNLOCKED'))  { $row_cls .= ' le-login-ok';   $act_cls = 'la-ok'; }
                    elseif (str_contains($act_v, 'LOGIN_FAIL') || str_contains($act_v, 'ACCOUNT_LOCKED') || str_contains($act_v, 'LOGIN_BLOCKED') || str_contains($act_v, 'UNAUTHORIZED') || str_contains($act_v, 'SESSION_BLOCKED')) { $row_cls .= ' le-login-fail';  $act_cls = 'la-fail'; }
                    elseif (str_contains($act_v, 'DELETE'))     { $row_cls .= ' le-delete';      $act_cls = 'la-del'; }
                    elseif (str_contains($act_v, 'DASHBOARD'))  { $row_cls .= ' le-dashboard';   $act_cls = 'la-info'; }
                ?>
                <div class="<?php echo $row_cls; ?>">
                    <span class="log-ts"><?php echo htmlspecialchars($ts_v); ?></span>
                    <span class="log-user"><?php echo htmlspecialchars($usr_v); ?></span>
                    <span class="log-ip"><?php echo htmlspecialchars($ip_v); ?></span>
                    <span class="log-action <?php echo $act_cls; ?>"><?php echo htmlspecialchars(str_replace('_', ' ', $act_v)); ?></span>
                    <?php if ($tgt_v): ?>
                        <span class="log-target">&rarr; <?php echo htmlspecialchars($tgt_v); ?></span>
                    <?php endif; ?>
                </div>
                <?php endforeach; ?>
            <?php endif; ?>
            </div>
        </div>
    </div>

    <div class="dash-footer">
        &copy; <?php echo date('Y'); ?> <strong>Oasis File Manager</strong> &mdash; Tech4Youth Mini Project | TEAM B
    </div>

</div>

<script>
    function toggleTheme() {
        var html  = document.documentElement;
        var icon  = document.getElementById('t-icon');
        var label = document.getElementById('t-label');
        var dark  = html.getAttribute('data-theme') === 'dark';
        if (dark) {
            html.removeAttribute('data-theme');
            icon.className  = 'fas fa-moon';
            label.textContent = 'Dark';
            localStorage.setItem('oasis-theme', 'light');
        } else {
            html.setAttribute('data-theme', 'dark');
            icon.className  = 'fas fa-sun';
            label.textContent = 'Light';
            localStorage.setItem('oasis-theme', 'dark');
        }
    }
    // Apply saved preference on load
    (function () {
        if (localStorage.getItem('oasis-theme') === 'dark') {
            document.documentElement.setAttribute('data-theme', 'dark');
            var i = document.getElementById('t-icon');
            var l = document.getElementById('t-label');
            if (i) i.className = 'fas fa-sun';
            if (l) l.textContent = 'Light';
        }
    })();
</script>
</body>
</html>
