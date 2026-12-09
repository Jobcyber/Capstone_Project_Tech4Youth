<?php
//Default Configuration
$CONFIG = '{"lang":"en","error_reporting":false,"show_hidden":false,"hide_Cols":false,"calc_folder":false,"theme":"light"}';

// ============================================================
// OASIS FILE MANAGER — SECURITY MODULE
// Tech4Youth Mini Project | TEAM B
// ============================================================

// --- SECURITY HEADERS ---
// Send protective HTTP headers before any output
header('X-Frame-Options: SAMEORIGIN');              // Prevent clickjacking
header('X-Content-Type-Options: nosniff');          // Prevent MIME sniffing
header('X-XSS-Protection: 1; mode=block');          // Legacy XSS filter
header('Referrer-Policy: strict-origin-when-cross-origin');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; img-src 'self' data: https:;");

// --- CSRF HELPER FUNCTIONS ---
/**
 * Generate a CSRF token and store it in the session.
 * Call this once per session to get a consistent token.
 */
function oasis_csrf_token() {
    if (!isset($_SESSION['oasis_csrf_token'])) {
        $_SESSION['oasis_csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['oasis_csrf_token'];
}

/**
 * Verify that the submitted CSRF token matches the session token.
 * Returns true if valid, false otherwise.
 */
function oasis_csrf_verify() {
    $submitted = isset($_POST['oasis_csrf']) ? $_POST['oasis_csrf'] : '';
    $stored    = isset($_SESSION['oasis_csrf_token']) ? $_SESSION['oasis_csrf_token'] : '';
    return hash_equals($stored, $submitted);
}

/**
 * Output a hidden CSRF input field for use in forms.
 */
function oasis_csrf_field() {
    echo '<input type="hidden" name="oasis_csrf" value="' . htmlspecialchars(oasis_csrf_token(), ENT_QUOTES, 'UTF-8') . '">';
}

// --- SECURITY & AUDIT DATABASE MODULE ---
require_once __DIR__ . '/security_db.php';

/**
 * H3K | Tiny File Manager V2.4.6
 * CCP Programmers | ccpprogrammers@gmail.com
 * https://tinyfilemanager.github.io
 */

//TFM version
define('VERSION', '2.4.6');

//Application Title
define('APP_TITLE', 'Oasis File Manager');

// --- EDIT BELOW CONFIGURATION CAREFULLY ---

// Auth with login/password
// set true/false to enable/disable it
// Is independent from IP white- and blacklisting
$use_auth = true;

// Login user name and password
// Users: array('Username' => 'Password', 'Username2' => 'Password2', ...)
// Generate secure password hash - https://tinyfilemanager.github.io/docs/pwd.html
$auth_users = array(
    'admin' => '$2y$10$/K.hjNr84lLNDt8fTXjoI.DBp6PpeyoJ.mGwrrLuCZfAwfSAGqhOW', //admin@123
    'user' => '$2y$10$Fg6Dz8oH9fPoZ2jJan5tZuv6Z4Kp7avtQ9bDfrdRntXtPeiMAZyGO' //12345
);

// Readonly users
// e.g. array('users', 'guest', ...)
$readonly_users = array(
    'user'
);

// Enable highlight.js (https://highlightjs.org/) on view's page
$use_highlightjs = true;

// highlight.js style
// for dark theme use 'ir-black'
$highlightjs_style = 'vs';

// Enable ace.js (https://ace.c9.io/) on view's page
$edit_files = true;

// Default timezone for date() and time()
// Doc - http://php.net/manual/en/timezones.php
$default_timezone = 'Etc/UTC'; // UTC

// Root path for file manager
// use absolute path of directory i.e: '/var/www/folder' or $_SERVER['DOCUMENT_ROOT'].'/folder'
$root_path = $_SERVER['DOCUMENT_ROOT'];

// Root url for links in file manager.Relative to $http_host. Variants: '', 'path/to/subfolder'
// Will not working if $root_path will be outside of server document root
$root_url = '';

// Server hostname. Can set manually if wrong
$http_host = $_SERVER['HTTP_HOST'];

// user specific directories
// array('Username' => 'Directory path', 'Username2' => 'Directory path', ...)
$directories_users = array();

// input encoding for iconv
$iconv_input_encoding = 'UTF-8';

// date() format for file modification date
// Doc - https://www.php.net/manual/en/function.date.php
$datetime_format = 'd.m.y H:i';

// Allowed file extensions for create and rename files
// e.g. 'txt,html,css,js'
$allowed_file_extensions = '';

// Allowed file extensions for upload files
// e.g. 'gif,png,jpg,html,txt'
$allowed_upload_extensions = '';

// Favicon path. This can be either a full url to an .PNG image, or a path based on the document root.
// full path, e.g http://example.com/favicon.png
// local path, e.g images/icons/favicon.png
$favicon_path = '';

// Files and folders to excluded from listing
// e.g. array('myfile.html', 'personal-folder', '*.php', ...)
$exclude_items = array();

// Online office Docs Viewer
// Availabe rules are 'google', 'microsoft' or false
// google => View documents using Google Docs Viewer
// microsoft => View documents using Microsoft Web Apps Viewer
// false => disable online doc viewer
$online_viewer = 'google';

// Sticky Nav bar
// true => enable sticky header
// false => disable sticky header
$sticky_navbar = true;

// Maximum file upload size
// Increase the following values in php.ini to work properly
// memory_limit, upload_max_filesize, post_max_size
$max_upload_size_bytes = 5000;

// Possible rules are 'OFF', 'AND' or 'OR'
// OFF => Don't check connection IP, defaults to OFF
// AND => Connection must be on the whitelist, and not on the blacklist
// OR => Connection must be on the whitelist, or not on the blacklist
$ip_ruleset = 'OFF';

// Should users be notified of their block?
$ip_silent = true;

// IP-addresses, both ipv4 and ipv6
$ip_whitelist = array(
    '127.0.0.1',    // local ipv4
    '::1'           // local ipv6
);

// IP-addresses, both ipv4 and ipv6
$ip_blacklist = array(
    '0.0.0.0',      // non-routable meta ipv4
    '::'            // non-routable meta ipv6
);

// if User has the customized config file, try to use it to override the default config above
$config_file = __DIR__.'/config.php';
if (is_readable($config_file)) {
    @include($config_file);
}

// --- EDIT BELOW CAREFULLY OR DO NOT EDIT AT ALL ---

// max upload file size
define('MAX_UPLOAD_SIZE', $max_upload_size_bytes);

// private key and session name to store to the session
if ( !defined( 'FM_SESSION_ID')) {
    define('FM_SESSION_ID', 'filemanager');
}

// Configuration
$cfg = new FM_Config();

// Default language
$lang = isset($cfg->data['lang']) ? $cfg->data['lang'] : 'en';

// Show or hide files and folders that starts with a dot
$show_hidden_files = isset($cfg->data['show_hidden']) ? $cfg->data['show_hidden'] : true;

// PHP error reporting - false = Turns off Errors, true = Turns on Errors
$report_errors = isset($cfg->data['error_reporting']) ? $cfg->data['error_reporting'] : true;

// Hide Permissions and Owner cols in file-listing
$hide_Cols = isset($cfg->data['hide_Cols']) ? $cfg->data['hide_Cols'] : true;

// Show directory size: true or speedup output: false
$calc_folder = isset($cfg->data['calc_folder']) ? $cfg->data['calc_folder'] : true;

// Theme
$theme = isset($cfg->data['theme']) ? $cfg->data['theme'] : 'light';

define('FM_THEME', $theme);

//available languages
$lang_list = array(
    'en' => 'English'
);

if ($report_errors == true) {
    @ini_set('error_reporting', E_ALL);
    @ini_set('display_errors', 1);
} else {
    @ini_set('error_reporting', E_ALL);
    @ini_set('display_errors', 0);
}

// if fm included
if (defined('FM_EMBED')) {
    $use_auth = false;
    $sticky_navbar = false;
} else {
    @set_time_limit(600);

    date_default_timezone_set($default_timezone);

    ini_set('default_charset', 'UTF-8');
    if (version_compare(PHP_VERSION, '5.6.0', '<') && function_exists('mb_internal_encoding')) {
        mb_internal_encoding('UTF-8');
    }
    if (function_exists('mb_regex_encoding')) {
        mb_regex_encoding('UTF-8');
    }

    session_cache_limiter('');
    session_name(FM_SESSION_ID );
    function session_error_handling_function($code, $msg, $file, $line) {
        // Permission denied for default session, try to create a new one
        if ($code == 2) {
            session_abort();
            session_id(session_create_id());
            @session_start();
        }
    }
    set_error_handler('session_error_handling_function');
    session_start();
    restore_error_handler();
}

if (empty($auth_users)) {
    $use_auth = false;
}

$is_https = isset($_SERVER['HTTPS']) && ($_SERVER['HTTPS'] == 'on' || $_SERVER['HTTPS'] == 1)
    || isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] == 'https';

// update $root_url based on user specific directories
if (isset($_SESSION[FM_SESSION_ID]['logged']) && !empty($directories_users[$_SESSION[FM_SESSION_ID]['logged']])) {
    $wd = fm_clean_path(dirname($_SERVER['PHP_SELF']));
    $root_url =  $root_url.$wd.DIRECTORY_SEPARATOR.$directories_users[$_SESSION[FM_SESSION_ID]['logged']];
}
// clean $root_url
$root_url = fm_clean_path($root_url);

// abs path for site
defined('FM_ROOT_URL') || define('FM_ROOT_URL', ($is_https ? 'https' : 'http') . '://' . $http_host . (!empty($root_url) ? '/' . $root_url : ''));
defined('FM_SELF_URL') || define('FM_SELF_URL', ($is_https ? 'https' : 'http') . '://' . $http_host . $_SERVER['PHP_SELF']);

// logout
if (isset($_GET['logout'])) {
    if (isset($_SESSION[FM_SESSION_ID]['logged'])) {
        oasis_audit_log('LOGOUT', 'user=' . $_SESSION[FM_SESSION_ID]['logged']);
    }
    unset($_SESSION[FM_SESSION_ID]['logged']);
    fm_redirect(FM_SELF_URL);
}

// Validate connection IP
if($ip_ruleset != 'OFF'){
    $clientIp = $_SERVER['REMOTE_ADDR'];

    $proceed = false;

    $whitelisted = in_array($clientIp, $ip_whitelist);
    $blacklisted = in_array($clientIp, $ip_blacklist);

    if($ip_ruleset == 'AND'){
        if($whitelisted == true && $blacklisted == false){
            $proceed = true;
        }
    } else
    if($ip_ruleset == 'OR'){
         if($whitelisted == true || $blacklisted == false){
            $proceed = true;
        }
    }

    if($proceed == false){
        trigger_error('User connection denied from: ' . $clientIp, E_USER_WARNING);

        if($ip_silent == false){
            fm_set_msg(lng('Access denied. IP restriction applicable'), 'error');
            fm_show_header_login();
            fm_show_message();
        }

        exit();
    }
}

// Auth
if ($use_auth) {
    oasis_sync_known_users($auth_users);

    // Enforce DB lockout even for an existing session
    if (isset($_SESSION[FM_SESSION_ID]['logged']) && oasis_is_account_locked($_SESSION[FM_SESSION_ID]['logged'])) {
        $locked_usr = $_SESSION[FM_SESSION_ID]['logged'];
        oasis_audit_log('SESSION_BLOCKED_LOCKED', 'user=' . $locked_usr, $locked_usr);
        unset($_SESSION[FM_SESSION_ID]['logged']);
        $_SESSION['oasis_locked_notice'] = $locked_usr;
        fm_set_msg('Your account "' . htmlspecialchars($locked_usr, ENT_QUOTES, 'UTF-8') . '" is locked.', 'error');
        fm_redirect(FM_SELF_URL);
    }

    if (isset($_SESSION[FM_SESSION_ID]['logged'], $auth_users[$_SESSION[FM_SESSION_ID]['logged']])) {
        // Already logged in and unlocked
    } elseif (isset($_POST['fm_usr'], $_POST['fm_pwd'])) {
        // --- LOGIN ATTEMPT ---
        sleep(1); // Rate-limit: adds a 1-second delay to slow brute-force

        $submitted_user = isset($_POST['fm_usr']) ? trim($_POST['fm_usr']) : '';
        $submitted_pass = isset($_POST['fm_pwd']) ? $_POST['fm_pwd'] : '';

        // Backend enforcement: check database lockout BEFORE accepting even valid passwords
        if ($submitted_user !== '' && oasis_is_account_locked($submitted_user)) {
            oasis_record_locked_login_attempt($submitted_user);
            unset($_SESSION[FM_SESSION_ID]['logged']);
            $_SESSION['oasis_locked_notice'] = $submitted_user;
            fm_set_msg(
                'Account "' . htmlspecialchars($submitted_user, ENT_QUOTES, 'UTF-8') . '" is permanently locked after 5 failed login attempt.',
                'error'
            );
            fm_redirect(FM_SELF_URL);
        } elseif (function_exists('password_verify')) {
            if ($submitted_user !== '' && isset($auth_users[$submitted_user]) && password_verify($submitted_pass, $auth_users[$submitted_user])) {
                // Double-check lock state immediately before granting session
                if (oasis_is_account_locked($submitted_user)) {
                    oasis_record_locked_login_attempt($submitted_user);
                    unset($_SESSION[FM_SESSION_ID]['logged']);
                    $_SESSION['oasis_locked_notice'] = $submitted_user;
                    fm_set_msg(
                        'Account "' . htmlspecialchars($submitted_user, ENT_QUOTES, 'UTF-8') . '" is locked.',
                        'error'
                    );
                    fm_redirect(FM_SELF_URL);
                }

                // Login successful
                if (function_exists('session_regenerate_id')) {
                    @session_regenerate_id(true);
                }
                $_SESSION[FM_SESSION_ID]['logged'] = $submitted_user;
                oasis_reset_login_attempts($submitted_user);
                unset($_SESSION['oasis_locked_notice']);
                oasis_audit_log('LOGIN_SUCCESS', 'user=' . $submitted_user, $submitted_user);
                fm_set_msg(lng('You are logged in'));
                fm_redirect(FM_SELF_URL . '?p=');
            } else {
                // Login failed — persist attempt in SQLite DB and lock on 5th failure
                unset($_SESSION[FM_SESSION_ID]['logged']);
                $fail_status = oasis_record_failed_login($submitted_user);
                if (!empty($fail_status['is_locked'])) {
                    $_SESSION['oasis_locked_notice'] = $submitted_user;
                    fm_set_msg(
                        'Account "' . htmlspecialchars($submitted_user ?: 'unknown', ENT_QUOTES, 'UTF-8') . '"BLOCKED.',
                        'error'
                    );
                } else {
                    unset($_SESSION['oasis_locked_notice']);
                    $attempts_left = max(0, OASIS_MAX_LOGIN_ATTEMPTS - (int) $fail_status['failed_attempts']);
                    fm_set_msg(
                        lng('Login failed. Invalid username or password') . ' (' . $attempts_left . ' attempt(s) remaining)',
                        'error'
                    );
                }
                fm_redirect(FM_SELF_URL);
            }
        } else {
            fm_set_msg(lng('password_hash not supported, Upgrade PHP version'), 'error');
        }
    } else {
        // --- SHOW LOGIN FORM ---
        unset($_SESSION[FM_SESSION_ID]['logged']);
        $locked_notice_user = isset($_SESSION['oasis_locked_notice']) ? $_SESSION['oasis_locked_notice'] : '';
        if ($locked_notice_user !== '' && !oasis_is_account_locked($locked_notice_user)) {
            unset($_SESSION['oasis_locked_notice']);
            $locked_notice_user = '';
        }
        fm_show_header_login();
        ?>

        <div class="login-wrap">
            <div class="login-card">

                <!-- Brand / Logo -->
                <div class="login-brand">
                    <div class="shield-icon">
                        <i class="fas fa-shield-alt"></i>
                    </div>
                    <h1><?php echo APP_TITLE; ?></h1>
                    <p>Secure File Manager &mdash; Tech4Youth</p>
                </div>

                <hr class="oasis-divider">

                <!-- Login Form -->
                <form action="" method="post" autocomplete="off">
                    <?php /* CSRF Token — protects against Cross-Site Request Forgery */ ?>
                    <?php oasis_csrf_field(); ?>

                    <?php /* Show any flash messages (errors, lockout notices) */ ?>
                    <?php fm_show_message(); ?>

                    <?php if ($locked_notice_user !== ''): ?>
                    <div class="oasis-alert lockout">
                        <i class="fas fa-lock"></i>
                        <span>Account <strong><?php echo htmlspecialchars($locked_notice_user, ENT_QUOTES, 'UTF-8'); ?></strong> is locked.</span>
                    </div>
                    <?php endif; ?>

                    <!-- Username -->
                    <label class="form-label" for="fm_usr">
                        <i class="fas fa-user" style="margin-right:5px;color:var(--oasis-primary)"></i>
                        <?php echo lng('Username'); ?>
                    </label>
                    <div class="input-group-oasis">
                        <i class="fas fa-user"></i>
                        <input type="text" id="fm_usr" name="fm_usr"
                               placeholder="Enter your username"
                               required autofocus>
                    </div>

                    <!-- Password -->
                    <label class="form-label" for="fm_pwd">
                        <i class="fas fa-lock" style="margin-right:5px;color:var(--oasis-primary)"></i>
                        <?php echo lng('Password'); ?>
                    </label>
                    <div class="input-group-oasis">
                        <i class="fas fa-lock"></i>
                        <input type="password" id="fm_pwd" name="fm_pwd"
                               placeholder="Enter your password"
                               required>
                        <i class="fas fa-eye pwd-toggle" id="fm_pwd-eye"
                           onclick="togglePassword('fm_pwd')" title="Show/hide password"></i>
                    </div>

                    <!-- Submit Button -->
                    <button type="submit" class="btn-oasis-login">
                        <i class="fas fa-sign-in-alt"></i>
                        <?php echo lng('Login'); ?>
                    </button>
                </form>

                <!-- Security Badges -->
                <div class="security-badges">
                    <span class="sec-badge"><i class="fas fa-check-circle"></i> bcrypt Encrypted</span>
                    <span class="sec-badge"><i class="fas fa-check-circle"></i> CSRF Protected</span>
                    <span class="sec-badge"><i class="fas fa-check-circle"></i> 5-Attempt Lockout</span>
                </div>
            </div>

            <!-- Footer -->
            <div class="login-footer">
                &copy; <?php echo date('Y'); ?> <strong>Oasis File Manager</strong> &mdash; Tech4Youth | TEAM B
            </div>
        </div>

        <?php
        fm_show_footer_login();
        exit;
    }
}

// update root path
if ($use_auth && isset($_SESSION[FM_SESSION_ID]['logged'])) {
    $root_path = isset($directories_users[$_SESSION[FM_SESSION_ID]['logged']]) ? $directories_users[$_SESSION[FM_SESSION_ID]['logged']] : $root_path;
}

// clean and check $root_path
$root_path = rtrim($root_path, '\\/');
$root_path = str_replace('\\', '/', $root_path);
if (!@is_dir($root_path)) {
    echo "<h1>".lng('Root path')." \"{$root_path}\" ".lng('not found!')." </h1>";
    exit;
}

defined('FM_SHOW_HIDDEN') || define('FM_SHOW_HIDDEN', $show_hidden_files);
defined('FM_ROOT_PATH') || define('FM_ROOT_PATH', $root_path);
defined('FM_LANG') || define('FM_LANG', $lang);
defined('FM_FILE_EXTENSION') || define('FM_FILE_EXTENSION', $allowed_file_extensions);
defined('FM_UPLOAD_EXTENSION') || define('FM_UPLOAD_EXTENSION', $allowed_upload_extensions);
defined('FM_EXCLUDE_ITEMS') || define('FM_EXCLUDE_ITEMS', (version_compare(PHP_VERSION, '7.0.0', '<') ? serialize($exclude_items) : $exclude_items));
defined('FM_DOC_VIEWER') || define('FM_DOC_VIEWER', $online_viewer);
define('FM_READONLY', $use_auth && !empty($readonly_users) && isset($_SESSION[FM_SESSION_ID]['logged']) && in_array($_SESSION[FM_SESSION_ID]['logged'], $readonly_users));
define('FM_IS_WIN', DIRECTORY_SEPARATOR == '\\');

// always use ?p=
if (!isset($_GET['p']) && empty($_FILES)) {
    fm_redirect(FM_SELF_URL . '?p=');
}

// get path
$p = isset($_GET['p']) ? $_GET['p'] : (isset($_POST['p']) ? $_POST['p'] : '');

// clean path
$p = fm_clean_path($p);

// for ajax request - save
$input = file_get_contents('php://input');
$_POST = (strpos($input, 'ajax') != FALSE && strpos($input, 'save') != FALSE) ? json_decode($input, true) : $_POST;

// instead globals vars
define('FM_PATH', $p);
define('FM_USE_AUTH', $use_auth);
define('FM_EDIT_FILE', $edit_files);
defined('FM_ICONV_INPUT_ENC') || define('FM_ICONV_INPUT_ENC', $iconv_input_encoding);
defined('FM_USE_HIGHLIGHTJS') || define('FM_USE_HIGHLIGHTJS', $use_highlightjs);
defined('FM_HIGHLIGHTJS_STYLE') || define('FM_HIGHLIGHTJS_STYLE', $highlightjs_style);
defined('FM_DATETIME_FORMAT') || define('FM_DATETIME_FORMAT', $datetime_format);

unset($p, $use_auth, $iconv_input_encoding, $use_highlightjs, $highlightjs_style);

/*************************** ACTIONS ***************************/

// AJAX Request
if (isset($_POST['ajax']) && !FM_READONLY) {

    // save
    if (isset($_POST['type']) && $_POST['type'] == "save") {
        // get current path
        $path = FM_ROOT_PATH;
        if (FM_PATH != '') {
            $path .= '/' . FM_PATH;
        }
        // check path
        if (!is_dir($path)) {
            fm_redirect(FM_SELF_URL . '?p=');
        }
        $file = $_GET['edit'];
        $file = fm_clean_path($file);
        $file = str_replace('/', '', $file);
        if ($file == '' || !is_file($path . '/' . $file)) {
            fm_set_msg(lng('File not found'), 'error');
            fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
        }
        header('X-XSS-Protection:0');
        $file_path = $path . '/' . $file;

        $writedata = $_POST['content'];
        $fd = fopen($file_path, "w");
        $write_results = @fwrite($fd, $writedata);
        fclose($fd);
        if ($write_results === false){
            header("HTTP/1.1 500 Internal Server Error");
            die("Could Not Write File! - Check Permissions / Ownership");
        }
        oasis_audit_log('EDIT_FILE', (FM_PATH !== '' ? FM_PATH . '/' : '') . $file);
        die(true);
    }

    //search : get list of files from the current folder
    if(isset($_POST['type']) && $_POST['type']=="search") {
        $dir = FM_ROOT_PATH;
        $response = scan(fm_clean_path($_POST['path']), $_POST['content']);
        echo json_encode($response);
        exit();
    }

    // backup files
    if (isset($_POST['type']) && $_POST['type'] == "backup" && !empty($_POST['file'])) {
        $fileName = $_POST['file'];
        $fullPath = FM_ROOT_PATH . '/';
        if (!empty($_POST['path'])) {
            $relativeDirPath = fm_clean_path($_POST['path']);
            $fullPath .= "{$relativeDirPath}/";
        }
        $date = date("dMy-His");
        $newFileName = "{$fileName}-{$date}.bak";
        $fullyQualifiedFileName = $fullPath . $fileName;
        try {
            if (!file_exists($fullyQualifiedFileName)) {
                throw new Exception("File {$fileName} not found");
            }
            if (copy($fullyQualifiedFileName, $fullPath . $newFileName)) {
                oasis_audit_log('BACKUP_FILE', $newFileName);
                echo "Backup {$newFileName} created";
            } else {
                throw new Exception("Could not copy file {$fileName}");
            }
        } catch (Exception $e) {
            echo $e->getMessage();
        }
    }

    // Save Config
    if (isset($_POST['type']) && $_POST['type'] == "settings") {
        global $cfg, $lang, $report_errors, $show_hidden_files, $lang_list, $hide_Cols, $calc_folder, $theme;
        $newLng = $_POST['js-language'];
        fm_get_translations([]);
        if (!array_key_exists($newLng, $lang_list)) {
            $newLng = 'en';
        }

        $erp = isset($_POST['js-error-report']) && $_POST['js-error-report'] == "true" ? true : false;
        $shf = isset($_POST['js-show-hidden']) && $_POST['js-show-hidden'] == "true" ? true : false;
        $hco = isset($_POST['js-hide-cols']) && $_POST['js-hide-cols'] == "true" ? true : false;
        $caf = isset($_POST['js-calc-folder']) && $_POST['js-calc-folder'] == "true" ? true : false;
        $te3 = $_POST['js-theme-3'];

        if ($cfg->data['lang'] != $newLng) {
            $cfg->data['lang'] = $newLng;
            $lang = $newLng;
        }
        if ($cfg->data['error_reporting'] != $erp) {
            $cfg->data['error_reporting'] = $erp;
            $report_errors = $erp;
        }
        if ($cfg->data['show_hidden'] != $shf) {
            $cfg->data['show_hidden'] = $shf;
            $show_hidden_files = $shf;
        }
        if ($cfg->data['show_hidden'] != $shf) {
            $cfg->data['show_hidden'] = $shf;
            $show_hidden_files = $shf;
        }
        if ($cfg->data['hide_Cols'] != $hco) {
            $cfg->data['hide_Cols'] = $hco;
            $hide_Cols = $hco;
        }
        if ($cfg->data['calc_folder'] != $caf) {
            $cfg->data['calc_folder'] = $caf;
            $calc_folder = $caf;
        }
        if ($cfg->data['theme'] != $te3) {
            $cfg->data['theme'] = $te3;
            $theme = $te3;
        }
        $cfg->save();
        echo true;
    }

    // new password hash
    if (isset($_POST['type']) && $_POST['type'] == "pwdhash") {
        $res = isset($_POST['inputPassword2']) && !empty($_POST['inputPassword2']) ? password_hash($_POST['inputPassword2'], PASSWORD_DEFAULT) : '';
        echo $res;
    }

    //upload using url
    if(isset($_POST['type']) && $_POST['type'] == "upload" && !empty($_REQUEST["uploadurl"])) {
        $path = FM_ROOT_PATH;
        if (FM_PATH != '') {
            $path .= '/' . FM_PATH;
        }

         function event_callback ($message) {
            global $callback;
            echo json_encode($message);
        }

        function get_file_path () {
            global $path, $fileinfo, $temp_file;
            return $path."/".basename($fileinfo->name);
        }

        $url = !empty($_REQUEST["uploadurl"]) && preg_match("|^http(s)?://.+$|", stripslashes($_REQUEST["uploadurl"])) ? stripslashes($_REQUEST["uploadurl"]) : null;

        //prevent 127.* domain and known ports
        $domain = parse_url($url, PHP_URL_HOST);
        $port = parse_url($url, PHP_URL_PORT);
        $knownPorts = [22, 23, 25, 3306];

        if (preg_match("/^localhost$|^127(?:\.[0-9]+){0,2}\.[0-9]+$|^(?:0*\:)*?:?0*1$/i", $domain) || in_array($port, $knownPorts)) {
            $err = array("message" => "URL is not allowed");
            event_callback(array("fail" => $err));
            exit();
        }

        $use_curl = false;
        $temp_file = tempnam(sys_get_temp_dir(), "upload-");
        $fileinfo = new stdClass();
        $fileinfo->name = trim(basename($url), ".\x00..\x20");

        $allowed = (FM_UPLOAD_EXTENSION) ? explode(',', FM_UPLOAD_EXTENSION) : false;
        $ext = strtolower(pathinfo($fileinfo->name, PATHINFO_EXTENSION));
        $isFileAllowed = ($allowed) ? in_array($ext, $allowed) : true;

        $err = false;

        if(!$isFileAllowed) {
            $err = array("message" => "File extension is not allowed");
            event_callback(array("fail" => $err));
            exit();
        }

        if (!$url) {
            $success = false;
        } else if ($use_curl) {
            @$fp = fopen($temp_file, "w");
            @$ch = curl_init($url);
            curl_setopt($ch, CURLOPT_NOPROGRESS, false );
            curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
            curl_setopt($ch, CURLOPT_FILE, $fp);
            @$success = curl_exec($ch);
            $curl_info = curl_getinfo($ch);
            if (!$success) {
                $err = array("message" => curl_error($ch));
            }
            @curl_close($ch);
            fclose($fp);
            $fileinfo->size = $curl_info["size_download"];
            $fileinfo->type = $curl_info["content_type"];
        } else {
            $ctx = stream_context_create();
            @$success = copy($url, $temp_file, $ctx);
            if (!$success) {
                $err = error_get_last();
            }
        }

        if ($success) {
            $success = rename($temp_file, get_file_path());
        }

        if ($success) {
            oasis_audit_log('UPLOAD_URL', $fileinfo->name);
            event_callback(array("done" => $fileinfo));
        } else {
            unlink($temp_file);
            if (!$err) {
                $err = array("message" => "Invalid url parameter");
            }
            event_callback(array("fail" => $err));
        }
    }

    exit();
}

// Delete file / folder
if (isset($_GET['del']) && !FM_READONLY) {
    $del = str_replace( '/', '', fm_clean_path( $_GET['del'] ) );
    if ($del != '' && $del != '..' && $del != '.') {
        $path = FM_ROOT_PATH;
        if (FM_PATH != '') {
            $path .= '/' . FM_PATH;
        }
        $is_dir = is_dir($path . '/' . $del);
        if (fm_rdelete($path . '/' . $del)) {
            $msg = $is_dir ? lng('Folder').' <b>%s</b> '.lng('Deleted') : lng('File').' <b>%s</b> '.lng('Deleted');
            fm_set_msg(sprintf($msg, fm_enc($del)));
            oasis_audit_log($is_dir ? 'DELETE_FOLDER' : 'DELETE_FILE', $del); // 🔐 Audit log
        } else {
            $msg = $is_dir ? lng('Folder').' <b>%s</b> '.lng('not deleted') : lng('File').' <b>%s</b> '.lng('not deleted');
            fm_set_msg(sprintf($msg, fm_enc($del)), 'error');
        }
    } else {
        fm_set_msg(lng('Invalid file or folder name'), 'error');
    }
    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

// Create folder
if (isset($_GET['new']) && isset($_GET['type']) && !FM_READONLY) {
    $type = $_GET['type'];
    $new = str_replace( '/', '', fm_clean_path( strip_tags( $_GET['new'] ) ) );
    if (fm_isvalid_filename($new) && $new != '' && $new != '..' && $new != '.') {
        $path = FM_ROOT_PATH;
        if (FM_PATH != '') {
            $path .= '/' . FM_PATH;
        }
        if ($_GET['type'] == "file") {
            if (!file_exists($path . '/' . $new)) {
                if(fm_is_valid_ext($new)) {
                    @fopen($path . '/' . $new, 'w') or die('Cannot open file:  ' . $new);
                    fm_set_msg(sprintf(lng('File').' <b>%s</b> '.lng('Created'), fm_enc($new)));
                    oasis_audit_log('CREATE_FILE', $new);
                } else {
                    fm_set_msg(lng('File extension is not allowed'), 'error');
                }
            } else {
                fm_set_msg(sprintf(lng('File').' <b>%s</b> '.lng('already exists'), fm_enc($new)), 'alert');
            }
        } else {
            if (fm_mkdir($path . '/' . $new, false) === true) {
                fm_set_msg(sprintf(lng('Folder').' <b>%s</b> '.lng('Created'), $new));
                oasis_audit_log('CREATE_FOLDER', $new);
            } elseif (fm_mkdir($path . '/' . $new, false) === $path . '/' . $new) {
                fm_set_msg(sprintf(lng('Folder').' <b>%s</b> '.lng('already exists'), fm_enc($new)), 'alert');
            } else {
                fm_set_msg(sprintf(lng('Folder').' <b>%s</b> '.lng('not created'), fm_enc($new)), 'error');
            }
        }
    } else {
        fm_set_msg(lng('Invalid characters in file or folder name'), 'error');
    }
    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

// Copy folder / file
if (isset($_GET['copy'], $_GET['finish']) && !FM_READONLY) {
    // from
    $copy = $_GET['copy'];
    $copy = fm_clean_path($copy);
    // empty path
    if ($copy == '') {
        fm_set_msg(lng('Source path not defined'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }
    // abs path from
    $from = FM_ROOT_PATH . '/' . $copy;
    // abs path to
    $dest = FM_ROOT_PATH;
    if (FM_PATH != '') {
        $dest .= '/' . FM_PATH;
    }
    $dest .= '/' . basename($from);
    // move?
    $move = isset($_GET['move']);
    // copy/move/duplicate
    if ($from != $dest) {
        $msg_from = trim(FM_PATH . '/' . basename($from), '/');
        if ($move) { // Move and to != from so just perform move
            $rename = fm_rename($from, $dest);
            if ($rename) {
                fm_set_msg(sprintf(lng('Moved from').' <b>%s</b> '.lng('to').' <b>%s</b>', fm_enc($copy), fm_enc($msg_from)));
                oasis_audit_log('MOVE_ITEM', $copy . ' -> ' . $msg_from);
            } elseif ($rename === null) {
                fm_set_msg(lng('File or folder with this path already exists'), 'alert');
            } else {
                fm_set_msg(sprintf(lng('Error while moving from').' <b>%s</b> '.lng('to').' <b>%s</b>', fm_enc($copy), fm_enc($msg_from)), 'error');
            }
        } else { // Not move and to != from so copy with original name
            if (fm_rcopy($from, $dest)) {
                fm_set_msg(sprintf(lng('Copied from').' <b>%s</b> '.lng('to').' <b>%s</b>', fm_enc($copy), fm_enc($msg_from)));
                oasis_audit_log('COPY_ITEM', $copy . ' -> ' . $msg_from);
            } else {
                fm_set_msg(sprintf(lng('Error while copying from').' <b>%s</b> '.lng('to').' <b>%s</b>', fm_enc($copy), fm_enc($msg_from)), 'error');
            }
        }
    } else {
       if (!$move){ //Not move and to = from so duplicate
            $msg_from = trim(FM_PATH . '/' . basename($from), '/');
            $fn_parts = pathinfo($from);
            $extension_suffix = '';
            if(!is_dir($from)){
               $extension_suffix = '.'.$fn_parts['extension'];
            }
            //Create new name for duplicate
            $fn_duplicate = $fn_parts['dirname'].'/'.$fn_parts['filename'].'-'.date('YmdHis').$extension_suffix;
            $loop_count = 0;
            $max_loop = 1000;
            // Check if a file with the duplicate name already exists, if so, make new name (edge case...)
            while(file_exists($fn_duplicate) & $loop_count < $max_loop){
               $fn_parts = pathinfo($fn_duplicate);
               $fn_duplicate = $fn_parts['dirname'].'/'.$fn_parts['filename'].'-copy'.$extension_suffix;
               $loop_count++;
            }
            if (fm_rcopy($from, $fn_duplicate, False)) {
                fm_set_msg(sprintf('Copyied from <b>%s</b> to <b>%s</b>', fm_enc($copy), fm_enc($fn_duplicate)));
            } else {
                fm_set_msg(sprintf('Error while copying from <b>%s</b> to <b>%s</b>', fm_enc($copy), fm_enc($fn_duplicate)), 'error');
            }
       }
       else{
           fm_set_msg(lng('Paths must be not equal'), 'alert');
       }
    }
    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

// Mass copy files/ folders
if (isset($_POST['file'], $_POST['copy_to'], $_POST['finish']) && !FM_READONLY) {
    // from
    $path = FM_ROOT_PATH;
    if (FM_PATH != '') {
        $path .= '/' . FM_PATH;
    }
    // to
    $copy_to_path = FM_ROOT_PATH;
    $copy_to = fm_clean_path($_POST['copy_to']);
    if ($copy_to != '') {
        $copy_to_path .= '/' . $copy_to;
    }
    if ($path == $copy_to_path) {
        fm_set_msg(lng('Paths must be not equal'), 'alert');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }
    if (!is_dir($copy_to_path)) {
        if (!fm_mkdir($copy_to_path, true)) {
            fm_set_msg('Unable to create destination folder', 'error');
            fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
        }
    }
    // move?
    $move = isset($_POST['move']);
    // copy/move
    $errors = 0;
    $files = $_POST['file'];
    if (is_array($files) && count($files)) {
        foreach ($files as $f) {
            if ($f != '') {
                // abs path from
                $from = $path . '/' . $f;
                // abs path to
                $dest = $copy_to_path . '/' . $f;
                // do
                if ($move) {
                    $rename = fm_rename($from, $dest);
                    if ($rename === false) {
                        $errors++;
                    }
                } else {
                    if (!fm_rcopy($from, $dest)) {
                        $errors++;
                    }
                }
            }
        }
        if ($errors == 0) {
            $msg = $move ? 'Selected files and folders moved' : 'Selected files and folders copied';
            fm_set_msg($msg);
            oasis_audit_log($move ? 'MOVE_MULTI' : 'COPY_MULTI', count($files) . ' item(s) -> ' . ($copy_to ?: '/'));
        } else {
            $msg = $move ? 'Error while moving items' : 'Error while copying items';
            fm_set_msg($msg, 'error');
        }
    } else {
        fm_set_msg(lng('Nothing selected'), 'alert');
    }
    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

// Rename
if (isset($_GET['ren'], $_GET['to']) && !FM_READONLY) {
    // old name
    $old = $_GET['ren'];
    $old = fm_clean_path($old);
    $old = str_replace('/', '', $old);
    // new name
    $new = $_GET['to'];
    $new = fm_clean_path(strip_tags($new));
    $new = str_replace('/', '', $new);
    // path
    $path = FM_ROOT_PATH;
    if (FM_PATH != '') {
        $path .= '/' . FM_PATH;
    }
    // rename
    if (fm_isvalid_filename($new) && $old != '' && $new != '') {
        if (fm_rename($path . '/' . $old, $path . '/' . $new)) {
            fm_set_msg(sprintf(lng('Renamed from').' <b>%s</b> '. lng('to').' <b>%s</b>', fm_enc($old), fm_enc($new)));
            oasis_audit_log('RENAME_ITEM', $old . ' -> ' . $new);
        } else {
            fm_set_msg(sprintf(lng('Error while renaming from').' <b>%s</b> '. lng('to').' <b>%s</b>', fm_enc($old), fm_enc($new)), 'error');
        }
    } else {
        fm_set_msg(lng('Invalid characters in file name'), 'error');
    }
    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

// Download
if (isset($_GET['dl'])) {
    $dl = $_GET['dl'];
    $dl = fm_clean_path($dl);
    $dl = str_replace('/', '', $dl);
    $path = FM_ROOT_PATH;
    if (FM_PATH != '') {
        $path .= '/' . FM_PATH;
    }
    if ($dl != '' && is_file($path . '/' . $dl)) {
        oasis_audit_log('DOWNLOAD_FILE', (FM_PATH !== '' ? FM_PATH . '/' : '') . $dl);
        fm_download_file($path . '/' . $dl, $dl, 1024);
        exit;
    } else {
        fm_set_msg(lng('File not found'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }
}

// Upload
if (!empty($_FILES) && !FM_READONLY) {
    $override_file_name = false;
    $f = $_FILES;
    $path = FM_ROOT_PATH;
    $ds = DIRECTORY_SEPARATOR;
    if (FM_PATH != '') {
        $path .= '/' . FM_PATH;
    }

    $errors = 0;
    $uploads = 0;
    $allowed = (FM_UPLOAD_EXTENSION) ? explode(',', FM_UPLOAD_EXTENSION) : false;
    $response = array (
        'status' => 'error',
        'info'   => 'Oops! Try again'
    );

    $filename = $f['file']['name'];
    $tmp_name = $f['file']['tmp_name'];
    $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
    $isFileAllowed = ($allowed) ? in_array($ext, $allowed) : true;

    if(!fm_isvalid_filename($filename) && !fm_isvalid_filename($_REQUEST['fullpath'])) {
        $response = array (
            'status'    => 'error',
            'info'      => "Invalid File name!",
        );
        echo json_encode($response); exit();
    }

    $targetPath = $path . $ds;
    if ( is_writable($targetPath) ) {
        $fullPath = $path . '/' . str_replace("./","_",$_REQUEST['fullpath']);
        $folder = substr($fullPath, 0, strrpos($fullPath, "/"));

        if(file_exists ($fullPath) && !$override_file_name) {
            $ext_1 = $ext ? '.'.$ext : '';
            $fullPath = str_replace($ext_1, '', $fullPath) .'_'. date('ymdHis'). $ext_1;
        }

        if (!is_dir($folder)) {
            $old = umask(0);
            mkdir($folder, 0777, true);
            umask($old);
        }

        if (empty($f['file']['error']) && !empty($tmp_name) && $tmp_name != 'none' && $isFileAllowed) {
            if (move_uploaded_file($tmp_name, $fullPath)) {
                // Be sure that the file has been uploaded
                if ( file_exists($fullPath) ) {
                    oasis_audit_log('UPLOAD_FILE', ltrim(str_replace(FM_ROOT_PATH, '', $fullPath), '/'));
                    $response = array (
                        'status'    => 'success',
                        'info' => "file upload successful"
                    );
                } else {
                    $response = array (
                        'status' => 'error',
                        'info'   => 'Couldn\'t upload the requested file.'
                    );
                }
            } else {
                $response = array (
                    'status'    => 'error',
                    'info'      => "Error while uploading files. Uploaded files $uploads",
                );
            }
        }
    } else {
        $response = array (
            'status' => 'error',
            'info'   => 'The specified folder for upload isn\'t writeable.'
        );
    }
    // Return the response
    echo json_encode($response);
    exit();
}

// Mass deleting
if (isset($_POST['group'], $_POST['delete']) && !FM_READONLY) {
    $path = FM_ROOT_PATH;
    if (FM_PATH != '') {
        $path .= '/' . FM_PATH;
    }

    $errors = 0;
    $files = $_POST['file'];
    if (is_array($files) && count($files)) {
        foreach ($files as $f) {
            if ($f != '') {
                $new_path = $path . '/' . $f;
                if (!fm_rdelete($new_path)) {
                    $errors++;
                }
            }
        }
        if ($errors == 0) {
            fm_set_msg(lng('Selected files and folder deleted'));
            oasis_audit_log('DELETE_MULTI', implode(', ', array_slice($files, 0, 5)) . (count($files) > 5 ? ' (+more)' : ''));
        } else {
            fm_set_msg(lng('Error while deleting items'), 'error');
        }
    } else {
        fm_set_msg(lng('Nothing selected'), 'alert');
    }

    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

// Pack files
if (isset($_POST['group']) && (isset($_POST['zip']) || isset($_POST['tar'])) && !FM_READONLY) {
    $path = FM_ROOT_PATH;
    $ext = 'zip';
    if (FM_PATH != '') {
        $path .= '/' . FM_PATH;
    }

    //set pack type
    $ext = isset($_POST['tar']) ? 'tar' : 'zip';


    if (($ext == "zip" && !class_exists('ZipArchive')) || ($ext == "tar" && !class_exists('PharData'))) {
        fm_set_msg(lng('Operations with archives are not available'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }

    $files = $_POST['file'];
    if (!empty($files)) {
        chdir($path);

        if (count($files) == 1) {
            $one_file = reset($files);
            $one_file = basename($one_file);
            $zipname = $one_file . '_' . date('ymd_His') . '.'.$ext;
        } else {
            $zipname = 'archive_' . date('ymd_His') . '.'.$ext;
        }

        if($ext == 'zip') {
            $zipper = new FM_Zipper();
            $res = $zipper->create($zipname, $files);
        } elseif ($ext == 'tar') {
            $tar = new FM_Zipper_Tar();
            $res = $tar->create($zipname, $files);
        }

        if ($res) {
            fm_set_msg(sprintf(lng('Archive').' <b>%s</b> '.lng('Created'), fm_enc($zipname)));
            oasis_audit_log('ARCHIVE_CREATE', $zipname);
        } else {
            fm_set_msg(lng('Archive not created'), 'error');
        }
    } else {
        fm_set_msg(lng('Nothing selected'), 'alert');
    }

    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

// Unpack
if (isset($_GET['unzip']) && !FM_READONLY) {
    $unzip = $_GET['unzip'];
    $unzip = fm_clean_path($unzip);
    $unzip = str_replace('/', '', $unzip);
    $isValid = false;

    $path = FM_ROOT_PATH;
    if (FM_PATH != '') {
        $path .= '/' . FM_PATH;
    }

    if ($unzip != '' && is_file($path . '/' . $unzip)) {
        $zip_path = $path . '/' . $unzip;
        $ext = pathinfo($zip_path, PATHINFO_EXTENSION);
        $isValid = true;
    } else {
        fm_set_msg(lng('File not found'), 'error');
    }


    if (($ext == "zip" && !class_exists('ZipArchive')) || ($ext == "tar" && !class_exists('PharData'))) {
        fm_set_msg(lng('Operations with archives are not available'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }

    if ($isValid) {
        //to folder
        $tofolder = '';
        if (isset($_GET['tofolder'])) {
            $tofolder = pathinfo($zip_path, PATHINFO_FILENAME);
            if (fm_mkdir($path . '/' . $tofolder, true)) {
                $path .= '/' . $tofolder;
            }
        }

        if($ext == "zip") {
            $zipper = new FM_Zipper();
            $res = $zipper->unzip($zip_path, $path);
        } elseif ($ext == "tar") {
            try {
                $gzipper = new PharData($zip_path);
                if (@$gzipper->extractTo($path,null, true)) {
                    $res = true;
                } else {
                    $res = false;
                }
            } catch (Exception $e) {
                //TODO:: need to handle the error
                $res = true;
            }
        }

        if ($res) {
            fm_set_msg(lng('Archive unpacked'));
            oasis_audit_log('ARCHIVE_UNPACK', $unzip);
        } else {
            fm_set_msg(lng('Archive not unpacked'), 'error');
        }

    } else {
        fm_set_msg(lng('File not found'), 'error');
    }
    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

// Change Perms (not for Windows)
if (isset($_POST['chmod']) && !FM_READONLY && !FM_IS_WIN) {
    $path = FM_ROOT_PATH;
    if (FM_PATH != '') {
        $path .= '/' . FM_PATH;
    }

    $file = $_POST['chmod'];
    $file = fm_clean_path($file);
    $file = str_replace('/', '', $file);
    if ($file == '' || (!is_file($path . '/' . $file) && !is_dir($path . '/' . $file))) {
        fm_set_msg(lng('File not found'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }

    $mode = 0;
    if (!empty($_POST['ur'])) {
        $mode |= 0400;
    }
    if (!empty($_POST['uw'])) {
        $mode |= 0200;
    }
    if (!empty($_POST['ux'])) {
        $mode |= 0100;
    }
    if (!empty($_POST['gr'])) {
        $mode |= 0040;
    }
    if (!empty($_POST['gw'])) {
        $mode |= 0020;
    }
    if (!empty($_POST['gx'])) {
        $mode |= 0010;
    }
    if (!empty($_POST['or'])) {
        $mode |= 0004;
    }
    if (!empty($_POST['ow'])) {
        $mode |= 0002;
    }
    if (!empty($_POST['ox'])) {
        $mode |= 0001;
    }

    if (@chmod($path . '/' . $file, $mode)) {
        fm_set_msg(lng('Permissions changed'));
    } else {
        fm_set_msg(lng('Permissions not changed'), 'error');
    }

    fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
}

/*************************** /ACTIONS ***************************/

// get current path
$path = FM_ROOT_PATH;
if (FM_PATH != '') {
    $path .= '/' . FM_PATH;
}

// check path
if (!is_dir($path)) {
    fm_redirect(FM_SELF_URL . '?p=');
}

// get parent folder
$parent = fm_get_parent_path(FM_PATH);

$objects = is_readable($path) ? scandir($path) : array();
$folders = array();
$files = array();
$current_path = array_slice(explode("/",$path), -1)[0];
if (is_array($objects) && fm_is_exclude_items($current_path)) {
    foreach ($objects as $file) {
        if ($file == '.' || $file == '..') {
            continue;
        }
        if (!FM_SHOW_HIDDEN && substr($file, 0, 1) === '.') {
            continue;
        }
        $new_path = $path . '/' . $file;
        if (@is_file($new_path) && fm_is_exclude_items($file)) {
            $files[] = $file;
        } elseif (@is_dir($new_path) && $file != '.' && $file != '..' && fm_is_exclude_items($file)) {
            $folders[] = $file;
        }
    }
}

if (!empty($files)) {
    natcasesort($files);
}
if (!empty($folders)) {
    natcasesort($folders);
}

// upload form
if (isset($_GET['upload']) && !FM_READONLY) {
    fm_show_header(); // HEADER
    fm_show_nav_path(FM_PATH); // current path
    //get the allowed file extensions
    function getUploadExt() {
        $extArr = explode(',', FM_UPLOAD_EXTENSION);
        if(FM_UPLOAD_EXTENSION && $extArr) {
            array_walk($extArr, function(&$x) {$x = ".$x";});
            return implode(',', $extArr);
        }
        return '';
    }
    ?>

    <link href="https://cdnjs.cloudflare.com/ajax/libs/dropzone/5.5.1/min/dropzone.min.css" rel="stylesheet">
    <div class="path">

        <div class="card mb-2 fm-upload-wrapper <?php echo fm_get_theme(); ?>">
            <div class="card-header">
                <ul class="nav nav-tabs card-header-tabs">
                    <li class="nav-item">
                        <a class="nav-link active" href="#fileUploader" data-target="#fileUploader"><i class="fa fa-arrow-circle-o-up"></i> <?php echo lng('UploadingFiles') ?></a>
                    </li>
                    <li class="nav-item">
                        <a class="nav-link" href="#urlUploader" class="js-url-upload" data-target="#urlUploader"><i class="fa fa-link"></i> Upload from URL</a>
                    </li>
                </ul>
            </div>
            <div class="card-body">
                <p class="card-text">
                    <a href="?p=<?php echo FM_PATH ?>" class="float-right"><i class="fa fa-chevron-circle-left go-back"></i> <?php echo lng('Back')?></a>
                    <?php echo lng('DestinationFolder') ?>: <?php echo fm_enc(fm_convert_win(FM_PATH)) ?>
                </p>

                <form action="<?php echo htmlspecialchars(FM_SELF_URL) . '?p=' . fm_enc(FM_PATH) ?>" class="dropzone card-tabs-container" id="fileUploader" enctype="multipart/form-data">
                    <input type="hidden" name="p" value="<?php echo fm_enc(FM_PATH) ?>">
                    <input type="hidden" name="fullpath" id="fullpath" value="<?php echo fm_enc(FM_PATH) ?>">
                    <div class="fallback">
                        <input name="file" type="file" multiple/>
                    </div>
                </form>

                <div class="upload-url-wrapper card-tabs-container hidden" id="urlUploader">
                    <form id="js-form-url-upload" class="form-inline" onsubmit="return upload_from_url(this);" method="POST" action="">
                        <input type="hidden" name="type" value="upload" aria-label="hidden" aria-hidden="true">
                        <input type="url" placeholder="URL" name="uploadurl" required class="form-control" style="width: 80%">
                        <button type="submit" class="btn btn-primary ml-3"><?php echo lng('Upload') ?></button>
                        <div class="lds-facebook"><div></div><div></div><div></div></div>
                    </form>
                    <div id="js-url-upload__list" class="col-9 mt-3"></div>
                </div>
            </div>
        </div>
    </div>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/dropzone/5.5.1/min/dropzone.min.js"></script>
    <script>
        Dropzone.options.fileUploader = {
            timeout: 120000,
            maxFilesize: <?php echo MAX_UPLOAD_SIZE; ?>,
            acceptedFiles : "<?php echo getUploadExt() ?>",
            init: function () {
                this.on("sending", function (file, xhr, formData) {
                    let _path = (file.fullPath) ? file.fullPath : file.name;
                    document.getElementById("fullpath").value = _path;
                    xhr.ontimeout = (function() {
                        toast('Error: Server Timeout');
                    });
                }).on("success", function (res) {
                    let _response = JSON.parse(res.xhr.response);
                    if(_response.status == "error") {
                        toast(_response.info);
                    }
                }).on("error", function(file, response) {
                    toast(response);
                });
            }
        }
    </script>
    <?php
    fm_show_footer();
    exit;
}

// copy form POST
if (isset($_POST['copy']) && !FM_READONLY) {
    $copy_files = isset($_POST['file']) ? $_POST['file'] : null;
    if (!is_array($copy_files) || empty($copy_files)) {
        fm_set_msg(lng('Nothing selected'), 'alert');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }

    fm_show_header(); // HEADER
    fm_show_nav_path(FM_PATH); // current path
    ?>
    <div class="path">
        <div class="card <?php echo fm_get_theme(); ?>">
            <div class="card-header">
                <h6><?php echo lng('Copying') ?></h6>
            </div>
            <div class="card-body">
                <form action="" method="post">
                    <input type="hidden" name="p" value="<?php echo fm_enc(FM_PATH) ?>">
                    <input type="hidden" name="finish" value="1">
                    <?php
                    foreach ($copy_files as $cf) {
                        echo '<input type="hidden" name="file[]" value="' . fm_enc($cf) . '">' . PHP_EOL;
                    }
                    ?>
                    <p class="break-word"><?php echo lng('Files') ?>: <b><?php echo implode('</b>, <b>', $copy_files) ?></b></p>
                    <p class="break-word"><?php echo lng('SourceFolder') ?>: <?php echo fm_enc(fm_convert_win(FM_ROOT_PATH . '/' . FM_PATH)) ?><br>
                        <label for="inp_copy_to"><?php echo lng('DestinationFolder') ?>:</label>
                        <?php echo FM_ROOT_PATH ?>/<input type="text" name="copy_to" id="inp_copy_to" value="<?php echo fm_enc(FM_PATH) ?>">
                    </p>
                    <p class="custom-checkbox custom-control"><input type="checkbox" name="move" value="1" id="js-move-files" class="custom-control-input"><label for="js-move-files" class="custom-control-label" style="vertical-align: sub"> <?php echo lng('Move') ?></label></p>
                    <p>
                        <button type="submit" class="btn btn-success"><i class="fa fa-check-circle"></i> <?php echo lng('Copy') ?></button> &nbsp;
                        <b><a href="?p=<?php echo urlencode(FM_PATH) ?>" class="btn btn-outline-primary"><i class="fa fa-times-circle"></i> <?php echo lng('Cancel') ?></a></b>
                    </p>
                </form>
            </div>
        </div>
    </div>
    <?php
    fm_show_footer();
    exit;
}

// copy form
if (isset($_GET['copy']) && !isset($_GET['finish']) && !FM_READONLY) {
    $copy = $_GET['copy'];
    $copy = fm_clean_path($copy);
    if ($copy == '' || !file_exists(FM_ROOT_PATH . '/' . $copy)) {
        fm_set_msg(lng('File not found'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }

    fm_show_header(); // HEADER
    fm_show_nav_path(FM_PATH); // current path
    ?>
    <div class="path">
        <p><b>Copying</b></p>
        <p class="break-word">
            Source path: <?php echo fm_enc(fm_convert_win(FM_ROOT_PATH . '/' . $copy)) ?><br>
            Destination folder: <?php echo fm_enc(fm_convert_win(FM_ROOT_PATH . '/' . FM_PATH)) ?>
        </p>
        <p>
            <b><a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;copy=<?php echo urlencode($copy) ?>&amp;finish=1"><i class="fa fa-check-circle"></i> Copy</a></b> &nbsp;
            <b><a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;copy=<?php echo urlencode($copy) ?>&amp;finish=1&amp;move=1"><i class="fa fa-check-circle"></i> Move</a></b> &nbsp;
            <b><a href="?p=<?php echo urlencode(FM_PATH) ?>"><i class="fa fa-times-circle"></i> Cancel</a></b>
        </p>
        <p><i><?php echo lng('Select folder') ?></i></p>
        <ul class="folders break-word">
            <?php
            if ($parent !== false) {
                ?>
                <li><a href="?p=<?php echo urlencode($parent) ?>&amp;copy=<?php echo urlencode($copy) ?>"><i class="fa fa-chevron-circle-left"></i> ..</a></li>
                <?php
            }
            foreach ($folders as $f) {
                ?>
                <li>
                    <a href="?p=<?php echo urlencode(trim(FM_PATH . '/' . $f, '/')) ?>&amp;copy=<?php echo urlencode($copy) ?>"><i class="fa fa-folder-o"></i> <?php echo fm_convert_win($f) ?></a></li>
                <?php
            }
            ?>
        </ul>
    </div>
    <?php
    fm_show_footer();
    exit;
}

if (isset($_GET['settings']) && !FM_READONLY) {
    fm_show_header(); // HEADER
    fm_show_nav_path(FM_PATH); // current path
    global $cfg, $lang, $lang_list;
    ?>

    <div class="col-md-8 offset-md-2 pt-3">
        <div class="card mb-2 <?php echo fm_get_theme(); ?>">
            <h6 class="card-header">
                <i class="fa fa-cog"></i>  <?php echo lng('Settings') ?>
                <a href="?p=<?php echo FM_PATH ?>" class="float-right"><i class="fa fa-window-close"></i> <?php echo lng('Cancel')?></a>
            </h6>
            <div class="card-body">
                <form id="js-settings-form" action="" method="post" data-type="ajax" onsubmit="return save_settings(this)">
                    <input type="hidden" name="type" value="settings" aria-label="hidden" aria-hidden="true">
                    <div class="form-group row">
                        <label for="js-language" class="col-sm-3 col-form-label"><?php echo lng('Language') ?></label>
                        <div class="col-sm-5">
                            <select class="form-control" id="js-language" name="js-language">
                                <?php
                                function getSelected($l) {
                                    global $lang;
                                    return ($lang == $l) ? 'selected' : '';
                                }
                                foreach ($lang_list as $k => $v) {
                                    echo "<option value='$k' ".getSelected($k).">$v</option>";
                                }
                                ?>
                            </select>
                        </div>
                    </div>
                    <?php
                    //get ON/OFF and active class
                    function getChecked($conf, $val, $txt) {
                        if($conf== 1 && $val ==1) {
                            return $txt;
                        } else if($conf == '' && $val == '') {
                            return $txt;
                        } else {
                            return '';
                        }
                    }
                    ?>
                    <div class="form-group row">
                        <label for="js-err-rpt-1" class="col-sm-3 col-form-label"><?php echo lng('ErrorReporting') ?></label>
                        <div class="col-sm-9">
                            <div class="btn-group btn-group-toggle" data-toggle="buttons">
                                <label class="btn btn-secondary <?php echo getChecked($report_errors, 1, 'active') ?>">
                                    <input type="radio" name="js-error-report" id="js-err-rpt-1" autocomplete="off" value="true" <?php echo getChecked($report_errors, 1, 'checked') ?> > ON
                                </label>
                                <label class="btn btn-secondary <?php echo getChecked($report_errors, '', 'active') ?>">
                                    <input type="radio" name="js-error-report" id="js-err-rpt-0" autocomplete="off" value="false" <?php echo getChecked($report_errors, '', 'checked') ?> > OFF
                                </label>
                            </div>
                        </div>
                    </div>

                    <div class="form-group row">
                        <label for="js-hdn-1" class="col-sm-3 col-form-label"><?php echo lng('ShowHiddenFiles') ?></label>
                        <div class="col-sm-9">
                            <div class="btn-group btn-group-toggle" data-toggle="buttons">
                                <label class="btn btn-secondary <?php echo getChecked($show_hidden_files, 1, 'active') ?>">
                                    <input type="radio" name="js-show-hidden" id="js-hdn-1" autocomplete="off" value="true" <?php echo getChecked($show_hidden_files, 1, 'checked') ?> > ON
                                </label>
                                <label class="btn btn-secondary <?php echo getChecked($show_hidden_files, '', 'active') ?>">
                                    <input type="radio" name="js-show-hidden" id="js-hdn-0" autocomplete="off" value="false" <?php echo getChecked($show_hidden_files, '', 'checked') ?> > OFF
                                </label>
                            </div>
                        </div>
                    </div>

                    <div class="form-group row">
                        <label for="js-hid-1" class="col-sm-3 col-form-label"><?php echo lng('HideColumns') ?></label>
                        <div class="col-sm-9">
                            <div class="btn-group btn-group-toggle" data-toggle="buttons">
                                <label class="btn btn-secondary <?php echo getChecked($hide_Cols, 1, 'active') ?>">
                                    <input type="radio" name="js-hide-cols" id="js-hid-1" autocomplete="off" value="true" <?php echo getChecked($hide_Cols, 1, 'checked') ?> > ON
                                </label>
                                <label class="btn btn-secondary <?php echo getChecked($hide_Cols, '', 'active') ?>">
                                    <input type="radio" name="js-hide-cols" id="js-hid-0" autocomplete="off" value="false" <?php echo getChecked($hide_Cols, '', 'checked') ?> > OFF
                                </label>
                            </div>
                        </div>
                    </div>

                    <div class="form-group row">
                        <label for="js-dir-1" class="col-sm-3 col-form-label"><?php echo lng('CalculateFolderSize') ?></label>
                        <div class="col-sm-9">
                            <div class="btn-group btn-group-toggle" data-toggle="buttons">
                                <label class="btn btn-secondary <?php echo getChecked($calc_folder, 1, 'active') ?>">
                                    <input type="radio" name="js-calc-folder" id="js-dir-1" autocomplete="off" value="true" <?php echo getChecked($calc_folder, 1, 'checked') ?> > ON
                                </label>
                                <label class="btn btn-secondary <?php echo getChecked($calc_folder, '', 'active') ?>">
                                    <input type="radio" name="js-calc-folder" id="js-dir-0" autocomplete="off" value="false" <?php echo getChecked($calc_folder, '', 'checked') ?> > OFF
                                </label>
                            </div>
                        </div>
                    </div>
                    
                    <div class="form-group row">
                        <label for="js-3-1" class="col-sm-3 col-form-label"><?php echo lng('Theme') ?></label>
                        <div class="col-sm-5">
                            <select class="form-control" id="js-3-0" name="js-theme-3" style="width:100px;">
                         <option value='light' <?php if($theme == "light"){echo "selected";} ?>><?php echo lng('light') ?></option>
                         <option value='dark' <?php if($theme == "dark"){echo "selected";} ?>><?php echo lng('dark') ?></option>
                            </select>
                        </div>
                    </div>

                    <div class="form-group row">
                        <div class="col-sm-10">
                            <button type="submit" class="btn btn-success"> <i class="fa fa-check-circle"></i> <?php echo lng('Save'); ?></button>
                        </div>
                    </div>

                </form>
            </div>
        </div>
    </div>
    <?php
    fm_show_footer();
    exit;
}

if (isset($_GET['help'])) {
    fm_show_header(); // HEADER
    fm_show_nav_path(FM_PATH); // current path
    global $cfg, $lang;
    ?>

    <div class="col-md-8 offset-md-2 pt-3">
        <div class="card mb-2 <?php echo fm_get_theme(); ?>">
            <h6 class="card-header">
                <i class="fa fa-exclamation-circle"></i> <?php echo lng('Help') ?>
                <a href="?p=<?php echo FM_PATH ?>" class="float-right"><i class="fa fa-window-close"></i> <?php echo lng('Cancel')?></a>
            </h6>
            <div class="card-body">
                <div class="row">
                    <div class="col-xs-12 col-sm-6">
                        <p><h3><a href="https://github.com/prasathmani/tinyfilemanager" target="_blank" class="app-v-title"> Oasis File Manager </a></h3></p>
                        <p>Author:</p>
                        <p>Mail Us: <a href="mailto:ccpprogrammers@gmail.com"></a> </p>
                    </div>
                    <div class="col-xs-12 col-sm-6">
                        <div class="card">
                            <ul class="list-group list-group-flush">
                                <li class="list-group-item"><a href="https://github.com/prasathmani/tinyfilemanager/wiki" target="_blank"><i class="fa fa-question-circle"></i> <?php echo lng('Help Documents') ?> </a> </li>
                                <li class="list-group-item"><a href="https://github.com/prasathmani/tinyfilemanager/issues" target="_blank"><i class="fa fa-bug"></i> <?php echo lng('Report Issue') ?></a></li>
                                <li class="list-group-item"><a href="javascript:latest_release_info('<?php echo VERSION; ?>');"><i class="fa fa-link"> </i> <?php echo lng('Check Latest Version') ?></a></li>
                                <?php if(!FM_READONLY) { ?>
                                <li class="list-group-item"><a href="javascript:show_new_pwd();"><i class="fa fa-lock"></i> <?php echo lng('Generate new password hash') ?></a></li>
                                <?php } ?>
                            </ul>
                        </div>
                    </div>
                </div>
                <div class="row js-new-pwd hidden mt-2">
                    <div class="col-12">
                        <form class="form-inline" onsubmit="return new_password_hash(this)" method="POST" action="">
                            <input type="hidden" name="type" value="pwdhash" aria-label="hidden" aria-hidden="true">
                            <div class="form-group mb-2">
                                <label for="staticEmail2"><?php echo lng('Generate new password hash') ?></label>
                            </div>
                            <div class="form-group mx-sm-3 mb-2">
                                <label for="inputPassword2" class="sr-only"><?php echo lng('Password') ?></label>
                                <input type="text" class="form-control btn-sm" id="inputPassword2" name="inputPassword2" placeholder="Password" required>
                            </div>
                            <button type="submit" class="btn btn-success btn-sm mb-2"><?php echo lng('Generate') ?></button>
                        </form>
                        <textarea class="form-control" rows="2" readonly id="js-pwd-result"></textarea>
                    </div>
                </div>
            </div>
        </div>
    </div>
    <?php
    fm_show_footer();
    exit;
}

// file viewer
if (isset($_GET['view'])) {
    $file = $_GET['view'];
    $quickView = (isset($_GET['quickView']) && $_GET['quickView'] == 1) ? true : false;
    $file = fm_clean_path($file, false);
    $file = str_replace('/', '', $file);
    if ($file == '' || !is_file($path . '/' . $file) || in_array($file, $GLOBALS['exclude_items'])) {
        fm_set_msg(lng('File not found'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }

    if(!$quickView) {
        fm_show_header(); // HEADER
        fm_show_nav_path(FM_PATH); // current path
    }

    $file_url = FM_ROOT_URL . fm_convert_win((FM_PATH != '' ? '/' . FM_PATH : '') . '/' . $file);
    $file_path = $path . '/' . $file;

    $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
    $mime_type = fm_get_mime_type($file_path);
    $filesize_raw = fm_get_size($file_path);
    $filesize = fm_get_filesize($filesize_raw);

    $is_zip = false;
    $is_gzip = false;
    $is_image = false;
    $is_audio = false;
    $is_video = false;
    $is_text = false;
    $is_onlineViewer = false;

    $view_title = 'File';
    $filenames = false; // for zip
    $content = ''; // for text
    $online_viewer = strtolower(FM_DOC_VIEWER);

    if($online_viewer && $online_viewer !== 'false' && in_array($ext, fm_get_onlineViewer_exts())){
        $is_onlineViewer = true;
    }
    elseif ($ext == 'zip' || $ext == 'tar') {
        $is_zip = true;
        $view_title = 'Archive';
        $filenames = fm_get_zif_info($file_path, $ext);
    } elseif (in_array($ext, fm_get_image_exts())) {
        $is_image = true;
        $view_title = 'Image';
    } elseif (in_array($ext, fm_get_audio_exts())) {
        $is_audio = true;
        $view_title = 'Audio';
    } elseif (in_array($ext, fm_get_video_exts())) {
        $is_video = true;
        $view_title = 'Video';
    } elseif (in_array($ext, fm_get_text_exts()) || substr($mime_type, 0, 4) == 'text' || in_array($mime_type, fm_get_text_mimes())) {
        $is_text = true;
        $content = file_get_contents($file_path);
    }

    ?>
    <div class="row">
        <div class="col-12">
            <?php if(!$quickView) { ?>
                <p class="break-word"><b><?php echo $view_title ?> "<?php echo fm_enc(fm_convert_win($file)) ?>"</b></p>
                <p class="break-word">
                    Full path: <?php echo fm_enc(fm_convert_win($file_path)) ?><br>
                    File size: <?php echo ($filesize_raw <= 1000) ? "$filesize_raw bytes" : $filesize; ?><br>
                    MIME-type: <?php echo $mime_type ?><br>
                    <?php
                    // ZIP info
                    if (($is_zip || $is_gzip) && $filenames !== false) {
                        $total_files = 0;
                        $total_comp = 0;
                        $total_uncomp = 0;
                        foreach ($filenames as $fn) {
                            if (!$fn['folder']) {
                                $total_files++;
                            }
                            $total_comp += $fn['compressed_size'];
                            $total_uncomp += $fn['filesize'];
                        }
                        ?>
                        Files in archive: <?php echo $total_files ?><br>
                        Total size: <?php echo fm_get_filesize($total_uncomp) ?><br>
                        Size in archive: <?php echo fm_get_filesize($total_comp) ?><br>
                        Compression: <?php echo round(($total_comp / $total_uncomp) * 100) ?>%<br>
                        <?php
                    }
                    // Image info
                    if ($is_image) {
                        $image_size = getimagesize($file_path);
                        echo 'Image sizes: ' . (isset($image_size[0]) ? $image_size[0] : '0') . ' x ' . (isset($image_size[1]) ? $image_size[1] : '0') . '<br>';
                    }
                    // Text info
                    if ($is_text) {
                        $is_utf8 = fm_is_utf8($content);
                        if (function_exists('iconv')) {
                            if (!$is_utf8) {
                                $content = iconv(FM_ICONV_INPUT_ENC, 'UTF-8//IGNORE', $content);
                            }
                        }
                        echo 'Charset: ' . ($is_utf8 ? 'utf-8' : '8 bit') . '<br>';
                    }
                    ?>
                </p>
                <p>
                    <b><a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;dl=<?php echo urlencode($file) ?>"><i class="fa fa-cloud-download"></i> <?php echo lng('Download') ?></a></b> &nbsp;
                    <b><a href="<?php echo fm_enc($file_url) ?>" target="_blank"><i class="fa fa-external-link-square"></i> <?php echo lng('Open') ?></a></b>
                    &nbsp;
                    <?php
                    // ZIP actions
                    if (!FM_READONLY && ($is_zip || $is_gzip) && $filenames !== false) {
                        $zip_name = pathinfo($file_path, PATHINFO_FILENAME);
                        ?>
                        <b><a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;unzip=<?php echo urlencode($file) ?>"><i class="fa fa-check-circle"></i> <?php echo lng('UnZip') ?></a></b> &nbsp;
                        <b><a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;unzip=<?php echo urlencode($file) ?>&amp;tofolder=1" title="UnZip to <?php echo fm_enc($zip_name) ?>"><i class="fa fa-check-circle"></i>
                                <?php echo lng('UnZipToFolder') ?></a></b> &nbsp;
                        <?php
                    }
                    if ($is_text && !FM_READONLY) {
                        ?>
                        <b><a href="?p=<?php echo urlencode(trim(FM_PATH)) ?>&amp;edit=<?php echo urlencode($file) ?>" class="edit-file"><i class="fa fa-pencil-square"></i> <?php echo lng('Edit') ?>
                            </a></b> &nbsp;
                        <b><a href="?p=<?php echo urlencode(trim(FM_PATH)) ?>&amp;edit=<?php echo urlencode($file) ?>&env=ace"
                              class="edit-file"><i class="fa fa-pencil-square-o"></i> <?php echo lng('AdvancedEditor') ?>
                            </a></b> &nbsp;
                    <?php } ?>
                    <b><a href="?p=<?php echo urlencode(FM_PATH) ?>"><i class="fa fa-chevron-circle-left go-back"></i> <?php echo lng('Back') ?></a></b>
                </p>
                <?php
            }
            if($is_onlineViewer) {
                if($online_viewer == 'google') {
                    echo '<iframe src="https://docs.google.com/viewer?embedded=true&hl=en&url=' . fm_enc($file_url) . '" frameborder="no" style="width:100%;min-height:460px"></iframe>';
                } else if($online_viewer == 'microsoft') {
                    echo '<iframe src="https://view.officeapps.live.com/op/embed.aspx?src=' . fm_enc($file_url) . '" frameborder="no" style="width:100%;min-height:460px"></iframe>';
                }
            } elseif ($is_zip) {
                // ZIP content
                if ($filenames !== false) {
                    echo '<code class="maxheight">';
                    foreach ($filenames as $fn) {
                        if ($fn['folder']) {
                            echo '<b>' . fm_enc($fn['name']) . '</b><br>';
                        } else {
                            echo $fn['name'] . ' (' . fm_get_filesize($fn['filesize']) . ')<br>';
                        }
                    }
                    echo '</code>';
                } else {
                    echo '<p>'.lng('Error while fetching archive info').'</p>';
                }
            } elseif ($is_image) {
                // Image content
                if (in_array($ext, array('gif', 'jpg', 'jpeg', 'png', 'bmp', 'ico', 'svg', 'webp', 'avif'))) {
                    echo '<p><img src="' . fm_enc($file_url) . '" alt="" class="preview-img"></p>';
                }
            } elseif ($is_audio) {
                // Audio content
                echo '<p><audio src="' . fm_enc($file_url) . '" controls preload="metadata"></audio></p>';
            } elseif ($is_video) {
                // Video content
                echo '<div class="preview-video"><video src="' . fm_enc($file_url) . '" width="640" height="360" controls preload="metadata"></video></div>';
            } elseif ($is_text) {
                if (FM_USE_HIGHLIGHTJS) {
                    // highlight
                    $hljs_classes = array(
                        'shtml' => 'xml',
                        'htaccess' => 'apache',
                        'phtml' => 'php',
                        'lock' => 'json',
                        'svg' => 'xml',
                    );
                    $hljs_class = isset($hljs_classes[$ext]) ? 'lang-' . $hljs_classes[$ext] : 'lang-' . $ext;
                    if (empty($ext) || in_array(strtolower($file), fm_get_text_names()) || preg_match('#\.min\.(css|js)$#i', $file)) {
                        $hljs_class = 'nohighlight';
                    }
                    $content = '<pre class="with-hljs"><code class="' . $hljs_class . '">' . fm_enc($content) . '</code></pre>';
                } elseif (in_array($ext, array('php', 'php4', 'php5', 'phtml', 'phps'))) {
                    // php highlight
                    $content = highlight_string($content, true);
                } else {
                    $content = '<pre>' . fm_enc($content) . '</pre>';
                }
                echo $content;
            }
            ?>
        </div>
    </div>
    <?php
    if(!$quickView) {
        fm_show_footer();
    }
    exit;
}

// file editor
if (isset($_GET['edit'])) {
    $file = $_GET['edit'];
    $file = fm_clean_path($file, false);
    $file = str_replace('/', '', $file);
    if ($file == '' || !is_file($path . '/' . $file)) {
        fm_set_msg(lng('File not found'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }
    header('X-XSS-Protection:0');
    fm_show_header(); // HEADER
    fm_show_nav_path(FM_PATH); // current path

    $file_url = FM_ROOT_URL . fm_convert_win((FM_PATH != '' ? '/' . FM_PATH : '') . '/' . $file);
    $file_path = $path . '/' . $file;

    // normal editer
    $isNormalEditor = true;
    if (isset($_GET['env'])) {
        if ($_GET['env'] == "ace") {
            $isNormalEditor = false;
        }
    }

    // Save File
    if (isset($_POST['savedata'])) {
        $writedata = $_POST['savedata'];
        $fd = fopen($file_path, "w");
        @fwrite($fd, $writedata);
        fclose($fd);
        fm_set_msg(lng('File Saved Successfully'));
    }

    $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
    $mime_type = fm_get_mime_type($file_path);
    $filesize = filesize($file_path);
    $is_text = false;
    $content = ''; // for text

    if (in_array($ext, fm_get_text_exts()) || substr($mime_type, 0, 4) == 'text' || in_array($mime_type, fm_get_text_mimes())) {
        $is_text = true;
        $content = file_get_contents($file_path);
    }

    ?>
    <div class="path">
        <div class="row">
            <div class="col-xs-12 col-sm-5 col-lg-6 pt-1">
                <div class="btn-toolbar" role="toolbar">
                    <?php if (!$isNormalEditor) { ?>
                        <div class="btn-group js-ace-toolbar">
                            <button data-cmd="none" data-option="fullscreen" class="btn btn-sm btn-outline-secondary" id="js-ace-fullscreen" title="Fullscreen"><i class="fa fa-expand" title="Fullscreen"></i></button>
                            <button data-cmd="find" class="btn btn-sm btn-outline-secondary" id="js-ace-search" title="Search"><i class="fa fa-search" title="Search"></i></button>
                            <button data-cmd="undo" class="btn btn-sm btn-outline-secondary" id="js-ace-undo" title="Undo"><i class="fa fa-undo" title="Undo"></i></button>
                            <button data-cmd="redo" class="btn btn-sm btn-outline-secondary" id="js-ace-redo" title="Redo"><i class="fa fa-repeat" title="Redo"></i></button>
                            <button data-cmd="none" data-option="wrap" class="btn btn-sm btn-outline-secondary" id="js-ace-wordWrap" title="Word Wrap"><i class="fa fa-text-width" title="Word Wrap"></i></button>
                            <button data-cmd="none" data-option="help" class="btn btn-sm btn-outline-secondary" id="js-ace-goLine" title="Help"><i class="fa fa-question" title="Help"></i></button>
                            <select id="js-ace-mode" data-type="mode" title="Select Document Type" class="btn-outline-secondary border-left-0 d-none d-md-block"><option>-- Select Mode --</option></select>
                            <select id="js-ace-theme" data-type="theme" title="Select Theme" class="btn-outline-secondary border-left-0 d-none d-lg-block"><option>-- Select Theme --</option></select>
                            <select id="js-ace-fontSize" data-type="fontSize" title="Select Font Size" class="btn-outline-secondary border-left-0 d-none d-lg-block"><option>-- Select Font Size --</option></select>
                        </div>
                    <?php } ?>
                </div>
            </div>
            <div class="edit-file-actions col-xs-12 col-sm-7 col-lg-6 text-right pt-1">
                <a title="<?php echo lng('Back') ?>" class="btn btn-sm btn-outline-primary" href="?p=<?php echo urlencode(trim(FM_PATH)) ?>&amp;view=<?php echo urlencode($file) ?>"><i class="fa fa-reply-all"></i> <?php echo lng('Back') ?></a>
                <a title="<?php echo lng('BackUp') ?>" class="btn btn-sm btn-outline-primary" href="javascript:void(0);" onclick="backup('<?php echo urlencode(trim(FM_PATH)) ?>','<?php echo urlencode($file) ?>')"><i class="fa fa-database"></i> <?php echo lng('BackUp') ?></a>
                <?php if ($is_text) { ?>
                    <?php if ($isNormalEditor) { ?>
                        <a title="Advanced" class="btn btn-sm btn-outline-primary" href="?p=<?php echo urlencode(trim(FM_PATH)) ?>&amp;edit=<?php echo urlencode($file) ?>&amp;env=ace"><i class="fa fa-pencil-square-o"></i> <?php echo lng('AdvancedEditor') ?></a>
                        <button type="button" class="btn btn-sm btn-outline-primary name="Save" data-url="<?php echo fm_enc($file_url) ?>" onclick="edit_save(this,'nrl')"><i class="fa fa-floppy-o"></i> Save
                        </button>
                    <?php } else { ?>
                        <a title="Plain Editor" class="btn btn-sm btn-outline-primary" href="?p=<?php echo urlencode(trim(FM_PATH)) ?>&amp;edit=<?php echo urlencode($file) ?>"><i class="fa fa-text-height"></i> <?php echo lng('NormalEditor') ?></a>
                        <button type="button" class="btn btn-sm btn-outline-primary" name="Save" data-url="<?php echo fm_enc($file_url) ?>" onclick="edit_save(this,'ace')"><i class="fa fa-floppy-o"></i> <?php echo lng('Save') ?>
                        </button>
                    <?php } ?>
                <?php } ?>
            </div>
        </div>
        <?php
        if ($is_text && $isNormalEditor) {
            echo '<textarea class="mt-2" id="normal-editor" rows="33" cols="120" style="width: 99.5%;">' . htmlspecialchars($content) . '</textarea>';
        } elseif ($is_text) {
            echo '<div id="editor" contenteditable="true">' . htmlspecialchars($content) . '</div>';
        } else {
            fm_set_msg(lng('FILE EXTENSION HAS NOT SUPPORTED'), 'error');
        }
        ?>
    </div>
    <?php
    fm_show_footer();
    exit;
}

// chmod (not for Windows)
if (isset($_GET['chmod']) && !FM_READONLY && !FM_IS_WIN) {
    $file = $_GET['chmod'];
    $file = fm_clean_path($file);
    $file = str_replace('/', '', $file);
    if ($file == '' || (!is_file($path . '/' . $file) && !is_dir($path . '/' . $file))) {
        fm_set_msg(lng('File not found'), 'error');
        fm_redirect(FM_SELF_URL . '?p=' . urlencode(FM_PATH));
    }

    fm_show_header(); // HEADER
    fm_show_nav_path(FM_PATH); // current path

    $file_url = FM_ROOT_URL . (FM_PATH != '' ? '/' . FM_PATH : '') . '/' . $file;
    $file_path = $path . '/' . $file;

    $mode = fileperms($path . '/' . $file);

    ?>
    <div class="path">
        <div class="card mb-2 <?php echo fm_get_theme(); ?>">
            <h6 class="card-header">
                <?php echo lng('ChangePermissions') ?>
            </h6>
            <div class="card-body">
                <p class="card-text">
                    Full path: <?php echo $file_path ?><br>
                </p>
                <form action="" method="post">
                    <input type="hidden" name="p" value="<?php echo fm_enc(FM_PATH) ?>">
                    <input type="hidden" name="chmod" value="<?php echo fm_enc($file) ?>">

                    <table class="table compact-table <?php echo fm_get_theme(); ?>">
                        <tr>
                            <td></td>
                            <td><b><?php echo lng('Owner') ?></b></td>
                            <td><b><?php echo lng('Group') ?></b></td>
                            <td><b><?php echo lng('Other') ?></b></td>
                        </tr>
                        <tr>
                            <td style="text-align: right"><b><?php echo lng('Read') ?></b></td>
                            <td><label><input type="checkbox" name="ur" value="1"<?php echo ($mode & 00400) ? ' checked' : '' ?>></label></td>
                            <td><label><input type="checkbox" name="gr" value="1"<?php echo ($mode & 00040) ? ' checked' : '' ?>></label></td>
                            <td><label><input type="checkbox" name="or" value="1"<?php echo ($mode & 00004) ? ' checked' : '' ?>></label></td>
                        </tr>
                        <tr>
                            <td style="text-align: right"><b><?php echo lng('Write') ?></b></td>
                            <td><label><input type="checkbox" name="uw" value="1"<?php echo ($mode & 00200) ? ' checked' : '' ?>></label></td>
                            <td><label><input type="checkbox" name="gw" value="1"<?php echo ($mode & 00020) ? ' checked' : '' ?>></label></td>
                            <td><label><input type="checkbox" name="ow" value="1"<?php echo ($mode & 00002) ? ' checked' : '' ?>></label></td>
                        </tr>
                        <tr>
                            <td style="text-align: right"><b><?php echo lng('Execute') ?></b></td>
                            <td><label><input type="checkbox" name="ux" value="1"<?php echo ($mode & 00100) ? ' checked' : '' ?>></label></td>
                            <td><label><input type="checkbox" name="gx" value="1"<?php echo ($mode & 00010) ? ' checked' : '' ?>></label></td>
                            <td><label><input type="checkbox" name="ox" value="1"<?php echo ($mode & 00001) ? ' checked' : '' ?>></label></td>
                        </tr>
                    </table>

                    <p>
                        <button type="submit" class="btn btn-success"><i class="fa fa-check-circle"></i> <?php echo lng('Change') ?></button> &nbsp;
                        <b><a href="?p=<?php echo urlencode(FM_PATH) ?>" class="btn btn-outline-primary"><i class="fa fa-times-circle"></i> <?php echo lng('Cancel') ?></a></b>
                    </p>
                </form>
            </div>
        </div>
    </div>
    <?php
    fm_show_footer();
    exit;
}

//--- FILEMANAGER MAIN
/**
 * Map a filename to a high-level storage category.
 */
function oasis_file_category($filename) {
    $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
    if (in_array($ext, ['pdf', 'doc', 'docx', 'txt', 'md', 'csv', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'odt', 'ods', 'odp'], true)) {
        return 'documents';
    }
    if (in_array($ext, ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'svg', 'ico', 'avif', 'tiff'], true)) {
        return 'images';
    }
    if (in_array($ext, ['php', 'html', 'htm', 'css', 'scss', 'js', 'ts', 'jsx', 'tsx', 'json', 'xml', 'sql', 'py', 'sh', 'bat', 'ps1', 'yml', 'yaml', 'ini', 'log'], true)) {
        return 'code';
    }
    if (in_array($ext, ['zip', 'tar', 'gz', 'tgz', 'bz2', 'rar', '7z'], true)) {
        return 'archives';
    }
    if (in_array($ext, ['mp3', 'wav', 'ogg', 'flac', 'aac', 'mp4', 'webm', 'mov', 'avi', 'mkv'], true)) {
        return 'media';
    }
    return 'other';
}

/**
 * Collect workspace file counts, category storage breakdown, and recent files in a single pass.
 */
function oasis_collect_workspace_stats($root_dir) {
    $categories = [
        'documents' => ['label' => 'Documents',  'icon' => 'fas fa-file-alt',     'color' => '#1a73e8', 'count' => 0, 'bytes' => 0],
        'images'    => ['label' => 'Images',     'icon' => 'fas fa-image',        'color' => '#00c853', 'count' => 0, 'bytes' => 0],
        'code'      => ['label' => 'Code & Web', 'icon' => 'fas fa-code',         'color' => '#7c3aed', 'count' => 0, 'bytes' => 0],
        'archives'  => ['label' => 'Archives',   'icon' => 'fas fa-file-archive', 'color' => '#f59e0b', 'count' => 0, 'bytes' => 0],
        'media'     => ['label' => 'Media',      'icon' => 'fas fa-photo-video',  'color' => '#ec4899', 'count' => 0, 'bytes' => 0],
        'other'     => ['label' => 'Other',      'icon' => 'fas fa-file',         'color' => '#64748b', 'count' => 0, 'bytes' => 0],
    ];

    $stats = [
        'total_files'      => 0,
        'total_folders'    => 0,
        'total_bytes'      => 0,
        'recent_24h_count' => 0,
        'recent_7d_count'  => 0,
        'recent_files'     => [],
        'categories'       => $categories,
    ];

    if (!is_dir($root_dir)) {
        return $stats;
    }

    $now = time();
    $cut_24h = $now - 86400;
    $cut_7d  = $now - (7 * 86400);
    $recent_candidates = [];
    $norm_root = rtrim(str_replace('\\', '/', $root_dir), '/');

    try {
        $dir_iter = new RecursiveDirectoryIterator($root_dir, FilesystemIterator::SKIP_DOTS);
        $filter_iter = new RecursiveCallbackFilterIterator($dir_iter, function ($current) {
            $name = $current->getFilename();
            if (!FM_SHOW_HIDDEN && substr($name, 0, 1) === '.') {
                return false;
            }
            if (function_exists('fm_is_exclude_items') && !fm_is_exclude_items($name)) {
                return false;
            }
            return true;
        });
        $iter = new RecursiveIteratorIterator($filter_iter, RecursiveIteratorIterator::SELF_FIRST);

        $seen = 0;
        foreach ($iter as $item) {
            if (++$seen > 15000) {
                break; // Guard against massive trees
            }
            if ($item->isDir()) {
                $stats['total_folders']++;
                continue;
            }
            if ($item->isFile()) {
                $size = (int) @$item->getSize();
                $mtime = (int) @$item->getMTime();
                $name = $item->getFilename();
                $cat = oasis_file_category($name);

                $stats['total_files']++;
                $stats['total_bytes'] += $size;
                $stats['categories'][$cat]['count']++;
                $stats['categories'][$cat]['bytes'] += $size;

                if ($mtime >= $cut_24h) {
                    $stats['recent_24h_count']++;
                }
                if ($mtime >= $cut_7d) {
                    $stats['recent_7d_count']++;
                }

                $full = str_replace('\\', '/', $item->getPathname());
                $rel  = ltrim(substr($full, strlen($norm_root)), '/');
                $recent_candidates[] = [
                    'name'     => $name,
                    'rel_path' => $rel,
                    'dir_path' => trim(dirname($rel), '.'),
                    'size'     => $size,
                    'mtime'    => $mtime,
                    'category' => $cat,
                ];
            }
        }
    } catch (Exception $e) {
        // Ignore unreadable subdirectories
    }

    if (!empty($recent_candidates)) {
        usort($recent_candidates, fn($a, $b) => $b['mtime'] <=> $a['mtime']);
        $stats['recent_files'] = array_slice($recent_candidates, 0, 6);
    }

    return $stats;
}

/**
 * Parse recent file operations from logs/activity.log for the File Activity Monitor.
 */
function oasis_get_recent_file_activities($limit = 12) {
    $log_file = __DIR__ . '/logs/activity.log';
    if (!file_exists($log_file)) {
        return [];
    }
    $lines = file($log_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!$lines) {
        return [];
    }
    $lines = array_values(array_filter($lines, fn($l) => substr(trim($l), 0, 1) !== '#'));
    $lines = array_reverse($lines);

    $file_actions = [
        'UPLOAD_FILE', 'UPLOAD_URL', 'CREATE_FILE', 'CREATE_FOLDER',
        'EDIT_FILE', 'RENAME_ITEM', 'COPY_ITEM', 'MOVE_ITEM',
        'COPY_MULTI', 'MOVE_MULTI', 'DELETE_FILE', 'DELETE_FOLDER',
        'DELETE_MULTI', 'DOWNLOAD_FILE', 'ARCHIVE_CREATE', 'ARCHIVE_UNPACK',
        'BACKUP_FILE',
    ];

    $result = [];
    foreach ($lines as $line) {
        preg_match('/\[([^\]]+)\]/', $line, $ts);
        preg_match('/USER:([^\s]+)/', $line, $usr);
        preg_match('/IP:([^\s]+)/', $line, $ip);
        preg_match('/ACTION:([^\s]+)/', $line, $act);
        preg_match('/TARGET:(.+)$/', $line, $tgt);

        $action = $act[1] ?? '';
        if (!in_array($action, $file_actions, true)) {
            continue;
        }
        $result[] = [
            'timestamp' => $ts[1] ?? '',
            'user'      => $usr[1] ?? 'guest',
            'ip'        => $ip[1] ?? '',
            'action'    => $action,
            'target'    => $tgt[1] ?? '',
        ];
        if (count($result) >= $limit) {
            break;
        }
    }
    return $result;
}

$workspace_stats = oasis_collect_workspace_stats(FM_ROOT_PATH);
$GLOBALS['oasis_workspace_stats'] = $workspace_stats;
$recent_file_ops = oasis_get_recent_file_activities(10);

$disk_free_bytes  = @disk_free_space($path) ?: 0;
$disk_total_bytes = @disk_total_space($path) ?: 1;
$disk_used_bytes  = max(0, $disk_total_bytes - $disk_free_bytes);
$disk_used_pct    = round(($disk_used_bytes / $disk_total_bytes) * 100, 1);

$upload_ops_count = 0;
foreach ($recent_file_ops as $op) {
    if ($op['action'] === 'UPLOAD_FILE' || $op['action'] === 'UPLOAD_URL') {
        $upload_ops_count++;
    }
}
$recent_uploads_metric = max($workspace_stats['recent_24h_count'], $upload_ops_count);
$latest_file_sub = !empty($workspace_stats['recent_files'])
    ? 'Latest: ' . $workspace_stats['recent_files'][0]['name']
    : ($workspace_stats['recent_7d_count'] . ' modified this week');

fm_show_header(); // HEADER
fm_show_nav_path(FM_PATH); // TOPBAR + SIDEBAR + MAIN START

// messages
fm_show_message();

$num_files = count($files);
$num_folders = count($folders);
$all_files_size = 0;
$tableTheme = (FM_THEME == "dark") ? "text-white table-dark" : "";
$current_user_display = isset($_SESSION[FM_SESSION_ID]['logged']) ? $_SESSION[FM_SESSION_ID]['logged'] : 'Guest';
?>

<!-- ── Dashboard Page Header ── -->
<div class="oasis-page-header">
    <div>
        <h1 class="oasis-page-title">
            <?php echo FM_PATH !== '' ? fm_enc(fm_convert_win(basename(FM_PATH))) : 'File Management Dashboard'; ?>
        </h1>
        <p class="oasis-page-sub">
            Signed in as <strong><?php echo htmlspecialchars($current_user_display); ?></strong>
            <span class="oasis-role-chip <?php echo FM_READONLY ? 'chip-ro' : 'chip-admin'; ?>">
                <?php echo FM_READONLY ? 'Read-Only Access' : 'Full Access'; ?>
            </span>
            &nbsp;&mdash;&nbsp; <?php echo date('l, d F Y \a\t H:i'); ?>
        </p>
    </div>
    <div class="oasis-header-actions">
        <?php if (!FM_READONLY): ?>
        <a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;upload" class="btn-oasis-primary">
            <i class="fas fa-cloud-upload-alt"></i> Upload Files
        </a>
        <a href="#createNewItem" data-toggle="modal" data-target="#createNewItem" class="btn-oasis-outline">
            <i class="fas fa-plus"></i> New Item
        </a>
        <?php endif; ?>
        <button type="button" class="btn-oasis-outline" id="toggle-insights-btn" onclick="toggleDashboardInsights()">
            <i class="fas fa-chart-bar"></i> <span id="toggle-insights-label">Hide Insights</span>
        </button>
    </div>
</div>

<!-- ── Breadcrumb Navigation Strip ── -->
<div class="oasis-breadcrumb-bar">
    <div class="oasis-crumbs">
        <a href="?p=" class="crumb-root"><i class="fas fa-home"></i> Root</a>
        <?php
        $clean_p = fm_clean_path(FM_PATH);
        if ($clean_p !== '') {
            $parts = explode('/', $clean_p);
            $acc = '';
            foreach ($parts as $idx => $seg) {
                $acc = trim($acc . '/' . $seg, '/');
                echo '<span class="crumb-sep"><i class="fas fa-chevron-right"></i></span>';
                if ($idx === count($parts) - 1) {
                    echo '<span class="crumb-current">' . fm_enc(fm_convert_win($seg)) . '</span>';
                } else {
                    echo '<a href="?p=' . urlencode($acc) . '">' . fm_enc(fm_convert_win($seg)) . '</a>';
                }
            }
        }
        ?>
    </div>
    <div class="oasis-path-meta">
        <span><i class="fas fa-folder"></i> <?php echo number_format($num_folders); ?> folders</span>
        <span><i class="fas fa-file"></i> <?php echo number_format($num_files); ?> files in view</span>
    </div>
</div>

<!-- ── Insights & Analytics Section ── -->
<div id="oasis-insights-section">

    <!-- Summary Stat Cards (4-column grid matching Security Dashboard) -->
    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-icon si-blue"><i class="fas fa-file-alt"></i></div>
            <div class="stat-info">
                <div class="s-label">Total Files</div>
                <div class="s-value"><?php echo number_format($workspace_stats['total_files']); ?></div>
                <div class="s-sub"><?php echo number_format($num_files); ?> in current folder</div>
            </div>
        </div>
        <div class="stat-card">
            <div class="stat-icon si-green"><i class="fas fa-folder"></i></div>
            <div class="stat-info">
                <div class="s-label">Total Folders</div>
                <div class="s-value"><?php echo number_format($workspace_stats['total_folders']); ?></div>
                <div class="s-sub"><?php echo number_format($num_folders); ?> in current folder</div>
            </div>
        </div>
        <div class="stat-card">
            <div class="stat-icon si-purple"><i class="fas fa-hdd"></i></div>
            <div class="stat-info">
                <div class="s-label">Storage Usage</div>
                <div class="s-value"><?php echo fm_get_filesize($workspace_stats['total_bytes']); ?></div>
                <div class="s-sub"><?php echo $disk_used_pct; ?>% disk used &middot; <?php echo fm_get_filesize($disk_free_bytes); ?> free</div>
            </div>
        </div>
        <div class="stat-card">
            <div class="stat-icon si-orange"><i class="fas fa-cloud-upload-alt"></i></div>
            <div class="stat-info">
                <div class="s-label">Recent Activity (24h)</div>
                <div class="s-value"><?php echo number_format($recent_uploads_metric); ?></div>
                <div class="s-sub text-truncate" style="max-width:170px;" title="<?php echo htmlspecialchars($latest_file_sub); ?>"><?php echo htmlspecialchars($latest_file_sub); ?></div>
            </div>
        </div>
    </div>

    <!-- Two Columns: File Categorisation & Storage Statistics + File Activity Monitoring -->
    <div class="two-col">

        <!-- File Categorisation & Storage Statistics -->
        <div class="dash-card">
            <div class="dash-card-header">
                <span class="h-title"><i class="fas fa-chart-pie"></i> File Categorisation &amp; Storage</span>
                <span class="h-meta"><?php echo fm_get_filesize($workspace_stats['total_bytes']); ?> workspace total</span>
            </div>
            <div class="dash-card-body">
                <?php
                $total_ws_bytes = max(1, $workspace_stats['total_bytes']);
                $total_ws_files = max(1, $workspace_stats['total_files']);
                ?>
                <!-- Stacked Distribution Bar -->
                <div class="cat-stacked-bar" title="Workspace storage by category">
                    <?php foreach ($workspace_stats['categories'] as $cat_key => $cat):
                        $pct = ($cat['bytes'] / $total_ws_bytes) * 100;
                        if ($pct < 0.5 && $cat['count'] > 0) $pct = 0.5;
                        if ($cat['count'] === 0) continue;
                    ?>
                    <div class="cat-stack-seg" style="width:<?php echo round($pct, 2); ?>%;background:<?php echo $cat['color']; ?>;"
                         title="<?php echo $cat['label'] . ': ' . fm_get_filesize($cat['bytes']) . ' (' . round($pct, 1) . '%)'; ?>"></div>
                    <?php endforeach; ?>
                </div>

                <!-- Category Breakdown Rows -->
                <div class="cat-list">
                    <?php foreach ($workspace_stats['categories'] as $cat_key => $cat):
                        $size_pct = $workspace_stats['total_bytes'] > 0 ? round(($cat['bytes'] / $total_ws_bytes) * 100, 1) : 0;
                    ?>
                    <div class="cat-row" onclick="filterByCategory('<?php echo $cat_key; ?>')" title="Filter table by <?php echo $cat['label']; ?>">
                        <div class="cat-icon-box" style="background:<?php echo $cat['color']; ?>18;color:<?php echo $cat['color']; ?>;">
                            <i class="<?php echo $cat['icon']; ?>"></i>
                        </div>
                        <div class="cat-meta">
                            <div class="cat-top">
                                <span class="cat-name"><?php echo $cat['label']; ?></span>
                                <span class="cat-nums">
                                    <strong><?php echo number_format($cat['count']); ?></strong> files &middot; <?php echo fm_get_filesize($cat['bytes']); ?> (<?php echo $size_pct; ?>%)
                                </span>
                            </div>
                            <div class="cat-mini-track">
                                <div class="cat-mini-fill" style="width:<?php echo min(100, $size_pct); ?>%;background:<?php echo $cat['color']; ?>;"></div>
                            </div>
                        </div>
                    </div>
                    <?php endforeach; ?>
                </div>

                <!-- Partition Capacity Summary -->
                <div class="disk-summary-box">
                    <div class="disk-label">
                        <span>Disk Used: <?php echo fm_get_filesize($disk_used_bytes); ?></span>
                        <span>Free: <?php echo fm_get_filesize($disk_free_bytes); ?> / <?php echo fm_get_filesize($disk_total_bytes); ?></span>
                    </div>
                    <div class="disk-track">
                        <div class="disk-fill <?php echo $disk_used_pct > 85 ? 'warn' : ''; ?>" style="width:<?php echo min(100, $disk_used_pct); ?>%;"></div>
                    </div>
                </div>
            </div>
        </div>

        <!-- File Activity Monitoring & Recent Operations -->
        <div class="dash-card">
            <div class="dash-card-header">
                <span class="h-title"><i class="fas fa-history"></i> File Activity &amp; Recent Operations</span>
                <span class="h-meta">
                    <?php if (!FM_READONLY): ?>
                        <a href="dashboard.php" style="color:var(--oasis-primary);font-weight:600;">Full Audit Log &rarr;</a>
                    <?php else: ?>
                        Recent workspace activity
                    <?php endif; ?>
                </span>
            </div>
            <div class="dash-card-body">
                <?php if (!empty($recent_file_ops)): ?>
                <div class="activity-feed">
                    <?php foreach ($recent_file_ops as $op):
                        $act = $op['action'];
                        $badge_cls = 'act-info';
                        $act_icon  = 'fas fa-file';
                        if (str_contains($act, 'UPLOAD') || str_contains($act, 'CREATE')) {
                            $badge_cls = 'act-ok';
                            $act_icon  = str_contains($act, 'UPLOAD') ? 'fas fa-cloud-upload-alt' : 'fas fa-plus-circle';
                        } elseif (str_contains($act, 'DELETE')) {
                            $badge_cls = 'act-danger';
                            $act_icon  = 'fas fa-trash-alt';
                        } elseif (str_contains($act, 'ARCHIVE') || str_contains($act, 'COPY') || str_contains($act, 'MOVE')) {
                            $badge_cls = 'act-warn';
                            $act_icon  = 'fas fa-exchange-alt';
                        } elseif (str_contains($act, 'DOWNLOAD')) {
                            $badge_cls = 'act-info';
                            $act_icon  = 'fas fa-download';
                        } elseif (str_contains($act, 'EDIT') || str_contains($act, 'RENAME')) {
                            $badge_cls = 'act-purple';
                            $act_icon  = 'fas fa-pen';
                        }
                    ?>
                    <div class="activity-item">
                        <div class="activity-badge <?php echo $badge_cls; ?>"><i class="<?php echo $act_icon; ?>"></i></div>
                        <div class="activity-details">
                            <div class="activity-title">
                                <span class="act-label"><?php echo htmlspecialchars(str_replace('_', ' ', $act)); ?></span>
                                <?php if ($op['target'] !== ''): ?>
                                    <span class="act-target" title="<?php echo htmlspecialchars($op['target']); ?>"><?php echo htmlspecialchars($op['target']); ?></span>
                                <?php endif; ?>
                            </div>
                            <div class="activity-sub">
                                <span><i class="fas fa-user"></i> <?php echo htmlspecialchars($op['user']); ?></span>
                                &middot;
                                <span><?php echo htmlspecialchars($op['timestamp']); ?></span>
                            </div>
                        </div>
                    </div>
                    <?php endforeach; ?>
                </div>
                <?php elseif (!empty($workspace_stats['recent_files'])): ?>
                <div class="activity-feed">
                    <?php foreach ($workspace_stats['recent_files'] as $rf): ?>
                    <div class="activity-item">
                        <div class="activity-badge act-info"><i class="fas fa-clock"></i></div>
                        <div class="activity-details">
                            <div class="activity-title">
                                <a href="?p=<?php echo urlencode($rf['dir_path']); ?>&amp;view=<?php echo urlencode($rf['name']); ?>" class="act-target">
                                    <?php echo htmlspecialchars($rf['rel_path']); ?>
                                </a>
                            </div>
                            <div class="activity-sub">
                                <span><?php echo fm_get_filesize($rf['size']); ?></span> &middot;
                                <span>Modified <?php echo date('d M Y H:i', $rf['mtime']); ?></span>
                            </div>
                        </div>
                    </div>
                    <?php endforeach; ?>
                </div>
                <?php else: ?>
                <div class="no-logs" style="padding:32px 12px;text-align:center;color:var(--oasis-muted);">
                    <i class="fas fa-stream" style="font-size:28px;opacity:.4;display:block;margin-bottom:8px;"></i>
                    No recent file operations recorded yet.
                </div>
                <?php endif; ?>
            </div>
        </div>

    </div>
</div>

<!-- ── File Explorer Card ── -->
<div class="dash-card explorer-card">
    <div class="dash-card-header explorer-header">
        <div class="explorer-title-wrap">
            <span class="h-title"><i class="fas fa-folder-open"></i> File Explorer</span>
            <span class="explorer-count-pill"><?php echo number_format($num_folders + $num_files); ?> items</span>
        </div>
        <div class="category-filter-pills" id="category-filter-pills">
            <button type="button" class="cat-pill active" data-filter="all" onclick="filterByCategory('all')">All</button>
            <button type="button" class="cat-pill" data-filter="folder" onclick="filterByCategory('folder')">Folders</button>
            <button type="button" class="cat-pill" data-filter="documents" onclick="filterByCategory('documents')">Docs</button>
            <button type="button" class="cat-pill" data-filter="images" onclick="filterByCategory('images')">Images</button>
            <button type="button" class="cat-pill" data-filter="code" onclick="filterByCategory('code')">Code</button>
            <button type="button" class="cat-pill" data-filter="archives" onclick="filterByCategory('archives')">Archives</button>
            <button type="button" class="cat-pill" data-filter="media" onclick="filterByCategory('media')">Media</button>
        </div>
    </div>

    <div class="dash-card-body p-0">
        <form action="" method="post">
            <input type="hidden" name="p" value="<?php echo fm_enc(FM_PATH) ?>">
            <input type="hidden" name="group" value="1">
            <div class="table-responsive">
                <table class="table table-hover oasis-file-table <?php echo $tableTheme; ?>" id="main-table">
                    <thead>
                    <tr>
                        <?php if (!FM_READONLY): ?>
                            <th style="width:36px" class="custom-checkbox-header">
                                <div class="custom-control custom-checkbox">
                                    <input type="checkbox" class="custom-control-input" id="js-select-all-items" onclick="checkbox_toggle()">
                                    <label class="custom-control-label" for="js-select-all-items"></label>
                                </div>
                            </th><?php endif; ?>
                        <th><?php echo lng('Name') ?></th>
                        <th><?php echo lng('Size') ?></th>
                        <th><?php echo lng('Modified') ?></th>
                        <?php if (!FM_IS_WIN && !$hide_Cols): ?>
                            <th><?php echo lng('Perms') ?></th>
                            <th><?php echo lng('Owner') ?></th><?php endif; ?>
                        <th class="text-right"><?php echo lng('Actions') ?></th>
                    </tr>
                    </thead>
                    <?php
                    // link to parent folder
                    if ($parent !== false) {
                        ?>
                        <tr data-category="all">
                            <?php if (!FM_READONLY): ?>
                            <td class="nosort"></td><?php endif; ?>
                            <td><a href="?p=<?php echo urlencode($parent) ?>" class="parent-back-link"><i class="fas fa-level-up-alt go-back"></i> .. (Parent Folder)</a></td>
                            <td></td>
                            <td></td>
                            <?php if (!FM_IS_WIN && !$hide_Cols) { ?>
                                <td></td>
                                <td></td>
                            <?php } ?>
                            <td></td>
                        </tr>
                        <?php
                    }
                    $ii = 3399;
                    foreach ($folders as $f) {
                        $is_link = is_link($path . '/' . $f);
                        $img = $is_link ? 'icon-link_folder' : 'fas fa-folder';
                        $modif_raw = filemtime($path . '/' . $f);
                        $modif = date(FM_DATETIME_FORMAT, $modif_raw);
                        if ($calc_folder) {
                            $filesize_raw = fm_get_directorysize($path . '/' . $f);
                            $filesize = fm_get_filesize($filesize_raw);
                        }
                        else {
                            $filesize_raw = "";
                            $filesize = lng('Folder');
                        }
                        $perms = substr(decoct(fileperms($path . '/' . $f)), -4);
                        if (function_exists('posix_getpwuid') && function_exists('posix_getgrgid')) {
                            $owner = posix_getpwuid(fileowner($path . '/' . $f));
                            $group = posix_getgrgid(filegroup($path . '/' . $f));
                        } else {
                            $owner = array('name' => '?');
                            $group = array('name' => '?');
                        }
                        ?>
                        <tr data-category="folder">
                            <?php if (!FM_READONLY): ?>
                                <td class="custom-checkbox-td">
                                <div class="custom-control custom-checkbox">
                                    <input type="checkbox" class="custom-control-input" id="<?php echo $ii ?>" name="file[]" value="<?php echo fm_enc($f) ?>">
                                    <label class="custom-control-label" for="<?php echo $ii ?>"></label>
                                </div>
                                </td><?php endif; ?>
                            <td>
                                <div class="filename">
                                    <a href="?p=<?php echo urlencode(trim(FM_PATH . '/' . $f, '/')) ?>" class="file-link-main">
                                        <span class="file-icon-pill is-folder"><i class="<?php echo $img ?>"></i></span>
                                        <span class="file-name-text"><?php echo fm_convert_win(fm_enc($f)) ?></span>
                                    </a><?php echo($is_link ? ' &rarr; <i>' . readlink($path . '/' . $f) . '</i>' : '') ?>
                                </div>
                            </td>
                            <td data-sort="a-<?php echo str_pad($filesize_raw, 18, "0", STR_PAD_LEFT);?>">
                                <span class="size-badge is-folder-badge"><?php echo $filesize; ?></span>
                            </td>
                            <td data-sort="a-<?php echo $modif_raw;?>" class="date-cell"><?php echo $modif ?></td>
                            <?php if (!FM_IS_WIN && !$hide_Cols): ?>
                                <td><?php if (!FM_READONLY): ?><a title="Change Permissions" href="?p=<?php echo urlencode(FM_PATH) ?>&amp;chmod=<?php echo urlencode($f) ?>"><?php echo $perms ?></a><?php else: ?><?php echo $perms ?><?php endif; ?>
                                </td>
                                <td><?php echo $owner['name'] . ':' . $group['name'] ?></td>
                            <?php endif; ?>
                            <td class="inline-actions text-right"><?php if (!FM_READONLY): ?>
                                    <a class="act-btn act-del" title="<?php echo lng('Delete')?>" href="?p=<?php echo urlencode(FM_PATH) ?>&amp;del=<?php echo urlencode($f) ?>" onclick="return confirm('<?php echo lng('Delete').' '.lng('Folder').'?'; ?>\n \n ( <?php echo urlencode($f) ?> )');"><i class="fas fa-trash-alt" aria-hidden="true"></i></a>
                                    <a class="act-btn" title="<?php echo lng('Rename')?>" href="#" onclick="rename('<?php echo fm_enc(addslashes(FM_PATH)) ?>', '<?php echo fm_enc(addslashes($f)) ?>');return false;"><i class="fas fa-edit" aria-hidden="true"></i></a>
                                    <a class="act-btn" title="<?php echo lng('CopyTo')?>..." href="?p=&amp;copy=<?php echo urlencode(trim(FM_PATH . '/' . $f, '/')) ?>"><i class="fas fa-copy" aria-hidden="true"></i></a>
                                <?php endif; ?>
                                <a class="act-btn" title="<?php echo lng('DirectLink')?>" href="<?php echo fm_enc(FM_ROOT_URL . (FM_PATH != '' ? '/' . FM_PATH : '') . '/' . $f . '/') ?>" target="_blank"><i class="fas fa-external-link-alt" aria-hidden="true"></i></a>
                            </td>
                        </tr>
                        <?php
                        flush();
                        $ii++;
                    }
                    $ik = 6070;
                    foreach ($files as $f) {
                        $is_link = is_link($path . '/' . $f);
                        $img = $is_link ? 'fa fa-file-text-o' : fm_get_file_icon_class($path . '/' . $f);
                        $modif_raw = filemtime($path . '/' . $f);
                        $modif = date(FM_DATETIME_FORMAT, $modif_raw);
                        $filesize_raw = fm_get_size($path . '/' . $f);
                        $filesize = fm_get_filesize($filesize_raw);
                        $filelink = '?p=' . urlencode(FM_PATH) . '&amp;view=' . urlencode($f);
                        $all_files_size += $filesize_raw;
                        $file_cat = oasis_file_category($f);
                        $perms = substr(decoct(fileperms($path . '/' . $f)), -4);
                        if (function_exists('posix_getpwuid') && function_exists('posix_getgrgid')) {
                            $owner = posix_getpwuid(fileowner($path . '/' . $f));
                            $group = posix_getgrgid(filegroup($path . '/' . $f));
                        } else {
                            $owner = array('name' => '?');
                            $group = array('name' => '?');
                        }
                        ?>
                        <tr data-category="<?php echo $file_cat; ?>">
                            <?php if (!FM_READONLY): ?>
                                <td class="custom-checkbox-td">
                                <div class="custom-control custom-checkbox">
                                    <input type="checkbox" class="custom-control-input" id="<?php echo $ik ?>" name="file[]" value="<?php echo fm_enc($f) ?>">
                                    <label class="custom-control-label" for="<?php echo $ik ?>"></label>
                                </div>
                                </td><?php endif; ?>
                            <td>
                                <div class="filename">
                                <?php
                                   if (in_array(strtolower(pathinfo($f, PATHINFO_EXTENSION)), array('gif', 'jpg', 'jpeg', 'png', 'bmp', 'ico', 'svg', 'webp', 'avif'))): ?>
                                        <?php $imagePreview = fm_enc(FM_ROOT_URL . (FM_PATH != '' ? '/' . FM_PATH : '') . '/' . $f); ?>
                                        <a href="<?php echo $filelink ?>" data-preview-image="<?php echo $imagePreview ?>" title="<?php echo fm_enc($f) ?>" class="file-link-main">
                                   <?php else: ?>
                                        <a href="<?php echo $filelink ?>" title="<?php echo fm_enc($f) ?>" class="file-link-main">
                                    <?php endif; ?>
                                            <span class="file-icon-pill cat-<?php echo $file_cat; ?>"><i class="<?php echo $img ?>"></i></span>
                                            <span class="file-name-text"><?php echo fm_convert_win(fm_enc($f)) ?></span>
                                        </a>
                                        <?php echo($is_link ? ' &rarr; <i>' . readlink($path . '/' . $f) . '</i>' : '') ?>
                                </div>
                            </td>
                            <td data-sort="b-<?php echo str_pad($filesize_raw, 18, "0", STR_PAD_LEFT); ?>"><span class="size-badge" title="<?php printf('%s bytes', $filesize_raw) ?>">
                                <?php echo $filesize; ?>
                                </span></td>
                            <td data-sort="b-<?php echo $modif_raw;?>" class="date-cell"><?php echo $modif ?></td>
                            <?php if (!FM_IS_WIN && !$hide_Cols): ?>
                                <td><?php if (!FM_READONLY): ?><a title="<?php echo 'Change Permissions' ?>" href="?p=<?php echo urlencode(FM_PATH) ?>&amp;chmod=<?php echo urlencode($f) ?>"><?php echo $perms ?></a><?php else: ?><?php echo $perms ?><?php endif; ?>
                                </td>
                                <td><?php echo fm_enc($owner['name'] . ':' . $group['name']) ?></td>
                            <?php endif; ?>
                            <td class="inline-actions text-right">
                                <a class="act-btn" title="<?php echo lng('Preview') ?>" href="<?php echo $filelink.'&quickView=1'; ?>" data-toggle="lightbox" data-gallery="tiny-gallery" data-title="<?php echo fm_convert_win(fm_enc($f)) ?>" data-max-width="100%" data-width="100%"><i class="fas fa-eye"></i></a>
                                <?php if (!FM_READONLY): ?>
                                    <a class="act-btn act-del" title="<?php echo lng('Delete') ?>" href="?p=<?php echo urlencode(FM_PATH) ?>&amp;del=<?php echo urlencode($f) ?>" onclick="return confirm('<?php echo lng('Delete').' '.lng('File').'?'; ?>\n \n ( <?php echo urlencode($f) ?> )');"><i class="fas fa-trash-alt"></i></a>
                                    <a class="act-btn" title="<?php echo lng('Rename') ?>" href="#" onclick="rename('<?php echo fm_enc(addslashes(FM_PATH)) ?>', '<?php echo fm_enc(addslashes($f)) ?>');return false;"><i class="fas fa-edit"></i></a>
                                    <a class="act-btn" title="<?php echo lng('CopyTo') ?>..."
                                       href="?p=<?php echo urlencode(FM_PATH) ?>&amp;copy=<?php echo urlencode(trim(FM_PATH . '/' . $f, '/')) ?>"><i class="fas fa-copy"></i></a>
                                <?php endif; ?>
                                <a class="act-btn" title="<?php echo lng('DirectLink') ?>" href="<?php echo fm_enc(FM_ROOT_URL . (FM_PATH != '' ? '/' . FM_PATH : '') . '/' . $f) ?>" target="_blank"><i class="fas fa-external-link-alt"></i></a>
                                <a class="act-btn act-dl" title="<?php echo lng('Download') ?>" href="?p=<?php echo urlencode(FM_PATH) ?>&amp;dl=<?php echo urlencode($f) ?>"><i class="fas fa-download"></i></a>
                            </td>
                        </tr>
                        <?php
                        flush();
                        $ik++;
                    }

                    if (empty($folders) && empty($files)) {
                        ?>
                        <tfoot>
                            <tr><?php if (!FM_READONLY): ?>
                                    <td></td><?php endif; ?>
                                <td colspan="<?php echo (!FM_IS_WIN && !$hide_Cols) ? '6' : '4' ?>" class="text-center py-4 text-muted">
                                    <i class="fas fa-folder-open" style="font-size:24px;opacity:.4;display:block;margin-bottom:6px;"></i>
                                    <em><?php echo lng('Folder is empty') ?></em>
                                </td>
                            </tr>
                        </tfoot>
                        <?php
                    } else {
                        ?>
                        <tfoot>
                            <tr class="table-summary-row"><?php if (!FM_READONLY): ?>
                                    <td></td><?php endif; ?>
                                <td colspan="<?php echo (!FM_IS_WIN && !$hide_Cols) ? '6' : '4' ?>">
                                    <div class="table-footer-summary">
                                        <span><?php echo lng('FullSize') ?>: <strong><?php echo fm_get_filesize($all_files_size); ?></strong></span>
                                        <span><?php echo lng('File') ?>: <strong><?php echo $num_files; ?></strong></span>
                                        <span><?php echo lng('Folder') ?>: <strong><?php echo $num_folders; ?></strong></span>
                                        <span><?php echo lng('PartitionSize') ?>: <strong><?php echo fm_get_filesize($disk_free_bytes); ?></strong> <?php echo lng('FreeOf') ?> <strong><?php echo fm_get_filesize($disk_total_bytes); ?></strong></span>
                                    </div>
                                </td>
                            </tr>
                        </tfoot>
                        <?php
                    }
                    ?>
                </table>
            </div>

            <!-- Bulk Actions Footer Bar -->
            <div class="explorer-footer-bar">
                <?php if (!FM_READONLY): ?>
                <div class="bulk-actions-group">
                    <a href="#/select-all" class="btn-bulk" onclick="select_all();return false;"><i class="fas fa-check-square"></i> <?php echo lng('SelectAll') ?></a>
                    <a href="#/unselect-all" class="btn-bulk" onclick="unselect_all();return false;"><i class="fas fa-minus-square"></i> <?php echo lng('UnSelectAll') ?></a>
                    <a href="#/invert-all" class="btn-bulk" onclick="invert_all();return false;"><i class="fas fa-random"></i> <?php echo lng('InvertSelection') ?></a>
                    <span class="bulk-sep"></span>
                    <input type="submit" class="hidden" name="delete" id="a-delete" value="Delete" onclick="return confirm('<?php echo lng('Delete selected files and folders?'); ?>')">
                    <a href="javascript:document.getElementById('a-delete').click();" class="btn-bulk btn-bulk-danger"><i class="fas fa-trash-alt"></i> <?php echo lng('Delete') ?></a>
                    <input type="submit" class="hidden" name="zip" id="a-zip" value="zip" onclick="return confirm('<?php echo lng('Create archive?'); ?>')">
                    <a href="javascript:document.getElementById('a-zip').click();" class="btn-bulk"><i class="fas fa-file-archive"></i> <?php echo lng('Zip') ?></a>
                    <input type="submit" class="hidden" name="tar" id="a-tar" value="tar" onclick="return confirm('<?php echo lng('Create archive?'); ?>')">
                    <a href="javascript:document.getElementById('a-tar').click();" class="btn-bulk"><i class="fas fa-box"></i> <?php echo lng('Tar') ?></a>
                    <input type="submit" class="hidden" name="copy" id="a-copy" value="Copy">
                    <a href="javascript:document.getElementById('a-copy').click();" class="btn-bulk"><i class="fas fa-copy"></i> <?php echo lng('Copy') ?></a>
                </div>
                <?php else: ?>
                <div class="bulk-actions-group text-muted" style="font-size:12px;">
                    <i class="fas fa-eye"></i> Read-only session &mdash; browse, preview, and download files.
                </div>
                <?php endif; ?>
                <div class="explorer-brand-foot">
                    <strong>Oasis File Manager</strong> &mdash; Tech4Youth | TEAM B
                </div>
            </div>

        </form>
    </div>
</div>

<?php
fm_show_footer();

//--- END

// Functions

/**
 * Check if the filename is allowed.
 * @param string $filename
 * @return bool
 */
function fm_is_file_allowed($filename)
{
    // By default, no file is allowed
    $allowed = false;

    if (FM_EXTENSION) {
        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));

        if (in_array($ext, explode(',', strtolower(FM_EXTENSION)))) {
            $allowed = true;
        }
    }

    return $allowed;
}

/**
 * Delete  file or folder (recursively)
 * @param string $path
 * @return bool
 */
function fm_rdelete($path)
{
    if (is_link($path)) {
        return unlink($path);
    } elseif (is_dir($path)) {
        $objects = scandir($path);
        $ok = true;
        if (is_array($objects)) {
            foreach ($objects as $file) {
                if ($file != '.' && $file != '..') {
                    if (!fm_rdelete($path . '/' . $file)) {
                        $ok = false;
                    }
                }
            }
        }
        return ($ok) ? rmdir($path) : false;
    } elseif (is_file($path)) {
        return unlink($path);
    }
    return false;
}

/**
 * Recursive chmod
 * @param string $path
 * @param int $filemode
 * @param int $dirmode
 * @return bool
 * @todo Will use in mass chmod
 */
function fm_rchmod($path, $filemode, $dirmode)
{
    if (is_dir($path)) {
        if (!chmod($path, $dirmode)) {
            return false;
        }
        $objects = scandir($path);
        if (is_array($objects)) {
            foreach ($objects as $file) {
                if ($file != '.' && $file != '..') {
                    if (!fm_rchmod($path . '/' . $file, $filemode, $dirmode)) {
                        return false;
                    }
                }
            }
        }
        return true;
    } elseif (is_link($path)) {
        return true;
    } elseif (is_file($path)) {
        return chmod($path, $filemode);
    }
    return false;
}

/**
 * Check the file extension which is allowed or not
 * @param string $filename
 * @return bool
 */
function fm_is_valid_ext($filename)
{
    $allowed = (FM_FILE_EXTENSION) ? explode(',', FM_FILE_EXTENSION) : false;

    $ext = pathinfo($filename, PATHINFO_EXTENSION);
    $isFileAllowed = ($allowed) ? in_array($ext, $allowed) : true;

    return ($isFileAllowed) ? true : false;
}

/**
 * Safely rename
 * @param string $old
 * @param string $new
 * @return bool|null
 */
function fm_rename($old, $new)
{
    $isFileAllowed = fm_is_valid_ext($new);

    if(!$isFileAllowed) return false;

    return (!file_exists($new) && file_exists($old)) ? rename($old, $new) : null;
}

/**
 * Copy file or folder (recursively).
 * @param string $path
 * @param string $dest
 * @param bool $upd Update files
 * @param bool $force Create folder with same names instead file
 * @return bool
 */
function fm_rcopy($path, $dest, $upd = true, $force = true)
{
    if (is_dir($path)) {
        if (!fm_mkdir($dest, $force)) {
            return false;
        }
        $objects = scandir($path);
        $ok = true;
        if (is_array($objects)) {
            foreach ($objects as $file) {
                if ($file != '.' && $file != '..') {
                    if (!fm_rcopy($path . '/' . $file, $dest . '/' . $file)) {
                        $ok = false;
                    }
                }
            }
        }
        return $ok;
    } elseif (is_file($path)) {
        return fm_copy($path, $dest, $upd);
    }
    return false;
}

/**
 * Safely create folder
 * @param string $dir
 * @param bool $force
 * @return bool
 */
function fm_mkdir($dir, $force)
{
    if (file_exists($dir)) {
        if (is_dir($dir)) {
            return $dir;
        } elseif (!$force) {
            return false;
        }
        unlink($dir);
    }
    return mkdir($dir, 0777, true);
}

/**
 * Safely copy file
 * @param string $f1
 * @param string $f2
 * @param bool $upd Indicates if file should be updated with new content
 * @return bool
 */
function fm_copy($f1, $f2, $upd)
{
    $time1 = filemtime($f1);
    if (file_exists($f2)) {
        $time2 = filemtime($f2);
        if ($time2 >= $time1 && $upd) {
            return false;
        }
    }
    $ok = copy($f1, $f2);
    if ($ok) {
        touch($f2, $time1);
    }
    return $ok;
}

/**
 * Get mime type
 * @param string $file_path
 * @return mixed|string
 */
function fm_get_mime_type($file_path)
{
    if (function_exists('finfo_open')) {
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $mime = finfo_file($finfo, $file_path);
        finfo_close($finfo);
        return $mime;
    } elseif (function_exists('mime_content_type')) {
        return mime_content_type($file_path);
    } elseif (!stristr(ini_get('disable_functions'), 'shell_exec')) {
        $file = escapeshellarg($file_path);
        $mime = shell_exec('file -bi ' . $file);
        return $mime;
    } else {
        return '--';
    }
}

/**
 * HTTP Redirect
 * @param string $url
 * @param int $code
 */
function fm_redirect($url, $code = 302)
{
    header('Location: ' . $url, true, $code);
    exit;
}

/**
 * Path traversal prevention and clean the url
 * It replaces (consecutive) occurrences of / and \\ with whatever is in DIRECTORY_SEPARATOR, and processes /. and /.. fine.
 * @param $path
 * @return string
 */
function get_absolute_path($path) {
    $path = str_replace(array('/', '\\'), DIRECTORY_SEPARATOR, $path);
    $parts = array_filter(explode(DIRECTORY_SEPARATOR, $path), 'strlen');
    $absolutes = array();
    foreach ($parts as $part) {
        if ('.' == $part) continue;
        if ('..' == $part) {
            array_pop($absolutes);
        } else {
            $absolutes[] = $part;
        }
    }
    return implode(DIRECTORY_SEPARATOR, $absolutes);
}

/**
 * Clean path
 * @param string $path
 * @return string
 */
function fm_clean_path($path, $trim = true)
{
    $path = $trim ? trim($path) : $path;
    $path = trim($path, '\\/');
    $path = str_replace(array('../', '..\\'), '', $path);
    $path =  get_absolute_path($path);
    if ($path == '..') {
        $path = '';
    }
    return str_replace('\\', '/', $path);
}

/**
 * Get parent path
 * @param string $path
 * @return bool|string
 */
function fm_get_parent_path($path)
{
    $path = fm_clean_path($path);
    if ($path != '') {
        $array = explode('/', $path);
        if (count($array) > 1) {
            $array = array_slice($array, 0, -1);
            return implode('/', $array);
        }
        return '';
    }
    return false;
}

/**
 * Check file is in exclude list
 * @param string $file
 * @return bool
 */
function fm_is_exclude_items($file) {
    $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));
    if (isset($exclude_items) and sizeof($exclude_items)) {
        unset($exclude_items);
    }

    $exclude_items = FM_EXCLUDE_ITEMS;
    if (version_compare(PHP_VERSION, '7.0.0', '<')) {
        $exclude_items = unserialize($exclude_items);
    }
    if (!in_array($file, $exclude_items) && !in_array("*.$ext", $exclude_items)) {
        return true;
    }
    return false;
}

/**
 * get language translations from json file
 * @param int $tr
 * @return array
 */
function fm_get_translations($tr) {
    try {
        $content = @file_get_contents('translation.json');
        if($content !== FALSE) {
            $lng = json_decode($content, TRUE);
            global $lang_list;
            foreach ($lng["language"] as $key => $value)
            {
                $code = $value["code"];
                $lang_list[$code] = $value["name"];
                if ($tr)
                    $tr[$code] = $value["translation"];
            }
            return $tr;
        }

    }
    catch (Exception $e) {
        echo $e;
    }
}

/**
 * @param $file
 * Recover all file sizes larger than > 2GB.
 * Works on php 32bits and 64bits and supports linux
 * @return int|string
 */
function fm_get_size($file)
{
    static $iswin;
    static $isdarwin;
    if (!isset($iswin)) {
        $iswin = (strtoupper(substr(PHP_OS, 0, 3)) == 'WIN');
    }
    if (!isset($isdarwin)) {
        $isdarwin = (strtoupper(substr(PHP_OS, 0)) == "DARWIN");
    }

    static $exec_works;
    if (!isset($exec_works)) {
        $exec_works = (function_exists('exec') && !ini_get('safe_mode') && @exec('echo EXEC') == 'EXEC');
    }

    // try a shell command
    if ($exec_works) {
        $arg = escapeshellarg($file);
        $cmd = ($iswin) ? "for %F in (\"$file\") do @echo %~zF" : ($isdarwin ? "stat -f%z $arg" : "stat -c%s $arg");
        @exec($cmd, $output);
        if (is_array($output) && ctype_digit($size = trim(implode("\n", $output)))) {
            return $size;
        }
    }

    // try the Windows COM interface
    if ($iswin && class_exists("COM")) {
        try {
            $fsobj = new COM('Scripting.FileSystemObject');
            $f = $fsobj->GetFile( realpath($file) );
            $size = $f->Size;
        } catch (Exception $e) {
            $size = null;
        }
        if (ctype_digit($size)) {
            return $size;
        }
    }

    // if all else fails
    return filesize($file);
}

/**
 * Get nice filesize
 * @param int $size
 * @return string
 */
function fm_get_filesize($size)
{
    $size = (float) $size;
    $units = array('B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB', 'ZB', 'YB');
    $power = $size > 0 ? floor(log($size, 1024)) : 0;
    return sprintf('%s %s', round($size / pow(1024, $power), 2), $units[$power]);
}

/**
 * Get director total size
 * @param string $directory
 * @return int
 */
function fm_get_directorysize($directory) {
    global $calc_folder;
    if ($calc_folder==true) { //  Slower output
      $size = 0;  $count= 0;  $dirCount= 0;
    foreach(new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory)) as $file)
    if ($file->isFile())
        {   $size+=$file->getSize();
            $count++;
        }
    else if ($file->isDir()) { $dirCount++; }
    // return [$size, $count, $dirCount];
    return $size;
    }
    else return 'Folder'; //  Quick output
}

/**
 * Get info about zip archive
 * @param string $path
 * @return array|bool
 */
function fm_get_zif_info($path, $ext) {
    if ($ext == 'zip' && function_exists('zip_open')) {
        $arch = zip_open($path);
        if ($arch) {
            $filenames = array();
            while ($zip_entry = zip_read($arch)) {
                $zip_name = zip_entry_name($zip_entry);
                $zip_folder = substr($zip_name, -1) == '/';
                $filenames[] = array(
                    'name' => $zip_name,
                    'filesize' => zip_entry_filesize($zip_entry),
                    'compressed_size' => zip_entry_compressedsize($zip_entry),
                    'folder' => $zip_folder
                    //'compression_method' => zip_entry_compressionmethod($zip_entry),
                );
            }
            zip_close($arch);
            return $filenames;
        }
    } elseif($ext == 'tar' && class_exists('PharData')) {
        $archive = new PharData($path);
        $filenames = array();
        foreach(new RecursiveIteratorIterator($archive) as $file) {
            $parent_info = $file->getPathInfo();
            $zip_name = str_replace("phar://".$path, '', $file->getPathName());
            $zip_name = substr($zip_name, ($pos = strpos($zip_name, '/')) !== false ? $pos + 1 : 0);
            $zip_folder = $parent_info->getFileName();
            $zip_info = new SplFileInfo($file);
            $filenames[] = array(
                'name' => $zip_name,
                'filesize' => $zip_info->getSize(),
                'compressed_size' => $file->getCompressedSize(),
                'folder' => $zip_folder
            );
        }
        return $filenames;
    }
    return false;
}

/**
 * Encode html entities
 * @param string $text
 * @return string
 */
function fm_enc($text)
{
    return htmlspecialchars($text, ENT_QUOTES, 'UTF-8');
}

/**
 * Prevent XSS attacks
 * @param string $text
 * @return string
 */
function fm_isvalid_filename($text) {
    return (strpbrk($text, '/?%*:|"<>') === FALSE) ? true : false;
}

/**
 * Save message in session
 * @param string $msg
 * @param string $status
 */
function fm_set_msg($msg, $status = 'ok')
{
    $_SESSION[FM_SESSION_ID]['message'] = $msg;
    $_SESSION[FM_SESSION_ID]['status'] = $status;
}

/**
 * Check if string is in UTF-8
 * @param string $string
 * @return int
 */
function fm_is_utf8($string)
{
    return preg_match('//u', $string);
}

/**
 * Convert file name to UTF-8 in Windows
 * @param string $filename
 * @return string
 */
function fm_convert_win($filename)
{
    if (FM_IS_WIN && function_exists('iconv')) {
        $filename = iconv(FM_ICONV_INPUT_ENC, 'UTF-8//IGNORE', $filename);
    }
    return $filename;
}

/**
 * @param $obj
 * @return array
 */
function fm_object_to_array($obj)
{
    if (!is_object($obj) && !is_array($obj)) {
        return $obj;
    }
    if (is_object($obj)) {
        $obj = get_object_vars($obj);
    }
    return array_map('fm_object_to_array', $obj);
}

/**
 * Get CSS classname for file
 * @param string $path
 * @return string
 */
function fm_get_file_icon_class($path)
{
    // get extension
    $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));

    switch ($ext) {
        case 'ico':
        case 'gif':
        case 'jpg':
        case 'jpeg':
        case 'jpc':
        case 'jp2':
        case 'jpx':
        case 'xbm':
        case 'wbmp':
        case 'png':
        case 'bmp':
        case 'tif':
        case 'tiff':
        case 'webp':
        case 'avif':
        case 'svg':
            $img = 'fa fa-picture-o';
            break;
        case 'passwd':
        case 'ftpquota':
        case 'sql':
        case 'js':
        case 'json':
        case 'sh':
        case 'config':
        case 'twig':
        case 'tpl':
        case 'md':
        case 'gitignore':
        case 'c':
        case 'cpp':
        case 'cs':
        case 'py':
        case 'rs':
        case 'map':
        case 'lock':
        case 'dtd':
            $img = 'fa fa-file-code-o';
            break;
        case 'txt':
        case 'ini':
        case 'conf':
        case 'log':
        case 'htaccess':
            $img = 'fa fa-file-text-o';
            break;
        case 'css':
        case 'less':
        case 'sass':
        case 'scss':
            $img = 'fa fa-css3';
            break;
        case 'bz2':
        case 'zip':
        case 'rar':
        case 'gz':
        case 'tar':
        case '7z':
        case 'xz':
            $img = 'fa fa-file-archive-o';
            break;
        case 'php':
        case 'php4':
        case 'php5':
        case 'phps':
        case 'phtml':
            $img = 'fa fa-code';
            break;
        case 'htm':
        case 'html':
        case 'shtml':
        case 'xhtml':
            $img = 'fa fa-html5';
            break;
        case 'xml':
        case 'xsl':
            $img = 'fa fa-file-excel-o';
            break;
        case 'wav':
        case 'mp3':
        case 'mp2':
        case 'm4a':
        case 'aac':
        case 'ogg':
        case 'oga':
        case 'wma':
        case 'mka':
        case 'flac':
        case 'ac3':
        case 'tds':
            $img = 'fa fa-music';
            break;
        case 'm3u':
        case 'm3u8':
        case 'pls':
        case 'cue':
        case 'xspf':
            $img = 'fa fa-headphones';
            break;
        case 'avi':
        case 'mpg':
        case 'mpeg':
        case 'mp4':
        case 'm4v':
        case 'flv':
        case 'f4v':
        case 'ogm':
        case 'ogv':
        case 'mov':
        case 'mkv':
        case '3gp':
        case 'asf':
        case 'wmv':
            $img = 'fa fa-file-video-o';
            break;
        case 'eml':
        case 'msg':
            $img = 'fa fa-envelope-o';
            break;
        case 'xls':
        case 'xlsx':
        case 'ods':
            $img = 'fa fa-file-excel-o';
            break;
        case 'csv':
            $img = 'fa fa-file-text-o';
            break;
        case 'bak':
        case 'swp':
            $img = 'fa fa-clipboard';
            break;
        case 'doc':
        case 'docx':
        case 'odt':
            $img = 'fa fa-file-word-o';
            break;
        case 'ppt':
        case 'pptx':
            $img = 'fa fa-file-powerpoint-o';
            break;
        case 'ttf':
        case 'ttc':
        case 'otf':
        case 'woff':
        case 'woff2':
        case 'eot':
        case 'fon':
            $img = 'fa fa-font';
            break;
        case 'pdf':
            $img = 'fa fa-file-pdf-o';
            break;
        case 'psd':
        case 'ai':
        case 'eps':
        case 'fla':
        case 'swf':
            $img = 'fa fa-file-image-o';
            break;
        case 'exe':
        case 'msi':
            $img = 'fa fa-file-o';
            break;
        case 'bat':
            $img = 'fa fa-terminal';
            break;
        default:
            $img = 'fa fa-info-circle';
    }

    return $img;
}

/**
 * Get image files extensions
 * @return array
 */
function fm_get_image_exts()
{
    return array('ico', 'gif', 'jpg', 'jpeg', 'jpc', 'jp2', 'jpx', 'xbm', 'wbmp', 'png', 'bmp', 'tif', 'tiff', 'psd', 'svg', 'webp', 'avif');
}

/**
 * Get video files extensions
 * @return array
 */
function fm_get_video_exts()
{
    return array('avi', 'webm', 'wmv', 'mp4', 'm4v', 'ogm', 'ogv', 'mov', 'mkv');
}

/**
 * Get audio files extensions
 * @return array
 */
function fm_get_audio_exts()
{
    return array('wav', 'mp3', 'ogg', 'm4a');
}

/**
 * Get text file extensions
 * @return array
 */
function fm_get_text_exts()
{
    return array(
        'txt', 'css', 'ini', 'conf', 'log', 'htaccess', 'passwd', 'ftpquota', 'sql', 'js', 'json', 'sh', 'config',
        'php', 'php4', 'php5', 'phps', 'phtml', 'htm', 'html', 'shtml', 'xhtml', 'xml', 'xsl', 'm3u', 'm3u8', 'pls', 'cue',
        'eml', 'msg', 'csv', 'bat', 'twig', 'tpl', 'md', 'gitignore', 'less', 'sass', 'scss', 'c', 'cpp', 'cs', 'py',
        'map', 'lock', 'dtd', 'svg', 'scss', 'asp', 'aspx', 'asx', 'asmx', 'ashx', 'jsx', 'jsp', 'jspx', 'cfm', 'cgi'
    );
}

/**
 * Get mime types of text files
 * @return array
 */
function fm_get_text_mimes()
{
    return array(
        'application/xml',
        'application/javascript',
        'application/x-javascript',
        'image/svg+xml',
        'message/rfc822',
    );
}

/**
 * Get file names of text files w/o extensions
 * @return array
 */
function fm_get_text_names()
{
    return array(
        'license',
        'readme',
        'authors',
        'contributors',
        'changelog',
    );
}

/**
 * Get online docs viewer supported files extensions
 * @return array
 */
function fm_get_onlineViewer_exts()
{
    return array('doc', 'docx', 'xls', 'xlsx', 'pdf', 'ppt', 'pptx', 'ai', 'psd', 'dxf', 'xps', 'rar', 'odt', 'ods');
}

function fm_get_file_mimes($extension)
{
    $fileTypes['swf'] = 'application/x-shockwave-flash';
    $fileTypes['pdf'] = 'application/pdf';
    $fileTypes['exe'] = 'application/octet-stream';
    $fileTypes['zip'] = 'application/zip';
    $fileTypes['doc'] = 'application/msword';
    $fileTypes['xls'] = 'application/vnd.ms-excel';
    $fileTypes['ppt'] = 'application/vnd.ms-powerpoint';
    $fileTypes['gif'] = 'image/gif';
    $fileTypes['png'] = 'image/png';
    $fileTypes['jpeg'] = 'image/jpg';
    $fileTypes['jpg'] = 'image/jpg';
    $fileTypes['webp'] = 'image/webp';
    $fileTypes['avif'] = 'image/avif';
    $fileTypes['rar'] = 'application/rar';

    $fileTypes['ra'] = 'audio/x-pn-realaudio';
    $fileTypes['ram'] = 'audio/x-pn-realaudio';
    $fileTypes['ogg'] = 'audio/x-pn-realaudio';

    $fileTypes['wav'] = 'video/x-msvideo';
    $fileTypes['wmv'] = 'video/x-msvideo';
    $fileTypes['avi'] = 'video/x-msvideo';
    $fileTypes['asf'] = 'video/x-msvideo';
    $fileTypes['divx'] = 'video/x-msvideo';

    $fileTypes['mp3'] = 'audio/mpeg';
    $fileTypes['mp4'] = 'audio/mpeg';
    $fileTypes['mpeg'] = 'video/mpeg';
    $fileTypes['mpg'] = 'video/mpeg';
    $fileTypes['mpe'] = 'video/mpeg';
    $fileTypes['mov'] = 'video/quicktime';
    $fileTypes['swf'] = 'video/quicktime';
    $fileTypes['3gp'] = 'video/quicktime';
    $fileTypes['m4a'] = 'video/quicktime';
    $fileTypes['aac'] = 'video/quicktime';
    $fileTypes['m3u'] = 'video/quicktime';

    $fileTypes['php'] = ['application/x-php'];
    $fileTypes['html'] = ['text/html'];
    $fileTypes['txt'] = ['text/plain'];
    //Unknown mime-types should be 'application/octet-stream'
    if(empty($fileTypes[$extension])) {
      $fileTypes[$extension] = ['application/octet-stream'];
    }
    return $fileTypes[$extension];
}

/**
 * This function scans the files and folder recursively, and return matching files
 * @param string $dir
 * @param string $filter
 * @return json
 */
 function scan($dir, $filter = '') {
    $path = FM_ROOT_PATH.'/'.$dir;
     if($dir) {
         $ite = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path));
         $rii = new RegexIterator($ite, "/(" . $filter . ")/i");

         $files = array();
         foreach ($rii as $file) {
             if (!$file->isDir()) {
                 $fileName = $file->getFilename();
                 $location = str_replace(FM_ROOT_PATH, '', $file->getPath());
                 $files[] = array(
                     "name" => $fileName,
                     "type" => "file",
                     "path" => $location,
                 );
             }
         }
         return $files;
     }
}

/*
Parameters: downloadFile(File Location, File Name,
max speed, is streaming
If streaming - videos will show as videos, images as images
instead of download prompt
https://stackoverflow.com/a/13821992/1164642
*/

function fm_download_file($fileLocation, $fileName, $chunkSize  = 1024)
{
    if (connection_status() != 0)
        return (false);
    $extension = pathinfo($fileName, PATHINFO_EXTENSION);

    $contentType = fm_get_file_mimes($extension);
    header("Cache-Control: public");
    header("Content-Transfer-Encoding: binary\n");
    header('Content-Type: $contentType');

    $contentDisposition = 'attachment';


    if (strstr($_SERVER['HTTP_USER_AGENT'], "MSIE")) {
        $fileName = preg_replace('/\./', '%2e', $fileName, substr_count($fileName, '.') - 1);
        header("Content-Disposition: $contentDisposition;filename=\"$fileName\"");
    } else {
        header("Content-Disposition: $contentDisposition;filename=\"$fileName\"");
    }

    header("Accept-Ranges: bytes");
    $range = 0;
    $size = filesize($fileLocation);

    if (isset($_SERVER['HTTP_RANGE'])) {
        list($a, $range) = explode("=", $_SERVER['HTTP_RANGE']);
        str_replace($range, "-", $range);
        $size2 = $size - 1;
        $new_length = $size - $range;
        header("HTTP/1.1 206 Partial Content");
        header("Content-Length: $new_length");
        header("Content-Range: bytes $range$size2/$size");
    } else {
        $size2 = $size - 1;
        header("Content-Range: bytes 0-$size2/$size");
        header("Content-Length: " . $size);
    }

    if ($size == 0) {
        die('Zero byte file! Aborting download');
    }
    @ini_set('magic_quotes_runtime', 0);
    $fp = fopen("$fileLocation", "rb");

    fseek($fp, $range);

    while (!feof($fp) and (connection_status() == 0)) {
        set_time_limit(0);
        print(@fread($fp, 1024*$chunkSize));
        flush();
        ob_flush();
        // sleep(1);
    }
    fclose($fp);

    return ((connection_status() == 0) and !connection_aborted());
}

function fm_get_theme() {
    $result = '';
    if(FM_THEME == "dark") {
        $result = "text-white bg-dark";
    }
    return $result;
}

/**
 * Class to work with zip files (using ZipArchive)
 */
class FM_Zipper
{
    private $zip;

    public function __construct()
    {
        $this->zip = new ZipArchive();
    }

    /**
     * Create archive with name $filename and files $files (RELATIVE PATHS!)
     * @param string $filename
     * @param array|string $files
     * @return bool
     */
    public function create($filename, $files)
    {
        $res = $this->zip->open($filename, ZipArchive::CREATE);
        if ($res !== true) {
            return false;
        }
        if (is_array($files)) {
            foreach ($files as $f) {
                if (!$this->addFileOrDir($f)) {
                    $this->zip->close();
                    return false;
                }
            }
            $this->zip->close();
            return true;
        } else {
            if ($this->addFileOrDir($files)) {
                $this->zip->close();
                return true;
            }
            return false;
        }
    }

    /**
     * Extract archive $filename to folder $path (RELATIVE OR ABSOLUTE PATHS)
     * @param string $filename
     * @param string $path
     * @return bool
     */
    public function unzip($filename, $path)
    {
        $res = $this->zip->open($filename);
        if ($res !== true) {
            return false;
        }
        if ($this->zip->extractTo($path)) {
            $this->zip->close();
            return true;
        }
        return false;
    }

    /**
     * Add file/folder to archive
     * @param string $filename
     * @return bool
     */
    private function addFileOrDir($filename)
    {
        if (is_file($filename)) {
            return $this->zip->addFile($filename);
        } elseif (is_dir($filename)) {
            return $this->addDir($filename);
        }
        return false;
    }

    /**
     * Add folder recursively
     * @param string $path
     * @return bool
     */
    private function addDir($path)
    {
        if (!$this->zip->addEmptyDir($path)) {
            return false;
        }
        $objects = scandir($path);
        if (is_array($objects)) {
            foreach ($objects as $file) {
                if ($file != '.' && $file != '..') {
                    if (is_dir($path . '/' . $file)) {
                        if (!$this->addDir($path . '/' . $file)) {
                            return false;
                        }
                    } elseif (is_file($path . '/' . $file)) {
                        if (!$this->zip->addFile($path . '/' . $file)) {
                            return false;
                        }
                    }
                }
            }
            return true;
        }
        return false;
    }
}

/**
 * Class to work with Tar files (using PharData)
 */
class FM_Zipper_Tar
{
    private $tar;

    public function __construct()
    {
        $this->tar = null;
    }

    /**
     * Create archive with name $filename and files $files (RELATIVE PATHS!)
     * @param string $filename
     * @param array|string $files
     * @return bool
     */
    public function create($filename, $files)
    {
        $this->tar = new PharData($filename);
        if (is_array($files)) {
            foreach ($files as $f) {
                if (!$this->addFileOrDir($f)) {
                    return false;
                }
            }
            return true;
        } else {
            if ($this->addFileOrDir($files)) {
                return true;
            }
            return false;
        }
    }

    /**
     * Extract archive $filename to folder $path (RELATIVE OR ABSOLUTE PATHS)
     * @param string $filename
     * @param string $path
     * @return bool
     */
    public function unzip($filename, $path)
    {
        $res = $this->tar->open($filename);
        if ($res !== true) {
            return false;
        }
        if ($this->tar->extractTo($path)) {
            return true;
        }
        return false;
    }

    /**
     * Add file/folder to archive
     * @param string $filename
     * @return bool
     */
    private function addFileOrDir($filename)
    {
        if (is_file($filename)) {
            try {
                $this->tar->addFile($filename);
                return true;
            } catch (Exception $e) {
                return false;
            }
        } elseif (is_dir($filename)) {
            return $this->addDir($filename);
        }
        return false;
    }

    /**
     * Add folder recursively
     * @param string $path
     * @return bool
     */
    private function addDir($path)
    {
        $objects = scandir($path);
        if (is_array($objects)) {
            foreach ($objects as $file) {
                if ($file != '.' && $file != '..') {
                    if (is_dir($path . '/' . $file)) {
                        if (!$this->addDir($path . '/' . $file)) {
                            return false;
                        }
                    } elseif (is_file($path . '/' . $file)) {
                        try {
                            $this->tar->addFile($path . '/' . $file);
                        } catch (Exception $e) {
                            return false;
                        }
                    }
                }
            }
            return true;
        }
        return false;
    }
}



/**
 * Save Configuration
 */
 class FM_Config
{
     var $data;

    function __construct()
    {
        global $root_path, $root_url, $CONFIG;
        $fm_url = $root_url.$_SERVER["PHP_SELF"];
        $this->data = array(
            'lang' => 'en',
            'error_reporting' => true,
            'show_hidden' => true
        );
        $data = false;
        if (strlen($CONFIG)) {
            $data = fm_object_to_array(json_decode($CONFIG));
        } else {
            $msg = 'Tiny File Manager<br>Error: Cannot load configuration';
            if (substr($fm_url, -1) == '/') {
                $fm_url = rtrim($fm_url, '/');
                $msg .= '<br>';
                $msg .= '<br>Seems like you have a trailing slash on the URL.';
                $msg .= '<br>Try this link: <a href="' . $fm_url . '">' . $fm_url . '</a>';
            }
            die($msg);
        }
        if (is_array($data) && count($data)) $this->data = $data;
        else $this->save();
    }

    function save()
    {
        $fm_file = __FILE__;
        $var_name = '$CONFIG';
        $var_value = var_export(json_encode($this->data), true);
        $config_string = "<?php" . chr(13) . chr(10) . "//Default Configuration".chr(13) . chr(10)."$var_name = $var_value;" . chr(13) . chr(10);
        if (is_writable($fm_file)) {
            $lines = file($fm_file);
            if ($fh = @fopen($fm_file, "w")) {
                @fputs($fh, $config_string, strlen($config_string));
                for ($x = 3; $x < count($lines); $x++) {
                    @fputs($fh, $lines[$x], strlen($lines[$x]));
                }
                @fclose($fh);
            }
        }
    }
}



//--- templates functions

/**
 * Show nav block
 * @param string $path
 */
function fm_show_nav_path($path)
{
    global $lang, $sticky_navbar;
    $path = fm_clean_path($path);
    $search_path = $path ? $path : '.';
    $logged_user = isset($_SESSION[FM_SESSION_ID]['logged']) ? $_SESSION[FM_SESSION_ID]['logged'] : '';
    $is_admin_user = ($logged_user === 'admin' && !FM_READONLY);

    $sb_path = defined('FM_ROOT_PATH') ? FM_ROOT_PATH : __DIR__;
    $sb_free = @disk_free_space($sb_path) ?: 0;
    $sb_total = @disk_total_space($sb_path) ?: 1;
    $sb_used = max(0, $sb_total - $sb_free);
    $sb_pct = round(($sb_used / $sb_total) * 100, 1);

    $ws_stats = isset($GLOBALS['oasis_workspace_stats']) ? $GLOBALS['oasis_workspace_stats'] : null;
    $is_main_view = !isset($_GET['upload']) && !isset($_GET['settings']) && !isset($_GET['help']) && !isset($_GET['view']) && !isset($_GET['edit']) && !isset($_GET['copy']) && !isset($_GET['chmod']);
    ?>
    <!-- ── Top Bar (Matches Security Dashboard) ── -->
    <header class="oasis-topbar <?php echo $sticky_navbar ? 'is-sticky' : ''; ?>">
        <div class="topbar-left">
            <button type="button" class="sidebar-toggle-btn" onclick="toggleOasisSidebar()" aria-label="Toggle sidebar">
                <i class="fas fa-bars"></i>
            </button>
            <a class="brand" href="?p=">
                <span class="brand-badge"><i class="fas fa-folder-open"></i></span>
                <span class="brand-text">
                    <?php echo lng('AppTitle') ?>
                    <small>Oasis Workspace</small>
                </span>
            </a>
        </div>

        <div class="topbar-search">
            <div class="oasis-search-box">
                <i class="fas fa-search search-ico"></i>
                <input type="text" id="search-addon" placeholder="Filter files in folder..." aria-label="<?php echo lng('Search') ?>">
                <a href="<?php echo fm_enc($search_path); ?>" id="js-search-modal" data-toggle="modal" data-target="#searchModal"
                   class="adv-search-btn" title="<?php echo lng('Advanced Search') ?>">
                    <i class="fas fa-sliders-h"></i> <span>Deep Search</span>
                </a>
            </div>
        </div>

        <div class="topbar-right">
            <?php if (!FM_READONLY): ?>
            <a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;upload" class="top-pill-btn d-none d-md-inline-flex" title="<?php echo lng('UploadingFiles') ?>">
                <i class="fas fa-cloud-upload-alt"></i> <span>Upload</span>
            </a>
            <a href="#createNewItem" data-toggle="modal" data-target="#createNewItem" class="top-pill-btn d-none d-lg-inline-flex" title="<?php echo lng('NewItem') ?>">
                <i class="fas fa-plus-circle"></i> <span><?php echo lng('NewItem') ?></span>
            </a>
            <?php endif; ?>

            <button type="button" onclick="toggleAppTheme()" id="app-theme-btn" class="top-pill-btn" title="Toggle dark/light mode">
                <i class="fas fa-moon" id="app-theme-icon"></i>
                <span id="app-theme-label" class="d-none d-sm-inline">Dark</span>
            </button>

            <?php if (FM_USE_AUTH): ?>
            <div class="dropdown">
                <a class="top-user-btn dropdown-toggle" id="navbarDropdownMenuLink-5" data-toggle="dropdown" aria-haspopup="true" aria-expanded="false" href="#">
                    <i class="fas fa-user-circle"></i>
                    <span class="d-none d-sm-inline"><?php echo htmlspecialchars($logged_user); ?></span>
                </a>
                <div class="dropdown-menu dropdown-menu-right oasis-dropdown" aria-labelledby="navbarDropdownMenuLink-5">
                    <div class="dropdown-user-head">
                        <strong><?php echo htmlspecialchars($logged_user); ?></strong>
                        <small><?php echo FM_READONLY ? 'Read-Only User' : 'Administrator'; ?></small>
                    </div>
                    <div class="dropdown-divider"></div>
                    <?php if ($is_admin_user): ?>
                    <a class="dropdown-item" href="dashboard.php" style="color:var(--oasis-primary);font-weight:600">
                        <i class="fas fa-shield-alt"></i> Security Dashboard
                    </a>
                    <?php endif; ?>
                    <?php if (!FM_READONLY): ?>
                    <a class="dropdown-item" href="?p=<?php echo urlencode(FM_PATH) ?>&amp;settings=1">
                        <i class="fas fa-cog"></i> <?php echo lng('Settings') ?>
                    </a>
                    <?php endif; ?>
                    <a class="dropdown-item" href="?p=<?php echo urlencode(FM_PATH) ?>&amp;help=2">
                        <i class="fas fa-question-circle"></i> <?php echo lng('Help') ?>
                    </a>
                    <div class="dropdown-divider"></div>
                    <a class="dropdown-item text-danger" href="?logout=1">
                        <i class="fas fa-sign-out-alt"></i> <?php echo lng('Logout') ?>
                    </a>
                </div>
            </div>
            <?php elseif (!FM_READONLY): ?>
            <a class="top-pill-btn" href="?p=<?php echo urlencode(FM_PATH) ?>&amp;settings=1">
                <i class="fas fa-cog"></i>
            </a>
            <?php endif; ?>
        </div>
    </header>

    <!-- ── Shell Layout: Sidebar + Main Content ── -->
    <div class="oasis-layout">
        <div class="sidebar-backdrop" id="oasis-sidebar-backdrop" onclick="toggleOasisSidebar()"></div>

        <aside class="oasis-sidebar" id="oasis-sidebar">
            <div class="sidebar-section">
                <div class="sidebar-label">Workspace</div>
                <a href="?p=" class="sb-link <?php echo ($is_main_view && $path === '') ? 'active' : ''; ?>">
                    <i class="fas fa-th-large"></i> <span>Dashboard &amp; Files</span>
                </a>
                <?php if (!FM_READONLY): ?>
                <a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;upload" class="sb-link <?php echo isset($_GET['upload']) ? 'active' : ''; ?>">
                    <i class="fas fa-cloud-upload-alt"></i> <span>Upload Files</span>
                </a>
                <a href="#createNewItem" data-toggle="modal" data-target="#createNewItem" class="sb-link" onclick="closeOasisSidebarOnMobile()">
                    <i class="fas fa-folder-plus"></i> <span>New Folder / File</span>
                </a>
                <?php endif; ?>
                <a href="<?php echo fm_enc($search_path); ?>" data-toggle="modal" data-target="#searchModal" class="sb-link" onclick="closeOasisSidebarOnMobile()">
                    <i class="fas fa-search"></i> <span>Advanced Search</span>
                </a>
            </div>

            <?php if ($is_main_view): ?>
            <div class="sidebar-section">
                <div class="sidebar-label">File Categories</div>
                <button type="button" class="sb-link sb-cat-btn active" data-filter="all" onclick="filterByCategory('all'); closeOasisSidebarOnMobile();">
                    <i class="fas fa-layer-group"></i> <span>All Items</span>
                    <?php if ($ws_stats): ?><span class="sb-count"><?php echo number_format($ws_stats['total_files'] + $ws_stats['total_folders']); ?></span><?php endif; ?>
                </button>
                <button type="button" class="sb-link sb-cat-btn" data-filter="folder" onclick="filterByCategory('folder'); closeOasisSidebarOnMobile();">
                    <i class="fas fa-folder" style="color:#00c853;"></i> <span>Folders</span>
                    <?php if ($ws_stats): ?><span class="sb-count"><?php echo number_format($ws_stats['total_folders']); ?></span><?php endif; ?>
                </button>
                <button type="button" class="sb-link sb-cat-btn" data-filter="documents" onclick="filterByCategory('documents'); closeOasisSidebarOnMobile();">
                    <i class="fas fa-file-alt" style="color:#1a73e8;"></i> <span>Documents</span>
                    <?php if ($ws_stats): ?><span class="sb-count"><?php echo number_format($ws_stats['categories']['documents']['count']); ?></span><?php endif; ?>
                </button>
                <button type="button" class="sb-link sb-cat-btn" data-filter="images" onclick="filterByCategory('images'); closeOasisSidebarOnMobile();">
                    <i class="fas fa-image" style="color:#00c853;"></i> <span>Images</span>
                    <?php if ($ws_stats): ?><span class="sb-count"><?php echo number_format($ws_stats['categories']['images']['count']); ?></span><?php endif; ?>
                </button>
                <button type="button" class="sb-link sb-cat-btn" data-filter="code" onclick="filterByCategory('code'); closeOasisSidebarOnMobile();">
                    <i class="fas fa-code" style="color:#7c3aed;"></i> <span>Code &amp; Web</span>
                    <?php if ($ws_stats): ?><span class="sb-count"><?php echo number_format($ws_stats['categories']['code']['count']); ?></span><?php endif; ?>
                </button>
                <button type="button" class="sb-link sb-cat-btn" data-filter="archives" onclick="filterByCategory('archives'); closeOasisSidebarOnMobile();">
                    <i class="fas fa-file-archive" style="color:#f59e0b;"></i> <span>Archives</span>
                    <?php if ($ws_stats): ?><span class="sb-count"><?php echo number_format($ws_stats['categories']['archives']['count']); ?></span><?php endif; ?>
                </button>
                <button type="button" class="sb-link sb-cat-btn" data-filter="media" onclick="filterByCategory('media'); closeOasisSidebarOnMobile();">
                    <i class="fas fa-photo-video" style="color:#ec4899;"></i> <span>Media</span>
                    <?php if ($ws_stats): ?><span class="sb-count"><?php echo number_format($ws_stats['categories']['media']['count']); ?></span><?php endif; ?>
                </button>
            </div>
            <?php endif; ?>

            <div class="sidebar-section">
                <div class="sidebar-label">Administration</div>
                <?php if ($is_admin_user): ?>
                <a href="dashboard.php" class="sb-link sb-link-security">
                    <i class="fas fa-shield-alt"></i> <span>Security Dashboard</span>
                </a>
                <?php endif; ?>
                <?php if (!FM_READONLY): ?>
                <a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;settings=1" class="sb-link <?php echo isset($_GET['settings']) ? 'active' : ''; ?>">
                    <i class="fas fa-cog"></i> <span><?php echo lng('Settings') ?></span>
                </a>
                <?php endif; ?>
                <a href="?p=<?php echo urlencode(FM_PATH) ?>&amp;help=2" class="sb-link <?php echo isset($_GET['help']) ? 'active' : ''; ?>">
                    <i class="fas fa-question-circle"></i> <span><?php echo lng('Help') ?></span>
                </a>
            </div>

            <div class="sidebar-storage-box">
                <div class="sb-storage-head">
                    <span><i class="fas fa-database"></i> Disk Storage</span>
                    <strong><?php echo $sb_pct; ?>%</strong>
                </div>
                <div class="disk-track" style="height:8px;">
                    <div class="disk-fill <?php echo $sb_pct > 85 ? 'warn' : ''; ?>" style="width:<?php echo min(100, $sb_pct); ?>%;"></div>
                </div>
                <div class="sb-storage-sub">
                    <?php echo fm_get_filesize($sb_free); ?> free of <?php echo fm_get_filesize($sb_total); ?>
                </div>
            </div>
        </aside>

        <main class="oasis-main">
    <?php
}

/**
 * Show message from session
 */
function fm_show_message()
{
    if (isset($_SESSION[FM_SESSION_ID]['message'])) {
        $class = isset($_SESSION[FM_SESSION_ID]['status']) ? $_SESSION[FM_SESSION_ID]['status'] : 'ok';
        // Map class names to icons
        $icons = ['ok' => 'check-circle', 'error' => 'exclamation-circle', 'alert' => 'exclamation-triangle'];
        $icon  = isset($icons[$class]) ? $icons[$class] : 'info-circle';
        echo '<div class="oasis-alert ' . $class . '"><i class="fas fa-' . $icon . '"></i> ' . $_SESSION[FM_SESSION_ID]['message'] . '</div>';
        unset($_SESSION[FM_SESSION_ID]['message']);
        unset($_SESSION[FM_SESSION_ID]['status']);
    }
}

/**
 * Show page header in Login Form
 */
function fm_show_header_login()
{
header("Content-Type: text/html; charset=utf-8");
header("Expires: Sat, 26 Jul 1997 05:00:00 GMT");
header("Cache-Control: no-store, no-cache, must-revalidate, post-check=0, pre-check=0");
header("Pragma: no-cache");

global $lang, $root_url, $favicon_path;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
    <meta name="description" content="Oasis File Manager — Tech4Youth Mini Project">
    <meta name="robots" content="noindex, nofollow">
    <meta name="googlebot" content="noindex">
    <?php if($favicon_path) { echo '<link rel="icon" href="'.fm_enc($favicon_path).'" type="image/png">'; } ?>
    <title><?php echo fm_enc(APP_TITLE) ?> &mdash; Login</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/5.15.4/css/all.min.css">
    <style>
        /* ============================================================
           OASIS FILE MANAGER — LOGIN PAGE STYLES
           Tech4Youth Mini Project | TEAM B
           ============================================================ */
        :root {
            --oasis-primary:   #1a73e8;
            --oasis-secondary: #0d47a1;
            --oasis-accent:    #00c853;
            --oasis-danger:    #e53935;
            --oasis-bg:        #f0f4f8;
            --oasis-card:      #ffffff;
            --oasis-text:      #1c2b3a;
            --oasis-muted:     #6b7c93;
            --oasis-border:    #d8e2f0;
            --oasis-shadow:    0 10px 40px rgba(26,115,232,.15);
            --oasis-radius:    16px;
            --transition:      all .25s cubic-bezier(.4,0,.2,1);
        }
        [data-theme="dark"] {
            --oasis-bg:     #0f172a;
            --oasis-card:   #1e293b;
            --oasis-text:   #e2e8f0;
            --oasis-muted:  #94a3b8;
            --oasis-border: #334155;
            --oasis-shadow: 0 10px 40px rgba(0,0,0,.4);
        }

        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            font-family: 'Inter', system-ui, sans-serif;
            background: var(--oasis-bg);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            transition: var(--transition);
            padding: 20px;
        }

        /* ---- Animated background blobs ---- */
        body::before, body::after {
            content: '';
            position: fixed;
            border-radius: 50%;
            filter: blur(80px);
            opacity: .25;
            pointer-events: none;
            z-index: 0;
        }
        body::before {
            width: 500px; height: 500px;
            background: radial-gradient(circle, #1a73e8, #7c3aed);
            top: -120px; left: -120px;
        }
        body::after {
            width: 400px; height: 400px;
            background: radial-gradient(circle, #00c853, #1a73e8);
            bottom: -100px; right: -100px;
        }

        /* ---- Theme toggle ---- */
        #theme-toggle {
            position: fixed;
            top: 18px; right: 18px;
            background: var(--oasis-card);
            border: 1px solid var(--oasis-border);
            border-radius: 50px;
            padding: 8px 14px;
            font-size: 13px;
            font-weight: 500;
            color: var(--oasis-muted);
            cursor: pointer;
            display: flex; align-items: center; gap: 6px;
            transition: var(--transition);
            z-index: 999;
            box-shadow: 0 2px 8px rgba(0,0,0,.08);
        }
        #theme-toggle:hover { color: var(--oasis-primary); border-color: var(--oasis-primary); }

        /* ---- Login Card ---- */
        .login-wrap {
            position: relative;
            z-index: 1;
            width: 100%;
            max-width: 420px;
            animation: slideUp .5s cubic-bezier(.4,0,.2,1) both;
        }
        @keyframes slideUp {
            from { opacity:0; transform: translateY(28px); }
            to   { opacity:1; transform: translateY(0); }
        }

        .login-card {
            background: var(--oasis-card);
            border-radius: var(--oasis-radius);
            box-shadow: var(--oasis-shadow);
            padding: 40px 36px 32px;
            border: 1px solid var(--oasis-border);
            transition: var(--transition);
        }

        /* ---- Logo / Brand ---- */
        .login-brand {
            text-align: center;
            margin-bottom: 28px;
        }
        .login-brand .shield-icon {
            width: 68px; height: 68px;
            background: linear-gradient(135deg, var(--oasis-primary), #7c3aed);
            border-radius: 20px;
            display: flex; align-items: center; justify-content: center;
            margin: 0 auto 14px;
            box-shadow: 0 8px 24px rgba(26,115,232,.35);
            transition: var(--transition);
        }
        .login-brand .shield-icon:hover { transform: scale(1.05); }
        .login-brand .shield-icon i { font-size: 30px; color: #fff; }
        .login-brand h1 {
            font-size: 22px;
            font-weight: 700;
            color: var(--oasis-text);
            letter-spacing: -.3px;
            margin-bottom: 4px;
        }
        .login-brand p {
            font-size: 13px;
            color: var(--oasis-muted);
        }

        /* ---- Divider ---- */
        .oasis-divider {
            border: none;
            border-top: 1px solid var(--oasis-border);
            margin: 20px 0 24px;
        }

        /* ---- Form ---- */
        .form-label {
            font-size: 13px;
            font-weight: 600;
            color: var(--oasis-text);
            margin-bottom: 6px;
            display: block;
        }
        .input-group-oasis {
            position: relative;
            margin-bottom: 18px;
        }
        .input-group-oasis i {
            position: absolute;
            left: 14px; top: 50%;
            transform: translateY(-50%);
            color: var(--oasis-muted);
            font-size: 14px;
            pointer-events: none;
        }
        .input-group-oasis input {
            width: 100%;
            padding: 11px 14px 11px 40px;
            border: 2px solid var(--oasis-border);
            border-radius: 10px;
            font-size: 14px;
            font-family: inherit;
            background: var(--oasis-bg);
            color: var(--oasis-text);
            transition: var(--transition);
            outline: none;
        }
        .input-group-oasis input:focus {
            border-color: var(--oasis-primary);
            background: var(--oasis-card);
            box-shadow: 0 0 0 3px rgba(26,115,232,.12);
        }
        .input-group-oasis input::placeholder { color: var(--oasis-muted); }

        /* ---- Password toggle ---- */
        .pwd-toggle {
            position: absolute;
            right: 14px; top: 50%;
            transform: translateY(-50%);
            cursor: pointer;
            color: var(--oasis-muted);
            font-size: 14px;
            transition: var(--transition);
            pointer-events: all;
        }
        .pwd-toggle:hover { color: var(--oasis-primary); }

        /* ---- Alert messages ---- */
        .oasis-alert {
            padding: 10px 14px;
            border-radius: 10px;
            font-size: 13px;
            margin-bottom: 16px;
            display: flex; align-items: center; gap: 8px;
            font-weight: 500;
        }
        .oasis-alert.error   { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
        .oasis-alert.ok      { background: #f0fdf4; color: #15803d; border: 1px solid #bbf7d0; }
        .oasis-alert.alert   { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }
        .oasis-alert.lockout { background: #fff1f2; color: #be123c; border: 1px solid #fecdd3; }

        /* ---- Login button ---- */
        .btn-oasis-login {
            width: 100%;
            padding: 13px;
            background: linear-gradient(135deg, var(--oasis-primary), #7c3aed);
            color: #fff;
            border: none;
            border-radius: 10px;
            font-size: 15px;
            font-weight: 600;
            font-family: inherit;
            cursor: pointer;
            transition: var(--transition);
            display: flex; align-items: center; justify-content: center; gap: 8px;
            box-shadow: 0 4px 16px rgba(26,115,232,.35);
            margin-top: 8px;
        }
        .btn-oasis-login:hover:not(:disabled) {
            transform: translateY(-2px);
            box-shadow: 0 8px 24px rgba(26,115,232,.45);
        }
        .btn-oasis-login:active:not(:disabled) { transform: translateY(0); }
        .btn-oasis-login:disabled {
            background: #94a3b8;
            box-shadow: none;
            cursor: not-allowed;
        }

        /* ---- Security badge row ---- */
        .security-badges {
            display: flex;
            justify-content: center;
            gap: 10px;
            flex-wrap: wrap;
            margin-top: 20px;
        }
        .sec-badge {
            font-size: 11px;
            font-weight: 500;
            color: var(--oasis-muted);
            display: flex; align-items: center; gap: 4px;
            background: var(--oasis-bg);
            border: 1px solid var(--oasis-border);
            border-radius: 20px;
            padding: 4px 10px;
        }
        .sec-badge i { font-size: 10px; color: var(--oasis-accent); }

        /* ---- Footer ---- */
        .login-footer {
            text-align: center;
            margin-top: 22px;
            font-size: 12px;
            color: var(--oasis-muted);
        }
        .login-footer strong { color: var(--oasis-primary); }

        /* ---- Dark theme overrides ---- */
        [data-theme="dark"] .input-group-oasis input { background: #0f172a; }
        [data-theme="dark"] .input-group-oasis input:focus { background: #1e293b; }
        [data-theme="dark"] .oasis-alert.error   { background: #450a0a; color: #fca5a5; border-color: #7f1d1d; }
        [data-theme="dark"] .oasis-alert.ok      { background: #052e16; color: #86efac; border-color: #14532d; }
        [data-theme="dark"] .oasis-alert.lockout { background: #4c0519; color: #fda4af; border-color: #9f1239; }
        [data-theme="dark"] .sec-badge           { background: #0f172a; }

        /* ---- Responsive ---- */
        @media(max-width: 460px) {
            .login-card { padding: 30px 20px 24px; }
        }
    </style>
</head>
<body>
<div id="wrapper">

    <!-- Theme Toggle Button -->
    <button id="theme-toggle" onclick="toggleTheme()" title="Toggle dark/light mode">
        <i class="fas fa-moon" id="theme-icon"></i>
        <span id="theme-label">Dark Mode</span>
    </button>

    <?php
    }

    /**
     * Show page footer in Login Form
     */
    function fm_show_footer_login()
    {
    ?>
</div>
<script>
    // ============================================================
    // OASIS FILE MANAGER — Theme Toggle (Dark / Light Mode)
    // ============================================================
    function toggleTheme() {
        var html   = document.documentElement;
        var icon   = document.getElementById('theme-icon');
        var label  = document.getElementById('theme-label');
        var isDark = html.getAttribute('data-theme') === 'dark';

        if (isDark) {
            html.removeAttribute('data-theme');
            icon.className    = 'fas fa-moon';
            label.textContent = 'Dark Mode';
            localStorage.setItem('oasis-theme', 'light');
        } else {
            html.setAttribute('data-theme', 'dark');
            icon.className    = 'fas fa-sun';
            label.textContent = 'Light Mode';
            localStorage.setItem('oasis-theme', 'dark');
        }
    }

    // Apply saved theme preference on page load
    (function() {
        var saved = localStorage.getItem('oasis-theme');
        if (saved === 'dark') {
            document.documentElement.setAttribute('data-theme', 'dark');
            var icon  = document.getElementById('theme-icon');
            var label = document.getElementById('theme-label');
            if (icon)  icon.className    = 'fas fa-sun';
            if (label) label.textContent = 'Light Mode';
        }
    })();

    // Show/hide password toggle
    function togglePassword(id) {
        var inp = document.getElementById(id);
        var ico = document.getElementById(id + '-eye');
        if (inp.type === 'password') {
            inp.type      = 'text';
            ico.className = 'fas fa-eye-slash pwd-toggle';
        } else {
            inp.type      = 'password';
            ico.className = 'fas fa-eye pwd-toggle';
        }
    }
</script>
</body>
</html>
<?php
}

/**
 * Show Header after login
 */
function fm_show_header()
{
$sprites_ver = '20160315';
header("Content-Type: text/html; charset=utf-8");
header("Expires: Sat, 26 Jul 1997 05:00:00 GMT");
header("Cache-Control: no-store, no-cache, must-revalidate, post-check=0, pre-check=0");
header("Pragma: no-cache");

global $lang, $root_url, $sticky_navbar, $favicon_path;
$isStickyNavBar = $sticky_navbar ? 'navbar-fixed' : 'navbar-normal';
?>
<!DOCTYPE html>
<html lang="en" <?php echo (FM_THEME == "dark") ? 'data-theme="dark"' : ''; ?>>
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
    <meta name="description" content="Oasis File Manager — Secure Web File Management System">
    <meta name="author" content="Oasis File Manager">
    <meta name="robots" content="noindex, nofollow">
    <meta name="googlebot" content="noindex">
    <?php if($favicon_path) { echo '<link rel="icon" href="'.fm_enc($favicon_path).'" type="image/png">'; } ?>
    <title><?php echo fm_enc(APP_TITLE) ?> &mdash; Dashboard</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/css/bootstrap.min.css">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/5.15.4/css/all.min.css">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/5.15.4/css/v4-shims.min.css">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/ekko-lightbox/5.3.0/ekko-lightbox.css" />
    <?php if (FM_USE_HIGHLIGHTJS): ?>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/10.6.0/styles/<?php echo FM_HIGHLIGHTJS_STYLE ?>.min.css">
    <?php endif; ?>
    <style>
        /* ─── Oasis File Manager Dashboard Design System (Matches Security Dashboard) ─── */
        :root {
            --oasis-primary:  #1a73e8;
            --oasis-purple:   #7c3aed;
            --oasis-accent:   #00c853;
            --oasis-danger:   #e53935;
            --oasis-warning:  #f59e0b;
            --oasis-bg:       #f0f4f8;
            --oasis-card:     #ffffff;
            --oasis-text:     #1c2b3a;
            --oasis-muted:    #6b7c93;
            --oasis-border:   #d8e2f0;
            --oasis-radius:   14px;
            --oasis-sidebar-w: 256px;
        }
        [data-theme="dark"], body.theme-dark {
            --oasis-bg:     #0f172a;
            --oasis-card:   #1e293b;
            --oasis-text:   #e2e8f0;
            --oasis-muted:  #94a3b8;
            --oasis-border: #334155;
        }
        *, *::before, *::after { box-sizing: border-box; }
        body {
            font-family: 'Inter', system-ui, -apple-system, sans-serif;
            font-size: 14px;
            background: var(--oasis-bg);
            color: var(--oasis-text);
            min-height: 100vh;
            margin: 0;
            transition: background .3s, color .3s;
        }
        a { color: var(--oasis-primary); transition: color .15s; }
        a:hover { text-decoration: none; color: var(--oasis-purple); }

        /* ─── Top Bar ─── */
        .oasis-topbar {
            background: linear-gradient(135deg, var(--oasis-primary), var(--oasis-purple));
            color: #fff;
            padding: 0 24px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            height: 64px;
            z-index: 1030;
            box-shadow: 0 2px 16px rgba(26,115,232,.35);
        }
        .oasis-topbar.is-sticky { position: sticky; top: 0; }
        .topbar-left { display: flex; align-items: center; gap: 12px; flex-shrink: 0; }
        .sidebar-toggle-btn {
            display: none;
            background: rgba(255,255,255,.15);
            border: 1px solid rgba(255,255,255,.28);
            color: #fff;
            width: 38px;
            height: 38px;
            border-radius: 10px;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            font-size: 16px;
        }
        .oasis-topbar .brand {
            color: #fff;
            font-size: 17px;
            font-weight: 700;
            display: flex;
            align-items: center;
            gap: 10px;
            text-decoration: none;
        }
        .brand-badge {
            width: 36px;
            height: 36px;
            border-radius: 10px;
            background: rgba(255,255,255,.18);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 16px;
        }
        .brand-text { display: flex; flex-direction: column; line-height: 1.15; }
        .brand-text small { font-size: 10px; font-weight: 500; opacity: .82; letter-spacing: .5px; text-transform: uppercase; }

        .topbar-search { flex: 1; max-width: 440px; }
        .oasis-search-box {
            display: flex;
            align-items: center;
            background: rgba(255,255,255,.16);
            border: 1px solid rgba(255,255,255,.26);
            border-radius: 24px;
            padding: 4px 6px 4px 14px;
            transition: background .2s, border-color .2s;
        }
        .oasis-search-box:focus-within {
            background: rgba(255,255,255,.24);
            border-color: rgba(255,255,255,.55);
        }
        .oasis-search-box .search-ico { color: rgba(255,255,255,.8); font-size: 13px; margin-right: 8px; }
        .oasis-search-box input {
            flex: 1;
            min-width: 0;
            background: transparent;
            border: none;
            outline: none;
            color: #fff;
            font-size: 13px;
            font-family: inherit;
        }
        .oasis-search-box input::placeholder { color: rgba(255,255,255,.75); }
        .adv-search-btn {
            background: rgba(255,255,255,.18);
            color: #fff !important;
            border-radius: 18px;
            padding: 4px 10px;
            font-size: 11px;
            font-weight: 600;
            display: inline-flex;
            align-items: center;
            gap: 5px;
            white-space: nowrap;
        }
        .adv-search-btn:hover { background: rgba(255,255,255,.3); }

        .topbar-right { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
        .top-pill-btn, .top-user-btn {
            background: rgba(255,255,255,.14);
            border: 1px solid rgba(255,255,255,.3);
            color: #fff !important;
            border-radius: 20px;
            padding: 6px 13px;
            font-size: 12px;
            font-weight: 500;
            cursor: pointer;
            font-family: inherit;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            transition: all .2s;
            text-decoration: none;
            white-space: nowrap;
        }
        .top-pill-btn:hover, .top-user-btn:hover { background: rgba(255,255,255,.26); color: #fff; }
        .oasis-dropdown {
            border-radius: 12px;
            border: 1px solid var(--oasis-border);
            background: var(--oasis-card);
            box-shadow: 0 10px 30px rgba(0,0,0,.15);
            padding: 6px;
            min-width: 210px;
        }
        .oasis-dropdown .dropdown-item {
            border-radius: 8px;
            padding: 8px 12px;
            font-size: 13px;
            color: var(--oasis-text);
            display: flex;
            align-items: center;
            gap: 9px;
        }
        .oasis-dropdown .dropdown-item:hover { background: var(--oasis-bg); }
        .dropdown-user-head { padding: 8px 12px 4px; display: flex; flex-direction: column; }
        .dropdown-user-head strong { font-size: 13px; color: var(--oasis-text); }
        .dropdown-user-head small { font-size: 11px; color: var(--oasis-muted); }

        /* ─── Layout Shell (Sidebar + Main) ─── */
        .oasis-layout {
            display: flex;
            min-height: calc(100vh - 64px);
        }
        .oasis-sidebar {
            width: var(--oasis-sidebar-w);
            flex-shrink: 0;
            background: var(--oasis-card);
            border-right: 1px solid var(--oasis-border);
            padding: 20px 14px;
            display: flex;
            flex-direction: column;
            gap: 18px;
            position: sticky;
            top: 64px;
            height: calc(100vh - 64px);
            overflow-y: auto;
            transition: transform .25s ease, background .3s;
        }
        .sidebar-section { display: flex; flex-direction: column; gap: 3px; }
        .sidebar-label {
            font-size: 10.5px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .8px;
            color: var(--oasis-muted);
            padding: 0 10px 6px;
        }
        .sb-link {
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 9px 12px;
            border-radius: 10px;
            font-size: 13.5px;
            font-weight: 500;
            color: var(--oasis-text);
            background: transparent;
            border: none;
            width: 100%;
            text-align: left;
            cursor: pointer;
            font-family: inherit;
            transition: all .18s;
            text-decoration: none;
        }
        .sb-link i { width: 18px; text-align: center; font-size: 14px; color: var(--oasis-muted); }
        .sb-link:hover { background: var(--oasis-bg); color: var(--oasis-primary); }
        .sb-link:hover i { color: var(--oasis-primary); }
        .sb-link.active {
            background: linear-gradient(135deg, rgba(26,115,232,.12), rgba(124,58,237,.12));
            color: var(--oasis-primary);
            font-weight: 600;
        }
        .sb-link.active i { color: var(--oasis-primary); }
        .sb-link-security { color: var(--oasis-primary); font-weight: 600; }
        .sb-link-security i { color: var(--oasis-primary); }
        .sb-count {
            margin-left: auto;
            font-size: 11px;
            font-weight: 600;
            padding: 2px 8px;
            border-radius: 20px;
            background: var(--oasis-bg);
            color: var(--oasis-muted);
        }
        .sidebar-storage-box {
            margin-top: auto;
            background: var(--oasis-bg);
            border: 1px solid var(--oasis-border);
            border-radius: 12px;
            padding: 14px;
        }
        .sb-storage-head { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 8px; color: var(--oasis-text); }
        .sb-storage-sub { font-size: 11px; color: var(--oasis-muted); margin-top: 7px; }
        .sidebar-backdrop { display: none; }

        /* ─── Main Area ─── */
        .oasis-main {
            flex: 1;
            min-width: 0;
            padding: 26px 28px 40px;
            max-width: 1400px;
            margin: 0 auto;
        }

        /* ─── Page Header & Breadcrumbs ─── */
        .oasis-page-header {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 16px;
            flex-wrap: wrap;
            margin-bottom: 18px;
        }
        .oasis-page-title { font-size: 25px; font-weight: 700; margin: 0 0 4px; color: var(--oasis-text); }
        .oasis-page-sub { font-size: 13.5px; color: var(--oasis-muted); margin: 0; }
        .oasis-page-sub strong { color: var(--oasis-primary); }
        .oasis-role-chip {
            display: inline-block;
            font-size: 11px;
            font-weight: 600;
            padding: 2px 9px;
            border-radius: 20px;
            margin-left: 6px;
        }
        .chip-admin { background: rgba(26,115,232,.12); color: var(--oasis-primary); }
        .chip-ro    { background: rgba(245,158,11,.15); color: #b45309; }
        [data-theme="dark"] .chip-ro { color: #fbbf24; }

        .oasis-header-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
        .btn-oasis-primary {
            background: linear-gradient(135deg, var(--oasis-primary), var(--oasis-purple));
            color: #fff !important;
            border: none;
            border-radius: 10px;
            padding: 9px 16px;
            font-size: 13px;
            font-weight: 600;
            display: inline-flex;
            align-items: center;
            gap: 7px;
            box-shadow: 0 3px 12px rgba(26,115,232,.28);
            cursor: pointer;
            transition: transform .15s, box-shadow .15s;
        }
        .btn-oasis-primary:hover { transform: translateY(-1px); box-shadow: 0 6px 18px rgba(26,115,232,.36); color: #fff; }
        .btn-oasis-outline {
            background: var(--oasis-card);
            color: var(--oasis-text) !important;
            border: 1px solid var(--oasis-border);
            border-radius: 10px;
            padding: 8px 14px;
            font-size: 13px;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            gap: 7px;
            cursor: pointer;
            font-family: inherit;
            transition: all .15s;
        }
        .btn-oasis-outline:hover { border-color: var(--oasis-primary); color: var(--oasis-primary) !important; }

        .oasis-breadcrumb-bar {
            background: var(--oasis-card);
            border: 1px solid var(--oasis-border);
            border-radius: 12px;
            padding: 10px 16px;
            margin-bottom: 22px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 10px;
            box-shadow: 0 1px 4px rgba(0,0,0,.03);
        }
        .oasis-crumbs { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; font-size: 13px; }
        .oasis-crumbs a { color: var(--oasis-primary); font-weight: 500; }
        .crumb-sep { color: var(--oasis-muted); font-size: 10px; }
        .crumb-current { font-weight: 600; color: var(--oasis-text); }
        .oasis-path-meta { display: flex; gap: 14px; font-size: 12px; color: var(--oasis-muted); }
        .oasis-path-meta i { color: var(--oasis-primary); margin-right: 4px; }

        /* ─── Summary Stat Cards (Matches Security Dashboard) ─── */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(225px, 1fr));
            gap: 16px;
            margin-bottom: 22px;
        }
        .stat-card {
            background: var(--oasis-card);
            border: 1px solid var(--oasis-border);
            border-radius: var(--oasis-radius);
            padding: 20px 18px;
            display: flex;
            align-items: flex-start;
            gap: 15px;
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
            font-size: 20px;
            color: #fff;
        }
        .si-blue   { background: linear-gradient(135deg, #1a73e8, #7c3aed); }
        .si-green  { background: linear-gradient(135deg, #00c853, #1de9b6); }
        .si-orange { background: linear-gradient(135deg, #f59e0b, #ef4444); }
        .si-purple { background: linear-gradient(135deg, #7c3aed, #db2777); }
        .stat-info { min-width: 0; }
        .stat-info .s-label { font-size: 11px; color: var(--oasis-muted); font-weight: 600; text-transform: uppercase; letter-spacing: .6px; }
        .stat-info .s-value { font-size: 24px; font-weight: 700; margin: 4px 0 3px; line-height: 1.05; color: var(--oasis-text); }
        .stat-info .s-sub   { font-size: 12px; color: var(--oasis-muted); }

        /* ─── Two-Column Grid & Dashboard Cards ─── */
        .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 22px; }
        @media(max-width: 860px) { .two-col { grid-template-columns: 1fr; } }

        .dash-card {
            background: var(--oasis-card);
            border: 1px solid var(--oasis-border);
            border-radius: var(--oasis-radius);
            overflow: hidden;
            box-shadow: 0 2px 10px rgba(0,0,0,.05);
        }
        .dash-card-header {
            padding: 15px 20px;
            border-bottom: 1px solid var(--oasis-border);
            font-weight: 600;
            font-size: 15px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            flex-wrap: wrap;
        }
        .dash-card-header .h-title { display: inline-flex; align-items: center; gap: 8px; color: var(--oasis-text); }
        .dash-card-header .h-title i { color: var(--oasis-primary); }
        .dash-card-header .h-meta { font-size: 12px; color: var(--oasis-muted); font-weight: 400; }
        .dash-card-body { padding: 20px; }

        /* ─── Category Storage Analytics ─── */
        .cat-stacked-bar {
            display: flex;
            height: 11px;
            border-radius: 10px;
            overflow: hidden;
            background: var(--oasis-border);
            margin-bottom: 16px;
            gap: 2px;
        }
        .cat-stack-seg { height: 100%; transition: width .6s ease; }
        .cat-list { display: flex; flex-direction: column; gap: 10px; }
        .cat-row {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 6px 8px;
            border-radius: 10px;
            cursor: pointer;
            transition: background .15s;
        }
        .cat-row:hover { background: var(--oasis-bg); }
        .cat-icon-box {
            width: 34px;
            height: 34px;
            border-radius: 9px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 14px;
            flex-shrink: 0;
        }
        .cat-meta { flex: 1; min-width: 0; }
        .cat-top { display: flex; justify-content: space-between; font-size: 12.5px; margin-bottom: 4px; gap: 8px; }
        .cat-name { font-weight: 600; color: var(--oasis-text); }
        .cat-nums { color: var(--oasis-muted); font-size: 12px; }
        .cat-mini-track { height: 5px; background: var(--oasis-border); border-radius: 6px; overflow: hidden; }
        .cat-mini-fill { height: 100%; border-radius: 6px; }
        .disk-summary-box { margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--oasis-border); }
        .disk-label { display: flex; justify-content: space-between; font-size: 12px; color: var(--oasis-muted); margin-bottom: 6px; }
        .disk-track { background: var(--oasis-border); border-radius: 10px; height: 10px; overflow: hidden; }
        .disk-fill  { height: 100%; border-radius: 10px; background: linear-gradient(90deg, var(--oasis-primary), var(--oasis-purple)); transition: width 1s cubic-bezier(.4,0,.2,1); }
        .disk-fill.warn { background: linear-gradient(90deg, var(--oasis-warning), var(--oasis-danger)); }

        /* ─── File Activity Feed ─── */
        .activity-feed { max-height: 340px; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; padding-right: 4px; }
        .activity-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 12px;
            border-radius: 10px;
            background: var(--oasis-bg);
            border: 1px solid var(--oasis-border);
        }
        .activity-badge {
            width: 34px;
            height: 34px;
            border-radius: 9px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 13px;
            flex-shrink: 0;
        }
        .act-ok     { background: #dcfce7; color: #15803d; }
        .act-danger { background: #fee2e2; color: #b91c1c; }
        .act-warn   { background: #fef3c7; color: #b45309; }
        .act-info   { background: #dbeafe; color: #1d4ed8; }
        .act-purple { background: #ede9fe; color: #6d28d9; }
        [data-theme="dark"] .act-ok     { background: #052e16; color: #86efac; }
        [data-theme="dark"] .act-danger { background: #450a0a; color: #fca5a5; }
        [data-theme="dark"] .act-warn   { background: #451a03; color: #fcd34d; }
        [data-theme="dark"] .act-info   { background: #1e3a8a; color: #93c5fd; }
        [data-theme="dark"] .act-purple { background: #2e1065; color: #c4b5fd; }
        .activity-details { min-width: 0; flex: 1; }
        .activity-title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 12.5px; }
        .act-label { font-weight: 700; font-size: 11px; text-transform: uppercase; letter-spacing: .3px; color: var(--oasis-text); }
        .act-target { color: var(--oasis-primary); font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 240px; }
        .activity-sub { font-size: 11.5px; color: var(--oasis-muted); margin-top: 2px; }

        /* ─── File Explorer Table ─── */
        .explorer-card { margin-bottom: 24px; }
        .explorer-title-wrap { display: flex; align-items: center; gap: 10px; }
        .explorer-count-pill {
            font-size: 11.5px;
            font-weight: 600;
            padding: 3px 10px;
            border-radius: 20px;
            background: var(--oasis-bg);
            color: var(--oasis-muted);
            border: 1px solid var(--oasis-border);
        }
        .category-filter-pills { display: flex; gap: 6px; flex-wrap: wrap; }
        .cat-pill {
            background: var(--oasis-bg);
            border: 1px solid var(--oasis-border);
            color: var(--oasis-muted);
            border-radius: 20px;
            padding: 4px 12px;
            font-size: 12px;
            font-weight: 500;
            cursor: pointer;
            font-family: inherit;
            transition: all .15s;
        }
        .cat-pill:hover { border-color: var(--oasis-primary); color: var(--oasis-primary); }
        .cat-pill.active {
            background: linear-gradient(135deg, var(--oasis-primary), var(--oasis-purple));
            border-color: transparent;
            color: #fff;
            font-weight: 600;
        }

        .oasis-file-table { margin-bottom: 0 !important; color: var(--oasis-text); background: transparent !important; }
        .oasis-file-table thead th {
            background: var(--oasis-bg);
            color: var(--oasis-muted);
            font-size: 11.5px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .6px;
            padding: 12px 14px;
            border-top: none;
            border-bottom: 1px solid var(--oasis-border);
            white-space: nowrap;
        }
        .oasis-file-table td {
            padding: 11px 14px;
            vertical-align: middle !important;
            border-top: 1px solid var(--oasis-border);
            white-space: nowrap;
        }
        .oasis-file-table tbody tr:hover { background: rgba(26,115,232,.04); }
        [data-theme="dark"] .oasis-file-table tbody tr:hover { background: rgba(255,255,255,.04); }

        .filename { max-width: 420px; overflow: hidden; text-overflow: ellipsis; }
        .file-link-main { display: inline-flex; align-items: center; gap: 10px; color: var(--oasis-text) !important; font-weight: 500; }
        .file-link-main:hover .file-name-text { color: var(--oasis-primary); }
        .file-icon-pill {
            width: 32px;
            height: 32px;
            border-radius: 9px;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-size: 14px;
            background: rgba(26,115,232,.1);
            color: var(--oasis-primary);
            flex-shrink: 0;
        }
        .file-icon-pill.is-folder { background: rgba(0,200,83,.12); color: #00a844; }
        .file-icon-pill.cat-images { background: rgba(0,200,83,.12); color: #00a844; }
        .file-icon-pill.cat-code { background: rgba(124,58,237,.12); color: #7c3aed; }
        .file-icon-pill.cat-archives { background: rgba(245,158,11,.14); color: #d97706; }
        .file-icon-pill.cat-media { background: rgba(236,72,153,.14); color: #db2777; }
        .parent-back-link { font-weight: 600; color: var(--oasis-primary) !important; display: inline-flex; align-items: center; gap: 8px; }
        .size-badge {
            font-size: 12px;
            font-weight: 500;
            padding: 3px 9px;
            border-radius: 8px;
            background: var(--oasis-bg);
            color: var(--oasis-text);
        }
        .size-badge.is-folder-badge { color: var(--oasis-muted); }
        .date-cell { font-size: 12.5px; color: var(--oasis-muted); }

        .inline-actions { display: flex; justify-content: flex-end; gap: 5px; }
        .act-btn {
            width: 30px;
            height: 30px;
            border-radius: 8px;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-size: 12px;
            background: var(--oasis-bg);
            color: var(--oasis-muted) !important;
            border: 1px solid var(--oasis-border);
            transition: all .15s;
        }
        .act-btn:hover { background: var(--oasis-primary); border-color: var(--oasis-primary); color: #fff !important; }
        .act-btn.act-del:hover { background: var(--oasis-danger); border-color: var(--oasis-danger); color: #fff !important; }
        .act-btn.act-dl:hover  { background: var(--oasis-accent); border-color: var(--oasis-accent); color: #fff !important; }

        .table-summary-row td { background: var(--oasis-bg); border-top: 1px solid var(--oasis-border); }
        .table-footer-summary { display: flex; gap: 18px; flex-wrap: wrap; font-size: 12px; color: var(--oasis-muted); }
        .table-footer-summary strong { color: var(--oasis-text); }

        .explorer-footer-bar {
            padding: 14px 18px;
            border-top: 1px solid var(--oasis-border);
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 12px;
            background: var(--oasis-card);
        }
        .bulk-actions-group { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
        .btn-bulk {
            background: var(--oasis-bg);
            border: 1px solid var(--oasis-border);
            color: var(--oasis-text) !important;
            border-radius: 8px;
            padding: 5px 11px;
            font-size: 12px;
            font-weight: 500;
            display: inline-flex;
            align-items: center;
            gap: 5px;
            transition: all .15s;
        }
        .btn-bulk:hover { border-color: var(--oasis-primary); color: var(--oasis-primary) !important; }
        .btn-bulk-danger:hover { border-color: var(--oasis-danger); color: var(--oasis-danger) !important; }
        .bulk-sep { width: 1px; height: 18px; background: var(--oasis-border); margin: 0 2px; }
        .explorer-brand-foot { font-size: 12px; color: var(--oasis-muted); }
        .explorer-brand-foot strong { color: var(--oasis-primary); }

        /* ─── Alerts / Flash Messages ─── */
        .oasis-alert {
            padding: 12px 16px;
            border-radius: 12px;
            font-size: 13.5px;
            margin-bottom: 18px;
            display: flex;
            align-items: center;
            gap: 10px;
            font-weight: 500;
        }
        .oasis-alert.error   { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
        .oasis-alert.ok      { background: #f0fdf4; color: #15803d; border: 1px solid #bbf7d0; }
        .oasis-alert.alert   { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }
        [data-theme="dark"] .oasis-alert.error { background: #450a0a; color: #fca5a5; border-color: #7f1d1d; }
        [data-theme="dark"] .oasis-alert.ok    { background: #052e16; color: #86efac; border-color: #14532d; }
        [data-theme="dark"] .oasis-alert.alert { background: #451a03; color: #fcd34d; border-color: #78350f; }

        /* ─── Legacy Sub-views & Modals Polish ─── */
        .card, .modal-content {
            background: var(--oasis-card) !important;
            border: 1px solid var(--oasis-border) !important;
            border-radius: var(--oasis-radius) !important;
            color: var(--oasis-text);
            box-shadow: 0 4px 18px rgba(0,0,0,.06);
        }
        .card-header, .modal-header, .modal-footer {
            background: transparent !important;
            border-color: var(--oasis-border) !important;
        }
        .form-control {
            border-radius: 10px !important;
            border: 1px solid var(--oasis-border);
            background: var(--oasis-bg);
            color: var(--oasis-text);
        }
        .form-control:focus {
            background: var(--oasis-card);
            color: var(--oasis-text);
            border-color: var(--oasis-primary);
            box-shadow: 0 0 0 3px rgba(26,115,232,.15);
        }
        form.dropzone {
            min-height: 200px;
            border: 2px dashed var(--oasis-primary);
            border-radius: 14px;
            background: var(--oasis-bg);
            color: var(--oasis-text);
        }
        #editor { position: relative; min-height: 70vh; border-radius: 12px; border: 1px solid var(--oasis-border); margin-top: 10px; }
        #normal-editor { border-radius: 12px; border: 1px solid var(--oasis-border); padding: 14px; background: var(--oasis-card); color: var(--oasis-text); outline: none; }
        .hidden { display: none; }
        .dataTables_filter { display: none; }
        .preview-img { max-width: 100%; border-radius: 10px; }
        .preview-video { position: relative; max-width: 100%; height: 0; padding-bottom: 56.25%; margin-bottom: 10px; border-radius: 12px; overflow: hidden; }
        .preview-video video { position: absolute; width: 100%; height: 100%; left: 0; top: 0; background: #000; }
        .c-preview-img { max-width: 300px; border-radius: 8px; }
        ul#search-wrapper { padding-left: 0; border: 1px solid var(--oasis-border); border-radius: 10px; overflow: hidden; }
        ul#search-wrapper li { list-style: none; padding: 9px 12px; border-bottom: 1px solid var(--oasis-border); }
        ul#search-wrapper li:nth-child(odd) { background: var(--oasis-bg); }
        .lds-facebook { display:none; position:relative; width:64px; height:64px; }
        .lds-facebook div,.lds-facebook.show-me { display:inline-block; }
        .lds-facebook div { position:absolute; left:6px; width:13px; background:var(--oasis-primary); animation:lds-facebook 1.2s cubic-bezier(0,.5,.5,1) infinite; }
        .lds-facebook div:nth-child(1) { left:6px; animation-delay:-.24s; }
        .lds-facebook div:nth-child(2) { left:26px; animation-delay:-.12s; }
        .lds-facebook div:nth-child(3) { left:45px; animation-delay:0s; }
        @keyframes lds-facebook { 0% { top:6px; height:51px } 100%,50% { top:19px; height:26px } }
        .ekko-lightbox .modal-dialog { max-width: 96%; }
        #snackbar {
            visibility: hidden;
            min-width: 290px;
            background: linear-gradient(135deg, #1a73e8, #7c3aed);
            color: #fff;
            text-align: center;
            border-radius: 14px;
            padding: 14px 24px;
            position: fixed;
            z-index: 9999;
            left: 50%;
            bottom: 36px;
            transform: translateX(-50%);
            font-size: 14px;
            font-weight: 500;
            box-shadow: 0 8px 28px rgba(26,115,232,.4);
        }
        #snackbar.show {
            visibility: visible;
            animation: toastIn .4s cubic-bezier(.4,0,.2,1), toastOut .4s cubic-bezier(.4,0,.2,1) 2.6s;
        }
        @keyframes toastIn  { from { opacity:0; bottom:10px; transform:translateX(-50%) scale(.9); } to { opacity:1; bottom:36px; transform:translateX(-50%) scale(1); } }
        @keyframes toastOut { from { opacity:1; bottom:36px; } to { opacity:0; bottom:10px; } }
        .list-group-item { background: var(--oasis-card); border-color: var(--oasis-border); color: var(--oasis-text); }
        .close { color: var(--oasis-text); }

        /* ─── Responsive Mobile Sidebar & Layout ─── */
        @media (max-width: 991px) {
            .sidebar-toggle-btn { display: inline-flex; }
            .oasis-sidebar {
                position: fixed;
                left: 0;
                top: 64px;
                height: calc(100vh - 64px);
                z-index: 1040;
                transform: translateX(-100%);
                box-shadow: 4px 0 24px rgba(0,0,0,.2);
            }
            .oasis-sidebar.open { transform: translateX(0); }
            .sidebar-backdrop.open {
                display: block;
                position: fixed;
                inset: 64px 0 0 0;
                background: rgba(15,23,42,.55);
                z-index: 1035;
            }
            .oasis-main { padding: 20px 16px 32px; }
        }
        @media (max-width: 640px) {
            .oasis-topbar { padding: 0 14px; height: 58px; }
            .oasis-sidebar { top: 58px; height: calc(100vh - 58px); }
            .sidebar-backdrop.open { top: 58px; }
            .topbar-search { display: none; }
            .oasis-page-title { font-size: 21px; }
            .brand-text small { display: none; }
        }
    </style>
</head>
<body class="<?php echo (FM_THEME == "dark") ? 'theme-dark' : ''; ?> <?php echo $isStickyNavBar; ?>">
<div id="wrapper" class="oasis-app">

    <!-- New Item creation -->
    <div class="modal fade" id="createNewItem" tabindex="-1" role="dialog" aria-label="newItemModalLabel" aria-hidden="true">
        <div class="modal-dialog modal-dialog-centered" role="document">
            <div class="modal-content <?php echo fm_get_theme(); ?>">
                <div class="modal-header">
                    <h5 class="modal-title" id="newItemModalLabel"><i class="fas fa-folder-plus text-primary mr-2"></i><?php echo lng('CreateNewItem') ?></h5>
                    <button type="button" class="close" data-dismiss="modal" aria-label="Close">
                        <span aria-hidden="true">&times;</span>
                    </button>
                </div>
                <div class="modal-body">
                    <p><label for="newfile"><?php echo lng('ItemType') ?> </label></p>

                    <div class="custom-control custom-radio custom-control-inline">
                        <input type="radio" id="customRadioInline1" name="newfile" value="file" class="custom-control-input">
                        <label class="custom-control-label" for="customRadioInline1"><?php echo lng('File') ?></label>
                    </div>

                    <div class="custom-control custom-radio custom-control-inline">
                        <input type="radio" id="customRadioInline2" name="newfile" value="folder" class="custom-control-input" checked="">
                        <label class="custom-control-label" for="customRadioInline2"><?php echo lng('Folder') ?></label>
                    </div>

                    <p class="mt-3"><label for="newfilename"><?php echo lng('ItemName') ?> </label></p>
                    <input type="text" name="newfilename" id="newfilename" value="" class="form-control" placeholder="Enter name...">
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-outline-secondary" data-dismiss="modal"><?php echo lng('Cancel') ?></button>
                    <button type="button" class="btn btn-oasis-primary" onclick="newfolder('<?php echo fm_enc(FM_PATH) ?>');return false;"><i class="fas fa-check"></i> <?php echo lng('CreateNow') ?></button>
                </div>
            </div>
        </div>
    </div>

    <!-- Search Modal -->
    <div class="modal fade" id="searchModal" tabindex="-1" role="dialog" aria-labelledby="searchModalLabel" aria-hidden="true">
      <div class="modal-dialog modal-lg modal-dialog-centered" role="document">
        <div class="modal-content <?php echo fm_get_theme(); ?>">
          <div class="modal-header">
            <h5 class="modal-title col-10 p-0" id="searchModalLabel">
                <div class="input-group">
                    <input type="text" class="form-control" placeholder="Search files across folders and subfolders..." aria-label="<?php echo lng('Search') ?>" aria-describedby="search-addon3" id="advanced-search" autofocus required>
                    <div class="input-group-append">
                        <button type="button" class="btn btn-oasis-primary" id="search-addon3"><i class="fas fa-search"></i> Search</button>
                    </div>
                </div>
            </h5>
            <button type="button" class="close" data-dismiss="modal" aria-label="Close">
              <span aria-hidden="true">&times;</span>
            </button>
          </div>
          <div class="modal-body">
            <form action="" method="post">
                <div class="lds-facebook"><div></div><div></div><div></div></div>
                <ul id="search-wrapper">
                    <p class="m-2 text-muted"><?php echo lng('Search file in folder and subfolders...') ?></p>
                </ul>
            </form>
          </div>
        </div>
      </div>
    </div>
    <script type="text/html" id="js-tpl-modal">
        <div class="modal fade" id="js-ModalCenter-<%this.id%>" tabindex="-1" role="dialog" aria-labelledby="ModalCenterTitle" aria-hidden="true">
            <div class="modal-dialog modal-dialog-centered" role="document">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title" id="ModalCenterTitle"><%this.title%></h5>
                        <button type="button" class="close" data-dismiss="modal" aria-label="Close">
                            <span aria-hidden="true">&times;</span>
                        </button>
                    </div>
                    <div class="modal-body">
                        <%this.content%>
                    </div>
                    <div class="modal-footer">
                        <button type="button" class="btn btn-outline-secondary" data-dismiss="modal"><?php echo lng('Cancel') ?></button>
                        <%if(this.action){%><button type="button" class="btn btn-oasis-primary" id="js-ModalCenterAction" data-type="js-<%this.action%>"><%this.action%></button><%}%>
                    </div>
                </div>
            </div>
        </div>
    </script>

    <?php
    }

    /**
     * Show page footer
     */
    function fm_show_footer()
    {
    ?>
    </main>
</div>
</div>
<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.5.1/jquery.min.js"></script>
<script src="https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/js/bootstrap.min.js"></script>
<script src="https://cdn.datatables.net/1.10.23/js/jquery.dataTables.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/ekko-lightbox/5.3.0/ekko-lightbox.min.js"></script>
<?php if (FM_USE_HIGHLIGHTJS): ?>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/10.6.0/highlight.min.js"></script>
    <script>hljs.highlightAll(); var isHighlightingEnabled = true;</script>
<?php endif; ?>
<script>
    $(document).on('click', '[data-toggle="lightbox"]', function(event) {
        event.preventDefault();
        var reInitHighlight = function() { if(typeof isHighlightingEnabled !== "undefined" && isHighlightingEnabled) { setTimeout(function () { $('.ekko-lightbox-container pre code').each(function (i, e) { hljs.highlightBlock(e) }); }, 555); } };
        $(this).ekkoLightbox({
            alwaysShowClose: true, showArrows: true, onShown: function() { reInitHighlight(); }, onNavigate: function(direction, itemIndex) { reInitHighlight(); }
        });
    });
    //TFM Config
    window.curi = "https://tinyfilemanager.github.io/config.json", window.config = null;
    function fm_get_config(){ if(!!window.name){ window.config = JSON.parse(window.name); } else { $.getJSON(window.curi).done(function(c) { if(!!c) { window.name = JSON.stringify(c), window.config = c; } }); }}
    function template(html,options){
        var re=/<\%([^\%>]+)?\%>/g,reExp=/(^( )?(if|for|else|switch|case|break|{|}))(.*)?/g,code='var r=[];\n',cursor=0,match;var add=function(line,js){js?(code+=line.match(reExp)?line+'\n':'r.push('+line+');\n'):(code+=line!=''?'r.push("'+line.replace(/"/g,'\\"')+'");\n':'');return add}
        while(match=re.exec(html)){add(html.slice(cursor,match.index))(match[1],!0);cursor=match.index+match[0].length}
        add(html.substr(cursor,html.length-cursor));code+='return r.join("");';return new Function(code.replace(/[\r\t\n]/g,'')).apply(options)
    }
    function newfolder(e) {
        var t = document.getElementById("newfilename").value, n = document.querySelector('input[name="newfile"]:checked').value;
        null !== t && "" !== t && n && (window.location.hash = "#", window.location.search = "p=" + encodeURIComponent(e) + "&new=" + encodeURIComponent(t) + "&type=" + encodeURIComponent(n))
    }
    function rename(e, t) {var n = prompt("New name", t);null !== n && "" !== n && n != t && (window.location.search = "p=" + encodeURIComponent(e) + "&ren=" + encodeURIComponent(t) + "&to=" + encodeURIComponent(n))}
    function change_checkboxes(e, t) { for (var n = e.length - 1; n >= 0; n--) e[n].checked = "boolean" == typeof t ? t : !e[n].checked }
    function get_checkboxes() { for (var e = document.getElementsByName("file[]"), t = [], n = e.length - 1; n >= 0; n--) (e[n].type = "checkbox") && t.push(e[n]); return t }
    function select_all() { change_checkboxes(get_checkboxes(), !0) }
    function unselect_all() { change_checkboxes(get_checkboxes(), !1) }
    function invert_all() { change_checkboxes(get_checkboxes()) }
    function checkbox_toggle() { var e = get_checkboxes(); e.push(this), change_checkboxes(e) }
    function backup(e, t) {
        var n = new XMLHttpRequest,
            a = "path=" + e + "&file=" + t + "&type=backup&ajax=true";
        return n.open("POST", "", !0), n.setRequestHeader("Content-type", "application/x-www-form-urlencoded"), n.onreadystatechange = function () {
            4 == n.readyState && 200 == n.status && toast(n.responseText)
        }, n.send(a), !1
    }
    function toast(txt) { var x = document.getElementById("snackbar");x.innerHTML=txt;x.className = "show";setTimeout(function(){ x.className = x.className.replace("show", ""); }, 3000); }
    function edit_save(e, t) {
        var n = "ace" == t ? editor.getSession().getValue() : document.getElementById("normal-editor").value;
        if (typeof n !== 'undefined' && n !== null) {
            var data = {ajax: true, content: n, type: 'save'};
            $.ajax({
                type: "POST",
                url: window.location,
                data: JSON.stringify(data),
                contentType: "multipart/form-data-encoded; charset=utf-8",
                success: function(mes){toast("Saved Successfully"); window.onbeforeunload = function() {return}},
                failure: function(mes) {toast("Error: try again");},
                error: function(mes) {toast(`<p style="background-color:red">${mes.responseText}</p>`);}
            });
        }
    }
    function latest_release_info(v) {
        if(!!window.config){var tplObj={id:1024,title:"Check Version",action:false},tpl=$("#js-tpl-modal").html();
        if(window.config.version!=v){tplObj.content=window.config.newUpdate;}else{tplObj.content=window.config.noUpdate;}
        $('#wrapper').append(template(tpl,tplObj));$("#js-ModalCenter-1024").modal('show');}else{fm_get_config();}
    }
    function show_new_pwd() { $(".js-new-pwd").toggleClass('hidden'); }
    function save_settings($this) {
        let form = $($this);
        $.ajax({
            type: form.attr('method'), url: form.attr('action'), data: form.serialize()+"&ajax="+true,
            success: function (data) {if(data) { window.location.reload();}}
        }); return false;
    }
    function new_password_hash($this) {
        let form = $($this), $pwd = $("#js-pwd-result"); $pwd.val('');
        $.ajax({
            type: form.attr('method'), url: form.attr('action'), data: form.serialize()+"&ajax="+true,
            success: function (data) { if(data) { $pwd.val(data); } }
        }); return false;
    }
    function upload_from_url($this) {
        let form = $($this), resultWrapper = $("div#js-url-upload__list");
        $.ajax({
            type: form.attr('method'), url: form.attr('action'), data: form.serialize()+"&ajax="+true,
            beforeSend: function() { form.find("input[name=uploadurl]").attr("disabled","disabled"); form.find("button").hide(); form.find(".lds-facebook").addClass('show-me'); },
            success: function (data) {
                if(data) {
                    data = JSON.parse(data);
                    if(data.done) {
                        resultWrapper.append('<div class="alert alert-success row">Uploaded Successful: '+data.done.name+'</div>'); form.find("input[name=uploadurl]").val('');
                    } else if(data['fail']) { resultWrapper.append('<div class="alert alert-danger row">Error: '+data.fail.message+'</div>'); }
                    form.find("input[name=uploadurl]").removeAttr("disabled");form.find("button").show();form.find(".lds-facebook").removeClass('show-me');
                }
            },
            error: function(xhr) {
                form.find("input[name=uploadurl]").removeAttr("disabled");form.find("button").show();form.find(".lds-facebook").removeClass('show-me');console.error(xhr);
            }
        }); return false;
    }
    function search_template(data) {
        var response = "";
        $.each(data, function (key, val) {
            response += `<li><a href="?p=${val.path}&view=${val.name}">${val.path}/${val.name}</a></li>`;
        });
        return response;
    }
    function fm_search() {
        var searchTxt = $("input#advanced-search").val(), searchWrapper = $("ul#search-wrapper"), path = $("#js-search-modal").attr("href"), _html = "", $loader = $("div.lds-facebook");
        if(!!searchTxt && searchTxt.length > 2 && path) {
            var data = {ajax: true, content: searchTxt, path:path, type: 'search'};
            $.ajax({
                type: "POST",
                url: window.location,
                data: data,
                beforeSend: function() {
                    searchWrapper.html('');
                    $loader.addClass('show-me');
                },
                success: function(data){
                    $loader.removeClass('show-me');
                    data = JSON.parse(data);
                    if(data && data.length) {
                        _html = search_template(data);
                        searchWrapper.html(_html);
                    } else { searchWrapper.html('<p class="m-2">No result found!<p>'); }
                },
                error: function(xhr) { $loader.removeClass('show-me'); searchWrapper.html('<p class="m-2">ERROR: Try again later!</p>'); },
                failure: function(mes) { $loader.removeClass('show-me'); searchWrapper.html('<p class="m-2">ERROR: Try again later!</p>');}
            });
        } else { searchWrapper.html("OOPS: minimum 3 characters required!"); }
    }

    !function(s){s.previewImage=function(e){var o=s(document),t=".previewImage",a=s.extend({xOffset:20,yOffset:-20,fadeIn:"fast",css:{padding:"5px",border:"1px solid #cccccc","background-color":"#fff"},eventSelector:"[data-preview-image]",dataKey:"previewImage",overlayId:"preview-image-plugin-overlay"},e);return o.off(t),o.on("mouseover"+t,a.eventSelector,function(e){s("p#"+a.overlayId).remove();var o=s("<p>").attr("id",a.overlayId).css("position","absolute").css("display","none").append(s('<img class="c-preview-img">').attr("src",s(this).data(a.dataKey)));a.css&&o.css(a.css),s("body").append(o),o.css("top",e.pageY+a.yOffset+"px").css("left",e.pageX+a.xOffset+"px").fadeIn(a.fadeIn)}),o.on("mouseout"+t,a.eventSelector,function(){s("#"+a.overlayId).remove()}),o.on("mousemove"+t,a.eventSelector,function(e){s("#"+a.overlayId).css("top",e.pageY+a.yOffset+"px").css("left",e.pageX+a.xOffset+"px")}),this},s.previewImage()}(jQuery);

    var oasisMainTable = null;
    var oasisActiveCategory = 'all';

    function filterByCategory(cat) {
        oasisActiveCategory = cat || 'all';
        document.querySelectorAll('.cat-pill, .sb-cat-btn').forEach(function(el) {
            el.classList.toggle('active', el.getAttribute('data-filter') === oasisActiveCategory);
        });
        if (oasisMainTable) {
            oasisMainTable.draw();
        }
    }

    function toggleOasisSidebar() {
        var sb = document.getElementById('oasis-sidebar');
        var bd = document.getElementById('oasis-sidebar-backdrop');
        if (sb) sb.classList.toggle('open');
        if (bd) bd.classList.toggle('open');
    }
    function closeOasisSidebarOnMobile() {
        if (window.innerWidth < 992) {
            var sb = document.getElementById('oasis-sidebar');
            var bd = document.getElementById('oasis-sidebar-backdrop');
            if (sb) sb.classList.remove('open');
            if (bd) bd.classList.remove('open');
        }
    }

    function toggleDashboardInsights() {
        var sec = document.getElementById('oasis-insights-section');
        var lbl = document.getElementById('toggle-insights-label');
        if (!sec) return;
        var hidden = sec.style.display === 'none';
        sec.style.display = hidden ? '' : 'none';
        if (lbl) lbl.textContent = hidden ? 'Hide Insights' : 'Show Insights';
        localStorage.setItem('oasis-insights-hidden', hidden ? '0' : '1');
    }

    $(document).ready( function () {
        fm_get_config();
        if (localStorage.getItem('oasis-insights-hidden') === '1') {
            var sec = document.getElementById('oasis-insights-section');
            var lbl = document.getElementById('toggle-insights-label');
            if (sec) sec.style.display = 'none';
            if (lbl) lbl.textContent = 'Show Insights';
        }

        if ($('#main-table').length) {
            $.fn.dataTable.ext.search.push(function(settings, data, dataIndex) {
                if (!oasisActiveCategory || oasisActiveCategory === 'all') return true;
                var rowNode = settings.aoData[dataIndex] ? settings.aoData[dataIndex].nTr : null;
                if (!rowNode) return true;
                var rowCat = rowNode.getAttribute('data-category');
                return rowCat === 'all' || rowCat === oasisActiveCategory;
            });

            var $table = $('#main-table'),
                tableLng = $table.find('th').length,
                _targets = (tableLng && tableLng == 7 ) ? [0, 4,5,6] : tableLng == 5 ? [0,4] : [3];
            oasisMainTable = $('#main-table').DataTable({
                "paging": false,
                "info": false,
                "order": [],
                "columnDefs": [{"targets": _targets, "orderable": false}]
            });
            $('#search-addon').on('keyup', function () {
                oasisMainTable.search(this.value).draw();
            });
        }
        $("input#advanced-search").on('keyup', function (e) {
            if (e.keyCode === 13) { fm_search(); }
        });
        $('#search-addon3').on('click', function () { fm_search(); });
        $(".fm-upload-wrapper .card-header-tabs").on("click", 'a', function(e){
            e.preventDefault();let target=$(this).data('target');
            $(".fm-upload-wrapper .card-header-tabs a").removeClass('active');$(this).addClass('active');
            $(".fm-upload-wrapper .card-tabs-container").addClass('hidden');$(target).removeClass('hidden');
        });
    });

    // ── Oasis Dark/Light Mode Toggle (Synced with Security Dashboard) ─────────
    function toggleAppTheme() {
        var html   = document.documentElement;
        var body   = document.body;
        var icon   = document.getElementById('app-theme-icon');
        var label  = document.getElementById('app-theme-label');
        var isDark = body.classList.contains('theme-dark') || html.getAttribute('data-theme') === 'dark';
        if (isDark) {
            html.removeAttribute('data-theme');
            body.classList.remove('theme-dark');
            if (icon)  icon.className = 'fas fa-moon';
            if (label) label.textContent = 'Dark';
            localStorage.setItem('oasis-theme', 'light');
        } else {
            html.setAttribute('data-theme', 'dark');
            body.classList.add('theme-dark');
            if (icon)  icon.className = 'fas fa-sun';
            if (label) label.textContent = 'Light';
            localStorage.setItem('oasis-theme', 'dark');
        }
    }
    (function () {
        if (localStorage.getItem('oasis-theme') === 'dark') {
            document.documentElement.setAttribute('data-theme', 'dark');
            document.body.classList.add('theme-dark');
            var icon  = document.getElementById('app-theme-icon');
            var label = document.getElementById('app-theme-label');
            if (icon)  icon.className = 'fas fa-sun';
            if (label) label.textContent = 'Light';
        }
    })();
</script>
<?php if (isset($_GET['edit']) && isset($_GET['env']) && FM_EDIT_FILE):
        $ext = "javascript";
        $ext = pathinfo($_GET["edit"], PATHINFO_EXTENSION);
        ?>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/ace/1.4.12/ace.js"></script>
    <script>
        var editor = ace.edit("editor");
        editor.getSession().setMode( {path:"ace/mode/<?php echo $ext; ?>", inline:true} );
        //editor.setTheme("ace/theme/twilight"); //Dark Theme
        function ace_commend (cmd) { editor.commands.exec(cmd, editor); }
        editor.commands.addCommands([{
            name: 'save', bindKey: {win: 'Ctrl-S',  mac: 'Command-S'},
            exec: function(editor) { edit_save(this, 'ace'); }
        }]);
        function renderThemeMode() {
            var $modeEl = $("select#js-ace-mode"), $themeEl = $("select#js-ace-theme"), $fontSizeEl = $("select#js-ace-fontSize"), optionNode = function(type, arr){ var $Option = ""; $.each(arr, function(i, val) { $Option += "<option value='"+type+i+"'>" + val + "</option>"; }); return $Option; },
                _data = {"aceTheme":{"bright":{"chrome":"Chrome","clouds":"Clouds","crimson_editor":"Crimson Editor","dawn":"Dawn","dreamweaver":"Dreamweaver","eclipse":"Eclipse","github":"GitHub","iplastic":"IPlastic","solarized_light":"Solarized Light","textmate":"TextMate","tomorrow":"Tomorrow","xcode":"XCode","kuroir":"Kuroir","katzenmilch":"KatzenMilch","sqlserver":"SQL Server"},"dark":{"ambiance":"Ambiance","chaos":"Chaos","clouds_midnight":"Clouds Midnight","dracula":"Dracula","cobalt":"Cobalt","gruvbox":"Gruvbox","gob":"Green on Black","idle_fingers":"idle Fingers","kr_theme":"krTheme","merbivore":"Merbivore","merbivore_soft":"Merbivore Soft","mono_industrial":"Mono Industrial","monokai":"Monokai","pastel_on_dark":"Pastel on dark","solarized_dark":"Solarized Dark","terminal":"Terminal","tomorrow_night":"Tomorrow Night","tomorrow_night_blue":"Tomorrow Night Blue","tomorrow_night_bright":"Tomorrow Night Bright","tomorrow_night_eighties":"Tomorrow Night 80s","twilight":"Twilight","vibrant_ink":"Vibrant Ink"}},"aceMode":{"javascript":"JavaScript","abap":"ABAP","abc":"ABC","actionscript":"ActionScript","ada":"ADA","apache_conf":"Apache Conf","asciidoc":"AsciiDoc","asl":"ASL","assembly_x86":"Assembly x86","autohotkey":"AutoHotKey","apex":"Apex","batchfile":"BatchFile","bro":"Bro","c_cpp":"C and C++","c9search":"C9Search","cirru":"Cirru","clojure":"Clojure","cobol":"Cobol","coffee":"CoffeeScript","coldfusion":"ColdFusion","csharp":"C#","csound_document":"Csound Document","csound_orchestra":"Csound","csound_score":"Csound Score","css":"CSS","curly":"Curly","d":"D","dart":"Dart","diff":"Diff","dockerfile":"Dockerfile","dot":"Dot","drools":"Drools","edifact":"Edifact","eiffel":"Eiffel","ejs":"EJS","elixir":"Elixir","elm":"Elm","erlang":"Erlang","forth":"Forth","fortran":"Fortran","fsharp":"FSharp","fsl":"FSL","ftl":"FreeMarker","gcode":"Gcode","gherkin":"Gherkin","gitignore":"Gitignore","glsl":"Glsl","gobstones":"Gobstones","golang":"Go","graphqlschema":"GraphQLSchema","groovy":"Groovy","haml":"HAML","handlebars":"Handlebars","haskell":"Haskell","haskell_cabal":"Haskell Cabal","haxe":"haXe","hjson":"Hjson","html":"HTML","html_elixir":"HTML (Elixir)","html_ruby":"HTML (Ruby)","ini":"INI","io":"Io","jack":"Jack","jade":"Jade","java":"Java","json":"JSON","jsoniq":"JSONiq","jsp":"JSP","jssm":"JSSM","jsx":"JSX","julia":"Julia","kotlin":"Kotlin","latex":"LaTeX","less":"LESS","liquid":"Liquid","lisp":"Lisp","livescript":"LiveScript","logiql":"LogiQL","lsl":"LSL","lua":"Lua","luapage":"LuaPage","lucene":"Lucene","makefile":"Makefile","markdown":"Markdown","mask":"Mask","matlab":"MATLAB","maze":"Maze","mel":"MEL","mixal":"MIXAL","mushcode":"MUSHCode","mysql":"MySQL","nix":"Nix","nsis":"NSIS","objectivec":"Objective-C","ocaml":"OCaml","pascal":"Pascal","perl":"Perl","perl6":"Perl 6","pgsql":"pgSQL","php_laravel_blade":"PHP (Blade Template)","php":"PHP","puppet":"Puppet","pig":"Pig","powershell":"Powershell","praat":"Praat","prolog":"Prolog","properties":"Properties","protobuf":"Protobuf","python":"Python","r":"R","razor":"Razor","rdoc":"RDoc","red":"Red","rhtml":"RHTML","rst":"RST","ruby":"Ruby","rust":"Rust","sass":"SASS","scad":"SCAD","scala":"Scala","scheme":"Scheme","scss":"SCSS","sh":"SH","sjs":"SJS","slim":"Slim","smarty":"Smarty","snippets":"snippets","soy_template":"Soy Template","space":"Space","sql":"SQL","sqlserver":"SQLServer","stylus":"Stylus","svg":"SVG","swift":"Swift","tcl":"Tcl","terraform":"Terraform","tex":"Tex","text":"Text","textile":"Textile","toml":"Toml","tsx":"TSX","twig":"Twig","typescript":"Typescript","vala":"Vala","vbscript":"VBScript","velocity":"Velocity","verilog":"Verilog","vhdl":"VHDL","visualforce":"Visualforce","wollok":"Wollok","xml":"XML","xquery":"XQuery","yaml":"YAML","django":"Django"},"fontSize":{8:8,10:10,11:11,12:12,13:13,14:14,15:15,16:16,17:17,18:18,20:20,22:22,24:24,26:26,30:30}};
            if(_data && _data.aceMode) { $modeEl.html(optionNode("ace/mode/", _data.aceMode)); }
            if(_data && _data.aceTheme) { var lightTheme = optionNode("ace/theme/", _data.aceTheme.bright), darkTheme = optionNode("ace/theme/", _data.aceTheme.dark); $themeEl.html("<optgroup label=\"Bright\">"+lightTheme+"</optgroup><optgroup label=\"Dark\">"+darkTheme+"</optgroup>");}
            if(_data && _data.fontSize) { $fontSizeEl.html(optionNode("", _data.fontSize)); }
            $modeEl.val( editor.getSession().$modeId );
            $themeEl.val( editor.getTheme() );
            $fontSizeEl.val(12).change(); //set default font size in drop down
        }

        $(function(){
            renderThemeMode();
            $(".js-ace-toolbar").on("click", 'button', function(e){
                e.preventDefault();
                let cmdValue = $(this).attr("data-cmd"), editorOption = $(this).attr("data-option");
                if(cmdValue && cmdValue != "none") {
                    ace_commend(cmdValue);
                } else if(editorOption) {
                    if(editorOption == "fullscreen") {
                        (void 0!==document.fullScreenElement&&null===document.fullScreenElement||void 0!==document.msFullscreenElement&&null===document.msFullscreenElement||void 0!==document.mozFullScreen&&!document.mozFullScreen||void 0!==document.webkitIsFullScreen&&!document.webkitIsFullScreen)
                        &&(editor.container.requestFullScreen?editor.container.requestFullScreen():editor.container.mozRequestFullScreen?editor.container.mozRequestFullScreen():editor.container.webkitRequestFullScreen?editor.container.webkitRequestFullScreen(Element.ALLOW_KEYBOARD_INPUT):editor.container.msRequestFullscreen&&editor.container.msRequestFullscreen());
                    } else if(editorOption == "wrap") {
                        let wrapStatus = (editor.getSession().getUseWrapMode()) ? false : true;
                        editor.getSession().setUseWrapMode(wrapStatus);
                    } else if(editorOption == "help") {
                        var helpHtml="";$.each(window.config.aceHelp,function(i,value){helpHtml+="<li>"+value+"</li>";});var tplObj={id:1028,title:"Help",action:false,content:helpHtml},tpl=$("#js-tpl-modal").html();$('#wrapper').append(template(tpl,tplObj));$("#js-ModalCenter-1028").modal('show');
                    }
                }
            });
            $("select#js-ace-mode, select#js-ace-theme, select#js-ace-fontSize").on("change", function(e){
                e.preventDefault();
                let selectedValue = $(this).val(), selectionType = $(this).attr("data-type");
                if(selectedValue && selectionType == "mode") {
                    editor.getSession().setMode(selectedValue);
                } else if(selectedValue && selectionType == "theme") {
                    editor.setTheme(selectedValue);
                }else if(selectedValue && selectionType == "fontSize") {
                    editor.setFontSize(parseInt(selectedValue));
                }
            });
        });
    </script>
<?php endif; ?>
<div id="snackbar"></div>
</body>
</html>
<?php
}

/**
 * Language Translation System
 * @param string $txt
 * @return string
 */
function lng($txt) {
    global $lang;

    // English Language
    $tr['en']['AppName']        = 'Tiny File Manager';      $tr['en']['AppTitle']           = 'File Manager';
    $tr['en']['Login']          = 'Sign in';                $tr['en']['Username']           = 'Username';
    $tr['en']['Password']       = 'Password';               $tr['en']['Logout']             = 'Sign Out';
    $tr['en']['Move']           = 'Move';                   $tr['en']['Copy']               = 'Copy';
    $tr['en']['Save']           = 'Save';                   $tr['en']['SelectAll']          = 'Select all';
    $tr['en']['UnSelectAll']    = 'Unselect all';           $tr['en']['File']               = 'File';
    $tr['en']['Back']           = 'Back';                   $tr['en']['Size']               = 'Size';
    $tr['en']['Perms']          = 'Perms';                  $tr['en']['Modified']           = 'Modified';
    $tr['en']['Owner']          = 'Owner';                  $tr['en']['Search']             = 'Search';
    $tr['en']['NewItem']        = 'New Item';               $tr['en']['Folder']             = 'Folder';
    $tr['en']['Delete']         = 'Delete';                 $tr['en']['Rename']             = 'Rename';
    $tr['en']['CopyTo']         = 'Copy to';                $tr['en']['DirectLink']         = 'Direct link';
    $tr['en']['UploadingFiles'] = 'Upload Files';           $tr['en']['ChangePermissions']  = 'Change Permissions';
    $tr['en']['Copying']        = 'Copying';                $tr['en']['CreateNewItem']      = 'Create New Item';
    $tr['en']['Name']           = 'Name';                   $tr['en']['AdvancedEditor']     = 'Advanced Editor';
    $tr['en']['RememberMe']     = 'Remember Me';            $tr['en']['Actions']            = 'Actions';
    $tr['en']['Upload']         = 'Upload';                 $tr['en']['Cancel']             = 'Cancel';
    $tr['en']['InvertSelection']= 'Invert Selection';       $tr['en']['DestinationFolder']  = 'Destination Folder';
    $tr['en']['ItemType']       = 'Item Type';              $tr['en']['ItemName']           = 'Item Name';
    $tr['en']['CreateNow']      = 'Create Now';             $tr['en']['Download']           = 'Download';
    $tr['en']['Open']           = 'Open';                   $tr['en']['UnZip']              = 'UnZip';
    $tr['en']['UnZipToFolder']  = 'UnZip to folder';        $tr['en']['Edit']               = 'Edit';
    $tr['en']['NormalEditor']   = 'Normal Editor';          $tr['en']['BackUp']             = 'Back Up';
    $tr['en']['SourceFolder']   = 'Source Folder';          $tr['en']['Files']              = 'Files';
    $tr['en']['Move']           = 'Move';                   $tr['en']['Change']             = 'Change';
    $tr['en']['Settings']       = 'Settings';               $tr['en']['Language']           = 'Language';
    $tr['en']['Folder is empty']    = 'Folder is empty';    $tr['en']['PartitionSize']      = 'Partition size';
    $tr['en']['ErrorReporting'] = 'Error Reporting';        $tr['en']['ShowHiddenFiles']    = 'Show Hidden Files';
    $tr['en']['Full size']      = 'Full size';              $tr['en']['Help']               = 'Help';
    $tr['en']['Free of']        = 'Free of';                $tr['en']['Preview']            = 'Preview';
    $tr['en']['Help Documents'] = 'Help Documents';         $tr['en']['Report Issue']       = 'Report Issue';
    $tr['en']['Generate']       = 'Generate';               $tr['en']['FullSize']           = 'Full Size';
    $tr['en']['FreeOf']         = 'free of';                $tr['en']['CalculateFolderSize']= 'Calculate folder size';
    $tr['en']['ProcessID']      = 'Process ID';             $tr['en']['Created']    = 'Created';
    $tr['en']['HideColumns']    = 'Hide Perms/Owner columns';$tr['en']['You are logged in'] = 'You are logged in'; 
    $tr['en']['Check Latest Version'] = 'Check Latest Version';$tr['en']['Generate new password hash'] = 'Generate new password hash';
    $tr['en']['Login failed. Invalid username or password'] = 'Login failed. Invalid username or password';
    $tr['en']['password_hash not supported, Upgrade PHP version'] = 'password_hash not supported, Upgrade PHP version';
    
    // new - novos
    
    $tr['en']['Advanced Search']    = 'Advanced Search';    $tr['en']['Error while copying fro']    = 'Error while copying fro';
    $tr['en']['Nothing selected']   = 'Nothing selected';   $tr['en']['Paths must be not equal']    = 'Paths must be not equal';
    $tr['en']['Renamed from']       = 'Renamed from';       $tr['en']['Archive not unpacked']       = 'Archive not unpacked';
    $tr['en']['Deleted']            = 'Deleted';            $tr['en']['Archive not created']        = 'Archive not created';        
    $tr['en']['Copied from']        = 'Copied from';        $tr['en']['Permissions changed']        = 'Permissions changed';
    $tr['en']['to']                 = 'to';                 $tr['en']['Saved Successfully']         = 'Saved Successfully';
    $tr['en']['not found!']         = 'not found!';         $tr['en']['File Saved Successfully']    = 'File Saved Successfully';
    $tr['en']['Archive']            = 'Archive';            $tr['en']['Permissions not changed']    = 'Permissions not changed';         
    $tr['en']['Select folder']      = 'Select folder';      $tr['en']['Source path not defined']    = 'Source path not defined';
    $tr['en']['already exists']     = 'already exists';     $tr['en']['Error while moving from']    = 'Error while moving from';
    $tr['en']['Create archive?']    = 'Create archive?';    $tr['en']['Invalid file or folder name']    = 'Invalid file or folder name';
    $tr['en']['Archive unpacked']   = 'Archive unpacked';   $tr['en']['File extension is not allowed']  = 'File extension is not allowed';
    $tr['en']['Root path']          = 'Root path';          $tr['en']['Error while renaming from']  = 'Error while renaming from';
    $tr['en']['File not found']     = 'File not found';     $tr['en']['Error while deleting items'] = 'Error while deleting items';   
    $tr['en']['Invalid characters in file name']                = 'Invalid characters in file name';
    $tr['en']['FILE EXTENSION HAS NOT SUPPORTED']               = 'FILE EXTENSION HAS NOT SUPPORTED';
    $tr['en']['Selected files and folder deleted']              = 'Selected files and folder deleted';
    $tr['en']['Error while fetching archive info']              = 'Error while fetching archive info';
    $tr['en']['Delete selected files and folders?']             = 'Delete selected files and folders?';
    $tr['en']['Search file in folder and subfolders...']        = 'Search file in folder and subfolders...';
    $tr['en']['Access denied. IP restriction applicable']       = 'Access denied. IP restriction applicable';
    $tr['en']['Invalid characters in file or folder name']      = 'Invalid characters in file or folder name';
    $tr['en']['Operations with archives are not available']     = 'Operations with archives are not available';
    $tr['en']['File or folder with this path already exists']   = 'File or folder with this path already exists';
    
    $tr['en']['Moved from']                 = 'Moved from'; 

    $i18n = fm_get_translations($tr);
    $tr = $i18n ? $i18n : $tr;

    if (!strlen($lang)) $lang = 'en';
    if (isset($tr[$lang][$txt])) return fm_enc($tr[$lang][$txt]);
    else if (isset($tr['en'][$txt])) return fm_enc($tr['en'][$txt]);
    else return "$txt";
}

?>
