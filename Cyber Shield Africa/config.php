<?php

/*
#################################################################################################################
 Oasis File Manager — config.php
 Tech4Youth Mini Project | TEAM B
 ---------------------------------------------------------------------------------------------------------------
 SECURITY-HARDENED CONFIGURATION
 - Upload extensions whitelisted (no .php/.exe allowed)
 - Error reporting disabled (no server info leakage)
 - IP restriction enabled for localhost only
 - Max upload size enforced
 - Sensitive settings centralized here
#################################################################################################################
*/

// ============================================================
// AUTHENTICATION
// ============================================================

// Enable login/password authentication
$use_auth = true;

// User accounts — passwords are bcrypt hashed (never stored in plain text)
// To generate a new hash visit: https://tinyfilemanager.github.io/docs/pwd.html
// Or use: php -r "echo password_hash('yourpassword', PASSWORD_DEFAULT);"
$auth_users = array(
    'admin' => '$2y$10$/K.hjNr84lLNDt8fTXjoI.DBp6PpeyoJ.mGwrrLuCZfAwfSAGqhOW', // admin@123
    'user'  => '$2y$10$Fg6Dz8oH9fPoZ2jJan5tZuv6Z4Kp7avtQ9bDfrdRntXtPeiMAZyGO'  // 12345
);

// Read-only users — can browse and download, but NOT upload/delete/rename
$readonly_users = array(
    'user'
);

// ============================================================
// SECURITY — UPLOAD RESTRICTIONS
// ============================================================

// Allowed file extensions for creating/renaming files
// Dangerous types (php, exe, sh, bat, etc.) are intentionally excluded
$allowed_file_extensions = 'txt,md,html,css,js,json,xml,csv';

// Allowed file extensions for uploads
// Only safe media and document formats permitted
$allowed_upload_extensions = 'jpg,jpeg,png,gif,bmp,webp,svg,pdf,txt,md,csv,xlsx,xls,docx,doc,pptx,ppt,zip,mp3,mp4';

// Max upload file size in bytes (10 MB = 10485760)
$max_upload_size_bytes = 10485760;

// ============================================================
// SECURITY — IP ACCESS CONTROL
// ============================================================

// 'AND' = must be on whitelist AND not on blacklist (recommended for school/local use)
// 'OR'  = must be on whitelist OR not on blacklist
// 'OFF' = no IP checking
$ip_ruleset = 'AND';

// Notify blocked users of their block status
$ip_silent = false;

// Allowed IP addresses (whitelist) — localhost only for school project
$ip_whitelist = array(
    '127.0.0.1',    // local IPv4
    '::1'           // local IPv6
);

// Blocked IP addresses (blacklist)
$ip_blacklist = array(
    '0.0.0.0',      // non-routable meta IPv4
    '::'            // non-routable meta IPv6
);

// ============================================================
// SECURITY — INFORMATION DISCLOSURE
// ============================================================

// Error reporting — DISABLED in config to prevent info leakage to users
// (Server errors are still logged internally by PHP/Apache)
// Set to true only during local development/debugging
$report_errors_override = false;

// ============================================================
// FILE MANAGER SETTINGS
// ============================================================

// Enable syntax highlighting on file view page
$use_highlightjs = true;
$highlightjs_style = 'vs'; // use 'ir-black' for dark theme

// Enable in-browser file editing (admin only)
$edit_files = true;

// Default timezone
$default_timezone = 'Africa/Lagos'; // West Africa Time (WAT, UTC+1)

// Root path — files accessible through the manager
$root_path = $_SERVER['DOCUMENT_ROOT'];

// Root URL for links
$root_url = '';

// Server hostname
$http_host = $_SERVER['HTTP_HOST'];

// Per-user root directories (empty = all users share root)
$directories_users = array();

// Encoding
$iconv_input_encoding = 'UTF-8';

// Date format for file modification dates
$datetime_format = 'd.m.Y H:i:s';

// Favicon
$favicon_path = '';

// Files and folders hidden from listing
// Hide config files, security database, and log directory from non-admin users
$exclude_items = array('config.php', 'logs', 'data', 'security_db.php');

// Online document viewer ('google', 'microsoft', or false)
$online_viewer = 'google';

// Sticky navigation bar
$sticky_navbar = true;

