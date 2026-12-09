
# Oasis File Manager

Tech4Youth Mini Project | TEAM B

A secure, modern web-based file manager built on PHP and XAMPP.

Developed as part of the Tech4Youth programme — upgrading the original Tiny File Manager with real-world cybersecurity features and a fully redesigned modern UI.

---

## Quick Start (XAMPP)

1. Install and run XAMPP — enable Apache.
2. Copy the `Oasis Filemanager/` folder into `C:\xampp\htdocs\`.
3. Open your browser and visit:

   ```text
   http://localhost/Oasis%20Filemanager/tinyfilemanager.php
   ```

4. Log in with your credentials (see your administrator — never share passwords publicly).
5. Admin dashboard available at:

   ```text
   http://localhost/Oasis%20Filemanager/dashboard.php
   ```

Change the default password before deployment. See `config.php` for instructions.

---

## Cybersecurity Features

This project demonstrates real-world security concepts from the Tech4Youth programme.

| Feature | Concept Demonstrated |
|---|---|
| bcrypt Password Hashing | Secure credential storage — never plain text |
| CSRF Token Protection | Every form has a hidden token to block cross-site attacks |
| Brute-Force Lockout | Account locked for 5 min after 5 failed login attempts |
| Upload Extension Whitelist | Only safe types allowed; `.php`, `.exe`, `.sh` are blocked |
| Audit Activity Log | Every login, delete, and upload is recorded with timestamp + IP |
| HTTP Security Headers | X-Frame-Options, CSP, X-Content-Type-Options protect the browser |
| IP Access Control | Localhost-only access via IP whitelist |
| Error Reporting OFF | Server internals hidden from users (no information leakage) |
| Role-Based Access Control | Admin = full access; User = read-only |
| Security Dashboard | Admin-only panel with live audit logs, storage stats, security status |

---

## UI / UX Features

- Dark / Light Mode toggle — preference saved in browser across sessions
- Modern gradient login page with animated background blobs
- Show / hide password toggle on login form
- Security badges on the login page (bcrypt · CSRF · Brute-Force Lock)
- Smooth gradient toast notifications for file operations
- Admin Security Dashboard with live disk stats + colour-coded audit log
- Branded navbar with shield icon and quick access to dashboard
- Fully responsive on desktop, tablet, and mobile

---

## Project Structure

```text
Oasis Filemanager/
├── tinyfilemanager.php   # Main application (PHP, 4500+ lines)
├── config.php            # Security configuration (passwords, rules)
├── dashboard.php         # Security dashboard (admin only)
├── translation.json      # Language strings
├── INSTALL.txt           # Installation guide
├── logs/
│   ├── activity.log      # Audit log (auto-generated on first action)
│   └── .htaccess         # Blocks browser access to log files
└── README.md
```

---

## User Roles

| Role | Username | Permissions |
|---|---|---|
| Admin | `admin` | Upload, delete, rename, edit files, access Security Dashboard |
| Read-Only User | `user` | Browse and download only — no modifications |

Passwords are bcrypt hashed (not stored in plain text).

To generate a new password hash, run:

```bash
php -r "echo password_hash('yournewpassword', PASSWORD_DEFAULT);"
```

Then paste the result into `config.php` under `$auth_users`.

---

## Security Concepts Demonstrated

This project was built to showcase the following cybersecurity principles:

- Authentication & Access Control — Login system with session management
- Secure Credential Storage — bcrypt hashing (not MD5 or plain text)
- Input Validation — File type whitelisting prevents malicious uploads
- CSRF Prevention — Token-based form protection
- Brute-Force Protection — Timed lockout after repeated failures
- Non-repudiation — Audit log provides evidence trail of all actions
- Defence in Depth — Multiple independent security layers
- Information Leakage Prevention — Error messages hidden from public view
- Principle of Least Privilege — Read-only user cannot modify files

---

## License

Based on [Tiny File Manager](https://tinyfilemanager.github.io) (MIT License).

Upgraded and customised by BATCH B for the Tech4Youth Mini Project, 2026.
