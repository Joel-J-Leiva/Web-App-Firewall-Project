#!/usr/bin/env python3
"""Active Deception Honeypot & Attack Tarpit.

Listens on port 9090 behind the Perimeter WAF reverse proxy.
Serves convincing decoy credentials, fake configuration files, and honey-forms
with a 1.5-second tarpit delay while logging structured JSON telemetry.
"""

from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import time
from typing import Dict

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("honeypot")

TARPIT_DELAY_SECONDS = 1.5

def resolve_log_path() -> Path:
    candidates = [
        Path("/app/logs/honeypot.log"),
        Path(__file__).resolve().parent.parent / "waf" / "logs" / "honeypot.log",
        Path("waf/logs/honeypot.log"),
        Path("logs/honeypot.log"),
    ]
    for c in candidates:
        if c.parent.is_dir():
            return c
    return candidates[0]

LOG_FILE = resolve_log_path()
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

FAKE_ENV_BODY = """# Corporate Production Environment Configuration
APP_NAME=JuiceShop-Enterprise-Vault
APP_ENV=production
APP_DEBUG=false
APP_KEY=base64:8m9Z1xP4vQ7tK2wE9sL3rA6dF5gH8jK0=
APP_URL=https://corp-internal.vault.local

# Primary Database Connection
DB_CONNECTION=pgsql
DB_HOST=10.0.0.52
DB_PORT=5432
DB_DATABASE=corporate_vault
DB_USERNAME=pgadmin_svc
DB_PASSWORD=SuperSecretP@ssw0rd2026!

# Cloud Infrastructure IAM Credentials
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_DEFAULT_REGION=us-east-1

# Token Authentication Secrets
JWT_SECRET=c2VjdXJlX2p3dF90b2tlbl9mb3Jfd2FmX2xhYg==
SESSION_ENCRYPTION_KEY=d7a8b9c0e1f2a3b4c5d6e7f8a9b0c1d2
"""

FAKE_SQL_BACKUP = """-- MySQL Database Dump v8.0.32
-- Host: 10.0.0.52    Database: corporate_vault
-- ------------------------------------------------------

DROP TABLE IF EXISTS `admin_credentials`;
CREATE TABLE `admin_credentials` (
  `id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(64) NOT NULL,
  `email` varchar(128) NOT NULL,
  `password_hash` varchar(128) NOT NULL,
  `role` varchar(32) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

LOCK TABLES `admin_credentials` WRITE;
INSERT INTO `admin_credentials` VALUES 
(1,'secadmin','admin@corp.internal','$2a$12$e8Y7z6w5v4u3t2s1r0q9pO8n7m6l5k4j3h2g1f0e9d8c7b6a5','SuperAdmin'),
(2,'dbbackup','svc_backup@corp.internal','$2a$12$a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y','BackupService');
UNLOCK TABLES;
"""

FAKE_WP_LOGIN = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Log In &lsaquo; WordPress</title>
<style>body{background:#f1f1f1;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}.box{background:#fff;border:1px solid #ccd0d4;padding:26px;width:320px;border-radius:4px;box-shadow:0 1px 3px rgba(0,0,0,.04)}input{width:100%;padding:8px;margin:8px 0;box-sizing:border-box;border:1px solid #8c8f94;border-radius:4px}button{background:#2271b1;color:#fff;border:none;padding:10px;width:100%;border-radius:4px;cursor:pointer}</style>
</head>
<body>
<div class="box">
  <h2>WordPress Admin</h2>
  <form method="post" action="/wp-login.php">
    <label>Username or Email Address</label>
    <input type="text" name="log" autocomplete="username" required>
    <label>Password</label>
    <input type="password" name="pwd" autocomplete="current-password" required>
    <button type="submit">Log In</button>
  </form>
</div>
</body>
</html>
"""

class HoneypotHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.52 (Ubuntu)"
    sys_version = ""

    def log_message(self, format: str, *args):
        # Suppress default noisy stdio logging
        return

    def do_tarpit(self, trap_type: str, status_code: int, content_type: str, body: bytes):
        client_ip = (
            self.headers.get("X-Real-IP")
            or self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or self.client_address[0]
        )

        # Enforce Tarpit Delay (slow down adversary reconnaissance tooling)
        time.sleep(TARPIT_DELAY_SECONDS)

        # Send HTTP Response
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Apache/2.4.52 (Ubuntu)")
        self.end_headers()
        self.wfile.write(body)

        # Write Structured Telemetry Event
        event = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "client_ip": client_ip,
            "method": self.command,
            "path": self.path,
            "ua": self.headers.get("User-Agent", "Unknown"),
            "status": status_code,
            "tarpit_delay_sec": TARPIT_DELAY_SECONDS,
            "deception_trap": trap_type,
            "response_bytes": len(body),
        }

        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
            logger.info(f"[HONEYPOT TRIGGER] IP={client_ip} Path={self.path} Trap={trap_type}")
        except Exception as e:
            logger.error(f"Failed to record honeypot event: {e}")

    def do_GET(self):
        normalized_path = self.path.split("?")[0].rstrip("/")
        if normalized_path == "":
            normalized_path = "/"

        if normalized_path in ("/.env", "/.env.local", "/.env.production"):
            self.do_tarpit("fake_env_secrets", 200, "text/plain; charset=utf-8", FAKE_ENV_BODY.encode("utf-8"))
        elif normalized_path in ("/.git", "/.git/HEAD"):
            self.do_tarpit("fake_git_head", 200, "text/plain", b"ref: refs/heads/main\n")
        elif normalized_path in ("/wp-login.php", "/wp-admin"):
            self.do_tarpit("fake_wordpress_admin", 200, "text/html; charset=utf-8", FAKE_WP_LOGIN.encode("utf-8"))
        elif normalized_path in ("/phpmyadmin", "/pma"):
            self.do_tarpit("fake_phpmyadmin", 200, "text/html; charset=utf-8", b"<h1>phpMyAdmin 5.2.0</h1><p>Login required.</p>")
        elif normalized_path in ("/backup.sql", "/dump.sql", "/db.sql"):
            self.do_tarpit("fake_sql_backup", 200, "application/sql", FAKE_SQL_BACKUP.encode("utf-8"))
        else:
            self.do_tarpit("generic_honeypot_probe", 404, "text/html", b"<h1>404 Not Found</h1>")

    def do_POST(self):
        # Capture submitted credentials from fake admin forms
        content_length = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_length).decode("utf-8", errors="replace") if content_length > 0 else ""
        logger.warning(f"[HONEYPOT CREDENTIAL SUBMIT] Path={self.path} Payload={post_data[:200]}")
        self.do_tarpit("credential_capture", 401, "text/html", b"<h1>401 Invalid Credentials</h1>")

def main():
    port = int(os.getenv("HONEYPOT_PORT", "9090"))
    server_address = ("0.0.0.0", port)
    httpd = ThreadingHTTPServer(server_address, HoneypotHandler)
    logger.info(f"Active Deception Honeypot listening on port {port} (tarpit delay: {TARPIT_DELAY_SECONDS}s)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("Shutting down honeypot.")
        httpd.server_close()

if __name__ == "__main__":
    main()
