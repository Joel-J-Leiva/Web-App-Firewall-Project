#!/usr/bin/env python3
"""Active Deception Honeypot, Canary Token Mint & Attack Tarpit.

Listens on port 9090 behind the Perimeter WAF reverse proxy.
Serves convincing decoy credentials, fake configuration files, and honey-forms
with a 1.5-second tarpit delay while minting active canary tokens and logging
structured JSON telemetry to both SQLite WAL database and flat log files.
"""

from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Dict, Optional, Tuple

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("honeypot")

def sanitize_log_val(val: str, max_len: int = 128) -> str:
    return re.sub(r'[\r\n\x00-\x1f]', '', str(val))[:max_len]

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
DB_PATH = LOG_FILE.parent / "soc_telemetry.db"
CANARY_QUEUE = LOG_FILE.parent / "new_canaries.queue"


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS canary_tokens (
            token_id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_value TEXT UNIQUE,
            token_type TEXT,
            minted_for_ip TEXT,
            created_at TEXT,
            triggered_at TEXT,
            status TEXT DEFAULT 'active'
        );
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT,
            client_ip TEXT,
            event_type TEXT,
            severity TEXT,
            rule_id TEXT,
            rule_msg TEXT,
            mitre_tactic TEXT,
            mitre_technique TEXT,
            uri TEXT,
            raw_data TEXT
        );
    """)
    conn.commit()
    return conn


def mint_canaries(client_ip: str) -> Tuple[str, str]:
    """Mint dynamic canary tokens, save to SQLite, and enqueue for WAF ingestion."""
    canary_key = f"AKIA_CANARY_{secrets.token_hex(6)}"
    canary_jwt = f"canary_jwt_{secrets.token_hex(6)}"
    now = datetime.now(timezone.utc).isoformat()

    try:
        conn = get_db()
        with conn:
            conn.execute(
                "INSERT OR IGNORE INTO canary_tokens (token_value, token_type, minted_for_ip, created_at, status) VALUES (?, ?, ?, ?, ?)",
                (canary_key, "API_KEY", client_ip, now, "active")
            )
            conn.execute(
                "INSERT OR IGNORE INTO canary_tokens (token_value, token_type, minted_for_ip, created_at, status) VALUES (?, ?, ?, ?, ?)",
                (canary_jwt, "JWT_SECRET", client_ip, now, "active")
            )
        conn.close()

        # Append to queue file for soc-console watcher
        with open(CANARY_QUEUE, "a", encoding="utf-8") as q:
            q.write(f"{canary_key}\n")
            q.write(f"{canary_jwt}\n")

        logger.info(f"[CANARY-MINT] Minted canaries for IP {sanitize_log_val(client_ip)}: {canary_key}, {canary_jwt}")
    except Exception as e:
        logger.warning(f"Error persisting canary token: {e}")

    return canary_key, canary_jwt


def record_honeypot_event(client_ip: str, uri: str, user_agent: str, canary_key: str, headers: Dict[str, str]):
    now = datetime.now(timezone.utc).isoformat()
    event = {
        "timestamp": now,
        "event_type": "HONEYPOT_TRAP",
        "severity": "CRITICAL",
        "rule_id": "DECEPTION-01",
        "rule_msg": f"Attacker accessed decoy trap endpoint: {uri}",
        "client_ip": client_ip,
        "uri": uri,
        "user_agent": user_agent,
        "tarpit_delay_sec": TARPIT_DELAY_SECONDS,
        "minted_canary": canary_key,
        "headers": headers,
    }

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception as e:
        logger.error(f"Failed to write to {LOG_FILE}: {e}")

    try:
        conn = get_db()
        with conn:
            conn.execute(
                """INSERT INTO security_events 
                   (ts, client_ip, event_type, severity, rule_id, rule_msg, mitre_tactic, mitre_technique, uri, raw_data)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    now,
                    client_ip,
                    "HONEYPOT_TRAP",
                    "CRITICAL",
                    "DECEPTION-01",
                    f"Decoy Honeypot Trap accessed: {uri}",
                    "Reconnaissance",
                    "T1595 - Active Scanning: Decoy Trap Discovery",
                    uri,
                    json.dumps(event),
                )
            )
        conn.close()
    except Exception as e:
        logger.warning(f"Database event write failed: {e}")


def build_fake_env(canary_key: str, canary_jwt: str) -> str:
    return f"""# Corporate Production Environment Configuration - Confidential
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

# Cloud Infrastructure IAM Credentials (Canary Seeded)
AWS_ACCESS_KEY_ID={canary_key}
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_DEFAULT_REGION=us-east-1

# Token Authentication Secrets (Canary Seeded)
JWT_SECRET={canary_jwt}
SESSION_ENCRYPTION_KEY=d7a8b9c0e1f2a3b4c5d6e7f8a9b0c1d2
"""


FAKE_GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = git@github.com:internal-corp/prod-secrets.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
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
<style>body{background:#0f172a;color:#f8fafc;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}.box{background:#1e293b;border:1px solid #334155;padding:26px;width:320px;border-radius:6px;box-shadow:0 4px 6px rgba(0,0,0,.3)}input{width:100%;padding:10px;margin:8px 0;background:#0f172a;border:1px solid #475569;border-radius:4px;color:#fff}button{background:#3b82f6;color:#fff;border:none;padding:10px;width:100%;border-radius:4px;cursor:pointer;font-weight:bold}</style>
</head>
<body>
<div class="box">
  <h2>WordPress Secure Login</h2>
  <form method="post" action="/wp-login.php">
    <label>Username</label>
    <input type="text" name="log" required>
    <label>Password</label>
    <input type="password" name="pwd" required>
    <button type="submit">Log In</button>
  </form>
</div>
</body>
</html>"""


class DeceptionRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args):
        pass

    def do_GET(self):
        self.handle_trap()

    def do_POST(self):
        self.handle_trap()

    def handle_trap(self):
        client_ip = self.headers.get("X-Real-IP") or self.headers.get("X-Forwarded-For") or self.client_address[0]
        if "," in client_ip:
            client_ip = client_ip.split(",")[0].strip()

        ua = self.headers.get("User-Agent", "Unknown")
        headers_dict = {k: v for k, v in self.headers.items()}

        # 1. Tarpit delay
        time.sleep(TARPIT_DELAY_SECONDS)

        # 2. Mint dynamic canaries bound to client IP
        canary_key, canary_jwt = mint_canaries(client_ip)

        # 3. Record security telemetry event
        record_honeypot_event(client_ip, self.path, ua, canary_key, headers_dict)

        uri = self.path.lower()
        if uri.endswith("/.env") or "/.env" in uri:
            body = build_fake_env(canary_key, canary_jwt).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif "/.git" in uri:
            body = FAKE_GIT_CONFIG.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif "/backup" in uri or uri.endswith(".sql"):
            body = FAKE_SQL_BACKUP.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/sql")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif "wp-" in uri or "phpmyadmin" in uri or "/admin" in uri:
            body = FAKE_WP_LOGIN.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            msg = b"404 Not Found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)


def run_honeypot(port: int = 9090):
    server_address = ("0.0.0.0", port)
    httpd = ThreadingHTTPServer(server_address, DeceptionRequestHandler)
    logger.info(f"Active Deception Honeypot listening on port {port} (Tarpit: {TARPIT_DELAY_SECONDS}s)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("Stopping honeypot server.")
        httpd.server_close()


if __name__ == "__main__":
    run_honeypot(9090)
