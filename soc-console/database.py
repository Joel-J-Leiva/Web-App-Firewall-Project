"""SQLite WAL-Mode Persistence Layer for Local SOC & UBA Telemetry.

Manages persistent storage for:
  - security_events (WAF blocks, Honeypot traps, UBA anomalies, mTLS violations)
  - uba_profiles (per-IP sliding-window metrics, composite risk scores, containment tiers)
  - canary_tokens (active/triggered honey-tokens minted by deception traps)
  - banned_ips (active Layer 7 and Kernel drops with expiration timestamps)
  - pcap_captures (packet capture forensic records)
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("soc_database")


def resolve_db_path() -> Path:
    candidates = [
        Path("/app/logs/soc_telemetry.db"),
        Path(__file__).resolve().parent.parent / "waf" / "logs" / "soc_telemetry.db",
        Path("waf/logs/soc_telemetry.db"),
        Path("logs/soc_telemetry.db"),
    ]
    for c in candidates:
        if c.parent.is_dir():
            return c
    candidates[0].parent.mkdir(parents=True, exist_ok=True)
    return candidates[0]


DB_PATH = resolve_db_path()
_db_lock = threading.Lock()


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db():
    """Initialize database tables with WAL mode and proper indexes."""
    with _db_lock:
        conn = get_connection()
        with conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    rule_id TEXT,
                    rule_msg TEXT,
                    mitre_tactic TEXT,
                    mitre_technique TEXT,
                    uri TEXT,
                    raw_data TEXT
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON security_events(ts);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON security_events(client_ip);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type);")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS uba_profiles (
                    ip TEXT PRIMARY KEY,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    tier TEXT NOT NULL DEFAULT 'CLEAR',
                    last_seen TEXT NOT NULL,
                    req_count INTEGER NOT NULL DEFAULT 0,
                    error_count INTEGER NOT NULL DEFAULT 0,
                    avg_cadence REAL NOT NULL DEFAULT 0.0,
                    std_cadence REAL NOT NULL DEFAULT 0.0,
                    idor_count INTEGER NOT NULL DEFAULT 0,
                    tls_fingerprint TEXT,
                    details TEXT
                );
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS canary_tokens (
                    token_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token_value TEXT UNIQUE NOT NULL,
                    token_type TEXT NOT NULL,
                    minted_for_ip TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    triggered_at TEXT,
                    status TEXT NOT NULL DEFAULT 'active'
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_canary_val ON canary_tokens(token_value);")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS banned_ips (
                    ip TEXT PRIMARY KEY,
                    tier TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    banned_at TEXT NOT NULL,
                    expires_at TEXT
                );
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS pcap_captures (
                    capture_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    packet_count INTEGER DEFAULT 0,
                    size_bytes INTEGER DEFAULT 0
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_pcap_inc ON pcap_captures(incident_id);")

        conn.close()
    logger.info(f"SQLite telemetry database initialized: {DB_PATH}")


def insert_event(
    ts: str,
    client_ip: str,
    event_type: str,
    severity: str,
    rule_id: Optional[str] = None,
    rule_msg: Optional[str] = None,
    mitre_tactic: Optional[str] = None,
    mitre_technique: Optional[str] = None,
    uri: Optional[str] = None,
    raw_data: Optional[Dict[str, Any]] = None,
) -> int:
    raw_str = json.dumps(raw_data) if raw_data else None
    with _db_lock:
        conn = get_connection()
        try:
            with conn:
                cur = conn.execute(
                    """INSERT INTO security_events 
                       (ts, client_ip, event_type, severity, rule_id, rule_msg, mitre_tactic, mitre_technique, uri, raw_data)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (ts, client_ip, event_type, severity, rule_id, rule_msg, mitre_tactic, mitre_technique, uri, raw_str)
                )
                row_id = cur.lastrowid or 0
                # Bounded retention pruning: keep latest 10,000 events to prevent MicroSD wear
                if row_id % 500 == 0:
                    conn.execute("""
                        DELETE FROM security_events 
                        WHERE id < (SELECT id FROM security_events ORDER BY id DESC LIMIT 1 OFFSET 10000)
                    """)
                return row_id
        finally:
            conn.close()


def get_recent_events(limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        cur = conn.execute(
            """SELECT id, ts, client_ip, event_type, severity, rule_id, rule_msg, mitre_tactic, mitre_technique, uri, raw_data
               FROM security_events ORDER BY id DESC LIMIT ?""",
            (limit,)
        )
        rows = cur.fetchall()
        result = []
        for r in rows:
            raw = None
            if r["raw_data"]:
                try:
                    raw = json.loads(r["raw_data"])
                except Exception:
                    raw = r["raw_data"]
            result.append({
                "id": r["id"],
                "timestamp": r["ts"],
                "client_ip": r["client_ip"],
                "event_type": r["event_type"],
                "severity": r["severity"],
                "rule_id": r["rule_id"],
                "rule_msg": r["rule_msg"],
                "mitre_tactic": r["mitre_tactic"],
                "mitre_technique": r["mitre_technique"],
                "uri": r["uri"],
                "raw_data": raw,
            })
        return result
    finally:
        conn.close()


def upsert_uba_profile(
    ip: str,
    risk_score: int,
    tier: str,
    req_count: int,
    error_count: int,
    avg_cadence: float,
    std_cadence: float,
    idor_count: int,
    tls_fingerprint: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
):
    now = datetime.now(timezone.utc).isoformat()
    det_str = json.dumps(details) if details else None
    with _db_lock:
        conn = get_connection()
        try:
            with conn:
                conn.execute(
                    """INSERT INTO uba_profiles 
                       (ip, risk_score, tier, last_seen, req_count, error_count, avg_cadence, std_cadence, idor_count, tls_fingerprint, details)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(ip) DO UPDATE SET
                           risk_score=excluded.risk_score,
                           tier=excluded.tier,
                           last_seen=excluded.last_seen,
                           req_count=excluded.req_count,
                           error_count=excluded.error_count,
                           avg_cadence=excluded.avg_cadence,
                           std_cadence=excluded.std_cadence,
                           idor_count=excluded.idor_count,
                           tls_fingerprint=COALESCE(excluded.tls_fingerprint, uba_profiles.tls_fingerprint),
                           details=excluded.details""",
                    (ip, risk_score, tier, now, req_count, error_count, avg_cadence, std_cadence, idor_count, tls_fingerprint, det_str)
                )
        finally:
            conn.close()


def get_uba_profiles() -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        cur = conn.execute("SELECT * FROM uba_profiles ORDER BY risk_score DESC, last_seen DESC LIMIT 50")
        rows = cur.fetchall()
        result = []
        for r in rows:
            det = None
            if r["details"]:
                try:
                    det = json.loads(r["details"])
                except Exception:
                    det = r["details"]
            result.append({
                "ip": r["ip"],
                "risk_score": r["risk_score"],
                "tier": r["tier"],
                "last_seen": r["last_seen"],
                "req_count": r["req_count"],
                "error_count": r["error_count"],
                "avg_cadence": r["avg_cadence"],
                "std_cadence": r["std_cadence"],
                "idor_count": r["idor_count"],
                "tls_fingerprint": r["tls_fingerprint"] or "unknown",
                "details": det or {},
            })
        return result
    finally:
        conn.close()


def is_canary_token(token_str: str) -> Optional[Dict[str, Any]]:
    """Check if a string matches an active canary token."""
    if not token_str:
        return None
    conn = get_connection()
    try:
        cur = conn.execute("SELECT * FROM canary_tokens WHERE token_value = ? LIMIT 1", (token_str.strip(),))
        row = cur.fetchone()
        if row:
            return dict(row)
        return None
    finally:
        conn.close()


def mark_canary_triggered(token_value: str):
    now = datetime.now(timezone.utc).isoformat()
    with _db_lock:
        conn = get_connection()
        try:
            with conn:
                conn.execute(
                    "UPDATE canary_tokens SET status='triggered', triggered_at=? WHERE token_value=?",
                    (now, token_value)
                )
        finally:
            conn.close()


def record_ban(ip: str, tier: str, reason: str, duration_sec: int = 3600):
    now_dt = datetime.now(timezone.utc)
    now_str = now_dt.isoformat()
    expires_str = datetime.fromtimestamp(now_dt.timestamp() + duration_sec, timezone.utc).isoformat()
    with _db_lock:
        conn = get_connection()
        try:
            with conn:
                conn.execute(
                    """INSERT INTO banned_ips (ip, tier, reason, banned_at, expires_at)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(ip) DO UPDATE SET
                           tier=excluded.tier,
                           reason=excluded.reason,
                           banned_at=excluded.banned_at,
                           expires_at=excluded.expires_at""",
                    (ip, tier, reason, now_str, expires_str)
                )
        finally:
            conn.close()


def remove_ban(ip: str):
    with _db_lock:
        conn = get_connection()
        try:
            with conn:
                conn.execute("DELETE FROM banned_ips WHERE ip = ?", (ip,))
        finally:
            conn.close()


def get_banned_ips() -> List[Dict[str, Any]]:
    conn = get_connection()
    try:
        cur = conn.execute("SELECT * FROM banned_ips ORDER BY banned_at DESC")
        return [dict(r) for r in cur.fetchall()]
    finally:
        conn.close()


def record_pcap_capture(
    capture_id: str,
    incident_id: str,
    ip: str,
    file_path: str,
    packet_count: int = 0,
    size_bytes: int = 0
):
    now = datetime.now(timezone.utc).isoformat()
    with _db_lock:
        conn = get_connection()
        try:
            with conn:
                conn.execute(
                    """INSERT INTO pcap_captures 
                       (capture_id, incident_id, ip, file_path, captured_at, packet_count, size_bytes)
                       VALUES (?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(capture_id) DO UPDATE SET
                           packet_count=excluded.packet_count,
                           size_bytes=excluded.size_bytes""",
                    (capture_id, incident_id, ip, file_path, now, packet_count, size_bytes)
                )
        finally:
            conn.close()


def get_pcap_capture(incident_id: str) -> Optional[Dict[str, Any]]:
    conn = get_connection()
    try:
        cur = conn.execute(
            "SELECT * FROM pcap_captures WHERE incident_id = ? OR capture_id = ? ORDER BY captured_at DESC LIMIT 1",
            (incident_id, incident_id)
        )
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_mitre_counts() -> Dict[str, int]:
    conn = get_connection()
    try:
        cur = conn.execute(
            """SELECT mitre_technique, COUNT(*) as cnt 
               FROM security_events 
               WHERE mitre_technique IS NOT NULL AND mitre_technique != '' 
               GROUP BY mitre_technique 
               ORDER BY cnt DESC"""
        )
        return {r["mitre_technique"]: r["cnt"] for r in cur.fetchall()}
    finally:
        conn.close()


# Auto-initialize database on module import
init_db()

