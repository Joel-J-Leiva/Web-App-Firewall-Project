"""FastAPI Real-Time SOC Dashboard & Threat Telemetry Backend.

Parses ModSecurity serial JSON audit logs, provides real-time SSE event streaming,
calculates threat KPIs, and enables one-click IP banning with Nginx reload.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
from typing import Any, AsyncGenerator, Dict, List, Optional

import docker
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("soc-dashboard")

app = FastAPI(title="WAF SOC Dashboard", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Static files mount
STATIC_DIR = Path(__file__).resolve().parent / "static"
if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def resolve_log_path() -> Path:
    """Resolve audit log path inside container or fallback during local testing."""
    candidates = [
        Path("/app/logs/audit.log"),
        Path(__file__).resolve().parent.parent / "waf" / "logs" / "audit.log",
        Path("waf/logs/audit.log"),
        Path("logs/audit.log"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    return candidates[0]


def resolve_rules_path() -> Path:
    """Resolve threat-intel-ips.txt path inside container or local environment."""
    candidates = [
        Path("/app/rules/threat-intel-ips.txt"),
        Path(__file__).resolve().parent.parent / "waf" / "rules" / "threat-intel-ips.txt",
        Path("waf/rules/threat-intel-ips.txt"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    return candidates[0]


CRS_RULE_MAP: Dict[str, str] = {
    "920350": "Protocol: Host header is numeric IP address",
    "920272": "Protocol: Restricted character in request",
    "930100": "Path Traversal: Directory Traversal attack",
    "930110": "Path Traversal: OS File Access Attempt (/etc/passwd)",
    "931100": "RFI: Remote File Inclusion detection",
    "932100": "RCE: Unix Shell Command execution",
    "932130": "RCE: Unix shell expression / command injection",
    "941100": "XSS: Scripting Heuristic / libinjection",
    "941110": "XSS: HTML Script Tag injection",
    "941160": "XSS: Event Handler injection",
    "942100": "SQLi: SQL Injection libinjection match",
    "942110": "SQLi: Boolean operator / Tautology injection",
    "942190": "SQLi: Comment character / String concatenation",
    "944150": "Log4j / JNDI: Remote Code Execution payload (${jndi:...})",
    "949110": "CRS Inbound Anomaly Threshold Exceeded (HTTP 403 BLOCK)",
    "20001": "Threat Intelligence Feed: Blacklisted IP match",
    "20002": "Virtual Patch: Sensitive Directory / API Enumeration (/ftp, /api/Users)",
    "20003": "Stateful Rate Limit: Login Brute-Force Block (HTTP 429)",
    "20004": "Stateful Rate Limit: Login Attempt Tracking",
    "20005": "Outbound DLP: Sensitive Stack Trace / Private Key Intercepted (HTTP 502)",
}


def classify_category(rules: List[Dict[str, Any]], uri: str) -> str:
    """Categorize the transaction based on triggered rules and URI patterns."""
    rule_ids = {str(r.get("id")) for r in rules}

    if "20001" in rule_ids:
        return "Threat Intel"
    if "20002" in rule_ids or "/ftp" in uri or "/api/Users" in uri:
        return "Virtual Patch"
    if "20003" in rule_ids or "20004" in rule_ids:
        return "Brute Force"
    if "20005" in rule_ids:
        return "Outbound DLP"
    if any(rid.startswith("942") for rid in rule_ids):
        return "SQLi"
    if any(rid.startswith("941") for rid in rule_ids):
        return "XSS"
    if any(rid.startswith("930") or rid.startswith("931") or rid.startswith("932") or rid == "944150" for rid in rule_ids):
        return "LFI/RCE"

    return "Protocol/Other"


def parse_transaction(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract and normalize ModSecurity transaction details."""
    txn = raw.get("transaction", raw)
    if not isinstance(txn, dict):
        return None

    client_ip = (
        txn.get("client_ip")
        or txn.get("client_addr")
        or txn.get("request", {}).get("headers", {}).get("x-forwarded-for")
        or "Unknown"
    )

    req = txn.get("request", {})
    http_method = req.get("method", "GET")
    uri = req.get("uri", "/")
    headers = req.get("headers", {})

    resp = txn.get("response", {})
    http_code = resp.get("http_code", 0)

    timestamp = txn.get("time_stamp") or txn.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    messages = txn.get("messages", [])
    rules_triggered: List[Dict[str, Any]] = []
    anomaly_score: Optional[int] = None
    severities: List[str] = []

    for msg in messages:
        details = msg.get("details", {})
        rule_id = str(details.get("ruleId") or details.get("rule_id") or "")
        if not rule_id:
            m = re.search(r'\[id "(\d+)"\]', msg.get("message", ""))
            if m:
                rule_id = m.group(1)

        severity = str(details.get("severity") or msg.get("severity") or "NOTICE").upper()
        if severity:
            severities.append(severity)

        data_field = str(details.get("data") or "")
        combined = f"{msg.get('message', '')} {data_field}"
        score_match = re.search(r"(?:Total Score|Total Inbound Score|anomaly_score)[:= ]+(\d+)", combined, re.IGNORECASE)
        if score_match:
            try:
                anomaly_score = int(score_match.group(1))
            except ValueError:
                pass

        if rule_id:
            rules_triggered.append({
                "id": rule_id,
                "severity": severity,
                "description": CRS_RULE_MAP.get(rule_id, msg.get("message", "Custom Rule Detection")),
                "data": data_field,
            })

    if anomaly_score is None:
        weights = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
        calc = sum(weights.get(s, 1) for s in severities if s != "NOTICE")
        anomaly_score = calc if calc > 0 else 0

    max_severity = "NOTICE"
    for s in ["CRITICAL", "ERROR", "WARNING", "NOTICE"]:
        if s in severities:
            max_severity = s
            break

    is_blocked = (http_code in (403, 429, 502)) or any(r["id"] in ("949110", "20001", "20002", "20003", "20005") for r in rules_triggered)
    category = classify_category(rules_triggered, uri)

    return {
        "timestamp": timestamp,
        "client_ip": client_ip,
        "method": http_method,
        "uri": uri,
        "headers": headers,
        "http_code": http_code,
        "rules": rules_triggered,
        "anomaly_score": anomaly_score,
        "max_severity": max_severity,
        "is_blocked": is_blocked,
        "category": category,
    }


def parse_all_events(log_path: Path) -> List[Dict[str, Any]]:
    """Parse entire audit log file into structured transaction events."""
    events: List[Dict[str, Any]] = []
    if not log_path.is_file():
        return events

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw_json = json.loads(stripped)
                parsed = parse_transaction(raw_json)
                if parsed and parsed["is_blocked"]:
                    events.append(parsed)
            except json.JSONDecodeError:
                continue

    return events


class BanRequest(BaseModel):
    ip: str


@app.get("/")
async def serve_index():
    index_file = STATIC_DIR / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="Frontend static index.html not found")
    return FileResponse(str(index_file))


@app.get("/api/metrics")
async def get_metrics():
    log_path = resolve_log_path()
    events = parse_all_events(log_path)

    total_blocked = len(events)
    unique_ips = len({e["client_ip"] for e in events})

    category_counter = Counter(e["category"] for e in events)
    rule_counter = Counter(r["id"] for e in events for r in e["rules"])
    ip_counter = Counter(e["client_ip"] for e in events)

    scores = [e["anomaly_score"] for e in events if e.get("anomaly_score")]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0

    top_rule_id = rule_counter.most_common(1)[0][0] if rule_counter else "None"
    top_rule_desc = CRS_RULE_MAP.get(top_rule_id, "Inbound CRS Filter")

    top_ips = [{"ip": ip, "count": count} for ip, count in ip_counter.most_common(5)]

    recent_events = events[-50:]
    recent_events.reverse()

    categories_template = {
        "SQLi": category_counter.get("SQLi", 0),
        "XSS": category_counter.get("XSS", 0),
        "LFI/RCE": category_counter.get("LFI/RCE", 0),
        "Virtual Patch": category_counter.get("Virtual Patch", 0),
        "Brute Force": category_counter.get("Brute Force", 0),
        "Threat Intel": category_counter.get("Threat Intel", 0),
        "Outbound DLP": category_counter.get("Outbound DLP", 0),
        "Protocol/Other": category_counter.get("Protocol/Other", 0),
    }

    return {
        "total_blocked": total_blocked,
        "unique_attacker_ips": unique_ips,
        "active_paranoia_level": os.getenv("PARANOIA_LEVEL", "2"),
        "avg_anomaly_score": avg_score,
        "top_rule": f"Rule {top_rule_id} ({top_rule_desc})",
        "attacks_by_category": categories_template,
        "top_ips": top_ips,
        "recent_events": recent_events,
    }


@app.get("/api/stream")
async def sse_stream() -> EventSourceResponse:
    async def event_generator() -> AsyncGenerator[Dict[str, str], None]:
        log_path = resolve_log_path()
        last_pos = 0

        # Seek to end of file if it exists
        if log_path.is_file():
            last_pos = log_path.stat().st_size

        while True:
            if not log_path.is_file():
                await asyncio.sleep(1)
                continue

            current_size = log_path.stat().st_size
            if current_size < last_pos:
                # Log was rotated or truncated
                last_pos = 0

            if current_size > last_pos:
                with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(last_pos)
                    lines = f.readlines()
                    last_pos = f.tell()

                for line in lines:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        raw_json = json.loads(stripped)
                        parsed = parse_transaction(raw_json)
                        if parsed and parsed["is_blocked"]:
                            yield {
                                "event": "alert",
                                "data": json.dumps(parsed),
                            }
                    except json.JSONDecodeError:
                        continue

            await asyncio.sleep(0.5)

    return EventSourceResponse(event_generator())


@app.post("/api/ban")
async def ban_ip(req: BanRequest):
    raw_ip = req.ip.strip()
    try:
        network = ipaddress.ip_network(raw_ip, strict=False)
        sanitized_ip = str(network) if "/" in raw_ip else str(network.network_address)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid IPv4/CIDR address format: '{raw_ip}'")

    rules_path = resolve_rules_path()
    rules_path.parent.mkdir(parents=True, exist_ok=True)

    # Check if already in file
    existing_entries: List[str] = []
    if rules_path.is_file():
        with open(rules_path, "r", encoding="utf-8") as f:
            existing_entries = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]

    if sanitized_ip in existing_entries:
        return {"status": "exists", "message": f"IP/CIDR '{sanitized_ip}' is already present in Threat Intelligence blocklist.", "ip": sanitized_ip}

    # Append to threat intelligence file
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with open(rules_path, "a", encoding="utf-8") as f:
        f.write(f"\n# Manually banned via SOC Dashboard at {now_str}\n{sanitized_ip}\n")

    logger.info(f"Appended {sanitized_ip} to {rules_path}")

    # Trigger zero-downtime Nginx reload via Docker SDK
    container_name = os.getenv("WAF_CONTAINER_NAME", "perimeter-waf")
    reload_status = "untriggered"
    try:
        client = docker.from_env()
        waf_container = client.containers.get(container_name)
        exec_res = waf_container.exec_run("nginx -s reload")
        reload_status = f"success (exit code {exec_res.exit_code})"
        logger.info(f"Nginx reloaded inside {container_name}: {reload_status}")
    except Exception as e:
        logger.warning(f"Could not signal Nginx reload via Docker SDK: {e}. Changes saved to file.")
        reload_status = f"manual reload required ({str(e)})"

    return {
        "status": "success",
        "message": f"Successfully banned '{sanitized_ip}' in Threat Intelligence feed.",
        "ip": sanitized_ip,
        "nginx_reload": reload_status,
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
