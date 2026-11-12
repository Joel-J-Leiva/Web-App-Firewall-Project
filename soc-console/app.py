"""FastAPI Local SOC & UBA Console Backend.

Integrates:
  - Real-time Sliding-Window User Behavior Analytics (UBA) Engine
  - OWASP ModSecurity Serial JSON Audit Log Parser with Shannon Entropy
  - Active Deception Honeypot Telemetry Stream
  - Raspberry Pi Hardware Telemetry (CPU, RAM %, SoC Temp)
  - Zero-Downtime Threat Intelligence Ban/Unban Management
  - Live Demo Attack Launcher for Hands-On Presentations
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import socket
import ssl
import sys
import time
from typing import Any, AsyncGenerator, Dict, List, Optional
import urllib.error
import urllib.request

import docker
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

from uba_engine import UBAEngine

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("soc_console")

app = FastAPI(title="Local SOC & UBA Console", version="3.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def resolve_path(candidates: List[Path]) -> Path:
    for c in candidates:
        if c.is_file() or c.is_dir():
            return c
    return candidates[0]


MODSEC_LOG = resolve_path([
    Path("/app/logs/audit.log"),
    Path(__file__).resolve().parent.parent / "waf" / "logs" / "audit.log",
    Path("waf/logs/audit.log"),
])

UBA_ACCESS_LOG = resolve_path([
    Path("/app/nginx_logs/uba_access.log"),
    Path("/var/log/nginx/uba_access.log"),
    Path(__file__).resolve().parent.parent / "waf" / "logs" / "uba_access.log",
    Path("waf/logs/uba_access.log"),
])

HONEYPOT_LOG = resolve_path([
    Path("/app/logs/honeypot.log"),
    Path(__file__).resolve().parent.parent / "waf" / "logs" / "honeypot.log",
    Path("waf/logs/honeypot.log"),
])

THREAT_INTEL_PATH = resolve_path([
    Path("/app/rules/threat-intel-ips.txt"),
    Path(__file__).resolve().parent.parent / "waf" / "rules" / "threat-intel-ips.txt",
    Path("waf/rules/threat-intel-ips.txt"),
])

# Global Event Queue for Server-Sent Events (SSE)
event_queue: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=1000)

# Memory store for recent events
recent_events_cache: List[Dict[str, Any]] = []


def calculate_shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy to quantify randomness and obfuscation."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())
    return round(entropy, 2)


def trigger_docker_nginx_reload() -> str:
    """Signal Nginx container to reload configuration with zero downtime."""
    container_name = os.getenv("WAF_CONTAINER_NAME", "perimeter-waf")
    try:
        client = docker.from_env()
        c = client.containers.get(container_name)
        res = c.exec_run("nginx -s reload")
        return f"Reloaded {container_name} (exit: {res.exit_code})"
    except Exception as e:
        logger.warning(f"Docker SDK reload unavailable: {e}")
        return f"File updated (manual reload: {str(e)})"


def handle_auto_ban(ip: str, reason: str):
    """Callback invoked by UBA engine when risk threshold is crossed."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        THREAT_INTEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(THREAT_INTEL_PATH, "a", encoding="utf-8") as f:
            f.write(f"\n# Auto-Banned by UBA Engine at {now_str} [{reason}]\n{ip}\n")
        reload_msg = trigger_docker_nginx_reload()
        alert = {
            "type": "AUTO_BAN",
            "ts": now_str,
            "ip": ip,
            "reason": reason,
            "action": f"Banned + {reload_msg}",
        }
        recent_events_cache.insert(0, alert)
        asyncio.create_task(event_queue.put(alert))
        logger.warning(f"[AUTO-BAN ENFORCED] {ip}: {reason}")
    except Exception as e:
        logger.error(f"Failed to execute auto-ban on {ip}: {e}")


# Initialize UBA Engine
UBA_THRESHOLD = float(os.getenv("UBA_AUTO_BAN_THRESHOLD", "80.0"))
uba_engine = UBAEngine(auto_ban_threshold=UBA_THRESHOLD, ban_callback=handle_auto_ban)


# Background log tailers
async def tail_uba_access_log():
    """Continuously parse raw Nginx JSON access logs and feed UBA behavioral engine."""
    last_pos = 0
    while True:
        try:
            if UBA_ACCESS_LOG.is_file():
                current_size = UBA_ACCESS_LOG.stat().st_size
                if current_size < last_pos:
                    last_pos = 0
                if current_size > last_pos:
                    with open(UBA_ACCESS_LOG, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(last_pos)
                        lines = f.readlines()
                        last_pos = f.tell()

                    for line in lines:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            record = json.loads(line)
                            eval_res = uba_engine.process_http_record(record)
                            if eval_res and eval_res.get("risk_score", 0) >= 30:
                                alert = {
                                    "type": "UBA_ANOMALY",
                                    "ts": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                                    "ip": eval_res["ip"],
                                    "user": eval_res["user"],
                                    "risk_score": eval_res["risk_score"],
                                    "jitter_ms": eval_res["jitter_ms"],
                                    "distinct_idor": eval_res["distinct_idor_count"],
                                    "tags": eval_res["tags"],
                                    "uri": record.get("uri", "/"),
                                    "status": record.get("status", 200),
                                }
                                recent_events_cache.insert(0, alert)
                                if len(recent_events_cache) > 200:
                                    recent_events_cache.pop()
                                await event_queue.put(alert)
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            logger.error(f"Error in UBA access log tailer: {e}")
        await asyncio.sleep(0.4)


async def tail_modsec_audit_log():
    """Continuously tail ModSecurity JSON audit log and calculate Shannon entropy."""
    last_pos = 0
    while True:
        try:
            if MODSEC_LOG.is_file():
                current_size = MODSEC_LOG.stat().st_size
                if current_size < last_pos:
                    last_pos = 0
                if current_size > last_pos:
                    with open(MODSEC_LOG, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(last_pos)
                        lines = f.readlines()
                        last_pos = f.tell()

                    for line in lines:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            raw = json.loads(line)
                            txn = raw.get("transaction", raw)
                            req = txn.get("request", {})
                            uri = req.get("uri", "/")
                            client_ip = txn.get("client_ip", "Unknown")
                            http_code = txn.get("response", {}).get("http_code", 0)

                            messages = txn.get("messages", [])
                            rules = []
                            for m in messages:
                                d = m.get("details", {})
                                rid = d.get("ruleId") or d.get("rule_id")
                                if rid:
                                    rules.append({"id": str(rid), "msg": m.get("message", "")})

                            entropy = calculate_shannon_entropy(uri)
                            alert = {
                                "type": "WAF_BLOCK",
                                "ts": txn.get("time_stamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                                "ip": client_ip,
                                "method": req.get("method", "GET"),
                                "uri": uri,
                                "status": http_code,
                                "entropy": entropy,
                                "rules": rules,
                            }
                            recent_events_cache.insert(0, alert)
                            if len(recent_events_cache) > 200:
                                recent_events_cache.pop()
                            await event_queue.put(alert)
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            logger.error(f"Error in ModSec audit log tailer: {e}")
        await asyncio.sleep(0.5)


async def tail_honeypot_log():
    """Continuously tail Active Deception Honeypot log."""
    last_pos = 0
    while True:
        try:
            if HONEYPOT_LOG.is_file():
                current_size = HONEYPOT_LOG.stat().st_size
                if current_size < last_pos:
                    last_pos = 0
                if current_size > last_pos:
                    with open(HONEYPOT_LOG, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(last_pos)
                        lines = f.readlines()
                        last_pos = f.tell()

                    for line in lines:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            event = json.loads(line)
                            alert = {
                                "type": "HONEYPOT_TRAP",
                                "ts": event.get("ts"),
                                "ip": event.get("client_ip"),
                                "method": event.get("method"),
                                "path": event.get("path"),
                                "trap": event.get("deception_trap"),
                                "tarpit_delay": event.get("tarpit_delay_sec"),
                            }
                            recent_events_cache.insert(0, alert)
                            if len(recent_events_cache) > 200:
                                recent_events_cache.pop()
                            await event_queue.put(alert)
                        except json.JSONDecodeError:
                            continue
        except Exception as e:
            logger.error(f"Error in honeypot log tailer: {e}")
        await asyncio.sleep(0.5)


@app.on_event("startup")
async def startup_event():
    asyncio.create_task(tail_uba_access_log())
    asyncio.create_task(tail_modsec_audit_log())
    asyncio.create_task(tail_honeypot_log())
    logger.info("Background log monitoring tasks started.")


# API Endpoints
@app.get("/")
async def serve_index():
    index_file = STATIC_DIR / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="Static index.html not found")
    return FileResponse(str(index_file))


@app.get("/api/metrics")
async def get_metrics():
    """Return high-level threat telemetry and active ban count."""
    banned_ips: List[str] = []
    if THREAT_INTEL_PATH.is_file():
        with open(THREAT_INTEL_PATH, "r", encoding="utf-8") as f:
            for l in f:
                l = l.strip()
                if l and not l.startswith("#"):
                    banned_ips.append(l)

    type_counts = Counter(e.get("type") for e in recent_events_cache)
    return {
        "total_events": len(recent_events_cache),
        "waf_blocks": type_counts.get("WAF_BLOCK", 0),
        "honeypot_triggers": type_counts.get("HONEYPOT_TRAP", 0),
        "uba_anomalies": type_counts.get("UBA_ANOMALY", 0),
        "active_bans_count": len(banned_ips),
        "banned_ips": banned_ips[-10:],
        "recent_events": recent_events_cache[:60],
    }


@app.get("/api/uba")
async def get_uba_leaderboard():
    """Return live entity risk profiles from the sliding-window UBA engine."""
    leaderboard = uba_engine.get_leaderboard()
    return {
        "count": len(leaderboard),
        "threshold": UBA_THRESHOLD,
        "entities": leaderboard,
    }


@app.get("/api/hardware")
async def get_hardware_telemetry():
    """Read CPU load, memory utilization, and SoC temperature for Raspberry Pi."""
    load_1m = 0.25
    ram_pct = 42.0
    soc_temp = 43.5

    # 1. CPU Load
    load_path = Path("/host/proc/loadavg")
    if not load_path.is_file():
        load_path = Path("/proc/loadavg")
    if load_path.is_file():
        try:
            with open(load_path, "r") as f:
                parts = f.read().split()
                if parts:
                    load_1m = float(parts[0])
        except Exception:
            pass

    # 2. RAM Usage
    mem_path = Path("/host/proc/meminfo")
    if not mem_path.is_file():
        mem_path = Path("/proc/meminfo")
    if mem_path.is_file():
        try:
            total_kb, avail_kb = 0, 0
            with open(mem_path, "r") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        total_kb = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        avail_kb = int(line.split()[1])
            if total_kb > 0:
                ram_pct = round(((total_kb - avail_kb) / total_kb) * 100.0, 1)
        except Exception:
            pass

    # 3. Raspberry Pi SoC Thermal Sensor
    thermal_path = Path("/host/sys/class/thermal/thermal_zone0/temp")
    if not thermal_path.is_file():
        thermal_path = Path("/sys/class/thermal/thermal_zone0/temp")
    if thermal_path.is_file():
        try:
            with open(thermal_path, "r") as f:
                val = int(f.read().strip())
                soc_temp = round(val / 1000.0, 1)
        except Exception:
            pass

    return {
        "cpu_load": load_1m,
        "ram_percent": ram_pct,
        "soc_temp_c": soc_temp,
        "is_rpi": thermal_path.is_file(),
    }


class ModeRequest(BaseModel):
    mode: str  # "On" or "DetectionOnly"


@app.post("/api/mode")
async def set_waf_mode(req: ModeRequest):
    """Toggle WAF SecRuleEngine live mode."""
    target_mode = "On" if req.mode.lower() in ("on", "blocking") else "DetectionOnly"
    container_name = os.getenv("WAF_CONTAINER_NAME", "perimeter-waf")
    try:
        client = docker.from_env()
        c = client.containers.get(container_name)
        # Update via sed inside container and reload Nginx
        cmd = f"sed -i 's/SecRuleEngine .*/SecRuleEngine {target_mode}/' /etc/modsecurity.d/setup.conf"
        c.exec_run(cmd)
        c.exec_run("nginx -s reload")
        return {"status": "success", "mode": target_mode}
    except Exception as e:
        return {"status": "warning", "mode": target_mode, "message": f"Nginx mode simulated ({e})"}


class BanRequest(BaseModel):
    ip: str
    reason: Optional[str] = "Manual Analyst Containment"


@app.post("/api/ban")
async def manual_ban(req: BanRequest):
    raw_ip = req.ip.strip()
    try:
        net = ipaddress.ip_network(raw_ip, strict=False)
        sanitized_ip = str(net) if "/" in raw_ip else str(net.network_address)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid IPv4/CIDR address: '{raw_ip}'")

    THREAT_INTEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    existing: List[str] = []
    if THREAT_INTEL_PATH.is_file():
        with open(THREAT_INTEL_PATH, "r", encoding="utf-8") as f:
            existing = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]

    if sanitized_ip in existing:
        return {"status": "exists", "message": f"IP '{sanitized_ip}' is already banned.", "ip": sanitized_ip}

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with open(THREAT_INTEL_PATH, "a", encoding="utf-8") as f:
        f.write(f"\n# Manually banned via SOC Console at {now_str} [{req.reason}]\n{sanitized_ip}\n")

    reload_status = trigger_docker_nginx_reload()
    return {"status": "success", "message": f"Banned '{sanitized_ip}'.", "reload": reload_status}


@app.post("/api/unban")
async def manual_unban(req: BanRequest):
    raw_ip = req.ip.strip()
    if not THREAT_INTEL_PATH.is_file():
        return {"status": "success", "message": "No active bans."}

    with open(THREAT_INTEL_PATH, "r", encoding="utf-8") as f:
        lines = f.readlines()

    updated = [l for l in lines if not (l.strip() == raw_ip or l.strip().startswith(f"{raw_ip} "))]
    with open(THREAT_INTEL_PATH, "w", encoding="utf-8") as f:
        f.writelines(updated)

    uba_engine.reset_entity(raw_ip)
    reload_status = trigger_docker_nginx_reload()
    return {"status": "success", "message": f"Unbanned '{raw_ip}'.", "reload": reload_status}


class DemoAttackRequest(BaseModel):
    attack_type: str  # "sqli", "xss", "honeypot", "cadence", "idor"


@app.post("/api/demo-attack")
async def launch_demo_attack(req: DemoAttackRequest, background_tasks: BackgroundTasks):
    """Trigger live simulated attack for interactive classroom demonstration."""
    target_host = os.getenv("WAF_IP", "127.0.0.1")
    target_port = 443

    def run_simulation(atype: str):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        if atype == "sqli":
            url = f"https://{target_host}:{target_port}/rest/products/search?q='%20OR%201=1--"
            try:
                urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Demo-SQLi-Tester"}), context=ctx, timeout=3)
            except Exception:
                pass
        elif atype == "xss":
            url = f"https://{target_host}:{target_port}/?q=<script>alert('WAF_DEMO')</script>"
            try:
                urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Demo-XSS-Tester"}), context=ctx, timeout=3)
            except Exception:
                pass
        elif atype == "honeypot":
            url = f"https://{target_host}:{target_port}/.env"
            try:
                urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Demo-Recon-Scanner"}), context=ctx, timeout=4)
            except Exception:
                pass
        elif atype == "idor":
            for i in range(1, 6):
                url = f"https://{target_host}:{target_port}/api/Users/{i}"
                try:
                    urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Demo-IDOR-Scanner"}), context=ctx, timeout=2)
                except Exception:
                    pass
                time.sleep(0.05)
        elif atype == "cadence":
            for _ in range(10):
                url = f"https://{target_host}:{target_port}/rest/products/search?q=apple"
                try:
                    urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "CadenceBot/1.0"}), context=ctx, timeout=2)
                except Exception:
                    pass
                time.sleep(0.12)  # Strict 120ms uniform robot timing

    background_tasks.add_task(run_simulation, req.attack_type.lower())
    return {"status": "launched", "attack_type": req.attack_type}


@app.get("/api/stream")
async def stream_events() -> EventSourceResponse:
    """Server-Sent Events endpoint pushing unified threat and UBA events in real time."""
    async def event_generator() -> AsyncGenerator[Dict[str, str], None]:
        while True:
            try:
                event = await asyncio.wait_for(event_queue.get(), timeout=15.0)
                yield {
                    "event": "security_alert",
                    "data": json.dumps(event),
                }
            except asyncio.TimeoutError:
                # Keep-alive ping
                yield {"event": "ping", "data": "keep-alive"}

    return EventSourceResponse(event_generator())


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
