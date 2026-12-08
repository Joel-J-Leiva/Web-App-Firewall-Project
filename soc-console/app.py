"""FastAPI Local SOC & UBA Console Backend with PoW Gate & PCAP Forensics.

Integrates:
  - Real-time Sliding-Window User Behavior Analytics (UBA) Engine
  - SHA-256 Proof-of-Work (PoW) Interstitial Challenge & Verification Gate
  - OWASP ModSecurity Serial JSON Audit Log Parser with Shannon Entropy
  - MITRE ATT&CK Framework Mapping Matrix
  - Active Deception Honeypot & Canary Token Tripwire Management
  - Raspberry Pi Hardware Telemetry (CPU, RAM %, SoC Temp)
  - Forensic 5-second RAM PCAP Recorder & Downloader
  - Zero-Downtime Threat Intelligence Ban/Unban & Kernel nftables Escalation
  - Interactive Attack & Replay Lab for Live Demonstrations
"""

from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, AsyncGenerator, Dict, List, Optional, Set
import urllib.error
import urllib.parse
import urllib.request

import docker
from fastapi import BackgroundTasks, Depends, FastAPI, Form, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

import database
from mitre_mapper import map_rule_to_mitre
import pcap_recorder
from uba_engine import UBAEngine, canary_queue_watcher

import http.client

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("soc_console")

def sanitize_log_val(val: Any, max_len: int = 128) -> str:
    """Strip control characters, newlines, and carriage returns to prevent log injection (CWE-117)."""
    return re.sub(r'[\r\n\x00-\x1f]', '', str(val))[:max_len]

app = FastAPI(title="Local SOC, UBA & Deception Console", version="4.0.0")

_raw_waf_ip = os.getenv("WAF_IP", "192.168.50.1")
_raw_soc_port = os.getenv("SOC_PORT", "8443")

ALLOWED_ORIGINS = [
    f"http://{_raw_waf_ip}:{_raw_soc_port}",
    f"https://{_raw_waf_ip}:{_raw_soc_port}",
    f"http://{_raw_waf_ip}",
    f"https://{_raw_waf_ip}",
    "https://waf.local",
    "https://waf.local:8443",
    "http://localhost:8443",
    "https://localhost:8443",
    "http://localhost:8000",
    "https://localhost:8000",
    "http://127.0.0.1:8443",
    "https://127.0.0.1:8443",
    "http://127.0.0.1:8000",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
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

RULES_DIR = resolve_path([
    Path("/app/rules"),
    Path(__file__).resolve().parent.parent / "waf" / "rules",
    Path("waf/rules"),
])

CANARY_QUEUE = resolve_path([
    Path("/app/logs/new_canaries.queue"),
    Path(__file__).resolve().parent.parent / "waf" / "logs" / "new_canaries.queue",
    Path("waf/logs/new_canaries.queue"),
])

# Cryptographic and threshold parameters
WAF_IP = os.getenv("WAF_IP", "192.168.50.1")
SOC_PORT = int(os.getenv("SOC_PORT", "8443"))
POW_DIFFICULTY_ZEROS = int(os.getenv("POW_DIFFICULTY_ZEROS", "4"))
UBA_POW_THRESHOLD = float(os.getenv("UBA_POW_THRESHOLD", "45"))
UBA_L7_BAN_THRESHOLD = float(os.getenv("UBA_L7_BAN_THRESHOLD", "80"))
UBA_KERNEL_DROP_THRESHOLD = float(os.getenv("UBA_KERNEL_DROP_THRESHOLD", "95"))
COOKIE_HMAC_SECRET = os.getenv("COOKIE_HMAC_SECRET", "super_secret_cookie_hmac_waf_lab_2026")
ORIGIN_SHARED_SECRET = os.getenv("ORIGIN_SHARED_SECRET", "")
WAF_CONTAINER_NAME = os.getenv("WAF_CONTAINER_NAME", "perimeter-waf")
SOC_ADMIN_TOKEN = os.getenv("SOC_ADMIN_TOKEN", "").strip()
_PLACEHOLDER_TOKEN = "replace_with_64_char_random_hex_token"


def require_admin_token(x_soc_token: str = Header(default="")) -> None:
    """Gate state-changing endpoints (ban, mode, demo attacks) behind SOC_ADMIN_TOKEN.

    Fails closed: if no real token is configured, every admin call is refused,
    so a missing .env entry can never leave the WAF controls open.
    """
    if not SOC_ADMIN_TOKEN or SOC_ADMIN_TOKEN == _PLACEHOLDER_TOKEN:
        raise HTTPException(status_code=503, detail="SOC_ADMIN_TOKEN is not configured on the server.")
    if not hmac.compare_digest(x_soc_token.encode("utf-8"), SOC_ADMIN_TOKEN.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Missing or invalid X-SOC-Token.")

# Global Event Queue for Server-Sent Events (SSE)
event_queue: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=1000)


def calculate_shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy to quantify randomness and obfuscation."""
    if not data:
        return 0.0
    entropy = 0.0
    counts = Counter(data)
    length = len(data)
    for count in counts.values():
        p_x = count / length
        entropy += -p_x * math.log2(p_x)
    return round(entropy, 2)


# Instantiate UBA Engine
uba_engine = UBAEngine(
    rules_dir=RULES_DIR,
    pow_threshold=UBA_POW_THRESHOLD,
    l7_ban_threshold=UBA_L7_BAN_THRESHOLD,
    kernel_drop_threshold=UBA_KERNEL_DROP_THRESHOLD,
    waf_container_name=WAF_CONTAINER_NAME,
    alert_callback=lambda evt: None,
    exempt_ips=os.getenv("UBA_EXEMPT_IPS", ""),
)


# ------------------------------------------------------------------------------
# PROOF-OF-WORK (PoW) CHALLENGE & VERIFICATION ENDPOINTS
# ------------------------------------------------------------------------------

_used_challenges: Set[str] = set()
_used_challenges_lock = threading.Lock()


def mint_challenge_token() -> str:
    """Generate server-signed PoW challenge with timestamp and HMAC to prevent offline precomputation."""
    now_ts_str = str(int(time.time()))
    rand_hex = secrets.token_hex(8)
    payload = now_ts_str + ":" + rand_hex
    sig = hmac.new(COOKIE_HMAC_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return "pow_" + payload + "_" + sig


def verify_challenge_token(token: str) -> bool:
    """Verify challenge token was generated by this server, is unexpired, and hasn't been reused (CWE-345)."""
    if not token:
        return False
    if not token.startswith("pow_"):
        return False
    parts = token[4:].split("_")
    if len(parts) != 2:
        return False
    payload, sig = parts[0], parts[1]
    payload_parts = payload.split(":")
    if len(payload_parts) != 2:
        return False
    c_ts_str, _ = payload_parts
    try:
        c_ts = int(c_ts_str)
    except ValueError:
        return False

    # Check 5-minute validity window
    if abs(time.time() - c_ts) > 300:
        return False

    expected_sig = hmac.new(COOKIE_HMAC_SECRET.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(sig, expected_sig):
        return False

    # Replay protection
    with _used_challenges_lock:
        if token in _used_challenges:
            return False
        if len(_used_challenges) > 10000:
            _used_challenges.clear()
        _used_challenges.add(token)

    return True


@app.get("/__waf_challenge")
async def get_waf_challenge(request: Request, next: str = "/", format: Optional[str] = None):
    """Serve the SHA-256 Proof-of-Work challenge page or JSON parameters."""
    raw_ip = request.headers.get("x-real-ip") or (request.client.host if request.client else "127.0.0.1")
    try:
        client_ip = str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        client_ip = "127.0.0.1"
    accept = request.headers.get("accept", "")

    if format == "json" or "application/json" in accept:
        challenge_token = mint_challenge_token()
        return JSONResponse({
            "challenge": challenge_token,
            "difficulty": POW_DIFFICULTY_ZEROS,
            "next": next,
            "ip": client_ip,
        })

    challenge_html_path = STATIC_DIR / "challenge.html"
    if challenge_html_path.is_file():
        return FileResponse(challenge_html_path, media_type="text/html")
    return Response("<h1>404 Challenge Page Missing</h1>", status_code=404)


class PoWVerifyRequest(BaseModel):
    challenge: str
    nonce: int
    next: Optional[str] = "/"


@app.post("/__waf_verify")
async def post_waf_verify(
    request: Request,
    verify_req: Optional[PoWVerifyRequest] = None,
    challenge: Optional[str] = Form(None),
    nonce: Optional[int] = Form(None),
    next: Optional[str] = Form(None),
):
    """Verify SHA-256 Proof-of-Work solution and issue signed waf_clearance cookie."""
    raw_ip = request.headers.get("x-real-ip") or (request.client.host if request.client else "127.0.0.1")
    try:
        client_ip = str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        client_ip = "127.0.0.1"

    # Handle either JSON or Form body
    c_val = verify_req.challenge if verify_req else challenge
    n_val = verify_req.nonce if verify_req else nonce
    dest = (verify_req.next if verify_req else next) or "/"

    if not c_val or n_val is None:
        try:
            body_json = await request.json()
            c_val = body_json.get("challenge")
            n_val = int(body_json.get("nonce", 0))
            dest = body_json.get("next") or "/"
        except Exception:
            raise HTTPException(status_code=400, detail="Missing challenge or nonce")

    # Neutralize values for safe logging
    safe_client_ip = client_ip.replace('\r', '').replace('\n', '')

    # Validate challenge legitimacy, expiration, and replay
    if not verify_challenge_token(c_val):
        logger.warning("[POW-REJECT] Invalid, expired or replayed challenge solution from %s", safe_client_ip)
        raise HTTPException(status_code=403, detail="Invalid, expired or replayed challenge solution")

    # Cryptographic validation: SHA256(challenge + ":" + nonce) must have required leading zeros
    target_hash = hashlib.sha256(f"{c_val}:{n_val}".encode("utf-8")).hexdigest()
    expected_prefix = "0" * POW_DIFFICULTY_ZEROS

    if not target_hash.startswith(expected_prefix):
        logger.warning("[POW-FAIL] Invalid solution from %s: hash=%s...", safe_client_ip, target_hash[:10])
        raise HTTPException(status_code=403, detail="Invalid Proof-of-Work solution")

    # Solution valid! Mint HMAC-signed clearance cookie
    now_ts = int(time.time())
    exp_ts = now_ts + 3600  # 1 hour validity
    sig_payload = f"{client_ip}:{exp_ts}".encode("utf-8")
    hmac_sig = hmac.new(COOKIE_HMAC_SECRET.encode("utf-8"), sig_payload, hashlib.sha256).hexdigest()
    cookie_value = f"{client_ip}:{exp_ts}:{hmac_sig}"

    logger.info("[POW-VERIFIED] IP %s solved PoW (nonce=%d, hash=%s...). Clearance issued.", safe_client_ip, n_val, target_hash[:8])

    # Remove IP from active PoW challenges if present
    uba_engine.pow_challenged_ips.discard(client_ip)

    response = JSONResponse({
        "status": "verified",
        "cookie": cookie_value,
        "redirect": dest,
        "hash": target_hash,
    })
    response.set_cookie(
        key="waf_clearance",
        value=cookie_value,
        max_age=3600,
        path="/",
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return response


# ------------------------------------------------------------------------------
# API & METRICS ENDPOINTS
# ------------------------------------------------------------------------------

@app.get("/")
async def root():
    index_file = STATIC_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)
    return {"message": "SOC & UBA Console API online."}


@app.get("/api/events")
async def get_events(limit: int = 100):
    return database.get_recent_events(limit=limit)


@app.get("/api/uba")
async def get_uba_profiles():
    # Merge live profiles with database store
    live_profiles = uba_engine.get_profiles()
    if not live_profiles:
        return database.get_uba_profiles()
    return live_profiles


@app.get("/api/mitre")
async def get_mitre_metrics():
    counts = database.get_mitre_counts()
    return {"techniques": counts, "total_events": sum(counts.values())}


@app.get("/api/pcap/{incident_id}")
async def download_pcap(incident_id: str):
    pcap_path = pcap_recorder.get_pcap_file(incident_id)
    if not pcap_path or not pcap_path.is_file():
        raise HTTPException(status_code=404, detail="PCAP file not found or expired from RAM.")
    return FileResponse(
        pcap_path,
        media_type="application/vnd.tcpdump.pcap",
        filename=f"incident_{incident_id}.pcap"
    )


@app.get("/api/metrics")
async def get_metrics():
    """Raspberry Pi hardware metrics, active bans, and status."""
    metrics: Dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cpu_usage_pct": 0.0,
        "ram_usage_pct": 0.0,
        "ram_used_mb": 0.0,
        "ram_total_mb": 0.0,
        "soc_temp_c": None,
        "active_bans_count": len(uba_engine.banned_ips),
        "banned_ips": list(uba_engine.banned_ips),
        "pow_challenged_count": len(uba_engine.pow_challenged_ips),
        "kernel_dropped_count": len(uba_engine.kernel_dropped_ips),
    }

    try:
        proc_stat = Path("/host/proc/stat")
        if proc_stat.is_file():
            with open(proc_stat, "r") as f:
                line = f.readline()
                parts = [float(x) for x in line.split()[1:5]]
                idle = parts[3]
                total = sum(parts)
                metrics["cpu_usage_pct"] = round((1.0 - (idle / (total or 1))) * 100.0, 1)
    except Exception:
        pass

    try:
        meminfo = Path("/host/proc/meminfo")
        if meminfo.is_file():
            mem_data = {}
            with open(meminfo, "r") as f:
                for line in f:
                    p = line.split(":")
                    if len(p) == 2:
                        val = p[1].strip().split()[0]
                        mem_data[p[0].strip()] = float(val)
            total = mem_data.get("MemTotal", 0) / 1024.0
            avail = mem_data.get("MemAvailable", mem_data.get("MemFree", 0)) / 1024.0
            used = total - avail
            metrics["ram_total_mb"] = round(total, 1)
            metrics["ram_used_mb"] = round(used, 1)
            metrics["ram_usage_pct"] = round((used / (total or 1)) * 100.0, 1)
    except Exception:
        pass

    for temp_path in [
        Path("/host/sys/class/thermal/thermal_zone0/temp"),
        Path("/sys/class/thermal/thermal_zone0/temp"),
    ]:
        if temp_path.is_file():
            try:
                with open(temp_path, "r") as f:
                    val = float(f.read().strip())
                    metrics["soc_temp_c"] = round(val / 1000.0, 1)
                    break
            except Exception:
                pass

    return metrics


class BanRequest(BaseModel):
    ip: str
    action: str  # ban, unban, promote_kernel
    reason: Optional[str] = "Manual Analyst Action"


@app.post("/api/ban", dependencies=[Depends(require_admin_token)])
async def manage_ban(req: BanRequest):
    ip = req.ip.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IPv4/IPv6 address.")

    if req.action == "ban":
        uba_engine.add_to_l7_ban(ip, req.reason or "Manual Ban")
        pcap_recorder.trigger_capture(f"manual_{int(time.time())}_{ip.replace('.', '_')}", ip)
        return {"status": "success", "ip": ip, "tier": "L7 BANNED"}
    elif req.action == "promote_kernel":
        uba_engine.add_to_kernel_drop(ip, req.reason or "Manual Promotion to Kernel")
        pcap_recorder.trigger_capture(f"kernel_{int(time.time())}_{ip.replace('.', '_')}", ip)
        return {"status": "success", "ip": ip, "tier": "KERNEL DROP"}
    elif req.action == "unban":
        with uba_engine._lock:
            uba_engine.banned_ips.discard(ip)
            uba_engine.pow_challenged_ips.discard(ip)
            uba_engine.kernel_dropped_ips.discard(ip)

        # Remove from threat-intel-ips.txt and pow-challenge-ips.txt with CIDR-aware token matching
        for target_file in (uba_engine.threat_intel_file, uba_engine.pow_challenge_file):
            if target_file.is_file():
                try:
                    lines = target_file.read_text().splitlines()
                    new_lines = []
                    for l in lines:
                        tok = l.strip().split()[0] if l.strip().split() else ""
                        ip_part = tok.split("/")[0] if tok else ""
                        if ip_part != ip:
                            new_lines.append(l)
                    target_file.write_text("\n".join(new_lines) + "\n")
                except Exception as e:
                    logger.error(f"Error removing {sanitize_log_val(ip)} from {target_file.name}: {e}")

        database.remove_ban(ip)
        uba_engine.reload_nginx()
        return {"status": "success", "ip": ip, "tier": "CLEAR"}
    else:
        raise HTTPException(status_code=400, detail="Invalid action. Use 'ban', 'promote_kernel', or 'unban'.")


class ModeRequest(BaseModel):
    mode: str  # BLOCKING or DETECTION_ONLY


@app.post("/api/mode", dependencies=[Depends(require_admin_token)])
async def toggle_mode(req: ModeRequest):
    """Toggle ModSecurity engine between Blocking and Detection-Only."""
    mode = req.mode.upper()
    if mode not in ("BLOCKING", "DETECTION_ONLY"):
        raise HTTPException(status_code=400, detail="Mode must be 'BLOCKING' or 'DETECTION_ONLY'")

    rule_val = "On" if mode == "BLOCKING" else "DetectionOnly"
    try:
        client = docker.from_env()
        container = client.containers.get(WAF_CONTAINER_NAME)
        # The image renders MODSEC_RULE_ENGINE into modsecurity-override.conf, which
        # is included after modsecurity.conf and wins, so both files are updated.
        cmd = [
            "sh", "-c",
            "for f in /etc/modsecurity.d/modsecurity.conf /etc/modsecurity.d/modsecurity-override.conf; do "
            f"[ -f \"$f\" ] && sed -i 's/^SecRuleEngine .*/SecRuleEngine {rule_val}/' \"$f\"; "
            "done; true",
        ]
        res_sed = container.exec_run(cmd)
        if res_sed.exit_code != 0:
            raise HTTPException(status_code=500, detail=f"Failed to update ModSecurity config (exit code {res_sed.exit_code})")
        res_reload = container.exec_run("nginx -s reload")
        if res_reload.exit_code != 0:
            raise HTTPException(status_code=500, detail=f"Failed to reload Nginx in WAF container (exit code {res_reload.exit_code})")
        return {"status": "success", "mode": mode}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to toggle mode via Docker: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to toggle WAF mode via Docker: {str(e)}")


class AttackRequest(BaseModel):
    scenario: str  # sqli, xss, canary, tls_bot, cadence, idor


# The WAF redirects plain HTTP (port 8080) to HTTPS with a 301, so demo traffic
# must use the internal TLS listener. The server certificate is issued for the
# WAF_IP/waf.local, not the Docker service name, and this is lab-internal
# container-to-container traffic, so certificate verification is disabled here.
_DEMO_TLS_CTX = ssl.create_default_context()
_DEMO_TLS_CTX.check_hostname = False
_DEMO_TLS_CTX.verify_mode = ssl.CERT_NONE


def _demo_request(path: str, headers: Optional[Dict[str, str]] = None, timeout: float = 3.0) -> int:
    """Send one GET to the WAF's internal HTTPS listener and return the status code."""
    conn = http.client.HTTPSConnection("perimeter-waf", 8443, timeout=timeout, context=_DEMO_TLS_CTX)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


@app.post("/api/demo/attack", dependencies=[Depends(require_admin_token)])
async def trigger_demo_attack(req: AttackRequest, background_tasks: BackgroundTasks):
    """Trigger a demonstration attack against the local WAF perimeter."""
    scenario = req.scenario.lower()
    allowed_scenarios = {"sqli", "xss", "canary", "tls_bot", "cadence", "idor"}
    if scenario not in allowed_scenarios:
        raise HTTPException(status_code=400, detail=f"Scenario must be one of: {sorted(list(allowed_scenarios))}")

    def run_attack():
        try:
            if scenario == "sqli":
                _demo_request("/rest/products/search?q=%27%20OR%201=1--")
            elif scenario == "xss":
                _demo_request("/rest/products/search?q=%3Cscript%3Ealert(%27WAF%27)%3C/script%3E")
            elif scenario == "tls_bot":
                # Desktop browser User-Agent over a scripted Python TLS stack
                _demo_request("/", headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                                  "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
                })
            elif scenario == "canary":
                # Probe honeypot first, grab canary, then reuse on production
                conn_h = http.client.HTTPConnection("deception-honeypot", 9090, timeout=3)
                conn_h.request("GET", "/.env")
                resp = conn_h.getresponse()
                content = resp.read().decode("utf-8", errors="replace")
                conn_h.close()
                match = re.search(r"AWS_ACCESS_KEY_ID=(AKIA_CANARY_[a-f0-9]+)", content)
                key = match.group(1) if match else "AKIA_CANARY_TEST9999"
                # Give the canary watcher (2s poll) time to hot-load the token into the WAF
                time.sleep(4.0)
                _demo_request("/rest/user/whoami", headers={"Authorization": f"Bearer {key}"})
            elif scenario == "cadence":
                for _ in range(10):
                    try:
                        _demo_request("/rest/products/search?q=ping", timeout=2)
                    except Exception:
                        pass
                    time.sleep(0.10)
            elif scenario == "idor":
                for i in range(1, 7):
                    try:
                        _demo_request(f"/api/Users/{i}", timeout=2)
                    except Exception:
                        pass
                    time.sleep(0.05)
        except Exception as e:
            logger.debug(f"Demo attack execution completed: {e}")

    background_tasks.add_task(run_attack)
    return {"status": "dispatched", "scenario": scenario}


@app.get("/api/stream")
async def sse_stream(request: Request):
    """Server-Sent Events (SSE) streaming real-time security events to dashboard."""
    async def event_generator() -> AsyncGenerator[Dict[str, str], None]:
        while True:
            if await request.is_disconnected():
                break
            try:
                event_data = await asyncio.wait_for(event_queue.get(), timeout=2.0)
                yield {
                    "event": "security_alert",
                    "data": json.dumps(event_data),
                }
            except asyncio.TimeoutError:
                yield {
                    "event": "ping",
                    "data": json.dumps({"heartbeat": time.time()}),
                }

    return EventSourceResponse(event_generator())


# ------------------------------------------------------------------------------
# LOG TAILERS AND BACKGROUND WORKERS
# ------------------------------------------------------------------------------

def parse_modsec_audit_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse a single JSON entry from ModSecurity serial audit log."""
    try:
        entry = json.loads(line)
        tx = entry.get("transaction", {})
        client_ip = tx.get("client_ip", "unknown")
        req = tx.get("request", {})
        uri = req.get("uri", "/")
        method = req.get("method", "GET")
        response = tx.get("response", {})
        http_code = response.get("http_code", 403)
        time_stamp = tx.get("time_stamp", datetime.now(timezone.utc).isoformat())

        messages = tx.get("messages", [])
        primary_msg = "ModSecurity Anomaly Detected"
        primary_rule_id = "CRS-UNKNOWN"
        tags: List[str] = []

        for m in messages:
            details = m.get("details", {})
            rule_id = str(details.get("ruleId", ""))
            data = details.get("data", "")
            msg_text = details.get("message", "")
            if rule_id:
                primary_rule_id = rule_id
            if msg_text:
                primary_msg = msg_text
            tags.extend(details.get("tags", []))

        tactic, technique = map_rule_to_mitre(
            rule_id=primary_rule_id,
            msg=primary_msg,
            tags=",".join(tags),
            event_type="CRS_BLOCK"
        )
        entropy = calculate_shannon_entropy(uri)

        event = {
            "timestamp": time_stamp,
            "event_type": "CRS_BLOCK",
            "severity": "CRITICAL" if http_code in (403, 502) else "WARNING",
            "rule_id": primary_rule_id,
            "rule_msg": primary_msg,
            "client_ip": client_ip,
            "uri": uri,
            "method": method,
            "status_code": http_code,
            "entropy": entropy,
            "mitre_tactic": tactic,
            "mitre_technique": technique,
        }

        database.insert_event(
            ts=event["timestamp"],
            client_ip=client_ip,
            event_type="CRS_BLOCK",
            severity=event["severity"],
            rule_id=primary_rule_id,
            rule_msg=primary_msg,
            mitre_tactic=tactic,
            mitre_technique=technique,
            uri=uri,
            raw_data=event,
        )
        return event
    except Exception:
        return None


def modsec_log_tailer(loop: asyncio.AbstractEventLoop):
    """Tail ModSecurity audit.log and push events to SSE queue."""
    if not MODSEC_LOG.is_file():
        MODSEC_LOG.touch()

    with open(MODSEC_LOG, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line:
                line_str = line.strip()
                if line_str.startswith("{") and line_str.endswith("}"):
                    parsed = parse_modsec_audit_line(line_str)
                    if parsed:
                        loop.call_soon_threadsafe(
                            lambda p=parsed: event_queue.put_nowait(p) if not event_queue.full() else None
                        )
            else:
                time.sleep(0.2)


def uba_access_log_tailer(loop: asyncio.AbstractEventLoop):
    """Tail Nginx uba_access.log and evaluate sliding-window heuristics."""
    if not UBA_ACCESS_LOG.is_file():
        UBA_ACCESS_LOG.touch()

    with open(UBA_ACCESS_LOG, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line:
                line_str = line.strip()
                if line_str.startswith("{") and line_str.endswith("}"):
                    try:
                        record = json.loads(line_str)
                        alert = uba_engine.process_access_record(record)
                        if alert:
                            loop.call_soon_threadsafe(
                                lambda a=alert: event_queue.put_nowait(a) if not event_queue.full() else None
                            )
                    except Exception:
                        pass
            else:
                time.sleep(0.2)


def honeypot_log_tailer(loop: asyncio.AbstractEventLoop):
    """Tail honeypot.log and push decoy trap events to SSE queue."""
    if not HONEYPOT_LOG.is_file():
        HONEYPOT_LOG.touch()

    with open(HONEYPOT_LOG, "r", encoding="utf-8", errors="replace") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line:
                line_str = line.strip()
                if line_str.startswith("{") and line_str.endswith("}"):
                    try:
                        h_event = json.loads(line_str)
                        tactic, technique = map_rule_to_mitre(
                            rule_id=h_event.get("rule_id", "DECEPTION-01"),
                            msg=h_event.get("rule_msg"),
                            event_type="HONEYPOT_TRAP"
                        )
                        h_event["mitre_tactic"] = tactic
                        h_event["mitre_technique"] = technique
                        loop.call_soon_threadsafe(
                            lambda h=h_event: event_queue.put_nowait(h) if not event_queue.full() else None
                        )
                    except Exception:
                        pass
            else:
                time.sleep(0.3)


@app.on_event("startup")
async def on_startup():
    loop = asyncio.get_running_loop()
    threading.Thread(target=modsec_log_tailer, args=(loop,), daemon=True).start()
    threading.Thread(target=uba_access_log_tailer, args=(loop,), daemon=True).start()
    threading.Thread(target=honeypot_log_tailer, args=(loop,), daemon=True).start()
    threading.Thread(
        target=canary_queue_watcher,
        args=(CANARY_QUEUE, RULES_DIR / "canary-tokens.txt", uba_engine.reload_nginx),
        daemon=True
    ).start()
    logger.info("SOC Console background tailers and canary watcher active.")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=False)
