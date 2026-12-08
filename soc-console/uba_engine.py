"""Sliding-Window User Behavior Analytics (UBA) & Containment Controller.

Analyzes raw Nginx JSON access logs in real time using statistical modeling,
timing-jitter calculation, TLS fingerprint validation, and sequential IDOR object
extraction to generate composite risk scores (0-100) and execute a Three-Tier
Containment Strategy:
  - Tier 1 (Score 45-79):  Adaptive SHA-256 Proof-of-Work Challenge
  - Tier 2 (Score 80-94):  Layer 7 ModSecurity Edge Block + Forensic RAM PCAP
  - Tier 3 (Score 95-100): Kernel nftables Prerouting Drop + Forensic RAM PCAP
"""

from __future__ import annotations

import base64
from collections import defaultdict, deque
from datetime import datetime, timezone
import hashlib
import json
import ipaddress
import logging
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import statistics
import subprocess
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

import docker

from database import (
    insert_event,
    is_canary_token,
    mark_canary_triggered,
    record_ban,
    remove_ban,
    upsert_uba_profile,
)
from mitre_mapper import map_rule_to_mitre
from pcap_recorder import trigger_capture

logger = logging.getLogger("uba_engine")

STATIC_ASSET_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp"
)

IDOR_REGEX = re.compile(r"/([a-zA-Z0-9_-]+)/(\d+)(?:$|\?|/)")


def append_ip_line(target: Path, ip: str) -> None:
    """Append one bare IP to a ModSecurity @ipMatchFromFile list.

    The list must hold only addresses/CIDRs: an inline "IP # note" entry leaves
    trailing whitespace that libmodsecurity cannot parse, and nginx then refuses
    to start (crash-loop) or reload. Ban reasons are kept in SQLite instead.
    """
    with open(target, "a", encoding="utf-8") as f:
        f.write(f"\n{ip}\n")


def parse_exempt_networks(raw: str) -> List[ipaddress._BaseNetwork]:
    """Parse a comma-separated IP/CIDR list (UBA_EXEMPT_IPS) into networks."""
    networks: List[ipaddress._BaseNetwork] = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            logger.warning(f"Ignoring invalid UBA_EXEMPT_IPS entry: {item!r}")
    return networks


def decode_jwt_sub(auth_header: Optional[str]) -> Optional[str]:
    """Extract user identity claim from sanitized auth log info or JWT Bearer header."""
    if not auth_header:
        return None
    payload_b64 = None
    if auth_header.startswith("JWT."):
        payload_b64 = auth_header[4:].strip()
    elif auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        parts = token.split(".")
        if len(parts) >= 2:
            payload_b64 = parts[1]

    if not payload_b64:
        return None

    padding = 4 - (len(payload_b64) % 4)
    if padding and padding < 4:
        payload_b64 += "=" * padding
    try:
        payload_json = base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8", errors="replace")
        payload = json.loads(payload_json)
        if isinstance(payload, dict):
            data = payload.get("data")
            if isinstance(data, dict):
                return str(data.get("email") or data.get("id") or "")
            return str(payload.get("sub") or payload.get("email") or payload.get("username") or "")
    except Exception:
        pass
    return None


class EntityProfile:
    """Tracks sliding-window behavioral metrics for a specific IP or User Account."""

    def __init__(self, entity_id: str, ip: str, user: Optional[str] = None):
        self.entity_id = entity_id
        self.ip = ip
        self.user = user

        self.timestamps: Deque[float] = deque(maxlen=50)
        self.idor_records: Dict[str, Deque[Tuple[float, int]]] = defaultdict(lambda: deque(maxlen=30))
        self.err_4xx_timestamps: Deque[float] = deque(maxlen=40)
        self.login_fail_timestamps: Deque[float] = deque(maxlen=20)
        self.api_requests_no_sec_fetch: Deque[float] = deque(maxlen=30)
        self.asset_requests: Deque[float] = deque(maxlen=50)

        self.risk_score: float = 0.0
        self.tier: str = "CLEAR"  # CLEAR, POW CHALLENGE, L7 BANNED, KERNEL DROP
        self.active_tags: Set[str] = set()
        self.tag_cooldowns: Dict[str, float] = {}
        now = time.time()
        self.last_active: float = now
        self.last_decay: float = now
        self.last_jitter_ms: float = 0.0
        self.mean_cadence_sec: float = 0.0
        self.distinct_idor_count: int = 0
        self.err_4xx_count: int = 0
        self.tls_fingerprint: str = "unknown"
        self.is_banned: bool = False

    def update_activity(self, now: float):
        self.last_active = now

    def add_risk(self, points: float, tag: str, now: Optional[float] = None, cooldown: float = 60.0) -> bool:
        """Apply risk score with per-tag condition window rate limiting."""
        ts = now or time.time()
        last_ts = self.tag_cooldowns.get(tag, 0.0)
        if ts - last_ts < cooldown:
            return False
        self.tag_cooldowns[tag] = ts
        self.risk_score = min(100.0, self.risk_score + points)
        self.active_tags.add(tag)
        return True

    def decay_risk(self, now: float):
        """Half-life decay tracking actual inactive elapsed time (CodeRabbit #6)."""
        if (now - self.last_active) > 180 and self.risk_score > 0 and self.tier == "CLEAR":
            # Only count elapsed time that occurred AFTER the 180s inactivity threshold
            effective_start = max(self.last_decay, self.last_active + 180.0)
            elapsed = max(0.0, now - effective_start)
            if elapsed > 0:
                decay_factor = math.exp(-0.693 * (elapsed / 300.0))
                self.risk_score = max(0.0, self.risk_score * decay_factor)
                if self.risk_score < 20:
                    self.active_tags.clear()
        self.last_decay = now


class UBAEngine:
    """Sliding-Window User Behavior Analytics Engine with Three-Tier Containment."""

    def __init__(
        self,
        rules_dir: Path,
        pow_threshold: float = 45.0,
        l7_ban_threshold: float = 80.0,
        kernel_drop_threshold: float = 95.0,
        waf_container_name: str = "perimeter-waf",
        alert_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        exempt_ips: str = "",
    ):
        self.rules_dir = rules_dir
        # Management/presenter IPs that automatic UBA containment must never
        # L7-ban or kernel-drop (they are still scored, PoW-gated and CRS-blocked).
        self.exempt_networks = parse_exempt_networks(exempt_ips)
        self.pow_threshold = pow_threshold
        self.l7_ban_threshold = l7_ban_threshold
        self.kernel_drop_threshold = kernel_drop_threshold
        self.waf_container_name = waf_container_name
        self.alert_callback = alert_callback

        self.threat_intel_file = rules_dir / "threat-intel-ips.txt"
        self.pow_challenge_file = rules_dir / "pow-challenge-ips.txt"
        self.canary_tokens_file = rules_dir / "canary-tokens.txt"

        self.entities: Dict[str, EntityProfile] = {}
        self.banned_ips: Set[str] = set()
        self.pow_challenged_ips: Set[str] = set()
        self.kernel_dropped_ips: Set[str] = set()
        self._lock = threading.Lock()

        self._load_seed_lists()

    def _load_seed_lists(self):
        """Preload active IPs from rule files."""
        if self.threat_intel_file.is_file():
            try:
                with open(self.threat_intel_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            self.banned_ips.add(line.split("/")[0])
            except Exception as e:
                logger.warning(f"Error reading {self.threat_intel_file}: {e}")

        if self.pow_challenge_file.is_file():
            try:
                with open(self.pow_challenge_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            self.pow_challenged_ips.add(line.split("/")[0])
            except Exception as e:
                logger.warning(f"Error reading {self.pow_challenge_file}: {e}")

    def get_or_create_profile(self, ip: str, user: Optional[str] = None) -> EntityProfile:
        entity_id = f"user:{user}" if user else f"ip:{ip}"
        with self._lock:
            if entity_id not in self.entities:
                # Bounded memory safeguard for Raspberry Pi: prune inactive profiles
                if len(self.entities) > 1000:
                    now = time.time()
                    expired = [
                        k for k, p in self.entities.items()
                        if p.tier == "CLEAR" and (now - p.last_active > 1800)
                    ]
                    for k in expired[:200]:
                        del self.entities[k]

                prof = EntityProfile(entity_id=entity_id, ip=ip, user=user)
                if ip in self.kernel_dropped_ips:
                    prof.tier = "KERNEL DROP"
                    prof.risk_score = 100.0
                elif ip in self.banned_ips:
                    prof.tier = "L7 BANNED"
                    prof.risk_score = max(85.0, self.l7_ban_threshold)
                elif ip in self.pow_challenged_ips:
                    prof.tier = "POW CHALLENGE"
                    prof.risk_score = max(55.0, self.pow_threshold)
                self.entities[entity_id] = prof
            return self.entities[entity_id]

    def is_exempt(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.exempt_networks)

    def reload_nginx(self):
        """Reload Nginx in perimeter-waf container without dropping connections."""
        success = False
        try:
            client = docker.from_env()
            container = client.containers.get(self.waf_container_name)
            res = container.exec_run("nginx -s reload")
            if res.exit_code == 0:
                logger.info("Nginx reload signal dispatched via Docker SDK.")
                return
            else:
                logger.warning(f"Docker SDK reload failed with exit code {res.exit_code}. Falling back to CLI...")
        except Exception as e:
            logger.debug(f"Docker SDK reload failed: {e}. Trying shell command...")

        try:
            res_cli = subprocess.run(
                ["docker", "exec", self.waf_container_name, "nginx", "-s", "reload"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            if res_cli.returncode == 0:
                logger.info("Nginx reload executed via docker CLI.")
            else:
                logger.warning(f"Docker CLI reload returned non-zero code {res_cli.returncode}")
        except Exception as e:
            logger.debug(f"Docker CLI reload failed: {e}")

    def add_to_pow_challenge(self, ip: str):
        """Add IP to pow-challenge-ips.txt and reload Nginx."""
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return

        need_reload = False
        with self._lock:
            if ip in self.pow_challenged_ips or ip in self.banned_ips or ip in self.kernel_dropped_ips:
                return
            try:
                append_ip_line(self.pow_challenge_file, ip)
                self.pow_challenged_ips.add(ip)
                need_reload = True
                logger.info(f"[TIER-1-POW] Enforced PoW challenge for IP: {ip}")
            except Exception as e:
                logger.error(f"Failed to update {self.pow_challenge_file}: {e}")

        if need_reload:
            self.reload_nginx()

    def add_to_l7_ban(self, ip: str, reason: str = "UBA Score Threshold Exceeded"):
        """Add IP to threat-intel-ips.txt, remove from pow list, and reload Nginx."""
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return

        need_reload = False
        with self._lock:
            if ip in self.banned_ips:
                return
            try:
                append_ip_line(self.threat_intel_file, ip)
                self.banned_ips.add(ip)
                self.pow_challenged_ips.discard(ip)
                need_reload = True
                logger.info(f"[TIER-2-L7] Added {ip} to Threat Intel Blocklist: {reason}")
            except Exception as e:
                logger.error(f"Failed to update {self.threat_intel_file}: {e}")

            # Record in database independently so DB locks/errors don't prevent Nginx reload (CodeRabbit Finding)
            try:
                record_ban(ip, "L7 BANNED", reason)
            except Exception as dbe:
                logger.warning(f"Failed to record ban for {ip} in DB: {dbe}")

        if need_reload:
            self.reload_nginx()

    def add_to_kernel_drop(self, ip: str, reason: str = "Severe UBA Anomaly / Canary Reuse"):
        """Add IP to host nftables blackhole set and ensure L7 ban is applied."""
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return

        self.add_to_l7_ban(ip, reason)
        kernel_applied = False

        cmd = [
            "nsenter", "-t", "1", "-n",
            "nft", "add", "element", "inet", "waf_defense", "blackhole_ipv4",
            f"{{ {ip} timeout 1h }}"
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                kernel_applied = True
                with self._lock:
                    self.kernel_dropped_ips.add(ip)
                record_ban(ip, "KERNEL DROP", reason, duration_sec=3600)
                logger.info(f"[TIER-3-KERNEL] Kernel nftables blackhole active for IP: {ip}")
            else:
                logger.warning(f"[KERNEL-DROP-FALLBACK] Host nftables command returned {proc.returncode}: {proc.stderr.strip()}")
        except Exception as e:
            logger.info(f"[KERNEL-DROP-SIMULATED] Host kernel offload simulation mode active for IP {ip}: {e}")

    def process_access_record(self, record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Evaluate a raw Nginx JSON log entry against all behavioral heuristics."""
        ip = record.get("ip")
        if not ip:
            return None

        now = time.time()
        uri = record.get("uri", "/")
        status = int(record.get("status", 200))
        ua = record.get("ua", "")
        sec_fetch = record.get("sec_fetch")
        auth = record.get("auth", "")
        ssl_proto = record.get("ssl_proto", "")
        ssl_cipher = record.get("ssl_cipher", "")
        ssl_curves = record.get("ssl_curves", "")

        user = decode_jwt_sub(auth)
        exempt = self.is_exempt(ip)
        profile = self.get_or_create_profile(ip, user)
        profile.update_activity(now)
        profile.timestamps.append(now)

        # Compute TLS Fingerprint
        fp_raw = f"{ssl_proto}|{ssl_cipher}|{ssl_curves}"
        fp_hash = hashlib.sha256(fp_raw.encode()).hexdigest()[:12] if ssl_proto else "plain_http"
        profile.tls_fingerprint = fp_hash

        anomalies_detected: List[str] = []

        # ----------------------------------------------------------------------
        # Heuristic 0: Active Honey-Token Canary Check
        # ----------------------------------------------------------------------
        canary_match = None
        for probe_str in (auth, uri, ua):
            if probe_str:
                for word in probe_str.split():
                    c_info = is_canary_token(word)
                    if not c_info and "AKIA_CANARY_" in word:
                        m = re.search(r'(AKIA_CANARY_[a-f0-9]+)', word)
                        if m:
                            c_info = is_canary_token(m.group(1))
                    if c_info:
                        canary_match = c_info
                        break
            if canary_match:
                break

        if canary_match:
            if profile.add_risk(100.0, "Canary-Lateral-Movement", now=now, cooldown=10.0):
                anomalies_detected.append(f"CANARY_TOKEN_REUSED: Stolen token '{canary_match['token_value']}' detected!")
            mark_canary_triggered(canary_match["token_value"])
            trigger_capture(f"canary_{int(now)}", ip, duration_sec=5)
            if exempt:
                anomalies_detected.append("CONTAINMENT_SKIPPED: source IP is in UBA_EXEMPT_IPS")
            else:
                self.add_to_kernel_drop(ip, f"Honey-Token Lateral Movement: {canary_match['token_value']}")
                profile.tier = "KERNEL DROP"

        # ----------------------------------------------------------------------
        # Heuristic 1: TLS Handshake Fingerprint Mismatch (TLS-01)
        # ----------------------------------------------------------------------
        ssl_reused = record.get("ssl_reused", "")
        is_desktop_ua = any(b in ua for b in ("Mozilla/5.0", "Chrome/", "Firefox/", "Safari/", "Edge/"))
        # Only evaluate non-resumed initial handshakes (CWE-697 / CodeRabbit #9)
        if is_desktop_ua and ssl_proto and ssl_reused != "r":
            is_legacy_or_empty_curves = (not ssl_curves) or ssl_curves in ("none", "-", "")
            if is_legacy_or_empty_curves:
                if profile.add_risk(30.0, "TLS-Fingerprint-Mismatch", now=now, cooldown=120.0):
                    anomalies_detected.append(f"TLS_FINGERPRINT_MISMATCH: Desktop UA but curves='{ssl_curves}'")

        # ----------------------------------------------------------------------
        # Heuristic 2: Robotic Request Cadence (UBA-05)
        # ----------------------------------------------------------------------
        if len(profile.timestamps) >= 8:
            intervals = [
                profile.timestamps[i] - profile.timestamps[i - 1]
                for i in range(1, len(profile.timestamps))
            ]
            recent_intervals = intervals[-8:]
            mean_dt = statistics.mean(recent_intervals)
            profile.mean_cadence_sec = round(mean_dt, 3)

            if len(recent_intervals) >= 4:
                pstdev_dt = statistics.pstdev(recent_intervals)
                profile.last_jitter_ms = round(pstdev_dt * 1000.0, 2)
                # Extremely low jitter (< 35ms standard deviation) on fast cadence (< 1.0s)
                if mean_dt < 1.0 and pstdev_dt < 0.035:
                    if profile.add_risk(35.0, "Robotic-Cadence", now=now, cooldown=60.0):
                        anomalies_detected.append(
                            f"ROBOTIC_CADENCE: Mean dt={mean_dt:.3f}s with jitter sigma={pstdev_dt*1000.0:.1f}ms (< 35ms)"
                        )

        # ----------------------------------------------------------------------
        # Heuristic 3: Sequential IDOR Enumeration (UBA-06)
        # ----------------------------------------------------------------------
        idor_match = IDOR_REGEX.search(uri)
        if idor_match:
            resource_name = idor_match.group(1).lower()
            obj_id = int(idor_match.group(2))
            rec_queue = profile.idor_records[resource_name]
            rec_queue.append((now, obj_id))

            # Count distinct object IDs accessed in the last 60 seconds
            recent_ids = {oid for ts, oid in rec_queue if now - ts <= 60.0}
            profile.distinct_idor_count = len(recent_ids)
            if len(recent_ids) >= 4:
                if profile.add_risk(45.0, "Sequential-IDOR", now=now, cooldown=60.0):
                    anomalies_detected.append(
                        f"SEQUENTIAL_IDOR: Accessed {len(recent_ids)} distinct numeric objects on /{resource_name}/ within 60s"
                    )

        # ----------------------------------------------------------------------
        # Heuristic 4: Headless API Direct Access Missing Sec-Fetch-Mode (UBA-03)
        # ----------------------------------------------------------------------
        is_api = uri.startswith("/rest/") or uri.startswith("/api/")
        if is_api:
            if not sec_fetch or sec_fetch == "-":
                profile.api_requests_no_sec_fetch.append(now)
                # Headless API signal capped to 15.0 with condition window rate limit (CodeRabbit #12)
                if profile.add_risk(15.0, "Headless-API", now=now, cooldown=120.0):
                    anomalies_detected.append("HEADLESS_API: Direct API query missing Sec-Fetch-Mode")
        elif any(uri.lower().endswith(ext) for ext in STATIC_ASSET_EXTENSIONS):
            profile.asset_requests.append(now)

        # ----------------------------------------------------------------------
        # Heuristic 5: High 404 Reconnaissance Velocity (UBA-02)
        # Only 404s signal path enumeration; 401/403/429 are already-denied
        # traffic (failed logins, WAF blocks) and would double-count attackers.
        # ----------------------------------------------------------------------
        if status == 404:
            profile.err_4xx_timestamps.append(now)
            recent_4xx = [t for t in profile.err_4xx_timestamps if now - t <= 60.0]
            profile.err_4xx_count = len(recent_4xx)
            if len(recent_4xx) >= 8:
                if profile.add_risk(35.0, "4xx-Recon-Velocity", now=now, cooldown=60.0):
                    anomalies_detected.append(f"4XX_RECON_VELOCITY: {len(recent_4xx)} errors generated within 60s")

        # ----------------------------------------------------------------------
        # Three-Tier Containment Enforcement
        # ----------------------------------------------------------------------
        score = profile.risk_score
        if exempt:
            # Exempt IPs may still get the self-service Tier-1 PoW gate, but are
            # never L7-banned or kernel-dropped (which would also kill SSH).
            if score >= self.pow_threshold and profile.tier == "CLEAR":
                profile.tier = "POW CHALLENGE"
                self.add_to_pow_challenge(ip)
        elif score >= self.kernel_drop_threshold:
            if profile.tier != "KERNEL DROP":
                profile.tier = "KERNEL DROP"
                self.add_to_kernel_drop(ip, f"UBA Risk {score:.0f} >= {self.kernel_drop_threshold}")
                trigger_capture(f"kernel_{int(now)}_{ip.replace('.', '_')}", ip, duration_sec=5)
        elif score >= self.l7_ban_threshold:
            if profile.tier not in ("L7 BANNED", "KERNEL DROP"):
                profile.tier = "L7 BANNED"
                self.add_to_l7_ban(ip, f"UBA Risk {score:.0f} >= {self.l7_ban_threshold}")
                trigger_capture(f"l7_{int(now)}_{ip.replace('.', '_')}", ip, duration_sec=5)
        elif score >= self.pow_threshold:
            if profile.tier == "CLEAR":
                profile.tier = "POW CHALLENGE"
                self.add_to_pow_challenge(ip)

        # Persist updated profile in SQLite
        upsert_uba_profile(
            ip=profile.ip,
            risk_score=int(profile.risk_score),
            tier=profile.tier,
            req_count=len(profile.timestamps),
            error_count=profile.err_4xx_count,
            avg_cadence=profile.mean_cadence_sec,
            std_cadence=profile.last_jitter_ms,
            idor_count=profile.distinct_idor_count,
            tls_fingerprint=profile.tls_fingerprint,
            details={"active_tags": list(profile.active_tags), "anomalies": anomalies_detected},
        )

        if anomalies_detected:
            tactic, technique = map_rule_to_mitre(
                rule_id=f"UBA-{profile.tier}",
                msg="; ".join(anomalies_detected),
                tags=",".join(profile.active_tags),
                event_type="UBA_ANOMALY"
            )
            event_dict = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": "UBA_ANOMALY",
                "severity": "CRITICAL" if score >= self.l7_ban_threshold else "WARNING",
                "rule_id": f"UBA-SCORE-{int(score)}",
                "rule_msg": "; ".join(anomalies_detected),
                "client_ip": ip,
                "uri": uri,
                "mitre_tactic": tactic,
                "mitre_technique": technique,
                "risk_score": score,
                "containment_tier": profile.tier,
                "tls_fingerprint": profile.tls_fingerprint,
                "jitter_ms": profile.last_jitter_ms,
            }
            insert_event(
                ts=event_dict["timestamp"],
                client_ip=ip,
                event_type="UBA_ANOMALY",
                severity=event_dict["severity"],
                rule_id=event_dict["rule_id"],
                rule_msg=event_dict["rule_msg"],
                mitre_tactic=tactic,
                mitre_technique=technique,
                uri=uri,
                raw_data=event_dict,
            )
            if self.alert_callback:
                self.alert_callback(event_dict)
            return event_dict

        return None

    def get_profiles(self) -> List[Dict[str, Any]]:
        with self._lock:
            now = time.time()
            res = []
            for prof in list(self.entities.values()):
                prof.decay_risk(now)
                res.append({
                    "entity_id": prof.entity_id,
                    "ip": prof.ip,
                    "user": prof.user,
                    "risk_score": round(prof.risk_score, 1),
                    "tier": prof.tier,
                    "active_tags": sorted(list(prof.active_tags)),
                    "last_active": round(now - prof.last_active, 1),
                    "last_jitter_ms": prof.last_jitter_ms,
                    "mean_cadence_sec": prof.mean_cadence_sec,
                    "distinct_idor_count": prof.distinct_idor_count,
                    "err_4xx_count": prof.err_4xx_count,
                    "tls_fingerprint": prof.tls_fingerprint,
                })
            res.sort(key=lambda x: x["risk_score"], reverse=True)
            return res


def canary_queue_watcher(queue_file: Path, target_tokens_file: Path, reload_func: Callable[[], None]):
    """Background loop polling new_canaries.queue and appending to canary-tokens.txt."""
    known_tokens: Set[str] = set()
    if target_tokens_file.is_file():
        try:
            with open(target_tokens_file, "r", encoding="utf-8") as f:
                for line in f:
                    token = line.strip()
                    if token and not token.startswith("#"):
                        known_tokens.add(token)
        except Exception:
            pass

    while True:
        try:
            if queue_file.is_file():
                new_tokens: List[str] = []
                with open(queue_file, "r", encoding="utf-8") as q:
                    for line in q:
                        token = line.strip()
                        if token and not token.startswith("#") and token not in known_tokens:
                            new_tokens.append(token)
                            known_tokens.add(token)

                if new_tokens:
                    with open(target_tokens_file, "a", encoding="utf-8") as tf:
                        for tok in new_tokens:
                            tf.write(f"\n{tok}\n")
                    logger.info(f"[CANARY-HOTLOAD] Loaded {len(new_tokens)} new canary tokens into {target_tokens_file.name}")
                    reload_func()
                    queue_file.unlink(missing_ok=True)
        except Exception as e:
            logger.debug(f"Canary watcher error: {e}")
        time.sleep(2.0)
