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


def decode_jwt_sub(auth_header: Optional[str]) -> Optional[str]:
    """Extract user identity claim from JWT Bearer token."""
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header[7:].strip()
    parts = token.split(".")
    if len(parts) < 2:
        return None
    payload_b64 = parts[1]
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
        self.last_active: float = time.time()
        self.last_jitter_ms: float = 0.0
        self.mean_cadence_sec: float = 0.0
        self.distinct_idor_count: int = 0
        self.err_4xx_count: int = 0
        self.tls_fingerprint: str = "unknown"
        self.is_banned: bool = False

    def update_activity(self, now: float):
        self.last_active = now

    def add_risk(self, points: float, tag: str):
        self.risk_score = min(100.0, self.risk_score + points)
        self.active_tags.add(tag)

    def decay_risk(self, now: float):
        # Half-life decay every 300 seconds of inactivity
        elapsed = now - self.last_active
        if elapsed > 180 and self.risk_score > 0 and self.tier == "CLEAR":
            decay_factor = math.exp(-0.693 * (elapsed / 300.0))
            self.risk_score = max(0.0, self.risk_score * decay_factor)
            if self.risk_score < 20:
                self.active_tags.clear()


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
    ):
        self.rules_dir = rules_dir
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
        if entity_id not in self.entities:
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

    def reload_nginx(self):
        """Reload Nginx in perimeter-waf container without dropping connections."""
        try:
            client = docker.from_env()
            container = client.containers.get(self.waf_container_name)
            res = container.exec_run("nginx -s reload")
            logger.info(f"Nginx reload signal dispatched: exit_code={res.exit_code}")
            return
        except Exception as e:
            logger.debug(f"Docker SDK reload failed: {e}. Trying shell command...")

        try:
            subprocess.run(
                ["docker", "exec", self.waf_container_name, "nginx", "-s", "reload"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            logger.info("Nginx reload executed via docker CLI.")
        except Exception as e:
            logger.debug(f"Docker CLI reload failed: {e}")

    def add_to_pow_challenge(self, ip: str):
        """Add IP to pow-challenge-ips.txt and reload Nginx."""
        with self._lock:
            if ip in self.pow_challenged_ips or ip in self.banned_ips or ip in self.kernel_dropped_ips:
                return
            self.pow_challenged_ips.add(ip)
            try:
                with open(self.pow_challenge_file, "a", encoding="utf-8") as f:
                    f.write(f"\n{ip} # UBA Tier-1 PoW Challenge {datetime.now(timezone.utc).isoformat()}\n")
                logger.info(f"[TIER-1-POW] Enforced PoW challenge for IP: {ip}")
                self.reload_nginx()
            except Exception as e:
                logger.error(f"Failed to update {self.pow_challenge_file}: {e}")

    def add_to_l7_ban(self, ip: str, reason: str = "UBA Score Threshold Exceeded"):
        """Add IP to threat-intel-ips.txt, remove from pow list, and reload Nginx."""
        with self._lock:
            if ip in self.banned_ips:
                return
            self.banned_ips.add(ip)
            self.pow_challenged_ips.discard(ip)
            try:
                with open(self.threat_intel_file, "a", encoding="utf-8") as f:
                    f.write(f"\n{ip} # UBA Tier-2 L7 Ban: {reason} [{datetime.now(timezone.utc).isoformat()}]\n")
                logger.info(f"[TIER-2-L7] Added {ip} to Threat Intel Blocklist: {reason}")
                record_ban(ip, "L7 BANNED", reason)
                self.reload_nginx()
            except Exception as e:
                logger.error(f"Failed to update {self.threat_intel_file}: {e}")

    def add_to_kernel_drop(self, ip: str, reason: str = "Severe UBA Anomaly / Canary Reuse"):
        """Add IP to host nftables blackhole set and ensure L7 ban is applied."""
        self.add_to_l7_ban(ip, reason)
        with self._lock:
            if ip in self.kernel_dropped_ips:
                return
            self.kernel_dropped_ips.add(ip)

        cmd = [
            "nsenter", "-t", "1", "-n",
            "nft", "add", "element", "inet", "waf_defense", "blackhole_ipv4",
            f"{{ {ip} timeout 1h }}"
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                logger.info(f"[TIER-3-KERNEL] Kernel nftables blackhole active for IP: {ip}")
            else:
                logger.warning(f"[KERNEL-DROP-FALLBACK] Host nftables command returned {proc.returncode}: {proc.stderr.strip()}")
        except Exception as e:
            logger.info(f"[KERNEL-DROP-SIMULATED] Host kernel offload simulation mode active for IP {ip}: {e}")

        record_ban(ip, "KERNEL DROP", reason, duration_sec=3600)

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
                    if c_info:
                        canary_match = c_info
                        break
            if canary_match:
                break

        if canary_match:
            profile.add_risk(100.0, "Canary-Lateral-Movement")
            anomalies_detected.append(f"CANARY_TOKEN_REUSED: Stolen token '{canary_match['token_value']}' detected!")
            mark_canary_triggered(canary_match["token_value"])
            self.add_to_kernel_drop(ip, f"Honey-Token Lateral Movement: {canary_match['token_value']}")
            profile.tier = "KERNEL DROP"
            trigger_capture(f"canary_{int(now)}", ip, duration_sec=5)

        # ----------------------------------------------------------------------
        # Heuristic 1: TLS Handshake Fingerprint Mismatch (TLS-01)
        # ----------------------------------------------------------------------
        is_desktop_ua = any(b in ua for b in ("Mozilla/5.0", "Chrome/", "Firefox/", "Safari/", "Edge/"))
        if is_desktop_ua and ssl_proto:
            # Modern desktop browsers negotiate elliptic curves (X25519, secp256r1)
            # Python standard ssl or scripted bots often negotiate legacy curves or none
            is_legacy_or_empty_curves = (not ssl_curves) or ssl_curves in ("none", "-", "")
            if is_legacy_or_empty_curves:
                profile.add_risk(30.0, "TLS-Fingerprint-Mismatch")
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
                    profile.add_risk(35.0, "Robotic-Cadence")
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
                profile.add_risk(45.0, "Sequential-IDOR")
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
                profile.add_risk(25.0, "Headless-API")
                anomalies_detected.append("HEADLESS_API: Direct API query missing Sec-Fetch-Mode")
        elif any(uri.lower().endswith(ext) for ext in STATIC_ASSET_EXTENSIONS):
            profile.asset_requests.append(now)

        # ----------------------------------------------------------------------
        # Heuristic 5: High 4xx Reconnaissance Velocity (UBA-02)
        # ----------------------------------------------------------------------
        if 400 <= status <= 499:
            profile.err_4xx_timestamps.append(now)
            recent_4xx = [t for t in profile.err_4xx_timestamps if now - t <= 60.0]
            profile.err_4xx_count = len(recent_4xx)
            if len(recent_4xx) >= 8:
                profile.add_risk(35.0, "4xx-Recon-Velocity")
                anomalies_detected.append(f"4XX_RECON_VELOCITY: {len(recent_4xx)} errors generated within 60s")

        # ----------------------------------------------------------------------
        # Three-Tier Containment Enforcement
        # ----------------------------------------------------------------------
        score = profile.risk_score
        if score >= self.kernel_drop_threshold:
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
            for prof in self.entities.values():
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
