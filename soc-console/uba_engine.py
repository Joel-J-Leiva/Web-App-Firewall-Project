"""Sliding-Window User Behavior Analytics (UBA) Engine.

Analyzes raw Nginx JSON access logs in real time using statistical modeling,
timing-jitter calculation, and sequential IDOR object extraction to generate
composite risk scores (0-100) and trigger automated containment.

Dependencies:
  Pure Python 3 standard library (collections, statistics, math, re, base64, json, time).
"""

from __future__ import annotations

import base64
from collections import defaultdict, deque
from datetime import datetime, timezone
import json
import logging
import math
from pathlib import Path
import re
import statistics
import time
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("uba_engine")

STATIC_ASSET_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp"
)

IDOR_REGEX = re.compile(r"/([a-zA-Z0-9_-]+)/(\d+)(?:$|\?|/)")


def decode_jwt_sub(auth_header: Optional[str]) -> Optional[str]:
    """Extract and decode user identity claim (sub or email) from a JWT Bearer token."""
    if not auth_header or not auth_header.startswith("Bearer "):
        return None

    token = auth_header[7:].strip()
    parts = token.split(".")
    if len(parts) < 2:
        return None

    payload_b64 = parts[1]
    # Add base64 padding if required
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

        # Sliding window timestamps of recent requests (last 50 requests)
        self.timestamps: Deque[float] = deque(maxlen=50)

        # IDOR probe tracker: resource_name -> deque of (timestamp, numeric_id)
        self.idor_records: Dict[str, Deque[Tuple[float, int]]] = defaultdict(lambda: deque(maxlen=30))

        # 4xx error timestamps
        self.err_4xx_timestamps: Deque[float] = deque(maxlen=40)
        self.login_fail_timestamps: Deque[float] = deque(maxlen=20)

        # Asset vs API request counts in sliding window
        self.api_requests_no_sec_fetch: Deque[float] = deque(maxlen=30)
        self.asset_requests: Deque[float] = deque(maxlen=50)

        # Risk metrics
        self.risk_score: float = 0.0
        self.active_tags: Set[str] = set()
        self.last_active: float = time.time()
        self.last_jitter_ms: float = 0.0
        self.mean_cadence_sec: float = 0.0
        self.distinct_idor_count: int = 0
        self.err_4xx_count: int = 0
        self.is_banned: bool = False

    def update_activity(self, now: float):
        self.last_active = now

    def add_risk(self, points: float, tag: str):
        self.risk_score = min(100.0, self.risk_score + points)
        self.active_tags.add(tag)

    def decay_risk(self, now: float):
        """Apply exponential decay: multiply by 0.92 every 15s of inactivity."""
        elapsed = now - self.last_active
        if elapsed >= 15.0:
            intervals = int(elapsed / 15.0)
            multiplier = math.pow(0.92, min(intervals, 10))
            self.risk_score = max(0.0, self.risk_score * multiplier)
            if self.risk_score < 10.0:
                self.active_tags.clear()


class UBAEngine:
    """Sliding-window behavioral analytics engine."""

    def __init__(
        self,
        auto_ban_threshold: float = 80.0,
        ban_callback: Optional[Callable[[str, str], None]] = None,
    ):
        self.auto_ban_threshold = auto_ban_threshold
        self.ban_callback = ban_callback
        self.profiles: Dict[str, EntityProfile] = {}
        self.last_maintenance = time.time()

    def get_or_create_profile(self, ip: str, user: Optional[str] = None) -> EntityProfile:
        key = ip
        if key not in self.profiles:
            self.profiles[key] = EntityProfile(entity_id=key, ip=ip, user=user)
        else:
            if user and not self.profiles[key].user:
                self.profiles[key].user = user
        return self.profiles[key]

    def process_http_record(self, record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Evaluate a single JSON Nginx access log entry against behavioral models."""
        now = time.time()
        ip = str(record.get("ip") or "Unknown")
        if ip in ("127.0.0.1", "localhost", "Unknown"):
            return None

        uri = str(record.get("uri") or "/")
        status = int(record.get("status") or 200)
        auth_header = record.get("auth")
        sec_fetch = record.get("sec_fetch")
        user = decode_jwt_sub(auth_header)

        profile = self.get_or_create_profile(ip, user)
        profile.update_activity(now)
        profile.timestamps.append(now)

        is_api = uri.startswith("/rest/") or uri.startswith("/api/")
        is_asset = any(uri.lower().endswith(ext) or (ext + "?") in uri.lower() for ext in STATIC_ASSET_EXTENSIONS)

        if is_asset:
            profile.asset_requests.append(now)
        elif is_api and not sec_fetch:
            profile.api_requests_no_sec_fetch.append(now)

        # Track 4xx errors
        if 400 <= status < 500:
            profile.err_4xx_timestamps.append(now)
            if status == 401 and "/login" in uri:
                profile.login_fail_timestamps.append(now)

        # ----------------------------------------------------------------------
        # DETECTOR 1: Robotic Request Cadence / Low Timing Jitter (UBA-05)
        # ----------------------------------------------------------------------
        recent_ts = [t for t in profile.timestamps if now - t <= 60.0]
        if len(recent_ts) >= 8:
            intervals = [recent_ts[i] - recent_ts[i - 1] for i in range(1, len(recent_ts))]
            if intervals:
                mean_int = statistics.mean(intervals)
                jitter = statistics.pstdev(intervals) if len(intervals) > 1 else 1.0

                profile.mean_cadence_sec = round(mean_int, 3)
                profile.last_jitter_ms = round(jitter * 1000.0, 1)

                # High rate (mean < 1.0s) and unnaturally uniform timing (std dev < 35ms)
                if mean_int < 1.0 and jitter < 0.035:
                    profile.add_risk(35.0, "Robotic Cadence")

        # ----------------------------------------------------------------------
        # DETECTOR 2: Sequential IDOR / Object Enumeration (UBA-06)
        # ----------------------------------------------------------------------
        idor_match = IDOR_REGEX.search(uri)
        if idor_match:
            resource = idor_match.group(1).lower()
            obj_id = int(idor_match.group(2))
            profile.idor_records[resource].append((now, obj_id))

            # Inspect IDs in 60s window for this resource
            recent_ids = [oid for t, oid in profile.idor_records[resource] if now - t <= 60.0]
            unique_ids = set(recent_ids)
            profile.distinct_idor_count = max(profile.distinct_idor_count, len(unique_ids))

            if len(unique_ids) >= 4:
                profile.add_risk(45.0, "Sequential IDOR")

        # ----------------------------------------------------------------------
        # DETECTOR 3: Headless API Asset-Skip Ratio (UBA-03)
        # ----------------------------------------------------------------------
        recent_api_no_fetch = len([t for t in profile.api_requests_no_sec_fetch if now - t <= 60.0])
        recent_assets = len([t for t in profile.asset_requests if now - t <= 60.0])

        if recent_api_no_fetch >= 6 and recent_assets == 0:
            profile.add_risk(25.0, "Headless API")

        # ----------------------------------------------------------------------
        # DETECTOR 4: 4xx Fuzzing & Credential Stuffing Velocity (UBA-02 / UBA-04)
        # ----------------------------------------------------------------------
        recent_4xx = [t for t in profile.err_4xx_timestamps if now - t <= 60.0]
        recent_login_fails = [t for t in profile.login_fail_timestamps if now - t <= 60.0]
        profile.err_4xx_count = len(recent_4xx)

        if len(recent_4xx) >= 6 or len(recent_login_fails) >= 4:
            profile.add_risk(35.0, "4xx Recon / Stuffing")

        # ----------------------------------------------------------------------
        # AUTO-CONTAINMENT: Risk Score Threshold Trigger
        # ----------------------------------------------------------------------
        if profile.risk_score >= self.auto_ban_threshold and not profile.is_banned:
            profile.is_banned = True
            reason = f"UBA Risk Score ({profile.risk_score:.0f}/100) exceeded threshold ({self.auto_ban_threshold}). Tags: {', '.join(profile.active_tags)}"
            logger.warning(f"[UBA AUTO-BAN TRIGGERED] IP={profile.ip} Reason={reason}")
            if self.ban_callback:
                try:
                    self.ban_callback(profile.ip, reason)
                except Exception as e:
                    logger.error(f"Error executing auto-ban callback: {e}")

        # Periodic decay maintenance (every 10s)
        if now - self.last_maintenance >= 10.0:
            self.decay_all(now)
            self.last_maintenance = now

        return {
            "ip": profile.ip,
            "user": profile.user or "Anonymous",
            "risk_score": round(profile.risk_score, 1),
            "jitter_ms": profile.last_jitter_ms,
            "distinct_idor_count": profile.distinct_idor_count,
            "err_4xx_count": profile.err_4xx_count,
            "tags": list(profile.active_tags),
            "is_banned": profile.is_banned,
        }

    def decay_all(self, now: float):
        for profile in self.profiles.values():
            profile.decay_risk(now)

    def get_leaderboard(self) -> List[Dict[str, Any]]:
        """Return all active entity profiles ordered by risk score descending."""
        now = time.time()
        self.decay_all(now)

        results = []
        for p in sorted(self.profiles.values(), key=lambda x: x.risk_score, reverse=True):
            results.append({
                "ip": p.ip,
                "user": p.user or "Anonymous",
                "risk_score": round(p.risk_score, 1),
                "jitter_ms": p.last_jitter_ms,
                "mean_cadence_sec": p.mean_cadence_sec,
                "distinct_idor_count": p.distinct_idor_count,
                "err_4xx_count": p.err_4xx_count,
                "tags": sorted(list(p.active_tags)),
                "is_banned": p.is_banned,
                "last_active_sec_ago": int(now - p.last_active),
            })
        return results

    def reset_entity(self, ip: str):
        if ip in self.profiles:
            p = self.profiles[ip]
            p.risk_score = 0.0
            p.active_tags.clear()
            p.is_banned = False
            p.timestamps.clear()
            p.err_4xx_timestamps.clear()
            p.login_fail_timestamps.clear()
            p.idor_records.clear()
            p.distinct_idor_count = 0
            p.err_4xx_count = 0
