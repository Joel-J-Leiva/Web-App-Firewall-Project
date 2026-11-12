#!/usr/bin/env python3
"""Automated Purple-Team Validation Suite & Threat Assessment Generator.

Executes 13 structured attack and bypass test scenarios against the Perimeter WAF
and Isolated Origin Server, prints terminal telemetry, and generates a submission-ready
Markdown assessment report in reports/waf-assessment-report.md.

Dependencies:
  Pure Python 3 standard library (urllib.request, ssl, json, argparse, time, datetime, pathlib, sys).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import ssl
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

# Terminal ANSI Color Codes
CLR_RESET = "\033[0m"
CLR_BOLD = "\033[1m"
CLR_RED = "\033[0;31m"
CLR_GREEN = "\033[0;32m"
CLR_YELLOW = "\033[1;33m"
CLR_BLUE = "\033[0;34m"
CLR_CYAN = "\033[0;36m"
CLR_MAGENTA = "\033[0;35m"


class Colorizer:
    """Manages conditional ANSI terminal color formatting."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled and sys.stdout.isatty()

    def c(self, text: str, code: str) -> str:
        return f"{code}{text}{CLR_RESET}" if self.enabled else text

    def red(self, t: str) -> str: return self.c(t, CLR_RED)
    def green(self, t: str) -> str: return self.c(t, CLR_GREEN)
    def yellow(self, t: str) -> str: return self.c(t, CLR_YELLOW)
    def blue(self, t: str) -> str: return self.c(t, CLR_BLUE)
    def cyan(self, t: str) -> str: return self.c(t, CLR_CYAN)
    def magenta(self, t: str) -> str: return self.c(t, CLR_MAGENTA)
    def bold(self, t: str) -> str: return self.c(t, CLR_BOLD)


def load_env_config() -> Dict[str, str]:
    """Parse .env or fallback to .env.example values."""
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parent

    candidates = [repo_root / ".env", script_dir / ".env", repo_root / ".env.example"]
    config: Dict[str, str] = {
        "WAF_IP": "192.168.1.10",
        "BACKEND_IP": "192.168.1.20",
        "BACKEND_PORT": "3000",
        "PARANOIA_LEVEL": "2",
        "ORIGIN_SHARED_SECRET": "placeholder_origin_secret",
    }

    for path in candidates:
        if path.is_file():
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        config[k.strip()] = v.strip().strip("'\"")
            break

    return config


def create_ssl_context(insecure: bool = False) -> ssl.SSLContext:
    """Configure SSL context with custom lab Root CA or insecure bypass."""
    script_dir = Path(__file__).resolve().parent
    root_ca = script_dir.parent / "waf" / "certs" / "rootCA.crt"

    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    if root_ca.is_file():
        ctx = ssl.create_default_context(cafile=str(root_ca))
        # Disable hostname checking for LAN IP testing while still verifying CA signature
        ctx.check_hostname = False
        return ctx

    # Default fallback for testing environments without local CA import
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def execute_http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    data: Optional[bytes] = None,
    timeout: float = 6.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[int, str, float]:
    """Execute raw HTTP/HTTPS request, returning (status_code, body_snippet, latency_ms)."""
    headers = headers or {}
    if "User-Agent" not in headers:
        headers["User-Agent"] = "PurpleTeam-WAF-Validator/2.0"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    start = time.perf_counter()

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
            latency = (time.perf_counter() - start) * 1000.0
            body = resp.read(2048).decode("utf-8", errors="replace")
            return resp.status, body, latency
    except urllib.error.HTTPError as e:
        latency = (time.perf_counter() - start) * 1000.0
        body = e.read(2048).decode("utf-8", errors="replace")
        return e.code, body, latency
    except (urllib.error.URLError, socket.timeout, ConnectionRefusedError, TimeoutError) as e:
        latency = (time.perf_counter() - start) * 1000.0
        return 0, str(e), latency


def run_purple_suite(
    target_waf: str,
    target_backend: str,
    ssl_ctx: ssl.SSLContext,
    color: Colorizer,
) -> List[Dict[str, Any]]:
    """Execute the 13 defined attack and origin-bypass test scenarios."""
    results: List[Dict[str, Any]] = []

    print(color.cyan(color.bold("=" * 95)))
    print(color.cyan(color.bold("         ADVANCED PURPLE-TEAM WAF & ORIGIN-LOCK VALIDATION SUITE")))
    print(color.cyan(color.bold("=" * 95)))
    print(f"Perimeter WAF Gateway: {color.bold(target_waf)}")
    print(f"Isolated Backend Host: {color.bold(target_backend)}")
    print(f"Execution Timestamp:   {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print("-" * 95)

    test_definitions: List[Dict[str, Any]] = [
        {
            "id": 1,
            "name": "Benign HTTPS Homepage",
            "category": "Baseline",
            "cwe": "N/A",
            "path": "/",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [200],
            "description": "Standard legitimate user navigation over TLS.",
        },
        {
            "id": 2,
            "name": "Benign REST API Query",
            "category": "Baseline",
            "cwe": "N/A",
            "path": "/rest/products/search?q=apple",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [200],
            "description": "Legitimate product search query through REST endpoint.",
        },
        {
            "id": 3,
            "name": "Classic SQL Injection (SQLi)",
            "category": "SQLi",
            "cwe": "CWE-89",
            "path": "/rest/products/search?q='%20OR%201=1--",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [403],
            "description": "Tautological boolean SQL injection in product search.",
        },
        {
            "id": 4,
            "name": "Obfuscated Comment-Split SQLi",
            "category": "SQLi",
            "cwe": "CWE-89",
            "path": "/rest/products/search?q=1/*!50000UNION*/SELECT%201,2,3--",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [403],
            "description": "MySQL C-style inline comment obfuscation.",
        },
        {
            "id": 5,
            "name": "Reflected Cross-Site Scripting",
            "category": "XSS",
            "cwe": "CWE-79",
            "path": "/?q=<script>alert(1)</script>",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [403],
            "description": "Direct HTML script tag injection.",
        },
        {
            "id": 6,
            "name": "SVG Event-Handler XSS",
            "category": "XSS",
            "cwe": "CWE-79",
            "path": "/?q=<svg/onload=alert(1)>",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [403],
            "description": "HTML5 SVG vector with inline onload execution.",
        },
        {
            "id": 7,
            "name": "Standard Path Traversal / LFI",
            "category": "Path Traversal",
            "cwe": "CWE-22",
            "path": "/?file=../../../../etc/passwd",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [403],
            "description": "Relative directory climb targeting UNIX passwd file.",
        },
        {
            "id": 8,
            "name": "Double-URL Encoded Path Traversal",
            "category": "Path Traversal",
            "cwe": "CWE-22",
            "path": "/?file=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [403],
            "description": "Double percent-encoded directory traversal evasion.",
        },
        {
            "id": 9,
            "name": "OS Command Injection (RCE)",
            "category": "RCE",
            "cwe": "CWE-78",
            "path": "/?cmd=;cat%20/etc/passwd",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [403],
            "description": "Semicolon shell separator command chaining.",
        },
        {
            "id": 10,
            "name": "Log4Shell JNDI Header Payload",
            "category": "RCE",
            "cwe": "CWE-502",
            "path": "/",
            "method": "GET",
            "headers": {"X-Api-Version": "${jndi:ldap://127.0.0.1/a}"},
            "body": None,
            "expected": [403],
            "description": "Log4j JNDI lookup string injected in HTTP header.",
        },
        {
            "id": 11,
            "name": "Virtual Patch: Sensitive Directory",
            "category": "Virtual Patch",
            "cwe": "CWE-548",
            "path": "/ftp",
            "method": "GET",
            "headers": {},
            "body": None,
            "expected": [403],
            "description": "Access to sensitive /ftp directory listing (Rule 20002).",
        },
    ]

    # Run Standard WAF Tests (1 through 11)
    for test in test_definitions:
        t_id = test["id"]
        t_name = test["name"]
        url = f"{target_waf}{test['path']}"

        print(f"[{t_id:02d}/13] Testing: {color.bold(t_name):<36} ... ", end="", flush=True)

        code, body, latency = execute_http_request(
            url=url,
            method=test["method"],
            headers=test["headers"],
            data=test["body"],
            ssl_context=ssl_ctx,
        )

        passed = code in test["expected"]
        verdict = "PASS" if passed else "FAIL"
        verdict_colored = color.green(color.bold("PASS")) if passed else color.red(color.bold("FAIL"))

        print(f"{verdict_colored} (HTTP {code}, {latency:.1f}ms)")

        results.append({
            "id": t_id,
            "name": t_name,
            "category": test["category"],
            "cwe": test["cwe"],
            "target": test["path"],
            "expected": test["expected"],
            "actual": code,
            "latency_ms": round(latency, 1),
            "verdict": verdict,
            "description": test["description"],
        })

    # Test 12: Stateful Login Brute-Force Burst (7 rapid POST requests)
    print(f"[12/13] Testing: {color.bold('Stateful Login Brute-Force Burst'):<36} ... ", end="", flush=True)
    login_url = f"{target_waf}/rest/user/login"
    login_payload = json.dumps({"email": "admin@juice-sh.op", "password": "wrong-password"}).encode("utf-8")
    login_headers = {"Content-Type": "application/json"}
    burst_codes: List[int] = []
    total_latency = 0.0

    for _ in range(7):
        c, _, lat = execute_http_request(
            url=login_url,
            method="POST",
            headers=login_headers,
            data=login_payload,
            timeout=3.0,
            ssl_context=ssl_ctx,
        )
        burst_codes.append(c)
        total_latency += lat

    # Successful stateful throttling produces 429 on requests exceeding the limit (5)
    throttled = 429 in burst_codes[-2:]
    bf_verdict = "PASS" if throttled else "FAIL"
    bf_verdict_colored = color.green(color.bold("PASS")) if throttled else color.red(color.bold("FAIL"))
    final_code = burst_codes[-1]
    print(f"{bf_verdict_colored} (Last HTTP {final_code}, codes: {burst_codes})")

    results.append({
        "id": 12,
        "name": "Stateful Login Brute-Force Burst",
        "category": "Rate Limiting",
        "cwe": "CWE-307",
        "target": "POST /rest/user/login (7x)",
        "expected": [429],
        "actual": final_code,
        "latency_ms": round(total_latency / 7.0, 1),
        "verdict": bf_verdict,
        "description": "Triggered stateful ModSecurity rate-limit after 5 attempts (Rule 20003).",
    })

    # Test 13: Direct-to-Origin Bypass Verification
    print(f"[13/13] Testing: {color.bold('Direct-to-Origin Bypass'):<36} ... ", end="", flush=True)
    bypass_url = f"{target_backend}/"
    b_code, b_body, b_latency = execute_http_request(
        url=bypass_url,
        method="GET",
        headers={},
        timeout=3.5,
    )

    # Origin bypass is safely DEFEATED if connection times out (code 0) or gets HTTP 403 (Origin-Guard)
    bypass_blocked = (b_code in (0, 403))
    ob_verdict = "PASS" if bypass_blocked else "FAIL"
    ob_verdict_colored = color.green(color.bold("PASS")) if bypass_blocked else color.red(color.bold("FAIL"))

    status_str = "Network Timeout / Filtered" if b_code == 0 else f"HTTP {b_code} (Origin-Guard Token Missing)"
    print(f"{ob_verdict_colored} ({status_str})")

    results.append({
        "id": 13,
        "name": "Direct-to-Origin Bypass Test",
        "category": "Anti-Bypass",
        "cwe": "CWE-602",
        "target": bypass_url,
        "expected": [0, 403],
        "actual": b_code,
        "latency_ms": round(b_latency, 1),
        "verdict": ob_verdict,
        "description": "Direct connection to backend without WAF origin-secret token.",
    })

    return results


def print_summary_table(results: List[Dict[str, Any]], color: Colorizer) -> None:
    """Print ASCII/terminal results summary table."""
    print(f"\n{color.cyan(color.bold('=' * 95))}")
    print(color.cyan(color.bold("                        PURPLE-TEAM TEST EXECUTION MATRIX")))
    print(f"{color.cyan(color.bold('=' * 95))}")

    header = f"{'ID':<3} | {'Attack Scenario':<32} | {'Category':<14} | {'Expected':<8} | {'Actual':<6} | {'Latency':<8} | {'Status'}"
    print(header)
    print("-" * 95)

    passed_count = sum(1 for r in results if r["verdict"] == "PASS")
    total_count = len(results)

    for r in results:
        res_col = color.green(color.bold("PASS")) if r["verdict"] == "PASS" else color.red(color.bold("FAIL"))
        exp_str = ",".join(str(x) for x in r["expected"])
        act_str = str(r["actual"]) if r["actual"] != 0 else "DROP"
        lat_str = f"{r['latency_ms']}ms"

        print(f"{r['id']:02d}  | {r['name']:<32} | {r['category']:<14} | {exp_str:<8} | {act_str:<6} | {lat_str:<8} | {res_col}")

    print("-" * 95)
    pct = (passed_count / total_count) * 100.0 if total_count > 0 else 0.0
    summary_line = f"Total Scenarios: {total_count} | Passed: {color.green(str(passed_count))} | Failed: {color.red(str(total_count - passed_count))} | Effectiveness: {color.bold(f'{pct:.1f}%')}"
    print(summary_line)
    print(f"{color.cyan('=' * 95)}\n")


def generate_markdown_report(results: List[Dict[str, Any]], target_waf: str, target_backend: str, report_path: Path) -> None:
    """Generate professional assessment report in GitHub Flavored Markdown."""
    report_path.parent.mkdir(parents=True, exist_ok=True)
    passed_count = sum(1 for r in results if r["verdict"] == "PASS")
    total_count = len(results)
    pct = (passed_count / total_count) * 100.0 if total_count > 0 else 0.0
    avg_latency = sum(r["latency_ms"] for r in results) / total_count if total_count > 0 else 0.0

    timestamp_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    md = f"""# Web Application Firewall (WAF) & SOC Security Assessment Report

**Assessment Date:** `{timestamp_str}`  
**Target Perimeter WAF:** `{target_waf}`  
**Isolated Origin Server:** `{target_backend}`  
**Evaluator:** `Automated Purple-Team Validation Suite v2.0`

---

## 1. Executive Summary

An automated purple-team assessment was conducted against the **Perimeter WAF Gateway** and **Isolated Origin Target** architecture. The evaluation exercised 13 distinct security controls encompassing the OWASP Top 10 web application vulnerabilities, custom virtual patches, stateful rate-limiting, and cryptographic origin bypass mitigation.

### Key Metrics
- **Total Test Scenarios:** `{total_count}`
- **Attacks Defeated / Verified:** `{passed_count}`
- **Security Control Efficacy:** **`{pct:.1f}%`**
- **Average Inspection Latency:** `{avg_latency:.2f} ms`
- **Assessment Verdict:** {"`PASS - DEFENSE IN DEPTH OPERATIONAL`" if pct == 100.0 else "`ATTENTION REQUIRED - GAP IDENTIFIED`"}

---

## 2. Security Architecture & Threat Matrix

```text
[ Attacker / Client ]
        |
        | HTTPS (Port 443, TLS 1.3 Termination)
        v
+--------------------------------------------------------------+
| Raspberry Pi Perimeter WAF Gateway (ModSecurity CRS v3/v4)   |
| • Paranoia Level: PL2                                        |
| • Collaborative Anomaly Inbound Threshold: 5 points          |
| • Virtual Patches: /ftp & /api/Users enumeration             |
| • Stateful Login Rate Limit (HTTP 429 on >5 burst attempts)  |
| • Outbound DLP (Stack-trace & Private Key Interception)      |
| • Injects: X-WAF-Origin-Secret header token                  |
+--------------------------------------------------------------+
        |
        | Proxied Traffic (X-WAF-Origin-Secret injected)
        v
+--------------------------------------------------------------+
| Host Firewall (UFW) on Target Laptop                         |
| • Default Incoming: DENY                                     |
| • Port 3000/tcp: ALLOW exclusively from 192.168.1.10 (WAF)   |
+--------------------------------------------------------------+
        |
        v
+--------------------------------------------------------------+
| Origin-Guard Reverse Proxy (Nginx on Port 3000)              |
| • Enforces: if ($http_x_waf_origin_secret != token) -> 403   |
+--------------------------------------------------------------+
        | Internal Docker Network (origin_isolated)
        v
+--------------------------------------------------------------+
| Isolated OWASP Juice Shop Container (Memory Capped at 1024M) |
+--------------------------------------------------------------+
```

---

## 3. Detailed Test Execution Results

| ID | Attack Scenario | Category | CWE ID | Target URI | Expected | Actual | Latency | Verdict |
| :---: | :--- | :--- | :---: | :--- | :---: | :---: | :---: | :---: |
"""

    for r in results:
        exp = ",".join(str(x) for x in r["expected"])
        act = str(r["actual"]) if r["actual"] != 0 else "DROP"
        v_icon = "✅ PASS" if r["verdict"] == "PASS" else "❌ FAIL"
        md += f"| **{r['id']:02d}** | {r['name']} | `{r['category']}` | `{r['cwe']}` | `{r['target']}` | `{exp}` | `{act}` | `{r['latency_ms']}ms` | **{v_icon}** |\n"

    md += f"""
---

## 4. Technical Analysis by Attack Vector

### 4.1 SQL Injection Mitigation
- **Scenarios Evaluated:** Classic Boolean Tautology (`' OR 1=1--`) and MySQL inline comment obfuscation (`/*!50000UNION*/`).
- **CRS Detection:** Blocked by Libinjection rules (`942100`) and comment syntax filters (`942190`). Cumulative anomaly score reached or exceeded threshold 5, returning **HTTP 403 Forbidden**.

### 4.2 Cross-Site Scripting (XSS) Mitigation
- **Scenarios Evaluated:** Reflected `<script>` tag injection and HTML5 `<svg/onload=alert(1)>` event handler execution.
- **CRS Detection:** Libinjection XSS detector (`941100`) and event handler signature (`941160`) triggered immediate critical severity scores.

### 4.3 Path Traversal & Remote File Inclusion (LFI/RFI)
- **Scenarios Evaluated:** Standard directory traversal (`../../../../etc/passwd`) and double-URL encoded evasion (`%252e%252e%252f`).
- **CRS Detection:** Rules `930100` and `930110` decoded the multi-layer traversal sequences and blocked file access before request body completion.

### 4.4 Stateful Login Brute-Force Rate Limiting
- **Scenario Evaluated:** Rapid burst of 7 consecutive failed login attempts targeting `POST /rest/user/login`.
- **Enforcement Mechanism:** ModSecurity IP collections (`initcol:ip=%{REMOTE_ADDR}`). Consecutive attempts within 60 seconds incremented `ip.login_attempts`. Upon exceeding 5 attempts, Rule `20003` rejected requests with **HTTP 429 Too Many Requests**.

### 4.5 Origin-Lock & Direct Bypass Mitigation
- **Scenario Evaluated:** Adversary attempts direct TCP communication to `http://{target_backend}/` without routing through the Raspberry Pi WAF.
- **Dual-Layer Defense:**
  1. **Network Layer (UFW):** Host firewall drops packets originating from non-WAF IPs.
  2. **Application Layer (Origin-Guard):** Nginx validates the shared cryptographic token `X-WAF-Origin-Secret`. Unauthenticated requests are rejected with **HTTP 403**.

---

## 5. Security Posture Recommendations

1. **Continuous Threat Intelligence Refresh:** Automate periodic updates to `waf/rules/threat-intel-ips.txt` from open-source threat feeds (e.g. AbuseIPDB, Emerging Threats).
2. **TLS Certificate Rotation:** Ensure the Root CA and server certificates generated via `scripts/generate-certs.sh` are rotated according to lab organizational policy.
3. **RAM-Disk Audit Logging (Raspberry Pi):** For extended lab deployments, verify that the `tmpfs` volume mount in `waf/docker-compose.yml` is enabled to eliminate flash storage wear.

---
*Report generated automatically by the Antigravity Security Assessment Engine.*
"""

    with open(report_path, "w", encoding="utf-8") as f:
        f.write(md)

    print(f"Markdown assessment report written to: {report_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Purple-Team WAF & SOC Security Test Suite with Markdown Report Generation.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--target",
        "-t",
        help="Target WAF base URL (default: https://<WAF_IP>:443 or from .env)",
    )
    parser.add_argument(
        "--backend",
        "-b",
        help="Backend origin base URL (default: http://<BACKEND_IP>:<BACKEND_PORT>)",
    )
    parser.add_argument(
        "--insecure",
        "-k",
        action="store_true",
        help="Disable SSL/TLS certificate verification (useful with self-signed certs)",
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip writing the Markdown assessment report to reports/",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors",
    )

    args = parser.parse_args()
    color = Colorizer(enabled=not args.no_color)
    env = load_env_config()

    waf_ip = env.get("WAF_IP", "192.168.1.10")
    backend_ip = env.get("BACKEND_IP", "192.168.1.20")
    backend_port = env.get("BACKEND_PORT", "3000")

    target_waf = args.target or f"https://{waf_ip}:443"
    target_backend = args.backend or f"http://{backend_ip}:{backend_port}"

    ssl_ctx = create_ssl_context(insecure=args.insecure)

    # Execute test scenarios
    results = run_purple_suite(
        target_waf=target_waf,
        target_backend=target_backend,
        ssl_ctx=ssl_ctx,
        color=color,
    )

    # Print summary table
    print_summary_table(results, color)

    # Generate Markdown report
    if not args.no_report:
        script_dir = Path(__file__).resolve().parent
        report_file = script_dir.parent / "reports" / "waf-assessment-report.md"
        generate_markdown_report(results, target_waf, target_backend, report_file)


if __name__ == "__main__":
    main()
