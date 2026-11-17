"""MITRE ATT&CK Framework Mapping Engine for WAF & Behavioral Telemetry.

Translates ModSecurity CRS rule IDs, custom perimeter rules, honeypot events,
and sliding-window UBA anomalies into standardized MITRE Tactics and Techniques.
"""

from __future__ import annotations

import re
from typing import Dict, Optional, Tuple


def map_rule_to_mitre(
    rule_id: Optional[str],
    msg: Optional[str] = None,
    tags: Optional[str] = None,
    event_type: Optional[str] = None
) -> Tuple[str, str]:
    """Map an event or rule ID to (MITRE Tactic, MITRE Technique)."""
    r_id = str(rule_id or "").strip()
    m_str = (msg or "").lower()
    t_str = (tags or "").lower()
    ev_type = (event_type or "").upper()

    # 1. Honey-Token Canary & Deception Traps
    if r_id == "20006" or "canary" in t_str or "canary" in m_str or ev_type == "CANARY_TRIPWIRE":
        return "Lateral Movement / Credential Access", "T1078 - Valid Accounts (Honey-Token Reused)"
    if r_id == "DECEPTION-01" or ev_type == "HONEYPOT_TRAP" or "honeypot" in m_str:
        return "Reconnaissance", "T1595 - Active Scanning: Decoy Trap Discovery"

    # 2. TLS Fingerprint Mismatch
    if r_id == "TLS-01" or "tls-fingerprint" in t_str or "tls" in m_str and "mismatch" in m_str:
        return "Defense Evasion", "T1036 - Masquerading (TLS Fingerprint Mismatch)"

    # 3. UBA Behavioral Anomalies
    if r_id == "30007" or "session-hijack" in t_str or "token drift" in m_str:
        return "Credential Access", "T1539 - Steal Web Session Cookie (Session IP Drift)"
    if r_id == "30004" or r_id == "UBA-02" or "4xx" in m_str or "enumeration velocity" in m_str:
        return "Reconnaissance", "T1595.003 - Active Scanning: Wordlist / 4xx Enumeration"
    if r_id == "30002" or r_id == "UBA-03" or "sec-fetch-mode" in m_str or "headless" in m_str:
        return "Command and Control", "T1071.001 - Web Protocols (Headless Bot Asset-Skip)"
    if r_id == "UBA-05" or "cadence" in t_str or "robotic" in m_str:
        return "Command and Control", "T1071.001 - Automated Request Cadence"
    if r_id == "UBA-06" or "idor" in t_str or "idor" in m_str:
        return "Discovery", "T1087 - Account Discovery (Sequential IDOR Enumeration)"
    if r_id == "30010" or "pow" in t_str or "proof-of-work" in m_str:
        return "Initial Access Mitigation", "T1190 - Exploit Public-Facing Application (PoW Interstitial Gate)"

    # 4. Custom Perimeter Rules
    if r_id == "20001" or "threat-intel" in t_str:
        return "Reconnaissance", "T1590 - Gather Victim Network Information (Threat Intel IP)"
    if r_id == "20002" or "zero-trust-mtls" in t_str:
        return "Defense Evasion", "T1078 - Valid Accounts (Zero-Trust mTLS Authentication Failure)"
    if r_id in ("20003", "20004") or "brute-force" in t_str:
        return "Credential Access", "T1110 - Brute Force: Password Guessing"
    if r_id == "20005" or "outbound-dlp" in t_str:
        return "Collection / Exfiltration", "T1005 - Data from Local System (Outbound DLP Leak)"

    # 5. OWASP CRS Rule Ranges
    if r_id.startswith("942") or "sqli" in t_str or "sql" in m_str:
        return "Initial Access / Injection", "T1190 - Exploit Public-Facing Application (SQLi)"
    if r_id.startswith("941") or "xss" in t_str or "script" in m_str:
        return "Execution / Client-Side", "T1059.007 - Command and Scripting Interpreter: JavaScript (XSS)"
    if r_id.startswith("930") or "lfi" in t_str or "traversal" in m_str or "path-traversal" in t_str:
        return "Discovery", "T1083 - File and Directory Discovery (Path Traversal / LFI)"
    if r_id.startswith("932") or "rce" in t_str or "command" in m_str:
        return "Execution", "T1059 - Command and Scripting Interpreter (RCE)"
    if r_id.startswith("944") or "log4j" in t_str or "jndi" in m_str:
        return "Initial Access", "T1190 - Exploit Public-Facing Application (Java / Log4Shell)"
    if r_id.startswith("931"):
        return "Execution", "T1055 - Process Injection (RFI)"
    if r_id.startswith("933"):
        return "Execution", "T1059 - Command and Scripting Interpreter (PHP Injection)"
    if r_id.startswith("920"):
        return "Initial Access", "T1595 - Active Protocol Violation / Header Anomaly"

    return "Initial Access", "T1190 - Exploit Public-Facing Application (Generic Web Anomaly)"

