# Web Application Firewall (WAF) Lab: ModSecurity CRS & Anti-Bypass Architecture

A production-structured, multi-host Web Application Firewall (WAF) defense lab designed for cybersecurity demonstration, hands-on classroom instruction, and perimeter defense analysis.

This repository deploys a physical dual-host architecture:
1. **Perimeter WAF Gateway (Raspberry Pi / ARM64):** An Nginx reverse proxy running the OWASP ModSecurity Core Rule Set (CRS) with anomaly scoring, custom pre-CRS exclusions, and write-endurance tuning.
2. **Isolated Target Server (x86_64 Laptop / AMD64):** An intentionally vulnerable web application ([OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)) protected by host-level firewall rules (`ufw`) to defeat direct-to-origin bypass attacks.

---

## Table of Contents

- [1. Physical Architecture & Network Topology](#1-physical-architecture--network-topology)
- [2. Repository Structure](#2-repository-structure)
- [3. Core Security Mechanisms](#3-core-security-mechanisms)
  - [OWASP ModSecurity Core Rule Set & Anomaly Scoring](#owasp-modsecurity-core-rule-set--anomaly-scoring)
  - [Pre-CRS Rule Exclusions](#pre-crs-rule-exclusions)
  - [Direct-to-Origin Bypass Mitigation](#direct-to-origin-bypass-mitigation)
  - [MicroSD Wear Endurance Protection](#microsd-wear-endurance-protection)
- [4. Deployment Guide](#4-deployment-guide)
  - [Prerequisites](#prerequisites)
  - [Phase 1: Deploy & Harden Backend Laptop](#phase-1-deploy--harden-backend-laptop)
  - [Phase 2: Deploy Raspberry Pi WAF Gateway](#phase-2-deploy-raspberry-pi-waf-gateway)
  - [Phase 3: Live Attack Demonstration & Log Telemetry](#phase-3-live-attack-demonstration--log-telemetry)
- [5. Test Suite & Telemetry Tooling](#5-test-suite--telemetry-tooling)
  - [Automated Attack Simulation (`demo-attacks.sh`)](#automated-attack-simulation-demo-attackssh)
  - [Real-Time Audit Log Parser (`parse-audit-logs.py`)](#real-time-audit-log-parser-parse-audit-logspy)
- [6. Troubleshooting & Operational FAQ](#6-troubleshooting--operational-faq)

---

## 1. Physical Architecture & Network Topology

In an unhardened environment, an attacker can simply bypass a perimeter WAF by routing traffic directly to the backend IP on port 3000. This lab implements a defense-in-depth architecture where the backend host firewall rejects all incoming traffic to the application port unless it originates from the WAF gateway's specific LAN IP.

```text
                           +--------------------------------------------------+
                           |            Local Area Network (LAN)              |
                           |                 192.168.1.0/24                   |
                           +--------------------------------------------------+
                                     |                              |
                                     |                              |
                   [1] Standard Traffic                             | [Direct Bypass Attempt]
                       http://192.168.1.10:80                       | http://192.168.1.20:3000
                                     |                              |
                                     v                              v
                    +--------------------------------+   +----------------------------------+
                    |    Perimeter WAF Gateway       |   |      Target Backend Server       |
                    |    (Raspberry Pi - ARM64)      |   |    (Older x86_64 Laptop - AMD64) |
                    |       IP: 192.168.1.10         |   |         IP: 192.168.1.20         |
                    +--------------------------------+   +----------------------------------+
                    | • Alpine Linux / Nginx Reverse |   | • Host UFW Firewall Policy:      |
                    |   Proxy on Port :80            |   |   - Incoming Default: DENY       |
                    | • ModSecurity v3 Engine        |   |   - Outgoing Default: ALLOW      |
                    | • OWASP CRS v3 / v4 Rules      |   |   - Port 22/tcp: ALLOW (Admin)   |
                    | • Anomaly Scoring (Threshold 5)|   |   - Port 3000/tcp: ALLOW ONLY    |
                    | • Pre-CRS Exclusion Conf       |   |     FROM 192.168.1.10 (WAF)      |
                    | • MicroSD tmpfs write buffer   |   |     ALL OTHER SOURCES DROPPED!   |
                    +--------------------------------+   |                                  |
                                     |                   | • Docker Container:              |
                                     | [2] Filtered      |   - OWASP Juice Shop (:3000)     |
                                     |     Reverse Proxy |   - Memory Capped at 1024MB      |
                                     +------------------>|   - NODE_ENV=unsafe              |
                                                         +----------------------------------+
```

---

## 2. Repository Structure

```text
.
├── .env.example                                      # Central network & CRS variable templates
├── .gitignore                                        # Excludes secrets, logs, and OS artifacts
├── README.md                                         # Lab documentation and operational runbook
├── waf/
│   ├── docker-compose.yml                            # Multi-arch ModSecurity CRS Nginx deployment
│   ├── rules/
│   │   └── REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf # SecLang rules for LAN IP and Socket.IO
│   └── setup.sh                                      # Automated Raspberry Pi WAF provisioning script
├── backend/
│   ├── docker-compose.yml                            # Resource-constrained OWASP Juice Shop target
│   └── harden-firewall.sh                            # UFW anti-bypass host firewall hardening script
└── scripts/
    ├── demo-attacks.sh                               # Zero-dependency curl automated attack simulator
    └── parse-audit-logs.py                           # Real-time JSON log streamer and telemetry engine
```

---

## 3. Core Security Mechanisms

### OWASP ModSecurity Core Rule Set & Anomaly Scoring

Traditional firewalls operate in **Immediate Blocking Mode**, halting transactions on the first regex pattern match. This introduces significant false-positive rates and blinds administrators to multi-vector attacks.

This lab configures ModSecurity with the OWASP Core Rule Set in **Collaborative Anomaly Scoring Mode**:
1. All rules in all inspection phases are evaluated against the transaction.
2. Each matched signature increments the cumulative `ANOMALY_INBOUND` score based on severity:
   - **CRITICAL:** Score += 5
   - **ERROR:** Score += 4
   - **WARNING:** Score += 3
   - **NOTICE:** Score += 2
3. At the end of Phase 2 (Request Body evaluation), rule `949110` evaluates the total score. If the cumulative score is $\ge 5$ (`ANOMALY_INBOUND_THRESHOLD`), the transaction is blocked with an **HTTP 403 Forbidden** response.

### Pre-CRS Rule Exclusions

Custom SecLang rules are loaded in [`waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf):

- **Rule 10001 (LAN IP Access):** CRS Rule `920350` checks for numeric IP addresses in the HTTP `Host` header to detect automated scanners. In a local physical lab, clients access the WAF via `http://192.168.1.10/`. Rule 10001 suppresses Rule `920350` when a valid IPv4 address is presented in the `Host` header.
- **Rule 10002 (Juice Shop Socket.IO Polling):** OWASP Juice Shop relies on continuous Engine.IO/Socket.IO polling for score calculation and notifications. Packet payloads (e.g., `EIO=3&transport=polling`) trigger generic false positives across SQLi (`942100`), XSS (`941100`), and restricted characters (`920272`). Rule 10002 removes these false positives exclusively for the `/socket.io/` URI prefix.

### Direct-to-Origin Bypass Mitigation

A common flaw in WAF deployments is the failure to isolate the upstream origin. If an attacker knows or discovers the backend server's IP address, they can send malicious requests directly to `http://192.168.1.20:3000`, completely circumventing ModSecurity.

[`backend/harden-firewall.sh`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/backend/harden-firewall.sh) enforces an Access Control Matrix via `ufw`:
- Default incoming: `DENY`
- Default outgoing: `ALLOW`
- Administrative SSH: `ALLOW 22/tcp` from any host
- Application Port `3000/tcp`: `ALLOW` strictly from `${WAF_IP}` (`192.168.1.10`)

### MicroSD Wear Endurance Protection

Raspberry Pis run from MicroSD flash cards with limited write cycles. High-volume JSON audit logging can rapidly wear out flash memory cells. [`waf/docker-compose.yml`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/docker-compose.yml) includes a documented `tmpfs` RAM disk mount option for `/var/log/modsecurity`.

---

## 4. Deployment Guide

### Prerequisites

| Machine | Role | Recommended Hardware / OS | Installed Software |
| :--- | :--- | :--- | :--- |
| **Host A** | Backend Target | Older Laptop / PC (Ubuntu, Debian, Mint) | Docker, Docker Compose, UFW |
| **Host B** | Perimeter WAF | Raspberry Pi 3B+/4/5 (Raspberry Pi OS 64-bit) | Docker, Docker Compose |
| **Host C** | Tester / Attacker | Workstation / Laptop (Linux, macOS, Windows) | `curl`, `python3` (v3.8+) |

---

### Phase 1: Deploy & Harden Backend Laptop

Log into the **Backend Target Laptop** (`192.168.1.20`):

```bash
# 1. Clone or copy the repository onto the backend laptop
git clone https://github.com/your-username/waf-lab.git ~/waf-lab
cd ~/waf-lab

# 2. Initialize the environment file and verify IP assignments
cp .env.example .env
nano .env
# Confirm:
#   WAF_IP=192.168.1.10
#   BACKEND_IP=192.168.1.20
#   BACKEND_PORT=3000

# 3. Launch the OWASP Juice Shop container (memory capped at 1024MB)
cd ~/waf-lab/backend
docker compose up -d

# 4. Verify Juice Shop is running locally
curl -I http://localhost:3000

# 5. Apply the host firewall hardening policy (requires sudo)
chmod +x harden-firewall.sh
sudo ./harden-firewall.sh
```

Upon completion, `ufw` will confirm that port `3000` only accepts incoming TCP packets from `192.168.1.10`.

---

### Phase 2: Deploy Raspberry Pi WAF Gateway

Log into the **Raspberry Pi** (`192.168.1.10`):

```bash
# 1. Clone or copy the repository onto the Raspberry Pi
git clone https://github.com/your-username/waf-lab.git ~/waf-lab
cd ~/waf-lab

# 2. Copy and configure the environment variables
cp .env.example .env
nano .env
# Ensure BACKEND_IP matches your laptop's LAN IP (192.168.1.20)

# 3. Run the automated WAF setup script
cd ~/waf-lab/waf
chmod +x setup.sh
./setup.sh
```

The script will:
- Verify Docker and Compose availability.
- Initialize `waf/logs` with write permissions.
- Pull the multi-arch `owasp/modsecurity-crs:nginx-alpine` image (`linux/arm64`).
- Bring up the reverse proxy listening on port `80`.

---

### Phase 3: Live Attack Demonstration & Log Telemetry

From your **Testing Workstation** (or directly on the Raspberry Pi):

#### 1. Open a live telemetry window (Terminal 1)
Stream blocked attacks in real time as they hit the gateway:
```bash
python3 scripts/parse-audit-logs.py --tail
```

#### 2. Execute the automated attack test suite (Terminal 2)
In a second terminal, trigger the attack simulation suite:
```bash
chmod +x scripts/demo-attacks.sh
./scripts/demo-attacks.sh --target 192.168.1.10
```

#### 3. Test Direct-to-Origin Bypass Protection
Demonstrate to your class that attempts to connect directly to the backend laptop bypass the WAF are dropped:
```bash
# Attempt to directly query the backend laptop port 3000
curl -m 3 http://192.168.1.20:3000/
# Result: Connection timed out (Packets dropped by UFW!)
```

---

## 5. Test Suite & Telemetry Tooling

### Automated Attack Simulation (`demo-attacks.sh`)

[`scripts/demo-attacks.sh`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/scripts/demo-attacks.sh) uses standard `curl` to evaluate the WAF against 5 distinct scenarios:

| Test # | Attack Classification | Tested Target Endpoint | Target Mechanism | Expected Response |
| :---: | :--- | :--- | :--- | :---: |
| **1** | **Benign Baseline** | `GET /` | Clean HTTP navigation | **`200 OK`** |
| **2** | **SQL Injection (SQLi)** | `GET /rest/products/search?q='%20OR%201=1--` | Libinjection / Tautology | **`403 Forbidden`** |
| **3** | **Cross-Site Scripting (XSS)** | `GET /?q=<script>alert(1)</script>` | Script tag injection | **`403 Forbidden`** |
| **4** | **Path Traversal / LFI** | `GET /?file=../../../../etc/passwd` | Directory climb to system file | **`403 Forbidden`** |
| **5** | **Command Injection (RCE)** | `GET /?cmd=;cat%20/etc/passwd` | Shell separator & Unix utility | **`403 Forbidden`** |

#### Sample Script Output:
```text
==================================================================================
           OWASP ModSecurity Core Rule Set (CRS) Attack Simulation Suite          
==================================================================================
Target Perimeter Gateway: http://192.168.1.10:80
Execution Timestamp:      2026-11-12 12:15:00 EST
----------------------------------------------------------------------------------
Running automated attack suite...

  [1/5] Testing: Benign Baseline Request ... PASS (Got HTTP 200, expected 200)
  [2/5] Testing: SQL Injection (SQLi) ... PASS (Got HTTP 403, expected 403)
  [3/5] Testing: Reflected XSS ... PASS (Got HTTP 403, expected 403)
  [4/5] Testing: Path Traversal / LFI ... PASS (Got HTTP 403, expected 403)
  [5/5] Testing: Command Injection (RCE) ... PASS (Got HTTP 403, expected 403)

==================================================================================
                                TEST RESULTS SUMMARY                              
==================================================================================
ID   | Attack Vector              | Target Path / Payload            | Expected | Actual | Result
----------------------------------------------------------------------------------
1    | Benign Baseline Request    | /                                | 200      | 200    | PASS
2    | SQL Injection (SQLi)       | /rest/products/search?q='%20O... | 403      | 403    | PASS
3    | Reflected XSS              | /?q=<script>alert(1)</script>    | 403      | 403    | PASS
4    | Path Traversal / LFI       | /?file=../../../../etc/passwd    | 403      | 403    | PASS
5    | Command Injection (RCE)    | /?cmd=;cat%20/etc/passwd         | 403      | 403    | PASS
----------------------------------------------------------------------------------
Total Executed: 5 | Passed: 5 | Failed: 0

✓ ALL WAF TEST SUITES PASSED SUCCESSFULLY!
```

---

### Real-Time Audit Log Parser (`parse-audit-logs.py`)

ModSecurity produces complex JSON serial audit logs. [`scripts/parse-audit-logs.py`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/scripts/parse-audit-logs.py) parses these records using only the Python standard library.

#### 1. Live Streaming Mode (`--tail`)
Continuously monitors `waf/logs/audit.log` and displays an inspection card whenever an attack is blocked:

```text
================================================================================
[BLOCKED ATTACK] 2026-11-12 12:15:02 UTC | HTTP Status: 403
================================================================================
  Client Source:    192.168.1.50
  HTTP Target:      GET /rest/products/search?q='%20OR%201=1--
  Anomaly Score:    5 (Inbound Threshold: 5) | Peak Severity: CRITICAL
  Triggered CRS Rules:
    • Rule 942100 [CRITICAL]: SQLi: SQL Injection libinjection detection
      Matched: ' OR 1=1--
    • Rule 949110 [CRITICAL]: Anomaly Score Exceeded: Inbound anomaly threshold reached (BLOCK)
--------------------------------------------------------------------------------
```

#### 2. Summary Telemetry Mode (`--summary`)
Generates executive security metrics:
```bash
python3 scripts/parse-audit-logs.py --summary
```

```text
================================================================================
       OWASP ModSecurity CRS Audit Telemetry & Threat Summary
================================================================================
Log File: /home/pi/waf-lab/waf/logs/audit.log
Analysis Time: 2026-11-12 12:16:00 UTC
--------------------------------------------------------------------------------
Total Transactions Processed: 5
Blocked Malicious Requests:   4
Block Enforcement Rate:       80.0%
--------------------------------------------------------------------------------

Top Client / Attacker IPs:
  • 192.168.1.50         4 blocked requests

Top Triggered OWASP CRS Rules:
  • Rule 949110 ( 4x hits) - Anomaly Score Exceeded: Inbound anomaly threshold reached (BLOCK)
  • Rule 942100 ( 1x hits) - SQLi: SQL Injection libinjection detection
  • Rule 941100 ( 1x hits) - XSS: Cross-Site Scripting libinjection detection
  • Rule 930100 ( 1x hits) - Path Traversal / LFI: Directory Traversal attack
  • Rule 932100 ( 1x hits) - RCE / Command Injection: Unix Shell Command execution

Most Targeted URI Paths:
  • /rest/products/search?q='%20OR%201=1--                       (1x)
  • /?q=<script>alert(1)</script>                                (1x)
  • /?file=../../../../etc/passwd                                (1x)
  • /?cmd=;cat%20/etc/passwd                                     (1x)

Attack Severity Distribution:
  • CRITICAL   4 events
================================================================================
```

---

## 6. Troubleshooting & Operational FAQ

### Q1: I am locked out of the Backend Laptop via SSH after running `harden-firewall.sh`.
[`backend/harden-firewall.sh`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/backend/harden-firewall.sh) explicitly runs `sudo ufw allow 22/tcp` before enabling the firewall. If your SSH daemon listens on a non-standard port (e.g., 2222), modify the script or run `sudo ufw allow <port>/tcp` directly from the laptop console.

### Q2: Legitimate Juice Shop features show 403 Forbidden errors.
OWASP Juice Shop contains intentional vulnerabilities that can trigger high-paranoia CRS rules. Ensure you are running at `PARANOIA_LEVEL=1` (set in `.env`) and that [`waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf) is mounted correctly in `waf/docker-compose.yml`.

### Q3: `waf/logs/audit.log` is empty even after sending attacks.
1. Check that the container is writing logs: `docker compose logs waf`.
2. Ensure directory write permissions:
   ```bash
   chmod 777 waf/logs
   touch waf/logs/audit.log
   chmod 666 waf/logs/audit.log
   ```
3. Verify that `MODSEC_AUDIT_ENGINE=RelevantOnly` is active in `.env` / `docker-compose.yml`.

### Q4: How do I protect the Raspberry Pi MicroSD card from write fatigue?
To write logs strictly to RAM rather than the physical SD card, edit [`waf/docker-compose.yml`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/docker-compose.yml):
```yaml
# Comment out the physical volume mount:
# - ./logs:/var/log/modsecurity

# Uncomment the tmpfs mount:
tmpfs:
  - /var/log/modsecurity:rw,noexec,nosuid,size=64m
```
Restart the container with `docker compose up -d`. Note that logs stored in `tmpfs` will be cleared on container restart or system reboot.

---

## License

This educational laboratory is distributed under the MIT License. OWASP Juice Shop and OWASP Core Rule Set are protected under their respective open-source licenses.
