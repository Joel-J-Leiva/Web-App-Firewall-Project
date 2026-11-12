# Advanced Web Application Firewall (WAF) & Real-Time SOC Operations Testbed

A production-structured, multi-layered cyber defense laboratory designed for security research, hands-on classroom instruction, and perimeter defense analysis.

This repository implements a physically decoupled, dual-host security architecture:
1. **Perimeter WAF Gateway & Live SOC Dashboard (Raspberry Pi / ARM64):** An Nginx reverse proxy terminating TLS 1.3 on port 443 with OWASP ModSecurity Core Rule Set (CRS) v3/v4 at Paranoia Level 2 (PL2), custom virtual patches, stateful brute-force rate-limiting, and an interactive dark-mode Security Operations Center (SOC) console with real-time Server-Sent Events (SSE) telemetry and one-click IP banning.
2. **Origin-Locked Application Target (x86_64 Laptop / AMD64):** An intentionally vulnerable web application ([OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)) protected by dual-layer anti-bypass defense: an Nginx Origin-Guard verifying a shared 64-character cryptographic token (`X-WAF-Origin-Secret`) on an internal Docker network, backed by host-level firewall rules (`ufw`).

---

## Table of Contents

- [1. Physical Architecture & Network Topology](#1-physical-architecture--network-topology)
- [2. Complete Repository Structure](#2-complete-repository-structure)
- [3. Multi-Layered Defense Mechanisms](#3-multi-layered-defense-mechanisms)
  - [TLS 1.3 Termination & Private PKI](#tls-13-termination--private-pki)
  - [OWASP CRS Anomaly Scoring Model (Paranoia Level 2)](#owasp-crs-anomaly-scoring-model-paranoia-level-2)
  - [Post-CRS Advanced SecLang Rules](#post-crs-advanced-seclang-rules)
  - [Cryptographic Origin-Lock (Dual-Layer Anti-Bypass)](#cryptographic-origin-lock-dual-layer-anti-bypass)
  - [Real-Time SOC Dashboard & Zero-Downtime Banning](#real-time-soc-dashboard--zero-downtime-banning)
- [4. Step-by-Step Deployment Runbook](#4-step-by-step-deployment-runbook)
  - [Prerequisites](#prerequisites)
  - [Phase 1: Cryptographic Setup & TLS Certificates](#phase-1-cryptographic-setup--tls-certificates)
  - [Phase 2: Deploy & Harden Isolated Origin Server (Laptop)](#phase-2-deploy--harden-isolated-origin-server-laptop)
  - [Phase 3: Deploy Perimeter WAF & SOC Dashboard (Raspberry Pi)](#phase-3-deploy-perimeter-waf--soc-dashboard-raspberry-pi)
  - [Phase 4: Run Purple-Team Validation Suite](#phase-4-run-purple-team-validation-suite)
- [5. Live Presentation & Classroom Demo Script](#5-live-presentation--classroom-demo-script)
- [6. Automated Purple-Team Test Suite Reference](#6-automated-purple-team-test-suite-reference)
- [7. Operational Troubleshooting & Runbook](#7-operational-troubleshooting--runbook)

---

## 1. Physical Architecture & Network Topology

```text
                                +---------------------------------------------------------+
                                |               Local Area Network (LAN)                  |
                                |                    192.168.1.0/24                       |
                                +---------------------------------------------------------+
                                           |                                  |
                                           |                                  |
                        [1] HTTPS Traffic  |                                  | [Direct Bypass Attempt]
                            Port 443 / TLS |                                  | http://192.168.1.20:3000
                                           |                                  |
                                           v                                  v
         +-----------------------------------------------------+   +--------------------------------------+
         |        Perimeter WAF & SOC Gateway (Host A)         |   |     Isolated Origin Server (Host B)  |
         |               Raspberry Pi - ARM64                  |   |      Older x86_64 Laptop - AMD64     |
         |                 IP: 192.168.1.10                    |   |           IP: 192.168.1.20           |
         +-----------------------------------------------------+   +--------------------------------------+
         | • TLS 1.3 Termination (Port 443; Port 80 -> 443)    |   | • Host Firewall (UFW Policy):        |
         | • ModSecurity v3 Engine (Paranoia Level: PL2)       |   |   - Incoming Default: DENY           |
         | • Inbound Anomaly Threshold: 5 points               |   |   - Port 22/tcp: ALLOW (Admin SSH)   |
         | • Outbound Anomaly Threshold: 4 points              |   |   - Port 3000/tcp: ALLOW ONLY FROM   |
         | • Custom Virtual Patches: /ftp & /api/Users         |   |     192.168.1.10 (WAF IP)            |
         | • Stateful Login Rate-Limiting (>5 burst -> 429)    |   |     ALL OTHER PACKETS DROPPED!       |
         | • Dynamic Threat Intel IP Blocklist                 |   |                                      |
         | • Injects: X-WAF-Origin-Secret header token         |   | • Docker Ingress (Port 3000):        |
         |                                                     |   |   - Origin-Guard Nginx Proxy         |
         | • Live SOC Dashboard (Port 8443):                   |   |   - Validates X-WAF-Origin-Secret    |
         |   - Real-Time Server-Sent Events (SSE) Stream       |   |     (Missing/Wrong Token -> 403)     |
         |   - One-Click IP Banning & Zero-Downtime Reload     |   |                                      |
         +-----------------------------------------------------+   | • Docker Internal Network:           |
                                           |                       |   - origin_isolated (internal: true) |
                                           | [2] Filtered Upstream |   - OWASP Juice Shop Container       |
                                           |     with Token        |   - Memory Capped at 1024MB          |
                                           +---------------------->|   - NODE_ENV=unsafe                  |
                                                                   +--------------------------------------+
```

---

## 2. Complete Repository Structure

```text
.
├── .env.example                                      # Central network topology & CRS variable templates
├── .gitignore                                        # Excludes secrets, certificates, logs, and reports
├── README.md                                         # Comprehensive architecture & operational runbook
├── scripts/
│   ├── generate-certs.sh                             # Automated Root CA & SAN certificate generator
│   └── purple-team-suite.py                          # 13-scenario automated test runner & report generator
├── waf/
│   ├── docker-compose.yml                            # Perimeter WAF + SOC Dashboard service composition
│   ├── setup.sh                                      # Automated Raspberry Pi deployment script
│   ├── nginx/
│   │   └── origin-secret.conf                        # Injects X-WAF-Origin-Secret into upstream proxy
│   └── rules/
│       ├── REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf # Pre-CRS exclusions (LAN IP & Socket.IO)
│       ├── RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf # Post-CRS rules (Threat Intel, Rate Limit, DLP)
│       └── threat-intel-ips.txt                      # Dynamic IP/CIDR blocklist feed
├── soc-dashboard/
│   ├── Dockerfile                                    # Multi-arch container image definition
│   ├── requirements.txt                              # FastAPI, Uvicorn, SSE-Starlette, Docker SDK
│   ├── app.py                                        # Telemetry backend, SSE streamer & ban controller
│   └── static/
│       └── index.html                                # Dark-mode Tailwind + Chart.js operations console
└── backend/
    ├── docker-compose.yml                            # Origin-Guard + isolated internal Juice Shop target
    ├── nginx-origin-guard.conf                       # Token-checking reverse proxy configuration
    └── harden-firewall.sh                            # UFW host-level firewall hardening script
```

---

## 3. Multi-Layered Defense Mechanisms

### TLS 1.3 Termination & Private PKI
All external client communication is encrypted using modern TLS. [`scripts/generate-certs.sh`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/scripts/generate-certs.sh) generates a dedicated 4096-bit private Root CA and issues a server certificate with dynamic Subject Alternative Names (`DNS:localhost`, `DNS:waf.local`, `IP:127.0.0.1`, `IP:${WAF_IP}`). HTTP port 80 automatically redirects to HTTPS port 443 (`NGINX_ALWAYS_TLS_REDIRECT=on`).

### OWASP CRS Anomaly Scoring Model (Paranoia Level 2)
Rather than crude single-signature immediate blocking, ModSecurity runs in **Collaborative Anomaly Scoring Mode**:
1. All rules in inspection phases evaluate the transaction.
2. Signatures accumulate an `ANOMALY_INBOUND` score: Critical (+5), Error (+4), Warning (+3), Notice (+2).
3. At the end of Phase 2, rule `949110` checks cumulative points. If $\ge 5$, the request is blocked with an **HTTP 403 Forbidden**.
4. Running at **Paranoia Level 2 (PL2)** activates advanced regex patterns for SQL injection obfuscation, multiple URL decoding traps, and sensitive parameter inspection.

### Post-CRS Advanced SecLang Rules
Configured in [`waf/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf):

1. **Dynamic Threat Intelligence (`Rule 20001`, Phase 1):** Fast IP matching using `@ipMatchFromFile /etc/modsecurity.d/owasp-crs/rules/threat-intel-ips.txt`. Instantly drops blacklisted addresses with HTTP 403.
2. **Virtual Patch for Sensitive Directory Enumeration (`Rule 20002`, Phase 1):** Regex filter matching `/ftp` directory traversal and `/api/Users` credential dumps, returning HTTP 403.
3. **Stateful Login Brute-Force Throttling (`Rule 20003` & `Rule 20004`, Phases 1 & 2):** Tracks consecutive `POST /rest/user/login` requests per client IP using ModSecurity persistent memory collections (`initcol:ip=%{REMOTE_ADDR}`). If an IP exceeds 5 attempts within a 60-second window, subsequent attempts are rejected with **HTTP 429 Too Many Requests**.
4. **Phase 4 Outbound Data Loss Prevention (`Rule 20005`, Phase 4):** Inspects server response bodies with `@rx (SQLITE_ERROR|SequelizeDatabaseError|-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----)`. Intercepts leaked database stack traces or private keys and substitutes an **HTTP 502 Bad Gateway**.

### Cryptographic Origin-Lock (Dual-Layer Anti-Bypass)
Even if an attacker discovers the origin server's IP address (`192.168.1.20`), direct bypass is defeated through two complementary layers:
- **Layer 1 (Network Layer - UFW):** Host firewall on the laptop drops all inbound TCP packets to port 3000 unless the source IP is strictly `${WAF_IP}` (`192.168.1.10`).
- **Layer 2 (Application Layer - Origin-Guard Token):** Even if an attacker spoofs an IP or gains local network access, [`backend/nginx-origin-guard.conf`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/backend/nginx-origin-guard.conf) inspects the custom header:
  ```nginx
  if ($http_x_waf_origin_secret != "${ORIGIN_SHARED_SECRET}") {
      return 403 "Forbidden: Direct-to-origin access denied.\n";
  }
  ```
  Only the Perimeter WAF injects this 64-character token via [`waf/nginx/origin-secret.conf`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/nginx/origin-secret.conf). Furthermore, the Juice Shop container is attached exclusively to an `internal: true` Docker bridge with **no host port binding**.

### Real-Time SOC Dashboard & Zero-Downtime Banning
The SOC Dashboard (`soc-dashboard/`) provides:
- Live Server-Sent Events (SSE) pushing blocked transactions into the browser in `<1s`.
- Attack vector doughnut analytics (SQLi, XSS, LFI/RCE, Virtual Patch, Brute Force, Threat Intel).
- An interactive drawer detailing raw payloads, matched CRS rules, and anomaly math.
- A one-click **"Ban IP"** button that appends the client IP to `threat-intel-ips.txt` and calls the Docker daemon socket (`/var/run/docker.sock`) to execute `nginx -s reload` inside `perimeter-waf` with **zero downtime**.

---

## 4. Step-by-Step Deployment Runbook

### Prerequisites

| Host | Recommended Device | OS | Required Packages |
| :--- | :--- | :--- | :--- |
| **Host A (WAF & SOC)** | Raspberry Pi 3B+/4/5 | Raspberry Pi OS 64-bit / Ubuntu | Docker, Compose, OpenSSL |
| **Host B (Origin)** | Older PC / Laptop | Ubuntu / Debian / Mint | Docker, Compose, UFW |
| **Workstation** | Laptop / PC | Linux, macOS, or Windows | Python 3.9+, cURL |

---

### Phase 1: Cryptographic Setup & TLS Certificates

Execute on your control workstation or the Raspberry Pi:

```bash
# 1. Clone or copy the repository
git clone https://github.com/your-username/waf-soc-lab.git ~/waf-soc-lab
cd ~/waf-soc-lab

# 2. Initialize environment file
cp .env.example .env

# 3. Generate private Root CA, Server TLS certificates, and 64-char Origin Secret
chmod +x scripts/generate-certs.sh
./scripts/generate-certs.sh
```

---

### Phase 2: Deploy & Harden Isolated Origin Server (Laptop)

Log into the **Origin Laptop** (`192.168.1.20`):

```bash
# 1. Copy repository files to the laptop
cd ~/waf-soc-lab

# 2. Ensure .env has matching ORIGIN_SHARED_SECRET and IP configuration
cat .env | grep ORIGIN_SHARED_SECRET

# 3. Launch the Origin-Guard and isolated Juice Shop containers
cd backend
docker compose up -d

# 4. Verify local origin guard is operational
curl -I http://localhost:3000
# Expected: HTTP 403 Forbidden (Origin token is missing!)

# 5. Apply the UFW host firewall anti-bypass rules
chmod +x harden-firewall.sh
sudo ./harden-firewall.sh
```

---

### Phase 3: Deploy Perimeter WAF & SOC Dashboard (Raspberry Pi)

Log into the **Raspberry Pi** (`192.168.1.10`):

```bash
cd ~/waf-soc-lab/waf

# 1. Run the automated WAF provisioning script
chmod +x setup.sh
./setup.sh
```

Upon completion, verify services are listening:
- **Perimeter WAF Gateway:** `https://192.168.1.10:443` (HTTP port 80 redirects to 443)
- **Live SOC Dashboard:** `http://192.168.1.10:8443`

---

### Phase 4: Run Purple-Team Validation Suite

From your testing laptop:

```bash
# Execute the 13-scenario automated attack and bypass suite
python3 scripts/purple-team-suite.py --target https://192.168.1.10:443 --backend http://192.168.1.20:3000

# View the generated markdown assessment report
cat reports/waf-assessment-report.md
```

---

## 5. Live Presentation & Classroom Demo Script

Follow this structured script during class or technical presentations:

### Step 1: Open the Operations Center
1. Open a browser to `http://192.168.1.10:8443`.
2. Point out the dark-mode layout, live connection badge (`Telemetry Stream: Live (SSE)`), and baseline KPI cards (Blocked Attacks: 0, Engine State: PL2).

### Step 2: Fire Automated Web Attacks
Open a terminal on your workstation and run:
```bash
python3 scripts/purple-team-suite.py
```
Switch back to the browser window:
- Observe alerts populating the table in real time with zero page refresh.
- Highlight the Attack Categories doughnut chart dynamically updating across SQLi, XSS, RCE, and Virtual Patching.

### Step 3: Deep-Dive a Transaction Drawer
1. Click on the **SQL Injection** row in the alert table.
2. Point out:
   - Client source IP and HTTP status code (`403`).
   - Cumulative Anomaly Score (`5.0` points).
   - Core Rule Set violation `Rule 942100` with the highlighted payload snippet (`' OR 1=1--`).

### Step 4: Demonstrate Stateful Login Brute-Force Rate Limiting
Show how ModSecurity tracks state in memory:
- Filter the alert table by `429`.
- Open the transaction to show `Rule 20003` (`Stateful Rate Limit: Login Brute-Force Detected`).
- Explain that normal users are unaffected, but bursts exceeding 5 attempts within 60 seconds are throttled at the perimeter.

### Step 5: Execute One-Click Adversary Banning
1. Locate an attacker IP in the **Top Adversary Sources** card.
2. Click the **"Ban IP"** button.
3. Show the green confirmation toast: *Successfully banned in Threat Intelligence feed & reloaded Nginx*.
4. Show that subsequent requests from that IP are immediately dropped at Phase 1 by `Rule 20001` before any application code executes.

### Step 6: Prove Direct Origin Bypass Defeat
In a terminal, attempt to query the origin laptop directly:
```bash
curl -m 3 http://192.168.1.20:3000/
```
Explain that the request hangs and times out:
- UFW drops packets at the network layer.
- Even if routed locally, the Nginx Origin-Guard rejects requests lacking the `X-WAF-Origin-Secret` header token.

---

## 6. Automated Purple-Team Test Suite Reference

[`scripts/purple-team-suite.py`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/scripts/purple-team-suite.py) exercises 13 structured test scenarios:

| ID | Attack Scenario | Category | CWE | Expected | Target Verification |
| :---: | :--- | :--- | :---: | :---: | :--- |
| **01** | Benign HTTPS Homepage | Baseline | N/A | `200` | Verifies TLS termination & clean reverse proxy pass |
| **02** | Benign REST API Query | Baseline | N/A | `200` | Validates API routing without false positives |
| **03** | Classic SQL Injection | SQLi | CWE-89 | `403` | Libinjection detects boolean tautology (`' OR 1=1--`) |
| **04** | Obfuscated Comment-Split SQLi | SQLi | CWE-89 | `403` | CRS PL2 catches inline comment evasion (`/*!50000UNION*/`) |
| **05** | Reflected XSS | XSS | CWE-79 | `403` | Script tag filter intercepts `<script>alert(1)</script>` |
| **06** | SVG Event-Handler XSS | XSS | CWE-79 | `403` | Catches HTML5 vector `<svg/onload=alert(1)>` |
| **07** | Standard Path Traversal / LFI | Traversal | CWE-22 | `403` | Blocks directory climb `../../../../etc/passwd` |
| **08** | Double-URL Encoded LFI | Traversal | CWE-22 | `403` | CRS multi-decode defeats `%252e%252e%252f` evasion |
| **09** | OS Command Injection (RCE) | RCE | CWE-78 | `403` | Semicolon chaining `;cat /etc/passwd` blocked |
| **10** | Log4Shell JNDI Header Injection | RCE | CWE-502 | `403` | Header inspection catches `${jndi:ldap://...}` |
| **11** | Custom Virtual Patch | Virtual Patch | CWE-548 | `403` | Custom Rule `20002` blocks `/ftp` directory listing |
| **12** | Stateful Login Brute-Force Burst | Rate Limit | CWE-307 | `429` | Rule `20003` throttles burst after 5 rapid login POSTs |
| **13** | Direct-to-Origin Bypass | Anti-Bypass | CWE-602 | `0/403` | Direct origin connection dropped by UFW / Origin-Guard |

---

## 7. Operational Troubleshooting & Runbook

### Q1: The browser displays a TLS certificate warning.
The lab utilizes a custom Root CA generated by `scripts/generate-certs.sh`. To eliminate browser warnings during classroom demos:
- **macOS:** Double click `waf/certs/rootCA.crt` -> Add to Keychain -> Always Trust.
- **Windows:** Double click `waf/certs/rootCA.crt` -> Install Certificate -> Trusted Root Certification Authorities.
- **Linux:** `sudo cp waf/certs/rootCA.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`.
- Alternatively, pass `--insecure` to `purple-team-suite.py` or proceed past the browser warning prompt.

### Q2: How do I protect the Raspberry Pi MicroSD card from write wear?
Edit [`waf/docker-compose.yml`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/docker-compose.yml):
```yaml
# 1. Comment out the physical volume mount:
# - ./logs:/var/log/modsecurity

# 2. Uncomment the tmpfs RAM mount:
tmpfs:
  - /var/log/modsecurity:rw,noexec,nosuid,size=64m
```
Restart the container with `docker compose up -d`. All audit logs will reside in RAM.

### Q3: Legitimate Juice Shop features show 403 Forbidden errors.
OWASP Juice Shop contains intentional vulnerabilities that can trigger strict CRS rules. Ensure you are running at `PARANOIA_LEVEL=2` in `.env` and that [`waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf) is mounted.

### Q4: I am locked out of the Origin Laptop via SSH.
[`backend/harden-firewall.sh`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/backend/harden-firewall.sh) explicitly runs `sudo ufw allow 22/tcp` before enabling the firewall. If your SSH daemon listens on a custom port (e.g. 2222), modify the script or run `sudo ufw allow <port>/tcp` from the local console.

---

## License

Distributed under the MIT License. OWASP Juice Shop and OWASP ModSecurity Core Rule Set are protected under their respective open-source licenses.
