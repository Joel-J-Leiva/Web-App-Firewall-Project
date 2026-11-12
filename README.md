# Multi-Layered Perimeter WAF, Active Deception & User Behavior Analytics (UBA) Lab

A 100% offline-capable, air-gapped cyber defense laboratory engineered for security research, hands-on classroom instruction, and enterprise perimeter architecture evaluation.

Every web asset, charting engine, and stylesheet is **100% self-hosted with ZERO external CDN links**—operating without internet connectivity on physical hardware.

---

## Table of Contents

- [1. Physical Architecture & Network Topology](#1-physical-architecture--network-topology)
- [2. Complete Repository Tree](#2-complete-repository-tree)
- [3. Multi-Layer Defense Primitives](#3-multi-layer-defense-primitives)
  - [Local PKI & Zero-Trust mTLS (`generate-pki.sh`)](#local-pki--zero-trust-mtls-generate-pkish)
  - [OWASP ModSecurity Core Rule Set (PL2)](#owasp-modsecurity-core-rule-set-pl2)
  - [Active Deception Honeypot & Tarpit (`honeypot/`)](#active-deception-honeypot--tarpit-honeypot)
  - [Sliding-Window Behavioral Analytics (`uba_engine.py`)](#sliding-window-behavioral-analytics-uba_enginepy)
  - [100% Air-Gapped Local SOC Console (`soc-console/`)](#100-air-gapped-local-soc-console-soc-console)
  - [Origin-Lock Token & Host-Level Anti-Bypass (`backend/`)](#origin-lock-token--host-level-anti-bypass-backend)
- [4. Step-by-Step Deployment Runbook](#4-step-by-step-deployment-runbook)
  - [Phase 1: Local PKI & mTLS Provisioning](#phase-1-local-pki--mtls-provisioning)
  - [Phase 2: Deploy & Harden Origin Target Laptop](#phase-2-deploy--harden-origin-target-laptop)
  - [Phase 3: Deploy Raspberry Pi Perimeter WAF, Honeypot & SOC](#phase-3-deploy-raspberry-pi-perimeter-waf-honeypot--soc)
  - [Phase 4: Run Purple-Team & UBA Validation Suite](#phase-4-run-purple-team--uba-validation-suite)
- [5. Live Presentation & Classroom Demo Script](#5-live-presentation--classroom-demo-script)
- [6. Automated Purple-Team Test Matrix (17 Scenarios)](#6-automated-purple-team-test-matrix-17-scenarios)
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
         |     Perimeter Gateway & SOC Console (Host A)        |   |     Isolated Origin Server (Host B)  |
         |           Raspberry Pi - ARM64 / Linux              |   |      Older x86_64 Laptop - AMD64     |
         |                 IP: 192.168.1.10                    |   |           IP: 192.168.1.20           |
         +-----------------------------------------------------+   +--------------------------------------+
         | • TLS 1.3 Termination (Port 443; Port 80 -> 443)    |   | • Host Firewall (UFW Policy):        |
         | • ModSecurity v3 Engine (Paranoia Level: PL2)       |   |   - Incoming Default: DENY           |
         | • Zero-Trust mTLS on /administration (Rule 20002)   |   |   - Port 22/tcp: ALLOW (Admin SSH)   |
         | • Dynamic Threat Intel IP Blocklist (Rule 20001)    |   |   - Port 3000/tcp: ALLOW ONLY FROM   |
         | • Stateful Login Rate Limit (Rule 20003 -> 429)     |   |     192.168.1.10 (WAF IP)            |
         | • UBA Edge Rules (Headless, 4xx recon, IP Drift)    |   |     ALL OTHER PACKETS DROPPED!       |
         | • Injects: X-WAF-Origin-Secret header token         |   |                                      |
         |                                                     |   | • Docker Ingress (Port 3000):        |
         | • Deception Trap Routes (/.env, /wp-admin, etc.):   |   |   - Origin-Guard Nginx Proxy         |
         |   - Trapped by Deception Honeypot (:9090)           |   |   - Validates X-WAF-Origin-Secret    |
         |   - 1.5s Tarpit Delay + Decoy Credentials           |   |     (Missing/Wrong Token -> 403)     |
         |                                                     |   |                                      |
         | • Local SOC & UBA Console (Port 8443):              |   | • Docker Internal Network:           |
         |   - 100% Self-Hosted (Zero External CDN Links)      |   |   - origin_isolated (internal: true) |
         |   - Sliding-Window Cadence Jitter & IDOR Engine     |   |   - OWASP Juice Shop Container       |
         |   - Native HTML5 Canvas Visualizations              |   |   - Memory Capped at 1024MB          |
         |   - Real-Time Server-Sent Events (SSE) Stream       |   |   - NODE_ENV=unsafe                  |
         |   - One-Click IP Banning & Zero-Downtime Reload     |   |                                      |
         +-----------------------------------------------------+   +--------------------------------------+
                                           |                                  ^
                                           | [2] Filtered Upstream Traffic    |
                                           |     with Cryptographic Token     |
                                           +----------------------------------+
```

---

## 2. Complete Repository Tree

```text
.
├── .env.example                                      # Central network topology & CRS variable templates
├── .gitignore                                        # Excludes secrets, certificates, logs, and reports
├── README.md                                         # Comprehensive architecture & operational runbook
├── scripts/
│   ├── generate-pki.sh                               # Local Root CA, server TLS, and client mTLS .p12 generator
│   └── purple-team-suite.py                          # 17-scenario automated attack and UBA evaluation suite
├── waf/
│   ├── docker-compose.yml                            # Perimeter WAF + Honeypot + SOC Console composition
│   ├── setup.sh                                      # Automated Raspberry Pi deployment script
│   ├── nginx/
│   │   ├── waf-hardening.conf                        # UBA JSON log format, mTLS CA, and deception routing map
│   │   └── proxy-upstream.conf                       # Injects X-WAF-Origin-Secret and proxies to honeypot/backend
│   └── rules/
│       ├── REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf # Pre-CRS exclusions (LAN IP & Socket.IO)
│       ├── RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf # Post-CRS rules (Threat Intel, mTLS, Rate Limit, UBA)
│       └── threat-intel-ips.txt                      # Dynamic IP/CIDR blocklist feed
├── honeypot/
│   ├── Dockerfile                                    # Multi-arch lightweight container image
│   └── honeypot.py                                   # 1.5s Tarpit HTTP server serving realistic decoy secrets
├── soc-console/
│   ├── Dockerfile                                    # Multi-arch container definition
│   ├── requirements.txt                              # FastAPI, Uvicorn, SSE-Starlette, Docker SDK
│   ├── uba_engine.py                                 # Sliding-window statistical cadence & IDOR UBA engine
│   ├── app.py                                        # Telemetry backend, Shannon entropy & ban controller
│   └── static/
│       ├── index.html                                # 100% self-hosted dark-mode SOC & UBA interface
│       ├── app.js                                    # Pure vanilla JS with native HTML5 canvas charts
│       └── styles.css                                # Pure self-contained CSS (Zero external CDN links)
└── backend/
    ├── docker-compose.yml                            # Origin-Guard + isolated internal Juice Shop target
    ├── nginx-origin-guard.conf                       # Token-checking reverse proxy configuration
    └── harden-firewall.sh                            # UFW host-level firewall hardening script
```

---

## 3. Multi-Layer Defense Primitives

### Local PKI & Zero-Trust mTLS (`generate-pki.sh`)
External communication terminates TLS 1.3 on port 443. [`scripts/generate-pki.sh`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/scripts/generate-pki.sh) establishes a self-contained Public Key Infrastructure:
1. **Root CA (`rootCA.crt`):** 4096-bit self-signed certificate authority.
2. **Server TLS Certificate (`server.crt`):** Signed with Subject Alternative Names (`DNS:localhost`, `DNS:waf.local`, `IP:127.0.0.1`, `IP:${WAF_IP}`).
3. **Analyst Client Certificate (`soc-analyst-client.p12`):** PKCS#12 bundle protected by `${MTLS_CLIENT_PASSWORD}` (`wafclass`) for importing into web browsers or executing client-authenticated commands (`curl --cert`).

### OWASP ModSecurity Core Rule Set (PL2)
ModSecurity evaluates incoming traffic in **Collaborative Anomaly Scoring Mode** at **Paranoia Level 2 (PL2)**:
- Baseline signatures detect SQL injection, XSS, and LFI.
- PL2 activates advanced heuristics: inline SQL comment-splitting (`/*!50000UNION*/`), double-URL decoding evasion (`%252e%252e%252f`), and strict character constraints.
- Inbound threshold is set to **5 points** (`ANOMALY_INBOUND_THRESHOLD=5`), triggering an immediate **HTTP 403 Forbidden** before malicious requests reach upstream origin servers.

### Active Deception Honeypot & Tarpit (`honeypot/`)
Reconnaissance probes targeting typical credential and framework paths (`/.env`, `/.git`, `/wp-admin`, `/wp-login.php`, `/phpmyadmin`, `/backup.sql`) are intercepted by Nginx and proxied to `deception-honeypot:9090`:
- **1.5-Second Tarpit Delay:** Drastically degrades automated vulnerability scanners without impacting legitimate users.
- **Realistic Decoy Credentials:** Serves authentic-looking database passwords, AWS keys, and SQL dumps.
- **Structured Telemetry:** Emits events to `/app/logs/honeypot.log` alerting the SOC Console in real time.

### Sliding-Window Behavioral Analytics (`uba_engine.py`)
Tailing the raw Nginx JSON access log (`/var/log/nginx/uba_access.log`), the zero-dependency Python UBA engine calculates statistical deviations per IP and per decoded JWT `sub` user claim:
1. **Robotic Cadence & Low Timing Jitter (`UBA-05`):** Over requests within a 60-second window, computes inter-arrival intervals $\Delta t$. If mean cadence $\mu_{\Delta t} < 1.0\text{s}$ and standard deviation $\sigma_{\Delta t} < 0.035\text{s}$ (less than 35ms jitter), flags the entity with `+35` risk points and tag `Robotic Cadence`.
2. **Sequential IDOR Enumeration (`UBA-06`):** Extracts resource objects matching `r'/([a-zA-Z0-9_-]+)/(\d+)'`. If $\ge 4$ distinct IDs are probed across an endpoint within 60s, flags with `+45` risk points and tag `Sequential IDOR`.
3. **Headless API Direct Access (`UBA-03`):** Detects entities requesting `/rest/` endpoints without modern `Sec-Fetch-Mode` headers while skipping static asset fetches (`.js`, `.css`), adding `+25` risk points.
4. **4xx Reconnaissance Velocity (`UBA-02`):** Accumulates rapid 401/403/404 errors; exceeding 6 errors adds `+35` risk points.
5. **Session Token IP Drift (`UBA-01`):** ModSecurity Rule `30007` binds Bearer tokens to initial client IPs, immediately blocking requests if the token is reused from a different IP on the LAN.
6. **Automated Containment:** Entities crossing `UBA_AUTO_BAN_THRESHOLD` (default 80) trigger automated IP banning and Nginx zero-downtime reloading.

### 100% Air-Gapped Local SOC Console (`soc-console/`)
- **Zero External CDNs:** No Google Fonts, Tailwind CDN, or Chart.js CDN. Fully operational without WAN access.
- **Hardware Telemetry Bar:** Monitors Raspberry Pi CPU load, RAM allocation (<600MB budget), and SoC temperature in °C.
- **Native HTML5 Canvas Charts:** Custom JavaScript rendering donut charts and activity graphs directly via 2D canvas context.
- **Interactive Demo Launcher:** On-screen buttons to fire live SQLi, XSS, Honeypot, Cadence Burst, and IDOR attacks during demonstrations.
- **Shannon Entropy Scoring:** Measures query randomness in bits:
  $$H(X) = -\sum_{i=1}^n P(x_i) \log_2 P(x_i)$$

### Origin-Lock Token & Host-Level Anti-Bypass (`backend/`)
Adversaries attempting to bypass the perimeter by targeting the backend laptop directly (`http://192.168.1.20:3000`) are defeated by dual-layer protection:
- **Layer 1 (UFW Host Firewall):** Drops all packets to port 3000 unless originating strictly from `${WAF_IP}` (`192.168.1.10`).
- **Layer 2 (Origin-Guard Token):** Nginx validates `X-WAF-Origin-Secret`. Direct requests lacking this token are rejected with HTTP 403. Juice Shop is isolated on an `internal: true` Docker network with zero host port mappings.

---

## 4. Step-by-Step Deployment Runbook

### Prerequisites

| Host | Hardware | OS | Required Packages |
| :--- | :--- | :--- | :--- |
| **Host A (Perimeter)** | Raspberry Pi 3B+/4/5 | Raspberry Pi OS 64-bit / Ubuntu | Docker, Compose, OpenSSL |
| **Host B (Origin)** | Older PC / Laptop | Ubuntu / Debian / Mint | Docker, Compose, UFW |
| **Workstation** | Laptop / PC | Linux, macOS, or Windows | Python 3.9+, cURL |

---

### Phase 1: Local PKI & mTLS Provisioning

Execute on your control workstation or the Raspberry Pi:

```bash
# 1. Clone repository
git clone https://github.com/your-username/waf-soc-lab.git ~/waf-soc-lab
cd ~/waf-soc-lab

# 2. Initialize environment configuration
cp .env.example .env

# 3. Generate Root CA, Server TLS Cert, Client mTLS .p12, and 64-char Origin Secret
chmod +x scripts/generate-pki.sh
./scripts/generate-pki.sh
```

---

### Phase 2: Deploy & Harden Origin Target Laptop

Log into the **Origin Laptop** (`192.168.1.20`):

```bash
cd ~/waf-soc-lab

# 1. Launch Origin-Guard and internal Juice Shop containers
cd backend
docker compose up -d

# 2. Verify Origin-Guard is rejecting unauthenticated requests
curl -I http://localhost:3000
# Expected: HTTP 403 Forbidden (Origin token missing!)

# 3. Apply host firewall rules (requires sudo)
chmod +x harden-firewall.sh
sudo ./harden-firewall.sh
```

---

### Phase 3: Deploy Raspberry Pi Perimeter WAF, Honeypot & SOC

Log into the **Raspberry Pi** (`192.168.1.10`):

```bash
cd ~/waf-soc-lab/waf

# 1. Run automated setup script
chmod +x setup.sh
./setup.sh
```

Upon completion, verify services:
- **Perimeter WAF Gateway:** `https://192.168.1.10:443`
- **Local SOC & UBA Console:** `http://192.168.1.10:8443`

---

### Phase 4: Run Purple-Team & UBA Validation Suite

From your testing workstation:

```bash
# Execute the 17-scenario automated test suite
python3 scripts/purple-team-suite.py

# Review the generated assessment report
cat reports/waf-uba-evaluation.md
```

---

## 5. Live Presentation & Classroom Demo Script

### Step 1: Open Local SOC Console (100% Offline)
1. Open a browser to `http://192.168.1.10:8443`.
2. Point out:
   - Zero external requests in browser DevTools Network tab.
   - Hardware telemetry bar showing Raspberry Pi CPU, RAM %, and SoC temperature.
   - Initial KPI cards (WAF Blocks: 0, Honeypot Triggers: 0, UBA Anomalies: 0).

### Step 2: Fire Automated Web Attacks & Honeypot Traps
Click the interactive buttons in the **Interactive Attack & UBA Launcher** card:
1. Click **SQL Injection (CWE-89)**:
   - Observe live table row appear via SSE: `WAF BLOCK` (HTTP 403, Shannon Entropy > 3.8).
   - Click the row to open the inspection drawer showing CRS `Rule 942100` and matched `' OR 1=1--`.
2. Click **Honeypot Decoy (/.env)**:
   - Observe a pink `HONEYPOT` alert appear.
   - Show that the attacker received realistic fake database credentials with a 1.5s tarpit penalty.

### Step 3: Demonstrate UBA-05 Robotic Cadence & UBA-06 Sequential IDOR
1. Click **Robotic Cadence Burst (UBA-05)**:
   - Notice the **Entity Risk Leaderboard** populate.
   - Timing Jitter updates to `< 35 ms` (standard deviation).
   - Entity risk meter jumps to `+35` with tag `Robotic Cadence`.
2. Click **Sequential IDOR Scan (UBA-06)**:
   - Probes `/api/Users/1` through `/api/Users/6`.
   - Distinct IDOR counter jumps to `6`.
   - Composite risk score crosses the threshold (`>= 80`), triggering **automated IP containment**.
   - Show the green toast: *Auto-Banned by UBA Engine*.

### Step 4: Demonstrate UBA-01 Session Token IP Drift
1. Log into Juice Shop via the WAF (`https://192.168.1.10/`) and copy the JWT Bearer token from local storage.
2. From a second laptop or mobile phone on the LAN, replay the request using cURL:
   ```bash
   curl -k -H "Authorization: Bearer <TOKEN>" https://192.168.1.10/rest/user/whoami
   ```
3. ModSecurity Rule `30007` intercepts the request:
   - Returns **HTTP 403 Forbidden**.
   - Logs `UBA Violation: Session Token IP Drift Detected (Potential Token Hijacking)`.

### Step 5: Test Zero-Trust mTLS on `/administration`
1. Attempt to navigate to `https://192.168.1.10/administration` in a standard browser.
   - Result: **HTTP 403 Forbidden** (ModSecurity Rule `20002` intercepts missing client cert).
2. Import `waf/certs/soc-analyst-client.p12` into your browser (Password: `wafclass`):
   - **Firefox:** Settings -> Privacy & Security -> Certificates -> View Certificates -> Your Certificates -> Import.
   - **Chrome / Edge:** Settings -> Privacy and security -> Security -> Manage device certificates -> Import.
3. Refresh `https://192.168.1.10/administration`. Select the imported certificate.
   - Result: Connection succeeds past the perimeter WAF gate.

### Step 6: Verify Direct-to-Origin Bypass Defeat
Attempt to query the origin laptop directly:
```bash
curl -m 3 http://192.168.1.20:3000/
# Result: Connection timed out (Packets dropped by UFW!)
```

---

## 6. Automated Purple-Team Test Matrix (17 Scenarios)

| ID | Attack Scenario | Category | Expected Response | Target Verification |
| :---: | :--- | :---: | :---: | :--- |
| **01** | Benign HTTPS Homepage | Baseline | `200` | Verifies TLS termination & reverse proxy routing |
| **02** | Benign REST API Query | Baseline | `200` | Validates API traffic without false positives |
| **03** | Classic SQL Injection | SQLi | `403` | Libinjection detects boolean tautology (`' OR 1=1--`) |
| **04** | Obfuscated Comment SQLi | SQLi | `403` | CRS PL2 catches inline comment evasion (`/*!50000UNION*/`) |
| **05** | Reflected XSS | XSS | `403` | Script tag filter catches `<script>alert(1)</script>` |
| **06** | SVG Event-Handler XSS | XSS | `403` | Catches HTML5 vector `<svg/onload=alert(1)>` |
| **07** | Standard Path Traversal | LFI | `403` | Blocks directory climb `../../../../etc/passwd` |
| **08** | Double-URL Encoded LFI | LFI | `403` | Defeats multi-layer `%252e%252e%252f` evasion |
| **09** | OS Command Injection | RCE | `403` | Semicolon chaining `;cat /etc/passwd` blocked |
| **10** | Log4Shell JNDI Header | RCE | `403` | Catches header lookup string `${jndi:ldap://...}` |
| **11** | mTLS Admin Access WITHOUT Cert | mTLS | `403` | Custom Rule `20002` denies missing certificate |
| **12** | mTLS Admin Access WITH Cert | mTLS | `200/401` | Valid certificate authenticates through gateway |
| **13** | Honeypot Deception Trap | Honeypot | `200 (Fake)` | Tarpit returns fake credentials & alerts console |
| **14** | Stateful Login Brute-Force | Rate Limit | `429` | Rule `20003` throttles burst after 5 attempts |
| **15** | Direct-to-Origin Bypass | Anti-Bypass | `0 / 403` | Direct origin connection dropped by UFW / Guard |
| **16** | UBA-05 Robotic Cadence Burst | UBA Engine | `Low Jitter` | Uniform 120ms intervals flagged ($\sigma < 35\text{ms}$) |
| **17** | UBA-06 Sequential IDOR Scan | UBA Engine | `IDOR Anomaly`| Probing 6 numeric user IDs triggers containment |

---

## 7. Operational Troubleshooting & Runbook

### Q1: Can this run in a completely disconnected air-gapped room?
**Yes.** Once container images are built or pulled, every stylesheet, script, and canvas chart operates locally with zero internet requests.

### Q2: How do I protect the Raspberry Pi MicroSD card from write fatigue?
ModSecurity audit logs and Honeypot logs can be placed on a RAM disk by editing [`waf/docker-compose.yml`](file:///c:/Users/joell/OneDrive/Documents/Projects/Comp%20Sec/waf/docker-compose.yml):
```yaml
# Replace physical volume with tmpfs:
tmpfs:
  - /var/log/modsecurity:rw,noexec,nosuid,size=64m
```

### Q3: How do I reset all UBA scores and banned IPs?
In the local SOC Console, click **"Unban"** next to any entity, or execute:
```bash
> waf/rules/threat-intel-ips.txt
docker exec perimeter-waf nginx -s reload
```

---

## License

Distributed under the MIT License. OWASP Juice Shop and OWASP ModSecurity Core Rule Set are protected under their respective open-source licenses.
