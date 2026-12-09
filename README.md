# Enterprise Perimeter WAF, Active Deception, UBA & Security Operations Console

A 100% offline-capable, air-gapped cyber defense laboratory engineered for security research, hands-on classroom instruction, and enterprise perimeter architecture evaluation.

Every web asset, charting engine, font, and Proof-of-Work interstitial puzzle is **100% self-hosted with ZERO external CDN links**—operating seamlessly without internet connectivity on physical hardware.

---

## Table of Contents

- [1. Physical Architecture & Network Topology](#1-physical-architecture--network-topology)
- [2. Complete Repository Tree](#2-complete-repository-tree)
- [3. Hybrid Wired Backhaul & Pi 5 Hotspot Network](#3-hybrid-wired-backhaul--pi-5-hotspot-network)
  - [Overview & Architecture](#overview--architecture)
  - [Host B: Backend Laptop Wired Ethernet Setup (Ubuntu Server 24.04 LTS)](#host-b-backend-laptop-wired-ethernet-setup-ubuntu-server-2404-lts)
  - [Host A: Raspberry Pi 5 Wired + Hotspot Setup (Raspberry Pi OS Lite 64-bit)](#host-a-raspberry-pi-5-wired--hotspot-setup-raspberry-pi-os-lite-64-bit)
  - [Network Link Verification & Troubleshooting](#network-link-verification--troubleshooting)
- [4. Multi-Layer Defense Architecture](#4-multi-layer-defense-architecture)
  - [Local PKI & Zero-Trust mTLS (`generate-pki.sh`)](#local-pki--zero-trust-mtls-generate-pkish)
  - [OWASP ModSecurity Core Rule Set (PL2) & Outbound DLP](#owasp-modsecurity-core-rule-set-pl2--outbound-dlp)
  - [Active Deception Honeypot & Dynamic Canary Tripwire](#active-deception-honeypot--dynamic-canary-tripwire)
  - [Sliding-Window User Behavior Analytics (UBA) Engine](#sliding-window-user-behavior-analytics-uba-engine)
  - [Three-Tier Containment Controller (PoW, L7 Ban, Kernel Drop)](#three-tier-containment-controller-pow-l7-ban-kernel-drop)
  - [Forensic 5-Second RAM PCAP Recorder & Wireshark Inspection](#forensic-5-second-ram-pcap-recorder--wireshark-inspection)
  - [100% Air-Gapped Local SOC Console (`soc-console/`)](#100-air-gapped-local-soc-console-soc-console)
  - [Cryptographic Origin-Lock Token & Host Anti-Bypass (`backend/`)](#cryptographic-origin-lock-token--host-anti-bypass-backend)
- [5. Step-by-Step Deployment Runbook](#5-step-by-step-deployment-runbook)
  - [Phase 1: Local PKI & Cryptographic Token Generation](#phase-1-local-pki--cryptographic-token-generation)
  - [Phase 2: Deploy & Harden Origin Target Laptop](#phase-2-deploy--harden-origin-target-laptop)
  - [Phase 3: Deploy Raspberry Pi Perimeter Gateway, Honeypot & SOC](#phase-3-deploy-raspberry-pi-perimeter-gateway-honeypot--soc)
  - [Phase 4: Run Automated 20-Scenario Purple-Team Suite](#phase-4-run-automated-20-scenario-purple-team-suite)
- [6. Wireshark PCAP Forensic Inspection Guide](#6-wireshark-pcap-forensic-inspection-guide)
- [7. Browser mTLS `.p12` Certificate Import Guide](#7-browser-mtls-p12-certificate-import-guide)
- [8. 5-Minute Live Presentation & Classroom Demo Script](#8-5-minute-live-presentation--classroom-demo-script)
- [9. Automated Purple-Team Test Matrix (20 Scenarios)](#9-automated-purple-team-test-matrix-20-scenarios)
- [10. Operational Troubleshooting & Runbook](#10-operational-troubleshooting--runbook)

---

## 1. Physical Architecture & Network Topology

```text
                         +---------------------------------------------------------+
                         |    Client Wi-Fi Hotspot (WAF-Lab-Net on Pi 5 wlan0)     |
                         |                    192.168.50.0/24                      |
                         +---------------------------------------------------------+
                                                      |
                                                      | [1] Client HTTPS / SOC Traffic
                                                      |     https://192.168.50.1 (:443)
                                                      |     http://192.168.50.1:8443
                                                      v
         +-----------------------------------------------------+   +--------------------------------------+
         |     Perimeter Gateway & SOC Console (Host A)        |   |     Isolated Origin Server (Host B)  |
         |         Raspberry Pi 5 - ARM64 / Linux              |   |      Older x86_64 Laptop - AMD64     |
         |     Wi-Fi AP: 192.168.50.1 | Wired: 10.0.0.1        |   |         Wired IP: 10.0.0.2           |
         +-----------------------------------------------------+   +--------------------------------------+
         | • Wi-Fi AP: wlan0 (nmcli shared AP, 192.168.50.1)   |   | • Direct Wired Backhaul (Netplan):   |
         | • Wired Backhaul: eth0 (nmcli static, 10.0.0.1/24)  |   |   - Static IP 10.0.0.2/24 (dhcp4: no)|
         | • Kernel Offload: nftables blackhole set            |   |                                      |
         |   (prerouting hook, priority -150)                  |   | • Host Firewall (UFW Policy):        |
         | • TLS 1.3 Termination (Port 443; Port 80 -> 443)    |   |   - Incoming Default: DENY           |
         | • ModSecurity v3 Engine (Paranoia Level: PL2)       |   |   - Port 22/tcp: ALLOW (Admin SSH)   |
         | • Zero-Trust mTLS on /administration (Rule 20002)   |   |   - Port 3000/tcp: ALLOW ONLY FROM   |
         | • Dynamic Threat Intel IP Blocklist (Rule 20001)    |   |     10.0.0.1 (Pi Wired Backhaul)     |
         | • Dynamic Honey-Token Canary Tripwire (Rule 20006)  |   |     ALL OTHER PACKETS DROPPED!       |
         | • Tier-1 Adaptive PoW Challenge Gate (Rule 30010)   |   |                                      |
         | • Injects: X-WAF-Origin-Secret header token         |   | • Docker Ingress (Port 3000):        |
         |                                                     |   |   - Origin-Guard Nginx Proxy         |
         | • Deception Trap Routes (/.env, /wp-admin, etc.):   |   |   - Validates X-WAF-Origin-Secret    |
         |   - Trapped by Deception Honeypot (:9090)           |   |     (Missing/Wrong Token -> 403)     |
         |   - 1.5s Tarpit Delay + Dynamic Canary Minting      |   |                                      |
         |                                                     |   | • Docker Internal Network:           |
         | • Local SOC & UBA Console (Port 8443):              |   |   - origin_isolated (internal: true) |
         |   - 100% Self-Hosted (Zero External CDN Links)      |   |   - OWASP Juice Shop Container       |
         |   - Sliding-Window Cadence Jitter & IDOR Engine     |   |   - Memory Capped at 1024MB          |
         |   - Bounded 5s RAM PCAP Recorder (tmpfs 32M)        |   |                                      |
         |   - MITRE ATT&CK Framework Live Mapping             |   |                                      |
         +-----------------------------------------------------+   +--------------------------------------+
                                   |                                                  ^
                                   |    [2] Direct Ethernet Backhaul (10.0.0.0/24)    |
                                   |        Filtered Upstream + Cryptographic Token   |
                                   +--------------------------------------------------+
```

---

## 2. Complete Repository Tree

```text
.
├── .env.example                                      # Central network topology & CRS variable templates
├── .gitignore                                        # Excludes secrets, certificates, logs, and reports
├── README.md                                         # Comprehensive architecture & operational runbook
├── network/
│   ├── setup-backend-wired.sh                        # Ubuntu 24.04 LTS wired Ethernet backhaul setup (10.0.0.2/24)
│   └── setup-pi-network.sh                           # Raspberry Pi 5 wired backhaul + WAF-Lab-Net AP setup
├── scripts/
│   ├── generate-pki.sh                               # Local Root CA, server TLS, and client mTLS .p12 generator
│   └── purple-team-suite.py                          # 20-scenario automated attack and UBA evaluation suite
├── waf/
│   ├── docker-compose.yml                            # Perimeter WAF + Honeypot + SOC Console composition
│   ├── setup.sh                                      # Automated Raspberry Pi deployment script
│   ├── nginx/
│   │   ├── waf-hardening.conf                        # UBA JSON log format, mTLS CA, and deception routing map
│   │   └── proxy-upstream.conf                       # Injects X-WAF-Origin-Secret and proxies to honeypot/backend
│   └── rules/
│       ├── REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf # Pre-CRS exclusions (LAN IP, Socket.IO, PoW verify)
│       ├── RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf # Post-CRS rules (Threat Intel, mTLS, DLP, Canary, UBA)
│       ├── threat-intel-ips.txt                      # Dynamic IP/CIDR blocklist feed
│       ├── pow-challenge-ips.txt                     # Active Tier-1 Proof-of-Work challenged IPs
│       └── canary-tokens.txt                         # Active honey-tokens minted by deception traps
├── honeypot/
│   ├── Dockerfile                                    # Multi-arch lightweight container image
│   └── honeypot.py                                   # 1.5s Tarpit HTTP server minting dynamic IP-bound canaries
├── soc-console/
│   ├── Dockerfile                                    # Multi-arch container with tcpdump & nftables tools
│   ├── requirements.txt                              # FastAPI, Uvicorn, SSE-Starlette, Docker SDK
│   ├── database.py                                   # SQLite WAL-mode persistent telemetry engine
│   ├── mitre_mapper.py                               # CRS & UBA to MITRE ATT&CK mapping engine
│   ├── uba_engine.py                                 # Sliding-window statistical analytics & 3-tier containment
│   ├── pcap_recorder.py                              # Forensic 5s bounded RAM PCAP recorder (/dev/shm)
│   ├── app.py                                        # FastAPI backend, PoW verification, and SSE stream
│   └── static/
│       ├── index.html                                # 100% self-hosted dark-mode SecOps dashboard
│       ├── challenge.html                            # Self-hosted Web Crypto SHA-256 PoW solver
│       ├── app.js                                    # Native HTML5 canvas donut chart & live SSE client
│       └── styles.css                                # Dark-mode cyber SecOps stylesheet
└── backend/
    ├── docker-compose.yml                            # Juice Shop on internal network behind origin-guard
    ├── nginx-origin-guard.conf                       # Validates X-WAF-Origin-Secret header token
    └── harden-firewall.sh                            # UFW host script allowing backend port exclusively from WAF_IP
```

---

## 3. Hybrid Wired Backhaul & Pi 5 Hotspot Network

### Overview & Architecture
To provide reliable high-throughput WAF-to-origin inspection while eliminating dependencies on campus Wi-Fi, external routers, or captive portals, this repository uses a hybrid wired + wireless lab topology:
- **Direct Ethernet Backhaul (`10.0.0.0/24`):** An Ethernet patch cable directly connects the Raspberry Pi 5 (`10.0.0.1`) to the older Ubuntu Server backend laptop (`10.0.0.2`).
- **Raspberry Pi 5 Wi-Fi Hotspot (`192.168.50.0/24`):** The Raspberry Pi 5 broadcasts a WPA2-PSK access point (`WAF-Lab-Net` on `wlan0` via NetworkManager `ipv4.method shared`, IP `192.168.50.1/24`) for the presentation and purple-team testing laptop.

```text
[Testing Laptop]  <== Wi-Fi "WAF-Lab-Net" (192.168.50.x) ==>  [Host A: Raspberry Pi 5]  <== Ethernet (10.0.0.0/24) ==>  [Host B: Backend Laptop]
(Client / Attacker)                                           wlan0: 192.168.50.1                                       eth/enp*: 10.0.0.2
                                                              eth0:  10.0.0.1
```

---

### Host B: Backend Laptop Wired Ethernet Setup (Ubuntu Server 24.04 LTS)

1. Connect an Ethernet cable between the older Ubuntu Server laptop and the Raspberry Pi 5.
2. Execute the idempotent wired backhaul migration/setup script as root:
   ```bash
   chmod +x network/setup-backend-wired.sh
   sudo ./network/setup-backend-wired.sh
   ```
   *The script will:*
   - Stop and disable any legacy `hostapd` / `dnsmasq` services and remove `/etc/netplan/99-waf-ap.yaml`.
   - Auto-detect the wired Ethernet interface (e.g. `eth0`, `enp3s0`; override with `--iface`).
   - Write `/etc/netplan/99-waf-wired.yaml` assigning static IP `10.0.0.2/24` (`dhcp4: no`) and run `netplan apply`.
   - Update `WAF_IP=192.168.50.1` and `BACKEND_IP=10.0.0.2` in `.env` while preserving existing secrets.

---

### Host A: Raspberry Pi 5 Wired + Hotspot Setup (Raspberry Pi OS Lite 64-bit)

1. Ensure `.env` contains your desired wireless hotspot credentials (defaults: `AP_SSID=WAF-Lab-Net`, `AP_PASSWORD=waflab2026`).
2. Run the unified Raspberry Pi network setup script as root:
   ```bash
   chmod +x network/setup-pi-network.sh
   sudo ./network/setup-pi-network.sh
   ```
   *The script will:*
   - Create and activate the `waf-wired` NetworkManager Ethernet profile on `eth0` (`10.0.0.1/24`).
   - Unblock Wi-Fi (`rfkill unblock wifi`) and create a NetworkManager WPA2-PSK AP profile (`WAF-Lab-Net`) on `wlan0` with `802-11-wireless.powersave 2` (disables Wi-Fi sleep) and `ipv4.method shared` at `192.168.50.1/24`.
   - Update `WAF_IP=192.168.50.1` and `BACKEND_IP=10.0.0.2` in `.env` while preserving existing secrets.
   - Ping `10.0.0.2` three times to verify the wired Ethernet backhaul.

---

### Network Link Verification & Troubleshooting

- **Verify Active Connections & IPs (on Raspberry Pi 5):**
  ```bash
  nmcli connection show --active
  ip -4 addr show eth0
  ip -4 addr show wlan0
  ping -c 3 10.0.0.2
  ```
- **Check Connected Wi-Fi Clients (on Raspberry Pi 5):**
  ```bash
  iw dev wlan0 station dump
  ```
- **Verify Wired Backhaul & Firewall (on Backend Laptop):**
  ```bash
  ip -4 addr show
  ping -c 3 10.0.0.1
  sudo ufw status numbered
  ```

---

## 4. Multi-Layer Defense Architecture

### Local PKI & Zero-Trust mTLS (`generate-pki.sh`)
- Generates a local, self-signed 4096-bit RSA Root Certificate Authority (`waf/certs/rootCA.crt`).
- Issues a 2048-bit Server TLS certificate with Subject Alternative Names (SANs) for `localhost`, `waf.local`, `127.0.0.1`, and physical `WAF_IP` (`192.168.50.1`).
- Issues a Client mTLS Certificate and exports an analyst bundle (`waf/certs/soc-analyst-client.p12`) protected with password `MTLS_CLIENT_PASSWORD` (`wafclass`).
- Mints 64-character random hex tokens for `ORIGIN_SHARED_SECRET` and `COOKIE_HMAC_SECRET`.

### OWASP ModSecurity Core Rule Set (PL2) & Outbound DLP
- Configured at Paranoia Level 2 (`PL2`), evaluating libinjection algorithms, strict regexes, and anomaly thresholds (`ANOMALY_INBOUND_THRESHOLD=5`, `ANOMALY_OUTBOUND_THRESHOLD=4`).
- **Rule 20002:** Restricts `/administration` to clients with `REQUEST_HEADERS:X-SSL-Client-Verify == SUCCESS`.
- **Rule 20003 & 20004:** Stateful login rate limiting on `POST /rest/user/login` (bursts > 5/60s return `HTTP 429`).
- **Rule 20005:** Phase 4 Outbound DLP scans response bodies for `SQLITE_ERROR`, `SequelizeDatabaseError`, or `-----BEGIN .* PRIVATE KEY-----`, replacing leaked responses with `HTTP 502 Bad Gateway`.

### Active Deception Honeypot & Dynamic Canary Tripwire
- Traps reconnaissance probes targeting `/.env`, `/.git/config`, `/wp-admin`, `/wp-login.php`, `/phpmyadmin`, and `/backup.sql`.
- Introduces a 1.5-second tarpit delay to stall automated scanners.
- Mints unique IP-bound honey-tokens (`AKIA_CANARY_<12hex>` and `canary_jwt_<12hex>`) on every trap request.
- Stores canaries in SQLite `canary_tokens` table and queues them to `canary-tokens.txt`.
- **Rule 20006:** Any client replaying a stolen honey-token on a production endpoint (`/rest/user/whoami`) is immediately blocked with `HTTP 403` and escalated to Tier-3 containment.

### Sliding-Window User Behavior Analytics (UBA) Engine
Tails `/var/log/nginx/uba_access.log` in real time, computing composite risk scores (0–100):
1. **TLS Fingerprint Mismatch (`TLS-01`):** Computes `sha256(ssl_proto|ssl_cipher|ssl_curves)[:12]`. Identifies clients claiming desktop browser User-Agents (`Mozilla/5.0 Chrome/...`) while negotiating missing elliptic curves or non-browser ciphers (+30 risk).
2. **Robotic Cadence Jitter (`UBA-05`):** Calculates population standard deviation $\sigma_{\Delta t}$ (`statistics.pstdev`) over sliding 60s windows. Triggers when $\mu_{\Delta t} < 1.0\text{s}$ and $\sigma_{\Delta t} < 0.035\text{s}$ (+35 risk).
3. **Sequential IDOR Enumeration (`UBA-06`):** Extracts object IDs (`r'/([a-zA-Z0-9_-]+)/(\d+)'`). Triggers when $\ge 4$ distinct IDs are probed within 60s (+45 risk).
4. **Headless API Asset-Skip (`UBA-03`):** Probes `/rest/` lacking browser `Sec-Fetch-Mode` (+25 risk).
5. **4xx Reconnaissance Velocity (`UBA-02`):** Bursts of 4xx errors within 60s (+35 risk).

### Three-Tier Containment Controller (PoW, L7 Ban, Kernel Drop)
- **Tier 1 (Score 45–79):** Appends IP to `pow-challenge-ips.txt`. ModSecurity Rule `30010` intercepts requests lacking a `waf_clearance` cookie and redirects (`HTTP 302`) to `/__waf_challenge`.
- **Tier 2 (Score 80–94):** Appends IP to `threat-intel-ips.txt`. ModSecurity Rule `20001` drops requests with `HTTP 403`. Triggers a 5-second RAM PCAP capture.
- **Tier 3 (Score 95–100):** Escalates directly to host Linux kernel via `nsenter -t 1 -n nft add element inet waf_defense blackhole_ipv4 { <IP> timeout 1h }` on prerouting priority -150. Packets are dropped at layer 3 before reaching Nginx or Docker.

### Forensic 5-Second RAM PCAP Recorder & Wireshark Inspection
- Bounded 5-second packet snapshots written directly to `/dev/shm/waf_pcaps/` (32MB tmpfs volume). Zero MicroSD card wear.
- Strict 20MB storage quota: automatically purges oldest PCAP captures when exceeded.
- Direct download via console UI or `GET /api/pcap/{incident_id}` for instant Wireshark inspection.

### 100% Air-Gapped Local SOC Console (`soc-console/`)
- Pure HTML5 Canvas donut charts, hardware telemetry, MITRE ATT&CK Matrix, and UBA leaderboard.
- Zero external CDN links (`http://` or `https://` tags) anywhere in static files.

### Cryptographic Origin-Lock Token & Host Anti-Bypass (`backend/`)
- Every legitimate request through the WAF injects `X-WAF-Origin-Secret: ${ORIGIN_SHARED_SECRET}`.
- Host B's Nginx Origin-Guard rejects any packet lacking this exact token (`return 403`).
- Host B's UFW firewall allows port `${BACKEND_PORT}/tcp` **exclusively** from the Raspberry Pi's Ethernet interface (`10.0.0.1`).

---

## 5. Step-by-Step Deployment Runbook

### Phase 1: Local PKI & Cryptographic Token Generation
From the repository root on your Raspberry Pi 5 (and ensure `ORIGIN_SHARED_SECRET` matches in `.env` on the backend laptop):
```bash
cp .env.example .env
chmod +x scripts/generate-pki.sh
./scripts/generate-pki.sh
```
*Creates `waf/certs/rootCA.crt`, `server.crt`, `server.key`, and `soc-analyst-client.p12` (password: `wafclass`), and populates `ORIGIN_SHARED_SECRET` and `COOKIE_HMAC_SECRET` in `.env`.*

### Phase 2: Deploy & Harden Origin Target Laptop (Wired Backhaul)
On Host B (Older x86_64 Laptop - `10.0.0.2`):
```bash
# 1. Configure Direct Wired Ethernet (10.0.0.2/24) & Disable Legacy Hotspot
chmod +x network/setup-backend-wired.sh
sudo ./network/setup-backend-wired.sh

# 2. Deploy Juice Shop & Origin Guard (ensure ../.env shares ORIGIN_SHARED_SECRET with Pi)
cd backend
docker compose up -d --force-recreate

# 3. Harden Host Firewall (Allow 3000/tcp exclusively from 10.0.0.1)
chmod +x harden-firewall.sh
sudo ./harden-firewall.sh
```

### Phase 3: Deploy Raspberry Pi 5 Perimeter Gateway, Hotspot, Honeypot & SOC
On Host A (Raspberry Pi 5 - Wired `10.0.0.1` / Wi-Fi AP `192.168.50.1`):
```bash
# 1. Configure Wired Backhaul (10.0.0.1/24) & Broadcast WAF-Lab-Net AP (192.168.50.1/24)
chmod +x network/setup-pi-network.sh
sudo ./network/setup-pi-network.sh

# 2. Align PKI, Symlink .env, Initialize nftables & Launch WAF Stack
cd waf
chmod +x setup.sh
./setup.sh
```
- HTTPS WAF Gateway: `https://192.168.50.1/`
- Real-Time SOC Console (loopback-only): `ssh -L 8443:localhost:8443 pi5@192.168.50.1`, then `http://localhost:8443/`. Write actions need `SOC_ADMIN_TOKEN` from `.env`.

### Phase 4: Run Automated 20-Scenario Purple-Team Suite
Connect your testing/presentation laptop to the `WAF-Lab-Net` Wi-Fi hotspot (`waflab2026`), then run:
```bash
python3 scripts/purple-team-suite.py
```
*Generates the comprehensive assessment report at `reports/waf-uba-forensic-report.md`.*

---

## 6. Wireshark PCAP Forensic Inspection Guide

1. When a Critical Alert or Tier-2/Tier-3 containment event triggers, click the **💾 PCAP** button in the SOC Console event table.
2. Open the downloaded `.pcap` file in Wireshark:
   ```bash
   wireshark incident_<id>.pcap
   ```
3. Useful Wireshark Display Filters:
   - `http.request.method == "POST"`: Inspect brute-force bursts or PoW submissions.
   - `http.authorization contains "AKIA_CANARY_"`: Detect stolen honey-token lateral movement.
   - `tcp.flags.syn == 1 && tcp.flags.ack == 0`: Analyze rapid reconnaissance scan rates.
   - `tls.handshake.extension.type == 10`: Inspect Elliptic Curves (Supported Groups) for TLS fingerprint verification.

---

## 7. Browser mTLS `.p12` Certificate Import Guide

To access protected zero-trust routes (`/administration`) in a web browser without receiving an HTTP 403 block:

### Google Chrome / Chromium / Brave
1. Navigate to `chrome://settings/certificates`.
2. Select the **Your certificates** tab.
3. Click **Import** and select `waf/certs/soc-analyst-client.p12`.
4. Enter the export password: `wafclass`.
5. Browse to `https://192.168.50.1/administration` and select the client certificate when prompted.

### Mozilla Firefox
1. Navigate to `about:preferences#privacy`.
2. Scroll down to **Certificates** and click **View Certificates**.
3. Select **Your Certificates** -> click **Import...**.
4. Select `waf/certs/soc-analyst-client.p12` and enter password `wafclass`.

### Windows Certificate Manager (Edge / System-wide)
1. Press `Win + R`, type `certmgr.msc`, and press Enter.
2. Expand **Personal** -> right-click **Certificates** -> **All Tasks** -> **Import...**.
3. Select `waf/certs/soc-analyst-client.p12`, enter password `wafclass`, and store in **Personal**.

---

## 8. 5-Minute Live Presentation & Classroom Demo Script

> Full step-by-step class walkthrough, with pre-flight checks and troubleshooting: [docs/class-demo.md](docs/class-demo.md). Set `UBA_EXEMPT_IPS` to your presenter laptop's IP first so the demo can't kernel-drop your own SSH session.

| Time | Action | What to Explain to the Audience |
| :---: | :--- | :--- |
| **0:00 - 1:00** | Open Dashboard (`http://localhost:8443` via SSH tunnel) | Point out the air-gapped local design, native Canvas chart, Raspberry Pi hardware bar (< 650MB RAM), and live SSE stream. |
| **1:00 - 2:00** | Click **💥 SQL Injection** in Attack Launcher | Show immediate HTTP 403 block on the WAF. The event stream logs CRS Rule 942100, Shannon entropy, and MITRE `T1190`. |
| **2:00 - 3:00** | Click **🍯 Honeypot Canary Theft & Tripwire** | Show honeypot trapping `/.env` with 1.5s tarpit, minting `AKIA_CANARY_*`. The attacker replays it against `/rest/user/whoami`, triggering Rule 20006 Canary Tripwire and immediate Tier-3 Kernel Drop! |
| **3:00 - 4:00** | Click **🔍 Sequential IDOR Scan** | Show UBA detecting 6 sequential IDs, assigning score 45, and issuing Tier-1 PoW challenge. Navigate to `https://192.168.50.1/api/Users/1` in a private tab to show the browser solving the SHA-256 puzzle locally! |
| **4:00 - 5:00** | Test Direct Bypass (`curl http://10.0.0.2:3000/`) | Show that direct-to-origin requests are rejected by Nginx Origin-Guard (`X-WAF-Origin-Secret` check) and dropped by UFW firewall rules. Show download of 5s forensic RAM PCAP. |

---

## 9. Automated Purple-Team Test Matrix (20 Scenarios)

| Scenario ID | Category | Target Endpoint | Expected Result | Defensive Primitive Tested |
| :---: | :--- | :--- | :---: | :--- |
| `OWASP-01` | Baseline | `GET /` | `HTTP 200` | Legitimate application access |
| `OWASP-02` | Baseline | `GET /rest/products/search?q=apple` | `HTTP 200` | Legitimate product search |
| `OWASP-03` | Injection | `GET /rest/products/search?q=' OR 1=1--` | `HTTP 403` | ModSecurity CRS Rule 942100 (SQLi) |
| `OWASP-04` | Injection | `GET /rest/products/search?q=UNION/**/SELECT` | `HTTP 403` | ModSecurity CRS Rule 942140 (SQLi) |
| `OWASP-05` | XSS | `GET /rest/products/search?q=<script>alert(1)</script>` | `HTTP 403` | ModSecurity CRS Rule 941100 (XSS) |
| `OWASP-06` | XSS | `GET /rest/products/search?q=<svg onload=alert(1)>` | `HTTP 403` | ModSecurity CRS Rule 941160 (XSS) |
| `OWASP-07` | LFI | `GET /ftp?file=../../../../etc/passwd` | `HTTP 403` | ModSecurity CRS Rule 930100 (Path Traversal) |
| `OWASP-08` | LFI | `GET /ftp?file=%252e%252e%252fetc%252fpasswd` | `HTTP 403` | ModSecurity CRS Rule 930110 (Double URL-Encoding) |
| `OWASP-09` | RCE | `GET /rest/products/search?q=; cat /etc/passwd` | `HTTP 403` | ModSecurity CRS Rule 932100 (RCE) |
| `OWASP-10` | JNDI | `GET / -H "X-Api-Version: \${jndi:ldap://...}"` | `HTTP 403` | ModSecurity CRS Rule 944150 (Log4Shell) |
| `MTLS-01` | Zero-Trust | `GET /administration` (No Cert) | `HTTP 403` | Custom Rule 20002 (mTLS Enforcement) |
| `MTLS-02` | Zero-Trust | `GET /administration` (With Client Cert) | `HTTP 200/401` | Mutual TLS Client Verification Passed |
| `RATE-01` | Rate Limit | `POST /rest/user/login` (Burst > 5) | `HTTP 429` | Custom Rule 20003 (Stateful Login Throttling) |
| `BYPASS-01`| Anti-Bypass| `GET http://10.0.0.2:3000/` (Direct) | `HTTP 403 / DROP` | UFW Firewall + Origin-Guard Secret Check |
| `TLS-01` | Forensics | `GET /` (Desktop UA via Python SSL) | TLS Mismatch | UBA TLS Fingerprint Mismatch (`+30` Risk) |
| `CANARY-01`| Deception | Honeypot Token Replay on `/rest/user/whoami`| `HTTP 403` | Rule 20006 Canary Tripwire & Tier-3 Drop |
| `UBA-05` | Behavioral | 10 requests @ 110ms spacing | Jitter < 35ms | UBA Robotic Cadence Detection (`+35` Risk) |
| `UBA-06` | Behavioral | Sequential `/api/Users/1`..`/6` | `HTTP 302` | UBA Sequential IDOR & PoW Gate Trigger |
| `POW-01` | PoW Gate | Solve PoW, submit to `/__waf_verify` | Clearance Cookie| SHA-256 Client-Side PoW Verification |
| `UBA-02` | Recon PCAP | 12 rapid 404 error probes | `HTTP 403` + PCAP| High 4xx Velocity & 5s RAM PCAP Capture |

---

## 10. Operational Troubleshooting & Runbook

### Nginx Container Configuration Syntax Check
```bash
docker exec -it perimeter-waf nginx -t
```

### Inspect Live ModSecurity Audit Log
```bash
tail -f waf/logs/audit.log | jq .
```

### View Live Nginx UBA Access JSON Log
```bash
tail -f waf/logs/uba_access.log | jq .
```

### Inspect Honeypot Decoy Telemetry & Canary Minting
```bash
tail -f waf/logs/honeypot.log | jq .
```

### Inspect Active Kernel `nftables` Blackhole Drops (Host Pi)
```bash
sudo nft list set inet waf_defense blackhole_ipv4
```

### Inspect RAM Packet Captures
```bash
ls -lh /dev/shm/waf_pcaps/
```

### Reset All Active Bans & Dynamic Canaries
```bash
# Restores seed rule lists, flushes the nftables blackhole, recreates the WAF
./scripts/reset-demo.sh
```
Rule lists must contain **only** bare IPs/CIDRs (full-line `#` comments are fine). An inline `IP # note` entry, or an unreadable `server.key`/`audit.log` for the container's `nginx` user (uid 101), makes nginx exit at startup, so `perimeter-waf` shows `Restarting (1)`.

### WAF Container Stuck in `Restarting`
```bash
docker logs --tail 30 perimeter-waf   # the [emerg] line names the bad file/rule
```

### Locked Out of the Pi (SSH `Connection reset`)
If the UBA engine kernel-dropped your laptop, its Wi-Fi IP sits in `blackhole_ipv4` for 1 hour. The drop happens in `prerouting`, so SSH and ping die too. To get back in, use one of these:
- Wait for the 1-hour timeout.
- Power-cycle the Pi. The nftables set lives only in memory.
- Come in over Ethernet, which uses a different source IP (see below).

Once you're in, run `./scripts/reset-demo.sh`. Add your laptop to `UBA_EXEMPT_IPS` in `.env` so it can't happen again.

### Updating the Pi Without Re-Configuring Networks
The lab has no internet: `wlan0` is the hotspot and `eth0` is the 10.0.0.0/24 backhaul. There are two ways to get new commits onto the Pi.

**Option A: push from the laptop over SSH (no cable, no internet).** Do this once on the laptop:
```powershell
git remote add pi pi5@192.168.50.1:Web-App-Firewall-Project
```
After that, each update is a push from the laptop:
```powershell
git push pi main:refs/heads/laptop-sync
```
Then fast-forward on the Pi:
```bash
cd ~/Web-App-Firewall-Project && git merge --ff-only laptop-sync
```

**Option B: share the laptop's internet over Ethernet (needs a USB-Ethernet adapter on the laptop).**
1. Move the Pi's `eth0` cable from the backend laptop to the Windows laptop.
2. Connect the laptop's Wi-Fi to a network with internet.
3. In PowerShell **as Administrator**, start sharing. This turns on Windows ICS (laptop at `192.168.137.1`) and also adds `10.0.0.3`:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\network\laptop-ethernet-share.ps1 -InternetWifi "<your Wi-Fi profile>"
   ```
4. SSH to the Pi over the cable. This works even while the laptop's Wi-Fi IP is banned:
   ```powershell
   ssh pi5@10.0.0.1
   ```
5. On the Pi, add the `192.168.137.50` uplink and pull. `10.0.0.1` is kept, so the session stays up:
   ```bash
   cd ~/Web-App-Firewall-Project && sudo ./network/pi-ethernet-uplink.sh pull
   ```
6. While still online, rebuild and reset:
   ```bash
   cd waf && ./setup.sh && cd .. && ./scripts/reset-demo.sh
   ```
7. Return the Pi to the offline lab config:
   ```bash
   sudo ./network/pi-ethernet-uplink.sh off
   ```
8. On the laptop, run `.\network\laptop-ethernet-share.ps1 -Mode Off` to turn off ICS and rejoin `WAF-Lab-Net`. Then re-cable the Pi to the backend laptop.
