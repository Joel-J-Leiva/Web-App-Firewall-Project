#!/usr/bin/env bash
# ==============================================================================
# One-time Pi fix (run with sudo, offline-safe):
#   1. Real client IPs: this Pi has no iptables, so Docker relays published
#      ports through docker-proxy and nginx sees every client as 172.18.0.1
#      (one shared IP -> exemptions never match, one ban blocks everyone).
#      Switch Docker to its nftables firewall backend, which DNATs and keeps
#      the real source IP. Needs net.ipv4.ip_forward=1 at boot.
#   2. Wi-Fi drops: the hotspot advertises WPA1+WPA2; Windows picks WPA1 and
#      drops ~2.5 min in, at the first key refresh. Force WPA2 (RSN/CCMP).
#      This restarts the hotspot, so it runs LAST and your SSH session drops.
#
# From the laptop (on WAF-Lab-Net):
#   scp scripts\pi-fix-network.sh pi5@192.168.50.1:
#   ssh -t pi5@192.168.50.1 "tr -d '\r' < pi-fix-network.sh > fix.sh && sudo bash fix.sh"
# ==============================================================================
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
OWNER="${SUDO_USER:-pi5}"
REPO="$(getent passwd "${OWNER}" | cut -d: -f6)/Web-App-Firewall-Project"
DAEMON_JSON=/etc/docker/daemon.json
AP_CON="${AP_CON:-WAF-Lab-Net}"

if [[ ${EUID} -ne 0 ]]; then echo -e "${RED}Run with sudo.${NC}"; exit 1; fi
[[ -d "${REPO}" ]] || { echo -e "${RED}Repo not found at ${REPO}${NC}"; exit 1; }

# --- 1a. IPv4 forwarding at boot (Docker's nftables backend won't enable it) --
echo -e "${CYAN}[1/5] Enabling IPv4 forwarding persistently...${NC}"
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-waf-docker-forward.conf
sysctl -q -p /etc/sysctl.d/99-waf-docker-forward.conf
echo -e "${GREEN}✓ net.ipv4.ip_forward=$(sysctl -n net.ipv4.ip_forward)${NC}"

# --- 1b. Docker nftables backend --------------------------------------------
echo -e "${CYAN}[2/5] Switching Docker to the nftables firewall backend...${NC}"
BACKUP=""
if [[ -f "${DAEMON_JSON}" ]]; then
    BACKUP="${DAEMON_JSON}.bak.$(date +%s)"
    cp "${DAEMON_JSON}" "${BACKUP}"
fi
python3 - "${DAEMON_JSON}" <<'PY'
import json, sys, pathlib
p = pathlib.Path(sys.argv[1])
cfg = json.loads(p.read_text()) if p.exists() and p.read_text().strip() else {}
cfg["firewall-backend"] = "nftables"
p.parent.mkdir(parents=True, exist_ok=True)
p.write_text(json.dumps(cfg, indent=2) + "\n")
PY
cat "${DAEMON_JSON}"

rollback() {
    echo -e "${RED}Docker did not come back with nftables. Rolling back...${NC}"
    if [[ -n "${BACKUP}" ]]; then cp "${BACKUP}" "${DAEMON_JSON}"; else rm -f "${DAEMON_JSON}"; fi
    systemctl restart docker
    journalctl -u docker --no-pager -n 20 || true
    exit 1
}
systemctl restart docker || rollback
for _ in $(seq 1 15); do docker info >/dev/null 2>&1 && break; sleep 2; done
docker info >/dev/null 2>&1 || rollback
echo -e "${GREEN}✓ Docker running. $(docker info 2>/dev/null | grep -i 'firewall' || echo 'Firewall backend line not shown by this version')${NC}"

# --- 2. Clean lab state (drops the shared 172.18.0.1 ban) -------------------
echo -e "${CYAN}[3/5] Resetting the lab (restores rule lists, recreates containers)...${NC}"
sudo -u "${OWNER}" bash "${REPO}/scripts/reset-demo.sh" || { echo -e "${RED}reset-demo.sh failed; see above.${NC}"; exit 1; }

echo -e "${CYAN}[4/5] Published ports (want 0.0.0.0:443 on perimeter-waf):${NC}"
docker ps --format '{{.Names}}\t{{.Ports}}'

# --- 3. Hotspot WPA2-only (drops this SSH session) --------------------------
echo -e "${CYAN}[5/5] Forcing WPA2 (RSN/CCMP) on ${AP_CON} and restarting the hotspot...${NC}"
nmcli connection modify "${AP_CON}" \
    802-11-wireless-security.proto rsn \
    802-11-wireless-security.pairwise ccmp \
    802-11-wireless-security.group ccmp \
    802-11-wireless-security.pmf disable
echo -e "${YELLOW}Your SSH session will drop in ~5 s. On the laptop:${NC}"
echo "  1. netsh wlan delete profile name=\"${AP_CON}\""
echo "  2. Join ${AP_CON} from the Windows Wi-Fi menu (same password)."
echo "  3. Run laptop-demo-prep.ps1 -SkipCerts, then check the WAF sees 192.168.50.x (not 172.18.0.1)."
setsid nohup sh -c "sleep 5; nmcli connection down '${AP_CON}'; sleep 2; nmcli connection up '${AP_CON}'" >/tmp/ap-restart.log 2>&1 &
