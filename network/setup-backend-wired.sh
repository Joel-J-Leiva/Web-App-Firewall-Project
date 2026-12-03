#!/usr/bin/env bash
# ==============================================================================
# Isolated Origin Backend - Direct Wired Ethernet Setup Script
# Component: Isolated Origin Laptop (Ubuntu Server 24.04 LTS)
# ==============================================================================
# Migrates the older backend laptop from Wi-Fi AP mode to a dedicated wired
# Ethernet backhaul (10.0.0.2/24) directly connected to the Raspberry Pi 5
# (10.0.0.1/24), while preserving existing .env secrets.
# ==============================================================================

set -euo pipefail

# ANSI Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo -e "${CYAN}${BOLD}================================================================${NC}"
echo -e "${CYAN}${BOLD}   WAF Lab - Backend Wired Ethernet Setup (10.0.0.2/24)         ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Verify Root Privileges
if [[ ${EUID} -ne 0 ]]; then
    echo -e "${RED}[ERROR] This script must be executed with root privileges.${NC}"
    echo -e "Please re-run using sudo:"
    echo -e "  sudo $0 $*"
    exit 1
fi

# 2. Parse CLI Options
CLI_IFACE=""
BACKEND_IP="10.0.0.2"
WAF_IP="192.168.50.1"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface|-i)
            CLI_IFACE="${2:-}"
            shift 2
            ;;
        --help|-h)
            echo "Usage: sudo $0 [OPTIONS]"
            echo "Options:"
            echo "  --iface, -i <name>    Wired Ethernet interface (e.g. eth0, enp3s0)"
            echo "  --help, -h            Show this help message"
            exit 0
            ;;
        *)
            echo -e "${RED}[ERROR] Unknown option: $1${NC}"
            exit 1
            ;;
    esac
done

upsert_env_var() {
    local file="$1"
    local key="$2"
    local val="$3"
    if grep -q "^${key}=" "${file}"; then
        sed -i "s|^${key}=.*|${key}=${val}|" "${file}"
    else
        echo "${key}=${val}" >> "${file}"
    fi
}

# 3. Stop/Disable Legacy Hotspot Services & Clean Up Old AP Configuration
echo -e "\n${BLUE}[1/4] Disabling legacy Wi-Fi AP services and cleaning old configs...${NC}"
for svc in hostapd dnsmasq; do
    if systemctl list-unit-files "${svc}.service" >/dev/null 2>&1 || systemctl is-active --quiet "${svc}" 2>/dev/null; then
        systemctl stop "${svc}" 2>/dev/null || true
        systemctl disable "${svc}" 2>/dev/null || true
        echo -e "${GREEN}✓ Stopped and disabled ${svc}.${NC}"
    fi
done

AP_NETPLAN="/etc/netplan/99-waf-ap.yaml"
if [[ -f "${AP_NETPLAN}" ]]; then
    rm -f "${AP_NETPLAN}"
    echo -e "${GREEN}✓ Removed legacy Netplan AP config (${AP_NETPLAN}).${NC}"
fi

# Clean up any fallback systemd-networkd / NetworkManager / dnsmasq AP artifacts
CLEANED_NETWORKD=0
for stale_file in \
    /etc/systemd/network/10-waf-ap.network \
    /etc/NetworkManager/conf.d/99-waf-ap-unmanaged.conf \
    /etc/dnsmasq.d/waf-ap.conf \
    /etc/sysctl.d/99-waf-forward.conf; do
    if [[ -f "${stale_file}" ]]; then
        rm -f "${stale_file}"
        [[ "${stale_file}" == /etc/systemd/network/* ]] && CLEANED_NETWORKD=1
        echo -e "${GREEN}✓ Removed stale AP artifact (${stale_file}).${NC}"
    fi
done

if [[ "${CLEANED_NETWORKD}" -eq 1 ]]; then
    systemctl restart systemd-networkd 2>/dev/null || true
fi

# Flush any stale 192.168.50.1/24 address on wireless interfaces to avoid conflict with Pi AP
for dev_path in /sys/class/net/*; do
    if [[ -d "${dev_path}/wireless" ]] || [[ -d "${dev_path}/phy80211" ]]; then
        wifi_dev="$(basename "${dev_path}")"
        ip addr del 192.168.50.1/24 dev "${wifi_dev}" 2>/dev/null || true
    fi
done

# 4. Detect Wired Ethernet Interface
echo -e "\n${BLUE}[2/4] Detecting wired Ethernet interface...${NC}"
ETH_IFACE="${CLI_IFACE}"
if [[ -z "${ETH_IFACE}" ]]; then
    ETH_IFACE="$(ip -o link show | awk -F': ' '$2 ~ /^(eth|en)/ {print $2; exit}' | cut -d'@' -f1 || true)"
fi

if [[ -z "${ETH_IFACE}" ]]; then
    echo -e "${RED}[ERROR] No wired Ethernet interface (eth*/en*) detected.${NC}"
    echo -e "Specify one manually using: sudo $0 --iface <interface>"
    exit 1
fi

if ! ip link show dev "${ETH_IFACE}" >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] Interface '${ETH_IFACE}' does not exist on this host.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Wired Ethernet interface detected:${NC} ${BOLD}${ETH_IFACE}${NC}"

# 5. Write Netplan Static Configuration for Direct Backhaul
echo -e "\n${BLUE}[3/4] Writing /etc/netplan/99-waf-wired.yaml (${BACKEND_IP}/24)...${NC}"
WIRED_NETPLAN="/etc/netplan/99-waf-wired.yaml"
cat > "${WIRED_NETPLAN}" <<EOF
network:
  version: 2
  renderer: networkd
  ethernets:
    ${ETH_IFACE}:
      dhcp4: no
      dhcp6: no
      optional: true
      addresses:
        - ${BACKEND_IP}/24
EOF

chmod 600 "${WIRED_NETPLAN}"
netplan apply
ip link set "${ETH_IFACE}" up 2>/dev/null || true
echo -e "${GREEN}✓ Netplan applied: ${ETH_IFACE} assigned ${BACKEND_IP}/24.${NC}"

# 6. Update ../.env While Preserving Existing Secrets
echo -e "\n${BLUE}[4/4] Synchronizing repository .env topology variables...${NC}"
ENV_FILE="${REPO_ROOT}/.env"
if [[ -f "${ENV_FILE}" ]]; then
    upsert_env_var "${ENV_FILE}" "WAF_IP" "${WAF_IP}"
    upsert_env_var "${ENV_FILE}" "BACKEND_IP" "${BACKEND_IP}"
    echo -e "${GREEN}✓ Updated ${ENV_FILE}: WAF_IP=${WAF_IP}, BACKEND_IP=${BACKEND_IP} (secrets preserved).${NC}"

    # Ensure backend/.env symlink exists for seamless docker compose usage
    if [[ ! -e "${REPO_ROOT}/backend/.env" ]] || [[ -L "${REPO_ROOT}/backend/.env" ]]; then
        (cd "${REPO_ROOT}/backend" && ln -sf ../.env .env)
        echo -e "${GREEN}✓ Linked backend/.env -> ../.env.${NC}"
    fi
else
    echo -e "${YELLOW}[!] ${ENV_FILE} not found. Skipping .env update (copy .env.example to .env before launching Compose).${NC}"
fi

echo -e "\n${CYAN}Interface State (${ETH_IFACE}):${NC}"
ip -4 addr show dev "${ETH_IFACE}" || true

echo -e "\n${BLUE}Testing reachability to Raspberry Pi wired backhaul (10.0.0.1)...${NC}"
if ping -c 2 -W 1 10.0.0.1 >/dev/null 2>&1; then
    echo -e "${GREEN}${BOLD}✓ Wired link verified! Ping to 10.0.0.1 succeeded.${NC}"
else
    echo -e "${YELLOW}[INFO] 10.0.0.1 not reachable yet (connect Ethernet cable and run setup-pi-network.sh on the Pi 5).${NC}"
fi

echo -e "\n${GREEN}${BOLD}✓ Backend wired backhaul configuration complete!${NC}"
echo -e "Next steps on this laptop:"
echo -e "  1. cd ${REPO_ROOT}/backend && sudo ./harden-firewall.sh"
echo -e "  2. docker compose up -d --force-recreate"
