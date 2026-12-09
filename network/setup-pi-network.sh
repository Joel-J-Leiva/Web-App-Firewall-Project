#!/usr/bin/env bash
# ==============================================================================
# Raspberry Pi 5 - Hybrid Wired Backhaul & Wi-Fi Hotspot Setup Script
# Component: Perimeter Gateway (Raspberry Pi OS Lite 64-bit / NetworkManager)
# ==============================================================================
# Configures the Raspberry Pi 5 with:
#   1. Dedicated wired Ethernet backhaul (eth0 -> 10.0.0.1/24) to Backend Laptop
#   2. Dedicated Wi-Fi Access Point (wlan0 -> WAF-Lab-Net @ 192.168.50.1/24)
#      for client/testing workstations with Wi-Fi powersave disabled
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
echo -e "${CYAN}${BOLD}   Raspberry Pi 5 - Wired Backhaul & WAF-Lab-Net Hotspot Setup  ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Verify Root Privileges
if [[ ${EUID} -ne 0 ]]; then
    echo -e "${RED}[ERROR] This script requires administrative privileges.${NC}"
    echo -e "Please re-run using sudo:"
    echo -e "  sudo $0 $*"
    exit 1
fi

# 2. Parse CLI Options
ETH_IFACE="eth0"
WLAN_IFACE="wlan0"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --eth-iface)
            ETH_IFACE="${2:-eth0}"
            shift 2
            ;;
        --wlan-iface)
            WLAN_IFACE="${2:-wlan0}"
            shift 2
            ;;
        --help|-h)
            echo "Usage: sudo $0 [OPTIONS]"
            echo "Options:"
            echo "  --eth-iface <name>    Wired Ethernet interface (default: eth0)"
            echo "  --wlan-iface <name>   Wireless interface for AP (default: wlan0)"
            echo "  --help, -h            Show this help message"
            exit 0
            ;;
        *)
            echo -e "${RED}[ERROR] Unknown option: $1${NC}"
            exit 1
            ;;
    esac
done

read_env_var() {
    local file="$1"
    local key="$2"
    grep -E "^${key}=" "${file}" | cut -d '=' -f2- | tr -d ' "''' || true
}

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

# 3. Read Topology & Hotspot Parameters from .env
ENV_FILE="${REPO_ROOT}/.env"
AP_SSID=""
AP_PASSWORD=""
WAF_IP=""
BACKEND_IP=""

if [[ -f "${ENV_FILE}" ]]; then
    AP_SSID="$(read_env_var "${ENV_FILE}" "AP_SSID")"
    AP_PASSWORD="$(read_env_var "${ENV_FILE}" "AP_PASSWORD")"
    WAF_IP="$(read_env_var "${ENV_FILE}" "WAF_IP")"
    BACKEND_IP="$(read_env_var "${ENV_FILE}" "BACKEND_IP")"
fi

AP_SSID="${AP_SSID:-WAF-Lab-Net}"
AP_PASSWORD="${AP_PASSWORD:-waflab2026}"

# Migrate legacy laptop-AP IP defaults if encountered in an existing .env
if [[ -z "${WAF_IP}" ]] || [[ "${WAF_IP}" == "192.168.50.10" ]]; then
    WAF_IP="192.168.50.1"
fi
if [[ -z "${BACKEND_IP}" ]] || [[ "${BACKEND_IP}" == "192.168.50.1" ]]; then
    BACKEND_IP="10.0.0.2"
fi

if [[ ${#AP_PASSWORD} -lt 8 ]]; then
    echo -e "${RED}[ERROR] AP_PASSWORD must be at least 8 characters long (got ${#AP_PASSWORD}).${NC}"
    exit 1
fi

echo -e "\n${BLUE}[1/5] Network Configuration Parameters:${NC}"
echo -e "  - Wired Backhaul (${ETH_IFACE}):  ${BOLD}10.0.0.1/24${NC} -> Backend (${BOLD}${BACKEND_IP}${NC})"
echo -e "  - Pi Wi-Fi AP (${WLAN_IFACE}):      ${BOLD}${AP_SSID}${NC} (${BOLD}${WAF_IP}/24${NC})"

# 4. Check Prerequisites (NetworkManager & dnsmasq-base for ipv4.method shared)
echo -e "\n${BLUE}[2/5] Checking NetworkManager (nmcli) and hotspot dependencies...${NC}"
if ! command -v nmcli >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] 'nmcli' command not found.${NC}"
    echo -e "Install NetworkManager: sudo apt-get update && sudo apt-get install -y network-manager"
    exit 1
fi
echo -e "${GREEN}✓ NetworkManager detected:${NC} $(nmcli --version)"

# Ensure standalone dnsmasq/hostapd services don't bind ports needed by NetworkManager's shared AP
for svc in hostapd dnsmasq; do
    if systemctl is-active --quiet "${svc}" 2>/dev/null; then
        systemctl stop "${svc}" 2>/dev/null || true
        systemctl disable "${svc}" 2>/dev/null || true
    fi
done

if ! command -v dnsmasq >/dev/null 2>&1 && [[ ! -x /usr/sbin/dnsmasq ]]; then
    echo -e "${YELLOW}[!] 'dnsmasq' binary not found (required by NetworkManager shared DHCP). Attempting install...${NC}"
    apt-get update -y >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dnsmasq-base >/dev/null 2>&1 || \
        echo -e "${YELLOW}[WARNING] Could not install dnsmasq-base automatically (offline?). Install dnsmasq-base if clients do not get DHCP leases.${NC}"
fi

# 5. Configure Wired Ethernet Backhaul (10.0.0.1/24)
echo -e "\n${BLUE}[3/5] Configuring wired Ethernet backhaul ('waf-wired' on ${ETH_IFACE})...${NC}"
nmcli device set "${ETH_IFACE}" managed yes 2>/dev/null || true
nmcli connection delete "waf-wired" 2>/dev/null || true

nmcli connection add type ethernet \
    con-name "waf-wired" \
    ifname "${ETH_IFACE}" \
    ipv4.addresses "10.0.0.1/24" \
    ipv4.method manual \
    ipv6.method disabled \
    connection.autoconnect yes \
    connection.autoconnect-priority 100

if nmcli connection up "waf-wired" >/dev/null 2>&1; then
    echo -e "${GREEN}✓ Wired Ethernet interface ${ETH_IFACE} active at 10.0.0.1/24.${NC}"
else
    echo -e "${YELLOW}[!] Profile 'waf-wired' created for ${ETH_IFACE} (10.0.0.1/24), awaiting physical cable link.${NC}"
fi

# 6. Configure Wi-Fi Access Point (WAF-Lab-Net @ 192.168.50.1/24)
echo -e "\n${BLUE}[4/5] Configuring Wi-Fi Access Point '${AP_SSID}' on ${WLAN_IFACE}...${NC}"
if command -v rfkill >/dev/null 2>&1; then
    rfkill unblock wifi 2>/dev/null || true
fi
nmcli radio wifi on 2>/dev/null || true
nmcli device set "${WLAN_IFACE}" managed yes 2>/dev/null || true

# Remove any stale client or hotspot profile matching AP_SSID
nmcli connection delete "${AP_SSID}" 2>/dev/null || true

nmcli connection add type wifi \
    ifname "${WLAN_IFACE}" \
    con-name "${AP_SSID}" \
    ssid "${AP_SSID}"

nmcli connection modify "${AP_SSID}" \
    802-11-wireless.mode ap \
    802-11-wireless.band bg \
    802-11-wireless.channel 6 \
    802-11-wireless.powersave 2 \
    wifi-sec.key-mgmt wpa-psk \
    wifi-sec.proto rsn \
    wifi-sec.pairwise ccmp \
    wifi-sec.group ccmp \
    wifi-sec.pmf disable \
    wifi-sec.psk "${AP_PASSWORD}" \
    ipv4.method shared \
    ipv4.addresses "${WAF_IP}/24" \
    ipv6.method disabled \
    connection.autoconnect yes \
    connection.autoconnect-priority 100

nmcli connection up "${AP_SSID}"
echo -e "${GREEN}✓ Access Point '${AP_SSID}' active on ${WLAN_IFACE} at ${WAF_IP}/24 (powersave disabled).${NC}"

# 7. Synchronize .env & Verify Wired Backhaul Connectivity
echo -e "\n${BLUE}[5/5] Synchronizing .env and verifying Ethernet backhaul (${BACKEND_IP})...${NC}"
if [[ -f "${ENV_FILE}" ]]; then
    upsert_env_var "${ENV_FILE}" "WAF_IP" "192.168.50.1"
    upsert_env_var "${ENV_FILE}" "BACKEND_IP" "10.0.0.2"
    echo -e "${GREEN}✓ Updated ${ENV_FILE}: WAF_IP=192.168.50.1, BACKEND_IP=10.0.0.2 (secrets preserved).${NC}"
fi

if ping -c 3 -W 2 "${BACKEND_IP}" >/dev/null 2>&1; then
    echo -e "${GREEN}${BOLD}✓ Wired backhaul verified! Ping to ${BACKEND_IP} succeeded.${NC}"
else
    echo -e "${YELLOW}[WARNING] Ping to ${BACKEND_IP} failed or timed out.${NC}"
    echo -e "Ensure the Ethernet cable is connected and 'sudo ./network/setup-backend-wired.sh' has been run on the backend laptop."
fi

echo -e "\n${CYAN}Active Network Summary:${NC}"
nmcli -t -f NAME,TYPE,DEVICE connection show --active || true

echo -e "\n${GREEN}${BOLD}✓ Raspberry Pi 5 network setup complete!${NC}"
echo -e "Next step on the Raspberry Pi 5:"
echo -e "  cd ${REPO_ROOT}/waf && chmod +x setup.sh && ./setup.sh"
