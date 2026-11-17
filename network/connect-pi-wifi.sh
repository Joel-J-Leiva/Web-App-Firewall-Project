#!/usr/bin/env bash
# ==============================================================================
# Wireless Hotspot Client & Static IP Configuration Script
# Component: Perimeter Gateway (Raspberry Pi OS Lite 64-bit / NetworkManager)
# ==============================================================================
# Connects the Raspberry Pi to the Laptop's local WPA2-PSK access point and
# assigns a deterministic static IP (192.168.50.10/24) without DHCP dependency.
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
echo -e "${CYAN}${BOLD}   Raspberry Pi - Wireless Hotspot Connection & Static IP       ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Root Privilege Enforcement
if [[ ${EUID} -ne 0 ]]; then
    echo -e "${RED}[ERROR] This script requires administrative privileges.${NC}"
    echo -e "Please re-run using sudo:"
    echo -e "  sudo $0 $@"
    exit 1
fi

# 2. Parse CLI Options
CLI_IFACE=""
CLI_SSID=""
CLI_PASS=""
CLI_IP=""
CLI_GW=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface|-i)
            CLI_IFACE="${2:-}"
            shift 2
            ;;
        --ssid|-s)
            CLI_SSID="${2:-}"
            shift 2
            ;;
        --password|-p)
            CLI_PASS="${2:-}"
            shift 2
            ;;
        --ip)
            CLI_IP="${2:-}"
            shift 2
            ;;
        --gateway|-g)
            CLI_GW="${2:-}"
            shift 2
            ;;
        --help|-h)
            echo "Usage: sudo $0 [OPTIONS]"
            echo "Options:"
            echo "  --iface, -i <name>    Wireless interface (default: wlan0)"
            echo "  --ssid, -s <ssid>     Target SSID (default from .env or WAF-Lab-Net)"
            echo "  --password, -p <pass> WPA2 Passphrase (default from .env or waflab2026)"
            echo "  --ip <ip_address>     Static IP for Pi (default: 192.168.50.10)"
            echo "  --gateway, -g <ip>    Gateway / Laptop IP (default: 192.168.50.1)"
            exit 0
            ;;
        *)
            echo -e "${RED}[ERROR] Unknown option: $1${NC}"
            exit 1
            ;;
    esac
done

# 3. Read and Synchronize Environment Variables
ENV_FILE=""
if [[ -f "${SCRIPT_DIR}/../.env" ]]; then
    ENV_FILE="${SCRIPT_DIR}/../.env"
elif [[ -f "${SCRIPT_DIR}/.env" ]]; then
    ENV_FILE="${SCRIPT_DIR}/.env"
elif [[ -f "${SCRIPT_DIR}/../.env.example" ]]; then
    ENV_FILE="${SCRIPT_DIR}/../.env.example"
fi

AP_SSID="${CLI_SSID}"
AP_PASSWORD="${CLI_PASS}"
WAF_IP="${CLI_IP}"
BACKEND_IP="${CLI_GW}"

if [[ -n "${ENV_FILE}" ]]; then
    if [[ -z "${AP_SSID}" ]]; then
        AP_SSID="$(grep -E '^AP_SSID=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
    fi
    if [[ -z "${AP_PASSWORD}" ]]; then
        AP_PASSWORD="$(grep -E '^AP_PASSWORD=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
    fi
    if [[ -z "${WAF_IP}" ]]; then
        WAF_IP="$(grep -E '^WAF_IP=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
    fi
    if [[ -z "${BACKEND_IP}" ]]; then
        BACKEND_IP="$(grep -E '^BACKEND_IP=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
    fi
fi

# Fallbacks
AP_SSID="${AP_SSID:-WAF-Lab-Net}"
AP_PASSWORD="${AP_PASSWORD:-waflab2026}"
WAF_IP="${WAF_IP:-192.168.50.10}"
BACKEND_IP="${BACKEND_IP:-192.168.50.1}"
WLAN_IFACE="${CLI_IFACE:-wlan0}"

echo -e "\n${BLUE}[1/5] Target Network Parameters:${NC}"
echo -e "  - Target Hotspot SSID: ${BOLD}${AP_SSID}${NC}"
echo -e "  - Static Client IP:    ${BOLD}${WAF_IP}/24${NC} (Raspberry Pi Gateway)"
echo -e "  - Default Gateway/DNS: ${BOLD}${BACKEND_IP}${NC} (Origin Laptop AP)"
echo -e "  - Wi-Fi Interface:     ${BOLD}${WLAN_IFACE}${NC}"

# 4. Check NetworkManager (nmcli) Availability
echo -e "\n${BLUE}[2/5] Checking NetworkManager (nmcli)...${NC}"
if ! command -v nmcli >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] 'nmcli' command not found.${NC}"
    echo -e "Raspberry Pi OS Lite uses NetworkManager. Install it via:"
    echo -e "  sudo apt-get update && sudo apt-get install -y network-manager"
    exit 1
fi
echo -e "${GREEN}✓ NetworkManager CLI detected:${NC} $(nmcli --version)"

# Unblock Wi-Fi via rfkill if blocked
if command -v rfkill >/dev/null 2>&1; then
    rfkill unblock wifi 2>/dev/null || true
fi

# 5. Connect and Configure Deterministic Static IP
echo -e "\n${BLUE}[3/5] Configuring wireless connection profile for '${AP_SSID}'...${NC}"

# Delete any preexisting profile for this SSID to avoid conflicts
nmcli connection delete "${AP_SSID}" 2>/dev/null || true

# Connect to Wi-Fi SSID
echo -e "  -> Connecting to SSID '${AP_SSID}'..."
if ! nmcli device wifi connect "${AP_SSID}" password "${AP_PASSWORD}" ifname "${WLAN_IFACE}"; then
    echo -e "${RED}[ERROR] Failed to associate with Wi-Fi network '${AP_SSID}'.${NC}"
    echo -e "Ensure the Laptop hotspot script (setup-laptop-ap.sh) is running and in range."
    exit 1
fi

echo -e "  -> Applying deterministic static IPv4 configuration (${WAF_IP}/24)..."
nmcli connection modify "${AP_SSID}" ipv4.addresses "${WAF_IP}/24"
nmcli connection modify "${AP_SSID}" ipv4.gateway "${BACKEND_IP}"
nmcli connection modify "${AP_SSID}" ipv4.dns "${BACKEND_IP}"
nmcli connection modify "${AP_SSID}" ipv4.method manual
nmcli connection modify "${AP_SSID}" connection.autoconnect yes

# Reactivate connection to apply static IP parameters
echo -e "  -> Activating static connection profile..."
nmcli connection up "${AP_SSID}"

sleep 2

# 6. Verify Wireless IP and Route
echo -e "\n${BLUE}[4/5] Verifying wireless interface state...${NC}"
ip -4 addr show "${WLAN_IFACE}" || true

# 7. Ping Verification to Origin Server
echo -e "\n${BLUE}[5/5] Testing wireless ping reachability to Laptop (${BACKEND_IP})...${NC}"
if ping -c 3 -W 2 "${BACKEND_IP}" >/dev/null 2>&1; then
    echo -e "${GREEN}${BOLD}✓ Wireless connection verified! Ping to ${BACKEND_IP} succeeded.${NC}"
else
    echo -e "${YELLOW}[WARNING] Ping to ${BACKEND_IP} failed or timed out.${NC}"
    echo -e "Check laptop firewall settings (sudo ./backend/harden-firewall.sh) to ensure ICMP/traffic is accepted."
fi

# 8. Certificate Regeneration Reminder
echo -e "\n${CYAN}----------------------------------------------------------------${NC}"
echo -e "${YELLOW}${BOLD}IMPORTANT: TLS Certificate Validation Reminder${NC}"
echo -e "If you recently switched from 192.168.1.x to 192.168.50.x:"
echo -e "  Regenerate the local PKI certificates so the TLS SAN records include ${BOLD}${WAF_IP}${NC}:"
echo -e "    ${BOLD}./scripts/generate-pki.sh${NC}"
echo -e "${CYAN}----------------------------------------------------------------${NC}"

echo -e "\n${GREEN}${BOLD}✓ Raspberry Pi wireless client setup complete!${NC}"
echo -e "Ready to deploy WAF: ${BOLD}cd waf && ./setup.sh${NC}"
