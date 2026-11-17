#!/usr/bin/env bash
# ==============================================================================
# Backend Firewall Hardening Script (UFW)
# Component: Isolated Target Laptop (OWASP Juice Shop Host & Wireless Hotspot)
# ==============================================================================
# Hardens the host firewall to prevent "Direct-to-Origin" WAF bypass attacks.
# Enforces that port $BACKEND_PORT only accepts packets routed from $WAF_IP.
# Permits DHCP (67/udp) and DNS (53/udp) on the wireless AP interface so the
# Raspberry Pi WAF can obtain lease and resolve hostnames cleanly.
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
echo -e "${CYAN}${BOLD}     Backend Host Firewall Hardening (Anti-Bypass Protection)   ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# Parse optional command-line flags
CLI_IFACE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface|-i)
            CLI_IFACE="${2:-}"
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done

# 1. Locate and parse .env configuration
ENV_FILE=""
if [[ -f "${SCRIPT_DIR}/.env" ]]; then
    ENV_FILE="${SCRIPT_DIR}/.env"
elif [[ -f "${REPO_ROOT}/.env" ]]; then
    ENV_FILE="${REPO_ROOT}/.env"
elif [[ -f "${REPO_ROOT}/.env.example" ]]; then
    echo -e "${YELLOW}[!] .env not found. Falling back to .env.example defaults.${NC}"
    ENV_FILE="${REPO_ROOT}/.env.example"
else
    echo -e "${RED}[ERROR] Neither .env nor .env.example found. Cannot resolve WAF_IP.${NC}"
    exit 1
fi

echo -e "${BLUE}[1/4] Reading network parameters from ${ENV_FILE}...${NC}"

# Extract variables from configuration file
WAF_IP="$(grep -E '^WAF_IP=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
BACKEND_PORT="$(grep -E '^BACKEND_PORT=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"

# Default fallbacks if empty (192.168.50.x portable lab subnet)
WAF_IP="${WAF_IP:-192.168.50.10}"
BACKEND_PORT="${BACKEND_PORT:-3000}"

# Validate WAF_IP format (IPv4)
if [[ ! "${WAF_IP}" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    echo -e "${RED}[ERROR] Invalid WAF_IP format: '${WAF_IP}'. Must be a valid IPv4 address.${NC}"
    exit 1
fi

# Validate BACKEND_PORT format
if [[ ! "${BACKEND_PORT}" =~ ^[0-9]+$ ]] || [ "${BACKEND_PORT}" -lt 1 ] || [ "${BACKEND_PORT}" -gt 65535 ]; then
    echo -e "${RED}[ERROR] Invalid BACKEND_PORT: '${BACKEND_PORT}'. Must be between 1 and 65535.${NC}"
    exit 1
fi

echo -e "   Target WAF Perimeter Gateway IP: ${BOLD}${WAF_IP}${NC}"
echo -e "   Backend Juice Shop Port:         ${BOLD}${BACKEND_PORT}/tcp${NC}"

# 2. Check for UFW installation
echo -e "\n${BLUE}[2/4] Checking UFW (Uncomplicated Firewall) binary...${NC}"
if ! command -v ufw >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] 'ufw' is not installed on this system.${NC}"
    echo -e "Please install UFW using your package manager:"
    echo -e "  sudo apt-get update && sudo apt-get install -y ufw"
    exit 1
fi
echo -e "${GREEN}✓ UFW is installed.${NC}"

# Determine sudo invocation
SUDO=""
if [[ $EUID -ne 0 ]]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO="sudo"
    else
        echo -e "${RED}[ERROR] This script requires administrative privileges. Run as root or install sudo.${NC}"
        exit 1
    fi
fi

# 3. Detect Wireless AP Interface
WLAN_IFACE="${CLI_IFACE}"
if [[ -z "${WLAN_IFACE}" ]]; then
    if command -v iw >/dev/null 2>&1; then
        WLAN_IFACE="$(iw dev 2>/dev/null | awk '$1=="Interface"{print $2; exit}' || true)"
    fi
    if [[ -z "${WLAN_IFACE}" ]]; then
        for dev_path in /sys/class/net/*; do
            if [[ -d "${dev_path}/wireless" ]] || [[ -d "${dev_path}/phy80211" ]]; then
                WLAN_IFACE="$(basename "${dev_path}")"
                break
            fi
        done
    fi
fi

# 4. Configure Firewall Rules
echo -e "\n${BLUE}[3/4] Applying defensive firewall policies...${NC}"

# Set default policies: deny inbound, allow outbound
echo -e "  -> Setting default incoming policy to DENY..."
${SUDO} ufw default deny incoming

echo -e "  -> Setting default outgoing policy to ALLOW..."
${SUDO} ufw default allow outgoing

# Always allow SSH so administrative access is never severed
echo -e "  -> Preserving SSH access (22/tcp)..."
${SUDO} ufw allow 22/tcp comment 'Remote Administration SSH'

# Restrict Backend Port strictly to WAF IP
echo -e "  -> Restricting port ${BACKEND_PORT}/tcp exclusively to WAF gateway (${WAF_IP})..."
${SUDO} ufw allow from "${WAF_IP}" to any port "${BACKEND_PORT}" proto tcp comment 'Allow traffic exclusively from WAF Gateway'

# Allow DHCP and DNS on the Wireless AP Interface
if [[ -n "${WLAN_IFACE}" ]]; then
    echo -e "  -> Wireless AP interface detected: ${BOLD}${WLAN_IFACE}${NC}"
    echo -e "  -> Permitting DHCP (67/udp) and DNS (53/udp) on ${WLAN_IFACE} for AP clients..."
    ${SUDO} ufw allow in on "${WLAN_IFACE}" to any port 67 proto udp comment 'WAF Lab Hotspot DHCP'
    ${SUDO} ufw allow in on "${WLAN_IFACE}" to any port 53 proto udp comment 'WAF Lab Hotspot DNS (UDP)'
    ${SUDO} ufw allow in on "${WLAN_IFACE}" to any port 53 proto tcp comment 'WAF Lab Hotspot DNS (TCP)'
else
    echo -e "  -> ${YELLOW}[INFO] No wireless interface detected. DHCP/DNS rules skipped (wired/virtual mode).${NC}"
fi

# Enable firewall without interactive prompt
echo -e "  -> Activating UFW firewall rules..."
${SUDO} ufw --force enable

# 5. Display Active Rules Table
echo -e "\n${BLUE}[4/4] Current UFW Firewall Status:${NC}"
echo -e "${CYAN}----------------------------------------------------------------${NC}"
${SUDO} ufw status numbered
echo -e "${CYAN}----------------------------------------------------------------${NC}"

echo -e "\n${GREEN}${BOLD}✓ Backend firewall successfully hardened!${NC}"
echo -e "Direct-to-origin bypass mitigation summary:"
echo -e "  - Direct connections to ${BOLD}http://<BACKEND_IP>:${BACKEND_PORT}${NC} from client workstations are ${RED}BLOCKED${NC}."
echo -e "  - Only traffic relayed through perimeter WAF (${BOLD}${WAF_IP}${NC}) is ${GREEN}ACCEPTED${NC}."
if [[ -n "${WLAN_IFACE}" ]]; then
    echo -e "  - Hotspot interface ${BOLD}${WLAN_IFACE}${NC} accepts DHCP/DNS traffic from wireless clients."
fi
