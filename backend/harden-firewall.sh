#!/usr/bin/env bash
# ==============================================================================
# Backend Firewall Hardening Script (UFW)
# Component: Isolated Target Laptop (OWASP Juice Shop Host via Wired Ethernet)
# ==============================================================================
# Hardens the host firewall to prevent "Direct-to-Origin" WAF bypass attacks.
# Resets any legacy Wi-Fi AP rules (67/udp, 53/udp) and enforces that port
# $BACKEND_PORT only accepts packets routed from the Raspberry Pi's wired
# Ethernet interface (10.0.0.1).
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
PI_ETHERNET_IP="10.0.0.1"

echo -e "${CYAN}${BOLD}================================================================${NC}"
echo -e "${CYAN}${BOLD}     Backend Host Firewall Hardening (Anti-Bypass Protection)   ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Locate and parse .env configuration
ENV_FILE=""
if [[ -f "${REPO_ROOT}/.env" ]]; then
    ENV_FILE="${REPO_ROOT}/.env"
elif [[ -f "${SCRIPT_DIR}/.env" ]]; then
    ENV_FILE="${SCRIPT_DIR}/.env"
elif [[ -f "${REPO_ROOT}/.env.example" ]]; then
    echo -e "${YELLOW}[!] .env not found. Falling back to .env.example defaults.${NC}"
    ENV_FILE="${REPO_ROOT}/.env.example"
else
    echo -e "${RED}[ERROR] Neither .env nor .env.example found. Cannot resolve BACKEND_PORT.${NC}"
    exit 1
fi

echo -e "${BLUE}[1/4] Reading network parameters from ${ENV_FILE}...${NC}"

BACKEND_PORT="$(grep -E '^BACKEND_PORT=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
BACKEND_PORT="${BACKEND_PORT:-3000}"

# Validate BACKEND_PORT format
if [[ ! "${BACKEND_PORT}" =~ ^[0-9]+$ ]] || [ "${BACKEND_PORT}" -lt 1 ] || [ "${BACKEND_PORT}" -gt 65535 ]; then
    echo -e "${RED}[ERROR] Invalid BACKEND_PORT: '${BACKEND_PORT}'. Must be between 1 and 65535.${NC}"
    exit 1
fi

echo -e "   Allowed Pi Wired Backhaul IP:   ${BOLD}${PI_ETHERNET_IP}${NC}"
echo -e "   Backend Origin-Guard Port:      ${BOLD}${BACKEND_PORT}/tcp${NC}"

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

# 3. Reset Legacy Rules & Apply Clean Defensive Firewall Policy
echo -e "\n${BLUE}[3/4] Resetting legacy UFW rules and applying wired anti-bypass policy...${NC}"
${SUDO} ufw --force reset

echo -e "  -> Setting default incoming policy to DENY..."
${SUDO} ufw default deny incoming

echo -e "  -> Setting default outgoing policy to ALLOW..."
${SUDO} ufw default allow outgoing

echo -e "  -> Preserving SSH access (22/tcp)..."
${SUDO} ufw allow 22/tcp comment 'Remote Administration SSH'

echo -e "  -> Restricting port ${BACKEND_PORT}/tcp exclusively to Pi wired interface (${PI_ETHERNET_IP})..."
${SUDO} ufw allow from "${PI_ETHERNET_IP}" to any port "${BACKEND_PORT}" proto tcp comment 'Allow traffic exclusively from Pi WAF Ethernet'

echo -e "  -> Activating UFW firewall rules..."
${SUDO} ufw --force enable

# 4. Display Active Rules Table
echo -e "\n${BLUE}[4/4] Current UFW Firewall Status:${NC}"
echo -e "${CYAN}----------------------------------------------------------------${NC}"
${SUDO} ufw status numbered
echo -e "${CYAN}----------------------------------------------------------------${NC}"

echo -e "\n${GREEN}${BOLD}✓ Backend firewall successfully hardened!${NC}"
echo -e "Direct-to-origin bypass mitigation summary:"
echo -e "  - Legacy wireless AP DHCP/DNS rules (67/udp, 53/udp) removed via clean reset."
echo -e "  - Direct connections to port ${BOLD}${BACKEND_PORT}/tcp${NC} from unauthorized hosts are ${RED}BLOCKED${NC}."
echo -e "  - Only traffic relayed from Raspberry Pi Ethernet (${BOLD}${PI_ETHERNET_IP}${NC}) is ${GREEN}ACCEPTED${NC}."
