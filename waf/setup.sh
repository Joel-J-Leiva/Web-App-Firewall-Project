#!/usr/bin/env bash
# ==============================================================================
# Perimeter WAF Gateway Deployment Script
# Component: Raspberry Pi / Linux Perimeter Gateway (ModSecurity CRS)
# ==============================================================================

set -euo pipefail

# ANSI Color Codes for terminal UI
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# Determine directories
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo -e "${CYAN}${BOLD}================================================================${NC}"
echo -e "${CYAN}${BOLD}   OWASP ModSecurity Core Rule Set (CRS) Perimeter Gateway Setup${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Verify Docker Installation
echo -e "\n${BLUE}[1/5] Checking Docker engine prerequisites...${NC}"
if ! command -v docker >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] Docker is not installed or not in PATH.${NC}"
    echo -e "Please install Docker on this host before proceeding:"
    echo -e "  curl -fsSL https://get.docker.com | sh"
    echo -e "  sudo usermod -aG docker \$USER"
    exit 1
fi
echo -e "${GREEN}✓ Docker engine is installed:${NC} $(docker --version)"

# 2. Verify Docker Compose (v2 plugin or v1 standalone)
echo -e "\n${BLUE}[2/5] Checking Docker Compose availability...${NC}"
COMPOSE_CMD=""
if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_CMD="docker-compose"
else
    echo -e "${RED}[ERROR] Docker Compose is not installed.${NC}"
    echo -e "Please install the Docker Compose plugin or standalone binary:"
    echo -e "  sudo apt-get update && sudo apt-get install -y docker-compose-plugin"
    exit 1
fi
echo -e "${GREEN}✓ Compose utility detected:${NC} ${COMPOSE_CMD}"

# 3. Environment File Configuration (.env)
echo -e "\n${BLUE}[3/5] Configuring environment variables...${NC}"
ENV_FILE=""
if [[ -f "${SCRIPT_DIR}/.env" ]]; then
    ENV_FILE="${SCRIPT_DIR}/.env"
elif [[ -f "${REPO_ROOT}/.env" ]]; then
    ENV_FILE="${REPO_ROOT}/.env"
    # Ensure local directory has access to the .env file
    cp "${REPO_ROOT}/.env" "${SCRIPT_DIR}/.env"
else
    if [[ -f "${REPO_ROOT}/.env.example" ]]; then
        echo -e "${YELLOW}[!] No .env file detected. Initializing from .env.example...${NC}"
        cp "${REPO_ROOT}/.env.example" "${REPO_ROOT}/.env"
        cp "${REPO_ROOT}/.env.example" "${SCRIPT_DIR}/.env"
        ENV_FILE="${SCRIPT_DIR}/.env"
        echo -e "${YELLOW}[!] Created .env. Please update BACKEND_IP with your laptop's IP address if needed.${NC}"
    else
        echo -e "${RED}[ERROR] Neither .env nor .env.example could be located.${NC}"
        exit 1
    fi
fi
echo -e "${GREEN}✓ Environment file active:${NC} ${ENV_FILE}"

# Export environment variables for Compose interpolation
set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

echo -e "   Target Backend: ${BOLD}http://${BACKEND_IP}:${BACKEND_PORT}${NC}"
echo -e "   Paranoia Level: ${BOLD}${PARANOIA_LEVEL}${NC}"
echo -e "   Inbound Anomaly Threshold: ${BOLD}${ANOMALY_INBOUND_THRESHOLD}${NC}"

# 4. Prepare Logs Directory & Permissions
echo -e "\n${BLUE}[4/5] Preparing ModSecurity audit log volume...${NC}"
LOGS_DIR="${SCRIPT_DIR}/logs"
mkdir -p "${LOGS_DIR}"
# Grant read/write access to allow container daemon (nginx/nobody) to log
chmod 777 "${LOGS_DIR}"
touch "${LOGS_DIR}/audit.log"
chmod 666 "${LOGS_DIR}/audit.log"
echo -e "${GREEN}✓ Log directory ready:${NC} ${LOGS_DIR} (permissions configured)"

# 5. Pull & Start Containers
echo -e "\n${BLUE}[5/5] Pulling and deploying ModSecurity CRS container...${NC}"
cd "${SCRIPT_DIR}"
${COMPOSE_CMD} pull
${COMPOSE_CMD} up -d

# Verify Container Health
echo -e "\n${CYAN}Verifying container status...${NC}"
sleep 2
if docker ps --format '{{.Names}}' | grep -q "modsecurity-waf-gateway"; then
    echo -e "${GREEN}${BOLD}✓ ModSecurity WAF Gateway is ACTIVE and listening on port 80.${NC}"
    echo -e "\n${BOLD}Deployment Summary:${NC}"
    echo -e "  - Reverse Proxy: http://${WAF_IP:-localhost}:80 -> http://${BACKEND_IP}:${BACKEND_PORT}"
    echo -e "  - Audit Log:     ${LOGS_DIR}/audit.log"
    echo -e "\n${BOLD}Next steps:${NC}"
    echo -e "  1. Live log monitoring:"
    echo -e "     ${CYAN}python3 ../scripts/parse-audit-logs.py --tail${NC}"
    echo -e "  2. Run automated attack simulation from testing workstation:"
    echo -e "     ${CYAN}../scripts/demo-attacks.sh --target ${WAF_IP:-192.168.1.10}${NC}"
else
    echo -e "${RED}[ERROR] Container failed to start. Showing docker logs:${NC}"
    ${COMPOSE_CMD} logs
    exit 1
fi
