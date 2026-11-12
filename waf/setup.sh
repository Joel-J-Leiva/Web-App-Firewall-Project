#!/usr/bin/env bash
# ==============================================================================
# Advanced Perimeter WAF & Live SOC Dashboard Deployment Script
# Component: Raspberry Pi / Linux Perimeter Gateway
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
echo -e "${CYAN}${BOLD}   Perimeter WAF Gateway & SOC Operations Center Provisioning   ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Verify Prerequisites (Docker, Compose, OpenSSL)
echo -e "\n${BLUE}[1/5] Checking engine prerequisites...${NC}"

if ! command -v docker >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] Docker is not installed or not in PATH.${NC}"
    echo -e "Install Docker on this host: curl -fsSL https://get.docker.com | sh"
    exit 1
fi
echo -e "${GREEN}✓ Docker engine is installed:${NC} $(docker --version)"

COMPOSE_CMD=""
if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_CMD="docker-compose"
else
    echo -e "${RED}[ERROR] Docker Compose plugin or binary not found.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Compose utility detected:${NC} ${COMPOSE_CMD}"

if ! command -v openssl >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] OpenSSL is required for cryptographic setup.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ OpenSSL binary detected:${NC} $(openssl version)"

# 2. Synchronize Environment Configuration (.env)
echo -e "\n${BLUE}[2/5] Checking environment configuration...${NC}"
ENV_FILE="${REPO_ROOT}/.env"
if [[ ! -f "${ENV_FILE}" ]]; then
    if [[ -f "${REPO_ROOT}/.env.example" ]]; then
        echo -e "${YELLOW}[!] Initializing .env from .env.example...${NC}"
        cp "${REPO_ROOT}/.env.example" "${ENV_FILE}"
    else
        echo -e "${RED}[ERROR] Neither .env nor .env.example could be found.${NC}"
        exit 1
    fi
fi
echo -e "${GREEN}✓ Configuration file active:${NC} ${ENV_FILE}"

# 3. Check and Generate TLS Certificates
echo -e "\n${BLUE}[3/5] Verifying TLS certificates & cryptographic tokens...${NC}"
CERTS_DIR="${SCRIPT_DIR}/certs"
if [[ ! -f "${CERTS_DIR}/server.crt" ]] || [[ ! -f "${CERTS_DIR}/server.key" ]]; then
    echo -e "${YELLOW}[!] TLS certificates not detected. Invoking generate-certs.sh...${NC}"
    chmod +x "${REPO_ROOT}/scripts/generate-certs.sh"
    "${REPO_ROOT}/scripts/generate-certs.sh"
else
    echo -e "${GREEN}✓ TLS certificates verified:${NC} ${CERTS_DIR}/server.crt"
fi

# Export environment variables for Compose execution
set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

# 4. Prepare ModSecurity Audit Log Directory & Permissions
echo -e "\n${BLUE}[4/5] Preparing ModSecurity audit log volume...${NC}"
LOGS_DIR="${SCRIPT_DIR}/logs"
mkdir -p "${LOGS_DIR}"
chmod 777 "${LOGS_DIR}"
touch "${LOGS_DIR}/audit.log"
chmod 666 "${LOGS_DIR}/audit.log"
echo -e "${GREEN}✓ Log directory initialized:${NC} ${LOGS_DIR}"

# 5. Build & Launch Containers
echo -e "\n${BLUE}[5/5] Building and launching WAF + SOC Dashboard stack...${NC}"
cd "${SCRIPT_DIR}"
${COMPOSE_CMD} up -d --build

echo -e "\n${CYAN}Verifying running services...${NC}"
sleep 3
${COMPOSE_CMD} ps

echo -e "\n${GREEN}${BOLD}✓ Deployment Complete!${NC}"
echo -e "----------------------------------------------------------------"
echo -e "  - HTTPS Perimeter Gateway: ${BOLD}https://${WAF_IP:-192.168.1.10}:443${NC} (HTTP port 80 redirects to 443)"
echo -e "  - Live SOC Dashboard:      ${BOLD}http://${WAF_IP:-192.168.1.10}:${SOC_DASHBOARD_PORT:-8443}${NC}"
echo -e "  - Target Origin Upstream:  ${BOLD}http://${BACKEND_IP}:${BACKEND_PORT}${NC}"
echo -e "  - Active Paranoia Level:   ${BOLD}PL${PARANOIA_LEVEL:-2}${NC}"
echo -e "----------------------------------------------------------------"
echo -e "\nRun the Purple-Team automated assessment suite:"
echo -e "  ${CYAN}python3 ../scripts/purple-team-suite.py${NC}\n"
