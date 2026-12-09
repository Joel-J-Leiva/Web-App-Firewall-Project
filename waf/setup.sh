#!/usr/bin/env bash
# ==============================================================================
# Perimeter WAF, Deception Honeypot, UBA & Local SOC Console Setup
# Component: Raspberry Pi Perimeter Gateway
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
echo -e "${CYAN}${BOLD}   Perimeter WAF, Honeypot & Offline SOC/UBA Console Setup      ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Verify Prerequisites (Docker, Compose, OpenSSL)
echo -e "\n${BLUE}[1/6] Checking system prerequisites...${NC}"

if ! command -v docker >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] Docker is not installed or not in PATH.${NC}"
    echo -e "Install Docker on this host: curl -fsSL https://get.docker.com | sh"
    exit 1
fi
echo -e "${GREEN}✓ Docker engine detected:${NC} $(docker --version)"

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
    echo -e "${RED}[ERROR] OpenSSL is required for cryptographic PKI setup.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ OpenSSL binary detected:${NC} $(openssl version)"

# 2. Synchronize Environment Configuration (.env)
echo -e "\n${BLUE}[2/6] Checking environment configuration...${NC}"
ENV_FILE="${REPO_ROOT}/.env"
if [[ ! -f "${ENV_FILE}" ]]; then
    if [[ -f "${REPO_ROOT}/.env.example" ]]; then
        echo -e "${YELLOW}[!] Initializing .env from .env.example...${NC}"
        cp "${REPO_ROOT}/.env.example" "${ENV_FILE}"
    else
        echo -e "${RED}[ERROR] Neither .env nor .env.example found!${NC}"
        exit 1
    fi
fi
echo -e "${GREEN}✓ Configuration file active:${NC} ${ENV_FILE}"

# Ensure waf/.env relative symlink exists for direct docker compose execution
(cd "${SCRIPT_DIR}" && ln -sf ../.env .env)
echo -e "${GREEN}✓ Linked waf/.env -> ../.env${NC}"

# 3. Initialize Rule Files
echo -e "\n${BLUE}[3/6] Initializing dynamic threat feed and canary rule files...${NC}"
RULES_DIR="${SCRIPT_DIR}/rules"
mkdir -p "${RULES_DIR}"
touch "${RULES_DIR}/threat-intel-ips.txt" "${RULES_DIR}/pow-challenge-ips.txt" "${RULES_DIR}/canary-tokens.txt"
chmod 664 "${RULES_DIR}/threat-intel-ips.txt" "${RULES_DIR}/pow-challenge-ips.txt" "${RULES_DIR}/canary-tokens.txt"
echo -e "${GREEN}✓ Threat rules files active:${NC} ${RULES_DIR}"

# 4. Generate/Align Local PKI & mTLS Certificates with current WAF_IP
echo -e "\n${BLUE}[4/6] Synchronizing local PKI & mTLS certificates with WAF_IP...${NC}"
CERTS_DIR="${SCRIPT_DIR}/certs"
chmod +x "${REPO_ROOT}/scripts/generate-pki.sh"
"${REPO_ROOT}/scripts/generate-pki.sh"
echo -e "${GREEN}✓ PKI certificates synchronized:${NC} ${CERTS_DIR}/server.crt"

# The owasp/modsecurity-crs image runs nginx as the unprivileged "nginx" user
# (uid/gid 101). Bind-mounted files keep their host ownership, so a 0600
# server.key owned by the login user is unreadable inside the container and
# nginx exits at startup ("cannot load certificate key ... Permission denied").
WAF_GID=101
grant_waf_group() {
    # $1 = mode with group access, $2 = fallback mode if sudo is unavailable,
    # rest = paths. Group 101 access is preferred over world access.
    local mode="$1" fallback="$2"; shift 2
    if sudo chgrp "${WAF_GID}" "$@" 2>/dev/null && sudo chmod "${mode}" "$@"; then
        return 0
    fi
    echo -e "${YELLOW}[!] Could not chgrp to ${WAF_GID}; using mode ${fallback} on: $*${NC}"
    chmod "${fallback}" "$@"
}
grant_waf_group 0640 0644 "${CERTS_DIR}/server.key"
echo -e "${GREEN}✓ server.key readable by the WAF container (group ${WAF_GID}, mode 0640).${NC}"

# Export environment variables for Compose execution
set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

# Without iptables, Docker relays published ports through docker-proxy and the
# WAF sees every client as the bridge gateway (172.x): exemptions never match
# and one ban blocks everyone. scripts/pi-fix-network.sh switches Docker to its
# nftables backend, which keeps real client IPs.
if ! command -v iptables >/dev/null 2>&1 && ! grep -qs '"firewall-backend": *"nftables"' /etc/docker/daemon.json; then
    echo -e "${YELLOW}[!] Docker has no iptables and no nftables backend: the WAF will see every client as 172.x.${NC}"
    echo -e "${YELLOW}    Fix once with: sudo ${REPO_ROOT}/scripts/pi-fix-network.sh${NC}"
fi

# 5. Initialize Host nftables Blackhole Set (if nftables is present on host)
echo -e "\n${BLUE}[5/6] Checking host nftables hardware/kernel acceleration...${NC}"
if command -v nft >/dev/null 2>&1; then
    echo -e "  -> Initializing inet waf_defense table and blackhole set..."
    sudo nft add table inet waf_defense 2>/dev/null || true
    sudo nft 'add chain inet waf_defense prerouting { type filter hook prerouting priority -150; policy accept; }' 2>/dev/null || true
    sudo nft 'add set inet waf_defense blackhole_ipv4 { type ipv4_addr; flags dynamic, timeout; }' 2>/dev/null || true
    if ! sudo nft list chain inet waf_defense prerouting 2>/dev/null | grep -q "blackhole_ipv4"; then
        sudo nft 'add rule inet waf_defense prerouting ip saddr @blackhole_ipv4 drop' 2>/dev/null || true
    fi
    echo -e "${GREEN}✓ Kernel nftables prerouting drop hook active (priority -150).${NC}"
else
    echo -e "${YELLOW}[!] 'nft' utility not found on host. Tier-3 kernel drop will execute in container simulation mode.${NC}"
fi

# 6. Prepare ModSecurity & Honeypot Log Directory & Permissions
LOGS_DIR="${SCRIPT_DIR}/logs"
mkdir -p "${LOGS_DIR}"
chmod 775 "${LOGS_DIR}"
touch "${LOGS_DIR}/audit.log" "${LOGS_DIR}/honeypot.log" "${LOGS_DIR}/soc_telemetry.db"
chmod 664 "${LOGS_DIR}/honeypot.log" "${LOGS_DIR}/soc_telemetry.db"
# ModSecurity (uid 101) opens audit.log for writing while nginx loads its
# config; if it can't, nginx exits and the container restart-loops.
grant_waf_group 0664 0666 "${LOGS_DIR}/audit.log"
grant_waf_group 2775 0777 "${LOGS_DIR}"
# Rule lists are read by uid 101 and rewritten by the SOC console (root).
chmod 644 "${RULES_DIR}"/*.txt "${RULES_DIR}"/*.conf

# 7. Build & Launch Containers (with offline cached-image fallback)
echo -e "\n${BLUE}[6/6] Building and launching WAF, Honeypot & SOC Console stack...${NC}"
cd "${SCRIPT_DIR}"
if ! ${COMPOSE_CMD} up -d --build --force-recreate; then
    echo -e "${YELLOW}[!] Registry/build step failed (expected in air-gapped/offline mode). Launching from cached local images...${NC}"
    ${COMPOSE_CMD} up -d --no-build --force-recreate
fi

echo -e "\n${CYAN}Verifying active containers...${NC}"
sleep 4
${COMPOSE_CMD} ps

# Assert that all required services are running
REQUIRED_SERVICES=("perimeter-waf" "deception-honeypot" "soc-console")
FAILED_SERVICES=()

for svc in "${REQUIRED_SERVICES[@]}"; do
    # Strictly check running state scoped to each compose service (CodeRabbit Finding)
    RUNNING_ID="$(${COMPOSE_CMD} ps --status running -q "${svc}" 2>/dev/null || true)"
    if [[ -z "${RUNNING_ID}" ]]; then
        FAILED_SERVICES+=("${svc}")
    fi
done

if [[ ${#FAILED_SERVICES[@]} -gt 0 ]]; then
    echo -e "${RED}[ERROR] Service deployment failed! Containers not running: ${FAILED_SERVICES[*]}${NC}"
    for svc in "${FAILED_SERVICES[@]}"; do
        echo -e "${YELLOW}--- Logs for ${svc} ---${NC}"
        ${COMPOSE_CMD} logs --tail 30 "${svc}" || true
    done
    exit 1
fi

echo -e "\n${GREEN}${BOLD}✓ Perimeter Gateway deployment successful!${NC}"
echo -e "  - HTTPS WAF Gateway:     ${BOLD}https://${WAF_IP:-192.168.50.1}:${SSL_PORT:-443}/${NC}"
echo -e "  - Local SOC Dashboard:   ${BOLD}ssh -L ${SOC_PORT:-8443}:localhost:${SOC_PORT:-8443} pi5@${WAF_IP:-192.168.50.1}${NC}  then  ${BOLD}http://localhost:${SOC_PORT:-8443}/${NC} (bound to ${SOC_BIND:-127.0.0.1})"
echo -e "  - Proof-of-Work Gate:    ${BOLD}http://${WAF_IP:-192.168.50.1}/__waf_challenge${NC}"
