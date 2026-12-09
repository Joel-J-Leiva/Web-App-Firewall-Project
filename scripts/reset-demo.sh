#!/usr/bin/env bash
# ==============================================================================
# Reset the WAF lab to a clean demo state (run on the Raspberry Pi).
# ==============================================================================
# - Restores the seed threat-intel / PoW / canary lists from git (drops every
#   IP and canary the UBA engine or honeypot added during earlier runs)
# - Flushes the kernel nftables blackhole set (un-drops banned laptops)
# - Recreates perimeter-waf (clears ModSecurity IP/session counters) and
#   recreates soc-console (clears in-memory UBA risk profiles, reloads .env)
# - Waits for the WAF and prints its logs if it fails to come up
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WAF_DIR="${REPO_ROOT}/waf"

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'

if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
else
    COMPOSE=(docker-compose)
fi

echo "[1/4] Restoring seed rule lists from git..."
git -C "${REPO_ROOT}" checkout -- \
    waf/rules/threat-intel-ips.txt \
    waf/rules/pow-challenge-ips.txt \
    waf/rules/canary-tokens.txt \
    waf/rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf \
    waf/rules/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf
chmod 644 "${WAF_DIR}"/rules/*.txt "${WAF_DIR}"/rules/*.conf
rm -f "${WAF_DIR}/logs/new_canaries.queue"

echo "[2/4] Flushing kernel blackhole set..."
if command -v nft >/dev/null 2>&1 && sudo nft list set inet waf_defense blackhole_ipv4 >/dev/null 2>&1; then
    sudo nft flush set inet waf_defense blackhole_ipv4
    echo -e "${GREEN}✓ blackhole_ipv4 flushed${NC}"
else
    echo -e "${YELLOW}[!] nftables set not present; skipping${NC}"
fi

echo "[3/4] Recreating perimeter-waf and soc-console..."
cd "${WAF_DIR}"
# Recreate (not just restart) so edits to ../.env such as UBA_EXEMPT_IPS or
# SOC_ADMIN_TOKEN take effect; `compose restart` keeps the old environment.
"${COMPOSE[@]}" up -d --no-build --force-recreate perimeter-waf soc-console

echo "[4/4] Waiting for the WAF to stay up..."
sleep 8
state="$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' perimeter-waf 2>/dev/null || echo 'missing 0')"
if [[ "${state}" == running\ 0 ]]; then
    echo -e "${GREEN}✓ perimeter-waf is running. Lab reset complete.${NC}"
    "${COMPOSE[@]}" ps
else
    echo -e "${RED}[ERROR] perimeter-waf is not healthy (${state}). Last log lines:${NC}"
    docker logs --tail 30 perimeter-waf 2>&1 || true
    exit 1
fi
