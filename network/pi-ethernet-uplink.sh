#!/usr/bin/env bash
# ==============================================================================
# Raspberry Pi 5 - Temporary Internet Uplink over Ethernet (for git pull)
# ==============================================================================
# The lab is offline by design: wlan0 is the WAF-Lab-Net hotspot and eth0 is
# the 10.0.0.0/24 backhaul to the backend laptop. To update the repo, plug the
# Pi's Ethernet cable into your Windows laptop and run
# network/laptop-ethernet-share.ps1 there (Windows Internet Connection Sharing
# puts the laptop at 192.168.137.1 and NATs the link to its Wi-Fi internet).
#
# This script adds 192.168.137.50/24 + a default route via 192.168.137.1 to the
# existing 'waf-wired' profile. 10.0.0.1 stays on eth0 the whole time, so an SSH
# session to 10.0.0.1 survives the switch.
#
# Usage (from the repo root on the Pi):
#   sudo ./network/pi-ethernet-uplink.sh on       # add the uplink, test internet
#   sudo ./network/pi-ethernet-uplink.sh pull     # on + git pull (as repo owner)
#   sudo ./network/pi-ethernet-uplink.sh off      # back to the offline lab config
#   sudo ./network/pi-ethernet-uplink.sh status
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

CON_NAME="waf-wired"
ETH_IFACE="${ETH_IFACE:-eth0}"
LAB_ADDR="10.0.0.1/24"
UPLINK_ADDR="192.168.137.50/24"   # inside the Windows ICS subnet
UPLINK_GW="192.168.137.1"         # Windows ICS host address (fixed by Windows)
UPLINK_DNS="192.168.137.1 1.1.1.1"

usage() {
    sed -n '15,19p' "$0" | sed 's/^# \{0,1\}//'
}

if [[ ${EUID} -ne 0 ]]; then
    echo -e "${RED}[ERROR] Run with sudo: sudo $0 ${*:-on}${NC}"
    exit 1
fi

if ! nmcli -t -f NAME connection show | grep -qx "${CON_NAME}"; then
    echo -e "${RED}[ERROR] NetworkManager profile '${CON_NAME}' not found.${NC}"
    echo -e "Run 'sudo ./network/setup-pi-network.sh' first."
    exit 1
fi

apply_profile() {
    # reapply keeps the link up (no SSH drop); fall back to a full re-activation.
    nmcli device reapply "${ETH_IFACE}" >/dev/null 2>&1 \
        || nmcli connection up "${CON_NAME}" >/dev/null 2>&1 \
        || echo -e "${YELLOW}[!] Profile saved; it will apply when the ${ETH_IFACE} cable has link.${NC}"
}

show_status() {
    echo -e "${CYAN}${CON_NAME} profile:${NC}"
    nmcli -g ipv4.addresses,ipv4.gateway,ipv4.dns connection show "${CON_NAME}" | paste -sd ' ' \
        | awk '{print "  addresses/gateway/dns: " $0}'
    echo -e "${CYAN}${ETH_IFACE} live addresses:${NC}"
    ip -4 -brief addr show "${ETH_IFACE}" 2>/dev/null | sed 's/^/  /' || echo "  (no ${ETH_IFACE})"
    echo -e "${CYAN}Default route:${NC}"
    ip route show default | sed 's/^/  /' || true
}

uplink_on() {
    echo -e "${CYAN}[1/2] Adding internet uplink to '${CON_NAME}' (${LAB_ADDR} is kept)...${NC}"
    nmcli connection modify "${CON_NAME}" \
        ipv4.addresses "${LAB_ADDR},${UPLINK_ADDR}" \
        ipv4.gateway "${UPLINK_GW}" \
        ipv4.dns "${UPLINK_DNS}"
    apply_profile

    echo -e "${CYAN}[2/2] Waiting for internet through ${UPLINK_GW} (up to 30s)...${NC}"
    for _ in $(seq 1 15); do
        if ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1; then
            if getent hosts github.com >/dev/null 2>&1; then
                echo -e "${GREEN}✓ Internet and DNS reachable via ${UPLINK_GW}.${NC}"
                return 0
            fi
        fi
        sleep 2
    done
    echo -e "${RED}[ERROR] No internet via ${UPLINK_GW}.${NC}"
    echo -e "Check that: the cable goes Pi eth0 -> Windows laptop; laptop-ethernet-share.ps1 -Mode Share"
    echo -e "ran as Administrator; and the laptop's Wi-Fi is on a network with internet (not WAF-Lab-Net)."
    return 1
}

uplink_off() {
    echo -e "${CYAN}Restoring offline lab config on '${CON_NAME}' (${LAB_ADDR} only)...${NC}"
    nmcli connection modify "${CON_NAME}" \
        ipv4.addresses "${LAB_ADDR}" \
        ipv4.gateway "" \
        ipv4.dns ""
    apply_profile
    echo -e "${GREEN}✓ Uplink removed. Plug the cable back into the backend laptop.${NC}"
}

repo_pull() {
    local owner
    owner="$(stat -c %U "${REPO_ROOT}")"
    echo -e "${CYAN}Pulling ${REPO_ROOT} as ${owner}...${NC}"
    # --autostash keeps local edits (e.g. .env-adjacent tweaks) across the pull.
    # Runtime rule lists are restored from git by scripts/reset-demo.sh anyway.
    if sudo -u "${owner}" git -C "${REPO_ROOT}" pull --ff-only --autostash; then
        echo -e "${GREEN}✓ Repo updated:${NC} $(sudo -u "${owner}" git -C "${REPO_ROOT}" log -1 --oneline)"
    else
        echo -e "${RED}[ERROR] git pull failed. Inspect with: git -C ${REPO_ROOT} status${NC}"
        echo -e "If runtime rule files conflict: git -C ${REPO_ROOT} checkout -- waf/rules && git -C ${REPO_ROOT} pull"
        return 1
    fi
}

case "${1:-on}" in
    on)     uplink_on; show_status ;;
    pull)
        uplink_on
        repo_pull
        echo -e "\n${BOLD}Next:${NC} cd ${REPO_ROOT}/waf && ./setup.sh && cd .. && ./scripts/reset-demo.sh"
        echo -e "      (run them now while online so image builds can download)"
        echo -e "      then: sudo ./network/pi-ethernet-uplink.sh off  and re-cable to the backend laptop."
        ;;
    off)    uplink_off; show_status ;;
    status) show_status ;;
    -h|--help|help) usage ;;
    *)      echo -e "${RED}[ERROR] Unknown command: $1${NC}"; usage; exit 1 ;;
esac
