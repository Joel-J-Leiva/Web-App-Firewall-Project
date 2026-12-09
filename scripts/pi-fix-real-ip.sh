#!/usr/bin/env bash
# ==============================================================================
# Keep real client IPs at the WAF (run with sudo on the Pi). Does NOT restart
# the hotspot, so your SSH session stays up.
#
# NetworkManager's hotspot ("ipv4.method shared") adds an nftables masquerade
# for 192.168.50.0/24 to any other subnet. Traffic DNAT'd to the WAF container
# (172.18.x) is therefore source-NAT'd to the bridge gateway 172.18.0.1, and
# the WAF sees every client as 172.18.0.1. The lab is offline by design, so
# hotspot clients need no NAT: disable NM's firewall rules (DHCP still works).
#
# From the laptop (on WAF-Lab-Net):
#   scp scripts\pi-fix-real-ip.sh pi5@192.168.50.1:
#   ssh -t pi5@192.168.50.1 "tr -d '\r' < pi-fix-real-ip.sh > realip.sh && sudo bash realip.sh"
# ==============================================================================
set -euo pipefail
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; RED='\033[0;31m'; NC='\033[0m'
[[ ${EUID} -eq 0 ]] || { echo -e "${RED}Run with sudo.${NC}"; exit 1; }

echo -e "${CYAN}[1/3] Persist: NetworkManager adds no firewall/NAT rules from next start...${NC}"
printf '[main]\nfirewall-backend=none\n' > /etc/NetworkManager/conf.d/99-waf-no-nm-firewall.conf
echo -e "${GREEN}✓ /etc/NetworkManager/conf.d/99-waf-no-nm-firewall.conf${NC}"

echo -e "${CYAN}[2/3] Live: removing NetworkManager's shared-mode NAT tables...${NC}"
nft list tables
found=0
while read -r _ family name; do
    [[ "${name}" == nm-shared* ]] || continue
    found=1
    echo "--- ${family} ${name} (before delete):"
    nft list table "${family}" "${name}" | grep -E 'masquerade|chain' || true
    nft delete table "${family}" "${name}"
    echo -e "${GREEN}✓ deleted ${family} ${name}${NC}"
done < <(nft list tables)
if [[ ${found} -eq 0 ]]; then
    echo -e "${YELLOW}[!] No nm-shared table found. Masquerade rules present:${NC}"
    nft list ruleset | grep -nE 'table|masquerade|snat' || true
fi

echo -e "${CYAN}[3/3] Remaining masquerade/snat rules (want none for 192.168.50.0/24):${NC}"
nft list ruleset | grep -nE 'masquerade|snat' || echo "  none"
echo -e "\n${GREEN}Done. From the laptop: curl.exe -k -s -o NUL \"https://192.168.50.1/?iptest=2\"${NC}"
echo -e "${GREEN}then: docker exec perimeter-waf tail -n 1 /var/log/nginx/uba_access.log  (want 192.168.50.146)${NC}"
