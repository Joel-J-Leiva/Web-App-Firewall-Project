#!/usr/bin/env bash
# ==============================================================================
# Read-only lab diagnostics (run on the Pi, as pi5). Changes nothing.
# From the presenter laptop on WAF-Lab-Net:
#   Get-Content scripts\pi-diag.sh | ssh pi5@192.168.50.1 "tr -d '\r' | bash -s" > pi-diag.txt
# ==============================================================================
REPO="${HOME}/Web-App-Firewall-Project"
section() { printf '\n===== %s =====\n' "$1"; }

section "time / versions"
date
docker version --format 'docker {{.Server.Version}} api {{.Server.APIVersion}}' 2>&1
cat /etc/docker/daemon.json 2>/dev/null || echo "(no /etc/docker/daemon.json)"
command -v iptables >/dev/null && echo "iptables: $(command -v iptables)" || echo "iptables: NOT INSTALLED"
echo "docker-proxy processes: $(pgrep -c docker-proxy || true)"
pgrep -a docker-proxy | head -5

section "containers"
docker ps --format '{{.Names}}\t{{.Status}}\t{{.Ports}}'

section "client IPs nginx sees (last 8 UBA log lines)"
docker exec perimeter-waf sh -c 'tail -n 8 /var/log/nginx/uba_access.log' 2>&1 | cut -c1-220

section "exempt IPs"
grep '^UBA_EXEMPT_IPS' "${REPO}/.env"
docker exec soc-console printenv UBA_EXEMPT_IPS 2>&1

section "rule lists"
for f in threat-intel-ips.txt pow-challenge-ips.txt; do
    echo "--- ${f}"; ls -l "${REPO}/waf/rules/${f}"; grep -v '^#' "${REPO}/waf/rules/${f}" | grep -v '^$' | tail -10
done

section "ModSecurity engine state inside perimeter-waf"
docker exec perimeter-waf sh -c 'id; ls -ld /etc/modsecurity.d; grep -Hn "SecRuleEngine" /etc/modsecurity.d/*.conf' 2>&1

section "soc-console -> Docker API (what ban/mode use)"
docker exec soc-console python -c "
import docker
c = docker.from_env()
print('client api', c.api.api_version, '| server', c.version().get('ApiVersion'))
r = c.containers.get('perimeter-waf').exec_run('nginx -t')
print('exec nginx -t exit', r.exit_code, r.output.decode()[-300:])
" 2>&1 | tail -8

section "soc-console log (last 40)"
docker logs --tail 40 soc-console 2>&1 | cut -c1-240

section "perimeter-waf log (last 15)"
docker logs --tail 15 perimeter-waf 2>&1 | cut -c1-240

section "hotspot security (WAF-Lab-Net)"
nmcli -f 802-11-wireless.band,802-11-wireless.channel,802-11-wireless.powersave,802-11-wireless-security.key-mgmt,802-11-wireless-security.proto,802-11-wireless-security.pairwise,802-11-wireless-security.group,802-11-wireless-security.pmf connection show WAF-Lab-Net 2>&1
iw dev wlan0 info 2>/dev/null | grep -E 'type|channel|txpower'
journalctl -b --no-pager -u NetworkManager 2>/dev/null | grep -iE 'wlan0|disassoc|deauth|group' | tail -15

section "backend link"
nmcli -t -f NAME,DEVICE connection show --active
curl -s -m 5 -o /dev/null -w "origin %{http_code}\n" http://10.0.0.2:3000/
