#!/usr/bin/env bash
# ==============================================================================
# Self-Contained Wireless Access Point (Hotspot) Setup Script
# Component: Isolated Origin Laptop (Ubuntu Server 24.04 LTS)
# ==============================================================================
# Configures the laptop to broadcast a dedicated local WPA2-PSK Wi-Fi network:
#   1. Sets static IP (192.168.50.1/24) via systemd-networkd
#   2. Runs hostapd for 802.11g/n 2.4 GHz WPA2-PSK broadcast
#   3. Runs dnsmasq providing local DHCP (192.168.50.50-100) and DNS
#   4. Enables optional NAT masquerade if wired Ethernet uplink is connected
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
echo -e "${CYAN}${BOLD}   WAF Lab - Laptop Wireless Access Point (Hotspot) Setup       ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Root Privilege Enforcement
if [[ ${EUID} -ne 0 ]]; then
    echo -e "${RED}[ERROR] This script must be executed with root privileges.${NC}"
    echo -e "Please re-run using sudo:"
    echo -e "  sudo $0 $@"
    exit 1
fi

# 2. Parse CLI Options
CLI_IFACE=""
CLI_SSID=""
CLI_PASS=""
CLI_IP=""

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
        --help|-h)
            echo "Usage: sudo $0 [OPTIONS]"
            echo "Options:"
            echo "  --iface, -i <name>    Wireless interface (e.g. wlan0, wlp2s0)"
            echo "  --ssid, -s <ssid>     Wireless SSID (default from .env or WAF-Lab-Net)"
            echo "  --password, -p <pass> WPA2 Passphrase (minimum 8 characters)"
            echo "  --ip <ip_address>     Hotspot Gateway IP (default: 192.168.50.1)"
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
BACKEND_IP="${CLI_IP}"

if [[ -n "${ENV_FILE}" ]]; then
    if [[ -z "${AP_SSID}" ]]; then
        AP_SSID="$(grep -E '^AP_SSID=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
    fi
    if [[ -z "${AP_PASSWORD}" ]]; then
        AP_PASSWORD="$(grep -E '^AP_PASSWORD=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
    fi
    if [[ -z "${BACKEND_IP}" ]]; then
        BACKEND_IP="$(grep -E '^BACKEND_IP=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
    fi
fi

# Apply Default Fallbacks
AP_SSID="${AP_SSID:-WAF-Lab-Net}"
AP_PASSWORD="${AP_PASSWORD:-waflab2026}"
BACKEND_IP="${BACKEND_IP:-192.168.50.1}"

# Validate Password Length (WPA2 requirement: >= 8 characters)
if [[ ${#AP_PASSWORD} -lt 8 ]]; then
    echo -e "${RED}[ERROR] AP_PASSWORD must be at least 8 characters long (got ${#AP_PASSWORD}).${NC}"
    exit 1
fi

echo -e "\n${BLUE}[1/7] Configuration Parameters:${NC}"
echo -e "  - Hotspot SSID:       ${BOLD}${AP_SSID}${NC}"
echo -e "  - Hotspot Passphrase: ${BOLD}${AP_PASSWORD}${NC} (${#AP_PASSWORD} characters)"
echo -e "  - Laptop Gateway IP:  ${BOLD}${BACKEND_IP}/24${NC}"

# 4. Detect and Validate Wireless Interface
echo -e "\n${BLUE}[2/7] Detecting wireless hardware interface...${NC}"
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

if [[ -z "${WLAN_IFACE}" ]]; then
    echo -e "${RED}[ERROR] No wireless interface detected on this system.${NC}"
    echo -e "Connect a compatible Wi-Fi card or specify manually via: sudo $0 --iface <wlan0>"
    exit 1
fi
echo -e "${GREEN}✓ Wireless interface detected:${NC} ${BOLD}${WLAN_IFACE}${NC}"

# Unblock Wi-Fi via rfkill
if command -v rfkill >/dev/null 2>&1; then
    rfkill unblock wifi 2>/dev/null || true
    echo -e "${GREEN}✓ rfkill: Wi-Fi radios unblocked.${NC}"
fi

# Ensure interface link state is up
ip link set "${WLAN_IFACE}" up 2>/dev/null || true

# 5. Verify Package Prerequisites
echo -e "\n${BLUE}[3/7] Verifying required software packages (hostapd, dnsmasq, iw)...${NC}"
MISSING_PKGS=()
for pkg in hostapd dnsmasq iw; do
    if ! dpkg -s "${pkg}" >/dev/null 2>&1; then
        MISSING_PKGS+=("${pkg}")
    fi
done

if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    echo -e "${YELLOW}[!] Installing missing packages:${NC} ${MISSING_PKGS[*]}..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y --no-install-recommends "${MISSING_PKGS[@]}"
    echo -e "${GREEN}✓ Packages installed successfully.${NC}"
else
    echo -e "${GREEN}✓ All prerequisite packages are installed.${NC}"
fi

# Verify AP Mode Capability in Driver
if command -v iw >/dev/null 2>&1; then
    if iw list 2>/dev/null | grep -A 10 "Supported interface modes" | grep -q "AP"; then
        echo -e "${GREEN}✓ Wireless driver confirmed to support Access Point (AP) mode.${NC}"
    else
        echo -e "${YELLOW}[WARNING] AP mode not explicitly advertised in 'iw list'. Proceeding with hostapd...${NC}"
    fi
fi

# 6. Configure Static IP via systemd-networkd (avoids Netplan wifis access-points requirement)
echo -e "\n${BLUE}[4/7] Configuring static IP on ${WLAN_IFACE} (/etc/systemd/network/10-waf-ap.network)...${NC}"
LEGACY_NETPLAN_FILE="/etc/netplan/99-waf-ap.yaml"
if [[ -f "${LEGACY_NETPLAN_FILE}" ]]; then
    rm -f "${LEGACY_NETPLAN_FILE}"
    netplan apply 2>/dev/null || true
    echo -e "${YELLOW}[!] Removed legacy Netplan override (${LEGACY_NETPLAN_FILE}).${NC}"
fi

# Prevent NetworkManager from interfering with hostapd if installed/running
if [[ -d "/etc/NetworkManager/conf.d" ]]; then
    NM_UNMANAGED_CONF="/etc/NetworkManager/conf.d/99-waf-ap-unmanaged.conf"
    cat > "${NM_UNMANAGED_CONF}" <<EOF
[keyfile]
unmanaged-devices=interface-name:${WLAN_IFACE}
EOF
    if systemctl is-active --quiet NetworkManager 2>/dev/null; then
        systemctl reload NetworkManager 2>/dev/null || systemctl restart NetworkManager 2>/dev/null || true
    fi
fi

mkdir -p /etc/systemd/network
NETWORKD_FILE="/etc/systemd/network/10-waf-ap.network"
cat > "${NETWORKD_FILE}" <<EOF
[Match]
Name=${WLAN_IFACE}

[Network]
Address=${BACKEND_IP}/24
ConfigureWithoutCarrier=yes
IgnoreCarrierLoss=yes
EOF

chmod 644 "${NETWORKD_FILE}"
systemctl enable systemd-networkd 2>/dev/null || true
systemctl restart systemd-networkd 2>/dev/null || true
echo -e "${GREEN}✓ systemd-networkd configured: ${WLAN_IFACE} bound to ${BACKEND_IP}/24.${NC}"

# Ensure interface address and link state are applied immediately
ip link set "${WLAN_IFACE}" up 2>/dev/null || true
ip addr replace "${BACKEND_IP}/24" dev "${WLAN_IFACE}" 2>/dev/null || true

# 7. Configure hostapd (WPA2-PSK 2.4GHz 802.11g/n)
echo -e "\n${BLUE}[5/7] Configuring hostapd daemon (/etc/hostapd/hostapd.conf)...${NC}"
HOSTAPD_CONF="/etc/hostapd/hostapd.conf"

cat > "${HOSTAPD_CONF}" <<EOF
# WAF Security Lab Wireless Access Point Configuration
interface=${WLAN_IFACE}
driver=nl80211
ssid=${AP_SSID}
hw_mode=g
channel=6
ieee80211n=1
wmm_enabled=1
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
wpa=2
wpa_passphrase=${AP_PASSWORD}
wpa_key_mgmt=WPA-PSK
wpa_pairwise=TKIP
rsn_pairwise=CCMP
EOF

chmod 600 "${HOSTAPD_CONF}"

# Update /etc/default/hostapd to point to the configuration
if [[ -f "/etc/default/hostapd" ]]; then
    if grep -q '^DAEMON_CONF=' "/etc/default/hostapd"; then
        sed -i 's|^DAEMON_CONF=.*|DAEMON_CONF="/etc/hostapd/hostapd.conf"|' "/etc/default/hostapd"
    else
        echo 'DAEMON_CONF="/etc/hostapd/hostapd.conf"' >> "/etc/default/hostapd"
    fi
fi

# 8. Configure dnsmasq (DHCP & DNS)
echo -e "\n${BLUE}[6/7] Configuring dnsmasq DHCP/DNS server (/etc/dnsmasq.d/waf-ap.conf)...${NC}"
DNSMASQ_CONF="/etc/dnsmasq.d/waf-ap.conf"

cat > "${DNSMASQ_CONF}" <<EOF
# WAF Security Lab Hotspot DHCP & DNS Configuration
interface=${WLAN_IFACE}
bind-interfaces
except-interface=lo
listen-address=${BACKEND_IP}
dhcp-range=192.168.50.50,192.168.50.100,255.255.255.0,12h
dhcp-option=3,${BACKEND_IP}
dhcp-option=6,${BACKEND_IP}
# Upstream resolvers if internet connected
server=1.1.1.1
server=8.8.8.8
EOF

chmod 644 "${DNSMASQ_CONF}"

# 9. Optional Wired Uplink NAT Masquerading & Forwarding
echo -e "\n${BLUE}[7/7] Checking for wired internet uplink...${NC}"
UPLINK_IFACE="$(ip -4 route show default 2>/dev/null | awk '{print $5}' | head -n 1 || true)"

if [[ -n "${UPLINK_IFACE}" ]] && [[ "${UPLINK_IFACE}" != "${WLAN_IFACE}" ]]; then
    echo -e "  -> Active wired uplink detected: ${BOLD}${UPLINK_IFACE}${NC}"
    echo -e "  -> Enabling IPv4 forwarding and iptables NAT masquerading..."
    sysctl -w net.ipv4.ip_forward=1 >/dev/null
    
    mkdir -p /etc/sysctl.d
    echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-waf-forward.conf
    
    if command -v iptables >/dev/null 2>&1; then
        iptables -t nat -C POSTROUTING -o "${UPLINK_IFACE}" -j MASQUERADE 2>/dev/null || \
            iptables -t nat -A POSTROUTING -o "${UPLINK_IFACE}" -j MASQUERADE
        iptables -C FORWARD -i "${UPLINK_IFACE}" -o "${WLAN_IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
            iptables -A FORWARD -i "${UPLINK_IFACE}" -o "${WLAN_IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT
        iptables -C FORWARD -i "${WLAN_IFACE}" -o "${UPLINK_IFACE}" -j ACCEPT 2>/dev/null || \
            iptables -A FORWARD -i "${WLAN_IFACE}" -o "${UPLINK_IFACE}" -j ACCEPT
        echo -e "${GREEN}✓ Internet forwarding enabled: Pi can update while wired.${NC}"
    fi
else
    echo -e "  -> ${YELLOW}[OFFLINE MODE] No external uplink detected. Running 100% air-gapped local Wi-Fi.${NC}"
fi

# 10. Start and Enable Services
echo -e "\n${BLUE}Activating Hotspot Daemons (hostapd & dnsmasq)...${NC}"
systemctl unmask hostapd 2>/dev/null || true
systemctl enable hostapd dnsmasq 2>/dev/null || true

systemctl restart dnsmasq
systemctl restart hostapd

sleep 2

# Status verification
HOSTAPD_ACTIVE="$(systemctl is-active hostapd 2>/dev/null || echo 'inactive')"
DNSMASQ_ACTIVE="$(systemctl is-active dnsmasq 2>/dev/null || echo 'inactive')"

echo -e "\n${CYAN}----------------------------------------------------------------${NC}"
echo -e "Service Status Summary:"
if [[ "${HOSTAPD_ACTIVE}" == "active" ]]; then
    echo -e "  - hostapd (Wi-Fi AP):   ${GREEN}${BOLD}ACTIVE (Broadcasting '${AP_SSID}')${NC}"
else
    echo -e "  - hostapd (Wi-Fi AP):   ${RED}${BOLD}${HOSTAPD_ACTIVE}${NC}"
fi

if [[ "${DNSMASQ_ACTIVE}" == "active" ]]; then
    echo -e "  - dnsmasq (DHCP/DNS):   ${GREEN}${BOLD}ACTIVE (Serving 192.168.50.50-100)${NC}"
else
    echo -e "  - dnsmasq (DHCP/DNS):   ${RED}${BOLD}${DNSMASQ_ACTIVE}${NC}"
fi
echo -e "${CYAN}----------------------------------------------------------------${NC}"

# Show active stations
echo -e "\nActive Connected Stations (${WLAN_IFACE}):"
if command -v iw >/dev/null 2>&1; then
    iw dev "${WLAN_IFACE}" station dump || true
fi

echo -e "\n${GREEN}${BOLD}✓ Wireless Access Point deployment complete!${NC}"
echo -e "Next Step on Raspberry Pi:"
echo -e "  Run ${BOLD}sudo ./network/connect-pi-wifi.sh${NC} to connect to ${BOLD}${AP_SSID}${NC} with IP ${BOLD}192.168.50.10${NC}."
