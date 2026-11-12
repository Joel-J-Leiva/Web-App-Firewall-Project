#!/usr/bin/env bash
# ==============================================================================
# TLS Certificate & Cryptographic Token Generator
# Component: Perimeter WAF Lab (ModSecurity TLS Termination)
# ==============================================================================
# Generates a private Root CA and issues a server certificate with dynamic SANs
# for the Raspberry Pi WAF. Also generates a 64-char hex ORIGIN_SHARED_SECRET.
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
CERTS_DIR="${REPO_ROOT}/waf/certs"

echo -e "${CYAN}${BOLD}================================================================${NC}"
echo -e "${CYAN}${BOLD}       Perimeter WAF TLS & Origin Secret Provisioning Tool      ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Verify OpenSSL is available
if ! command -v openssl >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] 'openssl' command is required but not installed.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ OpenSSL binary detected:${NC} $(openssl version)"

# 2. Synchronize and Validate .env
ENV_FILE="${REPO_ROOT}/.env"
if [[ ! -f "${ENV_FILE}" ]]; then
    if [[ -f "${REPO_ROOT}/.env.example" ]]; then
        echo -e "${YELLOW}[!] .env not found. Initializing from .env.example...${NC}"
        cp "${REPO_ROOT}/.env.example" "${ENV_FILE}"
    else
        echo -e "${RED}[ERROR] Missing both .env and .env.example!${NC}"
        exit 1
    fi
fi

# Extract or fallback WAF_IP
WAF_IP="$(grep -E '^WAF_IP=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
WAF_IP="${WAF_IP:-192.168.1.10}"

# 3. Check and Generate ORIGIN_SHARED_SECRET
CURRENT_SECRET="$(grep -E '^ORIGIN_SHARED_SECRET=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
if [[ -z "${CURRENT_SECRET}" ]] || [[ "${CURRENT_SECRET}" == "replace_with_64_char_random_hex_token" ]]; then
    echo -e "\n${BLUE}[1/3] Generating 64-character cryptographic ORIGIN_SHARED_SECRET...${NC}"
    NEW_SECRET="$(openssl rand -hex 32)"
    # Replace in .env
    if grep -q '^ORIGIN_SHARED_SECRET=' "${ENV_FILE}"; then
        sed -i "s|^ORIGIN_SHARED_SECRET=.*|ORIGIN_SHARED_SECRET=${NEW_SECRET}|" "${ENV_FILE}"
    else
        echo "ORIGIN_SHARED_SECRET=${NEW_SECRET}" >> "${ENV_FILE}"
    fi
    echo -e "${GREEN}✓ Generated and injected new ORIGIN_SHARED_SECRET into .env:${NC} ${NEW_SECRET:0:16}... (64 hex characters)"
else
    echo -e "${GREEN}✓ Active ORIGIN_SHARED_SECRET found in .env.${NC}"
fi

# 4. Prepare Certificates Directory
mkdir -p "${CERTS_DIR}"
chmod 700 "${CERTS_DIR}"
cd "${CERTS_DIR}"

# 5. Generate Root CA (if not already present)
if [[ -f "rootCA.key" ]] && [[ -f "rootCA.crt" ]]; then
    echo -e "\n${YELLOW}[2/3] Existing Root CA found. Preserving:${NC} rootCA.crt"
else
    echo -e "\n${BLUE}[2/3] Generating private Root Certificate Authority (CA)...${NC}"
    openssl genrsa -out "rootCA.key" 4096
    chmod 600 "rootCA.key"

    MSYS_NO_PATHCONV=1 openssl req -x509 -new -nodes -key "rootCA.key" -sha256 -days 3650 \
        -out "rootCA.crt" \
        -subj "/C=US/ST=Cybersecurity/L=PerimeterLab/O=WAF-Defense/OU=SecurityOperations/CN=WAF-Root-CA"
    chmod 644 "rootCA.crt"
    echo -e "${GREEN}✓ Root CA created successfully:${NC} ${CERTS_DIR}/rootCA.crt (valid for 10 years)"
fi

# 6. Generate Server TLS Key and Signed Certificate with SANs
echo -e "\n${BLUE}[3/3] Generating TLS Server Certificate with Subject Alternative Names (SANs)...${NC}"
echo -e "   Configuring SANs for: ${BOLD}localhost, waf.local, 127.0.0.1, ${WAF_IP}${NC}"

openssl genrsa -out "server.key" 2048
chmod 600 "server.key"

MSYS_NO_PATHCONV=1 openssl req -new -key "server.key" -out "server.csr" \
    -subj "/C=US/ST=Cybersecurity/L=PerimeterLab/O=WAF-Defense/OU=PerimeterGateway/CN=${WAF_IP}"

# Build X.509 V3 extension file
cat > "server_ext.cnf" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
DNS.2 = waf.local
IP.1 = 127.0.0.1
IP.2 = ${WAF_IP}
EOF

# Sign the server certificate using the local Root CA
openssl x509 -req -in "server.csr" -CA "rootCA.crt" -CAkey "rootCA.key" -CAcreateserial \
    -out "server.crt" -days 825 -sha256 -extfile "server_ext.cnf"
chmod 644 "server.crt"

# Cleanup temporary files
rm -f "server.csr" "server_ext.cnf" "rootCA.srl"

echo -e "${GREEN}✓ Server TLS Certificate issued:${NC} ${CERTS_DIR}/server.crt"
echo -e "\n${CYAN}${BOLD}Summary of Generated Artifacts:${NC}"
echo -e "  - Root CA Public Cert: ${BOLD}${CERTS_DIR}/rootCA.crt${NC}"
echo -e "  - Server TLS Key:      ${BOLD}${CERTS_DIR}/server.key${NC} (mode 0600)"
echo -e "  - Server TLS Cert:     ${BOLD}${CERTS_DIR}/server.crt${NC} (mode 0644)"
echo -e "  - Subject Alt Names:   DNS:localhost, DNS:waf.local, IP:127.0.0.1, IP:${WAF_IP}"
echo -e "\n${GREEN}${BOLD}✓ TLS setup complete. WAF is ready for HTTPS (port 443) termination.${NC}"
