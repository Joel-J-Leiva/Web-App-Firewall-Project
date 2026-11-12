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
        # Use python or sed to replace cleanly cross-platform
        python3 -c "
with open('${ENV_FILE}', 'r') as f:
    content = f.read()
import re
updated = re.sub(r'^ORIGIN_SHARED_SECRET=.*$', 'ORIGIN_SHARED_SECRET=${NEW_SECRET}', content, flags=re.MULTILINE)
with open('${ENV_FILE}', 'w') as f:
    f.write(updated)
"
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

# 5. Generate Root CA (if not already present)
ROOT_KEY="${CERTS_DIR}/rootCA.key"
ROOT_CRT="${CERTS_DIR}/rootCA.crt"

if [[ -f "${ROOT_KEY}" ]] && [[ -f "${ROOT_CRT}" ]]; then
    echo -e "\n${YELLOW}[2/3] Existing Root CA found. Preserving:${NC} ${ROOT_CRT}"
else
    echo -e "\n${BLUE}[2/3] Generating private Root Certificate Authority (CA)...${NC}"
    openssl genrsa -out "${ROOT_KEY}" 4096
    chmod 600 "${ROOT_KEY}"

    openssl req -x509 -new -nodes -key "${ROOT_KEY}" -sha256 -days 3650 \
        -out "${ROOT_CRT}" \
        -subj "/C=US/ST=Cybersecurity/L=PerimeterLab/O=WAF-Defense/OU=SecurityOperations/CN=WAF-Root-CA"
    chmod 644 "${ROOT_CRT}"
    echo -e "${GREEN}✓ Root CA created successfully:${NC} ${ROOT_CRT} (valid for 10 years)"
fi

# 6. Generate Server TLS Key and Signed Certificate with SANs
SERVER_KEY="${CERTS_DIR}/server.key"
SERVER_CSR="${CERTS_DIR}/server.csr"
SERVER_CRT="${CERTS_DIR}/server.crt"
EXT_FILE="${CERTS_DIR}/server_ext.cnf"

echo -e "\n${BLUE}[3/3] Generating TLS Server Certificate with Subject Alternative Names (SANs)...${NC}"
echo -e "   Configuring SANs for: ${BOLD}localhost, waf.local, 127.0.0.1, ${WAF_IP}${NC}"

openssl genrsa -out "${SERVER_KEY}" 2048
chmod 600 "${SERVER_KEY}"

openssl req -new -key "${SERVER_KEY}" -out "${SERVER_CSR}" \
    -subj "/C=US/ST=Cybersecurity/L=PerimeterLab/O=WAF-Defense/OU=PerimeterGateway/CN=${WAF_IP}"

# Build X.509 V3 extension file
cat > "${EXT_FILE}" <<EOF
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
openssl x509 -req -in "${SERVER_CSR}" -CA "${ROOT_CRT}" -CAkey "${ROOT_KEY}" -CAcreateserial \
    -out "${SERVER_CRT}" -days 825 -sha256 -extfile "${EXT_FILE}"
chmod 644 "${SERVER_CRT}"

# Cleanup temporary files
rm -f "${SERVER_CSR}" "${EXT_FILE}" "${CERTS_DIR}/rootCA.srl"

echo -e "${GREEN}✓ Server TLS Certificate issued:${NC} ${SERVER_CRT}"
echo -e "\n${CYAN}${BOLD}Summary of Generated Artifacts:${NC}"
echo -e "  - Root CA Public Cert: ${BOLD}${ROOT_CRT}${NC}"
echo -e "  - Server TLS Key:      ${BOLD}${SERVER_KEY}${NC} (mode 0600)"
echo -e "  - Server TLS Cert:     ${BOLD}${SERVER_CRT}${NC} (mode 0644)"
echo -e "  - Subject Alt Names:   DNS:localhost, DNS:waf.local, IP:127.0.0.1, IP:${WAF_IP}"
echo -e "\n${GREEN}${BOLD}✓ TLS setup complete. WAF is ready for HTTPS (port 443) termination.${NC}"
