#!/usr/bin/env bash
# ==============================================================================
# Local PKI & Mutual TLS (mTLS) Certificate Generator
# Component: Perimeter WAF Lab (ModSecurity TLS Termination & Zero-Trust mTLS)
# ==============================================================================
# Generates:
#   1. Local Root Certificate Authority (CA)
#   2. Server TLS Certificate with Subject Alternative Names (SANs)
#   3. Client mTLS Certificate & PKCS#12 bundle for SOC Analyst authentication
#   4. Cryptographic 64-character ORIGIN_SHARED_SECRET token
#   5. Cryptographic 64-character COOKIE_HMAC_SECRET token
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
echo -e "${CYAN}${BOLD}     Local PKI & Zero-Trust mTLS Certificate Generator Tool     ${NC}"
echo -e "${CYAN}${BOLD}================================================================${NC}"

# 1. Verify OpenSSL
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

# Extract variables from .env
WAF_IP="$(grep -E '^WAF_IP=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
WAF_IP="${WAF_IP:-192.168.50.1}"

MTLS_CLIENT_PASSWORD="$(grep -E '^MTLS_CLIENT_PASSWORD=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
MTLS_CLIENT_PASSWORD="${MTLS_CLIENT_PASSWORD:-wafclass}"

# 3. Check and Generate ORIGIN_SHARED_SECRET
CURRENT_SECRET="$(grep -E '^ORIGIN_SHARED_SECRET=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
if [[ -z "${CURRENT_SECRET}" ]] || [[ "${CURRENT_SECRET}" == "replace_with_64_char_random_hex_token" ]]; then
    echo -e "\n${BLUE}[1/5] Generating 64-character cryptographic ORIGIN_SHARED_SECRET...${NC}"
    NEW_SECRET="$(openssl rand -hex 32)"
    if grep -q '^ORIGIN_SHARED_SECRET=' "${ENV_FILE}"; then
        sed -i "s|^ORIGIN_SHARED_SECRET=.*|ORIGIN_SHARED_SECRET=${NEW_SECRET}|" "${ENV_FILE}"
    else
        echo "ORIGIN_SHARED_SECRET=${NEW_SECRET}" >> "${ENV_FILE}"
    fi
    echo -e "${GREEN}✓ Generated and injected ORIGIN_SHARED_SECRET into .env:${NC} ${NEW_SECRET:0:16}... (64 hex characters)"
else
    echo -e "${GREEN}✓ Active ORIGIN_SHARED_SECRET found in .env.${NC}"
fi

# 4. Check and Generate COOKIE_HMAC_SECRET
CURRENT_COOKIE_SECRET="$(grep -E '^COOKIE_HMAC_SECRET=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
if [[ -z "${CURRENT_COOKIE_SECRET}" ]] || [[ "${CURRENT_COOKIE_SECRET}" == "replace_with_64_char_random_hex_token" ]]; then
    echo -e "\n${BLUE}[2/5] Generating 64-character cryptographic COOKIE_HMAC_SECRET...${NC}"
    NEW_COOKIE_SECRET="$(openssl rand -hex 32)"
    if grep -q '^COOKIE_HMAC_SECRET=' "${ENV_FILE}"; then
        sed -i "s|^COOKIE_HMAC_SECRET=.*|COOKIE_HMAC_SECRET=${NEW_COOKIE_SECRET}|" "${ENV_FILE}"
    else
        echo "COOKIE_HMAC_SECRET=${NEW_COOKIE_SECRET}" >> "${ENV_FILE}"
    fi
    echo -e "${GREEN}✓ Generated and injected COOKIE_HMAC_SECRET into .env:${NC} ${NEW_COOKIE_SECRET:0:16}... (64 hex characters)"
else
    echo -e "${GREEN}✓ Active COOKIE_HMAC_SECRET found in .env.${NC}"
fi

# 4b. Check and Generate SOC_ADMIN_TOKEN (gates ban / mode / demo-attack APIs)
CURRENT_ADMIN_TOKEN="$(grep -E '^SOC_ADMIN_TOKEN=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
if [[ -z "${CURRENT_ADMIN_TOKEN}" ]] || [[ "${CURRENT_ADMIN_TOKEN}" == "replace_with_64_char_random_hex_token" ]]; then
    NEW_ADMIN_TOKEN="$(openssl rand -hex 32)"
    if grep -q '^SOC_ADMIN_TOKEN=' "${ENV_FILE}"; then
        sed -i "s|^SOC_ADMIN_TOKEN=.*|SOC_ADMIN_TOKEN=${NEW_ADMIN_TOKEN}|" "${ENV_FILE}"
    else
        echo "SOC_ADMIN_TOKEN=${NEW_ADMIN_TOKEN}" >> "${ENV_FILE}"
    fi
    echo -e "${GREEN}✓ Generated SOC_ADMIN_TOKEN in .env (view it with: grep SOC_ADMIN_TOKEN .env)${NC}"
else
    echo -e "${GREEN}✓ Active SOC_ADMIN_TOKEN found in .env.${NC}"
fi

# 5. Prepare Certificates Directory
mkdir -p "${CERTS_DIR}"
chmod 700 "${CERTS_DIR}"
cd "${CERTS_DIR}"

# 6. Generate Root CA (if not already present)
if [[ -f "rootCA.key" ]] && [[ -f "rootCA.crt" ]]; then
    echo -e "\n${YELLOW}[3/5] Existing Root CA found. Preserving:${NC} rootCA.crt"
else
    echo -e "\n${BLUE}[3/5] Generating private Root Certificate Authority (CA)...${NC}"
    openssl genrsa -out "rootCA.key" 4096
    chmod 600 "rootCA.key"

    MSYS_NO_PATHCONV=1 openssl req -x509 -new -nodes -key "rootCA.key" -sha256 -days 3650 \
        -out "rootCA.crt" \
        -subj "/C=US/ST=Cybersecurity/L=PerimeterLab/O=WAF-Defense/OU=SecurityOperations/CN=WAF-Root-CA"
    chmod 644 "rootCA.crt"
    echo -e "${GREEN}✓ Root CA created successfully:${NC} ${CERTS_DIR}/rootCA.crt (valid for 10 years)"
fi

# 7. Generate Server TLS Key and Signed Certificate with SANs
echo -e "\n${BLUE}[4/5] Generating Server TLS Certificate with Subject Alternative Names (SANs)...${NC}"
echo -e "   Configuring SANs for: ${BOLD}localhost, waf.local, 127.0.0.1, ${WAF_IP}${NC}"

openssl genrsa -out "server.key" 2048
chmod 600 "server.key"

MSYS_NO_PATHCONV=1 openssl req -new -key "server.key" -out "server.csr" \
    -subj "/C=US/ST=Cybersecurity/L=PerimeterLab/O=WAF-Defense/OU=PerimeterGateway/CN=${WAF_IP}"

# Build X.509 V3 extension file for Server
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

openssl x509 -req -in "server.csr" -CA "rootCA.crt" -CAkey "rootCA.key" -CAcreateserial \
    -out "server.crt" -days 825 -sha256 -extfile "server_ext.cnf"
chmod 644 "server.crt"
rm -f "server.csr" "server_ext.cnf"

echo -e "${GREEN}✓ Server TLS Certificate issued:${NC} ${CERTS_DIR}/server.crt"

# 8. Generate Client mTLS Certificate & PKCS#12 Bundle
echo -e "\n${BLUE}[5/5] Generating Client mTLS Certificate for Zero-Trust Administration...${NC}"

openssl genrsa -out "client.key" 2048
chmod 600 "client.key"

MSYS_NO_PATHCONV=1 openssl req -new -key "client.key" -out "client.csr" \
    -subj "/C=US/ST=Cybersecurity/L=PerimeterLab/O=WAF-Defense/OU=SOC-Analyst/CN=soc-analyst"

cat > "client_ext.cnf" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, nonRepudiation, keyEncipherment
extendedKeyUsage = clientAuth
EOF

openssl x509 -req -in "client.csr" -CA "rootCA.crt" -CAkey "rootCA.key" -CAcreateserial \
    -out "client.crt" -days 825 -sha256 -extfile "client_ext.cnf"
chmod 644 "client.crt"

# Export into PKCS#12 bundle for browser import and testing
openssl pkcs12 -export -out "soc-analyst-client.p12" \
    -inkey "client.key" -in "client.crt" -certfile "rootCA.crt" \
    -passout "pass:${MTLS_CLIENT_PASSWORD}" -name "SOC-Analyst-mTLS-Cert"
chmod 600 "soc-analyst-client.p12"

rm -f "client.csr" "client_ext.cnf" "rootCA.srl"

echo -e "${GREEN}✓ Client mTLS Certificate issued:${NC} ${CERTS_DIR}/client.crt"
echo -e "${GREEN}✓ Client PKCS#12 bundle created:${NC} ${CERTS_DIR}/soc-analyst-client.p12"

echo -e "\n${CYAN}${BOLD}Summary of Generated PKI Artifacts:${NC}"
echo -e "  - Root CA Public Cert:  ${BOLD}${CERTS_DIR}/rootCA.crt${NC}"
echo -e "  - Server TLS Key:       ${BOLD}${CERTS_DIR}/server.key${NC} (mode 0600)"
echo -e "  - Server TLS Cert:      ${BOLD}${CERTS_DIR}/server.crt${NC} (mode 0644)"
echo -e "  - Client mTLS Key:      ${BOLD}${CERTS_DIR}/client.key${NC} (mode 0600)"
echo -e "  - Client mTLS Cert:     ${BOLD}${CERTS_DIR}/client.crt${NC} (mode 0644)"
echo -e "  - Analyst .p12 Bundle:  ${BOLD}${CERTS_DIR}/soc-analyst-client.p12${NC} (password: ${MTLS_CLIENT_PASSWORD})"
echo -e "\n${GREEN}${BOLD}✓ Local PKI & mTLS setup complete!${NC}"
