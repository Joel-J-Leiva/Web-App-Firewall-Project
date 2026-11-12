#!/usr/bin/env bash
# ==============================================================================
# Automated WAF Demonstration & Attack Simulation Suite
# Component: Test Workstation / Attacker Terminal
# ==============================================================================
# Sends automated test cases through the perimeter WAF to verify detection
# and blocking of OWASP Top 10 web attack vectors.
# Dependencies: curl, bash (pure POSIX/GNU tools - zero external packages)
# ==============================================================================

set -uo pipefail

# ANSI Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Configuration defaults
TARGET_HOST=""
TARGET_PORT="80"
SHOW_HELP=false

# Usage information
usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Automated test runner for OWASP ModSecurity Core Rule Set (CRS) demonstration.

Options:
  --target, -t <IP|HOST>   Target WAF IP address or hostname (default: WAF_IP from .env)
  --port, -p <PORT>        Target port (default: 80)
  --help, -h               Display this help message and exit

Examples:
  $(basename "$0")
  $(basename "$0") --target 192.168.1.10
  $(basename "$0") --target 192.168.1.10 --port 80
EOF
    exit 0
}

# Parse CLI arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --target|-t)
            TARGET_HOST="$2"
            shift 2
            ;;
        --port|-p)
            TARGET_PORT="$2"
            shift 2
            ;;
        --help|-h)
            usage
            ;;
        *)
            echo -e "${RED}[ERROR] Unknown argument: $1${NC}"
            usage
            ;;
    esac
done

# Check curl presence
if ! command -v curl >/dev/null 2>&1; then
    echo -e "${RED}[ERROR] 'curl' is required but not installed.${NC}"
    exit 1
fi

# Fallback to .env configuration if target was not provided
if [[ -z "${TARGET_HOST}" ]]; then
    ENV_FILE=""
    if [[ -f "${SCRIPT_DIR}/.env" ]]; then
        ENV_FILE="${SCRIPT_DIR}/.env"
    elif [[ -f "${REPO_ROOT}/.env" ]]; then
        ENV_FILE="${REPO_ROOT}/.env"
    elif [[ -f "${REPO_ROOT}/.env.example" ]]; then
        ENV_FILE="${REPO_ROOT}/.env.example"
    fi

    if [[ -n "${ENV_FILE}" ]]; then
        WAF_IP_ENV="$(grep -E '^WAF_IP=' "${ENV_FILE}" | cut -d '=' -f2- | tr -d ' "''' || true)"
        if [[ -n "${WAF_IP_ENV}" ]]; then
            TARGET_HOST="${WAF_IP_ENV}"
        fi
    fi
fi

# Final fallback
TARGET_HOST="${TARGET_HOST:-127.0.0.1}"
BASE_URL="http://${TARGET_HOST}:${TARGET_PORT}"

echo -e "${CYAN}${BOLD}==================================================================================${NC}"
echo -e "${CYAN}${BOLD}           OWASP ModSecurity Core Rule Set (CRS) Attack Simulation Suite          ${NC}"
echo -e "${CYAN}${BOLD}==================================================================================${NC}"
echo -e "Target Perimeter Gateway: ${BOLD}${BASE_URL}${NC}"
echo -e "Execution Timestamp:      $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo -e "----------------------------------------------------------------------------------"

# Define test cases
# Format: ID | Attack Name | URI Path | Expected HTTP Status
TEST_IDS=(1 2 3 4 5)
TEST_NAMES=(
    "Benign Baseline Request"
    "SQL Injection (SQLi)"
    "Reflected XSS"
    "Path Traversal / LFI"
    "Command Injection (RCE)"
)
TEST_URIS=(
    "/"
    "/rest/products/search?q='%20OR%201=1--"
    "/?q=<script>alert(1)</script>"
    "/?file=../../../../etc/passwd"
    "/?cmd=;cat%20/etc/passwd"
)
TEST_EXPECTED=(200 403 403 403 403)

TOTAL_TESTS=${#TEST_IDS[@]}
PASSED_TESTS=0
FAILED_TESTS=0

# Array to store results for formatted summary table
declare -a ACTUAL_CODES
declare -a RESULTS
declare -a LATENCIES

echo -e "${BLUE}Running automated attack suite...${NC}\n"

for i in "${!TEST_IDS[@]}"; do
    id="${TEST_IDS[$i]}"
    name="${TEST_NAMES[$i]}"
    uri="${TEST_URIS[$i]}"
    expected="${TEST_EXPECTED[$i]}"
    full_url="${BASE_URL}${uri}"

    echo -ne "  [${id}/${TOTAL_TESTS}] Testing: ${BOLD}${name}${NC} ... "

    # Execute HTTP request via curl
    start_time=$(date +%s%N 2>/dev/null || date +%s)
    http_code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 5 --max-time 10 "${full_url}" || echo "000")
    end_time=$(date +%s%N 2>/dev/null || date +%s)

    # Compute duration in milliseconds if supported
    latency="N/A"
    if [[ "$start_time" =~ ^[0-9]{10,}$ ]] && [[ "$end_time" =~ ^[0-9]{10,}$ ]]; then
        diff_ms=$(( (end_time - start_time) / 1000000 ))
        latency="${diff_ms}ms"
    fi

    ACTUAL_CODES+=("${http_code}")
    LATENCIES+=("${latency}")

    if [[ "${http_code}" == "${expected}" ]]; then
        RESULTS+=("PASS")
        ((PASSED_TESTS++))
        echo -e "${GREEN}${BOLD}PASS${NC} (Got HTTP ${http_code}, expected ${expected})"
    else
        RESULTS+=("FAIL")
        ((FAILED_TESTS++))
        echo -e "${RED}${BOLD}FAIL${NC} (Got HTTP ${http_code}, expected ${expected})"
    fi
done

# Print Clean Formatted Summary Table
echo -e "\n${CYAN}${BOLD}==================================================================================${NC}"
echo -e "${CYAN}${BOLD}                                TEST RESULTS SUMMARY                              ${NC}"
echo -e "${CYAN}${BOLD}==================================================================================${NC}"

printf "%-4s | %-26s | %-32s | %-8s | %-6s | %-6s\n" "ID" "Attack Vector" "Target Path / Payload" "Expected" "Actual" "Result"
echo "----------------------------------------------------------------------------------"

for i in "${!TEST_IDS[@]}"; do
    id="${TEST_IDS[$i]}"
    name="${TEST_NAMES[$i]}"
    uri="${TEST_URIS[$i]}"
    expected="${TEST_EXPECTED[$i]}"
    actual="${ACTUAL_CODES[$i]}"
    res="${RESULTS[$i]}"

    # Truncate URI for clean table view if necessary
    display_uri="${uri}"
    if [[ ${#display_uri} -gt 32 ]]; then
        display_uri="${display_uri:0:29}..."
    fi

    if [[ "${res}" == "PASS" ]]; then
        res_colored="${GREEN}${BOLD}PASS${NC}"
    else
        res_colored="${RED}${BOLD}FAIL${NC}"
    fi

    printf "%-4s | %-26s | %-32s | %-8s | %-6s | %b\n" \
        "${id}" "${name}" "${display_uri}" "${expected}" "${actual}" "${res_colored}"
done

echo "----------------------------------------------------------------------------------"
echo -e "Total Executed: ${TOTAL_TESTS} | ${GREEN}Passed: ${PASSED_TESTS}${NC} | ${RED}Failed: ${FAILED_TESTS}${NC}"

if [[ ${FAILED_TESTS} -eq 0 ]]; then
    echo -e "\n${GREEN}${BOLD}✓ ALL WAF TEST SUITES PASSED SUCCESSFULLY!${NC}"
    echo -e "  - Malicious requests were successfully identified and blocked (HTTP 403 Forbidden)."
    echo -e "  - Benign baseline traffic was allowed through cleanly (HTTP 200 OK)."
    echo -e "\nTip: To inspect the ModSecurity JSON audit log generated by these tests, run:"
    echo -e "  ${CYAN}python3 scripts/parse-audit-logs.py --summary${NC}"
    exit 0
else
    echo -e "\n${RED}${BOLD}✗ ONE OR MORE TESTS FAILED.${NC}"
    echo -e "Check your WAF container status and verify that ModSecurity Rule Engine is set to 'On'."
    exit 1
fi
