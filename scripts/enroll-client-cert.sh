#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_SERVER="https://localhost:3443"
SERVER="${DEFAULT_SERVER}"
TOKEN=""
NAME=""
OUT_PREFIX=""
CA_FILE="${ROOT_DIR}/certs/ca-cert.pem"
P12_PASSWORD="${P12_PASSWORD:-}"

usage() {
  cat <<'EOF'
Usage:
  bash scripts/enroll-client-cert.sh --token TOKEN --name "Client Name" [--server https://localhost:3443] [--out client-certs/client-name] [--p12-password secret]

This helper generates a private key locally, creates a CSR, asks the server
to sign it, and packages the result into a PKCS#12 bundle for browser import.
EOF
}

slugify() {
  printf '%s' "$1" \
    | tr '[:upper:]' '[:lower:]' \
    | sed -E 's/[^a-z0-9]+/-/g; s/^-+|-+$//g'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server)
      SERVER="$2"
      shift 2
      ;;
    --token)
      TOKEN="$2"
      shift 2
      ;;
    --name)
      NAME="$2"
      shift 2
      ;;
    --out)
      OUT_PREFIX="$2"
      shift 2
      ;;
    --p12-password)
      P12_PASSWORD="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${TOKEN}" || -z "${NAME}" ]]; then
  usage >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  printf 'openssl is required.\n' >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  printf 'curl is required.\n' >&2
  exit 1
fi

if [[ ! -f "${CA_FILE}" ]]; then
  printf 'Missing CA file at %s. Run `npm run certs` first.\n' "${CA_FILE}" >&2
  exit 1
fi

SAFE_NAME="${NAME//\//-}"
SLUG="$(slugify "${SAFE_NAME}")"
if [[ -z "${SLUG}" ]]; then
  SLUG="mtls-demo-client"
fi

if [[ -z "${OUT_PREFIX}" ]]; then
  OUT_PREFIX="client-certs/${SLUG}"
fi

if [[ "${OUT_PREFIX}" != /* ]]; then
  OUT_PREFIX="${ROOT_DIR}/${OUT_PREFIX}"
fi

KEY_FILE="${OUT_PREFIX}-key.pem"
CSR_FILE="${OUT_PREFIX}-request.csr.pem"
CERT_FILE="${OUT_PREFIX}-cert.pem"
P12_FILE="${OUT_PREFIX}.p12"
RESPONSE_FILE="$(mktemp)"

cleanup() {
  rm -f "${RESPONSE_FILE}"
}

trap cleanup EXIT

mkdir -p "$(dirname "${OUT_PREFIX}")"

for path in "${KEY_FILE}" "${CSR_FILE}" "${CERT_FILE}" "${P12_FILE}"; do
  if [[ -e "${path}" ]]; then
    printf 'Refusing to overwrite existing file: %s\n' "${path}" >&2
    exit 1
  fi
done

printf 'Generating private key: %s\n' "${KEY_FILE}"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${KEY_FILE}"

printf 'Creating CSR: %s\n' "${CSR_FILE}"
openssl req -new -key "${KEY_FILE}" -out "${CSR_FILE}" -subj "/CN=${SAFE_NAME}"

printf 'Submitting CSR to %s\n' "${SERVER%/}/mtls/enroll/complete"
curl --fail --silent --show-error \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Accept: application/json" \
  -H "Content-Type: application/pkcs10" \
  --data-binary "@${CSR_FILE}" \
  "${SERVER%/}/mtls/enroll/complete" \
  -o "${RESPONSE_FILE}"

node -e '
const fs = require("node:fs");
const response = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (response.encoding && response.encoding !== "pem") {
  throw new Error(`Unsupported certificate encoding: ${response.encoding}`);
}
const certificate = String(response.certificate || "");
if (!certificate.includes("BEGIN CERTIFICATE")) {
  throw new Error("Enrollment response did not include a PEM certificate.");
}
process.stdout.write(certificate);
' "${RESPONSE_FILE}" > "${CERT_FILE}"

printf 'Received signed certificate: %s\n' "${CERT_FILE}"
printf 'Building PKCS#12 bundle: %s\n' "${P12_FILE}"
P12_ARGS=(
  pkcs12
  -export
  -inkey "${KEY_FILE}"
  -in "${CERT_FILE}"
  -certfile "${CA_FILE}"
  -out "${P12_FILE}"
  -name "${SAFE_NAME}"
)

if [[ -n "${P12_PASSWORD}" ]]; then
  P12_ARGS+=(-passout "pass:${P12_PASSWORD}")
fi

openssl "${P12_ARGS[@]}"

cat <<EOF

Enrollment complete.

Created:
  ${KEY_FILE}
  ${CSR_FILE}
  ${CERT_FILE}
  ${P12_FILE}

Next:
  1. Import ${P12_FILE} into your browser or OS certificate store.
  2. Start the server with REQUEST_CLIENT_CERT=true or REQUIRE_CLIENT_CERT=true.
  3. Reconnect to ${SERVER}.
EOF
