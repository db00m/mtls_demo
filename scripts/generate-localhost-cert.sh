#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${ROOT_DIR}/certs"
KEY_FILE="${CERT_DIR}/localhost-key.pem"
CERT_FILE="${CERT_DIR}/localhost-cert.pem"
CA_FILE="${CERT_DIR}/ca-cert.pem"

mkdir -p "${CERT_DIR}"

if ! command -v mkcert >/dev/null 2>&1; then
  printf 'mkcert is required for `npm run certs`.\n' >&2
  printf 'Install mkcert, then run `mkcert -install`, and rerun this script.\n' >&2
  exit 1
fi

mkcert -install
mkcert -key-file "${KEY_FILE}" -cert-file "${CERT_FILE}" localhost 127.0.0.1 ::1

CAROOT="$(mkcert -CAROOT)"

if [[ -f "${CAROOT}/rootCA.pem" ]]; then
  cp "${CAROOT}/rootCA.pem" "${CA_FILE}"
else
  printf 'Warning: mkcert CA file was not found at %s/rootCA.pem\n' "${CAROOT}" >&2
fi

printf 'Created %s\n' "${KEY_FILE}"
printf 'Created %s\n' "${CERT_FILE}"
if [[ -f "${CA_FILE}" ]]; then
  printf 'Copied mkcert CA certificate to %s\n' "${CA_FILE}"
fi
printf 'The generated certificate is signed by your local mkcert CA.\n'
