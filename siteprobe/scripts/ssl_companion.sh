#!/usr/bin/env bash
# Companion SSL/TLS audit script for SiteProbe
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <domain>"
  exit 1
fi

DOMAIN="$1"

echo "=== [1] Testing legacy TLS 1.0 with openssl s_client ==="
if command -v openssl >/dev/null 2>&1; then
  echo | openssl s_client -connect "${DOMAIN}:443" -tls1 -servername "${DOMAIN}" 2>&1 | head -n 20 || true
else
  echo "openssl not found."
fi

echo ""
echo "=== [2] Enumerating SSL/TLS ciphers with nmap ==="
if command -v nmap >/dev/null 2>&1; then
  nmap --script ssl-cert,ssl-enum-ciphers -p 443 "${DOMAIN}"
else
  echo "nmap not installed; skipping nmap ssl-enum-ciphers."
fi
