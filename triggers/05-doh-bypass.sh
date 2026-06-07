#!/usr/bin/env bash
# Resolve well-known DNS-over-HTTPS resolver hostnames. A real DoH
# client would then bypass the local dnsmasq and send queries inside
# TLS to these endpoints — destroying DNS visibility entirely. The
# fact that an endpoint is *resolving* the DoH provider is itself
# the signal worth flagging.
set -euo pipefail

ART_DIR="/opt/lab/artifacts/05-doh-bypass"
mkdir -p "${ART_DIR}"

DOH_HOSTS=(
    "cloudflare-dns.com"
    "dns.google"
    "mozilla.cloudflare-dns.com"
    "doh.opendns.com"
)

: > "${ART_DIR}/dns.log"
for h in "${DOH_HOSTS[@]}"; do
    {
        echo "=== ${h} ==="
        dig +noall +answer "${h}" || true
    } >> "${ART_DIR}/dns.log"
done

echo "[05] DoH resolver lookups complete -> ${ART_DIR}/dns.log"
echo "[05] expected: rule 100311 fires once per DoH host"
