#!/usr/bin/env bash
# Sanity check: DNS lookups for non-LLM hosts. Should fire 100300
# (anchor) but NOT 100310 / 100311. If 100310 fires here it's a bug
# in the provider-domain regex.
set -euo pipefail

ART_DIR="/opt/lab/artifacts/01-baseline-dns"
mkdir -p "${ART_DIR}"

HOSTS=(
    "google.com"
    "github.com"
    "wikipedia.org"
    "ubuntu.com"
)

: > "${ART_DIR}/dns.log"
for h in "${HOSTS[@]}"; do
    {
        echo "=== ${h} ==="
        dig +noall +answer "${h}" || true
    } >> "${ART_DIR}/dns.log"
done

echo "[01] baseline DNS lookups complete -> ${ART_DIR}/dns.log"
echo "[01] expected: rule 100300 fires; rules 100310-100312 do NOT fire"
