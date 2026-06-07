#!/usr/bin/env bash
# The headline chain — install an extension that declares LLM
# host_permissions, then have it resolve and reach an LLM provider
# within the 5-minute window. Drives 100340 (chain rule) plus
# 100331 (extension install) and 100310 (LLM-provider DNS).
set -euo pipefail

ART_DIR="/opt/lab/artifacts/06-browser-shadow-ai-chain"
mkdir -p "${ART_DIR}"

EXT_ID="chainextidchainextidchainextid12"

echo "[06] step 1: install LLM-permissioned extension"
python3 /opt/lab/browser-driver/bin/browser-driver.py install-extension \
    --id "${EXT_ID}" \
    --version 1.0 \
    --name "Code Whisperer (lab)" \
    --llm \
    > "${ART_DIR}/install.stdout" 2>&1 || true

# tiny pause to ensure the install event lands first
sleep 2

echo "[06] step 2: extension issues a burst of LLM-provider DNS lookups"
python3 /opt/lab/browser-driver/bin/browser-driver.py burst-llm-dns \
    --count 5 --delay 0.4 --as chromium \
    > "${ART_DIR}/burst.stdout" 2>&1 || true

echo "[06] step 3: extension reaches one LLM endpoint over TLS"
timeout 25 python3 /opt/lab/browser-driver/bin/browser-driver.py \
    simulate-browse --url https://api.openai.com/v1/health --as chromium --hold 12 \
    > "${ART_DIR}/browse.stdout" 2>&1 || true

echo "[06] chain replayed -> ${ART_DIR}/"
echo "[06] expected: 100331 + 100310 + 100340 (chain) + 100312 (DNS burst)"
echo "                + 100320 (egress to LLM provider) — chromium NOT in the"
echo "                100321 non-browser list, so 100321 should NOT fire here."
