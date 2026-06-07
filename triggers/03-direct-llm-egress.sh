#!/usr/bin/env bash
# Open TLS connections to the LLM provider hosts and HOLD them open
# long enough for the egress-watcher's 10s tick to capture rows.
# Drives the egress-side detection chain (100320, 100321, 100322).
set -euo pipefail

ART_DIR="/opt/lab/artifacts/03-direct-llm-egress"
mkdir -p "${ART_DIR}"

# We use the browser-driver in `simulate-browse` mode so the connecting
# process advertises comm="curl" (a non-browser tooling name) — that
# triggers 100321 (non-browser process to LLM provider) in addition
# to 100320 (any process to LLM provider).
HOSTS=(
    "https://api.openai.com/v1/health"
    "https://api.anthropic.com/v1/health"
    "https://claude.ai/"
    "https://generativelanguage.googleapis.com/v1/models"
)

: > "${ART_DIR}/egress.log"
for url in "${HOSTS[@]}"; do
    echo "[03] -> ${url}"
    {
        echo "=== ${url} ==="
        # --as curl renames our comm to `curl` — non-browser proc
        timeout 25 python3 /opt/lab/browser-driver/bin/browser-driver.py \
            simulate-browse --url "${url}" --as curl --hold 12 \
            2>&1 | tail -20 || true
    } >> "${ART_DIR}/egress.log"
done

echo "[03] direct LLM egress complete -> ${ART_DIR}/egress.log"
echo "[03] expected: 100320 + 100321 fire per connection; 100322 after the 3rd"
