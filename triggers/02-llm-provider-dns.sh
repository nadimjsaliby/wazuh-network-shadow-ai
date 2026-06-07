#!/usr/bin/env bash
# Resolve the canonical LLM provider domains. Should fire 100310 once
# per host and 100312 (DNS burst) once the third query lands.
set -euo pipefail

ART_DIR="/opt/lab/artifacts/02-llm-provider-dns"
mkdir -p "${ART_DIR}"

HOSTS=(
    "api.openai.com"
    "api.anthropic.com"
    "claude.ai"
    "generativelanguage.googleapis.com"
    "api.cohere.ai"
    "api.mistral.ai"
    "api.perplexity.ai"
)

: > "${ART_DIR}/dns.log"
for h in "${HOSTS[@]}"; do
    {
        echo "=== ${h} ==="
        dig +noall +answer "${h}" || true
    } >> "${ART_DIR}/dns.log"
done

echo "[02] LLM provider DNS lookups complete -> ${ART_DIR}/dns.log"
echo "[02] expected: rule 100310 fires per host, rule 100312 fires after the 3rd"
