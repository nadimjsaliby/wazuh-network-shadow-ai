#!/usr/bin/env bash
# Run every trigger sequentially. Intended to run inside the lab
# container as 'labuser'.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

run() {
    local script="$1"
    echo
    echo "===================================================================="
    echo "FIRE: ${script}"
    echo "===================================================================="
    bash "${SCRIPT_DIR}/${script}" || echo "[fire-all] ${script} returned $?"
    sleep 3
}

run "01-baseline-dns.sh"
run "02-llm-provider-dns.sh"
run "03-direct-llm-egress.sh"
run "04-rogue-extension-install.sh"
run "05-doh-bypass.sh"
run "06-browser-shadow-ai-chain.sh"

echo
echo "[fire-all] all triggers fired. See /var/log/lab/ for traces."
echo "[fire-all] Wait 15-20s for the egress watcher to snapshot, then:"
echo "[fire-all]   docker exec waznet-manager bash -c 'tail -F /var/ossec/logs/alerts/alerts.json | jq -c \"select(.rule.id|tonumber>=100300 and tonumber<=100399)\"'"
