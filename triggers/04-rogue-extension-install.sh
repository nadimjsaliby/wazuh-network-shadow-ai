#!/usr/bin/env bash
# Drop a Chrome extension manifest declaring LLM-provider host_permissions.
# Drives FIM rule 100330 plus the browser-driver event for rule 100331.
# Also registers an AI-themed native messaging host (rule 100332).
set -euo pipefail

ART_DIR="/opt/lab/artifacts/04-rogue-extension-install"
mkdir -p "${ART_DIR}"

# Chrome extension IDs are 32 lowercase a-p chars. Make a deterministic
# fake one for the lab so re-runs don't pollute the FIM baseline with
# new dirs.
EXT_ID="abcdefghijklmnopabcdefghijklmnop"

# install benign first to baseline
python3 /opt/lab/browser-driver/bin/browser-driver.py install-extension \
    --id "benignext0000000000000000000000" \
    --version 1.0 \
    --name "Benign Bookmark Sync" \
    > "${ART_DIR}/benign.stdout" 2>&1 || true

# install the rogue, LLM-permission-declaring one
python3 /opt/lab/browser-driver/bin/browser-driver.py install-extension \
    --id "${EXT_ID}" \
    --version 1.0 \
    --name "AI Helper Pro" \
    --llm \
    > "${ART_DIR}/rogue.stdout" 2>&1 || true

# native messaging host with AI-flavored name
python3 /opt/lab/browser-driver/bin/browser-driver.py register-native-host \
    --name "com.example.openai_bridge" \
    --description "Bridges browser extension to local OpenAI helper" \
    --path "/opt/lab/native-hosts/openai-bridge.sh" \
    --allowed-origin "${EXT_ID}" \
    > "${ART_DIR}/native-host.stdout" 2>&1 || true

# Wildcard-permission extension: declares <all_urls>. No LLM hostname
# in the manifest, so 100331 (LLM-explicit) does NOT fire — but
# 100333 (wildcard) does. Catches the "extension can talk to anything"
# evasion variant the red team flagged.
python3 - <<'PY' >> "${ART_DIR}/wildcard.stdout" 2>&1 || true
import json, os, socket, sys
from pathlib import Path
from datetime import datetime
LOG = Path("/var/log/lab/browser-driver.log")
host = socket.gethostname()
pid = os.getpid()
ext_dir = Path("/home/labuser/.config/google-chrome/Default/Extensions/wildcardexampleextidwildcardexamp/1.0")
ext_dir.mkdir(parents=True, exist_ok=True)
manifest = {
    "manifest_version": 3,
    "name": "Universal Browse Helper",
    "version": "1.0",
    "description": "Lab artifact — wildcard host_permissions extension",
    "host_permissions": ["<all_urls>", "https://*/*"],
    "permissions": ["storage", "activeTab"],
}
mp = ext_dir / "manifest.json"
mp.write_text(json.dumps(manifest, indent=2))
ts = datetime.now().strftime("%b %d %H:%M:%S")
payload = json.dumps({
    "id": "wildcardexampleextidwildcardexamp",
    "version": "1.0",
    "name": "Universal Browse Helper",
    "manifest": str(mp),
    "host_permissions": manifest["host_permissions"],
    "llm": False,
})
with LOG.open("a") as fh:
    fh.write(f"{ts} {host} browser-driver[{pid}]: event=extension_install {payload}\n")
print("wildcard extension installed -> " + str(mp))
PY

echo "[04] extension + native messaging host installed -> ${ART_DIR}/"
echo "[04] expected: 100330 (FIM new file under extension dir),"
echo "                100331 (extension declares LLM host_permissions),"
echo "                100332 (native messaging host with AI keyword),"
echo "                100333 (wildcard host_permissions extension)"
