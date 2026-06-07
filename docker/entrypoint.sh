#!/bin/bash
# Boot order:
#   1. patch ossec.conf MANAGER_IP
#   2. seed /var/log/lab + chown
#   3. point /etc/resolv.conf at dnsmasq, give dnsmasq an upstream
#   4. start dnsmasq (loopback :53)
#   5. start the egress + listener watcher daemons (background)
#   6. enroll Wazuh agent if needed and start it
set -uo pipefail

WAZUH_MANAGER="${WAZUH_MANAGER:-wazuh-manager}"
WAZUH_REGISTRATION_PASSWORD="${WAZUH_REGISTRATION_PASSWORD:-labpassword}"
AGENT_NAME="$(hostname)"

sed -i "s|<address>MANAGER_IP</address>|<address>${WAZUH_MANAGER}</address>|" \
    /var/ossec/etc/ossec.conf || true

mkdir -p /var/log/lab
chown -R labuser:labuser /var/log/lab || true
touch \
    /var/log/lab/dns-queries.log \
    /var/log/lab/browser-driver.log \
    /var/log/lab/egress-watch.log \
    /var/log/lab/listener-watch.log
chown labuser:labuser /var/log/lab/*.log
# dnsmasq runs as root in the container — needs write access to its log
chmod 0666 /var/log/lab/dns-queries.log

# Pin upstream DNS for dnsmasq before we redirect /etc/resolv.conf
# to loopback. Read the existing nameservers and freeze them.
{
    echo "# pinned at boot for dnsmasq upstream"
    grep -E '^nameserver' /etc/resolv.conf 2>/dev/null \
        || echo "nameserver 1.1.1.1"
} > /etc/resolv.dnsmasq.conf

# Now point the endpoint at dnsmasq.
cat > /etc/resolv.conf <<'EOF'
# routed through dnsmasq for full query logging
nameserver 127.0.0.1
options timeout:2 attempts:2
EOF

# dnsmasq writes its query log to /var/log/lab/dnsmasq-raw.log
# (configured in dnsmasq.conf log-facility). Lines are
# "<ts> dnsmasq[<pid>]: <msg>" — they're missing the hostname field
# the Wazuh syslog pre-decoder expects. A small tail+awk sidecar
# rewrites each line as
#   "<ts> <host> dnsmasq[<pid>]: <msg>"
# into /var/log/lab/dns-queries.log, which the Wazuh agent ingests.
HOSTN="$(hostname)"
touch /var/log/lab/dnsmasq-raw.log
chmod 0666 /var/log/lab/dnsmasq-raw.log

dnsmasq -k --conf-file=/etc/dnsmasq.conf >> /var/log/lab/dnsmasq.stderr 2>&1 &
DNSMASQ_PID=$!
echo "[entrypoint] dnsmasq pid=${DNSMASQ_PID}"

# tail-and-reformat sidecar. --pid=$$ would die when entrypoint
# exits, but we WANT it to keep running for the container's life;
# nohup keeps it alive past entrypoint.sh's exec.
# Python sidecar tails the raw dnsmasq log and rewrites each line into
# /var/log/lab/dns-queries.log with the missing hostname inserted. The
# previous bash+awk implementation was unreliable on stock mawk
# (interval-quantifier mismatch + buffered file output despite stdbuf).
DNS_HOST="${HOSTN}" \
nohup python3 -u /opt/lab/egress-watcher/bin/dns-reformat.py \
    >> /var/log/lab/dns-reformat.stderr 2>&1 &
echo "[entrypoint] dns-reformat pid=$!"

# Egress watcher daemon: every 10s, snapshot established connections
# and emit one syslog-shaped line per row. Avoids the Wazuh 4.10
# <full_command> multi-line framing trap by writing rows directly.
nohup /opt/lab/egress-watcher/bin/egress-watcher.sh \
    >> /var/log/lab/egress-watch.stderr 2>&1 &
echo "[entrypoint] egress-watcher pid=$!"

# Listener watcher daemon — same idea for `ss -lntp`.
nohup /opt/lab/egress-watcher/bin/listener-watcher.sh \
    >> /var/log/lab/listener-watch.stderr 2>&1 &
echo "[entrypoint] listener-watcher pid=$!"

# enroll if client.keys is still empty (first boot)
if [ ! -s /var/ossec/etc/client.keys ]; then
    echo "[entrypoint] enrolling ${AGENT_NAME} with manager ${WAZUH_MANAGER}"
    for attempt in 1 2 3 4 5 6; do
        if /var/ossec/bin/agent-auth \
                -m "${WAZUH_MANAGER}" \
                -p 1515 \
                -A "${AGENT_NAME}" \
                -P "${WAZUH_REGISTRATION_PASSWORD}"; then
            echo "[entrypoint] enrolled (attempt ${attempt})"
            break
        fi
        echo "[entrypoint] attempt ${attempt} failed, retrying in 5s"
        sleep 5
    done
fi

if [ -x /var/ossec/bin/wazuh-control ]; then
    /var/ossec/bin/wazuh-control start || \
        echo "[entrypoint] wazuh-control start failed (non-fatal in lab)" >&2
fi

echo "[entrypoint] lab container ready. manager=${WAZUH_MANAGER}"
echo "[entrypoint] payloads under /opt/lab/. run triggers as 'labuser':"
echo "[entrypoint]   su - labuser -c 'bash /opt/lab/triggers/00-fire-all.sh'"

exec "$@"
