#!/usr/bin/env bash
# Snapshot established TCP connections every WATCH_INTERVAL seconds and
# emit one syslog-shaped line per row to /var/log/lab/egress-watch.log.
#
# Why a sidecar instead of Wazuh's <full_command> log_format?
#   Wazuh agent 4.10 wraps each periodic snapshot as ONE multi-line
#   event (full_log = "ossec: output: 'alias':\n<row>\n<row>...").
#   Per-row decoders can't claim the rows under that framing without
#   PCRE2 multiline rewrites. A sidecar that emits one row per syslog
#   line bypasses the framing problem entirely.
#
# Output line format (syslog-shaped):
#   <ts> <host> egress-watch[<pid>]: event=conn local=<addr>:<port>
#   peer=<addr>:<port> proc=<comm> pid=<pid>
set -uo pipefail

# Default poll cadence. 3s catches most TLS sessions (RTT + handshake
# alone is usually >300 ms, so a single-RTT request typically lasts
# ≥1 s). Sub-second flows still evade — the lab's docs flag this and
# point at eBPF/conntrack as the real-world fix.
WATCH_INTERVAL="${WATCH_INTERVAL:-3}"
OUT_LOG="${OUT_LOG:-/var/log/lab/egress-watch.log}"
HOST="$(hostname)"
SELF_PID=$$

mkdir -p "$(dirname "${OUT_LOG}")"
touch "${OUT_LOG}"

emit() {
    local now
    now="$(date '+%b %d %H:%M:%S')"
    printf '%s %s egress-watch[%d]: %s\n' \
        "${now}" "${HOST}" "${SELF_PID}" "$1" >> "${OUT_LOG}"
}

emit "event=startup interval=${WATCH_INTERVAL}s out=${OUT_LOG}"

while true; do
    # ss -Htnp = no header, TCP, numeric, processes
    # state established narrows to active connections.
    # NB: when `state` is specified, ss omits the State column, so each
    # row is "Recv-Q Send-Q Local Peer users:(...)". We narrow by
    # checking for the users:() substring instead of a leading state.
    while read -r line; do
        case "${line}" in
            *users:*) ;;
            *) continue ;;
        esac
        # columns: $1=Recv-Q $2=Send-Q $3=Local $4=Peer $5..=users:()
        local_pp="$(awk '{print $3}' <<<"${line}")"
        peer_pp="$(awk '{print $4}' <<<"${line}")"
        users_col="$(grep -o 'users:.*' <<<"${line}" | head -1)"
        proc_comm="$(grep -o '"[^"]*"' <<<"${users_col}" | head -1 | tr -d '"')"
        proc_pid="$(grep -oE 'pid=[0-9]+' <<<"${users_col}" | head -1 | cut -d= -f2)"
        [ -z "${proc_comm}" ] && proc_comm="-"
        [ -z "${proc_pid}" ] && proc_pid="0"
        local_addr="${local_pp%:*}"
        local_port="${local_pp##*:}"
        peer_addr="${peer_pp%:*}"
        peer_port="${peer_pp##*:}"
        emit "event=conn local=${local_addr}:${local_port} peer=${peer_addr}:${peer_port} proc=${proc_comm} pid=${proc_pid}"
    done < <(ss -Htnp state established 2>/dev/null)
    sleep "${WATCH_INTERVAL}"
done
