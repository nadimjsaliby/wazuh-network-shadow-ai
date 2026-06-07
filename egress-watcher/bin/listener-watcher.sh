#!/usr/bin/env bash
# Snapshot listening sockets every WATCH_INTERVAL seconds and emit
# one syslog-shaped line per row to /var/log/lab/listener-watch.log.
# See egress-watcher.sh for the rationale on the sidecar pattern.
#
# Output line format:
#   <ts> <host> listener-watch[<pid>]: event=listen local=<addr>:<port>
#   proc=<comm> pid=<pid>
set -uo pipefail

WATCH_INTERVAL="${WATCH_INTERVAL:-15}"
OUT_LOG="${OUT_LOG:-/var/log/lab/listener-watch.log}"
HOST="$(hostname)"
SELF_PID=$$

mkdir -p "$(dirname "${OUT_LOG}")"
touch "${OUT_LOG}"

emit() {
    local now
    now="$(date '+%b %d %H:%M:%S')"
    printf '%s %s listener-watch[%d]: %s\n' \
        "${now}" "${HOST}" "${SELF_PID}" "$1" >> "${OUT_LOG}"
}

emit "event=startup interval=${WATCH_INTERVAL}s out=${OUT_LOG}"

while true; do
    while read -r line; do
        case "${line}" in
            LISTEN*users:*) ;;
            *) continue ;;
        esac
        local_pp="$(awk '{print $4}' <<<"${line}")"
        users_col="$(grep -o 'users:.*' <<<"${line}" | head -1)"
        proc_comm="$(grep -o '"[^"]*"' <<<"${users_col}" | head -1 | tr -d '"')"
        proc_pid="$(grep -oE 'pid=[0-9]+' <<<"${users_col}" | head -1 | cut -d= -f2)"
        [ -z "${proc_comm}" ] && proc_comm="-"
        [ -z "${proc_pid}" ] && proc_pid="0"
        local_addr="${local_pp%:*}"
        local_port="${local_pp##*:}"
        emit "event=listen local=${local_addr}:${local_port} proc=${proc_comm} pid=${proc_pid}"
    done < <(ss -Hlntp 2>/dev/null)
    sleep "${WATCH_INTERVAL}"
done
