#!/usr/bin/env python3
"""
Tail dnsmasq's raw query log and rewrite each line into a syslog-format
log file the Wazuh agent's syslog pre-decoder can parse cleanly.

dnsmasq-raw lines look like:
    May  5 09:38:25 dnsmasq[20]: query[A] api.openai.com from 127.0.0.1

Wazuh's syslog pre-decoder expects:
    <Mon DD HH:MM:SS> <HOSTNAME> dnsmasq[<PID>]: <message>

This script just inserts the missing hostname token between the
timestamp and the program name. It uses inotify-style follow via a
simple poll loop so it survives dnsmasq's file-handle behavior, and
writes line-by-line with explicit flushes.
"""
import os
import re
import socket
import sys
import time
from pathlib import Path

RAW = Path(os.environ.get("DNS_RAW", "/var/log/lab/dnsmasq-raw.log"))
OUT = Path(os.environ.get("DNS_OUT", "/var/log/lab/dns-queries.log"))
HOST = os.environ.get("DNS_HOST", socket.gethostname())

# Capture the leading "Mon DD HH:MM:SS " block.
TS_RE = re.compile(r"^([A-Z][a-z][a-z] +\d+ \d{2}:\d{2}:\d{2} )")


def follow(path: Path):
    """Generator that yields new lines appended to `path`. Tolerates
    truncation / rotation by re-opening when the file shrinks."""
    while not path.exists():
        time.sleep(0.5)
    fh = path.open("r")
    fh.seek(0, os.SEEK_END)  # start at the end
    while True:
        line = fh.readline()
        if line:
            yield line
            continue
        # No new data — sleep briefly. Re-open if the file shrank or
        # was replaced (inode changed).
        time.sleep(0.2)
        try:
            st = path.stat()
            if st.st_size < fh.tell():
                fh.close()
                fh = path.open("r")
        except FileNotFoundError:
            time.sleep(0.5)


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    out = OUT.open("a", buffering=1)  # line-buffered
    for line in follow(RAW):
        m = TS_RE.match(line)
        if m:
            out.write(line[: m.end()] + HOST + " " + line[m.end():])
        else:
            out.write(line)
        out.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
