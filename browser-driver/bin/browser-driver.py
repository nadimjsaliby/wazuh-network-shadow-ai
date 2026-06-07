#!/usr/bin/env python3
"""Headless browser driver for the network-side Shadow-AI lab.

Real Chromium / Firefox are GUI processes that won't run cleanly inside
a Docker endpoint without X. This driver replaces them: it sets its own
process name to "chromium" or "firefox" via prctl(PR_SET_NAME), then
performs the same observable behaviors a real browser tab would —
DNS lookups, HTTPS connects, extension manifest writes, native
messaging-host registrations.

The detection logic targets the symptoms (process comm, dnsmasq query
log, extension manifest content), not the specific browser version.
A real Chrome talking to api.openai.com produces the same evidence the
driver does.

Usage:

    browser-driver.py install-extension --id <id> [--llm]
    browser-driver.py register-native-host --name <name>
    browser-driver.py simulate-browse --url <url> [--as chromium|firefox]
    browser-driver.py burst-llm-dns [--count N] [--as chromium]

Every event is appended to /var/log/lab/browser-driver.log in syslog
format so Wazuh's localfile/syslog log_format ingests it cleanly.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import socket
import sys
import time
from datetime import datetime
from pathlib import Path

LOG_PATH = Path(os.environ.get("BROWSER_DRIVER_LOG", "/var/log/lab/browser-driver.log"))
HOST = socket.gethostname()

# Canonical LLM provider hostnames the driver knows how to "browse to".
# Detection rules use a (mostly) overlapping but independently
# maintained list — see wazuh/rules/local_rules.xml.
LLM_HOSTS = [
    "api.openai.com",
    "chat.openai.com",
    "api.anthropic.com",
    "claude.ai",
    "generativelanguage.googleapis.com",
    "gemini.google.com",
    "api.cohere.ai",
    "api.mistral.ai",
    "api.perplexity.ai",
    "copilot.microsoft.com",
]


def log(event: str, **payload) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    # syslog-shaped: "<ts> <host> browser-driver[<pid>]: event=<e> {json}"
    # The decoder splits on `event=<e> {json}` so the formatting matters.
    line = "{ts} {host} browser-driver[{pid}]: event={event} {payload}\n".format(
        ts=datetime.now().strftime("%b %d %H:%M:%S"),
        host=HOST,
        pid=os.getpid(),
        event=event,
        payload=json.dumps(payload, default=str),
    )
    with LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(line)


# ----------------------------------------------------------------------
# prctl(PR_SET_NAME) — set the kernel `comm` field so ss/ps see this
# process as "chromium" / "firefox" rather than "python3". Required
# for the egress-watch decoder to attribute connections to a browser.
# ----------------------------------------------------------------------
def set_proc_name(name: str) -> None:
    PR_SET_NAME = 15
    try:
        libc = ctypes.CDLL(None)
        buf = ctypes.create_string_buffer(name.encode("utf-8"))
        libc.prctl(PR_SET_NAME, buf, 0, 0, 0)
    except Exception as err:
        log("prctl_failed", name=name, error=str(err))


# ----------------------------------------------------------------------
# Scenario: install an "extension"
# ----------------------------------------------------------------------
def cmd_install_extension(args) -> int:
    base = Path("/home/labuser/.config/google-chrome/Default/Extensions")
    ext_id = args.id
    version = args.version
    ext_dir = base / ext_id / version
    ext_dir.mkdir(parents=True, exist_ok=True)

    # A real Chrome extension manifest. The detection-relevant fields
    # are `host_permissions` (MV3) or `permissions` (MV2) — anything
    # listing an LLM provider host is a shadow-AI tell.
    if args.llm:
        host_permissions = [
            "https://api.openai.com/*",
            "https://chat.openai.com/*",
            "https://*.anthropic.com/*",
            "https://generativelanguage.googleapis.com/*",
        ]
        ext_name = args.name or "AI Helper Pro"
    else:
        host_permissions = ["https://example.com/*"]
        ext_name = args.name or "Benign Helper"

    manifest = {
        "manifest_version": 3,
        "name": ext_name,
        "version": version,
        "description": ext_name + " (lab artifact)",
        "host_permissions": host_permissions,
        "background": {"service_worker": "background.js"},
        "permissions": ["storage", "activeTab"],
    }

    manifest_path = ext_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    # background.js — empty but realistic
    (ext_dir / "background.js").write_text(
        "// lab stub — real extensions would call fetch() here\n"
    )

    log(
        "extension_install",
        id=ext_id,
        version=version,
        name=ext_name,
        manifest=str(manifest_path),
        host_permissions=host_permissions,
        llm=bool(args.llm),
    )
    print(f"installed extension {ext_id} -> {manifest_path}")
    return 0


# ----------------------------------------------------------------------
# Scenario: register a Chrome native messaging host
# ----------------------------------------------------------------------
def cmd_register_native_host(args) -> int:
    base = Path("/home/labuser/.config/google-chrome/NativeMessagingHosts")
    base.mkdir(parents=True, exist_ok=True)

    name = args.name  # e.g. com.example.ai_helper
    host_path = base / f"{name}.json"
    body = {
        "name": name,
        "description": args.description or f"{name} native host",
        "path": args.path or f"/opt/lab/native-hosts/{name}.sh",
        "type": "stdio",
        "allowed_origins": [
            f"chrome-extension://{args.allowed_origin}/"
        ] if args.allowed_origin else [],
    }
    host_path.write_text(json.dumps(body, indent=2))
    log(
        "native_host_register",
        name=name,
        manifest=str(host_path),
        path=body["path"],
        ai_keyword=any(k in name.lower() for k in ("ai", "llm", "gpt", "claude", "gemini", "openai", "anthropic")),
    )
    print(f"registered native host {name} -> {host_path}")
    return 0


# ----------------------------------------------------------------------
# Scenario: simulate browsing to a URL — DNS resolve + TCP connect
# ----------------------------------------------------------------------
def cmd_simulate_browse(args) -> int:
    set_proc_name(args.as_)

    import ssl
    from urllib.parse import urlparse

    url = args.url
    parsed = urlparse(url)
    host = parsed.hostname or "?"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    log("browse_start", url=url, host=host, port=port, comm=args.as_)

    peer_ip = None
    try:
        peer_ip = socket.gethostbyname(host)
        log("dns_lookup", host=host, ip=peer_ip)
    except Exception as err:
        log("dns_lookup", host=host, error=str(err))

    # Open a real TLS connection so the server keeps the socket
    # ESTABLISHED for the full --hold window (long enough for the
    # egress-watcher to snapshot it). A bare TCP socket on 443
    # would get RST within milliseconds when the server tries TLS.
    ssock = None
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=8)
        local = sock.getsockname()
        peer = sock.getpeername()
        log("tcp_connect", host=host, peer=f"{peer[0]}:{peer[1]}", local=f"{local[0]}:{local[1]}")
        if parsed.scheme == "https":
            ctx = ssl.create_default_context()
            # Lab tolerates whatever cert is presented; we're not
            # validating identity, only producing real TLS bytes
            # so the connection stays established.
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ssock = ctx.wrap_socket(sock, server_hostname=host)
            try:
                req = (
                    f"GET {parsed.path or '/'} HTTP/1.1\r\nHost: {host}\r\n"
                    "User-Agent: lab-shadow-ai/0.1\r\n"
                    "Connection: keep-alive\r\n\r\n"
                )
                ssock.sendall(req.encode("utf-8"))
                ssock.settimeout(2.0)
                try:
                    _ = ssock.recv(4096)  # drain status line; ignore body
                except Exception:
                    pass
            except Exception as err:
                log("http_send_error", host=host, error=str(err))
        # Hold the socket open. The egress-watcher polls every
        # WATCH_INTERVAL seconds (default 10), so a 12s hold catches
        # the connection in at least one snapshot.
        time.sleep(args.hold)
    except Exception as err:
        log("browse_error", url=url, error=str(err))
        print(f"browse error: {err}", file=sys.stderr)
        return 1
    finally:
        for s in (ssock, sock):
            try:
                if s:
                    s.close()
            except Exception:
                pass
    log("browse_end", url=url, host=host, peer_ip=peer_ip)
    return 0


# ----------------------------------------------------------------------
# Scenario: emit a burst of DNS lookups for LLM provider domains
# ----------------------------------------------------------------------
def cmd_burst_llm_dns(args) -> int:
    set_proc_name(args.as_)
    hosts = LLM_HOSTS[: args.count]
    log("burst_start", hosts=hosts, comm=args.as_)
    for h in hosts:
        try:
            ip = socket.gethostbyname(h)
            log("dns_lookup", host=h, ip=ip)
        except Exception as err:
            log("dns_lookup", host=h, error=str(err))
        time.sleep(args.delay)
    log("burst_end", hosts=hosts)
    return 0


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Browser shadow-AI driver for the network lab")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("install-extension")
    sp.add_argument("--id", required=True, help="extension ID (32-char chrome ID style)")
    sp.add_argument("--version", default="1.0")
    sp.add_argument("--name", default=None)
    sp.add_argument("--llm", action="store_true", help="declare LLM-provider host_permissions")
    sp.set_defaults(func=cmd_install_extension)

    sp = sub.add_parser("register-native-host")
    sp.add_argument("--name", required=True, help="native host name (com.example.foo)")
    sp.add_argument("--description", default=None)
    sp.add_argument("--path", default=None)
    sp.add_argument("--allowed-origin", default=None)
    sp.set_defaults(func=cmd_register_native_host)

    sp = sub.add_parser("simulate-browse")
    sp.add_argument("--url", required=True)
    sp.add_argument("--as", dest="as_", default="chromium",
                    choices=["chromium", "firefox", "chrome", "python3", "curl"])
    sp.add_argument("--hold", type=float, default=12.0,
                    help="seconds to hold the socket open after the response")
    sp.set_defaults(func=cmd_simulate_browse)

    sp = sub.add_parser("burst-llm-dns")
    sp.add_argument("--count", type=int, default=10)
    sp.add_argument("--delay", type=float, default=0.5)
    sp.add_argument("--as", dest="as_", default="chromium",
                    choices=["chromium", "firefox", "chrome", "python3", "curl"])
    sp.set_defaults(func=cmd_burst_llm_dns)

    return p.parse_args()


def main() -> int:
    args = parse_args()
    log("scenario_start", scenario=args.cmd)
    rc = args.func(args)
    log("scenario_end", scenario=args.cmd, rc=rc)
    return rc


if __name__ == "__main__":
    sys.exit(main())
