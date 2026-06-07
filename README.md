# wazuh-network-shadow-ai — Catching Shadow AI in the Network

Wazuh detection pack and reproducible Docker lab for catching browser-side
shadow AI on developer endpoints — by watching the **network** (DNS,
egress) and the **browser surface** (extensions, native messaging hosts)
rather than the IDE / agent process.

Companion to [`wazuh-shadow-ai`](https://github.com/nadimjsaliby/wazuh-shadow-ai)
(rogue MCP / endpoint-side shadow AI). That pack catches the
agentic-coding side; this one catches the in-browser side and
script-side LLM use that the endpoint pack doesn't cover.

**Ships:**

- **4 custom decoders** (`wazuh/decoders/local_decoder.xml`)
- **15 custom rules** in the 100300–100340 range, MITRE ATT&CK mapped
  (`wazuh/rules/local_rules.xml`)
- **One-shot Docker Compose lab** — Wazuh manager 4.10 + agent endpoint
  with dnsmasq, an egress watcher sidecar, a browser-driver Python
  harness, and 6 attack trigger scripts
- **Telemetry sources covered:** dnsmasq query log, periodic `ss -tnp`
  egress snapshots, periodic `ss -lntp` listener snapshots, browser
  extension manifest writes, native messaging host registrations

> ⚠️ Educational use only. The lab is intentionally vulnerable.
> Run inside the bundled Docker container; never on a real endpoint.

## Repository layout

```
docker/                  Dockerfile, ossec.conf, dnsmasq.conf, entrypoint.sh
docker-compose.yml       one-shot lab boot (manager + endpoint)
browser-driver/          Python driver — replaces a real Chrome/Firefox
egress-watcher/          sidecar shell scripts (ss -> syslog one-row-per-line)
triggers/                one shell script per attack class (00 fires all)
wazuh/decoders/          4 custom decoders
wazuh/rules/             15 custom rules (100300–100340)
wazuh/manager/           authd password helper (lab-only)
artifacts/               populated at runtime; bind-mounted from the endpoint
```

## Boot the lab

```bash
git clone https://github.com/nadimjsaliby/wazuh-network-shadow-ai.git
cd wazuh-network-shadow-ai

docker compose up -d --build
docker exec -it waznet-endpoint cat /opt/lab/BUILD_INFO

# wait for the agent to show Active on the manager
until docker exec waznet-manager /var/ossec/bin/agent_control -l \
        | grep -q 'waznet-endpoint.*Active'; do sleep 2; done
```

The endpoint container's Wazuh agent auto-enrolls against the bundled
manager via `agent-auth` against `authd` on port 1515 (password-based).
To deploy against your own manager, set `WAZUH_MANAGER` in `.env`:

```bash
echo "WAZUH_MANAGER=wazuh.example.com" > .env
docker compose up -d --build endpoint
```

## Fire all triggers

```bash
docker exec -u labuser -it waznet-endpoint bash /opt/lab/triggers/00-fire-all.sh
```

Per-trigger captures land under `artifacts/NN-name/` and are
bind-mounted back to the host directory.

## Trigger summary

| # | Script | Fires |
|---|--------|-------|
| 01 | `01-baseline-dns.sh` | sanity check — DNS for non-LLM hosts; 100300 only |
| 02 | `02-llm-provider-dns.sh` | dig api.openai.com / api.anthropic.com / claude.ai / etc. → 100310 + 100312 |
| 03 | `03-direct-llm-egress.sh` | TLS connects to LLM providers as comm=`curl` → 100320 + 100321 + 100322 |
| 04 | `04-rogue-extension-install.sh` | Chrome ext manifest with LLM `host_permissions` + AI native messaging host → 100330 + 100331 + 100332 |
| 05 | `05-doh-bypass.sh` | dig `cloudflare-dns.com`, `dns.google`, `mozilla.cloudflare-dns.com` → 100311 |
| 06 | `06-browser-shadow-ai-chain.sh` | extension install → DNS burst → TLS connect, all within 30s → 100340 (chain) + 100331 + 100310 + 100312 + 100320 |

## Watch alerts fire

```bash
docker exec waznet-manager bash -c \
  "tail -F /var/ossec/logs/alerts/alerts.json" \
  | jq -c 'select(.rule.id|tonumber>=100300 and tonumber<=100399)'
```

## Tearing down

```bash
docker compose down -v
```

`-v` clears the persisted Wazuh agent state + log volume so the next
`up --build` runs from a clean baseline (important for FIM new-file
events and `frequency` rule windows).

## Deploying just the rules against your existing Wazuh manager

```bash
scp wazuh/decoders/local_decoder.xml manager:/var/ossec/etc/decoders/
scp wazuh/rules/local_rules.xml      manager:/var/ossec/etc/rules/
ssh manager '/var/ossec/bin/wazuh-control restart'
```

You'll also need to ship something equivalent to dnsmasq + the egress
watcher to the agent endpoints — the rules expect those log streams.
For deployments without a local resolver, replace the `dnsmasq`
decoder anchor with whatever DNS source you do have (auditd, Zeek,
unbound, BIND query log) and adjust the `program_name` in the decoder.

## Author

Nadim Saliby — security researcher.
[blog.nadimjsaliby.com](https://blog.nadimjsaliby.com) · contact@nadimjsaliby.com

## License

MIT — see [LICENSE](LICENSE). The lab is intentionally vulnerable; the
copyright notice and the educational-use restriction in the LICENSE
apply to every component in this repository.
