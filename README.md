# airgap-secops

A self-hosted SIEM, EDR, NDR and threat intelligence platform in Rust that runs on your own hardware and makes no outside call unless you turn one on.

![Overview](docs/shots/overview.png)

One server binary (`airgap-secops`) takes logs over syslog, GELF, HTTP or a Graylog pull, keeps 30 days of searchable events, runs detection rules, groups alerts into incidents and serves the web UI. A Linux and Windows endpoint agent (`airgap-agent`), a network sensor (`airgap-sensor`) and a patch helper (`airgap-update`) extend it.

## Features

- Search: a pipe query language (`stats`, `timechart`, `eval`, `lookup ioc` and more) over day-partitioned full-text storage, with saved searches and dashboards.
- Detection: 98 shipped YAML rules mapped to MITRE ATT&CK, each with its own tests, plus a rule editor, risk-based alerting, behavior baselines and an importer for SigmaHQ rules.
- Incidents and playbooks: alerts grouped by shared entities, SLA due dates, a story graph and timeline, and YAML playbooks with approval steps.
- Endpoints: process, network, file and login telemetry, process storylines, ransomware, canary and YARA detection, response actions (isolate, kill, quarantine, collect a file, triage, live response) and fleet hunting with an osquery-like language.
- Network: flows, DNS, HTTP, TLS and SSH metadata from the sensor, NetFlow, IPFIX, Zeek and Suricata records, assets, beacons and a traffic map.
- Threat intelligence: scored indicators, 14 built-in feed subscriptions, off until enabled (abuse.ch URLhaus, ThreatFox, Feodo Tracker and SSLBL; Spamhaus DROP v4 and v6; CISA KEV; Tor exits; Emerging Threats compromised IPs; blocklist.de; CIRCL OSINT; MITRE ATT&CK; Arch and Debian security advisories). abuse.ch feeds need a free Auth-Key from a key file, sent in a header or in the URL path at `{key}`, and never logged, shown or put in an error. Also a knowledge graph of actors and malware, retrohunts, a TAXII 2.1 server and a MISP export.
- Deception: decoy listeners on agents and honeytokens, each touch a high-severity alert.
- Integrity: hash-chained audit log, alerts and sealed event days, with signed checkpoints.
- Operations: noise filters and suppressions, plus a learned baseline of steadily recurring low-risk alert patterns (never an address that intel, deception, containment or an open incident marks as bad; public addresses wait for approval), email alerting, IP geolocation, containment at a UniFi gateway, a local AI analyst (OpenAI-compatible server), detection validation and signed, staged patching.

[docs/FEATURES.md](docs/FEATURES.md) describes each area.

## Requirements

- Rust 1.100.1 (edition 2024) to build; `rust-toolchain.toml` pins it.
- A C compiler. SQLite, zstd and ring build from source; no system libraries are needed.
- Linux on x86_64 to run the server. The deploy scripts assume Arch Linux with UEFI.
- Graylog is optional; without `[graylog]` the server reads only its own syslog, GELF and HTTP listeners.
- Node 24 and Chrome or Chromium for the UI tests; the UI has no build step.

## Install

```bash
cargo build --release -p secops-server
sudo deploy/secops/install.sh target/release/airgap-secops ui deploy/secops/config.toml
sudo -u airgap-secops airgap-secops --config /etc/airgap-secops/config.toml user add admin admin --password-file ./admin.pass
```

The script creates the `airgap-secops` user, `/srv/airgap-secops` and `/etc/airgap-secops`, copies the UI, `rules/` and `playbooks/`, makes the integrity signing key and starts the sandboxed systemd unit. Edit `deploy/secops/config.toml` first: set `web.cert` and `web.key`, or remove both for a self-signed pair, and remove `[graylog]` if you have no Graylog server.

Agents, sensors, Graylog, hardened Arch images and patching are in [deploy/README.md](deploy/README.md).

To look at the UI without installing, run `node tests/ui/mock-server.mjs` and open http://127.0.0.1:8099 (admin, analyst or viewer, password `mock`).

## Example

A minimal unprivileged configuration from a checkout, with data in `./data` and a self-signed certificate. Create the first user with `airgap-secops --config <file> user add`, then start the server with `airgap-secops --config <file>`:

```toml
data_dir = "data"
ui_dir = "ui"
retention_days = 30

[web]
bind = "127.0.0.1:8443"

[ingest]
syslog_udp = "127.0.0.1:5514"
syslog_tcp = "127.0.0.1:1514"
gelf_udp = "127.0.0.1:12201"
gelf_tcp = "127.0.0.1:12201"

[detect]
rules_dir = "rules"
playbooks_dir = "playbooks"
```

Every other key has a default; unknown keys are rejected at start.

A detection rule is a YAML file in `rules/`. This excerpt of `rules/ssh-brute-force.yml` alerts when one address fails SSH login ten times in five minutes; every rule's `tests` run in `cargo test`:

```yaml
id: ssh-brute-force
title: SSH brute force
severity: high
risk: 40
techniques:
  - {id: T1110.001, tactic: credential-access}
kind: stream
detection:
  failed:
    kind: sshd
    action: login_failure
  condition: failed
threshold:
  count: 10
  within: 5m
  by: [src_ip]
tests:
  - name: ten failures from one address
    events:
      - {kind: sshd, action: login_failure, user: bob, src_ip: 203.0.113.9, host: web1, _repeat: 10}
```

A Search page query for the noisiest sources:

```
sshd action=login_failure earliest=-24h | stats count, dc(user) as users by src_ip | where count > 20 | sort -count | head 10
```

## Documentation

| File | Holds |
|---|---|
| [docs/FEATURES.md](docs/FEATURES.md) | Each feature area in detail |
| [docs/DESIGN.md](docs/DESIGN.md) | Architecture, every crate and its contract, the data flow |
| [docs/API.md](docs/API.md) | The HTTP API, route by route |
| [docs/DESIGN-XDR.md](docs/DESIGN-XDR.md) | Endpoint agent, network sensor and intel: event contract and agent protocol |
| [docs/DESIGN-DECEPTION.md](docs/DESIGN-DECEPTION.md) | Decoys and honeytokens |
| [docs/CROWN.md](docs/CROWN.md) | Log sources for high-value systems and their setup |
| [docs/INTEGRITY.md](docs/INTEGRITY.md) | Tamper-evident storage |
| [docs/GEO.md](docs/GEO.md) | IP geolocation |
| [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md) | Every UI page |
| [docs/development.md](docs/development.md) | Building, testing and contributing |
| [deploy/README.md](deploy/README.md) | Deployment walk-through |
| [deploy/agent-windows/README.md](deploy/agent-windows/README.md) | Windows agent |
| [deploy/update/README.md](deploy/update/README.md) | Automated patching |

## License

MIT. See [LICENSE](LICENSE).
