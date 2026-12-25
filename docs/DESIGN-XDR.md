# EDR/XDR, network analysis and threat intelligence

The platform extends the SOC with EDR/XDR, network analysis and threat intelligence, taking the most praised features of the leading products in each category.

Research: `docs/research/edr-xdr.md` (CrowdStrike, Microsoft, SentinelOne, Palo Alto Cortex, Sophos, Trend Micro), `docs/research/ndr.md` (Darktrace, Vectra, ExtraHop, Corelight, Zeek and Suricata, Arkime, Security Onion), `docs/research/threat-intel.md` (Recorded Future, Google TI, CrowdStrike, ThreatConnect, Anomali, EclecticIQ, OpenCTI, MISP). This file is the contract for the endpoint, network and intel crates; `docs/DESIGN.md` describes the whole platform.

## What we build, and where it comes from

| Capability | Leaders praised for it | Crate |
|---|---|---|
| Lightweight Linux and Windows endpoint agent: process, network, file and login telemetry, Windows event logs | CrowdStrike, SentinelOne, Sophos, Defender, Cortex | secops-agent |
| Process tree and attack story (storyline) per host, alerts placed on the tree | Threat Graph, Storyline, Defender incidents, Cortex causality, Sophos RCA, Trend Workbench | secops-edr |
| One-click host isolation with timed release, kill process, quarantine file | all six EDR leaders, Darktrace | secops-agent + secops-edr |
| Live response: allowlisted commands, file and triage collection, full audit | CrowdStrike RTR, Defender, SentinelOne, Cortex, Sophos | secops-agent + secops-edr |
| Behavioral endpoint rules (Sigma process_creation style) | CrowdStrike IOAs, Cortex BIOC, Defender custom detections, S1 STAR | rules/ (secops-detect) |
| Ransomware detection: write-burst plus entropy per process, auto-kill | SentinelOne, Sophos CryptoGuard, Trend, Defender | secops-agent |
| File integrity monitoring and yara-x scanning on demand and of new executables | universal; Google TI livehunt | secops-agent, rules from secops-intel |
| Software inventory and vulnerability matching, KEV first | Spotlight, Defender TVM, Cortex, Trend; Recorded Future, CrowdStrike, Google for KEV | secops-agent, secops-intel |
| Canary files and honeytokens | Sophos, Cortex (deception) | secops-agent, secops-deceive |
| Fleet view: enrollment, health, policy push, tamper alert on missed heartbeat | all EDR; Corelight fleet policy | secops-edr |
| Passive network sensor: flows plus DNS, HTTP, TLS, SSH, DHCP metadata, Community ID | ExtraHop, Corelight, Zeek, Security Onion, Arkime, Vectra | secops-ndr |
| Encrypted traffic analysis without decryption: JA4, JA4S, JA3, SNI, certificates, HASSH | ExtraHop, Corelight, Arkime | secops-ndr |
| Rolling pcap ring buffer with alert-to-packets drill-down | ExtraHop, Corelight Smart PCAP, Arkime, Security Onion | secops-ndr |
| Passive asset inventory from DHCP, ARP, mDNS, SNI, JA4; new-device alerts | ExtraHop, Corelight, Darktrace | secops-ndr |
| Beaconing, DNS tunneling, lateral movement and scan analytics, per-host baselines | Vectra, Darktrace, ExtraHop, Corelight | secops-ndr |
| Suricata eve.json and Zeek JSON ingest joined by Community ID | Corelight, Security Onion, Arkime | secops-ingest (parsers) |
| NetFlow v5/v9 and IPFIX collector for the UniFi gateway | needed for routed traffic | secops-ndr |
| Feed connectors with schedule, normalization, dedup, per-source observations | Recorded Future, Anomali, ThreatConnect, EclecticIQ, OpenCTI, MISP | secops-intel |
| Risk score 0-99 with the evidence rules that produced it, confidence decay and expiry | Recorded Future, ThreatConnect, Anomali, OpenCTI, MISP | secops-intel |
| Sightings with true and false positive marking feeding the score | OpenCTI, MISP, Anomali | secops-intel |
| STIX 2.1 knowledge graph: actors, malware, campaigns, reports, attack patterns, relationships | OpenCTI, EclecticIQ, ThreatConnect, MISP | secops-intel |
| ATT&CK mapping of actors and malware, coverage against our rules | CrowdStrike, Google, OpenCTI | secops-intel |
| Livehunt: saved YARA and pattern rules matched on ingest and on endpoints; retrohunt on new rules | Google TI (VirusTotal), Anomali | secops-intel, secops-agent |
| TAXII 2.1 server and client, MISP feed import and export | OpenCTI, MISP, Anomali, EclecticIQ | secops-intel |
| Warninglists that suppress known-benign indicators | MISP | secops-intel |
| Intel reports and adversary profiles | CrowdStrike, Mandiant, OpenCTI | secops-intel |
| Alert enrichment with indicator context on every match | about 7 of 8 TI leaders | secops-intel + secops-server |
| XDR correlation: endpoint process, its connections, the sensor's view and intel hits on one incident | Defender XDR, Cortex XDR, Trend Vision One | secops-edr + secops-case |

Out of scope (needs vendor-scale data or is unsafe here): global reputation graphs, cloud sandboxes, managed hunting, crowd-trained models, TLS decryption, autonomous network blocking without an analyst, kernel tamper protection against root, agents on ESXi (syslog only).

## Airgap principles, extended

- The agent talks only to the airgap-secops server, over HTTPS; with `ca_file` set it trusts that CA and no other. It opens no listening port, except the decoy listeners an admin gives it (`docs/DESIGN-DECEPTION.md`), which run in a separate unprivileged process.
- Every intel feed is off until an operator enables it. A feed fetches only its own configured URL, at most at its stated rate limit. Feed terms are shown with the feed; OpenPhish is never built in (its terms forbid organizational security use).
- Response actions from the UI are one click for analysts and audited. A playbook's endpoint actions run when the run reaches them; the shipped endpoint containment playbook asks an analyst first. Isolation always keeps the channel to the server open and always has a release time (1 to 10080 minutes).

## Crates and ownership

- `secops-edr` (library): fleet registry, enrollment, agent auth, commands, policies, process tree and storyline store, XDR correlation, agent file store. Tables prefixed `edr_`.
- `secops-agent` (binary `airgap-agent`): the Linux and Windows endpoint agent. On Linux an optional sensor module runs `secops-ndr`'s sensor when configured.
- `secops-ndr` (library plus binary `airgap-sensor` for a standalone sensor): capture, flow table, protocol parsers, fingerprints, pcap ring, flow collectors, network analytics. Tables prefixed `ndr_`.
- `secops-intel`: indicators, feeds, scoring, sightings, graph, ATT&CK, YARA and pattern hunts, TAXII, MISP, warninglists, reports, vulnerabilities. Tables prefixed `intel_`.
- `secops-winlog` (library): Windows event log records and their normalization ("Windows" below).
- `secops-server`: wiring, API and UI pages for each.

## Event contract

Telemetry is `secops_core::Event`. `kind` names the record type; `fields` keys are dotted, ECS-style. Every field below is optional except where a record type cannot exist without it.

Endpoint (`source = "agent"`, `host` = the agent's hostname, `fields["agent.id"]` always set):
- `edr.process`, action `process_start` or `process_end`. `process` = short name, `user` = user name. Fields: `process.pid`, `process.ppid`, `process.entity_id` (stable: hex of the first 16 bytes of sha256 over `agent_id:boot_id:pid:start_ticks`, where the boot id and the start time in clock ticks since boot stand for "start time" and survive an agent restart; `secops_core::agent::entity_id`), `process.parent.entity_id`, `process.executable`, `process.command_line`, `process.cwd`, `process.hash.sha256`, `process.user.id`, `process.parent.executable`, `process.parent.name` (so log-based rules such as `shell-from-web-server` apply), `process.exit_code`, `process.start` (RFC 3339).
- `edr.network`, action `connection_open` (outbound connect or accepted inbound) or `listen`. `src_ip`, `dst_ip`, `process` = short name, `user`. Fields: `network.transport`, `network.direction` (`outbound`, `inbound`; a listener has none), `source.port`, `destination.port`, `network.community_id`, `process.entity_id`, `process.executable`, `process.pid`.
- `edr.file`, action `file_create`, `file_modify`, `file_delete`, `file_rename`, `file_attrib` (inotify on the policy's FIM paths; no process is known) and `file_read` (fanotify on the policy's `fim.read_paths`, with the reader). Fields: `file.path`, `file.target_path` (rename), `file.hash.sha256`, `file.size`, `fim.rule` (the watched path that matched); for `file_read` also `process.entity_id`, `process.executable`, `process.pid` and `process` = short name.
- `edr.auth`, action `login_success`, `login_failure`, `sudo`, `logout`. `user`, `src_ip`. Fields: `auth.method`, `auth.service`, `sudo.command` and `sudo.target_user` for sudo.
- `edr.module`, action `module_load`: kernel module load. Fields `module.name`, `module.size`.
- `edr.detection`, action `detection`: an agent-side detection (ransomware burst, canary touched, yara hit). `severity` is the detection's. Fields: `detection.name` (`ransomware`, `canary`, `yara`), `detection.severity`, `yara.rule`, `file.path`, `process.entity_id`, `process.executable`, `process.pid`, `detection.files` (ransomware: files rewritten in the window), `detection.killed` (`true` when the agent killed the process). The server turns these into alerts through shipped rules.
- `edr.response`, made by the server when an agent reports a command's result: action `response_done` or `response_failed`. Fields `response.action`, `response.status`, `response.author`, `command.id`, `incident_id` when the command was filed under one.
- `edr.agent`, made by the server: action `agent_offline` (silent for `edr.offline_seconds`, once per silence) or `agent_online` (its next heartbeat). Field `agent.last_seen` on offline.
- `edr.vulnerability`, made by the server when an agent's package inventory matches a known exploited vulnerability: action `kev_package`, severity high. Fields `package.name`, `package.version`, `package.fixed_version`, `vulnerability.id`, `vulnerability.cve`, `vulnerability.severity`, `vulnerability.kev`, `vulnerability.kev_due`, `os.family`.

The server takes from an agent only `edr.*` and `ndr.*` kinds, except the three server-made kinds above, and the decoy and honeytoken touches `deception.<protocol>` and `deception.file`; it sets `source` to `sensor` for `ndr.*` and `agent` for the rest. Events from the `agent` and `sensor` sources skip the ingest parsers (they arrive normalized) but go through the pipeline, assets and intel tagging like any other.

Network (`source = "sensor"` from live capture, `"pcap"` from a capture file or an upload, `"netflow"` from the collector; `host` = the sensor's hostname, `pcap-import` for an upload, the exporter's address for flow records). The standalone sensor posts through `POST /api/ingest`, which sets `source = "http"`; the kinds are what identify network records.
- `ndr.conn`: one per finished or timed-out flow. `src_ip`, `dst_ip`. Fields: `network.community_id`, `network.transport`, `network.protocol` (detected app protocol), `source.port`, `destination.port`, `source.mac`, `destination.mac`, `network.bytes_out`, `network.bytes_in`, `network.packets_out`, `network.packets_in`, `conn.state` (Zeek conn_state names), `conn.duration_ms`, `conn.uid`.
- Every protocol record below (`ndr.dns` to `ndr.dhcp`) also carries its connection's `src_ip`, `dst_ip`, `source.port`, `destination.port`, `network.transport`, `network.community_id` and `conn.uid`, so it joins its `ndr.conn` without a lookup.
- `ndr.dns`: `dns.question.name`, `dns.question.type`, `dns.response_code` (`NOERROR`, `NXDOMAIN`, ...), `dns.answers` (comma list), `dns.ttl`, `network.community_id`. On the server the network analytics add `dns.question.registered_domain`, `dns.question.entropy` and the tag `ndr:new-domain` (first time the network asks for that registered domain, after the learning period) to `ndr.dns`, `zeek.dns` and `suricata.dns` before rules run.
- `ndr.http`: `http.request.method`, `url.domain`, `url.path`, `user_agent.original`, `http.response.status_code`, `http.request.body.bytes`, `http.response.body.bytes`, `url.query`, `http.request.auth` (`basic` when the request carried HTTP Basic credentials; the secret is never kept).
- `ndr.tls`: `tls.version`, `tls.client.server_name`, `tls.client.ja4`, `tls.client.ja3`, `tls.server.ja4s`, `tls.server.ja3s`, `tls.server.x509.subject`, `tls.server.x509.issuer`, `tls.server.x509.not_after`, `tls.server.x509.sha256`, `tls.server.self_signed`, `tls.next_protocol`, `tls.server.x509.not_before`, `tls.server.x509.alternative_names` (comma list of DNS names), `tls.cipher`. TLS 1.3 encrypts the certificate, so its records carry the hello fields only.
- `ndr.ssh`: `ssh.client`, `ssh.server`, `ssh.hassh`, `ssh.hassh_server`.
- `ndr.dhcp`: `source.mac`, `dhcp.hostname`, `dhcp.assigned_ip`, `dhcp.vendor_class`.
- `ndr.flow`: a NetFlow or IPFIX record, same fields as `ndr.conn` where the exporter has them, plus `netflow.exporter`, `netflow.version`, `netflow.tcp_flags` and `netflow.sampling_interval`; byte and packet counts are already multiplied by the sampling interval.
- `ndr.arp`: an address seen in an ARP request or reply, once per MAC and IP pair a day. `src_ip`, fields `source.mac`, `arp.op`. Feeds the asset inventory.
- `ndr.sensor`, action `filter_stats`: the standalone sensor's edge filter counters (`filter.packets`, `filter.events`, `filter.kind.<kind>`).
- `ndr.notice`: a sensor or analytics finding (beacon, tunnel, scan, new device, self-signed certificate). Fields `notice.name`, `notice.score`, `network.community_id`. The sensor raises `notice.name = cleartext-credentials` with `credential.protocol` (`http-basic`, `ftp`, `telnet`) and the user name when one was sent; the password never leaves the parser.
- `suricata.alert`, `suricata.dns`, `suricata.tls`, `suricata.http`, `suricata.flow`, and `zeek.<log>` for imported engine output, using the same field names, `network.community_id` from the engine.

Intel:
- A match on ingest adds tags `ioc:<source>` and fields `threat.indicator.value`, `threat.indicator.type`, `threat.indicator.score`, `threat.indicator.sources`, `threat.actor` when the graph links one.

## Agent protocol

All under `/api/agent/`, HTTPS, JSON, gzip request bodies accepted. Auth header `Authorization: Agent <agent_id>:<secret>` after enrollment; the server stores only sha256 of the secret and compares in constant time.

- `POST /api/agent/enroll` `{token, hostname, machine_id, os, kernel, version}` → `{agent_id, secret, policy, policy_version}`. Tokens are created by an admin, can be multi-use with an expiry, and are stored hashed.
- `POST /api/agent/heartbeat` `{version, uptime_s, stats, isolated, isolated_until, policy_version}` → `{commands: [{id, action, args}], policy_version, update?}`. Heartbeat every 30 s. An agent silent for `edr.offline_seconds` (180) raises an `Agent offline` alert once. `update` offers a release on the agent's update ring. `policy_version` is the first 8 bytes, in hex, of the sha256 of the policy as served (YARA rules included), so any change reaches the agent. The same machine id enrolling again keeps its agent id and gets a new secret.
- `GET /api/agent/policy` → policy JSON: telemetry switches, FIM paths, canary paths, ransomware thresholds, allowed live-response commands, YARA rules, sensor settings, the collection size limit, deception, emulation, hunt limits, the edge filter and the Windows section.
- `POST /api/agent/events` body: array of Event. The server overwrites `source`, `host` and `agent.id` from the authenticated agent and submits to the pipeline.
- `POST /api/agent/commands/{id}/result` `{status, output}`; `PUT /api/agent/files/{command_id}` raw body for a collected file, triage bundle or pcap (size-capped by `edr.max_file_bytes`, stored by sha256 under `edr.files_dir`, `data_dir/agent-files/` by default).
- `GET /api/agent/update/{sha}/manifest`, `GET /api/agent/update/{sha}/file` and `POST /api/agent/update/report`: agent updates from signed release bundles (`deploy/update/README.md`). `GET /api/agent/installers/{name}` serves the programs of the server's package, those an admin put in `data_dir/agent-installers/`, and the server's CA.
- A network sensor enrolls and reports the same way. Its machine id ends in `:sensor`, so one computer can be both; it answers only the `pcap` command, and hunts, playbooks and agent updates leave it out.
- Response actions: `isolate {minutes}`, `release`, `kill {pid, entity_id}`, `quarantine {path}`, `restore {quarantine_id}`, `collect_file {path}`, `triage`, `yara_scan {paths, rule_ids}`, `live {command, arg?}` (allowlisted command names only, each a fixed argv in the agent with at most one validated parameter, never a shell string), `pcap {community_id, from, to}` (sensor module), `inventory`, `emulate {test_id, marker}` (a detection test from secops-emulate, only when the agent's policy allows emulation; off by default) and `hunt {query, max_rows, ...}` (a fleet hunt query, read only). Isolate, kill and quarantine sent from the console are mailed as containment (secops-notify), like a playbook's. The wire types are `secops_core::agent`.

The agent buffers events on disk (bounded, oldest dropped first with a counter) when the server is unreachable.

### The Linux agent (`crates/secops-agent`, binary `airgap-agent`)

Config `/etc/airgap-agent/agent.toml` (`server_url` HTTPS only, `ca_file`, `enroll_token_file`, `state_dir`, `buffer_max_bytes`, `hostname`, `[sensor]`, `[update]`, `[windows]`); sample and systemd unit in `deploy/agent/`; `airgap-agent install` writes both. It runs as root with a reduced capability set. Each collector runs on its own thread, restarts itself after an error (shown in the heartbeat's `errors`), and reads the current policy, so a policy change takes effect without a restart.

- Processes: the netlink process connector (CN_PROC) for exec and exit, enriched from `/proc` (exe, cmdline, cwd, uid, ppid, start time, sha256 of the executable cached by device, inode, size and mtime). Processes already running at start are reported once as `process_running`, so storylines have their parents and rules keyed on `process_start` do not re-fire on a restart. An exec keeps the pid and start time, so a process that execs keeps its entity id; the storyline shows its latest image.
- Network: NETLINK_SOCK_DIAG dumps of TCP (established and listening) and UDP sockets every `telemetry.network_poll_secs`; new sockets are reported, owners found through `/proc/<pid>/fd` socket inodes. Connections between two loopback addresses are not reported.
- Files: inotify on `fim.paths` (non-recursive; `*` matches a path part, re-expanded every five minutes); a create and its first write are one `file_create`, a move pair is one `file_rename`. fanotify reports opens of `fim.read_paths` with the reader (`file_read`), any open or write of a canary file, and close-after-write on the mounts of `ransomware.paths` for the ransomware heuristic.
- Logins and sudo: a `journalctl -o json -f` child filtered to the auth and authpriv facilities, resuming after the saved cursor. Chosen over reading the journal files because their format is compressed, rotated and versioned, and journalctl already handles all of it.
- Kernel modules: a diff of `/proc/modules` every 10 seconds.
- Ransomware: per process, distinct files closed after writing whose first 64 KiB have Shannon entropy at or above `min_entropy`, at least `min_files` within `window_secs`; one detection per process, and a SIGKILL when `kill` is set.
- YARA: yara-x, each policy rule in a namespace named by its id; `yara_scan` walks the given paths without following links, and `yara.scan_new_executables` scans each new executable once per hash.
- Isolation: an nftables table `airgap_isolate` (input, output and forward chains, policy drop) that keeps loopback, DHCP, IPv6 neighbor discovery and the airgap-secops server's resolved addresses and port; the server's name is pinned to those addresses while isolated, since DNS is blocked. The release time is stored in the state directory and enforced by the agent every 10 seconds and at start, so a host is released on time without the server, and an isolation that a reboot removed is put back until then.
- Quarantine: the file moves into `state_dir/quarantine` (0700) with mode 000, beside a record of its path, mode, owner and sha256; restore refuses to overwrite and puts mode and owner back. The agent's own state and binary are refused.
- Live response: `ps`, `sockets`, `who`, `last`, `uptime`, `df`, `ip-addr`, `ip-route`, `lsmod`, `failed-units` without arguments, and `unit-status`, `unit-log`, `resolve`, `user-id` with one; a command must be both in the policy's `live.allowed` and known to the agent.
- Sensor slot: `secops_agent::sensor::Sensor` (start with a context holding the `[sensor]` settings, the policy's `sensor` section and an event sink; `pcap` by Community ID and time range). `main.rs` `builtin_sensor()` links in `NdrSensor`, secops-ndr's sensor.

## Sensor

AF_PACKET capture on a named interface (TPACKET_V3 when available) with no kernel BPF: the optional capture filter (`[sensor.filter]`, pcap-filter style) runs in user space; snaplen configurable. Flow table keyed by Community ID with idle and active timeouts. Parsers: Ethernet, VLAN, IPv4, IPv6, TCP, UDP, ICMP, ARP; DNS over UDP and TCP; HTTP/1.x requests and responses; TLS ClientHello, ServerHello and certificates (TLS 1.2, and the hellos of TLS 1.3); SSH banners and KEXINIT; DHCPv4. Pcap ring: fixed-size segment files with a time index; `pcap` extract by Community ID and time. Collectors: NetFlow v5, v9 and IPFIX over UDP. Runs standalone (`airgap-sensor`, posts batches to `POST /api/ingest` with the ingest bearer token, buffering in memory while the server is down) or inside the agent through `secops_ndr::sensor::run`. The flow table hashes the canonical 5-tuple that Community ID is computed from and computes the ID once per flow; ICMP flows use the address-only Community ID that `secops_core::community_id` produces (no type and code mapping), so they do not match other tools.

Network analytics run on the server over `ndr.*` and `edr.network` events: beacon scoring per source and destination pair (interval and size regularity), DNS tunneling (label entropy and length, query volume per registered domain, TXT and NXDOMAIN rates), new device and new external destination, internal scan and fan-out, large outbound transfer against the host's baseline, rare JA4, and self-signed, expired or mismatched certificates. Findings are alerts with risk points, so risk-based alerting and incident grouping apply.

A beacon alert names the server when it can. The name comes from the TLS client hello (`tls.client.server_name`), where a client can put anything, so it counts as confirmed only when a DNS answer to the same source, seen in the day before, held the destination address for that name, directly or along its CNAME chain. The summary then ends in `server <name> confirmed by DNS` and the alert carries `server_name`, which suppressions can match. Any other name is shown as `unconfirmed server name <name>` and stays out of `server_name`. A pair whose scored connections asked for more than one name, or sent a hello without one, has no confirmed name. Lookups the sensors cannot read (DNS over TLS or HTTPS, a sensor that does not see the client) confirm nothing. The check trusts the DNS answers on the wire: a compromised host that also asks a resolver of the attacker's can confirm a name of its choice, so keep outbound DNS to your own resolvers.

## Threat intelligence

Built on the IOC store. Remote feeds are called subscriptions in the API (`/api/intel/subscriptions`), because `/api/intel/feeds` lists the inbox folders; they live in `intel_feeds` with URL, format, schedule, minimum interval, enabled flag, reliability, license note and optional API key file. Shipped definitions, all disabled: abuse.ch URLhaus, ThreatFox, Feodo Tracker and SSL Blacklist, Spamhaus DROP for IPv4 and IPv6, CISA KEV, Tor exit list, Emerging Threats compromised IPs, blocklist.de, CIRCL OSINT MISP feed, the MITRE ATT&CK enterprise bundle, and the Arch Linux and Debian security trackers. `intel.feeds_enabled` (default false) is a master switch over every feed's own switch. Score 0-99 from source reliability, corroboration across sources, sightings, recency and type-specific decay, with the evidence list stored beside it. Matching uses only active indicators at or above `intel.score_floor` and not on a warninglist. `threat.indicator.sources` is a comma-separated list; `threat.actor` likewise when several actors are linked.

Timers: due feeds every minute (jitter up to a tenth of the schedule, at most 15 minutes, never inside a feed's minimum interval), rescoring and the pruning of unmarked sightings older than 90 days hourly, and expired indicators deleted 90 days after they expire (they stop matching at once). Pattern hunts search the retained events when created or changed; YARA hunts are offered to agents through the policy, and an `edr.detection` with `yara.rule` naming a hunt's rule becomes a sighting of that hunt.

Writes and the shared database: the IOC store writes `soc.db`, where every other part of the server writes too, each through its own connection with a 10 s busy timeout. A write that grows with a feed or a file (a feed run, an upload, a TAXII page, a MISP event, the KEV, Arch and Debian replaces, a warninglist import, the hourly rescore) runs through `IocStore::in_chunks`: it commits every 5,000 rows or 200 ms, whichever comes first, and then leaves the write lock free for 100 ms, SQLite's longest busy-handler sleep, so a writer waiting on it gets in within about 300 ms. In one transaction, a first URLhaus run (about 140,000 new indicators) holds the lock long enough for UEBA, the notify tick, the integrity sweep and the Graylog puller to fail with "database is locked". Chunks change what a failure leaves: the open chunk rolls back, the chunks before it stay, and the run is recorded as an error with its ETag, Last-Modified, TAXII cursor and last counts unchanged, so the next run fetches the same document again and stores the rest (upserts make the repeat harmless). Replaces never delete first: KEV and tracker rows and warninglist entries are written over the old ones, then the ones no longer listed are deleted, so a reader between chunks sees old and new rows together, never a table half empty. `IocStore::in_batch`, one transaction, is kept for small writes that must land together (a report with its edges, a batch of sightings, hunt match counts).

## XDR correlation

- An endpoint alert carries `process.entity_id`; the storyline is the process tree around it, with its connections, files and the network sensor's records joined by `network.community_id`.
- secops-case incident grouping also joins alerts that share a `process.entity_id` storyline root or a `network.community_id`.
- The incident page shows the storyline graph and offers the response actions for its hosts.

## Windows

### The Windows agent (`airgap-agent.exe`)

The same crate and protocol as the Linux agent; everything Windows-specific is in `crates/secops-agent/src/win/`, with the Win32 calls in `win/sys/` behind `cfg(windows)` and the Linux modules behind `cfg(not(windows))`, so the Linux build is unchanged. Decisions are behind traits (`Subscription`, `BookmarkStore`, `Durable`, `Processes`, `Registry`, `Runner`, `Sampler`) with fakes, so they are tested on Linux. It runs as the `airgap-agent` service (LocalSystem, restart on failure); state is in `%ProgramData%\airgap-agent`, limited to SYSTEM and Administrators by a protected DACL. Install, configuration and response details are in `deploy/agent-windows/README.md`.

- Collection: one thread per channel, `EvtSubscribe` with a bookmark per channel. A batch is handed to the shipper, which sends it or writes it to the disk buffer and then answers; only then is the bookmark saved (by rename). A crash before that re-reads the batch; nothing is skipped. An error drops the subscription, which reopens from the bookmark. Records go out raw as `edr.winlog`.
- Channels: Security (an XPath of the logon, process, service, task, account, group, log-cleared and audit-policy ids), System, Sysmon, PowerShell and Windows PowerShell, Defender, TaskScheduler, WMI-Activity, Bits-Client, TerminalServices-*, DNS-Client, CodeIntegrity and AppLocker. `[windows]` in agent.toml and the policy's `windows` section (`channels`, `disabled_channels`) add and remove channels; optional ones may be missing. Each channel's count is in the heartbeat as `winlog:<channel>`.
- With Sysmon present, Security 4688 is marked (`winlog.agent.sysmon`), so the server keeps Sysmon 1 as the process record of the storyline.
- Kill checks the pid against a ledger of process starts from Sysmon 1 and 4688 (entity id and start time, within 2 s), then `TerminateProcess`; it refuses the system processes and itself. Isolation is a group of Windows Firewall rules; quarantine, restore, triage, YARA and live commands as listed in the README.
- Ransomware and canaries: `ReadDirectoryChangesW` on the policy's paths, using the Linux agent's burst heuristic on change counts (entropy is not read on Windows; the writer is not known, so no kill).

### Normalization (`crates/secops-winlog`)

The server maps a raw record onto the platform's kinds and ECS-style names and keeps the original under `winlog.*` (`winlog.event_data.<Name>` for each data item). It accepts the agent's EvtRender XML, Winlogbeat JSON (`winlog.*`) and NXLog JSON (flat keys), whether posted to `/api/ingest` or sent as GELF or syslog; the ingest parser registry tries it after the structured parsers.

| Source | Ids | Kind and action |
|---|---|---|
| Sysmon | 1, 5 | `edr.process` `process_start`, `process_end` |
| Sysmon | 3 | `edr.network` `connection_open`, with `network.community_id` |
| Sysmon | 6, 7 | `edr.module` `driver_load`, `image_load` |
| Sysmon | 8, 10, 25 | `edr.process` `create_remote_thread`, `process_access`, `process_tampering` |
| Sysmon | 11, 23, 26, 2, 15, 9 | `edr.file` `file_create`, `file_delete`, `file_time_change`, `file_stream`, `raw_access_read` |
| Sysmon | 12, 13, 14 | `edr.registry` `registry_create`/`registry_delete`, `registry_set`, `registry_rename` |
| Sysmon | 17, 18 | `edr.file` `pipe_create`, `pipe_connect` |
| Sysmon | 19, 20, 21 | `edr.wmi` filter, consumer, binding |
| Sysmon | 22 | `edr.dns` `dns_query` |
| Sysmon | 24, 27, 28, 29 | clipboard, executable blocked, shredding blocked, executable detected |
| Security | 4688, 4689 | `edr.process` `process_start`, `process_end`; the parent found by pid and time on the same agent |
| Security | 4624, 4625, 4634, 4647, 4648, 4672 | `edr.auth` |
| Security | 4720-4726, 4738, 4728, 4732, 4756 and the other group ids | `edr.account` |
| Security | 4697; System 7045 | `edr.service` `service_install` |
| Security | 4698-4702 | `edr.task` |
| Security | 1102; System 104 | `edr.audit` `log_cleared` |
| Security | 4719 | `edr.audit` `audit_policy_change` |
| PowerShell | 4103, 4104, 400, 600, 800 | `edr.script` |
| Defender | detections, and configuration and protection changes | `edr.detection`, `edr.audit` |

Process entity ids are the Sysmon `ProcessGuid` as hex, or for 4688 a hash of computer, pid and creation time; the storyline's walk up stops at the Windows session processes (smss, csrss, wininit, winlogon, services, svchost, lsass, userinit, explorer, ...).

### Sigma

`deploy/secops/sigma-mapping.yaml` maps the Windows logsources: the Sysmon categories, `ps_*`, and the services by channel (security, system, application, sysmon, powershell, windefend, taskscheduler, wmi, bits-client, dns-client, codeintegrity-operational, applocker, terminalservices-*). A logsource's `fallback: winlog.event_data.` resolves any Sigma field it does not name to the record's own field, so rules work without a mapping line per field. Each Windows entry requires `host.os.type: windows`, and the library indexes such rules apart: events from other systems never reach them.

### Platform rules

`rules/win-*.yml`: security log cleared, Sysmon or Defender tampering, the agent stopped or disabled, LSASS memory access, a service installed from a user-writable folder, encoded PowerShell, and a scheduled task created by an Office or browser process.
