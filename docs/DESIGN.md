# airgap-secops design

A self-hosted security operations platform for one estate: SIEM, endpoint detection and response, network detection and threat intelligence, built from what customers praise most in the market leaders (research: `docs/research.md` and `docs/research/`). The server is one Rust binary on a hardened Arch Linux host that keeps 30 days of events; it takes logs from a Graylog server that keeps 90 days and from its own listeners, telemetry from Linux and Windows endpoint agents, and network records from passive sensors and NetFlow. The UI wears the airgap theme. Stage 2 (EDR, XDR, NDR, threat intelligence and Windows) is specified in `docs/DESIGN-XDR.md`.

## What we build, and where it comes from

| Capability | Leaders praised for it | Module |
|---|---|---|
| One query language with pipes for search, stats, hunting and pivots | Splunk SPL, Sentinel KQL, SecOps YARA-L | secops-query |
| Normalized event model so any analyst queries any source the same way | Google SecOps UDM | secops-core |
| Fast full-text search over every event | Elastic, Graylog | secops-store |
| Stream routing, field parsing and enrichment at ingest | Graylog pipelines, Datadog | secops-ingest |
| Prebuilt analytic rules plus custom rules in a readable format, mapped to MITRE ATT&CK | Sentinel, SecOps, CrowdStrike | secops-detect (`rules/`) |
| Risk-based alerting: findings add risk to an entity, one alert when it crosses a threshold | Splunk RBA, Exabeam, Securonix | secops-detect |
| Behavior baselines: first-seen, rare and volume anomalies per user and host | Exabeam, Securonix, Vectra | secops-detect (ueba) |
| Community detection library: SigmaHQ rules imported offline and run beside the platform's own | Sentinel, Elastic, SecOps | secops-sigma |
| Threat intel: scored indicators, feeds, sightings, STIX graph, hunts, TAXII and MISP, retrohunt | Recorded Future, OpenCTI, Google TI, MISP | secops-intel |
| Attack-story graph: related alerts grouped into one incident with their entities | Defender XDR, CrowdStrike | secops-case |
| Case lifecycle with assignment, SLA due dates, overdue flags and MTTR | ServiceNow SecOps, Swimlane | secops-case |
| Per-incident war room: notes, actions and evidence on one timeline | Cortex XSOAR | secops-case |
| Automatic entity timelines | Exabeam | secops-server + secops-query |
| Playbooks: visual no-code builder, prebuilt packs, a script step for power users | Splunk SOAR, Tines, XSOAR | secops-playbook |
| Response actions behind an approval: host isolation, kill, quarantine, network block | CrowdStrike, Defender, Darktrace | secops-playbook, secops-edr, secops-contain |
| Linux and Windows endpoint agent: telemetry, local detections, response, live response | CrowdStrike, SentinelOne, Defender, Sophos | secops-agent |
| Fleet, enrollment, policies, process storyline and XDR correlation | CrowdStrike Threat Graph, SentinelOne Storyline, Cortex | secops-edr |
| Windows event logs from the agent, Winlogbeat or NXLog, mapped onto the endpoint contract | Defender, Elastic, Sentinel | secops-winlog |
| Passive network sensor, pcap ring, NetFlow and IPFIX, network analytics and asset inventory | ExtraHop, Corelight, Vectra, Darktrace | secops-ndr |
| Fleet-wide live hunting over the agents' own tables | osquery, CrowdStrike RTR, Velociraptor | secops-hunt |
| Network containment for devices that cannot run an agent, and blackholing outside addresses | Darktrace, Defender, Cortex | secops-contain |
| Decoy services and honeytokens | Thinkst Canary, Cortex, Sophos | secops-deceive |
| Crown-jewel sources: vault broker, forge, vCenter and ESXi, Home Assistant, Cloudflare, Linux hosts | Splunk ES, Sentinel content hubs | secops-crown |
| Offline IP geolocation, geo detections and a traffic map | Splunk iplocation, Elastic GeoIP | secops-geo |
| Noise reduction: ingest filters, suppression, throttling, known-good lists | Splunk ES, Sentinel, Cribl | secops-filter |
| Detection validation: emulation tests and red-team imports judged by the alerts they raise | AttackIQ, SafeBreach, Atomic Red Team | secops-emulate, secops-validate |
| Local AI analyst: summaries, next steps, explanations, plain-English search | Microsoft Security Copilot, Google SecOps Gemini | secops-analyst |
| Email alerting with batching, cooldowns and mutes | PagerDuty, Sentinel | secops-notify |
| Tamper-evident storage: hash chains, signed checkpoints, off-box witnesses | Splunk data integrity, Chronicle | secops-integrity |
| Staged, signed and reversible patching of the appliances and agents | Fleet managers, Defender for Endpoint | secops-update |
| Easy setup: one server binary, one config file, sane defaults | Sentinel, Tines | secops-server |

Out of scope: TLS decryption, sandbox detonation, ML models beyond statistics, global reputation data, and agents on ESXi (ESXi sends syslog).

## Airgap principles

- No call leaves the server unless an operator configures it. Each outside connection has its own switch: the Graylog puller (`[graylog]`), remote intel feeds (`intel.feeds_enabled` and the feed's own switch), the geo database fetch (`geo.fetch_enabled`), the vCenter and Cloudflare pulls (`[crown.vcenter]`, `[crown.cloudflare]`), UniFi containment (`[unifi]`), the AI analyst's model server (`[analyst]`, held to `allowed_endpoints`), mail (`[notify]`), the release mirror (`updates.fetch_url`) and playbook connectors. Intel feeds also arrive as files dropped into `intel/inbox/<feed>/` or uploaded in the UI.
- No external fonts, scripts or CDNs; the UI vendors airgap-theme.
- An analyst's response action from the UI is one click and audited. A playbook action step runs when the run reaches it; the shipped playbooks put an approval step before every action, and a UniFi containment from a run without an approved approval step waits on the Containment page for an analyst.

## Data flow

```
sources -> Graylog (90 days) --pull--> secops-ingest --> parse, pipeline, assets
syslog / GELF / HTTP ----------------^      ^    ^              |
vCenter, Cloudflare (pull) ----------------+    |              v
airgap-agent (edr.*, deception.*) --/api/agent--+   crown context, geo, network enrichment,
airgap-sensor, NetFlow/IPFIX (ndr.*) -----------+   intel matcher, deception matching
                                                               |
                                                               v
                                               secops-filter (known-good tags, ingest filters)
                                                               |
                                                               v
                                               secops-store (day partitions, 30 days)
                                                               |
              +-----------------------+------------------------+-----------------------+
              v                       v                        v                       v
     secops-detect and secops-sigma   secops-ndr analytics     secops-query            secops-intel
     (stream and scheduled rules,     (beacons, tunnels,       (search, dashboards,    (retrohunt,
      UEBA, RBA)                       scans, new devices)      timelines)              pattern hunts)
              |                       |
              v                       v
     alerts -> suppression, risk, throttle -> secops-case (incidents, story graph)
                                                 -> secops-notify (mail)
                                                 -> secops-playbook -> secops-edr, secops-contain, connectors
```

## Modules and their contracts

The crates that handle events depend on `secops-core` for `Event`, `Entity`, `Alert`, `Incident`, `Severity`, `Technique`, the `QueryEngine` trait, the agent wire types (`secops_core::agent`), Community ID, the deception policy types and the edge filters. Metadata lives in one SQLite database, `data_dir/soc.db` (`/srv/airgap-secops/data/soc.db` in the sample configuration), in WAL mode with foreign keys on. Each crate owns its tables, named under its own prefix (for example `case_`, `pb_`, `intel_`, `edr_`, `ndr_`, `dcp_`, `noise_`, `notify_`, `sigma_`, `val_`; the server's own are `srv_`, `hunt_`, `upd_`, `users`, `sessions` and `audit`), and creates them with `CREATE TABLE IF NOT EXISTS`; several hold their own connection to the file, so no writer may hold the write lock for long: a bulk write commits in short chunks (the intel imports, docs/DESIGN-XDR.md, "Threat intelligence"). Events live in secops-store.

### secops-core

The normalized `Event` (id, time, received, source, host, kind, severity, message, user, src_ip, dst_ip, process, action, tags, and dotted `fields`), `Entity` and `EntityKind`, `Alert`, `Incident` and `IncidentStatus` (new, triage, active, contained, and closed as true positive, false positive or benign), `Severity` (debug, info, low, medium, high, critical), `Technique`, and the `QueryEngine` trait the store-backed query engine implements. `agent` holds the endpoint protocol types, `community_id` the Community ID hash, `deception` the decoy and honeytoken policy, and `edge` the edge filters and the one definition of a security event that no filter may drop.

### secops-store

Day-partitioned event storage with full-text search. One tantivy index per UTC day under `data_dir/events/YYYY-MM-DD/`, each document holding the event as JSON plus the indexed fields: the message as words, every other field as exact lowercase terms, and the time as a fast i64 in microseconds. A search touches only the days its range overlaps, and retention drops whole directories older than `retention_days`. API: `Store::open(dir, retention_days)`, `append(&[Event])`, `commit()` (appends become visible after it), `search(&Filter, TimeRange, limit)` newest first, `scan`, `count`, `get(id)`, `days()`, `apply_retention(now)`, `stats()` (events and bytes per day), and `day_count` and `day_documents` for the integrity sweeper. `Filter` is the search stage lowered to `All`, `Text` (words and phrases), `Eq` and `Ne` (with `*` wildcards), `Cmp` (numeric, by urgency for `severity`, otherwise text) and `And`, `Or`, `Not`; matching is case-insensitive.

### secops-query

A pipe language in the style of SPL, small enough to learn in an afternoon:

```
sshd action=login_failure user=root earliest=-24h
| stats count, dc(src_ip) as sources by host
| where count > 20
| sort -count
| head 10
```

First stage is a search: free words and quoted phrases match the message, `field=value` (with `*` wildcards), `field!=value`, `field>n`, `AND`/`OR`/`NOT` and parentheses. Commands after pipes: `where <expr>`, `stats <agg>[ as name], ... [by f1, f2]` with count, dc, sum, avg, min, max, values, earliest, latest; `timechart span=1h <agg> [by f]` (the top series kept, the rest summed into `OTHER`); `sort [-]f, ...`; `head n`; `tail n`; `table f1, f2`; `fields [-] f1, f2`; `rename a as b`; `eval name = expr` (arithmetic, string concat with `.`, `if`, `lower`, `upper`, `len`, `substr`, `coalesce`, `cidrmatch`, `match` for regex, `isnull`, `isnotnull`, `tonumber`, `tostring`, `round`, `abs`, `geoip(ip[, attribute])`); `dedup f`; `top n f`; `rare n f`; `lookup ioc <field>` (marks rows whose field is a known indicator, via a callback). The search stage lowers to a store `Filter`. Commands process events in newest-first order. `QueryEngineImpl` implements `secops_core::QueryEngine`. Parse errors carry a byte span so the UI can underline it.

The engine streams rows through filters, transformations and running aggregates. A sort followed by a head keeps the best rows seen so far. The store pages matches in time and document order and checks any remaining predicates before counting a match. Two large queries can scan concurrently per engine. A piped query scans at most 2,000,000 matching events by default. The result reports when that cap is reached. Each stage estimates its retained data against a 128 MiB budget. A group or set that exceeds the budget returns an error. This estimate excludes index pages, overhead and temporary allocations.

The Network summary shares one connection scan across totals, talkers, protocols and the traffic chart. Each panel uses its own result limit. DNS and TLS have different filters and run separately.

### secops-ingest

Listeners: syslog UDP and TCP (RFC 3164 and RFC 5424, octet-counted and newline-framed TCP) on 514 and 1514, GELF UDP (chunked, gzip and zlib) and TCP (null-framed) on 12201, and HTTP JSON (`POST /api/ingest`, one event or an array, behind a bearer token from `ingest.http_token_file`; off without one). The Graylog puller reads `GET /api/search/universal/absolute` every `graylog.poll_seconds` (10) with a cursor of the newest timestamp plus the ids taken at it, converts each message to an `Event` with `source = "graylog"`, and keeps the cursor in SQLite so a restart neither loses nor repeats messages. The vCenter (SOAP `QueryEvents`) and Cloudflare (Access requests and the account audit log) pull connectors share that cursor design (docs/CROWN.md). Parsers turn raw text into normalized fields, picked by program name first and then by content: records that arrive structured (`edr.*`, `ndr.*`, `suricata.*`, `zeek.*`) pass through, Windows event log records (secops-winlog), Suricata eve.json and Zeek JSON, the vault broker and Vaultwarden, the forge, vCenter, Cloudflare, UniFi (firewall and IDS), nftables and iptables drops, sshd, sudo, shadow-utils account changes, Linux PAM and systemd units, ESXi hostd, auth and shell, Home Assistant and its audit lines, systemd and journald, and a key=value fallback. A pipeline file (`ingest.pipeline`) adds operator rules: when every condition holds (`equals`, `contains`, `regex`, `cidr`, `exists`, each optionally negated), set, rename, drop or tag. An assets file (`ingest.assets`) adds asset tags.

### secops-detect

Rules are YAML files in `rules/` (98 shipped) and in the database (operator-written). Two kinds: stream rules evaluated on each event (a Sigma subset: `detection` selections with field modifiers `contains`, `startswith`, `endswith`, `re`, `cidr`, `lt`, `lte`, `gt`, `gte` and `all`, lists as OR, `*` and `?` wildcards, `condition` with and/or/not, `1 of sel*` and `all of them`; `threshold: {count, within, by, distinct, require_public}` over a sliding window, where `require_public` fires only when one of the distinct addresses is public, so impossible travel ignores groups of internal and loopback addresses; `prior` for "this after n of that"), and scheduled rules that run a secops-query `query` every `every` over `range` and alert per result row, de-duplicated by `key`. Each rule has id, title, description, severity, risk points, ATT&CK techniques, an enabled switch, sample `tests` (events or query rows and the expected alert count), and an optional `notify` (`email` or `none`). Risk-based alerting keeps a per-entity risk score in SQLite: each alert adds its risk to its entities, scores decay with a 24-hour half-life, a rule that repeats on one entity counts half as much each time, a finding whose incident is closed as benign or as a false positive counts nothing until the incident is reopened (a throttled repeat goes by the alert that counted it), and crossing the threshold (`detect.risk_threshold`, 100) raises one `rba.threshold` alert per entity per day listing the contributing findings. UEBA learns per-entity baselines for 7 days and then reports: a user logging in from a new source address or to a new host, a rare process per host, and hourly volume with a z-score over the last 14 days; each anomaly is a low-severity alert with its own risk. The shipped rules cover SSH, sudo, PAM and account changes on Linux, firewall drops and scans, UniFi IDS, ESXi and vCenter, Home Assistant, the forge, the vault broker and Vaultwarden, Cloudflare, endpoint telemetry (`edr-*`), network records (`ndr-*`), deception, geolocation, Windows (`win-*`), indicator matches and validation regressions. `attack` holds the ATT&CK table behind the coverage matrix.

### secops-sigma

The SigmaHQ library. Release archives and single rule files arrive offline (dropped into `sigma.inbox`, scanned every `sigma.scan_seconds`, or uploaded on the Detections page), are kept in SQLite by Sigma id, compiled onto secops-detect stream rules through a field mapping (`deploy/secops/sigma-mapping.yaml` shape; `sigma.mapping_file` extends the built-in one), and run on every event beside the platform's rules. Enabled by default: status stable or test, level medium or above, logsource and every field mapped, and the rule compiles; everything else is imported but off, with the reason listed. Re-imports update rules by id and keep the admin's enable, severity and exclusion choices.

### secops-intel

The threat intelligence platform (details in `docs/DESIGN-XDR.md`, "Threat intelligence"). Indicators (ip, cidr, domain, url, hash, email, fingerprint) with one observation per source, a 0-99 score with its evidence, expiry, and sightings with analyst verdicts. Imports: STIX 2.1, MISP events, MISP-style CSV and plain lists, from uploads or the inbox folders `intel/inbox/<feed>/` (`intel.inbox`, scanned every `intel.scan_seconds`). Remote feed subscriptions ship disabled; the server fetches one only while `intel.feeds_enabled` is true and the feed is enabled, through `intel.proxy` when set. Also: the STIX 2.1 knowledge graph with ATT&CK profiles and coverage, reports, saved YARA and pattern hunts, MISP-format warninglists, vulnerability intelligence (CISA KEV, the Arch Linux and Debian trackers) matched against agent package inventories, and a read-only TAXII 2.1 server and MISP feed. The `Matcher` holds a snapshot of the indicators at or above `intel.score_floor` and not warninglisted; at ingest it adds `ioc:<source>` tags and `threat.indicator.*` fields, records sightings and raises pattern hunt alerts. Retrohunt searches the retained events through `QueryEngine` when new indicators arrive and raises alerts for hits.

The matcher reads active indicators and their sources in order. A refresh builds one replacement snapshot at a time while readers continue using the current one. The lookup graph omits links to raw values when a traversal only visits STIX objects. The full graph remains available for browsing.

### secops-case

Groups alerts into incidents: an alert joins an open incident that shares an entity with it and was updated in the last 24 hours (excluding entities seen on more than 20 open incidents, so a noisy gateway address does not glue everything together; a process name, a built-in account such as root, and anything in `noise.shared_entities` never join two alerts), or one that holds the same process storyline root or network Community ID (the XDR join keys the server computes); otherwise it opens a new one. Severity is the highest alert's. SLA from severity: critical 1 h, high 4 h, medium 24 h, low 72 h, info 7 days; overdue is computed. Lifecycle moves through `IncidentStatus`; every change, note, assignment, playbook run and attached query result is an entry on the incident's timeline (the war room). Story graph: nodes are alerts and entities, edges link an alert to its entities, returned as JSON for the UI. KPIs: open by severity, MTTA, MTTR, overdue count, closed by outcome over a window. Access: an incident can be marked restricted, visible only to admins and its assignee. Tables are prefixed `case_`; functions take a connection and an explicit `now`.

### secops-playbook

Playbooks are YAML (and edited as a graph in the UI): a trigger (`alert` by rule ids or minimum severity, `incident_opened`, `manual`), then steps. Step kinds: `query` (run secops-query, keep rows), `enrich` (look up entities in intel and assets), `condition` (branch on a Rhai expression), `set` (severity, status, assignee, title, tags), `note`, `notify` (delivery through a configured connector, including Home Assistant persistent notifications), `http` (configured connector call), `approve` (pause until an analyst approves or rejects), `action` (a response action through a connector), `script` (a sandboxed Rhai script for power users with access to step results) and `email` (a templated mail through the server's outbox). Connectors are named endpoints whose secrets the server keeps (`webhook`, `http`, `home-assistant`, `unifi`, `agent`, `ssh-command`); the `agent` connector runs `isolate_host`, `release_host`, `kill_process`, `quarantine_file` and `collect_triage` through the fleet, and `unifi` runs secops-contain's `block_client`, `unblock_client`, `quarantine_client`, `blackhole_address` and `unblackhole_address`. A dry run reads but only records what set, note, notify, http and action steps would do. The runner is synchronous and keeps its state in SQLite (`pb_` tables), so a run waiting for approval survives a restart; runs are recorded step by step on the incident timeline. Shipped playbooks (`playbooks/`): brute-force triage, IOC hit enrichment, risk threshold escalation, new admin account review, endpoint containment, and new device beaconing to a known-bad address.

An alert supplies the targets for templates and enrichment in source order. An incident-only run uses the incident entities. Templates can read the wider context through `incident.entities`. An approval and its transition back to running commit together before any action. Another decision for the same pending step cannot resume it twice.

Only one server owns a data directory. At startup it marks any unfinished running playbook as interrupted and retains its step history. It leaves approval waits intact. It never replays a step automatically after a crash because a step can take effect before its receipt is recorded.

Upgrades preserve saved playbooks and in-flight runs. For an existing installation, compare the saved account review with `playbooks/new-admin-account-review.yaml` and apply the revised definition in Playbooks after checking local edits. Review any earlier pending requests against their source events before deciding them.

### secops-edr

The server side of the endpoint agent (`docs/DESIGN-XDR.md`). `Fleet` keeps enrollment tokens (stored hashed), agents, their command queue, policies (a default and per-agent overrides), collected files (named by sha256 under `edr.files_dir`), package inventories and the process storyline, in `edr_` tables on its own connection. The server serves the agent protocol under `/api/agent/`, raises one "Agent offline" event per silence longer than `edr.offline_seconds`, expires unanswered commands, keeps `edr.storyline_days` of storyline, and correlates alerts with storylines and Community IDs for incident grouping.

### secops-agent

The endpoint agent, binary `airgap-agent`, for Linux and Windows (`docs/DESIGN-XDR.md`; Windows install in `deploy/agent-windows/README.md`, Linux in `deploy/agent/`). It reports process, network, file, login and kernel module telemetry (Windows: event log channels), raises local detections (ransomware bursts, canary files, YARA), runs the decoy listeners and honeytoken files of `docs/DESIGN-DECEPTION.md`, carries out response actions, answers fleet hunts and detection tests (Linux), buffers events on disk while the server is unreachable, and updates itself from signed releases. An optional sensor module runs secops-ndr's sensor.

### secops-winlog

Windows event logs. A record arrives as the agent's `EvtRender` XML, a Winlogbeat document or an NXLog JSON record (over HTTP ingest, syslog or GELF), is read into one `WinEvent`, kept whole under `winlog.*`, and normalized onto the endpoint contract: Sysmon and Security events become the same `edr.process`, `edr.network`, `edr.file` and `edr.auth` records the Linux agent sends, and what has no Linux counterpart gets its own kind (`edr.registry`, `edr.service`, `edr.task`, `edr.script`, `edr.account`, `edr.audit`, `edr.dns`, `edr.wmi`). The mapping table is in `docs/DESIGN-XDR.md`, "Windows".

### secops-ndr

Network detection (`docs/DESIGN-XDR.md`, "Sensor"). The sensor side decodes packets, tracks flows keyed by Community ID, parses DNS, HTTP, TLS, SSH and DHCP, keeps a rolling pcap ring and reads pcap files; it runs standalone as `airgap-sensor` (`deploy/sensor/`) or inside the agent. The server side collects NetFlow v5, v9 and IPFIX on `ndr.netflow_udp` when `ndr.netflow` is on, and runs the network analytics and asset inventory over `ndr.*`, `zeek.*`, `suricata.*` and `edr.network` events: beaconing, DNS tunneling and NXDOMAIN rates, new devices and destinations, scans and fan-out, large outbound transfers, rare JA4 and certificate findings, each an alert with risk points. State that must survive a restart is in `ndr_` tables.

### secops-hunt

Fleet-wide live hunting: one question to every endpoint at once, in a small osquery-flavored language over the agent's own tables (processes, listening ports, connections, users, groups, logged-in users, authorized keys, crontabs, systemd units, kernel modules, packages, files, SUID binaries, shell history, mounts, OS info, Docker containers). The server parses and validates a hunt before it queues it, and the agent parses it again and answers from its collectors, never through a shell. `pack` is the built-in set of saved hunts for Linux hosts. The server keeps runs, results, saved hunts, schedules, diffs and agent tags in `hunt_` tables.

### secops-contain

Network containment for devices that cannot run an agent (phones, IoT, consoles), through the UniFi Network application: block a client or move it to a quarantine network for a set time (`unifi.default_minutes`, at most `unifi.max_minutes`), and blackhole outside addresses and domains through one secops-managed address list per IP family. The gateway, switches, access points, this server, the console and configured devices are never contained; private, loopback, link-local, CGNAT and multicast ranges, the resolvers, NTP servers, upstreams and WAN addresses the server is given, and Cloudflare's published ranges unless allowed, are never blackholed. A timer lifts what is due and lapses requests nobody approved. Records are in `contain_actions`; every change is audited and put on the incident's timeline. Off until `unifi.enabled`.

### secops-deceive

The server side of deception (`docs/DESIGN-DECEPTION.md`): the decoy listener inventory per agent, honeytokens (fake credential files, canary DNS names, canary URLs and canary documents) and every touch of either, in `dcp_` tables. It builds each agent's `deception` policy section, records the `deception.*` events agents report, and turns DNS and HTTP records that resolve a canary name or fetch a canary URL into `deception.dns` and `deception.url` events.

### secops-crown

The crown-jewel sources (`docs/CROWN.md`): which events belong to which source, a monitor that raises an event when a source goes silent past its expected interval, the first-seen baselines and context the crown rules key on, and a dashboard per source.

### secops-geo

Offline IP geolocation (`docs/GEO.md`): MaxMind-format city, country and ASN databases on disk answer lookups, are checked, swapped and rolled back, add ECS geo fields to events at ingest, tag events for the four geo rules, and sum traffic by country for the Traffic map.

### secops-filter

Noise reduction, wired by the server's `noise` module and the Noise page. Ordered ingest filters run before storage and detection: drop, keep or strip fields, sample 1 in N, aggregate identical events in a window, or pass, with hit counters per rule and hour and a dry run over stored events. Alert suppression rules scoped to a rule id or an ATT&CK tag plus entity or field conditions keep suppressed alerts stored and searchable but out of the queue and incidents; throttling holds one open alert per rule and entities per window. Known-good hosts, addresses, domains, process paths, user names and expected services tag events `known-good:<kind>` before detection and feed the network analytics. The insight report lists the noisiest rules, sources, hosts and kinds with suggested suppressions. A learned baseline turns alert noise that recurs steadily (rule plus exact entities, and port for network rules, seen in 24 hours on 2 days) into tightly scoped suppressions, automatically for internal-only groups and as proposals for groups with a public address; a guard refuses any entity tied to threat intel, deception, containment, a true-positive or high incident, a denied country or hosting network, or a high alert of another rule, checks active entries every minute and revokes a failing one at once with an alert (docs/API.md, Learned baseline). No filter drops, samples, aggregates or strips a security event (`secops_core::edge`). Tables are prefixed `noise_`.

### secops-emulate

The detection test library: benign procedures in the style of Atomic Red Team, each an ATT&CK technique acted out with fixed argv templates, the telemetry it should produce, the rules expected to fire, and a cleanup. The agent runs a test by its id (`emulate`), only when its policy sets `emulate.enabled`; the server sends only the id and a run marker, never a command. Nothing is destructive, every file a test makes carries the run marker and is removed, and a test that sends packets off the host needs the policy's `emulate.allow_network`.

### secops-validate

Proof that detections fire. A validation run is a list of checks: an emulation check is one secops-emulate test on one agent, judged by the alerts on that host in the span the agent reports; a red-team check is one executed step of a red-team console engagement (uploaded, or read from `validation.redteam_dir`), judged by alerts on its targets in its span that carry its technique. Checks that found their alerts mark techniques validated; schedules repeat runs, and an expected rule that fired before and is missing now raises `validation-regression`. Tables are prefixed `val_`.

### secops-analyst

A local AI analyst that never leaves the air gap, off until `analyst.enabled`. An OpenAI-compatible chat completions client held to `analyst.allowed_endpoints` (it streams, follows no redirects and sends no tools). The server retrieves the records first; each is quoted as one JSON line with a citation ref inside a nonce-marked data block, secrets taken out, and the answer's citations are checked against what it was given. Tasks: incident summary, alert summary, alert next steps, explain a rule, an event or a process tree, and plain English to the query language (checked by the query parser). Every request and answer is audited in `analyst_requests`.

### secops-notify

Email alerting for active malicious activity, off until `notify.enabled`. The server hands every new alert (after detection, grouping and suppression) and every containment step to the notifier. A trigger policy decides whether it is worth a mail; spam guards batch what qualifies into one mail per window, one mail per incident with batched updates, storm summaries, cooldowns, an hourly cap with a digest, and mutes for testing. Mails go into an on-disk outbox and leave through SMTP (lettre with rustls; STARTTLS, TLS, or plain on loopback only). Tables are prefixed `notify_`.

### secops-integrity

Tamper-evident storage (`docs/INTEGRITY.md`): audit entries, alerts, incident timeline entries, incident states and each sealed event day's manifest go into per-stream hash chains, chain heads are signed with an ed25519 key and sent to witnesses off the box, and a verify walks everything and reports the first break.

### secops-update

Automated, staged and reversible patching (`deploy/update/README.md`): signed release bundles (Ed25519 over a manifest of sha256 hashes, with a downgrade rule), the atomic binary swap with a start guard, OS patching of the Arch appliances against a pinned Arch Linux Archive date, the ordered self-update of the server, and the rollout rings (canary, sensors, Graylog, agents, server). Binaries: `airgap-update`, the root helper on each appliance, and `airgap-bundle`, which makes keys and builds bundles, signing with a key file or through a signer command (`--signer`, for example `ssh` to a signing host) whose signature must verify with the release public key. The server never runs anything as root; it reaches the helper through request files of a fixed shape.

### secops-server

The binary `airgap-secops`. `airgap-secops [--config <path>]` runs the server (`/etc/airgap-secops/config.toml` by default). Subcommands: `user add <name> <viewer|analyst|admin> --password-file <file>` and `user passwd <name> --password-file <file>` manage local users (a password never comes from argv; `-` reads standard input), `verify [--deep] [--json] [--public-key <file>]` checks the integrity chains, `integrity-key` makes the signing key, and `migrate` brings the schema up to date for the update helper.

It reads `config.toml`: top level `data_dir`, `ui_dir`, `retention_days`; sections `web`, `ingest`, `graylog`, `detect`, `intel`, `edr`, `ndr`, `analyst`, `integrity`, `unifi`, `sigma`, `crown`, `deception`, `validation`, `noise`, `notify`, `geo` and `updates`. Every key has a default and unknown keys are refused; `deploy/secops/config.toml` is the sample. It opens SQLite `data_dir/soc.db` with every crate's tables and the store at `data_dir/events`, loads rules from `detect.rules_dir` and playbooks from `detect.playbooks_dir`, and serves the HTTP API and the static UI over TLS only (rustls; certificate and key from `web.cert` and `web.key`, or a self-signed pair made under `data_dir/tls/` on first start). Auth: local users with argon2id hashes; a session is a random 256-bit token in the `soc_session` cookie (HttpOnly, Secure, SameSite=Strict, `web.session_hours`, 12) of which only the SHA-256 is stored; roles admin, analyst and viewer; a CSRF token on writes (`x-csrf-token`); a login rate limit per client address. Agents authenticate with `Authorization: Agent <id>:<secret>`. Every write is audited to the `audit` table and to the event store as `kind = "airgap-secops"`.

Pipeline: the listeners, the Graylog puller, the vCenter and Cloudflare pulls, the NetFlow collector, `POST /api/ingest` and `/api/agent/events` feed one bounded channel (20,000 events). A writer task takes batches of up to 2,000 and, on a blocking thread, runs each event through the processor (parsers, pipeline, assets), adds crown context, geo fields and network enrichment, runs the intel matcher (tags, threat fields, sightings, pattern hunt alerts) and deception matching, applies known-good tags and the ingest filters, appends to the store, and runs the stream rules, the Sigma rules, UEBA and the network analytics on it; it commits the store every second. Alerts pass suppression, add risk (which can raise risk threshold alerts), get their XDR join keys, pass throttling, and go into secops-case, which groups them into incidents; each new alert is also stored as an event (`kind = "alert"`), offered to secops-notify, and queued with its incident for the playbooks it triggers. A job queue runs those playbooks, indicator retrohunts and pattern hunts one at a time, so a slow connector never stalls ingest.

Timers:

| Every | Work |
|---|---|
| 1 s | store commit (the writer) |
| 2 s | mail spam guards and outbox delivery, when `notify.enabled` |
| 5 s (`integrity.sweep_seconds`) | integrity sweep, when `integrity.enabled`; a sealed or dropped day is checkpointed at once |
| 15 s | fleet hunts: open runs, due schedules, hourly prune |
| 30 s | scheduled rules; agent offline check and command expiry; containment expiry; validation schedules, check judging and the red-team folder (every `validation.redteam_scan_minutes`) |
| 1 min | listener and ingest stats, noise aggregates and counters, known-good reload, IOC hit counts; network analytics (beacon scoring, outbound baselines, saved state); due intel feed subscriptions (when `intel.feeds_enabled`); crown silence monitor; geo inbox and baselines; update bundles, rollouts and the optional release fetch |
| `intel.scan_seconds` (60 s) | intel inbox; new indicators rebuild the matcher and start a retrohunt |
| 5 min | UEBA volume checks |
| `sigma.scan_seconds` (300 s) | Sigma inbox |
| 10 min | indicator expiry and matcher rebuild |
| `integrity.checkpoint_minutes` (15 min) | signed checkpoints to the witnesses |
| 1 h | intel rescoring and sighting pruning; risk, UEBA, storyline and deception touch pruning; crown baseline pruning; `integrity.verify_minutes` verify |
| 6 h | event retention |

SIGTERM stops the listeners, the puller, the pulls, the collector and the timers, lets the writer drain what they already sent, releases held aggregates, saves the network baselines, IOC hit counts and geo baselines, and commits.

Custom and overridden rules, rule enable switches, saved searches, dashboards, and connector switches and secrets live in `srv_` tables in `soc.db`; shipped rules stay read from their files.

### UI (`ui/`)

Static HTML, CSS and JS with no build step, vendoring airgap-theme. Pages, in the navigation's order:

| Page | Shows |
|---|---|
| Overview | open incidents by severity, ingest rate, events by source, top risky entities, recent alerts |
| Search | query bar with syntax highlight and error underline, time picker, results table or timechart, field sidebar with top values, saved searches |
| Alerts | open and closed alerts by rule or entity; alert detail with triggering events, story and the AI analyst panel |
| Incidents | list with SLA; detail with alerts, story graph, the endpoint and network join, war room timeline and notes, response actions |
| Endpoints | agent fleet, one agent's telemetry, inventory, vulnerabilities and commands, response actions, enrollment tokens, installers, process tree |
| Containment | UniFi blocks and quarantines and blackholed addresses: waiting for approval, in force, ended, never contained |
| Hunt | hunt editor and results, saved hunts, schedules, diff history, agent tags |
| Entities | risk leaderboard; entity page with activity, alerts, recent events, related incidents and threat intel |
| Detections | rule list and editor with a test against the last 24 hours, the Sigma library, the ATT&CK coverage matrix |
| Validation | emulation runs, red-team imports, checks, detection gaps, schedules, the test library |
| Playbooks | visual builder, run history |
| Intel | indicators, feeds, actors and malware, ATT&CK, graph, hunts, reports, warninglists, exchange (TAXII and MISP) |
| Network | traffic summary and Traffic map, assets, beacons, findings, one flow end to end, pcap upload |
| Deception | decoy listeners, honeytokens, touch history |
| Dashboards | panels from saved queries (table, line, bar, pie, stat, map) |
| Sources | listeners, Graylog pull, events by source and host, retention by day, crown-jewel sources |
| Noise | ingest filters, suppressions and throttles, known-good lists, edge filters for agents and sensors, the noisiest rules, sources, hosts and kinds |
| Notifications | email me, relay, recipients, policy and guards, mutes, test mail, delivery log |
| Updates | rollout by ring, appliances, endpoint agents, release bundles, held Arch news, vulnerable packages |
| Admin (admins only) | users, connectors, integrity, geolocation, audit log |

The HTTP contract is in `docs/API.md`.

## Servers

Every appliance runs hardened Arch Linux (`deploy/arch/`): linux-hardened, AppArmor, auditd, nftables default-deny input, sysctl and mount hardening, root locked, SSH with modern algorithms only, and the `airgap-update` helper on a systemd timer (`deploy/update/`).

| Host | Runs |
|---|---|
| airgap-secops server (`secops.example`, alias `soc`) | `airgap-secops` as a systemd service under its own user with `ProtectSystem=strict` (`deploy/secops/`); config in `/etc/airgap-secops`, data in `/srv/airgap-secops` |
| Graylog server (`graylog.example`) | Graylog, the Graylog data node and MongoDB as podman containers (`deploy/graylog/`), data under `/srv/graylog`; the default index set keeps 90 to 95 days |
| Sensors | `airgap-sensor` as the `airgap-sensor` user with `CAP_NET_RAW` and `CAP_NET_ADMIN` only (`deploy/sensor/`), on a SPAN or mirror port |

Endpoint agents run on the estate's Linux hosts (`deploy/agent/`) and Windows hosts (`deploy/agent-windows/`).
