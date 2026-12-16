# Features

Detail for each area of airgap-secops. The overview and install path are in the [README](../README.md); the HTTP routes are in [API.md](API.md) and every page is shown in [SCREENSHOTS.md](SCREENSHOTS.md).

| Area | What it does | Page | More |
|---|---|---|---|
| Search | A pipe query language (`stats`, `timechart`, `eval`, `lookup ioc`, ...) over day-partitioned full-text storage, saved searches, field sidebar | Search | [DESIGN.md](DESIGN.md#secops-query) |
| Detection | 98 shipped YAML rules mapped to MITRE ATT&CK, a rule editor with a test against stored events, risk-based alerting and behavior baselines (first-seen, rare, volume) | Detections | [DESIGN.md](DESIGN.md#secops-detect) |
| Incidents | Alerts grouped into incidents by shared entities, SLA due dates, a story graph, a war-room timeline, restricted incidents | Alerts, Incidents, Entities | [API.md](API.md#incidents) |
| Playbooks | YAML playbooks edited as a graph, approve steps, connector actions with dry runs, six shipped playbooks | Playbooks | [DESIGN.md](DESIGN.md#secops-playbook) |
| Endpoints | Process, network, file and login telemetry, process storylines, ransomware, canary and YARA detection, response actions (isolate, kill, quarantine, collect file, triage, live response, pcap) | Endpoints | [DESIGN-XDR.md](DESIGN-XDR.md) |
| Network | Flows, DNS, HTTP, TLS and SSH metadata from `airgap-sensor`, NetFlow and IPFIX, Zeek and Suricata JSON; assets, beacons, findings and a traffic map | Network | [DESIGN-XDR.md](DESIGN-XDR.md) |
| Threat intel | Indicators with scores and sightings, feed subscriptions (off until enabled), actors and malware in a knowledge graph, reports, warninglists, retrohunts, a TAXII 2.1 server and a MISP feed | Intel | [API.md](API.md#threat-intel) |
| Dashboards | Panels from saved queries, shipped dashboards for the crown-jewel sources | Dashboards | [API.md](API.md#dashboards) |

## Sigma rule library

Sigma rules from SigmaHQ release archives are imported on the Detections page or from the `sigma.inbox` folder, compiled onto the detection engine and run on every event beside the shipped rules. A rule is on by default when it compiles, its logsource and fields are mapped (`deploy/secops/sigma-mapping.yaml`), its status is `stable` or `test` and its level is medium or above. Admins enable, disable, re-rate and add exclusions per rule; tuning survives re-imports. Analysts test a rule against up to 30 days of stored events without raising alerts.

![Sigma library](shots/detections-sigma.png)

## Detection validation

The Validation page proves a detection fires. An emulation run sends fixed test steps (argv templates, no shell) to a Linux agent whose policy sets `emulate.enabled`, then checks which expected rules raised alerts on that host in the test's window. A red-team import reads a red-team console's `engagement.json` and tool-run records and matches each step's ATT&CK technique to alerts. The ATT&CK view marks each technique validated, covered or not covered, lists gaps worst first, and a missed rule that fired last time raises a `validation-regression` alert. Schedules repeat emulation runs.

![Validation](shots/validation.png)

## Fleet hunting

The Hunt page asks the enrolled Linux agents one question at once in an osquery-like `SELECT ... FROM ... WHERE` language over 17 tables (`processes`, `listening_ports`, `connections`, `users`, `authorized_keys`, `crontab`, `systemd_units`, `packages`, `file`, `shell_history`, `docker_containers` and others). The server checks the query before it queues anything; each agent re-checks it, answers from `/proc` and its own files, and never starts a program. Results merge by host and export to CSV. Saved hunts include a built-in pack; scheduled hunts can diff each run against the last and alert on new rows. Agents are targeted by id or tag.

![Hunt results](shots/hunt-run.png)

## UniFi containment and blackholing

Devices that cannot run an agent are blocked or quarantined at the UniFi gateway from an alert or incident, with an expiry, an audit entry and a line on the incident timeline. Outside addresses, networks and domains are blackholed through the UniFi Integration API: one managed address list per IP family and a fixed set of block policies, so the policy count does not grow. Protected clients, private and reserved ranges, resolvers, NTP servers, the server's own upstreams and the gateway's WAN addresses are refused. Playbook requests wait for an analyst's approval unless an approve step of the same run was approved. Off until `[unifi] enabled = true`.

![Containment](shots/containment.png)

## Deception

Decoy listeners on agents (SSH, HTTP admin login, telnet, FTP, SMB, MySQL, Redis, plain TCP) and honeytokens (fake AWS credentials, `.env`, SSH keys, kubeconfig, canary DNS names, canary URLs and documents). Every touch is a high-severity alert. Details in [DESIGN-DECEPTION.md](DESIGN-DECEPTION.md).

## Crown-jewel log sources

Parsers, pull connectors, rules, dashboards and a silence monitor for the systems an attacker would go for: the vault broker and its password store, a Gitea or Forgejo forge, vCenter and ESXi, Home Assistant, Cloudflare and the Linux hosts. A source that goes quiet raises `crown-source-silent`. Setup per source in [CROWN.md](CROWN.md).

## Local AI analyst

Summarize, Suggest next steps and Explain buttons on incidents, alerts, rules, events and process trees ask a model on your own network (any OpenAI-compatible chat server named in `analyst.allowed_endpoints`). The server gathers the records first, redacts secret-looking values, and sends them as marked untrusted data with citation refs; the answer comes back as text with links to the cited records. The analyst also turns a question into a search query for the Search page, which it never runs itself. Every request is logged and audited. Off until `[analyst] enabled = true`.

## Tamper-evident storage

The audit log, alerts, incident timelines, incidents and sealed event days are copied into hash chains; the chain heads are signed with Ed25519 every 15 minutes and sent to witnesses (Graylog and a file). An hourly check raises the critical `integrity-break` alert on any break. Details in [INTEGRITY.md](INTEGRITY.md).

## Noise control

Ingest filters (drop, keep or strip fields, sample, aggregate), alert suppressions and throttling, known-good lists and edge filters that agents and the sensor apply before sending. The UI saves a new filter only after a dry run, and security-relevant events (alerts, audit, deception, detections, intel hits) never reach a filter. The Noise page ranks rules, sources, hosts and kinds by volume and suggests suppressions for rules with false positives. A learned baseline makes tightly scoped suppressions on its own for alerts that recur steadily on internal hosts (and proposes them for public addresses), after a guard checks every address, domain and user against threat intel, deception, containment, incidents, geolocation and high alerts; it keeps checking every minute and revokes an entry with an alert the moment one turns bad.

![Noise](shots/noise.png)

## Email alerting

Mail for active malicious activity through an SMTP relay (STARTTLS by default; Gmail with an app password works as the relay). A trigger policy picks which incidents, alerts, deception touches, ransomware, intel and containment events mail. Spam guards batch mail per window, send one mail per incident with later updates batched, summarize alert storms, apply cooldowns and an hourly cap with a digest, and honor quiet hours except for critical mail. Admins mute alert mail while testing; a mute's end sends a summary of what it held, and every settings or mute change mails a tamper notice. Off until `[notify] enabled = true` and `[notify.smtp]` names the relay.

## Windows

The Windows agent sends event log records, and Winlogbeat and NXLog records arrive over HTTP, syslog or GELF. `secops-winlog` maps Sysmon and Security events onto the same process, network, file and logon kinds the Linux agent sends, so rules, storylines and incidents work unchanged; registry, service, task, script, WMI and DNS events get their own kinds. The Sigma mapping covers the Windows logsources. Install in [deploy/agent-windows/README.md](../deploy/agent-windows/README.md).

## IP geolocation

Public addresses get country, city and ASN from MaxMind DB files kept on the server; nothing is looked up online. Geo and AS fields are added at ingest and searchable, the Network page has a traffic map, and the rules `geo-denied-country`, `geo-new-country` and `geo-impossible-travel` use them. Details in [GEO.md](GEO.md).

## Automated patching

The Arch OS on every appliance, the application and the agents move through rollout rings (canary sensor, sensors, Graylog, agents, server) with soak checks, maintenance windows and automatic rollback. Bundles are signed with one Ed25519 key that every box pins. Details in [deploy/update/README.md](../deploy/update/README.md).

![Updates](shots/updates.png)
