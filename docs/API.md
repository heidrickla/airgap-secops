# airgap-secops HTTP API

JSON over HTTPS; the server has no plain HTTP listener. Every route except `POST /api/login`, `POST /api/ingest`, the agent protocol under `/api/agent/`, the deception canary `/api/deception/t/{slug}` and the TAXII and MISP feed routes (their own tokens) needs the session cookie `soc_session` (HttpOnly, Secure, SameSite=Strict); writes (POST, PUT, PATCH, DELETE) also need the header `X-CSRF-Token` with the value login or `GET /api/me` returned, or they get 403. Times are RFC 3339 UTC. Errors are `{"error": "<plain sentence>"}` with a 4xx or 5xx status. A query syntax error is 400 with `{"error", "at": <byte offset>}`; a rule whose YAML does not parse is 400 with `{"error", "line"}`. Request bodies are limited to 10 MiB (64 MiB for `POST /api/intel/import`, `POST /api/sigma/import` and `POST /api/network/pcap`, 512 MiB for `POST /api/geo/databases`, `updates.max_bundle_mb` for `POST /api/updates/bundles`, `edr.max_file_bytes` for `PUT /api/agent/files/{id}`); larger ones get 413. Unknown `/api` paths are a JSON 404, and API responses carry `Cache-Control: no-store`.

Roles, each including the one before:

- `viewer` reads everything except users, connectors and the audit log, searches (dashboards and the overview are searches too) and keeps saved searches.
- `analyst` also works alerts and incidents, tests rules, runs and approves playbooks, manages threat intel and dashboards.
- `admin` also edits rules, playbooks, users and connectors, reads the audit log, and may set `restricted` on an incident.

Every write is recorded in the audit log, which is also stored as events with `source=airgap-secops`.

Paths outside `/api` serve the UI files (`/` is `index.html`, `/login.html` the sign-in page) with `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security: max-age=31536000; includeSubDomains`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin`. Inline style attributes are allowed because the pages size bars and grid cells with them; inline scripts are not.

## Session

| Method | Path | Body | Returns |
|---|---|---|---|
| POST | `/api/login` | `{"username","password"}` | `{"username","role","csrf"}` and sets the cookie; 401 on a wrong password, 429 after repeated failures from one address |
| POST | `/api/logout` | | 204 and clears the cookie |
| GET | `/api/me` | | `{"username","role","csrf"}` |

## Search and data

Piped queries report `truncated` at the scan limit or when output rows exceed the requested limit. A query whose retained groups, values or rows exceed the memory budget returns HTTP 400. Use a shorter time range, a more selective search or fewer groups. The server never returns a partial aggregation as a successful response to a memory error.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| POST | `/api/search` | `{"query","from","to","limit"}`; `from` and `to` take RFC 3339, `YYYY-MM-DDTHH:MM` (UTC), `-24h`, `-7d` or `now`; defaults `-24h` to `now`, limit 500, at most 10000 | secops-core `QueryResult` `{"columns","rows","matched","truncated","series_span_secs"?}`; a `timechart` result has `_time` first, then one numeric column per series |
| GET | `/api/events/{id}` | | the event |
| GET | `/api/fields?query=&from=&to=` | | `[{"name","count","top":[{"value","count"}]}]` for the field sidebar |
| GET | `/api/saved` | | `[{"id","name","query","range","owner"}]` |
| POST | `/api/saved` | `{"name","query","range"}` | the saved search |
| DELETE | `/api/saved/{id}` | | 204; its owner or an admin |

## Overview

`GET /api/overview` returns `{"ingest":{"per_minute":[{"t","count"}],"by_source":[{"source","count"}]},"incidents":{"open_by_severity":{"critical":n,...},"overdue":n,"mtta_minutes":x,"mttr_minutes":x},"top_entities":[{"entity","score"}],"recent_alerts":[Alert],"storage":{"days":n,"events":n,"bytes":n}}`. `per_minute` covers the last hour, one entry per minute; `by_source` the last 24 hours.

## Alerts

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/alerts?status=&severity=&rule=&entity=&limit=` | | `[Alert]`, newest first; limit 100 by default, at most 1000 |
| GET | `/api/alerts/{id}` | | `{"alert":Alert,"events":[Event]}` (up to 50 events) |

`Alert` is `{"id","time","rule_id","title","severity","risk","techniques","entities":[{"kind","value"}],"event_ids","summary","incident_id"}`. Each alert is also stored as an event with `source=airgap-secops kind=alert` and the fields `rule_id`, `alert_id`, `incident_id`, `title`, `risk`, `entities`.

## Incidents

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/incidents?status=open\|closed\|all&assignee=&severity=&limit=` | | `[Incident + {"overdue","restricted"}]` |
| GET | `/api/incidents/{id}` | | `{"incident","alerts":[Alert],"timeline":[Entry],"graph":{"nodes":[{"id","type":"alert"\|"entity","label","severity"?}],"edges":[{"from","to"}]}}` |
| PATCH | `/api/incidents/{id}` | any of `{"status","assignee","severity","title","tags","restricted"}`; an empty `assignee` unassigns | the incident |
| POST | `/api/incidents/{id}/notes` | `{"text"}` | the entry |
| POST | `/api/incidents/{id}/attach` | `{"query","from","to"}` | the entry, holding the result (up to 1000 rows) |
| GET | `/api/kpis?days=30` | | `{"mtta_minutes","mttr_minutes","closed_by_outcome":{"true_positive","false_positive","benign"},"opened_per_day":[{"day","count"}]}` |

`Entry` is `{"id","time","author","kind":"note"|"status"|"assign"|"alert"|"playbook"|"attachment"|"action","text","data"}`.

## Entities

| Method | Path | Returns |
|---|---|---|
| GET | `/api/entities/risk?limit=` | `[{"entity","score","findings":n}]`, highest first; explained findings are left out |
| GET | `/api/entities/{kind}:{value}` | `{"entity","score","findings":[Finding],"first_seen","last_seen","incidents":[Incident],"alerts":[Alert],"intel":[Ioc],"timeline":{"per_hour":[{"t","count"}],"events":[Event]}}`; `per_hour` covers 24 hours, `events` the latest 25. `Finding` is `{"time","rule_id","title","risk","score","summary","alert_id","repeat_of"?,"explained"}`: `score` is what it counts for now, `repeat_of` the queued alert that counted a throttled repeat, and `explained` is true, with a `score` of 0, while the alert's incident is closed as benign or as a false positive |

The entity timeline counts all matching retained events in the trailing 24 hours, including quiet hours with zero events. The latest 25 events are a separate sample. First and last activity use the full retention window.

## Detections

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/rules` | | `[{"id","title","kind":"stream"\|"scheduled","severity","risk","techniques","enabled","source":"shipped"\|"custom","hits_24h"}]` |
| GET | `/api/rules/{id}` | | `{"rule":<parsed rule> + {"source","overridden"},"yaml":"..."}` |
| PUT | `/api/rules/{id}` | `{"yaml"}` | the rule summary; 400 with `line` when the YAML does not parse, 400 when its `id` differs from the path or its own `tests` fail. Putting a shipped rule's id stores an override |
| POST | `/api/rules/test` | `{"yaml","from","to"}` | stream rule: `{"hits","sample":[Event],"scanned","truncated"}` over up to 200000 stored events, oldest first; scheduled rule: `{"hits","sample":[],"rows"}` |
| PATCH | `/api/rules/{id}` | `{"enabled"}` | the rule summary |
| DELETE | `/api/rules/{id}` | | 204: removes a custom rule, or an override (the shipped rule comes back); 400 for a shipped rule |
| GET | `/api/attack` | | `{"tactics":[{"id","name","techniques":[{"id","name","rules":n}]}]}` coverage matrix |

## Sigma library

Sigma rules imported from SigmaHQ release archives, compiled onto the detection engine and run on every event beside the rules above. Their alerts carry `rule_id` `sigma-<Sigma id>`; enabled ones count in `GET /api/attack` and in intel coverage. Tuning (enable, severity, exclusions) belongs to the admin and survives re-imports, which update rules by Sigma id and never delete one. Archives (`.zip`, `.tar.gz`, `.tgz`, `.tar`, or one `.yml`) dropped in `sigma.inbox` are imported once each, as `inbox`.

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/sigma/rules?q=&status=&level=&tactic=&logsource=&enabled=true\|false&state=ok\|unmapped\|unsupported&offset=&limit=` | | `{"total","offset","rules":[SigmaSummary + {"hits_24h"}],"facets":{"status"\|"level"\|"tactic"\|"logsource"\|"state"\|"enabled":{value:count}},"stats":Stats}`; `q` matches title, id, author, tags and techniques; `limit` 1 to 1000, default 100 |
| GET | `/api/sigma/rules/{id}` | | `SigmaRule` |
| PATCH | `/api/sigma/rules/{id}` | any of `{"enabled":bool\|null,"severity":"<severity>"\|null,"exclusions":[{"field","op":"equals"\|"contains","value"}]}`; null returns to the default | `SigmaRule`; 400 when enabling a rule that does not compile (admin) |
| POST | `/api/sigma/rules/{id}/test` | `{"days":1-30 (7),"tuning"?:{"enabled","severity","exclusions"}}` | `{"hits","scanned","by_day":[{"day","hits"}],"sample":[Event],"days","truncated"}` over up to 200000 stored events of the rule's event kinds, oldest first; raises nothing, a disabled rule can be tested (analyst) |
| POST | `/api/sigma/bulk` | `{"ids":[id]}` or `{"filter":<the list query>}`, plus `"enabled":bool\|null` | `{"changed","stats"}`; rules that do not compile are skipped (admin) |
| POST | `/api/sigma/import` | multipart `file` | `ImportReport` (admin); 400 when the file is not an archive or holds no rule |
| GET | `/api/sigma/imports?limit=` | | `[ImportReport]`, newest first, 10 by default |
| GET | `/api/sigma/mapping` | | `{"logsources":[{"name","product","category","service","kinds","fields"}],"inbox","mapping_file"}` |

`SigmaSummary` is `{"id","rule_id","title","status","level","severity","logsource":"product/category/service","tactics","techniques","author","enabled","default_enabled","state":"ok"\|"unmapped"\|"unsupported","tuned"}`. A rule is on by default when it compiles, its logsource and fields are mapped, its status is `stable` or `test` and its level `medium` or above. `SigmaRule` adds `{"description","references","tags","falsepositives","license","attribution","date","modified","path","imported","updated","yaml":"<the Sigma source>","compiled":"<the engine rule YAML>"\|null,"mapped_to","kinds","problems":["<what does not compile>"],"unmapped":["field X"\|"logsource a/b/c"],"tuning"}`. `Stats` is `{"total","compiled","mapped","default_enabled","enabled","tuned"}`.

`ImportReport` is `{"id","time","source","author","files","rules","added","updated","unchanged","compiled","mapped","enabled_by_default","enabled","failed":[{"path","error"}],"duplicates":[id],"unsupported":[{"id","title","problems"}],"unmapped_logsources":[{"name","count"}],"unmapped_fields":[{"name","count"}]}`; the counts after `rules` are over the rules that archive carried.

The field mapping is `deploy/secops/sigma-mapping.yaml`, built in; `sigma.mapping_file` names a file of the same shape whose logsources are tried first and whose global fields override.

## Playbooks

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/playbooks` | | `[{"id","name","trigger","enabled","runs_24h"}]` |
| GET | `/api/playbooks/{id}` | | `{"playbook","yaml","graph":{"name","nodes","edges"}}` |
| PUT | `/api/playbooks/{id}` | `{"yaml"}` or `{"graph":{"name","nodes","edges"}}` | the playbook; a new id creates it |
| DELETE | `/api/playbooks/{id}` | | 204; a shipped playbook returns at the next start |
| POST | `/api/playbooks/{id}/run` | `{"incident_id","dry_run"}` | the run |
| GET | `/api/runs?playbook=&incident=&limit=` | | `[Run]`, newest first |
| POST | `/api/runs/{id}/approve` | `{"approve":bool,"comment"}` | the run; 409 when it is not waiting |

The builder's graph: nodes `{"id","kind","name","x","y","params"}` and edges `{"from","to","label"?}`. The node with `kind: "trigger"` holds `params.on` (`alert`, `incident_opened` or `manual`) and `params.rules` (rule ids separated by commas, or a severity meaning "this severity or worse"). Other nodes hold the step's settings in `params` as in the YAML, with these builder names: approve `message` (the prompt), script `code`, enrich `entity` (entity kinds), set `field` and `value` (`severity`, `status`, `assignee`, `title` or `tag`), action `target` (the `address` parameter). A condition's unlabelled links become `then` and `else` in order; an approval's second link is the rejected branch.

`Run` is `{"id","playbook","playbook_name","incident","status":"running"|"waiting_approval"|"done"|"failed","dry_run","started_by","started","finished","error","waiting_step","prompt","steps":[{"name","kind","status":"done"|"failed"|"skipped"|"waiting_approval"|"approved"|"rejected","output":"<text>","time"}]}`.

## Threat intel

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/intel?q=&type=&source=&limit=` | | `[Ioc]` |
| POST | `/api/intel` | `{"type"?,"value","source"?,"confidence","severity","tags","description","expires"}`; without `type` the value says what it is | the IOC (a new one starts a retrohunt) |
| POST | `/api/intel/import` | multipart `file` (a STIX 2.1 bundle, MISP-style CSV or a plain list) plus `source` | `{"added","updated","skipped","relations"}`; new indicators start a retrohunt |
| DELETE | `/api/intel/{id}` | | 204 |
| GET | `/api/intel/feeds` | | `[{"name","path","last_import","count"}]` for the folders in `intel.inbox` |

`Ioc` is `{"id","type","value","source","confidence","severity","tags","description","first_seen","last_seen","expires","hits"}`. Every change rebuilds the matcher that tags each new event matching an indicator `ioc:<source>` (lowercase, spaces as dashes) and answers the query command `lookup ioc <field>`. `source` is the source that reported it last; every source's own observation is kept (see `Indicator`). `expires` is the indicator's `valid_until`: past it the indicator stops matching, and it is deleted 90 days later.

The import also accepts a MISP event JSON (`{"Event":{...}}`) and stores STIX domain objects (actors, malware, attack patterns, reports and the rest) in the knowledge graph; `{"objects"}` in the reply counts them.

### Indicators, scores and sightings

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/intel/indicators?q=&type=&source=&status=&min_score=&sort=&limit=` | `status` is `active`, `inactive` (any of the reasons below) or `all` (default); `sort` is `score` or `last_seen` (default); limit 100, at most 1000 | `[Indicator]` |
| GET | `/api/intel/indicators/{id}` | | `Indicator` plus `{"recent_sightings":[Sighting],"linked":{"actors":[Node],"malware":[Node],"reports":[Node]}}` |
| POST | `/api/intel/rescore` | | analyst: `{"rescored"}`; recomputes every score now (a job also does it hourly) |
| GET | `/api/intel/sightings?ioc=&hunt=&verdict=&limit=` | `verdict` is `unmarked`, `true_positive` or `false_positive` | `[Sighting]`, newest first; limit 100, at most 1000 |
| PATCH | `/api/intel/sightings/{id}` | `{"verdict","note"?}` | analyst: the sighting; the indicator is rescored and the matcher rebuilt |
| GET | `/api/intel/enrich?value=&type=` | `type` optional (the value says what it is) | `Enrichment` |

`Indicator` is `Ioc` plus `{"score","evidence":[{"rule","points","detail"}],"scored","status","warninglist":{"list","entry"}|null,"sources":[{"source","reliability","confidence","first_seen","last_seen","count"}],"sightings":{"total","true_positive","false_positive"}}`. `score` is 0 to 99. `status` is `active`, `below_floor` (score under `intel.score_floor`), `expired` (past `expires`) or `warninglisted`; only `active` indicators match on ingest. The evidence rules are `source-reliability` (best source: A 50, B 40, C 30, D 20, F 15, E 5; a subscription's own rating, `manual` is B, other sources C), `source-confidence` (the source's confidence, -10 to +10), `corroboration` (+8 per further source, at most +24), `recently-seen` (+5 within 24 hours), `sighting-true-positive` (+10 each, at most +30), `sighting-false-positive` (-25 each) and `decay` (the positive total halves every half-life after a day without a new observation: ip and cidr 30 days, url 60, domain 90, email 180, fingerprint 365, hash 730).

`Sighting` is `{"id","ioc_id","hunt_id","value","event_id","host","time","field","matched","verdict","note","marked_by","marked_at"}`: one per event an indicator matched at ingest (`ioc_id`), or per YARA hit an agent reported as an `edr.detection` event with `yara.rule` (`hunt_id`).

`Enrichment` is `{"value","type","indicator":Indicator|null,"covering":[Indicator],"warninglist":{"list","entry"}|null,"sightings":{"total","true_positive","false_positive","recent":[Sighting]},"actors":[Node],"malware":[Node],"reports":[Node]}`. `covering` holds address ranges that contain an address and parent domains of a domain.

A match on ingest adds the tag `ioc:<source>` for each matching indicator and, from the best scoring one, the fields `threat.indicator.value`, `threat.indicator.type`, `threat.indicator.score`, `threat.indicator.sources` (comma list) and `threat.actor` (comma list) when the graph links actors to it.

### Subscriptions (remote feeds)

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/intel/subscriptions` | | `[Feed]` |
| GET | `/api/intel/parsers` | | `[{"name","format","description"}]` |
| POST | `/api/intel/subscriptions` | `{"name","url","parser",...}` (any `Feed` setting) | admin: 201 and the feed |
| GET | `/api/intel/subscriptions/{name}` | | the feed |
| PATCH | `/api/intel/subscriptions/{name}` | any of `{"enabled","title","url","schedule_secs","reliability","licence","api_key_file","auth","tags","severity","max_bytes"}` | the feed; analysts may change only `enabled`, the rest is admin |
| DELETE | `/api/intel/subscriptions/{name}` | | admin: 204; 400 for a shipped feed |
| POST | `/api/intel/subscriptions/{name}/run` | | analyst: `{"feed","status","added","updated","skipped","objects","vulns","error"}`; 409 when `intel.feeds_enabled` is false, 429 inside the feed's minimum interval |

`Feed` is `{"name","title","url","format","parser","schedule_secs","min_interval_secs","enabled","reliability","licence","api_key_file","key_set","auth","tags","severity","max_bytes","builtin","last_run","last_status","last_error","last_ok","next_run","last_counts":{"added","updated","skipped","objects","vulns"},"indicators"}`. `reliability` is A to F (Admiralty). `auth` is `none`, `header:<Name>` (the key file's contents in that header, e.g. `header:Auth-Key` for abuse.ch), `bearer`, `basic` (`user:password` in the key file) or `path` (the key file's contents replace `{key}` in the URL path, URL-encoded, as abuse.ch's URLhaus and ThreatFox exports need; the URL must carry `{key}` exactly once in its path and a URL with `{key}` needs `path`; `url` is always returned with the placeholder, and the key is stripped from errors and `last_error`); `key_set` says whether the key file exists, never its contents. `last_status` is `ok`, `not_modified` or `error`. The shipped feeds are all disabled: URLhaus, ThreatFox, Feodo Tracker, SSL Blacklist, Spamhaus DROP (v4 and v6), CISA KEV, the Tor exit list, Emerging Threats compromised IPs, blocklist.de, the CIRCL OSINT MISP feed, MITRE ATT&CK enterprise, the Arch Linux security tracker and the Debian security tracker. Nothing is fetched unless `intel.feeds_enabled` is true and the feed is enabled. Parsers: `list`, `csv`, `stix`, `urlhaus-csv`, `threatfox-json`, `feodo-json`, `sslbl-csv`, `spamhaus-drop`, `cisa-kev`, `arch-tracker`, `debian-tracker`, `misp-feed` (the URL is the feed folder holding `manifest.json`) and `taxii` (the URL is a TAXII 2.1 collection's `objects/` endpoint).

`max_bytes` limits each response, including individual MISP events. New installations allow 64 MiB for CIRCL OSINT. Upgrades preserve configured limits. If an older subscription stops at 32 MiB, check the file size. An admin can raise the limit for that feed with `PATCH /api/intel/subscriptions/circl-osint` and `{"max_bytes":67108864}`. A retry after the minimum interval skips events whose saved timestamp is unchanged. The error clears on a successful run.

### Knowledge graph, actors and ATT&CK

| Method | Path | Query | Returns |
|---|---|---|---|
| GET | `/api/intel/graph/objects?type=&q=&limit=` | | `[Object]` |
| GET | `/api/intel/graph/objects/{id}` | | `{"object":Object + {"data"},"relations":[Edge]}` |
| GET | `/api/intel/graph/neighbors?id=&depth=&limit=` | `depth` 1 to 3 (default 1), `limit` nodes (default 200) | `Graph` |
| GET | `/api/intel/graph/path?from=&to=&max=` | `max` hops, default 6 | `Graph` of the shortest path; empty when none |
| GET | `/api/intel/graph/indicator?value=&type=` | | `Graph` of the objects linked to an indicator |
| GET | `/api/intel/actors?q=` | | `[ProfileSummary]` of intrusion sets and threat actors |
| GET | `/api/intel/actors/{id}` | | `Profile` |
| GET | `/api/intel/malware?q=` | | `[ProfileSummary]` of malware and tools |
| GET | `/api/intel/malware/{id}` | | `Profile` |
| GET | `/api/intel/attack` | | `{"loaded","tactics":[{"id","shortname","name","techniques":[{"id","name","used_by","adversaries":[name],"rules","covered"}]}],"stats":{"techniques","used","covered","used_covered"}}` |

Object ids are STIX ids (`intrusion-set--...`). In a graph an indicator is the node `<type>:<value>` (`ip:203.0.113.7`). `Object` is `{"id","type","name","external_id","aliases","description","revoked","source","modified"}`; `Node` is `{"id","type","label","external_id"}`; `Edge` is `{"from","to","rel"}`; `Graph` is `{"nodes":[Node],"edges":[Edge]}`. `ProfileSummary` is `{"id","type","name","external_id","aliases","techniques","covered","indicators"}`. `Profile` is `{"id","type","name","external_id","description","aliases","techniques":[{"id","name","tactics","rules","covered"}],"software":[Node],"used_by":[Node],"indicators":[{"type","value","ioc_id"}],"reports":[Node],"coverage":{"covered","total","percent"}}`. A technique counts as covered when an enabled detection rule names it or its parent technique. The ATT&CK matrix comes from the imported MITRE bundle (`loaded` is false before it is imported); `used_by` counts the actors and malware in the graph that use a technique and `rules` the enabled rules naming it.

### Hunts

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/intel/hunts` | | `[Hunt]` |
| POST | `/api/intel/hunts` | `{"name","kind","description","source"?,"query"?,"conditions"?,"severity","enabled"}` | analyst: 201 and the hunt; it starts a retrohunt |
| GET | `/api/intel/hunts/{id}` | | the hunt |
| PUT | `/api/intel/hunts/{id}` | as POST | analyst: the hunt; a changed rule starts a retrohunt |
| PATCH | `/api/intel/hunts/{id}` | `{"enabled"}` | analyst: the hunt |
| DELETE | `/api/intel/hunts/{id}` | | analyst: 204 |
| POST | `/api/intel/hunts/validate` | `{"kind","source"?,"query"?,"conditions"?}` | `{"ok","error","rules":[name]}` (200 either way) |
| POST | `/api/intel/hunts/test` | as validate plus `{"sample"?,"from"?,"to"?}` | YARA: `{"matches":[rule]}` over `sample` (text); pattern: `{"hits","sample":[Event],"scanned"}` over stored events (default the last 24 hours) |

`Hunt` is `{"id","name","kind":"yara"|"pattern","description","source","query","conditions":[{"field","op","value"}],"severity","enabled","rule_names","author","created","updated","matches","last_match"}`. A YARA hunt holds YARA source checked by yara-x; enabled ones go to endpoint agents in their policy, and a hit they report (`edr.detection` with `yara.rule`) is a sighting. A pattern hunt holds either a secops-query search (`query`, a search stage without pipes) or `conditions`, all of which must hold; `op` is `eq`, `ne`, `contains`, `startswith`, `endswith`, `regex` or `cidr`. Each event is checked at ingest and a match raises an alert `intel.hunt.<id>` (at most one per hunt and host every 10 minutes). Creating or changing a pattern hunt searches the retained events the same way.

### Reports, warninglists, vulnerabilities and exchange

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/intel/reports?q=` | | `[{"id","title","tlp","published","modified","source","indicators","objects","techniques"}]` (counts) |
| POST | `/api/intel/reports` | `{"title","body","tlp","published"?,"indicators":["ip:203.0.113.7"],"objects":[stix id],"techniques":["T1059"]}` | analyst: 201 and the `Report` |
| GET | `/api/intel/reports/{id}` | | `Report` |
| PUT | `/api/intel/reports/{id}` | as POST | analyst: the report |
| DELETE | `/api/intel/reports/{id}` | | analyst: 204 |
| GET | `/api/intel/warninglists` | | `[{"id","name","description","type","version","enabled","builtin","entries"}]` |
| GET | `/api/intel/warninglists/{id}` | | the list plus `{"values"}` (first 1000) |
| POST | `/api/intel/warninglists` | a MISP warninglist JSON `{"name","description","version","type","list"}` | analyst: 201 and the list; an existing name is replaced |
| PATCH | `/api/intel/warninglists/{id}` | `{"enabled"}` | analyst: the list; the matcher is rebuilt |
| DELETE | `/api/intel/warninglists/{id}` | | analyst: 204; 400 for a built-in list |
| GET | `/api/intel/warninglists/check?value=` | | `{"value","type","hits":[{"list","entry"}]}` |
| GET | `/api/intel/kev?q=&limit=` | | `[{"cve","vendor","product","name","date_added","due_date","ransomware","description"}]` |
| POST | `/api/intel/vulns/match` | `{"os_family","packages":[["name","version"]]}` | `[VulnHit]` |
| GET | `/api/intel/taxii/clients` | | admin: `[{"id","name","created","last_used","enabled"}]` |
| POST | `/api/intel/taxii/clients` | `{"name"}` | admin: 201 and `{"id","name","token"}`; the token is shown only here |
| DELETE | `/api/intel/taxii/clients/{id}` | | admin: 204 |
| GET | `/api/intel/taxii/info` | | `{"discovery":"/taxii2/","collections":[{"id","title","objects"}]}` |
| GET | `/api/intel/export/misp` | | a MISP event JSON holding the active indicators as attributes, as a download |

`Report` is `{"id","title","body","tlp","published","created","modified","author","source","indicators":[{"type","value","ioc_id"}],"objects":[Node],"techniques":[{"id","name"}]}`; `body` is Markdown, `tlp` is `clear`, `green`, `amber`, `amber+strict` or `red`. Reports are STIX `report` objects in the graph, so imported STIX and MISP reports show here too. Warninglist `type` is `cidr`, `hostname` (the entry and its subdomains), `string`, `substring` or `regex`. The built-in lists (special-use address ranges, public DNS resolvers, a sample of CDN and cloud ranges, a sample of top benign domains) are partial; documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) are deliberately not on them. `VulnHit` is `{"package","installed","fixed","cves","severity","kev","kev_due","advisory"}`, KEV entries first; `os_family` is `arch` (vercmp order) or `debian:<codename>` (dpkg order), matched against the Arch and Debian security tracker subscriptions.

### TAXII 2.1 and MISP feed

Read-only, outside the session: a client sends `Authorization: Bearer <token>` (or HTTP Basic with the token as password) with a token from `POST /api/intel/taxii/clients`; the server stores only its sha256. Without a valid token every route answers 401.

| Method | Path | Returns |
|---|---|---|
| GET | `/taxii2/` | discovery |
| GET | `/taxii2/api/` | the API root |
| GET | `/taxii2/api/collections/` | `{"collections"}`: `indicators` (indicators as STIX indicator objects) and `graph` (the knowledge graph's objects and relationships) |
| GET | `/taxii2/api/collections/{id}/` | the collection |
| GET | `/taxii2/api/collections/{id}/objects/?added_after=&limit=&next=&match[type]=&match[id]=` | an envelope `{"more","next","objects"}` with `X-TAXII-Date-Added-First` and `-Last`; limit 100, at most 1000 |
| GET | `/taxii2/api/collections/{id}/manifest/` | the manifest, same paging |
| GET | `/misp-feed/manifest.json`, `/misp-feed/{uuid}.json`, `/misp-feed/hashes.csv` | a MISP feed of the active indicators, for a MISP instance to subscribe to |

Responses are `application/taxii+json;version=2.1`.

## Dashboards

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/dashboards` | | `[{"id","name"}]` |
| GET | `/api/dashboards/{id}` | | `{"id","name","panels":[{"id","title","query","range","viz":"table"\|"line"\|"bar"\|"stat"\|"pie","w","h"}]}` |
| PUT | `/api/dashboards/{id}` | `{"name","panels"}` | the dashboard; a new id creates it |
| DELETE | `/api/dashboards/{id}` | | 204 |

## Network

The summary counts indexed connections, DNS and TLS records across the entire selected range, including `from` and excluding `to`. It reads the index in bounded batches. The chart uses UTC hours through two days and UTC days for longer ranges. Group names use the same lowercase form as indexed equality filters. If there are too many distinct groups to fit the query memory budget, the request returns a capacity error. Select a shorter range and retry.

Network analysis over the sensor's `ndr.*` records, NetFlow and IPFIX (`ndr.flow`), imported Suricata (`suricata.*`) and Zeek (`zeek.*`) logs and endpoint connections (`edr.network`); field names are in `docs/DESIGN-XDR.md`. Ranges take the same forms as `/api/search`.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/network/summary?from=&to=` | defaults `-24h` to `now` | `{"totals":{"conns","bytes","assets","new_assets","beacons","findings"},"top_talkers":[{"ip","bytes_out","bytes_in","conns"}],"protocols":[{"protocol","conns","bytes"}],"bytes":{"span_secs","points":[{"t","bytes_out","bytes_in"}]},"top_dns":[{"name","count"}],"top_tls":[{"name","count"}]}`; top lists hold up to 10 entries, connection figures come from `ndr.conn`, `ndr.flow`, `zeek.conn` and `suricata.flow` |
| GET | `/api/network/assets?q=&new=&limit=` | `q` matches address, MAC, hostname or vendor; `new=1` keeps assets first seen in the last 24 hours; limit 500 by default, at most 5000 | `[Asset]`, most recently seen first |
| GET | `/api/network/assets/{id}` | | `{"asset":Asset,"alerts":[Alert],"conns":[Event]}`: alerts naming any of its addresses, its latest 50 connections |
| GET | `/api/network/beacons?min_score=&limit=` | limit 200 by default | `[Beacon]`, highest score first |
| GET | `/api/network/findings?limit=` | limit 100 by default, at most 1000 | `[Alert]` from the network analytics (`rule_id` starting `ndr.`) and the shipped network rules (`ndr-`), newest first |
| GET | `/api/network/flow?id=<community_id>&from=&to=` | defaults `-7d` to `now` | `{"community_id","conns":[Event],"records":[Event],"endpoint":[Event],"alerts":[Alert],"pcap":{"available","reason"}\|{"available":true,"agent_id","hostname"}}`: every stored record carrying that `network.community_id`, split into connection records, protocol records and `edr.network` events, plus the alerts raised on any of them |
| POST | `/api/network/pcap` | multipart `file` (classic pcap or pcapng, up to 64 MiB) | analyst: `{"packets","flows","events","skipped"}`; the file runs through the sensor's decoders and parsers and its events enter the ingest pipeline with `source=pcap` and `host=pcap-import` |
| GET | `/api/network/pcap?id=<community_id>&from=&to=` | range of the flow's records to look in, default `-7d` to `now` | analyst: 202 and `{"command_id","state","agent_id","hostname","poll"}`: a `pcap` command queued for the agent whose sensor module saw the flow last, spanning its records with a minute of slack (an existing command for the same span is reused); 404 when no agent sensor module saw it (the standalone `airgap-sensor extract` works on that host) |
| GET | `/api/network/pcap?command=<id>` | | analyst: the pcap as `application/vnd.tcpdump.pcap`, sent as an attachment, once the agent has uploaded it; 202 and the same object while the command is `queued` or `sent`; 409 when it failed or expired |

`Asset` is `{"id","mac","ip","ips","hostname","vendor","os","first_seen","last_seen","new","services","server_names","ja4","user_agents"}`: `id` is the MAC when one is known, otherwise `ip:<address>`; `vendor` comes from a partial offline OUI table; `os` is a hint from the DHCP vendor class and user agents; `services` lists `proto/port` the asset answered on; `server_names` the TLS server names it asked for; `new` is true when it was first seen in the last 24 hours.

`Beacon` is `{"src","dst","port","proto","server_name","claimed_names","count","first_seen","last_seen","interval_s","interval_cv","size_mean","size_cv","score","alerted","explain"}`: one source and destination pair with its connection count, median interval between connection starts in seconds, the coefficient of variation of the intervals and of the sizes, a score 0-100 (higher is more regular), whether it raised an alert, and a sentence that explains the score. `server_name` is the TLS server name when DNS confirmed it (docs/DESIGN-XDR.md, Network analytics), otherwise null; `claimed_names` lists the names the client sent that are not confirmed.

## Geolocation

Offline IP geolocation from MaxMind DB (`.mmdb`) files on the server: DB-IP's IP to City Lite and IP to ASN Lite (CC BY 4.0) by default, or MaxMind GeoLite2 City, Country and ASN. Events are enriched at ingest; field names, the refresh procedure and the geo rules are in `docs/GEO.md`. Nothing here reaches outside the box except `POST /api/geo/fetch`, which is off unless `geo.fetch_enabled` is set.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/geo/status` | | `{"databases":[SlotStatus],"attribution":[{"text","url","license"}],"warnings":[string],"stale_days":60,"inbox","enrich":{"enabled","fields","cache_size","lookups","cache_hits","internal","found"},"home":{"lat","lon","country"}\|null,"fetch":{"enabled","proxy","last"},"detect":{...}}`; a warning names each missing database and each one built more than 60 days ago |
| POST | `/api/geo/databases` | multipart `file`: `.mmdb` or gzip `.mmdb.gz`, up to 512 MiB | admin: `{"installed":Installed,"status":...}`; the file's metadata decides the slot (`location` for City and Country editions, `asn`), it must be a MaxMind DB v2 with a plausible build date that answers test lookups, the current file is kept as the previous one and the new reader is swapped in atomically; 400 with the reason otherwise; both are audited (`geo.install`, `geo.refused`) |
| POST | `/api/geo/databases/{slot}/rollback` | `slot` is `location` or `asn` | admin: swaps the current and previous files, `{"installed":Installed,"status":...}`; 400 when there is no previous file, 404 for another slot |
| POST | `/api/geo/fetch` | | admin: 409 unless `geo.fetch_enabled`; then downloads this month's (or last month's) DB-IP City Lite and ASN Lite from `geo.fetch_base`, through `intel.proxy` when one is set, installs them as an upload would and returns `{"report":{"time","user","installed":[string],"errors":[string]},"status":...}` |
| GET | `/api/geo/lookup?ip=a,b,...` | up to 200 addresses | `[{"ip","scope","geo"}]`: `scope` is `public`, `internal` (private, loopback, link-local, CGNAT, multicast, documentation and `ndr.home_nets`) or `invalid`; `geo` is `{"country_iso_code","country_name","city_name","region_name","continent_code","lat","lon","as_number","as_organization"}` or null |
| GET | `/api/geo/map?from=&to=&direction=&host=&sensor=&protocol=` | defaults `-24h` to `now`; `direction` is `both` (default), `inbound` or `outbound`; `host` keeps connections whose local address or reporting host is that value, `sensor` those reported by that host, `protocol` those whose `network.protocol` or `network.transport` is that value | `{"countries":[{"iso","name","conns","bytes","conns_in","conns_out","bytes_in","bytes_out"}],"points":[{"lat","lon","iso","city","conns","bytes","inbound","outbound"}],"top_asns":[{"number","organization","conns","bytes"}],"events","located","home","truncated","databases","attribution"}` over `ndr.conn`, `ndr.flow`, `zeek.conn`, `suricata.flow`, `edr.network` and `action=connection_blocked` events, reading at most 500000 (`truncated`); points hold up to 300 places rounded to 0.1 degree, `top_asns` up to 20 |

`SlotStatus` is `{"slot","active":DbInfo|null,"installed":Installed|null,"age_days","stale","previous":Installed|null,"error"}`; `DbInfo` is `{"slot","edition","database_type","vendor","description","built","ip_version","node_count","size","attribution"}` from the file's metadata; `Installed` is `{"database_type","vendor","edition","built","installed","origin","size"}`.

The query language's `geoip(<field>[, <attribute>])` eval function looks an address up at search time: the attribute is `country` (default), `country_name`, `city`, `region`, `continent`, `lat`, `lon`, `asn`, `as_org` or `network` (`internal` or `public`), and the result is null when nothing is known.

## Sources and admin

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/sources` | | `{"listeners":[{"proto","address","port","events_1h","errors_1h"}],"graylog":{"url","cursor","last_pull","lag_seconds","events_1h","error","enabled"},"by_source":[{"source","kind","host","last_seen","events_24h"}],"retention":{"days","partitions":[{"day","events","bytes"}]}}` |
| GET | `/api/users` | | admin: `[{"username","role","created"}]` |
| POST | `/api/users` | `{"username","password","role"}` | admin: 201 and the user; 400 when it exists or the password is under 12 characters |
| PATCH | `/api/users/{name}` | `{"role"}` and/or `{"password"}` | admin: the user; a new password ends their sessions |
| DELETE | `/api/users/{name}` | | admin: 204 |
| GET | `/api/connectors` | | admin: `[{"name","kind":"webhook"\|"http"\|"home-assistant"\|"unifi"\|"agent"\|"ssh-command","url","enabled","secret_set"}]` |
| GET | `/api/connectors/{name}` | | admin: the connector |
| PUT | `/api/connectors/{name}` | `{"url"?,"enabled"?,"secret"?,"kind"?}`; `kind` and `url` create one; the secret is write-only | admin: the connector |
| DELETE | `/api/connectors/{name}` | | admin: 204 |
| GET | `/api/audit?limit=` | | admin: `[{"time","user","action","target","detail"}]`, newest first |

### Home Assistant notifications

The risk threshold and confirmed IOC playbooks use a connector named `home-assistant`. Create it with `PUT /api/connectors/home-assistant`. Set `kind` to `home-assistant`, `url` to the HTTPS origin such as `https://ha.example.org:8123`, and `secret` to a dedicated Home Assistant user's token. For a private certificate authority, set `detect.home_assistant_ca_file` to a readable PEM file and restart SecOps. This trust applies only to Home Assistant. Never put a credential in the URL.

The connector sends the rendered message to `persistent_notification.create`. A repeat for the same playbook and incident updates its notice. An unconfirmed IOC adds a note without notifying. Delivery failures stay in the playbook run. A dry run sends nothing. Check the notification in Home Assistant when verifying a real delivery.

For any connector with a saved secret, changing the URL or kind requires submitting the secret again. Send `{"enabled":false}` to disable delivery without changing credentials. A playbook that tries to use a disabled connector records the failed step.

## Endpoints (fleet, response, storyline)

The endpoint agent and its protocol are in `docs/DESIGN-XDR.md`. Viewers read the fleet and storylines, analysts run response actions and download collected files, admins manage enrollment tokens, policies and agents. Every action is audited (`fleet.<action>`) and, when `incident_id` is given, put on that incident's timeline as an `action` entry; the agent's result follows as a second entry.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/fleet/agents?host=` | | `[Agent]` by hostname; `host` narrows to one host (case-insensitive) |
| GET | `/api/fleet/agents/{id}` | | `{"agent":Agent,"commands":[Command],"inventory":{"collected","packages":[{"name","version"}]}\|null,"policy":Policy view}`; the latest 50 commands |
| DELETE | `/api/fleet/agents/{id}` | | admin: 204; the agent's secret stops working, its history stays |
| POST | `/api/fleet/agents/{id}/actions/{action}` | the action's arguments, plus optional `incident_id` | analyst: 201 and the queued Command; 400 for bad arguments or a live command its policy does not allow, 409 for a revoked agent |
| GET | `/api/fleet/agents/{id}/policy` | | the agent's Policy view (its override, or the default it follows) |
| PUT | `/api/fleet/agents/{id}/policy` | `{"policy"}` | admin: stores an override for this agent |
| DELETE | `/api/fleet/agents/{id}/policy` | | admin: 204; the agent follows the default again |
| GET | `/api/fleet/policy` | | the default Policy view |
| PUT | `/api/fleet/policy` | `{"policy"}` | admin: the default Policy view |
| GET | `/api/fleet/tokens` | | admin: `[Token]`, newest first |
| POST | `/api/fleet/tokens` | `{"label","hours"?,"max_uses"?}`; defaults 24 hours, 1 use; at most 90 days and 10000 uses | admin: 201 and `Token + {"token"}`; the token is shown only in this answer |
| DELETE | `/api/fleet/tokens/{id}` | | admin: the revoked Token |
| GET | `/api/fleet/commands?agent=&limit=` | | `[Command]`, newest first; limit 100, at most 1000 |
| GET | `/api/fleet/commands/{id}` | | the Command |
| GET | `/api/fleet/files/{sha256}` | | analyst: the collected file as `application/octet-stream`, sent as an attachment |
| GET | `/api/edr/tree?entity_id=&max_nodes=` | | `Tree + {"graph"}` around one process |
| GET | `/api/edr/storyline?alert=` or `?incident=` | | `{"graph","processes","links","roots","community_ids","hosts","truncated"}` for the alert, or every alert of the incident |

Actions and their arguments: `isolate {"minutes"}` (1 to 10080), `release {}`, `kill {"pid","entity_id"}` (the agent kills only if the pid still is that process), `quarantine {"path"}`, `restore {"quarantine_id"}`, `collect_file {"path"}`, `triage {}`, `yara_scan {"paths","rule_ids"?}`, `inventory {}`, `live {"command","arg"?}` (a name from the policy's `live.allowed`; the agent maps it to a fixed argv), `pcap {"community_id","from","to"}` (agents with the sensor module only; `pcap_extract` is accepted as another name).

`Agent` is `{"id","hostname","machine_id","os","kernel","version","first_seen","last_seen","address","online","isolated","isolated_until","policy_version","uptime_s","stats","revoked"}`; `stats` is the agent's last heartbeat report (`cpu_percent`, `rss_bytes`, `events_sent`, `buffered`, `dropped`, `collectors`, `errors`).

`Command` is `{"id","agent_id","action","args","state":"queued"|"sent"|"done"|"failed"|"expired","author","incident_id","created","sent","finished","output","file":{"sha256","size"}|null}`. A command waits an hour to be picked up and an hour for its result, then expires.

`Token` is `{"id","label","created_by","created","expires","max_uses","uses","revoked","usable"}`. A Policy view is `{"scope":"default"|<agent id>,"policy","is_override","updated","author","version"}`; `policy` is the agent policy of `docs/DESIGN-XDR.md`, and its YARA rules come from the server, never from a PUT.

`Tree` is `{"entity_id","root","processes":[{"entity_id","agent_id","host","pid","ppid","parent_entity_id","name","executable","command_line","user","sha256","start","end","exit_code"}],"links":[{"entity_id","kind":"network"|"file","key","detail","time","count"}],"truncated"}`. `root` is where the story begins: the walk up stops below init and below session servers (sshd, cron, a user's systemd). The graph has nodes `{"id","type":"process"|"network"|"file"|"alert","label",...}` (`net:<community id>`, `file:<path>`) and edges `{"from","to","label"?}`.

### XDR: vulnerabilities and joined incidents

The fleet, the network sensor and threat intel work as one system (`docs/DESIGN-XDR.md`). Each inventory an agent reports is matched against the vulnerability trackers by the agent's OS (`arch`, or `debian:<codename>` from its `PRETTY_NAME`); a newly seen KEV-listed hit becomes an `edr.vulnerability` event (`action=kev_package`, `package.*`, `vulnerability.*`) that the rule `edr-kev-vulnerable-package` turns into an alert. Alerts are grouped into incidents by shared entity as before, and also by shared XDR keys: the storyline root of a process an alert names (`process.entity_id`) or a network flow (`network.community_id`), including the flows those processes made and the processes behind those flows, so an endpoint alert and a sensor alert on one connection meet in one incident. The enabled YARA hunts are the agents' YARA rules, each with the hunt id as its rule id.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/fleet/agents/{id}/vulns` | | `{"agent_id","os","os_family","checked","packages","kev","hits":[VulnHit]}` from the agent's last inventory; `checked` is null before one was matched and `os_family` null for a system no tracker covers |
| GET | `/api/incidents/{id}/xdr` | | `{"keys":[{"kind":"storyline"\|"community_id","value"}],"flows":[{"community_id","time","kind","sensor","src_ip","src_port","dst_ip","dst_port","transport","protocol","bytes_out","bytes_in"}],"storylines":[{"root","host","name","command_line"}],"truncated"}`: what the incident's alerts were joined on, each flow with its latest connection record (only `community_id` when none is stored) and each storyline root with its process; at most 20 flows |

Indicators of type `fingerprint` (JA3, JA3S, JA4, JA4S, HASSH) match `tls.client.ja3`, `tls.client.ja4`, `tls.server.ja3s`, `tls.server.ja4s`, `ssh.hassh` and `ssh.hassh_server`; `hash` indicators also match `tls.server.x509.sha256`, and `domain` indicators `tls.client.server_name`.

### Agent protocol

No session and no CSRF. Every route except enrollment needs `Authorization: Agent <agent_id>:<secret>`; a wrong or revoked secret is 401. Bodies may be sent with `Content-Encoding: gzip`. With `edr.enabled = false` these routes are 404.

| Method | Path | Body | Returns |
|---|---|---|---|
| POST | `/api/agent/enroll` | `{"token","hostname","machine_id","os","kernel","version"}` | `{"agent_id","secret","policy","policy_version"}`; 401 for a used up, expired or unknown token. The same machine id enrolling again keeps its agent id and gets a new secret |
| POST | `/api/agent/heartbeat` | `{"version","uptime_s","stats","isolated","isolated_until"?,"policy_version"}` | `{"commands":[{"id","action","args"}],"policy_version"}`; the commands move to `sent` |
| GET | `/api/agent/policy` | | the policy plus `policy_version` |
| POST | `/api/agent/events` | `[Event]`, at most 10000 | `{"accepted","refused"}`; kinds other than `edr.*` and `ndr.*` (and the server's own `edr.agent`, `edr.response`, `edr.vulnerability`) are refused; `id`, `received`, `source`, `host` and `agent.id` are set by the server |
| POST | `/api/agent/events` | `[Event]`, at most 10000 | `{"accepted","refused"}`; kinds other than `edr.*`, `ndr.*`, `deception.file` and the decoy kinds `deception.<protocol>` (and the server's own `edr.agent`, `edr.response`) are refused; `id`, `received`, `source`, `host` and `agent.id` are set by the server |
| POST | `/api/agent/commands/{id}/result` | `{"status":"done"\|"failed","output"}` | the Command; 404 for another agent's command, 409 when it already ended |
| PUT | `/api/agent/files/{command_id}` | the raw file, up to `edr.max_file_bytes` | `{"sha256","size"}` |

## Live hunting (fleet queries)

A hunt asks enrolled agents one question at once, in a small osquery-like language: `SELECT columns|* FROM table [WHERE ...] [LIMIT n]`. Conditions are `=`, `!=`, `<`, `<=`, `>`, `>=`, `[not] like` (SQL `%` and `_`, case-insensitive), `[not] regex`, `[not] glob` (`*` and `?` within a path part, `**` across), `[not] in (...)`, `is [not] null`, joined by `and`, `or`, `not` and parentheses; strings take single or double quotes. The server parses and checks the query (tables, columns, types) before anything is queued; a fault is 400 with `{"error","at"}`. Each agent re-checks it and answers from its own collectors (`/proc`, account and config files, package databases); it never starts a program. The tables are `processes`, `listening_ports`, `connections`, `users`, `groups`, `logged_in_users`, `authorized_keys`, `crontab`, `systemd_units`, `kernel_modules`, `packages`, `file` (needs `path = '...'`, `path in (...)` or `path glob '...'`), `suid_binaries`, `shell_history`, `mounts`, `os_info` and `docker_containers`; `GET /api/hunts/schema` lists their columns. `sha256` columns hash only when selected or filtered on. `shell_history` gives file metadata and line counts; its `command` and `line` columns (each history line) need the agent policy's `hunt.shell_history_content`, and `*` leaves them out.

The agent command is `hunt {"query","max_rows","timeout_secs"}` on the fleet command channel; its result is `{"columns","rows","truncated","timed_out","scanned","elapsed_ms","row_count","rows_in_file"}`, and answers over 256 KiB come as the command's result file. The agent policy has `hunt {"enabled": true, "shell_history_content": false, "max_rows": 10000, "max_seconds": 120}`; an agent whose policy turns hunts off (or lacks history content a query wants) is `skipped` without a command being queued.

Viewers read hunts, results and history; analysts run, save, schedule and tag. Writes are audited as `hunt.run`, `hunt.run.delete`, `hunt.saved.create|update|delete`, `hunt.schedule.create|update|delete|run` and `hunt.tags`. Runs and their rows are kept 30 days, diff history 90 days.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/hunts/schema` | | `{"tables":[{"name","doc","required","example","columns":[{"name","ty":"int"\|"text"\|"bool","doc","costly","content"}]}],"operators","max_rows"}` |
| POST | `/api/hunts/validate` | `{"query"}` | `{"table","columns","limit","content"}`, or 400 with `{"error","at"}` |
| GET | `/api/hunts/runs?schedule=&limit=` | | `[Run]` newest first; limit 50, at most 500 |
| POST | `/api/hunts/runs` | `{"query","targets","name"?,"saved_id"?,"max_rows"?,"timeout_secs"?}` | analyst: 201 and `Run + {"agents"}`; 400 for a bad query or targets that match no agent. Rows per agent default to and stop at 10000, the time limit defaults to 60 s and stops at 600 s; the agent policy may lower both |
| GET | `/api/hunts/runs/{id}` | | `Run + {"agents":[RunAgent]}`; reading a run brings it up to date with its commands |
| DELETE | `/api/hunts/runs/{id}` | | analyst: 204; the run and its rows |
| GET | `/api/hunts/runs/{id}/results?agent=&q=&limit=&offset=` | | `{"columns":["agent","agent_id",...],"rows":[{column: value}],"total","offset"}`: every agent's rows merged, by host; `agent` narrows to one agent id, `q` to rows with that text in any cell (case-insensitive); limit 500, at most 5000 |
| GET | `/api/hunts/runs/{id}/csv?agent=&q=` | | the same rows as `text/csv`, sent as an attachment; a cell starting with `=`, `+`, `-` or `@` gets a leading `'` so a spreadsheet does not run it |
| GET | `/api/hunts/saved` | | `[Saved]`: the built-in pack, then saved hunts by name |
| POST | `/api/hunts/saved` | `{"name","query","description"?,"severity"?}` | analyst: 201 and the Saved |
| GET | `/api/hunts/saved/{id}` | | the Saved |
| PUT | `/api/hunts/saved/{id}` | as POST | analyst: the Saved; 409 for a built-in |
| DELETE | `/api/hunts/saved/{id}` | | analyst: 204; 409 for a built-in |
| GET | `/api/hunts/schedules` | | `[Schedule]` |
| POST | `/api/hunts/schedules` | `{"saved_id"?,"query"?,"name"?,"targets"?,"interval_minutes"?,"diff"?,"alert"?,"severity"?,"enabled"?}` | analyst: 201 and the Schedule; a saved hunt gives the query, name, interval and severity not given; targets default to all; interval 15 to 10080 minutes; the first run starts on the next timer tick (15 s) |
| GET | `/api/hunts/schedules/{id}` | | the Schedule |
| PATCH | `/api/hunts/schedules/{id}` | any of `name`, `targets`, `interval_minutes`, `diff`, `alert`, `severity`, `enabled` | analyst: the Schedule; 400 for `query` or `saved_id`, since the diff history compares runs of one query |
| DELETE | `/api/hunts/schedules/{id}` | | analyst: 204; its diff history goes too |
| POST | `/api/hunts/schedules/{id}/run` | | analyst: 201 and `Run + {"agents"}`, started now |
| GET | `/api/hunts/diffs?schedule=&limit=` | | `[Diff]` newest first; limit 200, at most 5000 |
| GET | `/api/hunts/tags` | | `[{"agent_id","hostname","online","tags"}]` for every agent not revoked |
| PUT | `/api/hunts/tags/{agent_id}` | `{"tags"}` | analyst: the agent's entry; tags are lower-cased words of letters, digits and `. _ - @ :`, at most 50 of 64 characters |

`targets` is `{"all"?: true, "agents"?: [agent id], "tags"?: [tag]}`: every agent, those named, and those with any of the tags; revoked agents are never asked.

`Run` is `{"id","name","query","columns","targets","saved_id","schedule_id","author","created","finished","state":"running"|"done","max_rows","timeout_secs","progress":{"agents","pending","done","failed","skipped","rows"}}`. `RunAgent` is `{"agent_id","hostname","command_id","state":"queued"|"sent"|"done"|"failed"|"expired"|"skipped","rows","truncated","timed_out","scanned","elapsed_ms","error","finished"}`; a run is done when no agent is queued or sent, so an agent that never checks in ends it as `expired` after the command's two hours.

`Saved` is `{"id","name","description","query","severity","builtin","diff","interval_minutes","techniques","author","updated"}`; for a built-in, `diff` and `interval_minutes` are what the pack suggests for a schedule.

`Schedule` is `{"id","name","query","saved_id","targets","interval_minutes","diff","alert","severity","enabled","author","created","next_due","last_run","last_run_time","added_7d"}`. With `diff`, each agent's rows in a finished scheduled run are compared with its rows in the previous run of the schedule in which it answered in full (not truncated or timed out); the first such run is the baseline. Rows that appear are stored as `added`, rows that went as `removed`, and with `alert` each agent with added rows raises one alert (`rule_id` `hunt:<schedule id>`, the schedule's severity, the host as entity, up to five rows in the summary).

`Diff` is `{"id","schedule_id","schedule","run_id","agent_id","hostname","change":"added"|"removed","row":{column: value},"time","alert_id"}`.

A Windows agent sends each event log record as it is, kind `edr.winlog`, with the record under `winlog.*` (`winlog.channel`, `winlog.event_id`, `winlog.provider`, `winlog.computer`, `winlog.record_id`, `winlog.level`, `winlog.time`, and `winlog.event_data.<Name>` for each EventData item or UserData leaf). The server maps it onto the platform's kinds and field names with `secops-winlog` before detection (`edr.process` for Sysmon 1 and Security 4688, `edr.auth` for 4624 and 4625, and so on; docs/DESIGN-XDR.md, Windows); a record it does not map stays `edr.winlog`.

### Agent installers

The programs the Endpoints page's command downloads: those the server's package brings (the `agents` folder beside `ui_dir`) and the files an admin puts in `<data_dir>/agent-installers/`, which win by name. `ca.pem` is the CA of the server's own certificate, read from its chain, unless the admin put one in the folder. Only plain files directly in the folders with names of letters, digits, `.`, `-` and `_` are listed or served.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/fleet/installers` | | signed in: `{"folder":"agent-installers","installers":[{"name","platform":"windows"\|"linux"\|"any","size","sha256","modified"}],"trust":"public"\|"ca"\|"unknown"}`, by name. `trust` says how a computer comes to trust the server: its certificate is from a public CA, from the listed `ca.pem`, or from a private CA the server does not have |
| GET | `/api/agent/installers/{name}` | | no session: the file as `application/octet-stream`, an attachment, with its SHA-256 in `X-SHA256`; 404 for a name not in the list, or with `edr.enabled = false` |

The download needs no session because the host installing the agent has none and the file is not secret; the install command checks the SHA-256 the signed-in page showed before it runs anything.

## Ingest

`POST /api/ingest` with header `Authorization: Bearer <token>`, the token being the contents of `ingest.http_token_file` (compared in constant time), and one JSON object or an array of up to 10000: fields map onto `Event` by name (`time`, `host`, `message`, `severity`, `user`, `src_ip`, ...), other keys go to `fields`. Events go through the same parsers, pipeline and detection as syslog. An object shaped like a Suricata `eve.json` record (`event_type` and `timestamp`) or a Zeek JSON log line (`ts` with `uid`, `id.orig_h` or `_path`) is mapped onto the network field names with kind `suricata.<event_type>` or `zeek.<log>`; the same lines arriving as syslog or GELF messages are recognized by the parsers. The standalone sensor `airgap-sensor` posts its `ndr.*` records here. Returns `{"accepted":n}`; 401 for a missing or wrong token, 400 for a body that is not JSON events, 404 when no token file is configured.

## Analyst

A local AI analyst (crate `secops-analyst`) that answers from the platform's own data through a model on the estate's network, so nothing leaves the air gap. It is off until `[analyst] enabled = true` in `config.toml` names an OpenAI-compatible chat completions server (llama.cpp server, vLLM, Ollama's `/v1`) whose origin is in `analyst.allowed_endpoints`; the server refuses to start with a URL outside that list, follows no redirects and ignores proxy variables. An optional bearer key comes from `analyst.api_key_file` and is sent only in the `Authorization` header.

The platform retrieves the data first (the incident, its alerts, timeline, storyline, entities, intel enrichment and network flows; or the alert, rule, event or process tree asked about). Each record gets a citation ref (`INC1`, `AL2`, `EV3`, `WR1` timeline, `PR4` process, `LK1` process link, `EN2` entity, `IN1` intel, `NF1` flow, `RU1` rule, `PB1` playbook, `RA1` response action, `FD1` field) and goes to the model as one JSON line between `BEGIN DATA <nonce>` and `END DATA <nonce>` markers with a random nonce, after secret-looking fields and values are redacted. The model is told the records are untrusted data, gets no tools and no configuration, and the answer is returned as plain text for the UI to render as text. Nothing the analyst says is run: suggested playbooks and response actions are links for an analyst to open. Any signed-in user may ask; restricted incidents follow the caller as everywhere else. Each user has one question at a time and the server `analyst.max_concurrent` (429 beyond either).

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/analyst/status` | | `{"enabled","model","streaming","notice","tasks"}`; admins also get `endpoint` (the origin) |
| POST | `/api/analyst/ask` | `{"task","id","question"?,"stream"?}` | `Answer`; with `"stream": true` the body is `application/x-ndjson`: a `{"type":"start","request_id","task","model","notice","sources","dropped"}` line, `{"type":"delta","text"}` lines as the model writes, then `Answer` with `"type":"done"` or `{"type":"error","error","request_id"}`. 409 while the analyst is off, 404 when the target does not exist or is hidden from the caller, 429 when busy, 502 or 504 when the model server fails or times out |
| POST | `/api/analyst/query` | `{"question","from"?,"to"?}`; the range picks the fields the model is shown | `{"request_id","query","valid","error","at","attempts","model","notice","tokens"}`: a query in the search language, checked by the query parser and sent back to the model once with the parse error when it fails. It is never run; the Search page puts it in the query bar to read, edit and run |
| GET | `/api/analyst/requests?limit=&user=` | limit 100, at most 1000 | `[Request]`, newest first; admins see everyone's (`user` narrows), others only their own |

`task` is `incident_summary` (id: incident; what happened, scope, likely technique, confidence, what is unknown), `alert_summary` (id: alert), `alert_next_steps` (id: alert; suggestions drawn from the enabled playbooks and the response actions of agents on the alert's hosts), `explain_rule` (id: rule id), `explain_event` (id: event; with its process tree and flows when it has them) or `explain_tree` (id: a `process.entity_id`). `question` (up to 2000 characters) is the analyst's own follow-up and is kept outside the data block.

`Answer` is `{"request_id","task","target","model","notice","answer","citations":[ref],"unknown_citations":[ref],"sources":[Source],"dropped","tokens":{"prompt","completion"},"duration_ms"}`. `notice` is `generated by <model>, check before acting`. `citations` are the refs the answer cites that name a record it was given; `unknown_citations` are refs it cited that it was not given. `dropped` counts records left out because `analyst.max_context_chars` ran out. `Source` is `{"ref","kind","id","label","href"}`, `href` being the UI route of the record (`#/alerts/<id>`, `#/search?q=id%3D<event id>&from=-30d&to=now`, `#/endpoints/tree/<entity id>`, ...). A reasoning model's `<think>` block is removed from the answer.

`Request` is `{"id","time","user","task","target","question","data_ids":["<kind>:<id>"],"model","prompt_tokens","completion_tokens","duration_ms","status":"ok"|"error","error","answer"}`: every question and search translation, answered or failed, with the records it was given. Each is also in the audit log as `analyst.<task>`.

## Integrity

Tamper evidence for administrators (`docs/INTEGRITY.md`). Every route is admin only.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/integrity` | | `{"enabled","key":{"present","key_id","public_key","public_key_file","error"},"checkpoint_minutes","verify_minutes","chains":[{"stream","records","head","last_record","last_checkpoint":Checkpoint\|null}],"last_checkpoint":Checkpoint\|null,"witnesses":[{"kind":"graylog"\|"file","target","last_sent","last_error","pending"}],"sweep_error","last_verify":Report\|null}`; `public_key` is the line of the public key file, `ed25519 <base64> <key id>` |
| GET | `/api/integrity/checkpoints?stream=&limit=` | `stream` one of `audit`, `alerts`, `cases`, `incidents`, `partitions`; limit 100, at most 5000 | `[Checkpoint]`, newest first; 400 for an unknown stream |
| POST | `/api/integrity/verify` | `{"deep"?}`; `deep` reads every sealed event day in full | the Report; the run is audited as `integrity.verify`, and a failed one raises the critical `integrity-break` alert (once per distinct break a day) |

`Checkpoint` is `{"id","stream","seq","head","time","key_id","signature","witnesses":{"graylog","file"}}`; a witness value is `true` once delivered, `false` while waiting and `null` when that witness was off. `Report` is `{"time","ok","key_id","streams":[{"stream","records","head","checkpoints","last_checkpoint":{"time","seq"}\|null,"first_break"}],"witnesses":[{"kind","target","reachable","error","checkpoints","unreadable"}],"partitions_checked","issues":[Issue],"issues_total","first_break":Issue\|null}`; `ok` is false when any issue is critical. `Issue` is `{"level":"critical"\|"warning","kind","stream","seq","ref","message"}` with `kind` one of `altered`, `deleted`, `inserted`, `gap`, `hash`, `truncated`, `rewritten`, `signature`, `key`, `witness_missing`, `witness_pending`, `witness_unreachable`, `checkpoint_missing`, `partition_changed`, `retention`, `late_events`.

## Network containment (UniFi)

Containment of devices that cannot run an agent (phones, IoT, consoles) at the UniFi gateway, through the UniFi Network application's classic API (`cmd/stamgr` `block-sta` and `unblock-sta`; quarantine moves a client to `unifi.quarantine_network_id` with a fixed address from `unifi.quarantine_ips`, or a network override when that list is empty). Off by default (`[unifi] enabled = false`); while off, listings work and every action is 503.

Every containment names an alert or an incident (an alert brings its incident), has an expiry (`unifi.default_minutes`, 1 to `unifi.max_minutes`) after which it is lifted automatically, is audited (`contain.block`, `contain.quarantine`, `contain.request`, `contain.release`, `contain.expire`, `contain.reject`, `contain.lapse`, `contain.refused`, `contain.failed`, `contain.release_failed`) and is put on its incident's timeline as an `action` entry. An analyst's click is the approval and applies at once. A playbook's request applies at once only when an approve step of the same run (`run` parameter) was approved; otherwise it waits as `pending` for an analyst to approve on the Containment page, and lapses after 24 hours. Protected clients are never contained, and the API refuses them with 409 and the reason: UniFi's own gateways, switches and access points and each network's gateway address, this server, the UniFi console, `unifi.protected_macs`, `unifi.protected_ips`, `unifi.admin_macs`, and the address the request itself comes from.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/contain/status` | | `{"enabled","site","quarantine","quarantine_mode":"fixed_ip"\|"network_override"\|null,"default_minutes","max_minutes","durations":[minutes],"protected":[{"mac","net","reason"}]}` |
| GET | `/api/contain?state=&mac=&incident=&limit=` | `state` is `active`, `pending`, `past`, `all` (default) or a state name; limit 200, at most 1000 | `[Containment]`, newest first |
| POST | `/api/contain` | `{"mac"?,"ip"?,"action":"block"\|"quarantine","minutes"?,"alert_id"?,"incident_id"?,"reason"?,"dry_run"?}`: a MAC or an address, and an alert or an incident | analyst: 201 and the active Containment; with `dry_run` 200 and `{"dry_run":true,"would":{...}}`. 400 for a missing alert or incident or bad minutes, 404 for an unknown alert, incident or client, 409 for a protected client (`error` says why) or one already contained, 502 when UniFi refuses or cannot be reached (recorded as `failed`) |
| GET | `/api/contain/{id}` | | the Containment |
| POST | `/api/contain/{id}/release` | `{"reason"?}` | analyst: the released Containment (Release now); 409 when it is not active |
| POST | `/api/contain/{id}/approve` | `{"approve","comment"?}` | analyst: the pending Containment, now active (approved) or rejected; the protected list is checked again |
| GET | `/api/contain/check?mac=&ip=` | | `{"mac","ip","client":Client\|null,"protected","reason","open":Containment\|null}` for the UI to explain before it offers Contain |
| GET | `/api/contain/clients?q=&limit=` | | `[Client + {"label","protected","reason","asset_id","vendor","containment":{"id","state","action"}\|null}]`; `q` matches MAC, address, names, vendor and network |
| GET | `/api/contain/candidates?alert=` or `?incident=` | | `{"enabled","error"?,"candidates":[{"entity","client":Client view\|null}]}`: the address and host entities of the alert or incident with their UniFi client |
| GET | `/api/contain/asset/{id}` | a network asset id, or a MAC | `{"enabled","asset_id","mac","client":Client\|null,"label","matched_by":"mac"\|"ip"\|null,"protected","reason","open":Containment\|null,"containments":[Containment],"error"?}`: the asset joined to its UniFi client on MAC (on its address when the inventory has no MAC) |

`Containment` is `{"id","mac","ip","label","action":"block"|"quarantine"|"blackhole","state":"pending"|"active"|"released"|"expired"|"rejected"|"failed"|"lapsed","minutes","reason","alert_id","incident_id","source":"ui"|"playbook","run_id","requested_by","approved_by","created","started","expires","ended","ended_by","end_reason","last_error","quarantine_ip","seconds_left","target","domain","addresses","wide","peers"}`. A lift that fails keeps the containment `active` with `last_error`, and the timer (every 30 seconds) tries again.

`Client` is `{"mac","ip","hostname","name","oui","network","network_id","wired","uplink":{"kind":"ap"|"switch","mac","name","port","ssid"}|null,"last_seen","online","blocked","fixed_ip"}`.

Playbook actions on the `unifi` connector (`connector: unifi`, `action: block_client`): `block_client`, `unblock_client`, `quarantine_client`, `blackhole_address` and `unblackhole_address`, with or without the `unifi.` prefix. Parameters: `mac` or `ip` (`address` is the same as `ip`), `minutes`, `alert`, `incident`, `reason`, `run` (`'{{run.id}}'`, so an approved approve step of the run counts as the analyst's approval), `author` and `dry_run`; the blackhole actions take `address` (also `ip` or `target`) or `domain`, and `wide`. Block, quarantine and blackhole answer `{"state":"active"|"pending","containment"}`; unblock and unblackhole answer `{"state":"released","containment"}`. A dry run (of the action or of the playbook) changes nothing. The shipped playbook `new-device-beaconing` shows the flow; `brute-force-triage` blackholes an outside source and blocks an internal one (the condition function `internal_ip(addr)` tells them apart).

### Blackholing outside addresses

An outside address, network (CIDR) or domain is blackholed at the gateway: `POST /api/contain` with `"action":"blackhole"`, `"target"` and an alert or incident, under the same approval, expiry, audit (`contain.blackhole`, `contain.blackhole_setup` when the list or its policies are made) and timeline rules. It uses the UniFi Integration API (`/proxy/network/integration/v1/`, Network 9.x and later with the zone-based firewall), so it needs `unifi.api_key_file`; with a username login it answers 400. One secops-managed traffic matching list per IP family (`airgap-secops-blackhole-ipv4`, `-ipv6`, always holding the documentation address `192.0.2.1` or `2001:db8::1` because UniFi refuses an empty list) and a fixed set of BLOCK policies that reference it: every internal zone to External, and External to every internal zone and to the Gateway, each named `airgap-secops-blackhole <family> <from> to <to>` and moved first in its zone pair. They are made on first use or adopted by name, and no other policy is changed. A block or release only changes the list's members, so the number of policies does not grow with the blackholes. A domain is resolved when the request is made; its addresses are blackholed and the domain is recorded. UniFi Network 11.1 exposes no content-filter or DNS-shield blocklist, so domains are not blocked by name.

Never blackholed, refused with 409 and the reason: private (RFC 1918), CGNAT, loopback, link-local, multicast, unique local and other reserved ranges (internal clients have `block`); `unifi.resolvers` and the nameservers in `/etc/resolv.conf`; `unifi.ntp_servers`; this server's upstreams (intel feed hosts, the intel proxy, the Graylog host, playbook connector hosts); Cloudflare's published ranges unless `unifi.allow_cloudflare = true`; `unifi.never_blackhole`, `unifi.protected_ips`, `unifi.self_ips`; and the gateway's WAN addresses and next hops. Names are resolved and reused for 10 minutes. A network wider than /24 (IPv4) or /48 (IPv6) needs `"wide":true`; without it the answer is 409.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/contain/blackhole/check?target=&wide=` | an address, CIDR or domain | `{"target","domain","addresses":[...],"wide","wide_required","allowed","reason","peers":{"hosts","connections","sample":[ip]}\|null,"peers_error","open":Containment\|null}`: what the confirm dialog shows, with how many internal hosts talked to the addresses in the last 24 hours (connection and flow records, either direction). `reason` leaves the wide flag out; `wide_required` says it is needed |
| POST | `/api/contain` | `{"action":"blackhole","target","wide"?,"minutes"?,"alert_id"?,"incident_id"?,"reason"?,"dry_run"?}` | as for a block; the Containment has `mac` empty and `target`, `domain`, `addresses`, `wide` and `peers` set |

`/api/contain/status` also carries `"blackhole":{"enabled","unsupported","cloudflare_allowed","never","resolvers","ntp_servers","wide_v4","wide_v6"}`. Release now, approval, expiry and listings work on blackholes as on blocks; a Containment's `action` is then `"blackhole"`.

## Crown-jewel sources

The sources an attacker on the estate would go for (docs/CROWN.md): the vault broker and its store, the forge, vCenter and ESXi, Home Assistant, Cloudflare and the Linux hosts. Any signed-in role may read it.

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/crown/sources` | | `{"sources":[CrownSource],"connectors":[{"name":"vcenter"\|"cloudflare","target","enabled","last_pull","last_success","cursor","pulled","error"}],"work_hours","learning_days","sensitive_vms","crown_hosts"}` |

`CrownSource` is `{"id","label","why","state":"ok"\|"silent"\|"waiting"\|"ignored","expected_seconds","last_seen","age_seconds","events_24h","setup","dashboard"}`. `state` is `silent` once the source has sent nothing for longer than `expected_seconds` (`crown.expected_seconds` overrides the defaults), `waiting` until its first event since the server started watching, and `ignored` for sources in `crown.ignore`. Going silent and coming back are also events (`kind=secops.source`, `action=source_silent` or `source_resumed`), and the shipped rule `crown-source-silent` raises an alert on the first. `setup` is the docs/CROWN.md heading with the source's setup and `dashboard` the id of its shipped dashboard. A connector's `target` names where it pulls from, never a credential; `last_pull` and the rest are null while it is off.

## Deception

Decoy listeners on agents and honeytokens; the design is `docs/DESIGN-DECEPTION.md`. Viewers read, admins add and remove decoys and tokens, analysts and admins may download a token's file. With `[deception] enabled = false` agents get no decoys or tokens, no touch is recorded, and the POST routes are 409.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/deception` | | `{"enabled","summary":{"listeners","listeners_enabled","tokens","touches_24h","touches_total","sources_24h","last_touch","dns_zone","url_base"},"protocols":[{"protocol","default_port"}],"token_kinds":[{"kind","file","default_path","needs":"dns_zone"\|"url_base"\|null}]}` |
| GET | `/api/deception/listeners?agent=` | | `[Listener]` with `"status"`, `"status_detail"` and `"hostname"`, by agent and port |
| POST | `/api/deception/listeners` | `{"agent_id","protocol","port"?,"bind"?,"name"?,"banner"?,"hostname"?}`; the protocol's usual port and `0.0.0.0` by default | admin: 201 with the Listener; 404 for an unknown agent, 409 when the agent already has a decoy on that address and port |
| PATCH | `/api/deception/listeners/{id}` | `{"enabled"}` | admin: the Listener |
| DELETE | `/api/deception/listeners/{id}` | | admin: 204 |
| GET | `/api/deception/tokens?agent=&kind=` | | `[Token]` with `"hostname"` of the agent it is planted on, newest first |
| POST | `/api/deception/tokens` | `{"kind","label","agent_id"?,"path"?,"format"?}`; `agent_id` plants a file kind on that agent at `path` (the kind's usual place by default); `format` is `html` (default) or `docx` for documents | admin: 201 with the Token; 400 for a DNS token without `dns_zone`, a URL token or document without `url_base`, or a path that is not absolute |
| GET | `/api/deception/tokens/{id}` | | the Token plus `"touch_history":[Touch]` (latest 100) |
| DELETE | `/api/deception/tokens/{id}` | | admin: 204; the agent takes the file back if nobody changed it |
| GET | `/api/deception/tokens/{id}/file` | | analyst: the token's content as an attachment (for DNS and URL tokens, the name or URL as text) |
| GET | `/api/deception/touches?token=&listener=&agent=&src=&limit=` | limit 200 by default, at most 1000 | `[Touch]` with `"incidents":[{"id","number","title","severity","status"}]`, the open incidents that already name the touch's source address; newest first |
| GET | `/api/deception/t/{slug}` and `/api/deception/t/{slug}/{anything}` | no session | a 1x1 GIF for every slug; a known slug records a `deception.url` touch from the client address (one per source a minute) |

`Listener` is `{"id","agent_id","name","protocol","bind","port","banner","hostname","enabled","created","created_by","touches","last_touched"}`; `protocol` is `ssh`, `http`, `telnet`, `ftp`, `smb`, `mysql`, `redis` or `tcp`. `status` is `listening`, `pending` (the agent has not fetched the policy that holds it), `error` (the agent could not bind it; `status_detail` says why), `agent offline`, `unknown agent` or `disabled`.

`Token` is `{"id","kind","label","agent_id","path","dns_name","url","format","summary","file_name","created","created_by","touches","last_touched"}`; `kind` is `aws`, `env`, `ssh_key`, `kubeconfig`, `dns`, `url` or `document`. Every secret in a token is random and fake. `dns_name` is the canary name a DNS token is, or the fake host an `env` or `kubeconfig` token names when `dns_zone` is set; `url` is the canary URL of a URL token or document.

`Touch` is `{"id","time","kind","action","token_id","listener_id","target","agent_id","host","src_ip","src_port","dst_port","community_id","user","summary","detail"}`: one `deception.*` event as recorded, with `target` the token's label or the listener's name. Each one also raises a high-severity alert from the shipped rules `deception-decoy-service-touched`, `deception-honeytoken-file-touched` or `deception-canary-name-or-url`, which groups into an incident with others naming the same source address.

## Validation

Detection validation proves that a detection fires rather than only that a rule exists. An emulation run sends one `emulate {"test_id","marker"}` command per test to a test agent; the agent runs the test's fixed argv templates (no shell string comes from the server), cleans up, and reports `{"test_id","marker","started","finished","steps","cleanup","error"?}` or `{"skipped":<reason>}` when a need is unmet. The agent refuses unless its policy has `emulate.enabled = true` (default false; set it in that agent's own override) and, when `emulate.allowed` is not empty, the test is listed there; tests that resolve DNS also need `emulate.allow_network`. A red-team import reads the red-team console's own files (`engagement.json` and `tool-runs/<id>/run.json`, uploaded or from `[validation] redteam_dir`); nothing calls the console. Viewers read; analysts start runs and imports; admins manage schedules. Runs and schedule changes are audited (`validation.*`).

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/validation/tests` | | `{"tests":[Test],"sets":[{"id","name","tests"}],"window_minutes","redteam_dir":bool}` |
| GET | `/api/validation/runs?limit=` | | `{"runs":[Run]}`, newest first; limit 50, at most 500 |
| POST | `/api/validation/runs` | `{"agent_id","tests"?:[test id],"set"?,"window_minutes"?,"name"?}` | analyst: 201 and `{"run":Run,"checks":[Check]}`; 400 when the agent's policy has detection tests off or a test is not in the library, 409 for a revoked agent |
| GET | `/api/validation/runs/{id}` | | `{"run":Run,"checks":[Check]}` |
| POST | `/api/validation/runs/{id}/evaluate` | | analyst: judges the run's open checks now (the server also does every 30 seconds) and returns the run |
| POST | `/api/validation/redteam` | `{"files":[{"name","content"}],"window_minutes"?}`; each file an `engagement.json`, a `run.json`, an array of runs, or `{"engagement","runs"}` | analyst: 201 and `{"run","checks","skipped":[reason]}`; runs that were imports of saved output, never started or still running are skipped |
| POST | `/api/validation/redteam/scan` | | analyst: imports runs not seen before from `[validation] redteam_dir`; `{"runs":[run id]}`; 400 when no folder is configured |
| GET | `/api/validation/coverage` | | `{"summary":{"techniques","validated","covered","not_covered","failing"},"techniques":[TechniqueState],"gaps":[Gap]}` |
| GET | `/api/validation/schedules` | | `{"schedules":[Schedule]}` |
| POST | `/api/validation/schedules` | `{"name","agent_id","tests"?\|"set"?,"every_hours"?,"window_minutes"?,"enabled"?}`; every 24 hours and off by default | admin: 201 and the Schedule |
| PATCH | `/api/validation/schedules/{id}` | any of the POST fields | admin: the Schedule; enabling it runs it at the next scheduler pass |
| DELETE | `/api/validation/schedules/{id}` | | admin: 204; its past runs stay |

`Test` is `{"id","name","description","platform","techniques":[{"id","tactic","name"}],"requires":{"programs","paths","canary","network"},"steps":[{"line",...}],"cleanup","expected_events","expected_rules","optional_rules","known_extras","notes"}`. `{run}` in a step is the run marker and `{canary}` the first canary path of the agent's policy.

`Run` is `{"id","kind":"emulation"|"redteam","name","agent_id","host","author","schedule_id","window_secs","created","state":"running"|"done","counts":{<state>:n}}`.

`Check` is `{"id","run_id","seq","kind","test_id","label","techniques","expected_rules","optional_rules","hosts","ips","marker","command_id","started","finished","state","seen":[AlertRef],"missing":[rule id],"extras":[AlertRef],"events":[{"event","seen"}],"detail","evaluated","source"}` with `AlertRef` `{"alert_id","rule_id","title","time"}`. States: `queued`, `running`, `waiting` (ran, the alert window is open), `detected`, `partial` (some expected rules fired), `missed`, `no_rule` (the test expects no rule and none fired), `failed`, `skipped`, `unmapped` (a red-team step with no technique). An emulation check counts alerts on the agent's host from 3 seconds before the test started to 3 seconds after it finished: expected and optional rules are `seen`, the others `extras`. A red-team check counts alerts naming one of its techniques (or a sub-technique) on a target or the execution node, from 60 seconds before the step to the window after it; its techniques come from the run record, else from findings citing its evidence, else from the tool (`source.technique_source`). `events` counts stored events like each expected one on the host in the test's time.

`TechniqueState` is `{"id","name","tactic","rules","state":"validated"|"covered"|"not_covered","validated":{"at","run_id","check_id","kind","label","rules"}|null,"last":{"state","at","run_id"}|null,"failing","tests"}`; a technique is validated when a detected or partly detected check saw a rule naming it, and `failing` when its latest check after that did not. `Gap` is `{"technique","name","tactic","reason":"regressed"|"no_rule"|"not_validated","detail","rules","tests"}`, worst first.

`Schedule` is `{"id","name","agent_id","tests","every_hours","window_secs","enabled","author","created","last_run","next_run"}`. When an emulation check misses an expected rule that the previous judged check of the same test on the same agent saw, the server records an event `kind=validation action=regression source=airgap-secops` on the agent's host (`validation.rule_id`, `validation.test_id`, `validation.run_id`, `validation.check_id`, `validation.last_fired`) and the shipped rule `validation-regression` raises a high alert from it.

## Noise

Ingest filters, alert suppression and throttling, known-good lists and edge filters (`[noise]` in config.toml; secops-filter). Viewers read; analysts dry-run and manage suppressions; admins manage ingest filters, throttles, known-good lists and edge filters. Every change is audited as `noise.*` and listed by `/api/noise/changes`.

Security-relevant events never reach a filter: alerts, audit, deception and canary events, agent and sensor health (`edr.agent`, `ndr.sensor`), detections (`edr.detection`, `ndr.notice`, `suricata.alert`), response results, the server's own events, and anything tagged `ioc:` or carrying `threat.indicator.value`. A filter whose match names them (by kind, source or tag) is refused with 400 unless its action is `pass`; an edge filter that skips such kinds is refused too.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/noise/filters` | | `{"enabled","held","overflow","filters":[Filter plus "active","hits_24h":Hits,"hits_7d":Hits]}`; `held` is aggregates waiting for their window to end |
| POST | `/api/noise/filters` | `{"name","reason","match":Match,"action":Action,"expires"?,"position"?,"enabled"?,"id"?}` | admin: 201 and the Filter; 400 for a bad or refused match, 409 when the id exists |
| PUT | `/api/noise/filters/{id}` | as POST | admin: the Filter; owner, creation time and `shipped` are kept |
| PATCH | `/api/noise/filters/{id}` | `{"enabled"}` | admin: the Filter |
| DELETE | `/api/noise/filters/{id}` | | admin: 204 |
| GET | `/api/noise/filters/{id}/hits?hours=` | default 48 | `{"id","hours":[{"hour","matched","dropped","aggregated"}]}` |
| POST | `/api/noise/filters/dry-run` | a filter as for POST plus `"hours"` (default 24, at most 744) | analyst: `{"from","to","scanned","truncated","matched","protected","dropped","kept","aggregated_into","thinned","bytes_matched","bytes_saved","by_host":[{"value","count"}],"by_kind":[...],"samples":[Event]}` over the stored events, nothing changed |
| POST | `/api/noise/flush` | | admin: `{"released"}`: held aggregates are stored now |
| GET | `/api/noise/suppressions` | | `{"enabled","suppressions":[Suppression plus "active","suppressed_24h","suppressed_7d"]}` |
| POST | `/api/noise/suppressions` | `{"name","rule"?,"tag"?,"conditions":[Condition],"reason","expires"?}`: a rule id (`ndr-*` for a prefix) or an ATT&CK technique or tactic, and at least one condition | analyst: 201 and the Suppression |
| PUT | `/api/noise/suppressions/{id}` | as POST | analyst: the Suppression |
| PATCH | `/api/noise/suppressions/{id}` | `{"enabled"}` | analyst: the Suppression |
| DELETE | `/api/noise/suppressions/{id}` | | analyst: 204 |
| POST | `/api/noise/suppressions/dry-run` | a suppression plus `"hours"` (default 168) | analyst: `{"from","to","scanned","in_scope","matched","incidents","samples":[Alert]}` over the alert queue |
| GET | `/api/noise/suppressed?rule=&suppression=&hours=&limit=` | default 168 hours, 100 alerts | `[Alert plus "suppressed":true,"status":"suppressed","suppression_id"]`, newest first |
| GET | `/api/noise/throttles` | | `{"default_seconds","throttles":[{"rule_id","window_secs","reason","author","created"}],"windows":[{"rule_id","entities","alert_id","incident_id","first","last","count","window_end"}]}` |
| PUT | `/api/noise/throttles/{rule}` | `{"window_secs","reason"}`; 60 s to 7 days; `*` for every rule | admin: the throttle |
| DELETE | `/api/noise/throttles/{rule}` | | admin: 204 |
| GET | `/api/noise/known-good?kind=` | | `{"kinds","entries":[{"id","kind","value","note","author","created","expires"}],"ndr_known_good":["cidr"]}` |
| POST | `/api/noise/known-good` | `{"kind":"host"\|"ip"\|"domain"\|"process"\|"user"\|"service","value","note"?,"expires"?}` | admin: 201 and the entry; the same kind and value again updates it |
| DELETE | `/api/noise/known-good/{id}` | | admin: 204 |
| GET | `/api/noise/insight?window=24h\|7d&limit=` | | `{"window","from","to","totals":{"events","bytes","alerts","suppressed","throttled","filtered_dropped","filtered_aggregated"},"rules":[{"rule_id","alerts","share","suppressed","throttled","top_entity","top_entity_alerts","suppression"}],"sources":[Volume],"hosts":[Volume],"kinds":[Volume],"suggestions":[{"rule_id","entity","false_positives","incidents","last","suppression"}]}` |
| GET | `/api/noise/edge` | | `{"filter":EdgeFilter,"policy_version","updated","author","capture_filter_mode","sensor_toml","agents":[{"id","hostname","online","policy_version","current","filtered","counters":{kind:n},"error"}],"sensors":[{"host","time","packets","events","kinds"}]}` |
| PUT | `/api/noise/edge` | EdgeFilter | admin: `{"filter","policy_version","sensor_toml"}`; written into the default fleet policy, which agents fetch from `/api/agent/policy` |
| POST | `/api/noise/edge/check` | `{"capture_filter"}` | `{"ok"}` or `{"ok":false,"error","at"}` with the byte offset of the problem |
| GET | `/api/noise/changes?limit=` | | `[{"id","time","user","action","target","detail"}]` of `noise.*` audit entries, newest first |
| GET | `/api/noise/baseline` | | `{"enabled","mode","public_mode","settings":BaselineConfig,"intel":{"active","indicators"},"geo":{"active"},"counts":{status:n},"last_run","last_report","rules":[RuleEligibility plus "groups"],"candidates":[Group],"active":[Group],"revoked":[Group]}`; candidates are the proposed and refused groups, then the 100 most advanced learning ones; every group adds `"mode","suppressed_24h","suppressed_7d"` |
| POST | `/api/noise/baseline/run` | | admin: `{"activated","proposed","refused","expired","renewed","revoked_ids"}`: a learning run now |
| POST | `/api/noise/baseline/{id}/approve` | | admin: the Group, now active; 400 when it is not proposed, when the guard (run again) refuses it, or when a cap is reached |
| POST | `/api/noise/baseline/{id}/revoke` | `{"reason"?}` | analyst: `{"group","reason","suppressed":{"count","first","last","samples"}}`; an active entry's suppression goes, a proposal is declined; either is not learned again until forgotten |
| DELETE | `/api/noise/baseline/{id}` | | admin: 204; forgets a group that is not active, so it may be learned again |
| PUT | `/api/noise/baseline/rules/{rule}` | `{"eligible":true\|false\|null}` | admin: RuleEligibility; true opts a rule in (its high and critical alerts count too), false out, null back to the default; 400 for a rule that is never baselined |

`Match` is `{"query"?,"conditions"?:[Condition]}`: `query` is a search without pipes (`kind=ndr.arp host=sensor*`); every part must hold. `Condition` is `{"field","op","value"?,"values"?}` with `op` one of `eq`, `ne`, `contains`, `startswith`, `endswith` (text ops ignore case), `regex`, `cidr` and `in` (take `values` or a comma list), `in_list` (the value names a known-good list) and `exists`. In suppressions the fields `host`, `ip`, `user`, `process`, `domain` and `hash` test the alert's entities (any entity of the kind), `entities` the whole set as one text (`kind:value` sorted and joined by commas, so `eq` scopes to exactly that set), `rule_id`, `title`, `severity`, `summary` and `risk` its own fields, `server_name` the server a beacon alert (`ndr.beacon`) goes to, and any other field its triggering events. Triggering events are read from the batch being detected on when the store has not committed them yet, so a condition on an event field (`destination.port`, `src_ip`) holds on the live path as in a dry run. `server_name` holds only a name DNS confirmed, never one a client merely claims, so `ip eq <source>` with `server_name eq <service>` covers a service whose addresses change. Alerts raised before a server had this field do not carry it, and a dry run does not match them.

`Action` is `{"type":"drop"}`, `{"type":"pass"}` (keep and skip later filters), `{"type":"keep_fields","fields"}`, `{"type":"strip_fields","fields"}` (`prefix.*` allowed), `{"type":"sample","every"}` (keeps the first and every Nth, marked `noise.sample`) or `{"type":"aggregate","by","window_secs"}`: the first event of each key is held for the window (10 s to 1 day) and then stored once with `noise.count`, `noise.first`, `noise.last`, `noise.rule` and the tag `noise:aggregated`; detection sees it when it is stored. Filters run in `position` order, the first active match deciding. `Filter` adds `"id","owner","created","enabled","position","shipped"`; `Hits` is `{"matched","dropped","aggregated"}`. The shipped `systemd-user-sockets` filter (on) aggregates systemd user-manager socket announcements per host and message for 15 minutes; `sensor-arp` and `broadcast-flows` come disabled.

A suppressed alert is kept in its own table and as an event (`kind=alert suppressed=true suppression_id=...`); it adds no risk, is not in `/api/alerts`, is not grouped into an incident and triggers no playbook. A throttled repeat (same rule and entities while the first alert's incident is open and inside the window) counts on that alert's window and is kept as an event with `suppressed=true throttled=true throttled_into=<alert id> throttle.count=<n>`. Events that hit a known-good list get a `known-good:<kind>` tag before detection (`ndr-ssh-nonstandard-port` skips `known-good:service`); `ip` entries are added to the network analytics' `known_good`.

`EdgeFilter` is `{"skip_kinds","ignore_hosts","ignore_nets","ignore_ports","capture_filter"}`. Agents apply it before queueing events and count what they skip in their heartbeat's collector counters as `filter:<kind>`. The sensor reads the same section as `[sensor.filter]` in its config.toml, applies `capture_filter` (host, net, port, portrange, src/dst, ip, ip6, arp, tcp, udp, icmp, ether, broadcast, multicast, vlan, greater, less, and, or, not, parentheses) to each packet in its own loop, as no kernel BPF compiler is linked, and reports its counts every five minutes as an `ndr.sensor` event with `action=filter_stats`.

`Volume` is `{"value","events","bytes","share","bytes_share","protected","filter"}` (hosts add `"alerts","alert_share"`): counted at ingest after the filters, bytes estimated; `filter` is a prefilled filter to dry-run, null for security-relevant values.

### Learned baseline

The baseline makes tightly scoped suppressions on its own for alert noise that recurs steadily, and screens every one against known bad actors before it is made and every minute while it is in force (`[noise.baseline]` in config.toml; secops-filter `baseline`).

Learning. Alerts of eligible rules are grouped by rule plus their exact entity set; network rules (`ndr.*`, `ndr-*`) add the destination port and transport of the triggering event, other rules their summary with numbers generalized (an anchored regex). Each group counts its alerts per hour, held back or not. A group becomes a candidate when it was seen in at least `min_hours` (24) distinct hours on at least `min_days` (2) distinct UTC days within `lookback_days` (14), never at high or critical severity unless an admin opted the rule in, and none of its incidents was escalated (active, contained or closed as a true positive). Eligible by default are the behavioral and anomaly rules `ndr.beacon`, `ndr.new-destination`, `ndr.rare-ja4`, `ndr.cert-self-signed`, `ndr.cert-expired`, `ndr.cert-mismatch`, `ndr.dns-nxdomain`, `ndr-ssh-nonstandard-port`, `ndr-dns-new-domain-entropy`, `new-listening-service` and `ueba.*` (`eligible_rules`); an admin opts other rules in or out per rule. Never eligible, whatever an admin says: threat-intel matches (`intel.*`, `ioc-*`, `dns-ioc-domain`, `ndr-tls-intel-match`), deception (`deception*`, `edr-canary-touched`), integrity and tamper (`integrity*`, `audit-log-cleared`, `win-security-log-cleared`, `win-sysmon-defender-tampering`, `win-agent-stopped`, `edr-agent-offline`), containment (`contain*`, `edr-isolation-applied`, agent isolation), patching (`patching-*`, `edr-kev-vulnerable-package`), the crown-jewel sources (`crown*`, `linux-crown-*`, `forge-*`, `vault-*`, `esxi-*`, `vcenter-*`, `ha-*`, `cloudflare-*`), risk totals (`rba.*`) and the baseline's own alerts (`noise.*`).

The guard refuses a group, and records why, when any of its entities:

- matches an active threat-intel indicator of any score: an address equal to an `ip` indicator or inside a `cidr` one (network lists such as DROP ranges match the addresses inside them, Tor exit lists their addresses), a domain or host name equal to a `domain` indicator or under it;
- was named in the lookback window by an intel, retrohunt, IOC, deception, integrity or containment alert, or by any high or critical alert of another rule (risk-total `rba.threshold` alerts are left out: they come from the noise itself);
- touched a decoy or honeytoken (`dcp_touches` by source address or user), or has a containment or blackhole record that is active, pending or made in the window;
- is in an incident closed as a true positive, or open at high or critical (unless only a risk-total alert made it high);
- is a public address in a denied country (`geo.detect.deny_countries`) or a hosting or anonymizer network (`geo.detect.hosting_asns`, `hosting_orgs`).

When the indicator store holds no active indicator (feeds off) the guard still runs the other checks; its result carries the warning `intel screening is inactive`, and the Baseline view shows it. Without geolocation databases the country and network checks are skipped with a warning too. A check that cannot read its table refuses.

Entries. A candidate that passes the guard becomes an ordinary suppression with `"origin":"baseline"` and `"evidence"` (`hours`, `days`, `alerts`, `suppressed`, `incidents`, `first_seen`, `last_seen`, `guard`), id `bl-` plus 16 hex digits, scoped by the conditions `entities eq <the set>` plus `destination.port` and `network.transport` (network rules) or `summary regex` (others). It expires after `internal_expiry_days` (90) when all its addresses are internal, `public_expiry_days` (30) otherwise, and is renewed only while the pattern was seen in the last day and the guard passes; an entry not renewed expires and its group learns again. At most `max_per_rule` (50) active entries per rule and `max_per_entity` (20) per address, domain or user; a group over a cap waits for an admin. Baseline entries cannot be edited, disabled or deleted through `/api/noise/suppressions` (409); revoke them here.

Modes. `mode` (default `auto`) applies to groups whose addresses are all internal; groups with a public address or a domain follow the lower of `mode` and `public_mode` (default `propose`), so they wait for an admin's approval, which runs the guard again. `off` learns nothing, while active entries are still guarded and expire.

Revocation. Every minute each active entry is guarded; one that fails (a new indicator, a new high alert, a containment, an incident) is revoked at once: its suppression goes, `noise.baseline.revoke` is audited, and one high alert `noise.baseline-revoked` names the entry's entities, the reason and what it suppressed (since the last clean check and since it was made, with the latest summary). The alert goes through the normal alert path, so the notify policy sees it. An entry whose suppression was removed by other means is revoked the same way. A revoked group is not learned again until an admin forgets it.

`Group` is `{"id","scope":{"rule_id","entities","port"?,"proto"?,"summary"?},"status":"learning"|"proposed"|"refused"|"active"|"revoked","internal","title","sample","first_seen","last_seen","alerts","max_severity","evidence":{"hours","days","alerts","suppressed","incidents","escalated","first_seen","last_seen"},"guard":{"time","passed","reasons","warnings"}|null,"note","activated","approved_by"?,"expires","last_clean","revoked","revoked_by"?}`. `RuleEligibility` is `{"rule_id","eligible","source":"default"|"override"|"blocked","reason","opted_in"}`. Changes are audited as `noise.baseline.activate`, `.approve`, `.revoke`, `.expire`, `.forget`, `.rule` and `.run`.

## Notifications

Email alerting for active malicious activity (`[notify]` in the config, off by default). The relay, its password file and the mute limits come from the config; recipients, the trigger policy, the spam guards and quiet hours are edited here. Every write is audited, and every change to the settings or a mute also mails a tamper notice to the critical list and the default list (the lists as they were before a change), which no mute, cap or rate limit holds.

| Method | Path | Body | Returns |
|---|---|---|---|
| GET | `/api/notify/settings` | | admin: `{"enabled","delivery","base_url","smtp","mute_default_minutes","mute_max_minutes","settings","status"}`; `smtp` is `{"host","port","security","username","password":"set"\|"unset","from","ca_file"}` or null, never the password |
| PUT | `/api/notify/settings` | `Settings` | admin: the saved Settings; 400 for an address with a line break or no `@`, or guards out of range |
| POST | `/api/notify/test` | `{"to"?}` | admin: `{"id","status":"queued","delivery"}`; to one address or the default list; 409 when email is off |
| GET | `/api/notify/log?status=&limit=` | | admin: `[LogEntry]`, newest first; limit 200 |
| GET | `/api/notify/log/{id}` | | admin: `{"entry","text","html"}`, the mail as it was queued |
| GET | `/api/notify/mutes?all=` | | any user: the active `[Mute]` (the banner on every page reads this); `all=1` adds ended ones |
| POST | `/api/notify/mutes` | `{"reason","minutes"?,"scope"?,"send_to_me"?,"summary"?}` | admin: 201 and the Mute; `reason` is required, `minutes` defaults to `mute_default_minutes` and may not pass `mute_max_minutes`; `send_to_me` needs the admin's own address from `/api/notify/me` |
| PATCH | `/api/notify/mutes/{id}` | `{"reason"?,"minutes"?,"scope"?}` | admin: the Mute; `minutes` counts from now |
| DELETE | `/api/notify/mutes/{id}` | | admin: the ended Mute ("end now"); the row stays for the record |
| GET | `/api/notify/me` | | the caller's `{"username","email","enabled","min_severity"}` |
| PUT | `/api/notify/me` | `{"email","enabled","min_severity"?}` | the saved preference ("email me" at this severity and above); an empty `email` removes it (204) |

`Settings` is `{"recipients","critical_recipients","policy","guards","quiet_hours"}`. `policy` is `{"incident_min_severity","incident_risk_threshold","alert_min_severity","deception","deception_rules","deception_tags","ransomware","ransomware_rules","intel","intel_rules","intel_min_score","endpoint","endpoint_rules","containment","rule_overrides":{"<rule id>":"email"|"none"}}`; rule lists take `*` globs, and a rule's own `notify: email` or `notify: none` key does the same as an override. `guards` is `{"window_seconds","critical_window_seconds","update_minutes","hourly_cap","per_recipient_hourly","rule_cooldown_minutes","entity_cooldown_minutes","storm_threshold","storm_window_minutes","storm_interval_minutes","storm_end_below","dedupe_minutes","summary_top_groups","text_cap"}`. `quiet_hours` is `{"enabled","start","end","utc_offset_minutes"}`; critical mail ignores it.

`LogEntry` is `{"id","created","kind","subject","recipients","status","attempts","error","sent","incident_id","items","mute_id","note"}`; `kind` is `incident`, `update`, `summary`, `storm`, `storm_over`, `digest`, `mute_summary`, `tamper`, `test` or `playbook`, and `status` is `queued`, `sent`, `failed`, `muted`, `rate_limited` or `dropped`. A held mail has status `muted` and the note `muted (<reason>, by <user>)`.

`Mute` is `{"id","created","created_by","reason","scope","scope_text","expires","ended","ended_by","send_to","summary","held","active"}`. `scope` is `{"hosts","rules","tags","entities"}` with `*` globs (entities as `kind:value`); fields combine with AND, values within one field with OR, and an empty scope mutes everything. When a mute ends, one summary of what it held goes to the recipients unless `summary` was false.

A playbook step `{"kind":"email","to"?,"subject","body"}` queues a mail through the same outbox; `to` may name only configured recipients or users' "email me" addresses, and the subject and body are templates like other steps'.

## Updates

Automated patching (`crates/secops-update`, `crates/secops-server/src/updates`, `deploy/update/README.md`). The server never patches as root: the helper `airgap-update` on each appliance checks in, learns the target its ring is released to, and reports every step. Reads need a viewer; every change needs an admin, is written to the audit log, and raises alerts with `rule_id` starting `patching-` when something fails or is held.

| Method | Path | Body or query | Returns |
|---|---|---|---|
| GET | `/api/updates/health` | no session | `{"status","version","db","store"}`, 503 when the database or the store is unreadable; the helper's post-flight on the server reads it |
| GET | `/api/updates/summary` | | `{"boxes","os_updates_available","os_security_updates","vulnerable_packages","boxes_failing","reboot_required","held_news","active_rollouts","bundles","latest_bundle","key_pinned","fetch_enabled"}`; `os_security_updates` counts installed advisories the probed snapshot fixes |
| GET | `/api/updates/boxes` | | `{"boxes":[Box],"agents":[{"id","hostname","os","version","online","last_result","last_result_at"}],"canary"}` |
| POST | `/api/updates/boxes/{name}/patch-now` | `{"confirm":"<the box's name>"}` | admin: `{"box","target"}`; the box applies the newest OS rollout's target and reboots at its next check-in, outside its window and ahead of its ring; 400 unless `confirm` repeats the name, 409 with no OS rollout |
| GET | `/api/updates/rollouts` | | `{"rollouts":[Rollout]}`, newest first |
| POST | `/api/updates/rollouts` | `{"kind":"os","target":"YYYY-MM-DD","rollback"}` or `{"kind":"app","bundle":"<sha256>","rollback"}` | admin: 201 `{"rollout":Rollout}`; 409 when a rollout of that kind is running, or the target is older than what is installed and `rollback` is not set |
| GET | `/api/updates/rollouts/{id}` | | `{"rollout":Rollout,"reports":[Report]}` |
| POST | `/api/updates/rollouts/{id}/approve` | `{"ring"}` | admin: releases a ring waiting for approval |
| POST | `/api/updates/rollouts/{id}/cancel` | | admin: stops the rollout; boxes already on its target stay there |
| POST | `/api/updates/rollouts/{id}/retry` | | admin: resumes a halted rollout from the ring that failed |
| GET | `/api/updates/settings` | | `{"modes":{"canary","sensors","graylog","agents","server"},"soak_os_hours","soak_app_hours","canary"}`; modes are `automatic`, `approve` or `paused`; defaults automatic for the canary, sensors and agents, approve for Graylog and the server, 24 hours OS soak, 2 hours application soak, the first sensor by name as canary |
| PUT | `/api/updates/settings` | the same | admin: the saved settings |
| GET | `/api/updates/bundles` | | `{"bundles":[{"sha256","version","received","source","size","manifest"}],"key_id"}` |
| POST | `/api/updates/bundles` | multipart `file` (`.agb`, up to `updates.max_bundle_mb`) | admin: 201 `{"bundle"}`; 400 when the signature does not verify with the pinned key or any file's sha256 differs |
| POST | `/api/updates/bundles/fetch` | | admin: fetches `<updates.fetch_url>/latest.agb` now; 409 while `fetch_url` is unset (the default) |
| GET | `/api/updates/vulns` | | `{"vulns":[{"box","package","installed","fixed","cves","severity","advisory","kev","kev_due","fixed_by_snapshot"}]}` from the Arch security tracker data already loaded; `fixed_by_snapshot` is the probed snapshot date when it fixes the advisory |
| GET | `/api/updates/news` | | `{"news":[{"title","link","published","acknowledged","boxes"}]}`: Arch news items asking for manual intervention that hold boxes' OS updates |
| POST | `/api/updates/news/ack` | `{"link","title"}` | admin: held boxes go on at their next check-in |
| GET | `/api/updates/history?box=&rollout=&limit=` | limit 200 by default, at most 2000 | `{"history":[Report]}`, newest first |
| POST | `/api/updates/appliance/checkin` | `Checkin`; `Authorization: Bearer <appliance token>` | `{"os_target","os_rollout","app_target":{"version","bundle","rollout","rollback"},"run_now","acknowledged"}` |
| POST | `/api/updates/appliance/report` | `{"name","kind","rollout","target","step","outcome","detail","checks"}`; appliance token | `{"ok":true}` |
| GET | `/api/updates/appliance/bundle/{sha}/manifest` | appliance token | `{"manifest","signature"}`, both base64, exactly as signed |
| GET | `/api/updates/appliance/bundle/{sha}/file/{kind}` | appliance token; `kind` is `sensor` | the file's bytes |

`Box` is `{"name","role","ring","os_snapshot","versions","window","next_window","reboot_required","probe_snapshot","pending","pending_count","held","last_checkin","last_checkin_at","stale","patch_now","last_result","last_outcome","last_result_at"}`. `Rollout` is `{"id","kind","target","bundle","rollback","status","rings":[{"ring","status","members","started","deployed","approved_by","note"}],"created","created_by","reason"}`; ring status is `pending`, `awaiting_approval`, `paused`, `deploying`, `soaking`, `done`, `failed` or `skipped`. `Report` is `{"id","time","box","kind","rollout","target","step","outcome","detail","checks"}`; `outcome` is `ok`, `failed`, `held`, `reboot_pending`, `rolled_back`, `rollback_failed` or `skipped`.

Agents take updates over their own credentials: the heartbeat answer carries `"update":{"version","bundle","rollout","rollback"}` when the agents' ring is released to a release they are not on; they then call `GET /api/agent/update/{sha}/manifest`, `GET /api/agent/update/{sha}/file` (their platform's binary) and, when the trial ends, `POST /api/agent/update/report` with `{"version","previous","result":"confirmed|reverted|failed","reason","rollout"}`.
