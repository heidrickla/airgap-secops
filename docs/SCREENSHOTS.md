# Screenshots

The first-run Sources screenshot shows a disposable Ubuntu installation with one local test event. The other views use sample data from the mock server (`tests/ui/mock-server.mjs`). Retake the sample views with `node tests/ui/shots.mjs docs/shots`.

## Sign-in

Sign-in page:

![Sign-in page](shots/login.png)

## Overview

Open incidents, ingest rate, events by source, risky entities, recent alerts:

![Open incidents, ingest rate, events by source, risky entities, recent alerts](shots/overview.png)

## Search

A stats query as a table:

![A stats query as a table](shots/search.png)

Matching events with the field sidebar:

![Matching events with the field sidebar](shots/search-events.png)

A timechart:

![A timechart](shots/search-timechart.png)

A syntax error underlined at its position:

![A syntax error underlined at its position](shots/search-error.png)

## Alerts

Alert queue:

![Alert queue](shots/alerts.png)

One alert with its events and entities:

![One alert with its events and entities](shots/alert-detail.png)

## Incidents

Open incidents with SLA:

![Open incidents with SLA](shots/incidents.png)

Closed incidents:

![Closed incidents](shots/incidents-closed.png)

Incident with story graph, timeline and actions:

![Incident with story graph, timeline and actions](shots/incident-detail.png)

## Endpoints

Agent fleet:

![Agent fleet](shots/endpoints.png)

A Linux agent:

![A Linux agent](shots/endpoint-detail.png)

An offline agent:

![An offline agent](shots/endpoint-offline.png)

A Windows agent:

![A Windows agent](shots/endpoint-windows.png)

Process tree (storyline):

![Process tree (storyline)](shots/endpoint-tree.png)

## Containment

UniFi blocks, quarantines and blackholes:

![UniFi blocks, quarantines and blackholes](shots/containment.png)

## Hunt

Hunt editor:

![Hunt editor](shots/hunt.png)

Editor opened from a saved hunt:

![Editor opened from a saved hunt](shots/hunt-prefilled.png)

Results of a run, merged by host:

![Results of a run, merged by host](shots/hunt-run.png)

Saved hunts and the built-in pack:

![Saved hunts and the built-in pack](shots/hunt-saved.png)

Scheduled hunts:

![Scheduled hunts](shots/hunt-schedules.png)

Diff history of scheduled hunts:

![Diff history of scheduled hunts](shots/hunt-history.png)

Agent tags:

![Agent tags](shots/hunt-tags.png)

## Entities

Risk leaderboard:

![Risk leaderboard](shots/entities.png)

An outside address:

![An outside address](shots/entity-detail.png)

A host:

![A host](shots/entity-host.png)

## Detections

Rule list:

![Rule list](shots/detections.png)

Rules for one ATT&CK technique:

![Rules for one ATT&CK technique](shots/detections-technique.png)

Rule editor with a test:

![Rule editor with a test](shots/detection-editor.png)

New rule:

![New rule](shots/detection-new.png)

ATT&CK coverage matrix:

![ATT&CK coverage matrix](shots/detections-attack.png)

Sigma library:

![Sigma library](shots/detections-sigma.png)

One Sigma rule with its source and tuning:

![One Sigma rule with its source and tuning](shots/detections-sigma-rule.png)

Sigma import report:

![Sigma import report](shots/detections-sigma-import.png)

## Validation

Runs:

![Runs](shots/validation.png)

An emulation run and its checks:

![An emulation run and its checks](shots/validation-run.png)

A red-team import:

![A red-team import](shots/validation-redteam-run.png)

Detection gaps:

![Detection gaps](shots/validation-gaps.png)

Schedules:

![Schedules](shots/validation-schedules.png)

Test library:

![Test library](shots/validation-tests.png)

## Playbooks

Playbooks and runs:

![Playbooks and runs](shots/playbooks.png)

Visual builder:

![Visual builder](shots/playbook-builder.png)

New playbook:

![New playbook](shots/playbook-new.png)

## Intel

Indicators:

![Indicators](shots/intel.png)

One indicator with sightings:

![One indicator with sightings](shots/intel-indicator-detail.png)

Feed subscriptions:

![Feed subscriptions](shots/intel-feeds.png)

Actors and malware:

![Actors and malware](shots/intel-actors.png)

Actor profile:

![Actor profile](shots/intel-actor-profile.png)

Malware profile:

![Malware profile](shots/intel-malware-profile.png)

ATT&CK view:

![ATT&CK view](shots/intel-attack.png)

Knowledge graph:

![Knowledge graph](shots/intel-graph.png)

Path between two graph nodes:

![Path between two graph nodes](shots/intel-graph-path.png)

YARA and pattern hunts:

![YARA and pattern hunts](shots/intel-hunts.png)

Reports:

![Reports](shots/intel-reports.png)

One report:

![One report](shots/intel-report.png)

Report editor:

![Report editor](shots/intel-report-edit.png)

Warninglists:

![Warninglists](shots/intel-warninglists.png)

One warninglist:

![One warninglist](shots/intel-warninglist.png)

TAXII and MISP exchange:

![TAXII and MISP exchange](shots/intel-exchange.png)

## Network

Traffic summary:

![Traffic summary](shots/network.png)

Traffic map:

![Traffic map](shots/network-map.png)

Assets:

![Assets](shots/network-assets.png)

One asset:

![One asset](shots/network-asset.png)

Beacons:

![Beacons](shots/network-beacons.png)

Findings:

![Findings](shots/network-findings.png)

One flow end to end:

![One flow end to end](shots/network-flow.png)

Pcap upload:

![Pcap upload](shots/network-upload.png)

## Deception

Decoys, honeytokens and touches:

![Decoys, honeytokens and touches](shots/deception.png)

One honeytoken:

![One honeytoken](shots/deception-token.png)

## Dashboards

Dashboards:

![Dashboards](shots/dashboards.png)

A dashboard:

![A dashboard](shots/dashboard-estate.png)

## Sources

On a standalone server, the Sources page helps you send and find your first message. To reproduce this view, follow [the setup guide](SETUP.md), send the test event and return to Sources.

![The Sources page showing one event from the local test command](shots/setup-sources.png)

With Graylog configured, the same page shows the pull status alongside listeners and retention.

![Listeners, Graylog pull, sources and retention](shots/sources.png)

## Noise

Noisiest rules, sources, hosts and kinds:

![Noisiest rules, sources, hosts and kinds](shots/noise.png)

Ingest filters:

![Ingest filters](shots/noise-filters.png)

Suppressions and throttles:

![Suppressions and throttles](shots/noise-suppressions.png)

Learned baseline: candidates, active entries with their evidence, revoked entries and per-rule eligibility:

![Learned baseline](shots/noise-baseline.png)

Known-good lists:

![Known-good lists](shots/noise-known-good.png)

Edge filters for agents and sensors:

![Edge filters for agents and sensors](shots/noise-edge.png)

Change log:

![Change log](shots/noise-changes.png)

## Notifications

Recipients, policy, guards, mutes and delivery log:

![Recipients, policy, guards, mutes and delivery log](shots/notifications.png)

## Updates

Rollouts, appliances, agents and bundles:

![Rollouts, appliances, agents and bundles](shots/updates.png)

## Admin

Users, connectors, integrity, geolocation and audit log:

![Users, connectors, integrity, geolocation and audit log](shots/admin.png)
