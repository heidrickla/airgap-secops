# Airgap SecOps console tour

The [first event](#sources) comes from a standalone Ubuntu installation. The other views show sample data. Use the [setup guide](SETUP.md) to send your own event or [run the demo locally](development.md#the-mock-server).

| Task | Console pages |
| --- | --- |
| Get started | [Overview](#overview) · [Sign-in](#sign-in) · [Sources](#sources) · [Search](#search) · [Dashboards](#dashboards) |
| Investigate | [Alerts](#alerts) · [Incidents](#incidents) · [Entities](#entities) · [Playbooks](#playbooks) |
| Follow activity | [Endpoints](#endpoints) · [Hunt](#hunt) · [Network](#network) · [Containment](#containment) |
| Review coverage | [Detections](#detections) · [Validation](#validation) · [Intel](#intel) · [Deception](#deception) |
| Operate the server | [Noise](#noise) · [Notifications](#notifications) · [Updates](#updates) · [Admin](#admin) |

## Overview

![Open incidents, ingest rate, events by source, risky entities, recent alerts](shots/overview.png)

## Sign-in

![Sign-in page](shots/login.png)

## Sources

On a standalone server, the Sources page helps you send and find your first message. To reproduce this view, follow [the setup guide](SETUP.md), send the test event and return to Sources.

![The Sources page showing one event from the local test command](shots/setup-sources.png)

With Graylog configured, the same page shows the pull status alongside listeners and retention.

![Listeners, Graylog pull, sources and retention](shots/sources.png)

## Search

![A stats query as a table](shots/search.png)

<details>
<summary>Matching events with the field sidebar</summary>

![Matching events with the field sidebar](shots/search-events.png)

</details>

<details>
<summary>A timechart</summary>

![A timechart](shots/search-timechart.png)

</details>

<details>
<summary>A syntax error underlined at its position</summary>

![A syntax error underlined at its position](shots/search-error.png)

</details>

## Dashboards

![SSH login failures, most frequent source addresses and event types](shots/dashboards.png)

<details>
<summary>Latest events across hosts</summary>

![Sample dashboard of events from several hosts](shots/dashboard-estate.png)

</details>

## Alerts

![Alert queue](shots/alerts.png)

<details>
<summary>One alert with its events and entities</summary>

![One alert with its events and entities](shots/alert-detail.png)

</details>

## Incidents

![Open incidents with SLA](shots/incidents.png)

<details>
<summary>Closed incidents</summary>

![Closed incidents](shots/incidents-closed.png)

</details>

<details>
<summary>Incident with story graph, timeline and actions</summary>

![Incident with story graph, timeline and actions](shots/incident-detail.png)

</details>

## Entities

![Risk leaderboard](shots/entities.png)

<details>
<summary>An outside address</summary>

![An outside address](shots/entity-detail.png)

</details>

<details>
<summary>A host</summary>

![A host](shots/entity-host.png)

</details>

## Playbooks

![Playbooks and runs](shots/playbooks.png)

<details>
<summary>Visual builder</summary>

![Visual builder](shots/playbook-builder.png)

</details>

<details>
<summary>New playbook</summary>

![New playbook](shots/playbook-new.png)

</details>

## Endpoints

![Agent fleet](shots/endpoints.png)

![Add a computer](shots/add-computer.png)

<details>
<summary>A Linux agent</summary>

![A Linux agent](shots/endpoint-detail.png)

</details>

<details>
<summary>An offline agent</summary>

![An offline agent](shots/endpoint-offline.png)

</details>

<details>
<summary>A Windows agent</summary>

![A Windows agent](shots/endpoint-windows.png)

</details>

<details>
<summary>Process tree (storyline)</summary>

![Process tree (storyline)](shots/endpoint-tree.png)

</details>

## Hunt

![Hunt editor](shots/hunt.png)

<details>
<summary>Editor opened from a saved hunt</summary>

![Editor opened from a saved hunt](shots/hunt-prefilled.png)

</details>

<details>
<summary>Results of a run, merged by host</summary>

![Results of a run, merged by host](shots/hunt-run.png)

</details>

<details>
<summary>Saved hunts and the built-in pack</summary>

![Saved hunts and the built-in pack](shots/hunt-saved.png)

</details>

<details>
<summary>Scheduled hunts</summary>

![Scheduled hunts](shots/hunt-schedules.png)

</details>

<details>
<summary>Diff history of scheduled hunts</summary>

![Diff history of scheduled hunts](shots/hunt-history.png)

</details>

<details>
<summary>Agent tags</summary>

![Agent tags](shots/hunt-tags.png)

</details>

## Network

![Traffic map](shots/network-map.png)

<details>
<summary>Traffic summary</summary>

![Traffic summary](shots/network.png)

</details>

<details>
<summary>Assets</summary>

![Assets](shots/network-assets.png)

</details>

<details>
<summary>One asset</summary>

![One asset](shots/network-asset.png)

</details>

<details>
<summary>Beacons</summary>

![Beacons](shots/network-beacons.png)

</details>

<details>
<summary>Findings</summary>

![Findings](shots/network-findings.png)

</details>

<details>
<summary>One flow end to end</summary>

![One flow end to end](shots/network-flow.png)

</details>

<details>
<summary>Pcap upload</summary>

![Pcap upload](shots/network-upload.png)

</details>

## Containment

![UniFi blocks, quarantines and blackholes](shots/containment.png)

## Detections

![Rule list](shots/detections.png)

<details>
<summary>Rules for one ATT&amp;CK technique</summary>

![Rules for one ATT&CK technique](shots/detections-technique.png)

</details>

<details>
<summary>Rule editor with a test</summary>

![Rule editor with a test](shots/detection-editor.png)

</details>

<details>
<summary>New rule</summary>

![New rule](shots/detection-new.png)

</details>

<details>
<summary>ATT&amp;CK coverage matrix</summary>

![ATT&CK coverage matrix](shots/detections-attack.png)

</details>

<details>
<summary>Sigma library</summary>

![Sigma library](shots/detections-sigma.png)

</details>

<details>
<summary>One Sigma rule with its source and tuning</summary>

![One Sigma rule with its source and tuning](shots/detections-sigma-rule.png)

</details>

<details>
<summary>Sigma import report</summary>

![Sigma import report](shots/detections-sigma-import.png)

</details>

## Validation

![Runs](shots/validation.png)

<details>
<summary>An emulation run and its checks</summary>

![An emulation run and its checks](shots/validation-run.png)

</details>

<details>
<summary>A red-team import</summary>

![A red-team import](shots/validation-redteam-run.png)

</details>

<details>
<summary>Detection gaps</summary>

![Detection gaps](shots/validation-gaps.png)

</details>

<details>
<summary>Schedules</summary>

![Schedules](shots/validation-schedules.png)

</details>

<details>
<summary>Test library</summary>

![Test library](shots/validation-tests.png)

</details>

## Intel

![Indicators](shots/intel.png)

<details>
<summary>One indicator with sightings</summary>

![One indicator with sightings](shots/intel-indicator-detail.png)

</details>

<details>
<summary>Feed subscriptions</summary>

![Feed subscriptions](shots/intel-feeds.png)

</details>

<details>
<summary>Actors and malware</summary>

![Actors and malware](shots/intel-actors.png)

</details>

<details>
<summary>Actor profile</summary>

![Actor profile](shots/intel-actor-profile.png)

</details>

<details>
<summary>Malware profile</summary>

![Malware profile](shots/intel-malware-profile.png)

</details>

<details>
<summary>ATT&amp;CK view</summary>

![ATT&CK view](shots/intel-attack.png)

</details>

<details>
<summary>Knowledge graph</summary>

![Knowledge graph](shots/intel-graph.png)

</details>

<details>
<summary>Path between two graph nodes</summary>

![Path between two graph nodes](shots/intel-graph-path.png)

</details>

<details>
<summary>YARA and pattern hunts</summary>

![YARA and pattern hunts](shots/intel-hunts.png)

</details>

<details>
<summary>Reports</summary>

![Reports](shots/intel-reports.png)

</details>

<details>
<summary>One report</summary>

![One report](shots/intel-report.png)

</details>

<details>
<summary>Report editor</summary>

![Report editor](shots/intel-report-edit.png)

</details>

<details>
<summary>Warninglists</summary>

![Warninglists](shots/intel-warninglists.png)

</details>

<details>
<summary>One warninglist</summary>

![One warninglist](shots/intel-warninglist.png)

</details>

<details>
<summary>TAXII and MISP exchange</summary>

![TAXII and MISP exchange](shots/intel-exchange.png)

</details>

## Deception

![Decoys, honeytokens and touches](shots/deception.png)

<details>
<summary>One honeytoken</summary>

![One honeytoken](shots/deception-token.png)

</details>

## Noise

![Noisiest rules, sources, hosts and kinds](shots/noise.png)

<details>
<summary>Ingest filters</summary>

![Ingest filters](shots/noise-filters.png)

</details>

<details>
<summary>Suppressions and throttles</summary>

![Suppressions and throttles](shots/noise-suppressions.png)

</details>

<details>
<summary>Learned baseline: candidates, active entries with their evidence, revoked entries and per-rule eligibility</summary>

![Learned baseline](shots/noise-baseline.png)

</details>

<details>
<summary>Known-good lists</summary>

![Known-good lists](shots/noise-known-good.png)

</details>

<details>
<summary>Edge filters for agents and sensors</summary>

![Edge filters for agents and sensors](shots/noise-edge.png)

</details>

<details>
<summary>Change log</summary>

![Change log](shots/noise-changes.png)

</details>

## Notifications

![Recipients, policy, guards, mutes and delivery log](shots/notifications.png)

## Updates

![Rollouts, appliances, agents and bundles](shots/updates.png)

## Admin

![Users, connectors, integrity, geolocation and audit log](shots/admin.png)
