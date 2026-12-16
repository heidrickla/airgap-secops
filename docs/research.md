# SOC tool category leaders and what customers love

Date: 2026-12-15. Research by web search; Gartner, Forrester and G2 pages often returned HTTP 403 to fetches, so analyst placements are mostly taken from vendor announcements and review points from search-result excerpts, all paraphrased. Where evidence is thin or a pick is judgement, the ranking line says so. Review-site opinions are self-selected and skew positive.

The EDR/XDR, NDR and threat intelligence categories were researched again in depth on 2026-12-15 for the platform's second stage, covering each category's whole leader group and its flagship features: `docs/research/edr-xdr.md`, `docs/research/ndr.md`, `docs/research/threat-intel.md`.

## 1. SIEM

Ranking basis:
- Gartner Magic Quadrant for SIEM (2025): Published 2025-10-08. Splunk, Microsoft and Google each announced a Leader placement (vendor announcements; the full Gartner list was not retrievable, Gartner pages returned 403). Sources: https://www.splunk.com/en_us/blog/security/splunk-named-leader-in-2025-gartner-siem-report, https://cloud.google.com/blog/products/identity-security/google-is-named-a-leader-in-the-2025-gartner-magic-quadrant-for-siem, https://www.microsoft.com/en-us/security/blog/?p=143016
- Forrester Wave: Security Analytics Platforms (2025): Q2 2025, 10 vendors. Microsoft, Elastic and Splunk each announced Leader status; Splunk claims top Current Offering score. Elastic was a Gartner SIEM Visionary. Sources: https://www.forrester.com/blogs/announcing-the-forrester-wave-security-analytics-platforms-2025-the-siem-vs-xdr-fight-intensifies/, https://www.splunk.com/en_us/blog/security/splunk-named-a-leader-in-the-forrester-wave-security-analytics-platforms-q2-2025
- Gartner Peer Insights (2025): Sentinel 4.6 (242 ratings), Splunk ES 4.5 (573), Google SecOps about 4.5 (182) per search snapshots. Sources: https://www.gartner.com/reviews/market/security-information-event-management/compare/product/microsoft-sentinel-vs-splunk-enterprise-security, https://www.gartner.com/reviews/market/security-information-event-management/vendor/google/product/google-security-operations

### 1.1 Splunk Enterprise Security

Customers love:
- SPL gives flexible, advanced querying, so analysts can pinpoint suspicious activity across many systems. https://www.g2.com/products/splunk-enterprise-security/reviews
- Customizable dashboards give clear visibility. https://www.g2.com/products/splunk-enterprise-security/reviews
- Strong integration with many systems; reviewers call it easy to configure even for SIEM beginners. https://www.g2.com/products/splunk-enterprise-security/reviews
- Risk-based alerting rolls intermediate findings into a per-entity risk score so analysts see fewer, richer alerts (vendor documentation and claims, not independent reviews). (vendor source) https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting

### 1.2 Microsoft Sentinel

Customers love:
- Seamless integration with Microsoft services and Defender XDR gives full visibility across the stack. https://www.g2.com/products/microsoft-sentinel
- Automated alert handling and response playbooks are the most cited benefit (counts from G2 review tallies). https://www.g2.com/products/microsoft-sentinel
- Pre-configured analytic rules, behavioral analysis, hunting rules and workbooks come ready to use. https://www.capterra.in/software/219068/azure-sentinel
- KQL is valued for threat hunting once learned (reviewers also flag the learning curve). https://www.softwarereviews.com/products/microsoft-sentinel
- G2 comparison finds Sentinel easier to use, set up and administer than Splunk. https://www.g2.com/compare/microsoft-sentinel-vs-splunk-enterprise

### 1.3 Google Security Operations (Chronicle)

Customers love:
- The UDM normalized data model lets anyone query logs and get high-quality correlation. https://www.trustradius.com/products/google-security-operations
- Flexible, custom advanced detection rules and third-party integrations (YARA-L has a learning curve for Splunk migrants). https://www.gartner.com/reviews/market/security-information-event-management/vendor/google/product/google-security-operations
- Built-in playbooks help triage alerts. https://www.trustradius.com/products/google-security-operations
- Useful analytics and investigation tools; easy integration within the Google ecosystem. https://www.g2.com/products/google-security-operations

## 2. SOAR / security automation

Ranking basis:
- Gartner Peer Insights SOAR category (ratings snapshot) (2025): No current Gartner SOAR Magic Quadrant or Forrester SOAR Wave found (Forrester only has a 2022 Now Tech landscape). Leaders chosen by Peer Insights score and volume: Cortex XSOAR 4.5/69, Splunk SOAR 4.3/86, Torq 4.8/52, Swimlane 4.8/124, FortiSOAR 4.9/115. Tines 4.7 on G2. Selection is judgement, not an analyst ranking. Sources: https://www.gartner.com/reviews/market/security-orchestration-automation-and-response-solutions, https://www.g2.com/products/Tines/reviews

### 2.1 Palo Alto Cortex XSOAR

Customers love:
- War room lets analysts collaborate on commands in real time inside the incident. https://www.softwareadvice.com/soar/cortex-xsoar-profile/
- Content packs ship predefined playbooks and reports. https://www.g2.com/products/cortex-xsoar/reviews?qs=pros-and-cons
- Marketplace with 1000+ integrations added by a one-click instance. https://www.g2.com/products/cortex-xsoar/reviews?qs=pros-and-cons
- Described as mature and reliable for automating SOC workflows. https://www.gartner.com/reviews/product/cortex-xsoar

### 2.2 Splunk SOAR

Customers love:
- Drag-and-drop visual playbook editor, no code needed for common flows. https://www.peerspot.com/products/splunk-soar-pros-and-cons
- Clean enough for new analysts but lets power users script in Python. https://www.trustradius.com/products/splunk-security-orchestration-and-automation/reviews/all
- Consolidates security tools and threat intel feeds into one workflow; sped up production setup. https://www.peerspot.com/products/splunk-soar-reviews/page-4

### 2.3 Tines

Customers love:
- Visual no-code workflow builder is the standout for designing complex processes. https://www.g2.com/products/Tines/reviews
- Polished UI described as one of the friendliest no-code tools. https://www.g2.com/products/Tines/reviews
- Easy integrations and large time savings from automation. https://www.g2.com/products/Tines/reviews

### Also noted: Torq

- No-code security workflows; fewer manual steps and more consistent alert handling. https://www.g2.com/compare/tines-vs-torq

## 3. XDR / EDR

Ranking basis:
- Gartner Magic Quadrant for Endpoint Protection Platforms (2025): July 2025. CrowdStrike (6th Leader year, furthest on vision), Microsoft, Sophos and Palo Alto Networks (Cortex XDR) announced Leader placement. SentinelOne placement was not confirmed in the results retrieved; it is included on review volume and praise. Sources: https://www.crowdstrike.com/en-us/blog/crowdstrike-named-leader-2025-gartner-magic-quadrant-epp/, https://www.microsoft.com/en-us/security/blog/2025/07/16/microsoft-is-named-a-leader-in-the-2025-gartner-magic-quadrant-for-endpoint-protection-platforms/, https://www.paloaltonetworks.com/blog/2025/07/named-a-leader-gartner-magic-quadrant/
- Forrester Wave: Extended Detection and Response Platforms (2026): Q2 2026. Microsoft and CrowdStrike named Leaders (Elastic Strong Performer). Forrester page blocked, so full list unverified. Sources: https://www.microsoft.com/en-us/security/blog/2026/06/17/forrester-names-microsoft-a-leader-in-the-2026-extended-detection-and-response-platforms-wave-report/, https://www.crowdstrike.com/en-us/press-releases/crowdstrike-named-a-leader-in-forrester-wave-extended-detection-and-response-q2-2026/

### 3.1 CrowdStrike Falcon

Customers love:
- Lightweight agent with little endpoint performance impact. https://www.g2.com/products/crowdstrike-falcon
- Threat Graph makes attack chains easy to visualize and speeds investigations. https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-te5h2groku6aw
- Behavior and AI-based detection with low false-positive rates and real-time visibility. https://www.g2.com/products/crowdstrike-falcon
- Automated host isolation supports fast response. https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-te5h2groku6aw

### 3.2 Microsoft Defender XDR / Defender for Endpoint

Customers love:
- Advanced hunting in KQL supports proactive investigation and custom detections. https://www.g2.com/products/microsoft-defender-xdr
- Easy integration across the Microsoft ecosystem, including Sentinel and Azure. https://www.g2.com/products/microsoft-defender-xdr
- Automatic attack disruption stopped attacks in some reviewer cases (misses also reported). https://www.peerspot.com/products/microsoft-defender-suite-reviews
- Incident queue shows the attack story as a graph with disruption status (vendor documentation). (vendor source) https://learn.microsoft.com/lv-LV/microsoft-365/security/defender/automatic-attack-disruption?view=o365-worldwide

### 3.3 SentinelOne Singularity

Customers love:
- One-click ransomware rollback restores files from before the infection. https://www.g2.com/products/sentinelone-singularity/reviews
- Storyline groups related activity into an incident narrative, speeding triage. https://www.peerspot.com/products/sentinelone-singularity-endpoint-reviews/page-5
- Lightweight agent and easy-to-manage console. https://www.softwarereviews.com/products/sentinelone-singularity-platform
- Fast automated response. https://www.peerspot.com/products/sentinelone-singularity-endpoint-reviews/page-8

## 4. UEBA

Ranking basis:
- Review-site mindshare and ratings (no analyst UEBA ranking found) (2025): Gartner retired its UEBA market; Forrester Security Analytics Wave Q2 2025 evaluated Exabeam and Securonix. Choice is from PeerSpot mindshare (Exabeam 9.9% Oct 2025, Gurucul 2.8%) and roundups. Evidence is thin: Gurucul Gartner UEBA sample is 4 ratings, Securonix 19. Sources: https://www.peerspot.com/products/comparisons/exabeam_vs_gurucul-ueba, https://www.gartner.com/reviews/market/insider-risk-management-solutions/vendor/securonix/product/securonix-user-and-entity-behavior-analytics-ueba

### 4.1 Exabeam

Customers love:
- Smart Timelines stitch each user's and entity's events into one sequence, cutting investigation time. https://www.gartner.com/reviews/product/exabeam-fusion
- UI and timelines named most valuable by a PeerSpot user. https://www.itcentralstation.com/products/comparisons/exabeam-fusion-siem_vs_securonix-security-analytics
- Risk scoring makes the highest-risk user obvious. https://www.Itcentralstation.com/products/comparisons/exabeam-fusion-siem_vs_securonix-next-gen-siem

### 4.2 Securonix

Customers love:
- Cloud-native UEBA breadth, favored by teams leaving legacy SIEM (roundup, weak source). (thin evidence) https://cybersecuritynews.com/best-ueba-tools/
- Rated 4.8 on Gartner Peer Insights UEBA listing (19 ratings). (thin evidence) https://www.gartner.com/reviews/product/securonix-user-and-entity-behavior-analytics-ueba

### 4.3 Gurucul

Customers love:
- Reviewers recommend it when the need is strictly UEBA; strong customization. (thin evidence) https://www.peerspot.com/products/gurucul-ueba-pros-and-cons
- ML-driven detections and noise reduction (AI-generated summary, low confidence). (thin evidence) https://www.rfp.wiki/it-security/security-information-and-event-management/gurucul

## 5. NDR

Ranking basis:
- Gartner Magic Quadrant for Network Detection and Response (2025): Inaugural edition, 2025-05-29. Darktrace, Corelight, Vectra AI and ExtraHop each announced Leader status (Solutions Review also lists Trend Micro). Top 3 picked by Peer Insights volume. Sources: https://www.darktrace.com/fr/blog/darktrace-recognized-as-leader-in-the-2025-gartner-magic, https://corelight.com/company/newsroom/press-releases/2025-05-29-corelight-recognized-as-a-leader-in-the-inaugural-magic-quadrant-tm-for-network-detection-and-response, https://www.vectra.ai/about/news/vectra-ai-named-a-leader-in-the-first-ever-gartner-r-magic-quadrant-for-network-detection-and-response, https://www.extrahop.com/news/press-releases/extrahop-named-a-leader-in-first-ever-gartner-magic-quadrant-for-network-detection-and-response/

### 5.1 Vectra AI

Customers love:
- Gartner Peer Insights 4.8 from 472 ratings; praised for prioritized attacker behaviors and low noise. https://www.gartner.com/reviews/product/vectra-ai-platform/alternatives
- Frequent releases of new features and detections keep it ahead of threats. https://www.g2.com/compare/darktrace-network-vs-vectra-ai-platform

### 5.2 Darktrace

Customers love:
- Autonomous response is the standout; one reviewer cut containment from hours to minutes (single anecdote). https://www.g2.com/products/darktrace/reviews
- Self-learning behavioral detection with east-west visibility and encrypted traffic analysis. https://cybersecuritynews.com/best-ndr-solutions/amp/
- Gartner Peer Insights about 4.8 from roughly 600 ratings. https://www.gartner.com/reviews/market/network-detection-and-response/vendor/darktrace

### 5.3 ExtraHop RevealX

Customers love:
- Comprehensive visibility into all traffic crossing the network. https://g2.com/products/extrahop/reviews?page=2
- SSL/TLS decryption exposes attacks inside encrypted traffic. https://www.peerspot.com/products/extrahop-reveal-x-pros-and-cons
- Detection to packet drill-down in a few clicks (vendor material and Forrester TEI). (vendor source) https://tei.forrester.com/go/extrahop/revealx
- Easy setup, useful data within an hour; works out of the box for hunting. https://www.peerspot.com/products/extrahop-reveal-x-pros-and-cons

### Also noted: Corelight (Zeek and Suricata based, self-host relevant)

- Open Zeek and Suricata foundations let analysts see why a detection fired. https://www.gartner.com/reviews/product/corelight-open-ndr-platform
- Broad Suricata rule coverage and fleet-wide policy push to sensors. https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-quzsrh6nqtcvg

## 6. Threat intelligence platforms

Ranking basis:
- Forrester Wave: External Threat Intelligence Service Providers (2026): Q3 2026 (not 2025; no 2025 TIP Wave found). Google Threat Intelligence, CrowdStrike (top Current Offering and Strategy per its claim) and Recorded Future announced Leader status. Review volume is thin outside Recorded Future. Sources: https://www.forrester.com/blogs/announcing-the-forrester-wave-external-threat-intelligence-service-providers-q3-2026/, https://cloud.google.com/resources/content/2026-forrester-wave-external-threat-intelligence-service-providers, https://www.crowdstrike.com/en-us/blog/crowdstrike-named-leader-forrester-wave-external-threat-intelligence-q3-2026/, https://www.recordedfuture.com/blog/forrester-wave-external-threat-intelligence-2026

### 6.1 Recorded Future

Customers love:
- Actionable, comprehensive intelligence with real-time visibility (G2 4.6 from 230 reviews). https://g2.com/products/recorded-future/reviews
- Works well with other security tools. https://g2.com/products/recorded-future/reviews
- Intuitive interface and responsive support. https://g2.com/products/recorded-future/reviews

### 6.2 Google Threat Intelligence (Mandiant + VirusTotal)

Customers love:
- Real-time visibility of active threats and accurate malware detection from Google's global data. https://www.trustradius.com/products/google-threat-intelligence/reviews
- VirusTotal retrohunting and playbook integrations; batch file scanning. https://www.g2.com/products/google-virustotal/reviews
- Sandboxing and incident response services valued. https://www.trustradius.com/products/google-threat-intelligence/reviews

### 6.3 CrowdStrike Falcon Adversary Intelligence

Customers love:
- Deep adversary profiles for nation-state, eCrime and hacktivist groups. https://www.gartner.com/reviews/market/security-threat-intelligence-products-and-services/vendor/crowdstrike/product/falcon-adversary-intellience
- MITRE ATT&CK mapping shows an adversary's full sweep so teams focus on the key stage. https://www.gartner.com/reviews/market/security-threat-intelligence-products-and-services/vendor/crowdstrike/product/falcon-adversary-intellience
- Helps detect threats earlier and decide better. https://www.gartner.com/reviews/product/falcon-adversary-intellience

### Also noted: OpenCTI (open source, self-host relevant)

- STIX knowledge graph gives context that relational tables struggle with. https://www.g2.com/products/opencti-by-filigran/reviews
- Open source allows deep customization; many connectors (quality uneven). https://www.g2.com/products/opencti-by-filigran

## 7. Log management (non-SIEM)

Ranking basis:
- Gartner Magic Quadrant for Observability Platforms (2025): 2025-07-07. Elastic announced Leader status (20 vendors). Datadog and Graylog Gartner MQ position unconfirmed. Datadog: Gartner Peer Insights 4.6 (1048), PeerSpot log management rank 3 (8.6). Graylog: G2 4.4 (120), PeerSpot mindshare 6.4% vs Datadog 6.0%, Gartner PI 4.5 (260+, vendor-cited). Sources: https://www.elastic.co/blog/elastic-leader-gartner-magic-quadrant-observability-platforms-2025, https://www.peerspot.com/products/comparisons/datadog_vs_graylog, https://www.g2.com/compare/elastic-elastic-security-vs-graylog-vs-datadog

### 7.1 Elastic (Elasticsearch, Kibana)

Customers love:
- Scalable, fast full-text search; search speed improvements cited. https://www.peerspot.com/products/elastic-security-reviews/page-2
- Kibana makes visualization intuitive. https://www.trustradius.com/products/elastic-security/reviews/all
- Flexibility and depth across SIEM and observability from one data store. https://g2.com/products/elastic-elastic-security/reviews

### 7.2 Datadog Log Management

Customers love:
- Intuitive interface and strong search speed troubleshooting. https://www.g2.com/compare/sumo-logic-vs-datadog
- One platform spans infrastructure, application, log and security signals, with tracing linked to logs. https://www.g2.com/compare/datadog-vs-graylog
- Log alerts and investigation help. https://www.capterra.com/compare/124188-135453/Sumo-Logic-vs-Datadog-Cloud-Monitoring

### 7.3 Graylog

Customers love:
- Streams and field parsing filter millions of events live without writing complex queries. https://www.g2.com/products/Graylog/reviews
- Pipeline rules filter and enrich logs, with quick graphs. https://www.g2.com/products/Graylog/reviews
- Easy to get logs flowing; reliable and cost-effective. https://www.softwareadvice.com/siem/graylog-profile/reviews/
- G2 reviewers find it easier to use, set up and administer than Elastic Observability. https://www.g2.com/compare/elastic-observability-vs-graylog

### Also noted: Sumo Logic

- Easy setup and thorough documentation (vendor-cited G2 praise). https://www.sumologic.com/blog/datadog-alternatives-cloud-security-and-application-monitoring.md

## 8. Case / incident management for SOC

Ranking basis:
- Gartner Peer Insights SOAR/incident response ratings plus G2 (2025): No analyst quadrant for SOC case management. Reviewers name ServiceNow Security Operations (G2 4.5/34), Swimlane Turbine (Gartner PI 4.8/124) and Cortex XSOAR (Gartner PI 4.5/69, G2 4.6/29). Selection is judgement from review volume. Sources: https://www.g2.com/products/servicenow-security-operations, https://www.gartner.com/reviews/market/security-orchestration-automation-and-response-solutions/vendor/servicenow, https://www.g2.com/products/swimlane

### 8.1 ServiceNow Security Operations / Incident Response

Customers love:
- Case lifecycle with assignment, overdue tracking, escalation policies and an MTTR KPI. https://external.pi.gpi.aws.gartner.com/reviews/product/servicenow-security-incident-response
- End-to-end incident management and tight integration with the wider ServiceNow platform. https://www.g2.com/products/servicenow-security-operations/reviews
- Reviewers cite ease of implementation (setup of playbooks can be complex). https://www.g2.com/products/servicenow-security-operations/reviews

### 8.2 Swimlane Turbine

Customers love:
- Case management keeps security incidents visible only to the security team. https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-mjct5bv5lwfpg?page=2
- Low-code automation not dependent on Python experience. https://www.g2.com/products/swimlane

### 8.3 Palo Alto Cortex XSOAR

Customers love:
- War room gives each incident a shared real-time workspace. https://www.softwareadvice.com/soar/cortex-xsoar-profile/
- Predefined playbooks and reports arrive with content packs. https://www.g2.com/products/cortex-xsoar/reviews?qs=pros-and-cons

## Capabilities to build

Deduplicated across all categories, ordered by number of distinct leaders praised for it, then by number of praise mentions. Counts reflect this research's sample, not market share.

1. Easy setup, administration and fast time to value [5 leaders: ExtraHop RevealX, Graylog, Microsoft Sentinel, ServiceNow Security Operations / Incident Response, Sumo Logic]
2. One-click or automatic containment (host isolation, attack disruption, autonomous network response) [4 leaders: CrowdStrike Falcon, Darktrace, Microsoft Defender XDR / Defender for Endpoint, SentinelOne Singularity]
3. Automated alert triage and response playbooks [4 leaders: Google Security Operations (Chronicle), Microsoft Sentinel, Palo Alto Cortex XSOAR, Splunk SOAR]
4. Deep native integration with the surrounding product suite / data sources [4 leaders: Google Security Operations (Chronicle), Microsoft Defender XDR / Defender for Endpoint, Microsoft Sentinel, ServiceNow Security Operations / Incident Response]
5. Large library of prebuilt integrations/connectors added with one click [4 leaders: OpenCTI (open source, self-host relevant), Palo Alto Cortex XSOAR, Recorded Future, Tines]
6. No-code visual drag-and-drop playbook/workflow builder [4 leaders: Splunk SOAR, Swimlane Turbine, Tines, Torq]
7. Behavior/ML based detection with low false positives [3 leaders: CrowdStrike Falcon, Darktrace, Gurucul]
8. Actionable, risk-scored threat intelligence delivered in real time [3 leaders: CrowdStrike Falcon Adversary Intelligence, Google Threat Intelligence (Mandiant + VirusTotal), Recorded Future]
9. Attack-story graph that groups related alerts and shows the chain (Threat Graph, Storyline, incident graph) [3 leaders: CrowdStrike Falcon, Microsoft Defender XDR / Defender for Endpoint, SentinelOne Singularity]
10. Powerful single query language for search, hunting and pivoting (SPL, KQL, YARA-L style) [3 leaders: Microsoft Defender XDR / Defender for Endpoint, Microsoft Sentinel, Splunk Enterprise Security]
11. Per-entity risk scoring that surfaces the riskiest user or host [2 leaders: Exabeam, Securonix]
12. Customizable dashboards and workbooks [2 leaders: Elastic (Elasticsearch, Kibana), Splunk Enterprise Security]
13. Custom detection rules with flexible rule language [2 leaders: Google Security Operations (Chronicle), Gurucul]
14. Polished, easy-to-use console [2 leaders: Recorded Future, Tines]
15. Fast full-text search at scale [2 leaders: Datadog Log Management, Elastic (Elasticsearch, Kibana)]
16. Lightweight endpoint agent with minimal performance impact [2 leaders: CrowdStrike Falcon, SentinelOne Singularity]
17. One data platform spanning logs, infra, app and security [2 leaders: Datadog Log Management, Elastic (Elasticsearch, Kibana)]
18. Automatic per-user/entity timelines that cut investigation time [1 leaders: Exabeam]
19. Per-incident shared workspace (war room) for real-time collaboration [1 leaders: Palo Alto Cortex XSOAR]
20. Open Zeek/Suricata foundations that show why a detection fired [1 leaders: Corelight (Zeek and Suricata based, self-host relevant)]
21. Prebuilt playbooks and content packs [1 leaders: Palo Alto Cortex XSOAR]
22. Deep adversary/threat actor profiles [1 leaders: CrowdStrike Falcon Adversary Intelligence]
23. MITRE ATT&CK mapping of adversary behavior [1 leaders: CrowdStrike Falcon Adversary Intelligence]
24. Prioritizing attacker behaviors to cut noise [1 leaders: Vectra AI]
25. Broad third-party integrations out of the box [1 leaders: Splunk Enterprise Security]
26. Case-level access isolation so incidents are visible only to the SOC [1 leaders: Swimlane Turbine]
27. Case lifecycle with assignment, overdue tracking, escalation and MTTR KPIs [1 leaders: ServiceNow Security Operations / Incident Response]
28. Playbooks that can drop to Python for power users [1 leaders: Splunk SOAR]
29. Frequent new detections and features [1 leaders: Vectra AI]
30. Pivot from a detection to the underlying packets in a few clicks [1 leaders: ExtraHop RevealX]
31. Full visibility of all network traffic [1 leaders: ExtraHop RevealX]
32. Pipeline rules to filter and enrich logs at ingest [1 leaders: Graylog]
33. Log based alerting tied to investigation [1 leaders: Datadog Log Management]
34. Out-of-the-box analytic rules and hunting rules [1 leaders: Microsoft Sentinel]
35. One-click ransomware rollback [1 leaders: SentinelOne Singularity]
36. Retrohunting against historical data [1 leaders: Google Threat Intelligence (Mandiant + VirusTotal)]
37. Risk-based alerting that aggregates findings into entity risk to reduce alert volume [1 leaders: Splunk Enterprise Security]
38. Sandbox detonation of files [1 leaders: Google Threat Intelligence (Mandiant + VirusTotal)]
39. STIX 2.1 knowledge graph of entities and relationships [1 leaders: OpenCTI (open source, self-host relevant)]
40. Stream routing and field parsing to filter logs live [1 leaders: Graylog]
41. TLS/SSL decryption for encrypted traffic analysis [1 leaders: ExtraHop RevealX]
42. Normalized unified data model so any analyst can query and correlate [1 leaders: Google Security Operations (Chronicle)]
