# NDR research for airgap-secops (researched 2026-12-15)

Scope: network detection and response. Sources are web search results and page summaries; Gartner and Forrester reports are paywalled, so placements come from vendor announcements and are marked (vendor source). Nothing was run against the airgap-secops repo.

## 1. Top tier

Gartner Magic Quadrant for NDR
- Inaugural edition, 29 May 2025. Leaders announced by vendors: ExtraHop, Corelight, Darktrace, Vectra AI (all vendor source).
  - https://www.extrahop.com/news/press-releases/extrahop-named-a-leader-in-first-ever-gartner-magic-quadrant-for-network-detection-and-response/
  - https://corelight.com/company/newsroom/press-releases/2025-05-29-corelight-recognized-as-a-leader-in-the-inaugural-magic-quadrant-tm-for-network-detection-and-response
  - https://darktrace.com/resources/gartner-ndr-magic-quadrant-2025
  - https://www.vectra.ai/about/news/vectra-ai-named-a-leader-in-the-first-ever-gartner-r-magic-quadrant-for-network-detection-and-response
- Newer edition exists: 2026 MQ, published 18 May 2026 (abstract: https://www.gartner.com/en/documents/7865681). Leader announcements found: ExtraHop (second year), Darktrace (second year), Vectra AI (vendor source). Trellix says it is a Visionary (https://www.trellix.com/blogs/platform/trellix-visionary-2026-gartner-magic-quadrant-ndr/).
  - ExtraHop: https://www.extrahop.com/blog/extrahop-named-a-leader-in-the-gartner-magic-quadrant-for-network-detection-and-response-2026
  - Darktrace: https://darktrace.com/resources/darktrace-named-a-leader-in-the-2026-gartner-r-magic-quadrant-tm-for-ndr
  - Vectra: https://www.vectra.ai/about/news/vectra-ai-named-a-leader-in-the-2026-gartner-r-magic-quadrant-tm-for-network-detection-and-response
  - Corelight: no 2026 Leader announcement found. Unverified. It does advertise a 2026 Peer Insights Customers' Choice (https://www.corelight.com).
- Trend Micro, Cisco Secure Network Analytics: no Leader claim found in the Gartner NDR MQ. Not verified either way.

Forrester Wave, Network Analysis and Visibility (NAV, Forrester's name for NDR), Q4 2025, 15 Oct 2025
- Leaders announced: ExtraHop, Corelight, Trend Micro (vendor source). Forrester says most NAV products are passive with no native response.
  - https://www.forrester.com/blogs/announcing-the-forrester-wave-network-analysis-and-visibility-q4-2025
  - https://corelight.com/company/newsroom/press-releases/2025-10-15-corelight-named-a-leader-in-network-analysis-and-visibility-solutions-q4-2025-report-by-independent-research-firm
  - https://www.trendmicro.com/es_es/research/25/j/forrester-wave-nav-2025.html
- Prior Wave: Q2 2023.

Open-source foundations (not ranked by analysts; valued by practitioners and underlie Corelight and Security Onion): Zeek, Suricata, Arkime, Security Onion.

Coverage chosen (7): Darktrace, Vectra AI, ExtraHop RevealX, Corelight, Zeek+Suricata (as a pair), Arkime, Security Onion. Trend Micro and Cisco not covered for lack of verified material.

## 2. Per-product notes

### Darktrace (Leader 2025, 2026)
Best features
- Self-learning behavior models: learns what normal is per environment and flags deviation instead of using signatures (vendor source: https://darktrace.com/resources/darktrace-named-a-leader-in-the-2026-gartner-r-magic-quadrant-tm-for-ndr).
- Autonomous response (Antigena): acts on high-confidence detections, for example quarantining a server that beacons to a never-seen destination. Independent description: https://www.theregister.com/2022/02/22/darktrace_aiutonomous_response/
- Cyber AI Analyst: correlates related alerts into a written incident report (vendor source: https://darktrace.com/blog/how-darktraces-cyber-ai-analyst-accelerates-reporting-incidents-to-the-us-federal-government).
- Passive deployment from mirrored traffic; the page makes no per-protocol decoding claim (not verified).
What customers love
- Behavior-based detection that cuts manual triage; Gartner rating about 4.7 to 4.8 across roughly 600 reviews: https://www.gartner.com/reviews/market/network-detection-and-response/vendor/darktrace
- Implementation easy, UI, alerting and real-time monitoring praised on G2 (4.4 from 46 reviews): https://www.g2.com/products/darktrace/reviews
- Catches unusual internal file transfers (PeerSpot review via AWS listing): https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-lliz54wap4ihy?page=1
Complaints: steep learning curve, cost, UI navigation.

### Vectra AI (Leader 2025, 2026; vendor source says highest on Ability to Execute in 2026)
Best features
- Attack signal intelligence: ties detections across network, cloud, identity and SaaS into attacker-behavior chains, then prioritizes the likely real threats (vendor source: Vectra 2026 press page above).
- Detections framed on attacker behavior (C2, lateral movement, exfiltration) rather than anomaly alone; host and account scoring by risk.
- Agentless coverage of on-prem, cloud, identity, IoT/OT (vendor source).
What customers love
- Alerts on suspicious activity and correlates threats to compromised hosts (PeerSpot): https://www.peerspot.com/products/vectra-ai-reviews/page-3
- Easy deployment, intuitive UI, responsive support (G2 4.3 from 20 reviews): https://www.g2.com/products/vectra-ai-platform/reviews
Complaints: cloud setup tricky, price, no full TCP recording.

### ExtraHop RevealX (Leader 2025, 2026; Forrester NAV Leader 2025)
Best features
- Passive decryption of TLS 1.3 with perfect forward secrecy; Forrester reportedly gave it the top Encrypted Traffic Analysis score (vendor source: https://www.extrahop.com/resources/reports/extrahop-forrester-wave-network-analysis-and-visibility-solutions-report and https://assets.extrahop.com/datasheets/revealx-product-datasheet.pdf).
- Analysis of OSI layers 2 to 7, nearly 100 protocols, ML baselines, 400 Gbps ingest claim, always-on packet capture, NDR plus performance monitoring in one console (vendor source: ExtraHop 2026 blog above).
- Continuous passive discovery and classification of devices, apps, users and transactions (vendor source: datasheet).
- Detections named in vendor material: RDP brute force, LLMNR poisoning, suspicious CIFS, database exfiltration. Beaconing was not confirmed.
What customers love
- Troubleshooting visibility better than alternatives (Capterra): https://www.capterra.com/p/186058/Reveal-x/
- Useful output within an hour of deployment; catches threats other tools miss (PeerSpot): https://www.peerspot.com/products/extrahop-reveal-x-pros-and-cons
Complaints: cost at scale, tuning effort, 3 to 4 week baseline rebuild after changes.

### Corelight Open NDR (Leader 2025; Forrester NAV Leader 2025)
Best features
- Built on Zeek: rich structured logs as evidence, with Suricata alerts alongside (vendor source: Corelight 2025 press release above).
- Smart PCAP (packet capture linked to logs), file analysis, performance and asset visibility, threat intel, ML detections, Investigator with AI triage (vendor source).
- Forrester emphasis, as summarized by Corelight: decryption, API-first integration, analyst experience (vendor source: Forrester 2025 release above).
What customers love
- Embedded Suricata IDS named most valuable; lightweight and easy to deploy; correlated metrics speed pivoting (PeerSpot): https://www.peerspot.com/products/corelight-open-ndr-pros-and-cons
- Responsive onboarding and support; Gartner 4.8 from 129 ratings: https://www.gartner.com/reviews/product/corelight-open-ndr-platform
Complaints: price, slow feature development, querying needed log expertise.

### Zeek and Suricata
Best features
- Zeek: protocol-aware logs per connection (conn, dns, http, ssl, ssh, files, x509 and more), scripting, package ecosystem. https://zeek.org
- Zeek JA4+ support via plugin or script package (JA4SSH to ja4ssh.log, JA4TS in conn.log): https://zeek.org/2026/01/how-to-use-ja4-network-fingerprints-in-zeek/ and https://github.com/FoxIO-LLC/ja4
- Suricata: signature IDS/IPS with eve.json output, community rules. https://suricata.io. Which JA4+ variants it supports is unconfirmed.
- Licensing note: JA4 (TLS client) is BSD 3-Clause; JA4S, JA4H, JA4SSH, JA4X and others fall under the FoxIO License, which restricts monetization (same FoxIO repo). Fine for a homelab.
What users love
- Suricata alert, then Zeek logs, then pcap, in one workflow (PeerSpot, Security Onion review): https://origin.peerspot.com/products/security-onion-reviews
- Little direct review data exists for Zeek alone (Gartner listings have few or no reviews).

### Arkime
Best features
- Full packet capture with session indexing (SPI), search and pcap download; can index metadata without storing pcap. https://arkime.com/ and https://github.com/arkime/arkime
- Enrichment of sessions with threat intel through WISE (secondary source). JA4+ support listed in the FoxIO README.
- Zeek and Suricata records correlated by Community ID in CISA Malcolm: https://cisagov.github.io/Malcolm/docs/arkime.html
What users love: no review pages found (unverified). The qualitative praise is session-to-pcap drill-down.

### Security Onion
Best features
- Bundles Suricata, Zeek, full packet capture (Stenographer, with Suricata pcap in beta from 2.4.60 and one post saying Stenographer will be removed), Strelka file analysis, Elastic, own console for alerts and hunting. https://docs.securityonion.net/en/2.4/introduction.html
What users love
- Single workflow from alert to logs to packets (PeerSpot, 7.6 of 10): https://www.peerspot.com/products/security-onion-pros-and-cons
- Complaint: needs expertise and setup effort (G2): https://www.g2.com/products/security-onion

## 3. Capabilities to build

Ranked by how many of the seven products are praised for the capability (count in brackets). Counts rest on the vendor and review material above, so they are rough.

1. Protocol-aware metadata logging for DNS, HTTP, TLS, SSH, SMB, Kerberos, DHCP as per-connection evidence (6: ExtraHop, Corelight, Zeek, Security Onion, Arkime, Vectra). Build: AF_PACKET (TPACKET_v3) capture, flow table keyed on 5-tuple with Community ID, parsers emit one JSON record per transaction linked by flow uid. Core of the sensor.
2. Packet capture with drill-down from alert to pcap (5: ExtraHop, Corelight Smart PCAP, Arkime, Security Onion, Darktrace partly). Build: rolling pcap ring buffer in fixed-size segment files with a time/flow index; extract a flow's packets on demand and write a pcap. Feasible; size by disk (1 Gbit link at 5 percent load is about 0.5 TB per day uncompressed, so keep days not months; store headers plus first N bytes per flow to stretch it).
3. Alert correlation and prioritization into incidents per host (4: Vectra, Darktrace, ExtraHop, Corelight Investigator). Build: score per host from weighted detections, grouped by host and time window, with kill-chain stage tags. Rules, not ML, at this scale.
4. Behavioral baselines and anomaly detection (4: Darktrace, ExtraHop, Vectra, Corelight ML). Build: per-host rolling stats (peers contacted, bytes out, ports, DNS rate, new destinations) with a learning period and z-score or EWMA thresholds. Feasible with 10 hosts; false positives from sparse data are the risk; expect long baselines.
5. Passive asset discovery and inventory (3: ExtraHop, Corelight, Darktrace). Build: table from ARP, DHCP, mDNS/NetBIOS names, TLS SNI, User-Agent and JA4 per MAC and IP; flag new devices. Easy and high value. Needs a SPAN or mirror port; UniFi supports port mirroring on switches.
6. Encrypted traffic analysis without decryption: JA4/JA4S fingerprints, SNI, certificate fields, JA4SSH, flow timing (3 or more: ExtraHop, Corelight/Zeek, Arkime). Build: parse ClientHello/ServerHello and X.509 in Rust, compute JA4 and JA4S per the FoxIO spec, lookup against a local known-good/known-bad list. Feasible. Respect the FoxIO license for non-JA4 hashes (internal use is fine).
7. TLS decryption (ExtraHop, Corelight). Infeasible for passive capture in general (TLS 1.3 with forward secrecy). Only possible with keylog files from hosts you control (SSLKEYLOGFILE) or a proxy; skip, or support keylog import for lab hosts.
8. Beaconing, C2 and DNS tunneling detection (Vectra, Darktrace, ExtraHop partly). Build: per src-dst pair inter-arrival jitter and size regularity (low coefficient of variation, Fourier or histogram methods); DNS entropy, label length, TXT volume, NXDOMAIN rate. Feasible and testable offline against pcaps.
9. Lateral movement and internal-recon detection (Vectra, ExtraHop, Darktrace). Build: SMB/RDP/SSH/Kerberos fan-out counters per host, new admin-protocol edges relative to a learned graph, Kerberos anomalies (RC4 tickets, many TGS requests). Feasible; Kerberos parser is the main work.
10. Ingest Suricata eve.json and Zeek JSON as evidence (Corelight, Security Onion, Arkime/Malcolm). Build: tail and normalize into the common event schema; join on Community ID and Zeek uid; link the alert to the ring-buffer pcap. Cheap and gives signature coverage the sensor will not replicate.
11. Autonomous response (Darktrace; Forrester notes most NAV products have none). Build only as suggestions or a manual one-click action (UniFi API block, firewall rule). Fully autonomous blocking is risky on a 10-host lab and is flagged as not recommended.
12. Flow records from the UniFi gateway (NetFlow/IPFIX): needed for visibility beyond the mirror port and for inter-VLAN routed traffic. Build: UDP collector with an IPFIX template cache; feed the same flow table schema. Feasible; sampling and coarse fields limit detection quality (no payload).
13. AI-assisted triage and natural-language search (Darktrace, Corelight Investigator, ExtraHop). Out of scope for the sensor; a SOC-side feature on top of the structured events.

Infeasible or poor fit at homelab scale
- Line-rate (100 to 400 Gbps) decryption and analysis: irrelevant, a homelab link is 1 to 10 Gbit.
- Crowd-trained models and cross-customer intelligence: no data; rely on local baselines plus open feeds.
- Full pcap retention for weeks: disk-bound; use ring buffer, plus per-alert pinned captures.
- Seeing east-west traffic between VMs on one ESXi host: needs a distributed vSwitch port group in promiscuous mode or a virtual sensor on the host; plain AF_PACKET on a switch mirror port will miss it.

Source quality: no TrustRadius page was reached. PeerSpot and G2 figures are small samples. All Leader placements for 2026 are vendor claims.
