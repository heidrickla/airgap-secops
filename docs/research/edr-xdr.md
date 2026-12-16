# EDR / XDR research for airgap-secops (researched 2026-12-15)

## 1. The top-tier group

Gartner Magic Quadrant for Endpoint Protection Platforms, published 14 July 2025 (the most recent edition found; no 2026 edition seen). Leaders confirmed from vendor announcements (all vendor sources; I did not read Gartner's own page, so the full Leader list is unverified beyond these six):

- CrowdStrike, sixth consecutive time: https://www.crowdstrike.com/en-us/blog/crowdstrike-named-leader-2025-gartner-magic-quadrant-epp/
- Microsoft (Defender for Endpoint), sixth consecutive: https://www.microsoft.com/en-us/security/blog/2025/07/16/microsoft-is-named-a-leader-in-the-2025-gartner-magic-quadrant-for-endpoint-protection-platforms/
- Palo Alto Networks (Cortex XDR), third year: https://www.paloaltonetworks.com/blog/2025/07/named-a-leader-gartner-magic-quadrant/
- SentinelOne, fifth consecutive: https://www.sentinelone.com/press/sentinelone-named-a-leader-in-2025-gartner-magic-quadrant-for-endpoint-protection-platforms-for-5th-consecutive-year/
- Sophos, sixteenth consecutive: https://www.sophos.com/en-us/blog/sweet-16-sophos-named-a-leader-again-in-the-2025-gartner-magic-quadrant-for-endpoint-protection-platforms
- Trend Micro (Vision One), twentieth consecutive: https://www.trendmicro.com/de_de/about/newsroom/press-releases/2025/20250717-trend-micro-celebrates-20th-consecutive-recognition-as-a-leader-in-gartner-r-magic-quadrant-tm-endpoint-protection-platforms.html

Forrester Wave for Extended Detection and Response Platforms: there was no 2025 edition (earlier ones were 2021 and Q2 2024). The latest is Q2 2026. Per press coverage Microsoft and CrowdStrike are Leaders; CrowdStrike scored highest in Current Offering. I could not fetch the full Leader list (Redmondmag returned 403), so other Leaders in that Wave are unverified. Palo Alto was a Leader in the 2024 Wave.
- https://www.microsoft.com/en-us/security/blog/2026/06/17/forrester-names-microsoft-a-leader-in-the-2026-extended-detection-and-response-platforms-wave-report/
- https://www.crowdstrike.com/en-us/resources/reports/forrester-wave-extended-detection-and-response-q2-2026/
- https://redmondmag.com/articles/2026/06/29/microsoft-crowdstrike-lead-forrester-xdr-wave.aspx
- https://www.paloaltonetworks.com/blog/2024/06/forrester-names-palo-alto-networks-a-leader-in-xdr/
- Forrester notes that the 2026 criteria added identity and cloud as detection surfaces: https://virtualizationreview.com/articles/2026/06/26/forrester-xdr-research-signals-shift-toward-cloud-identity-and-ai-defense.aspx

Six vendors covered below. Elastic was not confirmed as a Leader and is left out. Feature lists in 2(a) are the vendors' well-known flagship capabilities as I know them; they were not each re-fetched this session, so treat them as vendor source unless a URL is given.

## 2. Per vendor

### CrowdStrike Falcon (Insight XDR)
(a) Best features (vendor source):
- Threat Graph: cloud graph correlating endpoint events across all customers, used for detection and hunting.
- Lightweight single sensor, no on-box signature scanning, with kernel-level visibility.
- Custom IOAs: behaviour rules the customer writes (process, command line, network, file patterns).
- Real Time Response: remote shell, file get/put, script run, process kill on a host.
- Network containment of a host while keeping the console channel.
- Falcon Spotlight (vulnerability management), Identity Protection, Falcon Complete (managed), Falcon Forensics, Humio/LogScale for search.
- Forrester Q2 2026: highest Current Offering score (see section 1 URLs).
(b) What customers love:
- Lightweight, no performance hit; accuracy of detection (G2 summary): https://www.g2.com/products/crowdstrike-falcon-endpoint-protection/reviews
- Fast detection, visibility over legacy AV, real-time response (Capterra, TrustRadius, PeerSpot): https://www.capterra.com/p/147662/CrowdStrike-Falcon/reviews/
- Complaints: cost, deployment complexity, reporting: https://www.peerspot.com/products/crowdstrike-falcon-insight-xdr-pros-and-cons

### Microsoft Defender for Endpoint / Defender XDR
(a) Best features:
- Automatic attack disruption: cross-signal containment of accounts and devices mid-attack. Forrester called it unique (Microsoft blog, section 1; vendor-relayed).
- Automated investigation and remediation (AIR).
- Live response: remote shell and file collection.
- Advanced hunting with KQL over 30 days of raw telemetry.
- Threat and vulnerability management (exposure management), attack surface reduction rules, device control, tamper protection, device isolation.
- Identity (Defender for Identity), email, cloud apps correlated into incidents. Forrester Q2 2026: top scores in identity detection, cloud detection, threat hunting (vendor-relayed).
(b) What customers love:
- Comprehensive protection, malware defence (G2): https://g2.com/products/microsoft-defender-for-endpoint/reviews
- Automation, real-time protection, automatic attack disruption saving time (PeerSpot): https://www.peerspot.com/products/microsoft-defender-for-endpoint-reviews
- Complaints: multiple portals, complex policy, cost, resource usage (G2 above).

### SentinelOne Singularity
(a) Best features (vendor source):
- Storyline: automatic linking of events into one attack chain with context.
- One-click ransomware rollback using Windows VSS (Windows only).
- On-agent AI static and behavioural engines that work offline.
- Remote shell, network quarantine, Deep Visibility hunting (query language), Ranger network discovery of unmanaged devices, Purple AI for natural-language hunting.
- Singularity Data Lake, identity and cloud workload modules.
(b) What customers love:
- Rollback named as top feature (G2/PeerSpot/AWS reviews): https://www.g2.com/products/sentinelone-singularity/reviews
- Storyline makes investigations clear (G2): https://www.g2.com/survey_responses/sentinelone-singularity-endpoint-review-14059385
- Lightweight agent, one-click quarantine, fast automated response: https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-snyh35hk3226e
- Complaints: weaker Linux support, vendor support (same sources).

### Palo Alto Cortex XDR
(a) Best features (vendor source):
- Behavioural analytics (BIOC/UEBA) and causality analysis chains across endpoint, network, cloud and identity data.
- XQL query language across the Cortex data lake; Cortex XSIAM and XSOAR for automation.
- Host firewall and device control, disk encryption management, host insights/vulnerability, script and live terminal.
- Analytics on firewall logs: network data from NGFW joined to endpoint.
- Third-party data ingestion.
(b) What customers love:
- Behavioural analytics, causality analysis, low false positives, catches multi-stage attacks (G2): https://g2.com/products/palo-alto-networks-cortex-xdr/reviews
- XQL can query data not exposed in the UI (Capterra): https://www.capterra.com/p/175139/Traps/reviews/
- Threat detection and investigation (PeerSpot): https://www.peerspot.com/products/cortex-xdr-reviews
- Complaints: XQL learning curve, licence cost, install restrictions.

### Sophos Intercept X / Sophos XDR
(a) Best features (vendor source):
- CryptoGuard: ransomware behaviour detection with file rollback of encrypted files.
- Synchronized Security: endpoint and firewall share health so an infected host is isolated automatically.
- Anti-exploit techniques, adaptive attack protection, deep-learning malware model.
- Live Discover (SQL-style osquery-like queries), Live Response, device control, application control, web control.
- Sophos MDR service, Sophos Central management console.
(b) What customers love:
- Ease of management through Sophos Central, simple policies (G2, Capterra): https://g2.com/products/sophos-intercept-x-next-gen-endpoint/reviews
- Ransomware protection with CryptoGuard stopping encryption (Capterra, PeerSpot): https://www.capterra.com/p/151731/Sophos-Endpoint-Protection/reviews/
- Synchronized Security isolating infected endpoints, low false positives: https://www.peerspot.com/products/sophos-intercept-x-pros-and-cons
- Complaints: GUI hard to navigate, large-deployment setup, cost.

### Trend Micro Vision One
(a) Best features (vendor source):
- Workbench: correlated alerts into one incident view with MITRE mapping.
- Cyber Risk Exposure Management: risk index across assets, vulnerabilities, identities.
- Cross-layer XDR: endpoint, email, network, cloud, identity in one data lake.
- Search app with custom detection models and playbook-style response.
- Virtual patching, ransomware rollback, application control, 20-year-old AV heritage, Trend Cybertron AI/Companion.
(b) What customers love:
- Unified dashboard and central visibility (G2): https://www.g2.com/products/trend-micro-vision-one/reviews
- Risk index dashboard useful for management reporting; good detection through data lake and MITRE mapping (PeerSpot/AWS): https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-u2in6sa3igl7c
- Complaints: learning curve, third-party integrations, cost (G2).

Review caveat: sources were found through search summaries and snippets. I did not read whole review pages. No Gartner Peer Insights praise was retrieved for most vendors; ratings on G2 sit between 4.0 and 4.7.

## 3. Capabilities to build

Ranked by the number of the six leaders praised for it (count in brackets). Feasibility is for a self-hosted Rust agent and server on Linux (about 10 hosts, plus ESXi).

1. Attack-chain / process-tree incident view (6: CrowdStrike Threat Graph, Defender incidents, Storyline, causality chains, Workbench, Sophos root-cause analysis). Agent emits process exec/exit with pid, ppid, cmdline, uid, parent chain; server stores parent links and groups alerts into an incident by host and tree. Feasible. Cross-customer enrichment is not.
2. Remote host isolation / network containment (6). nftables ruleset on the agent allowing only the server channel; trigger from server, keep a timed auto-release. Feasible. Sophos's firewall sync maps to the same server-driven action.
3. Live response shell and file collection (5: CrowdStrike RTR, Defender, SentinelOne, Cortex, Sophos). Authenticated mTLS channel; run allowlisted commands, fetch files, kill processes; full audit log. Feasible; risk is the remote-code surface, so sign commands and log everything.
4. Behavioural detection rules, custom (5: IOAs, Cortex BIOC, Defender custom detections, Sophos, S1 STAR). Sigma-style rules evaluated on the server (or in-agent for speed) against the process, file, network event stream. Feasible; Sigma rule set gives a free baseline.
5. Threat-hunting query language over raw telemetry (5: KQL, XQL, Deep Visibility, Live Discover, LogScale). Store events in the SOC's existing store or a columnar format and expose a small query language or SQL. Feasible; retention is limited only by disk.
6. Process and kernel telemetry sensor, lightweight (5: CrowdStrike, S1, Sophos, Defender, Cortex praised for low overhead). eBPF (aya) tracepoints on execve, connect, openat, with netlink proc connector as fallback on old kernels. Feasible; keep the agent in Rust and CPU under a few percent.
7. Ransomware detection and rollback (4: S1 rollback, Sophos CryptoGuard, Trend, Defender controlled folder access). Detect via fanotify rate/entropy of writes by a process and kill it. Rollback needs btrfs/LVM snapshots or ZFS taken on a schedule, restored on alert. Detection feasible; rollback only on hosts with snapshottable filesystems (not ext4 on ESXi guests without LVM). S1's own rollback is Windows-only (VSS).
8. Vulnerability and exposure management (4: Spotlight, TVM, Cortex host insights, Trend risk index). Agent reports installed packages (dpkg/rpm), server matches against OSV/NVD feeds mirrored offline. Feasible; air-gapped feed import is manual.
9. Automated investigation and response playbooks (4: Defender AIR and attack disruption, S1, Cortex XSOAR, Sophos). Server-side playbooks: on a high-confidence alert, enrich, isolate, kill process, quarantine file, open a case, with an approval step. Feasible; automatic disruption on cross-signal needs careful false-positive tuning.
10. File integrity monitoring and file scanning (3 explicit, universal in AV). inotify or fanotify for changes in watched paths with hash baseline; yara-x scanning of new executables and on demand. Feasible. Vendor ML malware models are not; use yara-x rules, hash reputation lists and entropy/ELF-heuristics instead.
11. Device and application control (3: Defender, Sophos, Cortex). udev/USBGuard events for USB; allowlist of executables enforced by fanotify permission events or reported only. Feasible, enforcement is risky.
12. Network connection visibility (all EDRs). sock_diag polling plus eBPF connect events, DNS from resolver logs; join to process. Feasible.
13. Identity and cross-domain correlation (3: Defender, Cortex, Trend; Forrester added identity and cloud to its 2026 criteria). Ingest sshd, PAM, sudo, auth logs and directory logs and correlate with host events in the existing SIEM. Feasible for the lab's own sources; no broad identity telemetry.
14. Deception / honeytokens (praised in few; vendor extras). Canary files and fake credentials with fanotify and auth-log alerts. Feasible and cheap.
15. Managed service and AI assistant (Falcon Complete, Sophos MDR, Purple AI, Copilot). Not buildable at vendor scale. A local LLM summariser over incidents is possible but out of scope.

## 4. Infeasible without vendor-scale cloud telemetry

- Global threat graph and reputation: cross-customer prevalence, file reputation, and ML models trained on millions of endpoints. Substitute with yara-x rules, Sigma, abuse.ch and other feeds imported into the air gap.
- Cloud sandbox detonation and curated threat intelligence at vendor scale.
- 24x7 managed hunting (MDR), and AI assistants trained on cross-tenant data.
- Windows-style rollback (VSS) does not exist on Linux; snapshots work only where the filesystem supports them, and attackers with root can delete them (keep snapshots on a separate host or immutable).
- Kernel-level tamper protection: a Rust userspace agent running as root can be killed by an attacker with root. Mitigate with a server heartbeat and alert on silence, systemd hardening, and eBPF LSM, but not full parity.
- ESXi has no agent support; cover with syslog ingestion and ESXi shell audit logs only.
