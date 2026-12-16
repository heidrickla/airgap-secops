# Threat intelligence platforms and services: research for airgap-secops

Researched 2026-12-15 by web search and page fetch. Items marked (unverified) come from background knowledge and were not confirmed against a page this session. Items marked (vendor source) come from a vendor's own page or press release. Review-site pages for G2, PeerSpot and Gartner Peer Insights mostly refused automated fetch (HTTP 403) or returned thin text, so customer sentiment comes from search-result excerpts and is limited.

## 1. The top-tier group

Forrester Wave, External Threat Intelligence Service Providers, Q3 2026 (published around 2026-09-17):
- Ten vendors evaluated: CrowdStrike, Doppel, Flashpoint, Fortinet, Google, Netcraft, Recorded Future, ReliaQuest, TrendAI, ZeroFox. Source: https://www.forrester.com/blogs/announcing-the-forrester-wave-external-threat-intelligence-service-providers-q3-2026/
- Forrester's blog does not name the Leaders (the report is paywalled). Leader status is claimed by Google (https://cloud.google.com/resources/content/2026-forrester-wave-external-threat-intelligence-service-providers), CrowdStrike (https://www.crowdstrike.com/en-us/blog/crowdstrike-named-leader-forrester-wave-external-threat-intelligence-q3-2026/) and Recorded Future (https://www.recordedfuture.com/newsroom/press-releases/recorded-future-leader-external-threat-intelligence-2026). All three are (vendor source). I found no verified list of the full Leader set.
- Forrester themes: priority intelligence requirements tied to measurable risk reduction, digital risk protection split into brand, executive and fraud, proof of AI value, and the advice that gaps remain so buyers should add internal tooling.

Gartner:
- The 2026 Magic Quadrant for Cyberthreat Intelligence Technologies is the first of its kind, published 2026-05-04. Abstract lists 17 vendors: https://www.gartner.com/en/documents/7798353
- Google and CrowdStrike claim Leader status (vendor source): https://cloud.google.com/resources/content/2026-gartner-cyberthreat-intelligence-magic-quadrant and https://www.crowdstrike.com/en-us/blog/crowdstrike-named-leader-gartner-magic-quadrant-cyberthreat-intelligence/. A secondhand LinkedIn summary also lists Group-IB, Recorded Future and ZeroFox (unverified).
- Of the platforms requested, ThreatConnect, Anomali, EclecticIQ, OpenCTI and MISP are not in the Gartner abstract's list of full-research vendors, so they sit outside the Leader group in this assessment.

IDC: no MarketScape for threat intelligence platforms turned up. IDC's 2023 perspective on regional threat intelligence vendors exists but is not a ranking (https://eset.com/int/business/resource-center/reports/eset-threat-intelligence-services-acclaimed-by-the-idc-study-idc-market-perspective). Treat IDC as not found.

Products security teams actually run, in the order researched: Recorded Future, Google Threat Intelligence, CrowdStrike Falcon Adversary Intelligence, ThreatConnect, Anomali ThreatStream, EclecticIQ, OpenCTI, MISP. That is eight.

## 2. Per product: features and what customers say

### Recorded Future
Features:
- Intelligence Graph linking over a million sources (open web, dark web, technical feeds, telemetry) (vendor source): https://www.recordedfuture.com/platform/intelligence-graph
- Risk scores on IPs, domains, hashes, URLs and CVEs, each with the triggered evidence rules shown beside it (rule names and score contributions). Page did not describe evidence rules; this is from general product knowledge (unverified).
- Alerts and watchlists for brand, third-party and supply chain, plus vulnerability risk beyond CVSS.
- Deep and dark web monitoring, scored highest in the Forrester evaluation (vendor source): https://www.recordedfuture.com/newsroom/press-releases/recorded-future-leader-external-threat-intelligence-2026
Customers:
- Risk score based on current activity rather than static CVSS helps patching priority. Source: https://g2.com/products/recorded-future/reviews
- Integrations that auto-enrich alerts and drive IOC sweeps in SIEM are the most consistent praise. Source: https://www.peerspot.com/products/recorded-future-reviews
- Complaints: false positives needing manual filtering, steep learning curve on the query builder, price. Source: https://www.g2.com/products/recorded-future/reviews_and_filters
- Gartner Peer Insights lists about 4.6 from 278 ratings; one critical review calls entity tracking and reporting weak. Source: https://www.gartner.com/reviews/market/cyberthreat-intelligence-technologies/vendor/recorded-future

### Google Threat Intelligence (Mandiant plus VirusTotal)
Features:
- Livehunt: YARA rules run on the stream of files VirusTotal sees, with notifications per ruleset; retrohunt jobs can be created from a Livehunt rule. Source: https://docs.virustotal.com/docs/livehunt
- Mandiant adversary and malware profiles with ATT&CK mapping, finished intel reports, and incident-response-derived frontline knowledge (vendor source): https://cloud.google.com/resources/content/2026-forrester-wave-external-threat-intelligence-service-providers
- Sandbox detonation and file, URL, domain and IP reputation with community comments and graph views from VirusTotal (general knowledge, unverified).
Customers:
- Automation and reporting praised, but the portal still needs technical skill. Source: https://www.gartner.com/reviews/product/google-threat-intelligence
- Cost is high but return is good (Capterra, 4 reviews, 4.3). Source: https://www.capterra.com/p/265567/Mandiant-Threat-Intelligence/
- Review volume is small (G2 shows one review), so sentiment is thin. Source: https://www.g2.com/products/google-threat-intelligence/reviews

### CrowdStrike Falcon Adversary Intelligence
Features:
- Proprietary endpoint telemetry feeding intelligence that outside vendors cannot reach (vendor source): https://www.crowdstrike.com/en-us/blog/crowdstrike-named-leader-forrester-wave-external-threat-intelligence-q3-2026/
- Threat Intelligence Hunt Agent and hunting guides, top Forrester score for hunting and for vulnerability intelligence (vendor source, same page).
- Adversary profiles, indicator feeds, and automatic enrichment of detections inside the Falcon console.
Customers:
- Helps spot threats before they occur. Source: https://www.gartner.com/reviews/market/security-threat-intelligence-products-and-services/vendor/crowdstrike/product/falcon-adversary-intellience
- Deep, actionable analyst reports (G2, two reviews). Source: https://www.g2.com/products/falcon-threat-intelligence/reviews
- Gartner lists 4.6 to 4.7; cons sparse; one reviewer says smaller shops may find the suite overkill. Source: https://www.softwarereviews.com/products/crowdstrike-falcon-intelligence

### ThreatConnect
Features:
- Threat Intelligence Operations platform: ingest, normalize and score indicators, TQL query language, playbooks for automation, and a risk-quantification layer (general knowledge, unverified).
- Automatic IOC enrichment and threat scoring.
Customers:
- Playbooks automate tasks that take hours; auto-enrichment and scoring praised. Source: https://www.trustradius.com/products/threatconnect-threat-intelligence-platform-tip/reviews
- Easy implementation and integrations; G2 average about 4.6. Source: https://www.g2.com/products/threatconnect-ti-ops/reviews
- Complaints: initial setup, licensing, TQL and API integration issues, reporting. Same G2 page.
- Gartner lists 4.4 from 16 ratings. Source: https://www.gartner.com/reviews/product/threatconnect-threat-intelligence-operations-platform/alternatives

### Anomali ThreatStream
Features:
- Aggregation and normalization of many feeds, deduplication, confidence scoring, and an integrated sandbox (general knowledge, unverified).
- Match engine for retrospective matching of indicators against logs (Anomali Match), and intelligence sharing communities.
Customers:
- Intuitive and customizable, with IOCs carrying extra context (one G2 review). Source: https://www.g2.com/products/threatstream-anomali-threatstream/reviews
- Weak community sharing and inconsistent tagging. Source: https://www.peerspot.com/products/comparisons/anomali_vs_threatconnect-threat-intelligence-platform-tip
- Gartner lists about 4.7 from 32 ratings. Source: https://www.gartner.com/reviews/product/the-anomali-platform/alternatives

### EclecticIQ
Features:
- STIX-native platform with a graph of entities, intelligence sharing via TAXII, and collection management (general knowledge, unverified).
Customers:
- Review data is almost absent (Gartner shows 2 reviews at 5.0). Source: https://www.gartner.com/reviews/market/security-threat-intelligence-services/vendor/eclecticiq/product/eclecticiq-platform
- A PeerSpot comparison frames it as a fuller feature set at a higher price. Source: https://www.peerspot.com/products/comparisons/anomali_vs_eclecticiq_vs_threatconnect-threat-intelligence-platform-tip

### OpenCTI (Filigran, open source)
Features:
- Knowledge graph where each relationship carries author, confidence, markings and sources; STIX 2 based. Source: https://filigran.io/docs/opencti/use/explore/
- Import and enrichment connectors, inferred relationships from rules with the reasoning shown, sightings marked true or false positive, playbooks, bulk actions, an ATT&CK-style matrix for coverage gaps (same page).
- Indicator decay and TAXII are listed in docs navigation but not described on the fetched page.
Customers:
- Free Community Edition, STIX2 structure (Gappsy summary). Source: https://gappsy.com/tools/opencti/
- G2 about 4.6 to 4.7 from roughly 31 to 39 reviews; extensive customization, but a steep learning curve and occasional bugs. Source: https://www.g2.com/products/opencti-by-filigran/reviews
- Gartner: four ratings, all five stars. Source: https://www.gartner.com/reviews/market/security-threat-intelligence-services/vendor/filigran/product/opencti
- PeerSpot has no reviews collected for the OpenCTI listings found.

### MISP
Features:
- Correlation, galaxies, taxonomies, feeds, sharing, sightings, warninglists, decaying models, STIX and TAXII support. Source: https://www.misp-project.org/features.html
- Feed-based sharing between instances with distribution levels (general knowledge, unverified detail).
Customers:
- TrustRadius shows 8 of 10 from one review. Source: https://www.trustradius.com/products/misp-threat-sharing/reviews
- Free, correlation engine, de facto standard among CERTs and SOCs (Gappsy summary, secondhand). Source: https://gappsy.com/tools/misp/
- PeerSpot has no reviews collected. Source: https://peerspot.com/products/misp-reviews

## 3. Free and open feeds for a homelab

Format and licence in one line each. Fetch each no more often than the stated limit.

- abuse.ch URLhaus: CSV, JSON, text URL list, RPZ, Snort and Suricata rules, daily MISP events; dumps regenerate every 5 minutes; free Auth-Key needed from auth.abuse.ch; free under fair use, and commercial or for-profit use may require the paid commercial API. https://urlhaus.abuse.ch/api/
- abuse.ch ThreatFox: JSON and CSV exports, IOCs older than six months excluded; Auth-Key required for the API; same fair-use and commercial note. https://threatfox.abuse.ch/api/
- abuse.ch MalwareBazaar: hash and sample metadata via API, CSV and JSON dumps (unverified this session); same abuse.ch terms, Auth-Key. https://bazaar.abuse.ch/api/
- abuse.ch Feodo Tracker: IP blocklists in txt, json, csv and Suricata rules, regenerated every 5 minutes; page stated the datasets were currently empty when fetched, so expect little data; abuse.ch terms apply. https://feodotracker.abuse.ch/blocklist/
- abuse.ch SSL Blacklist: JA3 fingerprint and certificate IP lists in csv and Suricata rules (unverified this session); abuse.ch terms. https://sslbl.abuse.ch/
- abuse.ch authentication change: Auth-Key mandatory for API downloads since 2025-06-30. https://abuse.ch/blog/community-first/. Commercial use is the sticking point; a home lab is non-commercial, a business use is not.
- Spamhaus DROP: JSON (drop_v4.json, drop_v6.json, asndrop.json) with legacy txt; free for any use with attribution; do not fetch more than once per hour and once per day is advised; excess fetching can get the IP blocked. https://www.spamhaus.org/drop/
- CISA KEV: JSON and CSV at https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json and https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv; US government data; licence file linked at https://www.cisa.gov/sites/default/files/licenses/kev/license.txt (contents not read).
- Tor bulk exit list: plain text, one IPv4 per line, https://check.torproject.org/torbulkexitlist; no stated terms (unverified); keep fetches infrequent.
- Emerging Threats compromised IPs: plain text, https://rules.emergingthreats.net/blockrules/compromised-ips.txt (unverified this session); ET Open material is BSD-style licensed per Proofpoint (unverified); check before commercial use.
- OpenPhish community feed: text, https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt, updated every 12 hours. Its terms FORBID use for an organisation's security operations, detection, enrichment or automation without written consent, and forbid redistribution. Personal and research use only. https://openphish.com/terms.html. Do not build into the product.
- MITRE ATT&CK enterprise STIX 2.1 bundle: enterprise-attack/enterprise-attack.json in https://github.com/mitre-attack/attack-stix-data; ATT&CK Terms of Use at https://attack.mitre.org/resources/terms-of-use/ (royalty-free use with copyright notice; contents not read this session); a TAXII server also exists (unverified).
- SANS ISC DShield API: JSON, XML, text, CSV; CC BY-NC-SA 4.0, but the page says commercial use such as protecting your own network is acceptable, no resale; set a User-Agent with contact info; on HTTP 429 wait 5 minutes; "sources" endpoint is not a blocklist. https://isc.sans.edu/api/
- blocklist.de: plain-text IP lists (all, ssh, mail, apache, bots, strongips and more), regenerated every 30 minutes, most cover the last 48 hours; used at your own risk, no explicit commercial terms stated. https://www.blocklist.de/en/export.html
- FireHOL IP lists: ipset files aggregating many feeds, tool is GPL v2 but each list belongs to its maintainer, so check source terms per list. https://iplists.firehol.org/
- CIRCL OSINT feed: MISP-format JSON event files, usable as a MISP feed; terms not stated on the page read (check the CIRCL documentation). https://www.circl.lu/doc/misp/feed-osint/
- Others not verified this session: AlienVault OTX (free account; terms restrict redistribution), CINS Army list (cinsscore.com), PhishTank (API key; terms restrict commercial use), GreyNoise Community API (rate-limited, non-commercial), Binary Defense blocklist, Talos IP reputation. Check terms before use.

Forbid or restrict automated or commercial use:
- OpenPhish: forbids organisational security use without consent.
- abuse.ch (URLhaus, ThreatFox, others): fair use free; commercial use may need a paid API; key required.
- Spamhaus DROP: automated fetch is allowed but limited to once per hour at most.
- DShield: no resale, CC BY-NC-SA label yet own-network protection allowed.

## 4. Capabilities to build

Ranked by how many of the eight products are praised for it (count is a rough tally from sections above, not a precise measure). The airgap-secops service already has an IOC store, STIX 2.1 bundle import, CSV import, ingest-time matching and 30-day retrohunt.

1. Alert and log enrichment with indicator context (about 7 of 8). Build: on every match, attach the IOC record, source feeds, confidence and tags to the alert, and expose it as a field analysts and SIEM rules can read.
2. Normalization and deduplication of feeds (about 6). Build: canonical forms per type (lowercased domains, defanged URLs, CIDR normalization), a unique key of type plus value, and a per-source observation row so many feeds merge into one indicator.
3. Confidence scoring with evidence (about 5, strongest at Recorded Future). Build: a score derived from source reliability weights, corroboration count and recency, with a stored list of the contributing rules shown beside the score.
4. Indicator lifecycle with expiry and confidence decay (about 4: OpenCTI, MISP, Anomali, ThreatConnect). Build: valid_until on each IOC plus a decay function (linear or exponential per type) run by a periodic job, with expired items kept but excluded from matching.
5. STIX 2.1 knowledge graph and relationships (about 4: OpenCTI, EclecticIQ, ThreatConnect, MISP). Build: store relationship objects, report, malware, intrusion-set and attack-pattern entities from imported bundles, and offer a graph query over them.
6. Retrospective and continuous hunting against stored data (about 4: Google, Anomali, CrowdStrike, ThreatConnect). Build: already partly present as 30-day retrohunt; add re-run of retrohunt when new indicators arrive, and saved YARA-like or pattern rules matched on ingest (Livehunt analogue).
7. Sightings (about 3: OpenCTI, MISP, Anomali). Build: a sighting row per match with true or false positive marking, feeding back into confidence and decay.
8. ATT&CK mapping of adversaries, malware and techniques (about 3). Build: load the MITRE enterprise bundle, tag IOCs and reports with technique IDs, and show a coverage matrix.
9. Vulnerability intelligence with KEV prioritization (about 3: Recorded Future, CrowdStrike, Google). Build: pull the CISA KEV JSON daily, join to asset or software inventory, and rank by KEV membership plus age.
10. TAXII 2.1 server and client and feed sharing (about 3). Build: a TAXII 2.1 collection endpoint over the IOC store for downstream tools, and a poller for external collections; also a MISP-format feed export.
11. Watchlists and alerting on entities (about 3). Build: saved watchlists of domains, names and CIDRs matched on ingest, with notification routing.
12. Playbooks and automation (about 3: ThreatConnect, OpenCTI, CrowdStrike). Build: a small rules engine (on match, do enrich, tag, notify, or block) driven by configuration files.
13. Taxonomies, galaxies and warninglists (MISP). Build: import MISP warninglists to suppress false positives (for example CDN and public DNS addresses), and tags from taxonomies.
14. Intel reports and adversary profiles (about 4). Build: a report object linking indicators, techniques and notes, editable and importable from STIX reports.
15. Sandbox detonation (Google, Anomali, CrowdStrike). Build: an optional integration with a local sandbox (for example a self-hosted analysis host) via API; do not build a sandbox.

Infeasible without vendor-scale collection:
- Risk scores that rely on dark web, paste and chat collection, telemetry and a million-source graph (Recorded Future, CrowdStrike, Google). A homelab can only score from open feeds and its own sightings.
- VirusTotal-scale retrohunt and Livehunt across all files submitted worldwide; local retrohunt covers only your own data.
- Frontline incident response intelligence and named analyst reports (Mandiant, CrowdStrike).
- Curated adversary tracking with attribution; only the open ATT&CK data is available.
- Digital risk protection (brand, executive, fraud monitoring and takedown), which Forrester now evaluates separately.
- Community sharing networks with many members (Anomali, ISAC-style); a small instance can only pull open MISP-format feeds.

Verification note: URLs were taken from search results and fetches in this session; page contents were summarized by the fetch tool and not read verbatim, and several review-site pages could not be read directly.
