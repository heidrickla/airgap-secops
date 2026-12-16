# IP geolocation

airgap-secops places public addresses on a map from MaxMind DB (`.mmdb`) files kept on the server. Nothing is looked up online: the databases are files an administrator brings in, and the only download the server can make, the fetch helper, is off unless `geo.fetch_enabled` is set.

## Databases

Two slots, each holding one file:

| Slot | Takes | Default |
|---|---|---|
| `location` | a City or Country edition | DB-IP IP to City Lite (`dbip-city-lite-YYYY-MM.mmdb.gz`) |
| `asn` | an ASN edition | DB-IP IP to ASN Lite (`dbip-asn-lite-YYYY-MM.mmdb.gz`) |

MaxMind GeoLite2 City, Country and ASN, and other files in the same format, work too. The file's own metadata decides its slot. A file is installed only when it:

- is a MaxMind DB format 2 file with an IPv4 or IPv6 tree;
- has a database type naming a City, Country or ASN edition;
- has a build date between 2010 and two days from now;
- answers three test lookups (8.8.8.8, 1.1.1.1 and 2001:4860:4860::8888).

Installing writes the new file next to the current one, checks it, keeps the current file as `<slot>.prev.mmdb` and swaps the reader in without stopping ingest. A roll back swaps the two files again. The files live in `data_dir/geo` with a `<slot>.json` record of where each came from, and every install, refusal and roll back is in the audit log.

The Admin page's Geolocation card shows each database, its build date and age, the previous file, and the attribution its license asks for. A database built more than 60 days ago is marked stale and raises a warning there.

### Licenses and attribution

- DB-IP Lite databases are licensed CC BY 4.0. Pages that show their data must credit them: the UI shows "IP geolocation by DB-IP" with a link to db-ip.com on the Traffic map and the Admin page, taking the text from `GET /api/geo/status`.
- MaxMind GeoLite2 needs a free MaxMind account and its end-user license; the UI credits MaxMind the same way.
- No database is checked into the repository. Tests build a small fixture database from the documentation ranges (`crates/secops-geo/src/writer.rs`).

### Monthly refresh, offline

DB-IP publishes new Lite files at the start of each month.

1. On a connected machine, download `dbip-city-lite-YYYY-MM.mmdb.gz` and `dbip-asn-lite-YYYY-MM.mmdb.gz` from db-ip.com's free downloads page (IP to City Lite and IP to ASN Lite, MMDB format).
2. Check them as you would any file crossing the gap, and carry them over.
3. Either upload each on Admin, Geolocation, or copy them into the inbox (`geo.inbox`, `/srv/airgap-secops/geo` in the sample configuration). The server picks up inbox files within a minute, once they have not changed for 5 seconds. A refused file stays in the inbox, its reason in the audit log, and is not tried again until it changes.
4. Confirm the new build dates on the Admin page. If lookups look wrong, Roll back restores the previous file.

The compressed `.mmdb.gz` files can be installed as they are.

### Fetch helper (optional, off by default)

With `geo.fetch_enabled = true`, an administrator can press "Fetch this month's DB-IP Lite" on the Admin page. The server downloads this month's files (last month's when this month's are not out yet) from `geo.fetch_base`, through `intel.proxy` when one is set, and installs them as an upload would. Nothing is ever fetched on a schedule.

## Enrichment at ingest

After parsing and before storage and detection, each address field below gets geo fields when the address is public and the databases know it:

- `src_ip`, `dst_ip`, `source.ip`, `destination.ip`, `client.ip` and `server.ip`;
- any field added with `geo.fields`.

The shipped parsers (sshd, ESXi, Home Assistant, firewalls, key=value and JSON logs) and the network sensor already write addresses into `src_ip` and `dst_ip` or the ECS names, so logins, NDR records and crown-jewel sources are covered without extra configuration.

| Address field | Geo fields | AS fields |
|---|---|---|
| `source.ip` (ends in `.ip`) | `source.geo.*` | `source.as.*` |
| `src_ip` (ends in `_ip`) | `src_geo.*` | `src_as.*` |
| `remote_addr` (anything else) | `remote_addr.geo.*` | `remote_addr.as.*` |

The geo fields are `country_iso_code`, `country_name`, `city_name`, `region_name`, `continent_code`, `location.lat` and `location.lon`. The AS fields are `number` and `organization.name`.

These addresses are not looked up and get `<prefix>.network = internal` instead:

- private, loopback, link-local, CGNAT (100.64.0.0/10), multicast and reserved ranges;
- the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20);
- the networks in `ndr.home_nets`.

An event that already carries `<prefix>.country_iso_code` keeps it. Lookups go through an LRU cache (`geo.cache_size`, 65536 addresses), which is emptied whenever a database changes.

The fields are indexed like any other, so `dst_geo.country_iso_code=RU` or `| stats count by src_as.organization.name` work in search. `| eval c = geoip(ip)` looks an address up at search time (attributes: `country`, `country_name`, `city`, `region`, `continent`, `lat`, `lon`, `asn`, `as_org`, `network`).

### Cost

`cargo run --release -p secops-geo --example geo_bench -- 200000 dbip-city-lite.mmdb.gz dbip-asn-lite.mmdb.gz` measures the cost. Its event mix is:

- 35% sshd failures and 5% sshd successes;
- 20% nftables drops;
- 30% sensor connections;
- 10% endpoint connections.

Public addresses come from a skewed pool of 20000. On a desktop machine on 2026-12-15, with the December 2026 DB-IP Lite files and about 3 addresses looked up per event:

| Pipeline | Events per second |
|---|---|
| parsers only | 809745 |
| parsers and geo | 255160 |
| parsers and store | 126627 |
| parsers, geo and store | 70855 |

That is 2.7 microseconds per event for geo, with 95% of lookups answered from the cache. With the store included, geo costs 44% of the single-thread rate. That is still far above the estate's log volume, and the writer batches events off the request path.

## Map

The Network page's Traffic map shades countries by connections or bytes over the chosen range. Points mark the places traffic went to or came from, and arcs run from home (`[geo.home]`), colored by the direction each place mostly carries. Inbound and outbound toggle separately, and host, sensor and protocol filter the traffic. Selecting a country opens a search for its traffic in the chosen direction.

Tables beneath the map list every located country, the top autonomous systems and the places, so every value on the map can also be read as text. The connections and flow tables show the far end's country, the event detail in Search lists the geo of each address, and alerts, incidents, entity pages and IP indicators show where an address is. Dashboards have a `map` panel type for any search with a country code column and a count, for example `kind=ndr.conn | stats count by dst_geo.country_iso_code`.

The world outline is `ui/geo/countries-110m.json`, made from Natural Earth's 1:110m Admin 0 countries (public domain). It is simplified with Douglas-Peucker at 0.25 degrees, keeps outer rings only, and stores coordinates in tenths of a degree, for about 37 KB. The UI draws it in the Equal Earth projection, served from this server: no tiles, fonts or other origins.

## Detections

The enrichment step tags events, and four shipped rules turn the tags into alerts. Each needs configuration under `[geo.detect]` before it fires.

| Rule | Tag and fields | Needs | ATT&CK |
|---|---|---|---|
| `geo-denied-country` | `geo:denied-country`, `geo.denied_country` | `deny_countries` | T1078, T1133 |
| `geo-new-country` | `geo:new-country`, `geo.new_country` | `new_country = true`; tags only after a host's first `new_country_learning_days` (7) of outbound traffic | T1071, T1041 |
| `geo-impossible-travel` | `geo:impossible-travel`, `geo.travel.distance_km`, `speed_kmh`, `minutes`, `from_ip`, `from_country`, `from_city` | `impossible_travel = true`; logins at least `travel_min_distance_km` (500) apart at more than `travel_max_speed_kmh` (900) | T1078 |
| `geo-hosting-asn` | `geo:hosting-asn`, `geo.hosting.asn`, `geo.hosting.org` | `hosting_watch` (the hosts, addresses or CIDRs that should not reach hosting networks); matches `hosting_asns` or an organization name containing one of `hosting_orgs` | T1071, T1572, T1041 |

Notes on each rule:

- Denied country covers inbound connections and logins from a public address. Connections the firewall dropped do not alert.
- Impossible travel covers every event with `action=login_success`, a user and a public source address: SSH, ESXi, Vaultwarden, forge, vCenter, Cloudflare Access and Windows logon records from the shipped parsers, and any JSON or key=value event posted with those fields. Home Assistant's parser reads failed logins only.
- New country and impossible travel ship switched off in the configuration, since CDNs and VPN users trip them until tuned.
- The baselines (hosts, their countries, each user's last login) are kept in SQLite and saved every minute and at shutdown.

## Threat intel

IP indicator pages show the address's location and network. Country and ASN indicator types were left out: the intel model's types (`ip`, `cidr`, `domain`, `url`, `hash`, `email`, `fingerprint`) drive the matcher, parsers, scoring decay and the STIX and MISP exchange. A new type would touch all of them. Use `geo.detect.deny_countries` and `hosting_asns` for those cases.

## Configuration

```toml
[geo]
inbox = "/srv/airgap-secops/geo"   # default data_dir/geo/inbox
enrich = true
fields = []                        # extra address fields
cache_size = 65536
fetch_enabled = false
fetch_base = "https://download.db-ip.com/free"

[geo.home]                         # optional, for arcs on the map
lat = 47.61
lon = -122.33
country = "US"

[geo.detect]
deny_countries = []
new_country = false
new_country_learning_days = 7
impossible_travel = false
travel_max_speed_kmh = 900.0
travel_min_distance_km = 500.0
hosting_asns = []
hosting_orgs = []
hosting_watch = []
```

`documentation_internal = false` makes the documentation ranges public, which only the tests use, with their fixture database.
