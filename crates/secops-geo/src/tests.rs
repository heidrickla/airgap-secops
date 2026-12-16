//! Tests against fixture databases built by [`crate::writer`].

use crate::writer::{Value, Writer, asn_record, city_record, fixture_asn, fixture_city};
use crate::*;
use secops_core::Event;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn epoch(days_ago: i64) -> u64 {
    (now() - Duration::days(days_ago)).unix_timestamp() as u64
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A locator over the fixtures that treats the documentation ranges as public.
fn locator() -> Arc<Locator> {
    let l = Locator::new(Ranges::new(false, vec![]), 128);
    l.swap(
        Slot::Location,
        Some(Arc::new(
            GeoDb::from_bytes(fixture_city(epoch(3)), now()).unwrap(),
        )),
    );
    l.swap(
        Slot::Asn,
        Some(Arc::new(
            GeoDb::from_bytes(fixture_asn(epoch(3)), now()).unwrap(),
        )),
    );
    Arc::new(l)
}

fn info(l: &Locator, s: &str) -> GeoInfo {
    l.lookup(ip(s))
        .info()
        .cloned()
        .unwrap_or_else(|| panic!("{s} has no geo"))
}

#[test]
fn fixture_databases_answer_ipv4_and_ipv6() {
    let l = locator();
    let g = info(&l, "192.0.2.10");
    assert_eq!(g.country_iso_code.as_deref(), Some("FR"));
    assert_eq!(g.city_name.as_deref(), Some("Paris"));
    assert_eq!(g.region_name.as_deref(), Some("Ile-de-France"));
    assert_eq!(g.continent_code.as_deref(), Some("EU"));
    assert_eq!(g.location(), Some((48.8566, 2.3522)));
    assert_eq!(
        (g.as_number, g.as_organization.as_deref()),
        (Some(64496), Some("Example Hosting SAS"))
    );
    assert_eq!(
        info(&l, "203.0.113.200").country_iso_code.as_deref(),
        Some("AU")
    );
    assert_eq!(
        info(&l, "203.0.113.5").country_iso_code.as_deref(),
        Some("BR")
    );
    let v6 = info(&l, "2001:db8::5");
    assert_eq!(
        (v6.country_iso_code.as_deref(), v6.as_number),
        (Some("DE"), Some(64499))
    );
    assert_eq!(
        info(&l, "2001:db8:1::9").city_name.as_deref(),
        Some("Chicago")
    );
    assert_eq!(l.lookup(ip("8.8.8.8")), Lookup::Public(None));
    assert_eq!(l.lookup(ip("10.1.1.1")), Lookup::Internal);
}

#[test]
fn metadata_is_read_and_attribution_follows_the_vendor() {
    let db = GeoDb::from_bytes(fixture_city(epoch(3)), now()).unwrap();
    assert_eq!(db.info.edition, Edition::City);
    assert_eq!(db.info.slot, Slot::Location);
    assert_eq!(db.info.vendor, "DB-IP");
    assert_eq!(db.info.ip_version, 6);
    assert_eq!(db.info.built.unix_timestamp() as u64, epoch(3));
    let a = db.info.attribution.as_ref().unwrap();
    assert_eq!(
        (a.text.as_str(), a.url.as_str(), a.license.as_str()),
        ("IP geolocation by DB-IP", "https://db-ip.com", "CC BY 4.0")
    );
    let ml = Writer::new("GeoLite2-Country", "GeoLite2 Country database", epoch(1)).build();
    let ml = GeoDb::from_bytes(ml, now()).unwrap();
    assert_eq!(
        (ml.info.vendor.as_str(), ml.info.edition),
        ("MaxMind", Edition::Country)
    );
    assert!(ml.info.attribution.unwrap().text.contains("GeoLite2"));
}

#[test]
fn files_that_are_not_geo_databases_are_refused() {
    let err = |b: Vec<u8>| {
        GeoDb::from_bytes(b, now())
            .err()
            .expect("refused")
            .to_string()
    };
    assert!(err(b"not a database at all".to_vec()).contains("not a MaxMind DB"));
    assert!(
        err(Writer::new("GeoIP2-Anonymous-IP", "x", epoch(1)).build())
            .contains("not a city, country or ASN")
    );
    assert!(err(Writer::new("DBIP-City-Lite", "x", epoch(-30)).build()).contains("not believable"));
    // A database typed as ASN whose records are city records does not decode.
    let mut w = Writer::new("DBIP-ASN-Lite", "x", epoch(1));
    w.insert("8.8.8.0/24".parse().unwrap(), &Value::Str("oops".into()));
    assert!(err(w.build()).contains("do not decode"));
}

#[test]
fn internal_ranges_are_never_looked_up_and_marked() {
    let l = Locator::new(Ranges::default(), 16);
    l.swap(
        Slot::Location,
        Some(Arc::new(
            GeoDb::from_bytes(fixture_city(epoch(3)), now()).unwrap(),
        )),
    );
    let e = Enricher::new(&[]);
    let mut ev = Event::new("syslog", "gw", "x");
    ev.src_ip = Some("192.0.2.10".into());
    ev.dst_ip = Some("10.0.0.2".into());
    ev.fields.insert("client.ip".into(), "100.64.3.4".into());
    e.enrich(&l, &mut ev);
    assert_eq!(
        ev.fields.get("src_geo.network").map(String::as_str),
        Some("internal")
    );
    assert_eq!(
        ev.fields.get("dst_geo.network").map(String::as_str),
        Some("internal")
    );
    assert_eq!(
        ev.fields.get("client.geo.network").map(String::as_str),
        Some("internal")
    );
    assert!(!ev.fields.keys().any(|k| k.ends_with("country_iso_code")));
    assert_eq!(l.stats().internal, 3);
}

#[test]
fn the_cache_serves_repeats_and_forgets_on_swap() {
    let l = locator();
    info(&l, "192.0.2.10");
    info(&l, "192.0.2.10");
    assert_eq!(l.stats().cache_hits, 1);
    let mut w = Writer::new("DBIP-City-Lite", "x", epoch(1));
    w.insert(
        "192.0.2.0/24".parse().unwrap(),
        &city_record(
            "NL",
            "Netherlands",
            "Amsterdam",
            "North Holland",
            "EU",
            52.37,
            4.9,
        ),
    );
    l.swap(
        Slot::Location,
        Some(Arc::new(GeoDb::from_bytes(w.build(), now()).unwrap())),
    );
    assert_eq!(
        info(&l, "192.0.2.10").country_iso_code.as_deref(),
        Some("NL")
    );
    assert_eq!(l.stats().cache_hits, 1);
}

#[test]
fn enrichment_names_follow_each_prefix_form() {
    let l = locator();
    let e = Enricher::new(&["remote_addr".to_string(), "src_ip".to_string()]);
    assert_eq!(
        e.targets().iter().filter(|t| t.field == "src_ip").count(),
        1
    );
    let mut ev = Event::new("http", "h", "x");
    ev.src_ip = Some("192.0.2.10".into());
    ev.dst_ip = Some("2001:db8::5".into());
    for (k, v) in [
        ("source.ip", "198.51.100.7"),
        ("destination.ip", "203.0.113.200"),
        ("client.ip", "192.0.2.1"),
        ("server.ip", "2001:db8:1::1"),
        ("remote_addr", "198.51.100.8:4433"),
    ] {
        ev.fields.insert(k.into(), v.into());
    }
    e.enrich(&l, &mut ev);
    let f = |k: &str| {
        ev.fields
            .get(k)
            .cloned()
            .unwrap_or_else(|| panic!("{k} missing"))
    };
    assert_eq!(f("src_geo.country_iso_code"), "FR");
    assert_eq!(f("src_geo.country_name"), "France");
    assert_eq!(f("src_geo.city_name"), "Paris");
    assert_eq!(f("src_geo.region_name"), "Ile-de-France");
    assert_eq!(f("src_geo.continent_code"), "EU");
    assert_eq!(f("src_geo.location.lat"), "48.8566");
    assert_eq!(f("src_geo.location.lon"), "2.3522");
    assert_eq!(f("src_as.number"), "64496");
    assert_eq!(f("src_as.organization.name"), "Example Hosting SAS");
    assert_eq!(f("dst_geo.country_iso_code"), "DE");
    assert_eq!(f("source.geo.country_iso_code"), "JP");
    assert_eq!(f("source.as.number"), "64497");
    assert_eq!(f("destination.geo.city_name"), "Sydney");
    assert_eq!(f("client.geo.country_iso_code"), "FR");
    assert_eq!(f("server.geo.city_name"), "Chicago");
    assert_eq!(f("remote_addr.geo.country_iso_code"), "JP");
    assert_eq!(f("remote_addr.as.organization.name"), "Example Telecom KK");
    // What enrichment wrote reads back as the same answer.
    assert_eq!(
        enrich::read(&ev, &Target::new("src_ip")).unwrap(),
        info(&l, "192.0.2.10")
    );
}

#[test]
fn an_upstream_engines_own_geo_is_kept() {
    let l = locator();
    let mut ev = Event::new("http", "h", "x");
    ev.src_ip = Some("192.0.2.10".into());
    ev.fields
        .insert("src_geo.country_iso_code".into(), "XX".into());
    Enricher::new(&[]).enrich(&l, &mut ev);
    assert_eq!(ev.fields["src_geo.country_iso_code"], "XX");
}

#[test]
fn a_swap_under_load_never_gives_a_wrong_or_missing_answer() {
    let l = locator();
    let mut w = Writer::new("DBIP-City-Lite", "x", epoch(1));
    w.insert(
        "192.0.2.0/24".parse().unwrap(),
        &city_record(
            "NL",
            "Netherlands",
            "Amsterdam",
            "North Holland",
            "EU",
            52.37,
            4.9,
        ),
    );
    let b = Arc::new(GeoDb::from_bytes(w.build(), now()).unwrap());
    let a = l.current(Slot::Location).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let readers: Vec<_> = (0..4)
        .map(|n| {
            let (l, stop) = (l.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut seen = 0u64;
                // At least one read per thread, even when the swaps finish first.
                loop {
                    let s = format!("192.0.2.{}", (seen + n) % 250 + 1);
                    let c = info(&l, &s).country_iso_code.unwrap();
                    assert!(c == "FR" || c == "NL", "{c}");
                    seen += 1;
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                }
                seen
            })
        })
        .collect();
    for i in 0..200 {
        l.swap(
            Slot::Location,
            Some(if i % 2 == 0 { b.clone() } else { a.clone() }),
        );
        std::thread::yield_now();
    }
    l.swap(Slot::Location, Some(b));
    stop.store(true, Ordering::Relaxed);
    let total: u64 = readers.into_iter().map(|h| h.join().unwrap()).sum();
    assert!(total > 0);
    assert_eq!(
        info(&l, "192.0.2.77").country_iso_code.as_deref(),
        Some("NL")
    );
}

fn gz(b: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

#[test]
fn install_keeps_the_old_file_and_rollback_swaps_back_and_forth() {
    let dir = tempfile::tempdir().unwrap();
    let l = Arc::new(Locator::new(Ranges::new(false, vec![]), 64));
    let files = GeoFiles::open(dir.path().join("geo"), None, l.clone(), now()).unwrap();
    assert!(files.rollback(Slot::Location, now()).is_err());
    let first = files
        .install(gz(&fixture_city(epoch(40))), "upload by admin", now())
        .unwrap();
    assert_eq!(first.slot, Slot::Location);
    let mut w = Writer::new("DBIP-City-Lite", "x", epoch(2));
    w.insert(
        "192.0.2.0/24".parse().unwrap(),
        &city_record(
            "NL",
            "Netherlands",
            "Amsterdam",
            "North Holland",
            "EU",
            52.37,
            4.9,
        ),
    );
    files
        .install(w.build(), "inbox dbip-city-lite.mmdb", now())
        .unwrap();
    assert_eq!(
        info(&l, "192.0.2.1").country_iso_code.as_deref(),
        Some("NL")
    );
    let st = &files.status(now())[0];
    assert_eq!(
        st.installed.as_ref().unwrap().origin,
        "inbox dbip-city-lite.mmdb"
    );
    assert_eq!(st.previous.as_ref().unwrap().origin, "upload by admin");
    files.rollback(Slot::Location, now()).unwrap();
    assert_eq!(
        info(&l, "192.0.2.1").country_iso_code.as_deref(),
        Some("FR")
    );
    assert_eq!(
        files.status(now())[0].installed.as_ref().unwrap().origin,
        "upload by admin"
    );
    files.rollback(Slot::Location, now()).unwrap();
    assert_eq!(
        info(&l, "192.0.2.1").country_iso_code.as_deref(),
        Some("NL")
    );
    // A refused file changes nothing.
    assert!(
        files
            .install(b"garbage".to_vec(), "upload by admin", now())
            .is_err()
    );
    assert_eq!(
        info(&l, "192.0.2.1").country_iso_code.as_deref(),
        Some("NL")
    );
    assert!(!dir.path().join("geo/incoming.new").exists());
    // A restart loads what is in use.
    let l2 = Arc::new(Locator::new(Ranges::new(false, vec![]), 64));
    let _f2 = GeoFiles::open(dir.path().join("geo"), None, l2.clone(), now()).unwrap();
    assert_eq!(
        info(&l2, "192.0.2.1").country_iso_code.as_deref(),
        Some("NL")
    );
}

#[test]
fn a_database_older_than_sixty_days_is_stale() {
    let dir = tempfile::tempdir().unwrap();
    let l = Arc::new(Locator::new(Ranges::default(), 64));
    let files = GeoFiles::open(dir.path().join("geo"), None, l, now()).unwrap();
    files
        .install(fixture_city(epoch(61)), "upload by admin", now())
        .unwrap();
    files
        .install(fixture_asn(epoch(60)), "upload by admin", now())
        .unwrap();
    let st = files.status(now());
    assert_eq!(
        (st[0].slot, st[0].age_days, st[0].stale),
        (Slot::Location, Some(61), true)
    );
    assert_eq!(
        (st[1].slot, st[1].age_days, st[1].stale),
        (Slot::Asn, Some(60), false)
    );
}

#[test]
fn the_inbox_installs_new_files_once_and_skips_ones_still_being_written() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = dir.path().join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let l = Arc::new(Locator::new(Ranges::new(false, vec![]), 64));
    let files = GeoFiles::open(
        dir.path().join("geo"),
        Some(inbox.clone()),
        l.clone(),
        now(),
    )
    .unwrap();
    let put = |name: &str, bytes: &[u8], age: i64| {
        let p = inbox.join(name);
        std::fs::write(&p, bytes).unwrap();
        let t = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs((now().unix_timestamp() - age) as u64);
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(t)
            .unwrap();
    };
    put(
        "dbip-asn-lite-2027-01.mmdb.gz",
        &gz(&fixture_asn(epoch(2))),
        60,
    );
    put("dbip-city-lite-2027-01.mmdb", &fixture_city(epoch(2)), 1);
    put("notes.txt", b"hello", 60);
    let r = files.scan_inbox(now());
    assert_eq!(r.len(), 1, "the fresh city file waits");
    assert!(r[0].1.is_ok());
    assert_eq!(info(&l, "192.0.2.1").as_number, Some(64496));
    assert!(
        files
            .scan_inbox(now() + Duration::seconds(10))
            .iter()
            .any(|(n, r)| n.starts_with("dbip-city") && r.is_ok())
    );
    assert!(
        files.scan_inbox(now() + Duration::seconds(20)).is_empty(),
        "nothing is installed twice"
    );
    put("broken.mmdb", b"half a file", 60);
    assert!(files.scan_inbox(now()).iter().all(|(_, r)| r.is_err()));
    assert!(
        files.scan_inbox(now()).is_empty(),
        "a refused file waits until it changes"
    );
}

fn conn(src: &str, dst: &str, hours: i64) -> Event {
    let mut ev = Event::new("sensor", "sensor1", "conn");
    ev.kind = "ndr.conn".into();
    ev.src_ip = Some(src.into());
    ev.dst_ip = Some(dst.into());
    ev.time = now() + Duration::hours(hours);
    ev
}

fn login(user: &str, from: &str, minutes: i64) -> Event {
    let mut ev = Event::new("syslog", "web1", "Accepted publickey");
    ev.kind = "sshd".into();
    ev.action = Some("login_success".into());
    ev.user = Some(user.into());
    ev.src_ip = Some(from.into());
    ev.time = now() + Duration::minutes(minutes);
    ev
}

struct Bench {
    l: Arc<Locator>,
    e: Enricher,
    d: Detector,
}

impl Bench {
    fn new(cfg: DetectConfig, db: &std::path::Path) -> Bench {
        Bench {
            l: locator(),
            e: Enricher::new(&[]),
            d: Detector::new(rusqlite::Connection::open(db).unwrap(), cfg).unwrap(),
        }
    }

    fn run(&self, mut ev: Event) -> Event {
        let found = self.e.enrich(&self.l, &mut ev);
        self.d.observe(&mut ev, self.e.targets(), &found);
        ev
    }
}

fn tagged(ev: &Event, t: &str) -> bool {
    ev.tags.iter().any(|x| x == t)
}

#[test]
fn denied_countries_tag_inbound_traffic_and_logins_only() {
    let dir = tempfile::tempdir().unwrap();
    let b = Bench::new(
        DetectConfig {
            deny_countries: vec!["jp".into()],
            ..Default::default()
        },
        &dir.path().join("d.db"),
    );
    let ev = b.run(conn("198.51.100.9", "10.0.0.5", 0));
    assert!(tagged(&ev, "geo:denied-country"));
    assert_eq!(ev.fields["geo.denied_country"], "JP");
    assert!(tagged(
        &b.run(login("bob", "198.51.100.9", 0)),
        "geo:denied-country"
    ));
    assert!(
        !tagged(
            &b.run(conn("10.0.0.5", "198.51.100.9", 0)),
            "geo:denied-country"
        ),
        "outbound is not inbound"
    );
    assert!(!tagged(
        &b.run(conn("192.0.2.9", "10.0.0.5", 0)),
        "geo:denied-country"
    ));
}

#[test]
fn a_new_country_is_tagged_only_after_the_learning_period_and_once() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("d.db");
    let off = Bench::new(DetectConfig::default(), &dir.path().join("off.db"));
    off.run(conn("10.0.0.5", "192.0.2.9", 0));
    assert!(
        !tagged(
            &off.run(conn("10.0.0.5", "198.51.100.9", 24 * 8)),
            "geo:new-country"
        ),
        "off by default"
    );
    let cfg = DetectConfig {
        new_country: true,
        new_country_learning_days: 7,
        ..Default::default()
    };
    let b = Bench::new(cfg.clone(), &db);
    assert!(!tagged(
        &b.run(conn("10.0.0.5", "192.0.2.9", 0)),
        "geo:new-country"
    ));
    assert!(
        !tagged(
            &b.run(conn("10.0.0.5", "198.51.100.9", 24)),
            "geo:new-country"
        ),
        "still learning"
    );
    assert!(
        !tagged(
            &b.run(conn("10.0.0.5", "192.0.2.10", 24 * 8)),
            "geo:new-country"
        ),
        "France is known"
    );
    let ev = b.run(conn("10.0.0.5", "203.0.113.200", 24 * 8));
    assert!(tagged(&ev, "geo:new-country"));
    assert_eq!(ev.fields["geo.new_country"], "AU");
    assert!(
        !tagged(
            &b.run(conn("10.0.0.5", "203.0.113.201", 24 * 9)),
            "geo:new-country"
        ),
        "once per country"
    );
    assert!(
        !tagged(
            &b.run(conn("10.0.0.6", "203.0.113.200", 24 * 9)),
            "geo:new-country"
        ),
        "another host starts learning"
    );
    assert!(
        !tagged(
            &b.run(conn("203.0.113.200", "10.0.0.5", 24 * 9)),
            "geo:new-country"
        ),
        "inbound does not count"
    );
    // The baseline survives a restart.
    b.d.flush().unwrap();
    let b2 = Bench::new(cfg, &db);
    assert!(
        !tagged(
            &b2.run(conn("10.0.0.5", "198.51.100.3", 24 * 10)),
            "geo:new-country"
        ),
        "Japan was learned"
    );
    assert!(
        tagged(
            &b2.run(conn("10.0.0.5", "203.0.113.5", 24 * 10)),
            "geo:new-country"
        ),
        "Brazil is new"
    );
}

#[test]
fn impossible_travel_compares_a_users_logins_by_distance_and_time() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("d.db");
    let off = Bench::new(DetectConfig::default(), &dir.path().join("off.db"));
    off.run(login("bob", "192.0.2.10", 0));
    assert!(
        !tagged(
            &off.run(login("bob", "198.51.100.9", 60)),
            "geo:impossible-travel"
        ),
        "off by default"
    );
    let cfg = DetectConfig {
        impossible_travel: true,
        travel_max_speed_kmh: 900.0,
        travel_min_distance_km: 500.0,
        ..Default::default()
    };
    let b = Bench::new(cfg.clone(), &db);
    assert!(!tagged(
        &b.run(login("bob", "192.0.2.10", 0)),
        "geo:impossible-travel"
    ));
    // Paris to Tokyo, about 9700 km, in an hour.
    let ev = b.run(login("Bob", "198.51.100.9", 60));
    assert!(tagged(&ev, "geo:impossible-travel"));
    let km: f64 = ev.fields["geo.travel.distance_km"].parse().unwrap();
    assert!((9_600.0..9_800.0).contains(&km), "{km}");
    assert_eq!(ev.fields["geo.travel.from_country"], "FR");
    assert_eq!(ev.fields["geo.travel.from_ip"], "192.0.2.10");
    assert_eq!(ev.fields["geo.travel.minutes"], "60");
    // Tokyo again, then Paris two days later: a flight, not impossible.
    assert!(!tagged(
        &b.run(login("bob", "198.51.100.10", 90)),
        "geo:impossible-travel"
    ));
    assert!(!tagged(
        &b.run(login("bob", "192.0.2.11", 90 + 2 * 24 * 60)),
        "geo:impossible-travel"
    ));
    // Other users, failures and internal logins are separate.
    assert!(!tagged(
        &b.run(login("alice", "198.51.100.10", 91)),
        "geo:impossible-travel"
    ));
    let mut fail = login("alice", "192.0.2.10", 92);
    fail.action = Some("login_failure".into());
    assert!(!tagged(&b.run(fail), "geo:impossible-travel"));
    assert!(!tagged(
        &b.run(login("alice", "10.0.0.4", 93)),
        "geo:impossible-travel"
    ));
    b.d.flush().unwrap();
    let b2 = Bench::new(cfg, &db);
    assert!(
        tagged(
            &b2.run(login("alice", "203.0.113.5", 120)),
            "geo:impossible-travel"
        ),
        "Tokyo to Sao Paulo in half an hour"
    );
}

#[test]
fn hosting_networks_are_tagged_for_watched_hosts_only() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = DetectConfig {
        hosting_asns: vec![64496],
        hosting_orgs: vec!["vpn".into()],
        hosting_watch: vec!["10.0.9.0/24".into(), "cam1".into()],
        ..Default::default()
    };
    let b = Bench::new(cfg, &dir.path().join("d.db"));
    let ev = b.run(conn("10.0.9.4", "192.0.2.10", 0));
    assert!(tagged(&ev, "geo:hosting-asn"));
    assert_eq!(
        (
            ev.fields["geo.hosting.asn"].as_str(),
            ev.fields["geo.hosting.org"].as_str()
        ),
        ("64496", "Example Hosting SAS")
    );
    assert!(
        tagged(
            &b.run(conn("10.0.9.4", "203.0.113.9", 0)),
            "geo:hosting-asn"
        ),
        "by organisation name"
    );
    assert!(
        !tagged(&b.run(conn("10.0.8.4", "192.0.2.10", 0)), "geo:hosting-asn"),
        "not watched"
    );
    assert!(
        !tagged(
            &b.run(conn("10.0.9.4", "198.51.100.1", 0)),
            "geo:hosting-asn"
        ),
        "not hosting"
    );
    let mut cam = conn("10.0.7.4", "192.0.2.10", 0);
    cam.host = "CAM1".into();
    assert!(
        tagged(&b.run(cam), "geo:hosting-asn"),
        "watched by host name"
    );
}

#[test]
fn traffic_sums_by_country_place_and_as_per_direction() {
    let l = locator();
    let e = Enricher::new(&[]);
    let mut t = Traffic::default();
    let all = MapFilter {
        inbound: true,
        outbound: true,
        ..Default::default()
    };
    let mut out = conn("10.0.0.5", "192.0.2.10", 0);
    out.fields.insert("network.bytes_out".into(), "1000".into());
    out.fields.insert("network.bytes_in".into(), "500".into());
    out.fields.insert("network.protocol".into(), "tls".into());
    // One stored with its geo, one enriched now from the database.
    e.enrich(&l, &mut out);
    t.add(&out, &e, &l, &all);
    t.add(&conn("198.51.100.4", "10.0.0.5", 0), &e, &l, &all);
    t.add(&conn("10.0.0.5", "10.0.0.6", 0), &e, &l, &all);
    let r = t.finish();
    assert_eq!((r.events, r.located), (2, 2));
    let fr = r.countries.iter().find(|c| c.iso == "FR").unwrap();
    assert_eq!((fr.conns_out, fr.bytes_out, fr.conns_in), (1, 1500, 0));
    let jp = r.countries.iter().find(|c| c.iso == "JP").unwrap();
    assert_eq!((jp.conns_in, jp.name.as_str()), (1, "Japan"));
    assert!(
        r.points
            .iter()
            .any(|p| p.city == "Paris" && p.outbound == 1)
    );
    assert_eq!(r.top_asns.len(), 2);
    let mut only = Traffic::default();
    only.add(
        &out,
        &e,
        &l,
        &MapFilter {
            outbound: true,
            protocol: Some("dns".into()),
            ..Default::default()
        },
    );
    only.add(
        &conn("198.51.100.4", "10.0.0.5", 0),
        &e,
        &l,
        &MapFilter {
            outbound: true,
            ..Default::default()
        },
    );
    assert_eq!(
        only.finish().events,
        0,
        "the protocol and direction filters apply"
    );
    let mut host = Traffic::default();
    host.add(
        &out,
        &e,
        &l,
        &MapFilter {
            inbound: true,
            outbound: true,
            host: Some("10.0.0.9".into()),
            ..Default::default()
        },
    );
    assert_eq!(host.finish().events, 0);
}

#[test]
fn geoip_attributes_answer_by_name() {
    let l = locator();
    assert_eq!(l.attribute("192.0.2.10", "country").as_deref(), Some("FR"));
    assert_eq!(l.attribute("192.0.2.10", "city").as_deref(), Some("Paris"));
    assert_eq!(l.attribute("192.0.2.10", "asn").as_deref(), Some("64496"));
    assert_eq!(
        l.attribute("192.0.2.10", "as_org").as_deref(),
        Some("Example Hosting SAS")
    );
    assert_eq!(l.attribute("192.0.2.10", "lat").as_deref(), Some("48.8566"));
    assert_eq!(
        l.attribute("192.0.2.10", "network").as_deref(),
        Some("public")
    );
    assert_eq!(
        l.attribute("10.0.0.1", "network").as_deref(),
        Some("internal")
    );
    assert_eq!(l.attribute("10.0.0.1", "country"), None);
    assert_eq!(l.attribute("192.0.2.10", "nonsense"), None);
    assert_eq!(l.attribute("not an ip", "country"), None);
}

#[test]
fn asn_only_and_city_only_answers_merge() {
    let l = Locator::new(Ranges::new(false, vec![]), 8);
    l.swap(
        Slot::Asn,
        Some(Arc::new(
            GeoDb::from_bytes(fixture_asn(epoch(1)), now()).unwrap(),
        )),
    );
    let g = info(&l, "198.51.100.1");
    assert_eq!((g.as_number, g.country_iso_code), (Some(64497), None));
    let mut w = Writer::new("DBIP-ASN-Lite", "x", epoch(1));
    w.insert(
        "8.8.8.0/24".parse().unwrap(),
        &asn_record(15169, "Google LLC"),
    );
    w.insert(
        "2001:4860::/32".parse().unwrap(),
        &asn_record(15169, "Google LLC"),
    );
    let db = GeoDb::from_bytes(w.build(), now()).unwrap();
    assert_eq!(
        db.asn(ip("2001:4860:4860::8888")).unwrap().number,
        Some(15169)
    );
    assert_eq!(distance_km((0.0, 0.0), (0.0, 0.0)), 0.0);
}
