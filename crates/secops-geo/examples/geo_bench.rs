//! Ingest throughput with and without geo enrichment, on a mix shaped like the
//! estate's traffic: sshd logins and failures, firewall drops, sensor
//! connections and endpoint connections, over a pool of public addresses
//! where a few are frequent (scanners, CDNs) and most are rare.
//!
//! Each run measures the parsers alone, the parsers plus geo, and both again
//! with the store indexing the events (the writer's real work). Real DB-IP or
//! GeoLite2 files can be given; otherwise a synthetic database is built.
//!
//! cargo run --release -p secops-geo --example geo_bench -- [events] [city.mmdb[.gz]] [asn.mmdb[.gz]]

use secops_core::Event;
use secops_geo::{Detector, Enricher, GeoDb, Locator, Ranges, Slot};
use secops_ingest::Processor;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;
use time::OffsetDateTime;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn load(path: &str) -> Arc<GeoDb> {
    let bytes = secops_geo::files::unpack(std::fs::read(path).expect("reading the database"))
        .expect("unpacking");
    let t = Instant::now();
    let db = GeoDb::from_bytes(bytes, OffsetDateTime::now_utc()).expect("a usable database");
    eprintln!(
        "loaded {} ({}, built {}) in {:?}",
        path,
        db.info.database_type,
        db.info.built.date(),
        t.elapsed()
    );
    Arc::new(db)
}

fn mix(n: usize, pool: &[IpAddr], rng: &mut Rng) -> Vec<Event> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        // Skewed: the cube of a uniform number favours the start of the pool.
        let u = rng.unit();
        let ip = pool[((u * u * u) * pool.len() as f64) as usize % pool.len()];
        let inside = format!("10.0.10.{}", 10 + rng.next() % 60);
        let ev = match i % 20 {
            0..=6 => {
                let mut e = Event::new(
                    "syslog",
                    "web1",
                    &format!(
                        "Failed password for root from {ip} port {} ssh2",
                        30000 + i % 30000
                    ),
                );
                e.process = Some("sshd".into());
                e
            }
            7 => {
                let mut e = Event::new(
                    "syslog",
                    "web1",
                    &format!("Accepted publickey for alice from {ip} port 40122 ssh2"),
                );
                e.process = Some("sshd".into());
                e
            }
            8..=11 => {
                let mut e = Event::new(
                    "syslog",
                    "gw",
                    &format!(
                        "[nft-drop] IN=eth0 OUT= SRC={ip} DST=10.0.10.1 LEN=60 TTL=52 PROTO=TCP SPT=44321 DPT=23 SYN"
                    ),
                );
                e.process = Some("kernel".into());
                e
            }
            12..=17 => {
                let mut e = Event::new("sensor", "sensor1", "conn");
                e.kind = "ndr.conn".into();
                e.src_ip = Some(inside);
                e.dst_ip = Some(ip.to_string());
                for (k, v) in [
                    ("network.transport", "tcp"),
                    ("network.protocol", "tls"),
                    ("destination.port", "443"),
                    ("network.bytes_out", "1830"),
                    ("network.bytes_in", "40210"),
                    ("conn.state", "SF"),
                ] {
                    e.fields.insert(k.into(), v.into());
                }
                e
            }
            _ => {
                let mut e = Event::new("agent", "web1", "connect");
                e.kind = "edr.network".into();
                e.action = Some("connection_open".into());
                e.src_ip = Some(inside);
                e.dst_ip = Some(ip.to_string());
                e
            }
        };
        out.push(ev);
    }
    out
}

fn rate(n: usize, secs: f64) -> String {
    format!("{:>9.0} events/s", n as f64 / secs)
}

fn run(
    label: &str,
    events: &[Event],
    geo: Option<(&Locator, &Enricher, &Detector)>,
    store: bool,
) -> f64 {
    let p = Processor::default();
    let dir = tempfile::tempdir().expect("temp dir");
    let st =
        store.then(|| secops_store::Store::open(dir.path().join("events"), 30).expect("store"));
    let input = events.to_vec();
    let t = Instant::now();
    for chunk in input.chunks(2000) {
        let mut batch: Vec<Event> = chunk.iter().cloned().filter_map(|e| p.process(e)).collect();
        if let Some((l, e, d)) = geo {
            for ev in &mut batch {
                let found = e.enrich(l, ev);
                d.observe(ev, e.targets(), &found);
            }
        }
        if let Some(s) = &st {
            s.append(&batch).expect("append");
            s.commit().expect("commit");
        }
    }
    let secs = t.elapsed().as_secs_f64();
    println!("{label:<44} {}  ({:.2} s)", rate(events.len(), secs), secs);
    secs
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let n: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(200_000);
    let locator = Locator::new(Ranges::default(), secops_geo::DEFAULT_CACHE);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let pool: Vec<IpAddr> = match (args.get(2), args.get(3)) {
        (Some(city), asn) => {
            locator.swap(Slot::Location, Some(load(city)));
            if let Some(a) = asn {
                locator.swap(Slot::Asn, Some(load(a)));
            }
            (0..20_000)
                .map(|_| {
                    loop {
                        let ip = IpAddr::V4(Ipv4Addr::from_bits(rng.next() as u32));
                        if !Ranges::default().is_internal(ip) {
                            break ip;
                        }
                    }
                })
                .collect()
        }
        (None, _) => {
            let (bytes, probes) = secops_geo::writer::synthetic_city(
                200_000,
                OffsetDateTime::now_utc().unix_timestamp() as u64,
            );
            locator.swap(
                Slot::Location,
                Some(Arc::new(
                    GeoDb::from_bytes(bytes, OffsetDateTime::now_utc()).expect("synthetic"),
                )),
            );
            eprintln!("synthetic database with 200000 networks");
            probes.into_iter().step_by(10).take(20_000).collect()
        }
    };
    let events = mix(n, &pool, &mut rng);
    let enricher = Enricher::new(&[]);
    let dir = tempfile::tempdir().expect("temp dir");
    let detector = Detector::new(
        rusqlite::Connection::open(dir.path().join("g.db")).expect("db"),
        secops_geo::DetectConfig {
            deny_countries: vec!["KP".into()],
            hosting_asns: vec![14061, 16276, 24940],
            hosting_watch: vec!["10.0.10.0/26".into()],
            ..Default::default()
        },
    )
    .expect("detector");
    println!(
        "{n} events, {} distinct public addresses in the pool",
        pool.len()
    );
    let a = run("parsers", &events, None, false);
    let b = run(
        "parsers + geo enrichment and detections",
        &events,
        Some((&locator, &enricher, &detector)),
        false,
    );
    let c = run("parsers + store", &events, None, true);
    let d = run(
        "parsers + geo + store",
        &events,
        Some((&locator, &enricher, &detector)),
        true,
    );
    let s = locator.stats();
    println!(
        "geo adds {:.2} us per event; lookups {}, cache hits {} ({:.0}%), internal {}, located {}",
        (b - a) / n as f64 * 1e6,
        s.lookups,
        s.cache_hits,
        100.0 * s.cache_hits as f64 / (s.lookups - s.internal).max(1) as f64,
        s.internal,
        s.found
    );
    println!(
        "with the store, geo costs {:.1}% of throughput",
        100.0 * (1.0 - c / d)
    );
}
