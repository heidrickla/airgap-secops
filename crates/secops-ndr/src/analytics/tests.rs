use super::*;
use proptest::prelude::*;

const T0: i64 = 1_800_000_000;

fn at(t: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(t).unwrap()
}

fn cfg(learning_days: u32) -> AnalyticsConfig {
    AnalyticsConfig {
        known_good: parse_nets(&["192.0.2.123".into()]).unwrap(),
        thresholds: Thresholds {
            learning_days,
            ..Thresholds::default()
        },
        ..AnalyticsConfig::default()
    }
}

fn ev(kind: &str, t: i64, src: &str, dst: &str, fields: &[(&str, &str)]) -> Event {
    let mut e = Event::new("sensor", "s1", "");
    e.kind = kind.into();
    e.time = at(t);
    e.received = at(t);
    if !src.is_empty() {
        e.src_ip = Some(src.into());
    }
    if !dst.is_empty() {
        e.dst_ip = Some(dst.into());
    }
    for (k, v) in fields {
        e.fields.insert((*k).into(), (*v).into());
    }
    e
}

fn conn(t: i64, src: &str, dst: &str, port: u16, out: u64, inb: u64) -> Event {
    let port = port.to_string();
    let out = out.to_string();
    let inb = inb.to_string();
    ev(
        "ndr.conn",
        t,
        src,
        dst,
        &[
            ("destination.port", &port),
            ("network.transport", "tcp"),
            ("network.bytes_out", &out),
            ("network.bytes_in", &inb),
            ("network.packets_in", "3"),
            ("conn.state", "SF"),
        ],
    )
}

fn rules(alerts: &[Alert]) -> Vec<&str> {
    alerts.iter().map(|a| a.rule_id.as_str()).collect()
}

fn feed(na: &NetAnalytics, events: &[Event]) -> Vec<Alert> {
    events.iter().flat_map(|e| na.observe(e).unwrap()).collect()
}

#[test]
fn beacons_score_and_alert_on_tick_but_not_for_known_good() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    for i in 0..20 {
        let t = T0 + i * 60 + (i % 3);
        na.observe(&conn(t, "10.0.0.5", "203.0.113.9", 8443, 400, 900))
            .unwrap();
        na.observe(&conn(t, "10.0.0.5", "192.0.2.123", 8443, 400, 900))
            .unwrap();
    }
    let alerts = na.tick(at(T0 + 1300)).unwrap();
    assert_eq!(rules(&alerts), ["ndr.beacon"]);
    let a = &alerts[0];
    assert!(a.summary.contains("203.0.113.9:8443/tcp"), "{}", a.summary);
    assert!(a.techniques.iter().any(|t| t.id == "T1071"));
    let list = na.beacons(80.0, 10);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].count, 20);
    assert!((list[0].interval_s - 60.0).abs() < 1.5);
    assert!(list[0].alerted);
    // Scored once a day per pair.
    na.observe(&conn(T0 + 1260, "10.0.0.5", "203.0.113.9", 8443, 400, 900))
        .unwrap();
    assert!(na.tick(at(T0 + 1400)).unwrap().is_empty());
}

/// A sensor or flow record of a connection from a fixed source port, so every record of the
/// pair has the same Community ID.
fn fixed_port(kind: &str, t: i64, dst: &str, secs: i64) -> Event {
    let ms = (secs * 1000).to_string();
    ev(
        kind,
        t,
        "10.0.0.5",
        dst,
        &[
            ("destination.port", "3478"),
            ("network.transport", "udp"),
            ("network.bytes_out", "68"),
            ("network.community_id", "1:fixed"),
            ("conn.duration_ms", &ms),
        ],
    )
}

#[test]
fn a_reused_source_port_keeps_the_real_interval() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    // Probes every 5 minutes or so. Folding all records of one Community ID within half an
    // hour would report a beacon every 31 to 36 minutes that nobody sent.
    for i in 0..120 {
        let t = T0 + i * 310 + (i * 7) % 20;
        na.observe(&fixed_port("ndr.conn", t, "203.0.113.9", 0))
            .unwrap();
    }
    na.tick(at(T0 + 120 * 310)).unwrap();
    let b = &na.beacons(0.0, 10)[0];
    assert_eq!(b.count, 120);
    assert!((b.interval_s - 310.0).abs() < 10.0, "{}", b.explain);
}

#[test]
fn irregular_traffic_from_one_source_port_is_no_beacon() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    let mut t = T0;
    let mut x: i64 = 12345;
    for _ in 0..600 {
        x = (x * 1_103_515_245 + 12345) % 2_147_483_648;
        t += 61 + x % 400;
        na.observe(&fixed_port("ndr.flow", t, "203.0.113.9", 0))
            .unwrap();
    }
    let alerts = na.tick(at(t + 10)).unwrap();
    assert!(alerts.is_empty(), "{}", alerts[0].summary);
}

#[test]
fn one_long_connection_reported_in_parts_is_one_connection() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    // A NetFlow exporter cuts a two-day connection every 30 minutes; a sensor repeats its start.
    for i in 0..96 {
        na.observe(&fixed_port("ndr.flow", T0 + i * 1800, "203.0.113.9", 1799))
            .unwrap();
        na.observe(&fixed_port("ndr.conn", T0, "198.51.100.7", (i + 1) * 1800))
            .unwrap();
    }
    assert!(na.tick(at(T0 + 96 * 1800)).unwrap().is_empty());
    assert!(na.beacons(0.0, 10).iter().all(|b| b.count == 1));
}

#[test]
fn broadcasts_are_not_external_destinations() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    let mut alerts = Vec::new();
    for i in 0..20 {
        let e = conn(
            T0 + i * 3600,
            "10.0.0.5",
            "255.255.255.255",
            10001,
            900_000_000,
            0,
        );
        alerts.extend(na.observe(&e).unwrap());
    }
    alerts.extend(na.tick(at(T0 + 20 * 3600)).unwrap());
    assert_eq!(rules(&alerts), ["ndr.new-device"]);
}

#[test]
fn beacons_are_held_while_learning_and_alert_after() {
    let na = NetAnalytics::in_memory(cfg(1)).unwrap();
    for i in 0..20 {
        na.observe(&conn(
            T0 + i * 3600,
            "10.0.0.5",
            "203.0.113.9",
            8443,
            400,
            900,
        ))
        .unwrap();
    }
    let held = na.tick(at(T0 + 19 * 3600 + 10)).unwrap();
    assert!(held.is_empty(), "held while learning: {:?}", rules(&held));
    assert_eq!(na.beacons(80.0, 10).len(), 1, "still scored and listed");
    assert!(!na.beacons(80.0, 10)[0].alerted);
    // Still beaconing once the one learning day is over: it alerts.
    for i in 20..30 {
        na.observe(&conn(
            T0 + i * 3600,
            "10.0.0.5",
            "203.0.113.9",
            8443,
            400,
            900,
        ))
        .unwrap();
    }
    assert_eq!(
        rules(&na.tick(at(T0 + 29 * 3600 + 10)).unwrap()),
        ["ndr.beacon"]
    );
    // The hold can be turned off.
    let mut c = cfg(1);
    c.thresholds.hold_beacons_while_learning = false;
    let na = NetAnalytics::in_memory(c).unwrap();
    for i in 0..20 {
        na.observe(&conn(
            T0 + i * 60,
            "10.0.0.5",
            "203.0.113.9",
            8443,
            400,
            900,
        ))
        .unwrap();
    }
    assert_eq!(rules(&na.tick(at(T0 + 1300)).unwrap()), ["ndr.beacon"]);
}

#[test]
fn extra_known_good_networks_join_the_configured_ones() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    na.set_extra_known_good(parse_nets(&["203.0.113.0/24".into()]).unwrap());
    assert_eq!(na.known_good().len(), 2);
    for i in 0..20 {
        na.observe(&conn(
            T0 + i * 60,
            "10.0.0.5",
            "203.0.113.9",
            8443,
            400,
            900,
        ))
        .unwrap();
    }
    assert!(na.tick(at(T0 + 1300)).unwrap().is_empty());
    na.set_extra_known_good(Vec::new());
    assert_eq!(na.known_good().len(), 1, "replaced, not added to");
}

#[test]
fn endpoint_connections_feed_beacons_and_destinations() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    let mut alerts = Vec::new();
    for i in 0..15 {
        let mut e = ev(
            "edr.network",
            T0 + i * 300,
            "10.0.0.7",
            "198.51.100.4",
            &[
                ("destination.port", "4444"),
                ("network.transport", "tcp"),
                ("network.direction", "outbound"),
            ],
        );
        e.action = Some("connection_open".into());
        alerts.extend(na.observe(&e).unwrap());
    }
    assert_eq!(rules(&alerts), ["ndr.new-device", "ndr.new-destination"]);
    let alerts = na.tick(at(T0 + 5000)).unwrap();
    assert_eq!(rules(&alerts), ["ndr.beacon"]);
    assert!(alerts[0].summary.contains("4444"));
    // Inbound endpoint records are not outbound activity.
    let mut e = ev(
        "edr.network",
        T0,
        "198.51.100.9",
        "10.0.0.7",
        &[("network.direction", "inbound")],
    );
    e.action = Some("connection_open".into());
    assert!(na.observe(&e).unwrap().is_empty());
}

#[test]
fn new_destinations_wait_for_learning_skip_web_and_are_rate_limited() {
    let na = NetAnalytics::in_memory(cfg(7)).unwrap();
    assert!(
        na.observe(&conn(T0, "10.0.0.5", "198.51.100.1", 22, 10, 10))
            .unwrap()
            .is_empty()
    );
    let later = T0 + 8 * 86_400;
    let mut alerts = Vec::new();
    for i in 0..10u8 {
        alerts.extend(
            na.observe(&conn(
                later,
                "10.0.0.5",
                &format!("198.51.100.{}", 10 + i),
                22,
                10,
                10,
            ))
            .unwrap(),
        );
    }
    alerts.extend(
        na.observe(&conn(later, "10.0.0.5", "198.51.100.200", 443, 10, 10))
            .unwrap(),
    );
    alerts.extend(
        na.observe(&conn(later, "10.0.0.5", "198.51.100.1", 22, 10, 10))
            .unwrap(),
    );
    assert_eq!(rules(&alerts), ["ndr.new-destination"; 5]);
}

#[test]
fn dns_tunnel_nxdomain_storm_and_enrichment() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    let mut alerts = Vec::new();
    for i in 0..200u32 {
        let name = format!(
            "{:x}{:x}.{:x}.t.evil-tunnel.example",
            i.wrapping_mul(2_654_435_761),
            i * 7919 + 13,
            i * 31
        );
        alerts.extend(
            na.observe(&ev(
                "ndr.dns",
                T0 + i64::from(i),
                "10.0.0.5",
                "10.0.0.1",
                &[("dns.question.name", &name), ("dns.question.type", "TXT")],
            ))
            .unwrap(),
        );
    }
    // Ordinary browsing under many domains does not count.
    for i in 0..200 {
        let name = format!("www.site{i}.example");
        alerts.extend(
            na.observe(&ev(
                "ndr.dns",
                T0 + i,
                "10.0.0.6",
                "10.0.0.1",
                &[
                    ("dns.question.name", &name),
                    ("dns.response_code", "NOERROR"),
                ],
            ))
            .unwrap(),
        );
    }
    assert_eq!(rules(&alerts), ["ndr.dns-tunnel"]);
    assert!(alerts[0].summary.contains("evil-tunnel.example"));
    assert!(
        alerts[0]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain)
    );

    let mut storm = Vec::new();
    for i in 0..60 {
        let name = format!("q{i}x7rk.example{i}.net");
        storm.extend(
            na.observe(&ev(
                "ndr.dns",
                T0 + i,
                "10.0.0.8",
                "10.0.0.1",
                &[
                    ("dns.question.name", &name),
                    ("dns.response_code", "NXDOMAIN"),
                ],
            ))
            .unwrap(),
        );
    }
    assert_eq!(rules(&storm), ["ndr.dns-nxdomain"]);

    let mut e = ev(
        "ndr.dns",
        T0,
        "10.0.0.5",
        "10.0.0.1",
        &[("dns.question.name", "aGVsbG8gd29ybGQ.data.newsite.example")],
    );
    na.enrich(&mut e).unwrap();
    assert_eq!(
        e.fields["dns.question.registered_domain"],
        "newsite.example"
    );
    assert!(e.fields["dns.question.entropy"].parse::<f64>().unwrap() > 3.0);
    assert_eq!(e.tags, [TAG_NEW_DOMAIN]);
    let mut again = e.clone();
    again.tags.clear();
    na.enrich(&mut again).unwrap();
    assert!(again.tags.is_empty(), "only the first lookup is new");
    let mut local = ev(
        "ndr.dns",
        T0,
        "10.0.0.5",
        "10.0.0.1",
        &[("dns.question.name", "printer.local")],
    );
    na.enrich(&mut local).unwrap();
    assert!(!local.fields.contains_key("dns.question.registered_domain"));
}

#[test]
fn internal_sweeps_and_port_scans() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    let mut events = Vec::new();
    for i in 1..=70 {
        events.push(conn(
            T0 + i,
            "10.0.0.66",
            &format!("10.0.1.{i}"),
            445,
            60,
            0,
        ));
    }
    for p in 1..=120 {
        events.push(conn(T0 + 100, "10.0.0.67", "10.0.0.9", p, 60, 0));
    }
    // Spread out over time, the same count is no scan.
    for i in 1..=70 {
        events.push(conn(
            T0 + i * 600,
            "10.0.0.68",
            &format!("10.0.2.{i}"),
            445,
            60,
            0,
        ));
    }
    let alerts = feed(&na, &events);
    let mut r = rules(&alerts);
    r.retain(|r| *r != "ndr.new-device");
    assert_eq!(r, ["ndr.internal-scan", "ndr.port-scan"]);
}

#[test]
fn large_outbound_against_the_hosts_own_baseline() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    let mut alerts = Vec::new();
    for h in 0..60 {
        alerts.extend(
            na.observe(&conn(
                T0 + h * 3600,
                "10.0.0.5",
                "198.51.100.7",
                443,
                5 << 20,
                1000,
            ))
            .unwrap(),
        );
    }
    assert!(!rules(&alerts).contains(&"ndr.large-outbound"));
    let t = T0 + 60 * 3600;
    let mut big = Vec::new();
    for i in 0..10 {
        big.extend(
            na.observe(&conn(
                t + i,
                "10.0.0.5",
                "198.51.100.7",
                443,
                100 << 20,
                1000,
            ))
            .unwrap(),
        );
    }
    let r: Vec<&str> = rules(&big)
        .into_iter()
        .filter(|r| *r == "ndr.large-outbound")
        .collect();
    assert_eq!(r, ["ndr.large-outbound"], "alerts once in the hour");
    // Another host with no baseline does not alert.
    assert!(
        !rules(
            &na.observe(&conn(t, "10.0.0.9", "198.51.100.7", 443, 900 << 20, 0))
                .unwrap()
        )
        .contains(&"ndr.large-outbound")
    );
}

#[test]
fn tls_findings_rare_ja4_and_certificates() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    let tls = |sni: &str, fields: &[(&str, &str)]| {
        let mut f = vec![
            ("tls.client.ja4", "t13d1516h2_8daaf6152771_e5627efa2ab1"),
            ("tls.client.server_name", sni),
        ];
        f.extend_from_slice(fields);
        ev("ndr.tls", T0 + 10, "10.0.0.5", "198.51.100.20", &f)
    };
    let a = na
        .observe(&tls(
            "api.example.com",
            &[
                ("tls.server.x509.subject", "CN=api.example.com"),
                ("tls.server.x509.alternative_names", "api.example.com"),
                ("tls.server.x509.sha256", "aa"),
                ("tls.server.x509.not_after", "2030-01-01T00:00:00Z"),
            ],
        ))
        .unwrap();
    assert_eq!(rules(&a), ["ndr.rare-ja4"]);
    let a = na
        .observe(&tls(
            "bank.example",
            &[
                ("tls.server.x509.subject", "CN=localhost"),
                ("tls.server.self_signed", "true"),
                ("tls.server.x509.sha256", "bb"),
                ("tls.server.x509.not_after", "2020-01-01T00:00:00Z"),
            ],
        ))
        .unwrap();
    assert_eq!(
        rules(&a),
        [
            "ndr.cert-self-signed",
            "ndr.cert-expired",
            "ndr.cert-mismatch"
        ]
    );
    // The same certificate on the same server alerts once.
    let a = na
        .observe(&tls(
            "bank.example",
            &[
                ("tls.server.x509.subject", "CN=localhost"),
                ("tls.server.self_signed", "true"),
                ("tls.server.x509.sha256", "bb"),
            ],
        ))
        .unwrap();
    assert!(a.is_empty());
}

#[test]
fn cleartext_credentials_alert_once_a_day() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    let mut n = ev(
        "ndr.notice",
        T0,
        "10.0.0.5",
        "10.0.0.9",
        &[
            ("notice.name", "cleartext-credentials"),
            ("credential.protocol", "ftp"),
        ],
    );
    n.user = Some("alice".into());
    let a = na.observe(&n).unwrap();
    assert_eq!(rules(&a), ["ndr.cleartext-credentials"]);
    assert!(a[0].summary.contains("alice") && a[0].risk == 25);
    assert!(na.observe(&n).unwrap().is_empty());
}

#[test]
fn inventory_from_dhcp_connections_and_http_and_it_persists() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("ndr.db");
    let na = NetAnalytics::new(Connection::open(&db).unwrap(), cfg(7)).unwrap();
    let dhcp = ev(
        "ndr.dhcp",
        T0,
        "0.0.0.0",
        "255.255.255.255",
        &[
            ("source.mac", "B8:27:EB:01:02:03"),
            ("dhcp.assigned_ip", "10.0.0.50"),
            ("dhcp.hostname", "kitchen-pi"),
            ("dhcp.vendor_class", "dhcpcd-9.4.1"),
            ("dhcp.message_type", "ACK"),
        ],
    );
    assert!(
        na.observe(&dhcp).unwrap().is_empty(),
        "learning: no new-device yet"
    );
    let mut c = conn(T0 + 5, "10.0.0.5", "10.0.0.50", 22, 100, 100);
    c.fields
        .insert("destination.mac".into(), "b8:27:eb:01:02:03".into());
    na.observe(&c).unwrap();
    na.observe(&ev(
        "ndr.http",
        T0 + 6,
        "10.0.0.50",
        "198.51.100.1",
        &[("user_agent.original", "curl/8.5.0")],
    ))
    .unwrap();
    let a = na.asset("b8:27:eb:01:02:03", at(T0)).unwrap();
    assert_eq!(a.hostname.as_deref(), Some("kitchen-pi"));
    assert_eq!(a.vendor.as_deref(), Some("Raspberry Pi"));
    assert_eq!(a.os.as_deref(), Some("Linux"));
    assert_eq!(a.ip.as_deref(), Some("10.0.0.50"));
    assert_eq!(a.services, ["tcp/22"]);
    assert_eq!(a.user_agents, ["curl/8.5.0"]);
    assert!(!a.new);
    assert_eq!(
        na.asset("10.0.0.50", at(T0)).unwrap().id,
        a.id,
        "found by address too"
    );
    assert_eq!(na.assets("kitchen", false, 10, at(T0)).len(), 1);
    // External addresses are never assets.
    assert!(na.asset("198.51.100.1", at(T0)).is_none());

    // After learning, a new MAC is a new device and shows as new.
    let later = T0 + 8 * 86_400;
    let mut d2 = dhcp.clone();
    d2.time = at(later);
    d2.received = at(later);
    d2.fields
        .insert("source.mac".into(), "3c:22:fb:aa:bb:cc".into());
    d2.fields
        .insert("dhcp.assigned_ip".into(), "10.0.0.77".into());
    d2.fields
        .insert("dhcp.hostname".into(), "unknown-laptop".into());
    let alerts = na.observe(&d2).unwrap();
    assert_eq!(rules(&alerts), ["ndr.new-device"]);
    assert!(alerts[0].summary.contains("unknown-laptop"));
    assert_eq!(na.assets("", true, 10, at(later)).len(), 1);
    assert_eq!(na.counts(at(later)).new_assets, 1);

    for i in 0..12 {
        na.observe(&conn(
            T0 + i * 60,
            "10.0.0.5",
            "203.0.113.9",
            8443,
            400,
            900,
        ))
        .unwrap();
    }
    na.tick(at(later)).unwrap();
    drop(na);
    let na = NetAnalytics::new(Connection::open(&db).unwrap(), cfg(7)).unwrap();
    assert_eq!(
        na.asset("10.0.0.50", at(later))
            .unwrap()
            .hostname
            .as_deref(),
        Some("kitchen-pi")
    );
    assert_eq!(na.beacons(0.0, 10).len(), 1);
    // The learning start survived the restart: a new device still alerts.
    let mut d3 = d2.clone();
    d3.fields
        .insert("source.mac".into(), "3c:22:fb:aa:bb:dd".into());
    d3.fields
        .insert("dhcp.assigned_ip".into(), "10.0.0.78".into());
    assert_eq!(rules(&na.observe(&d3).unwrap()), ["ndr.new-device"]);
}

#[test]
fn a_gateway_mac_does_not_swallow_remote_addresses() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    for i in 1..=20 {
        let mut c = conn(T0 + i, &format!("10.9.0.{i}"), "198.51.100.1", 22, 1, 1);
        c.fields
            .insert("source.mac".into(), "74:ac:b9:00:00:01".into());
        na.observe(&c).unwrap();
    }
    let gw = na.asset("74:ac:b9:00:00:01", at(T0)).unwrap();
    assert!(gw.ips.len() <= ROUTER_IPS);
    assert_eq!(na.asset("10.9.0.20", at(T0)).unwrap().id, "ip:10.9.0.20");
}

proptest! {
    #[test]
    fn arbitrary_events_never_panic(
        kind in prop::sample::select(vec!["ndr.conn", "ndr.flow", "ndr.dns", "ndr.tls", "ndr.dhcp", "ndr.arp", "ndr.notice", "edr.network", "zeek.conn", "ndr.http"]),
        src in prop::option::of("[0-9a-f.:]{0,20}"),
        dst in prop::option::of("[0-9a-f.:]{0,20}"),
        vals in prop::collection::vec(("[a-z_.]{1,30}", ".{0,40}"), 0..8),
        dt in -100_000i64..100_000,
    ) {
        let na = NetAnalytics::in_memory(cfg(0)).unwrap();
        let mut e = ev(kind, T0 + dt, "", "", &[]);
        e.src_ip = src;
        e.dst_ip = dst;
        for (k, v) in vals {
            e.fields.insert(k, v);
        }
        for k in ["destination.port", "network.bytes_out", "source.mac", "dns.question.name", "tls.server.x509.not_after"] {
            e.fields.entry(k.into()).or_insert_with(|| "zz".into());
        }
        let mut e2 = e.clone();
        na.enrich(&mut e2).unwrap();
        na.observe(&e2).unwrap();
        na.tick(at(T0 + dt + 3600)).unwrap();
    }
}

const HA: &str = "10.0.0.5";
const CLOUD: &str = "203.0.113.9";

fn dns_answer(t: i64, client: &str, name: &str, qtype: &str, answers: &str) -> Event {
    ev(
        "ndr.dns",
        t,
        client,
        "10.0.0.1",
        &[
            ("dns.question.name", name),
            ("dns.question.type", qtype),
            ("dns.response_code", "NOERROR"),
            ("dns.answers", answers),
        ],
    )
}

/// The TLS record of a connection; an empty `sni` is a client hello without a name.
fn tls_hello(t: i64, dst: &str, sni: &str) -> Event {
    ev(
        "ndr.tls",
        t,
        HA,
        dst,
        &[
            ("destination.port", "443"),
            ("network.transport", "tcp"),
            ("tls.client.ja4", "t13d1516h2_8daaf6152771_e5627efa2ab1"),
            ("tls.client.server_name", sni),
        ],
    )
}

/// `n` connections a minute apart from `t`, each asking for one of `names` in turn.
fn https(na: &NetAnalytics, t: i64, n: usize, dst: &str, names: &[&str]) {
    for i in 0..n {
        let t = t + i as i64 * 60;
        if !names.is_empty() {
            na.observe(&tls_hello(t, dst, names[i % names.len()]))
                .unwrap();
        }
        na.observe(&conn(t, HA, dst, 443, 400, 900)).unwrap();
    }
}

fn beacon_alert(na: &NetAnalytics, now: i64) -> Alert {
    let alerts = na.tick(at(now)).unwrap();
    assert_eq!(rules(&alerts), ["ndr.beacon"]);
    alerts.into_iter().next().unwrap()
}

#[test]
fn a_beacon_carries_the_server_name_dns_confirmed() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    // The answer names the address through a CNAME; case and a final dot do not matter.
    na.observe(&dns_answer(
        T0 - 5,
        HA,
        "API.cloud.example.",
        "A",
        "lb.cdn.example,203.0.113.8,203.0.113.9",
    ))
    .unwrap();
    https(&na, T0, 20, CLOUD, &["api.cloud.example"]);
    let a = beacon_alert(&na, T0 + 1300);
    assert_eq!(a.server_name.as_deref(), Some("api.cloud.example"));
    assert!(
        a.summary.starts_with("10.0.0.5 to 203.0.113.9:443/tcp: "),
        "{}",
        a.summary
    );
    assert!(
        a.summary
            .ends_with(", server api.cloud.example confirmed by DNS"),
        "{}",
        a.summary
    );
    assert_eq!(a.entities.len(), 2, "the entities stay the two addresses");
    let b = &na.beacons(80.0, 10)[0];
    assert_eq!(b.server_name.as_deref(), Some("api.cloud.example"));
    assert!(b.claimed_names.is_empty());
}

#[test]
fn a_name_of_the_cname_chain_is_confirmed_too() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    na.observe(&dns_answer(
        T0 - 5,
        HA,
        "api.cloud.example",
        "A",
        "lb.cdn.example,203.0.113.9",
    ))
    .unwrap();
    https(&na, T0, 20, CLOUD, &["lb.cdn.example"]);
    let a = beacon_alert(&na, T0 + 1300);
    assert_eq!(a.server_name.as_deref(), Some("lb.cdn.example"));
}

/// Feeds one lookup and a beacon that sends `api.cloud.example`, and returns its alert.
fn beacon_after(lookup: Option<Event>) -> (Alert, BeaconView) {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    if let Some(e) = lookup {
        na.observe(&e).unwrap();
    }
    https(&na, T0, 20, CLOUD, &["api.cloud.example"]);
    let a = beacon_alert(&na, T0 + 1300);
    (a, na.beacons(80.0, 10).remove(0))
}

#[test]
fn a_name_dns_did_not_confirm_is_only_claimed() {
    let name = "api.cloud.example";
    let t = T0 - 5;
    for (why, lookup) in [
        ("no lookup", None),
        (
            "another client's answer",
            Some(dns_answer(t, "10.0.0.6", name, "A", CLOUD)),
        ),
        (
            "another address",
            Some(dns_answer(t, HA, name, "A", "203.0.113.8")),
        ),
        (
            "another name",
            Some(dns_answer(t, HA, "other.example", "A", CLOUD)),
        ),
        (
            "text, not an address",
            Some(dns_answer(t, HA, name, "TXT", CLOUD)),
        ),
    ] {
        let (a, b) = beacon_after(lookup);
        assert_eq!(a.server_name, None, "{why}");
        assert!(
            a.summary
                .ends_with(", unconfirmed server name api.cloud.example"),
            "{why}: {}",
            a.summary
        );
        assert_eq!(b.server_name, None, "{why}");
        assert_eq!(b.claimed_names, [name], "{why}");
    }
}

#[test]
fn more_than_one_name_on_a_pair_confirms_none() {
    let both = |names: &[&str]| {
        let na = NetAnalytics::in_memory(cfg(0)).unwrap();
        for n in ["api.cloud.example", "www.cloud.example"] {
            na.observe(&dns_answer(T0 - 5, HA, n, "A", CLOUD)).unwrap();
        }
        https(&na, T0, 20, CLOUD, names);
        beacon_alert(&na, T0 + 1300)
    };
    let a = both(&["api.cloud.example", "www.cloud.example"]);
    assert_eq!(a.server_name, None);
    assert!(
        a.summary
            .ends_with(", unconfirmed server name api.cloud.example and www.cloud.example"),
        "{}",
        a.summary
    );
    // A client hello without a name, or with something that is no name, counts as another one.
    for other in ["", "x.example confirmed by DNS"] {
        let a = both(&["api.cloud.example", other]);
        assert_eq!(a.server_name, None, "{other:?}");
        assert!(
            a.summary
                .ends_with(", unconfirmed server name api.cloud.example"),
            "{}",
            a.summary
        );
    }
    // No TLS record at all: nothing to say.
    let a = both(&[]);
    assert_eq!(a.server_name, None);
    assert!(a.summary.ends_with(')'), "{}", a.summary);
}

#[test]
fn a_name_counts_only_for_the_connections_scored() {
    let na = NetAnalytics::in_memory(cfg(0)).unwrap();
    for n in ["old.example", "new.example"] {
        na.observe(&dns_answer(T0, HA, n, "A", CLOUD)).unwrap();
    }
    https(&na, T0, 5, CLOUD, &["old.example"]);
    https(&na, T0 + 300, 30, CLOUD, &["new.example"]);
    na.tick(at(T0 + 300 + 30 * 60)).unwrap();
    assert_eq!(
        na.beacons(0.0, 1)[0].claimed_names,
        ["new.example", "old.example"]
    );
    // The cloud gave the address to another service: its connections push the old ones out.
    https(&na, T0 + 300 + 30 * 60, 60, CLOUD, &["new.example"]);
    assert_eq!(
        na.beacons(0.0, 1)[0].server_name.as_deref(),
        Some("new.example")
    );
}

#[test]
fn a_confirmed_name_outlives_a_restart_and_a_late_answer_counts() {
    let dir = tempfile::tempdir().unwrap();
    let open =
        || NetAnalytics::new(Connection::open(dir.path().join("ndr.db")).unwrap(), cfg(0)).unwrap();
    let na = open();
    https(&na, T0, 5, CLOUD, &["api.cloud.example"]);
    // Another sensor's record of the lookup arrives after the connections it led to.
    na.observe(&dns_answer(T0, HA, "api.cloud.example", "A", CLOUD))
        .unwrap();
    na.tick(at(T0 + 300)).unwrap();
    drop(na);
    let na = open();
    https(&na, T0 + 300, 15, CLOUD, &["api.cloud.example"]);
    assert_eq!(
        beacon_alert(&na, T0 + 1300).server_name.as_deref(),
        Some("api.cloud.example")
    );
}
