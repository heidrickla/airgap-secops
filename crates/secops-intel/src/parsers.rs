//! Parsers for the shipped feed formats that are not STIX, MISP or a plain list: abuse.ch
//! URLhaus, ThreatFox, Feodo Tracker and SSL Blacklist, and Spamhaus DROP.

use crate::error::{IntelError, Result};
use crate::graph::{add_edge, made_id, store_object};
use crate::import::{ImportReport, parse_list};
use crate::model::{IocType, NewIoc};
use crate::store::{IocStore, ioc_ref};
use secops_core::Severity;
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime, PrimitiveDateTime, macros::format_description};

/// A parsed value, with the malware family the feed names for it.
#[derive(Debug, Clone)]
pub(crate) struct Parsed {
    pub ioc: NewIoc,
    pub malware: Option<String>,
}

/// What a parser read.
#[derive(Debug, Default)]
pub(crate) struct ParseOut {
    pub values: Vec<Parsed>,
    pub skipped: usize,
}

/// `2024-06-01 10:11:05` in UTC, the abuse.ch timestamp form.
fn utc(s: &str) -> Option<OffsetDateTime> {
    let f = format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    PrimitiveDateTime::parse(s.trim().trim_end_matches(" UTC"), f)
        .ok()
        .map(|t| t.assume_utc())
        .or_else(|| OffsetDateTime::parse(s.trim(), &Rfc3339).ok())
}

fn split_tags(s: &str) -> Vec<String> {
    s.split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty() && t != "none" && t.len() <= 64)
        .collect()
}

fn csv_reader(body: &str) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .comment(Some(b'#'))
        .trim(csv::Trim::All)
        .from_reader(body.as_bytes())
}

fn urlhaus(body: &str, source: &str) -> ParseOut {
    let mut out = ParseOut::default();
    for rec in csv_reader(body).records() {
        let Ok(r) = rec else {
            out.skipped += 1;
            continue;
        };
        // id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter
        // (the header line is a comment in the dump; a bare header row is skipped as well)
        let Some(url) = r.get(2).filter(|u| !u.is_empty() && r.get(0) != Some("id")) else {
            out.skipped += 1;
            continue;
        };
        let mut n = NewIoc::new(IocType::Url, url, source);
        n.first_seen = r.get(1).and_then(utc);
        n.confidence = if r.get(3) == Some("online") { 75 } else { 55 };
        n.severity = Severity::High;
        n.tags = split_tags(r.get(5).unwrap_or(""));
        let tags = split_tags(r.get(6).unwrap_or(""));
        n.tags.extend(tags);
        n.description = format!("URLhaus {}", r.get(7).unwrap_or(""));
        out.values.push(Parsed {
            ioc: n,
            malware: None,
        });
    }
    out
}

fn threatfox(body: &str, source: &str) -> Result<ParseOut> {
    let doc: Value = serde_json::from_str(body)
        .map_err(|e| IntelError::Invalid(format!("not ThreatFox JSON: {e}")))?;
    // The export is an object of id to a list of entries; the API form is {"data": [...]}.
    let entries: Vec<&Value> = match &doc {
        Value::Object(m) if m.get("data").is_some_and(Value::is_array) => {
            m["data"].as_array().into_iter().flatten().collect()
        }
        Value::Object(m) => m
            .values()
            .flat_map(|v| v.as_array().into_iter().flatten())
            .collect(),
        Value::Array(a) => a.iter().collect(),
        _ => Vec::new(),
    };
    let mut out = ParseOut::default();
    for e in entries {
        let raw = e["ioc_value"].as_str().or(e["ioc"].as_str()).unwrap_or("");
        let t = match e["ioc_type"].as_str().unwrap_or("") {
            "ip:port" => Some(IocType::Ip),
            "domain" => Some(IocType::Domain),
            "url" => Some(IocType::Url),
            "md5_hash" | "sha1_hash" | "sha256_hash" | "sha3_384_hash" => Some(IocType::Hash),
            _ => None,
        };
        let Some(t) = t else {
            out.skipped += 1;
            continue;
        };
        let value = if t == IocType::Ip {
            raw.rsplit_once(':')
                .map_or(raw, |(h, _)| h)
                .trim_matches(['[', ']'])
        } else {
            raw
        };
        let mut n = NewIoc::new(t, value, source);
        n.confidence = e["confidence_level"]
            .as_u64()
            .map_or(50, |c| c.min(100) as u8);
        n.severity = if n.confidence >= 75 {
            Severity::High
        } else {
            Severity::Medium
        };
        n.first_seen = e["first_seen_utc"]
            .as_str()
            .or(e["first_seen"].as_str())
            .and_then(utc);
        n.tags = match &e["tags"] {
            Value::String(s) => split_tags(s),
            Value::Array(a) => a
                .iter()
                .filter_map(|t| t.as_str())
                .flat_map(split_tags)
                .collect(),
            _ => Vec::new(),
        };
        if let Some(tt) = e["threat_type"].as_str() {
            n.tags.push(tt.to_ascii_lowercase());
        }
        let malware = e["malware_printable"]
            .as_str()
            .filter(|m| !m.is_empty() && *m != "Unknown malware")
            .map(str::to_owned);
        n.description = match &malware {
            Some(m) => format!("ThreatFox: {m}"),
            None => "ThreatFox".into(),
        };
        out.values.push(Parsed { ioc: n, malware });
    }
    Ok(out)
}

fn feodo(body: &str, source: &str) -> Result<ParseOut> {
    let doc: Vec<Value> = serde_json::from_str(body)
        .map_err(|e| IntelError::Invalid(format!("not Feodo Tracker JSON: {e}")))?;
    let mut out = ParseOut::default();
    for e in doc {
        let Some(ip) = e["ip_address"].as_str() else {
            out.skipped += 1;
            continue;
        };
        let mut n = NewIoc::new(IocType::Ip, ip, source);
        let online = e["status"].as_str() == Some("online");
        n.confidence = if online { 90 } else { 65 };
        n.severity = Severity::High;
        n.first_seen = e["first_seen"].as_str().and_then(utc);
        n.tags = vec!["botnet-c2".into()];
        let malware = e["malware"].as_str().map(str::to_owned);
        n.description = format!(
            "Feodo Tracker {} C2, port {}",
            malware.as_deref().unwrap_or("botnet"),
            e["port"]
        );
        out.values.push(Parsed { ioc: n, malware });
    }
    Ok(out)
}

fn sslbl(body: &str, source: &str) -> ParseOut {
    let mut out = ParseOut::default();
    for rec in csv_reader(body).records() {
        let Ok(r) = rec else {
            out.skipped += 1;
            continue;
        };
        // Firstseen, DstIP, DstPort
        let Some(ip) = r.get(1).filter(|v| !v.is_empty()) else {
            out.skipped += 1;
            continue;
        };
        let mut n = NewIoc::new(IocType::Ip, ip, source);
        n.first_seen = r.get(0).and_then(utc);
        n.confidence = 80;
        n.severity = Severity::High;
        n.tags = vec!["botnet-c2".into()];
        n.description = format!("SSL Blacklist botnet C2, port {}", r.get(2).unwrap_or("?"));
        out.values.push(Parsed {
            ioc: n,
            malware: None,
        });
    }
    out
}

fn spamhaus(body: &str, source: &str) -> ParseOut {
    let mut out = ParseOut::default();
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            out.skipped += 1;
            continue;
        };
        if v["type"] == "metadata" {
            continue;
        }
        let Some(cidr) = v["cidr"].as_str() else {
            out.skipped += 1;
            continue;
        };
        let mut n = NewIoc::new(IocType::Cidr, cidr, source);
        n.confidence = 95;
        n.severity = Severity::High;
        n.description = format!("Spamhaus DROP {}", v["sblid"].as_str().unwrap_or_default());
        out.values.push(Parsed {
            ioc: n,
            malware: None,
        });
    }
    out
}

/// Parses a body with one of the parsers here (and `list`).
pub(crate) fn parse(parser: &str, body: &str, source: &str) -> Result<ParseOut> {
    Ok(match parser {
        "list" => {
            let (values, skipped) = parse_list(body, source);
            ParseOut {
                values: values
                    .into_iter()
                    .map(|ioc| Parsed { ioc, malware: None })
                    .collect(),
                skipped,
            }
        }
        "urlhaus-csv" => urlhaus(body, source),
        "threatfox-json" => threatfox(body, source)?,
        "feodo-json" => feodo(body, source)?,
        "sslbl-csv" => sslbl(body, source),
        "spamhaus-drop" => spamhaus(body, source),
        other => {
            return Err(IntelError::Invalid(format!(
                "{other} is not a value-list parser"
            )));
        }
    })
}

/// A feed's settings that parsed values take.
pub(crate) struct Defaults<'a> {
    pub tags: &'a [String],
    pub severity: Option<Severity>,
    /// How long a value stays valid after the feed last listed it, times the type's factor.
    pub ttl: Duration,
    pub ttl_factor: fn(IocType) -> i32,
}

/// Stores parsed values in chunked transactions ([`IocStore::in_chunks`]): feed tags added,
/// an expiry `ttl` after this run unless the indicator was already held without one, and each
/// named malware family linked as a graph object (reusing an ATT&CK or MISP object of that
/// name).
pub(crate) fn store_parsed(
    store: &IocStore,
    out: ParseOut,
    d: &Defaults<'_>,
    source: &str,
    now: OffsetDateTime,
) -> Result<ImportReport> {
    store.in_chunks(|chunk| {
        let mut report = ImportReport {
            skipped: out.skipped,
            ..ImportReport::default()
        };
        for p in out.values {
            let mut n = p.ioc;
            for t in d.tags {
                if !n.tags.contains(t) {
                    n.tags.push(t.clone());
                }
            }
            if let Some(sev) = d.severity
                && n.severity == Severity::Medium
            {
                n.severity = sev;
            }
            let keep_forever = store
                .find(n.ioc_type, &n.value)
                .ok()
                .flatten()
                .is_some_and(|old| old.expires.is_none());
            if !keep_forever {
                n.expires = Some(now + d.ttl * (d.ttl_factor)(n.ioc_type));
            }
            let Some(ioc) = report.add(store, &n, now) else {
                chunk.step()?;
                continue;
            };
            if let Some(m) = p.malware {
                let conn = store.conn();
                let id = match IocStore::find_named(&conn, &["malware", "tool"], &m)? {
                    Some(id) => id,
                    None => {
                        let id = made_id("malware", &m);
                        let obj = json!({"type": "malware", "id": id, "name": m,
                            "is_family": true, "modified": "1970-01-01T00:00:00Z"});
                        if store_object(&conn, &obj, source, now)? {
                            report.objects += 1;
                        }
                        id
                    }
                };
                if add_edge(
                    &conn,
                    &ioc_ref(ioc.ioc_type, &ioc.value),
                    "indicates",
                    &id,
                    source,
                    now,
                )? {
                    report.relations += 1;
                }
            }
            chunk.step()?;
        }
        Ok(report)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    const URLHAUS: &str = "################################################################\n\
# abuse.ch URLhaus Database Dump (CSV - recent URLs only) (test fixture)\n\
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\
\"3001\",\"2026-12-01 10:11:05\",\"http://198.51.100.7:5555/i\",\"online\",\"2026-12-01 10:11:05\",\"malware_download\",\"32-bit,elf,Mozi\",\"https://urlhaus.abuse.ch/url/3001/\",\"tester\"\n\
\"3002\",\"2026-12-01 10:12:00\",\"https://bad.example/x.exe\",\"offline\",\"\",\"malware_download\",\"None\",\"https://urlhaus.abuse.ch/url/3002/\",\"tester\"\n\
\"3003\",\"2026-12-01 10:13:00\",\"\",\"offline\",\"\",\"\",\"\",\"\",\"\"\n";

    const URLHAUS_BARE_HEADER: &str = "id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\
\"3004\",\"2026-12-02 10:11:05\",\"http://198.51.100.8/a\",\"online\",\"\",\"malware_download\",\"elf\",\"https://urlhaus.abuse.ch/url/3004/\",\"tester\"\n";

    #[test]
    fn urlhaus_export_with_a_bare_header_row() {
        let u = parse("urlhaus-csv", URLHAUS_BARE_HEADER, "urlhaus").unwrap();
        assert_eq!((u.values.len(), u.skipped), (1, 1));
    }

    const THREATFOX: &str = r#"{"1001": [{"ioc_value": "203.0.113.9:443", "ioc_type": "ip:port", "threat_type": "botnet_cc",
        "malware": "win.cobalt_strike", "malware_printable": "Cobalt Strike", "first_seen_utc": "2026-12-01 09:00:00",
        "confidence_level": 100, "tags": "c2,CobaltStrike"}],
      "1002": [{"ioc_value": "evil-c2.example", "ioc_type": "domain", "threat_type": "botnet_cc",
        "malware_printable": "Unknown malware", "confidence_level": 50, "tags": null}],
      "1003": [{"ioc_value": "x", "ioc_type": "mutex"}]}"#;

    const FEODO: &str = r#"[{"ip_address": "192.0.2.200", "port": 443, "status": "online", "hostname": null,
        "as_number": 64500, "as_name": "TEST", "country": "ZZ", "first_seen": "2026-11-01 00:00:00",
        "last_online": "2026-12-01", "malware": "QakBot"}]"#;

    const SSLBL: &str = "# abuse.ch SSLBL Botnet C2 IP Blacklist (CSV) (test fixture)\n\
# Firstseen,DstIP,DstPort\n2026-11-30 12:00:00,198.51.100.99,8443\n";

    const DROP: &str = "{\"cidr\":\"198.18.128.0/20\",\"sblid\":\"SBL000001\",\"rir\":\"arin\"}\n\
{\"cidr\":\"2001:db8:4000::/36\",\"sblid\":\"SBL000002\",\"rir\":\"ripencc\"}\n\
not json\n\
{\"type\":\"metadata\",\"timestamp\":1800000000,\"size\":2,\"records\":2,\"copyright\":\"(c) test\"}\n";

    #[test]
    fn each_shipped_format_parses_its_fixture() {
        let u = parse("urlhaus-csv", URLHAUS, "urlhaus").unwrap();
        assert_eq!((u.values.len(), u.skipped), (2, 1));
        assert!(u.values[0].ioc.tags.contains(&"mozi".to_owned()));
        assert_eq!(u.values[0].ioc.confidence, 75);
        assert!(u.values[0].ioc.first_seen.is_some());
        assert!(!u.values[1].ioc.tags.contains(&"none".to_owned()));

        let t = parse("threatfox-json", THREATFOX, "threatfox").unwrap();
        assert_eq!((t.values.len(), t.skipped), (2, 1));
        let ip = t
            .values
            .iter()
            .find(|p| p.ioc.ioc_type == IocType::Ip)
            .unwrap();
        assert_eq!(ip.ioc.value, "203.0.113.9", "the port is dropped");
        assert_eq!(ip.malware.as_deref(), Some("Cobalt Strike"));
        let dom = t
            .values
            .iter()
            .find(|p| p.ioc.ioc_type == IocType::Domain)
            .unwrap();
        assert_eq!(dom.malware, None, "\"Unknown malware\" names nothing");

        let f = parse("feodo-json", FEODO, "feodo").unwrap();
        assert_eq!(f.values[0].malware.as_deref(), Some("QakBot"));
        let s = parse("sslbl-csv", SSLBL, "sslbl").unwrap();
        assert_eq!(
            (s.values.len(), s.values[0].ioc.value.as_str()),
            (1, "198.51.100.99")
        );
        let d = parse("spamhaus-drop", DROP, "spamhaus-drop").unwrap();
        assert_eq!((d.values.len(), d.skipped), (2, 1));
        assert!(parse("stix", "{}", "x").is_err());
        assert!(parse("feodo-json", "{", "x").is_err());
    }

    #[test]
    fn stored_values_get_feed_tags_expiry_and_malware_links() {
        let store = IocStore::in_memory().unwrap();
        // A value already held without an expiry keeps having none.
        store
            .upsert(&NewIoc::new(IocType::Ip, "192.0.2.200", "manual"), now())
            .unwrap();
        let out = parse("feodo-json", FEODO, "feodo").unwrap();
        let tags = vec!["feodo".to_owned()];
        let d = Defaults {
            tags: &tags,
            severity: Some(Severity::Critical),
            ttl: Duration::days(7),
            ttl_factor: |_| 1,
        };
        let r = store_parsed(&store, out, &d, "feodo", now()).unwrap();
        assert_eq!((r.updated, r.objects, r.relations), (1, 1, 1), "{r:?}");
        let ip = store.find(IocType::Ip, "192.0.2.200").unwrap().unwrap();
        assert_eq!(ip.expires, None);
        assert!(ip.tags.contains(&"feodo".to_owned()));
        let linked = store.linked_to("ip:192.0.2.200").unwrap();
        assert_eq!(linked[0].label, "QakBot");

        let out = parse("threatfox-json", THREATFOX, "threatfox").unwrap();
        let r = store_parsed(
            &store,
            out,
            &Defaults {
                tags: &[],
                severity: None,
                ttl: Duration::days(30),
                ttl_factor: |t| if t == IocType::Domain { 2 } else { 1 },
            },
            "threatfox",
            now(),
        )
        .unwrap();
        assert_eq!(r.added, 2);
        let dom = store
            .find(IocType::Domain, "evil-c2.example")
            .unwrap()
            .unwrap();
        assert_eq!(
            dom.expires,
            Some(now() + Duration::days(60)),
            "domains live twice as long"
        );
        // A second run reuses the malware object.
        let out = parse("threatfox-json", THREATFOX, "threatfox").unwrap();
        let r = store_parsed(
            &store,
            out,
            &Defaults {
                tags: &[],
                severity: None,
                ttl: Duration::days(30),
                ttl_factor: |t| if t == IocType::Domain { 2 } else { 1 },
            },
            "threatfox",
            now(),
        )
        .unwrap();
        assert_eq!((r.objects, r.relations), (0, 0));
    }
}
