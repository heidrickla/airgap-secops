//! Maps Suricata eve.json records and Zeek JSON log lines to events.
//!
//! The mapper is pure and total: it returns `None` for anything that is not
//! one of the two formats and never panics. Every value is cut to
//! [`MAX_VALUE_BYTES`] and every list to [`MAX_LIST_ITEMS`] so a hostile line
//! stays small.

use crate::fields::parse_time;
use secops_core::{Event, Severity};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Longest value kept, in bytes.
const MAX_VALUE_BYTES: usize = 1024;
/// Most items kept from one list.
const MAX_LIST_ITEMS: usize = 64;
/// Most flattened keys read from one record.
const MAX_KEYS: usize = 512;
/// Deepest object nesting that is flattened.
const MAX_DEPTH: usize = 6;

/// Maps one JSON object to an event when it is a Suricata eve.json record or
/// a Zeek JSON log line; `None` otherwise. The event has `source = "http"`,
/// which the caller may overwrite.
pub fn engine_event(obj: &Map<String, Value>, now: OffsetDateTime) -> Option<Event> {
    map_record(obj, now).map(|(ev, _)| ev)
}

/// Like [`engine_event`], also telling whether the record named its own host.
pub(crate) fn map_record(obj: &Map<String, Value>, now: OffsetDateTime) -> Option<(Event, bool)> {
    let rec = Rec::new(obj);
    if is_suricata(obj) {
        Some(suricata(&rec, obj, now))
    } else if is_zeek(&rec, obj) {
        Some(zeek(&rec, obj, now))
    } else {
        None
    }
}

fn is_suricata(obj: &Map<String, Value>) -> bool {
    obj.get("event_type").is_some_and(Value::is_string)
        && obj.get("timestamp").is_some_and(Value::is_string)
}

fn is_zeek(rec: &Rec, obj: &Map<String, Value>) -> bool {
    let has_ts = obj
        .get("ts")
        .is_some_and(|v| v.is_number() || v.is_string());
    has_ts
        && (rec.has("uid")
            || rec.has("uids")
            || rec.has("id.orig_h")
            || obj.get("id").is_some_and(Value::is_object)
            || rec.has("_path")
            || rec.has_prefix("certificate.")
            || obj.get("certificate").is_some_and(Value::is_object))
}

/// A record with nested objects flattened to dotted keys; arrays stay as values.
struct Rec<'a> {
    flat: BTreeMap<String, &'a Value>,
}

impl<'a> Rec<'a> {
    fn new(obj: &'a Map<String, Value>) -> Self {
        let mut flat = BTreeMap::new();
        for (k, v) in obj {
            flatten(k, v, &mut flat, 0);
        }
        Rec { flat }
    }

    fn val(&self, key: &str) -> Option<&'a Value> {
        self.flat.get(key).copied()
    }

    fn has(&self, key: &str) -> bool {
        self.flat.contains_key(key)
    }

    fn has_prefix(&self, prefix: &str) -> bool {
        self.flat
            .range(prefix.to_owned()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(prefix))
    }

    /// A scalar as bounded, non-empty text.
    fn text(&self, key: &str) -> Option<String> {
        self.val(key).and_then(scalar_text)
    }

    fn num(&self, key: &str) -> Option<f64> {
        match self.val(key)? {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    fn list(&self, key: &str) -> Vec<&'a Value> {
        match self.val(key) {
            Some(Value::Array(items)) => items.iter().take(MAX_LIST_ITEMS).collect(),
            _ => Vec::new(),
        }
    }

    /// A time from an ISO string or epoch number, as RFC 3339.
    fn rfc3339(&self, key: &str) -> Option<String> {
        time_from(self.val(key)?)?.format(&Rfc3339).ok()
    }
}

fn flatten<'a>(prefix: &str, v: &'a Value, out: &mut BTreeMap<String, &'a Value>, depth: usize) {
    if out.len() >= MAX_KEYS {
        return;
    }
    match v {
        Value::Object(map) if depth < MAX_DEPTH => {
            for (k, child) in map {
                flatten(&format!("{prefix}.{k}"), child, out, depth + 1);
            }
        }
        Value::Null => {}
        other => {
            out.insert(prefix.to_owned(), other);
        }
    }
}

/// Cuts text to the value limit on a character boundary.
fn bound(s: &str) -> String {
    if s.len() <= MAX_VALUE_BYTES {
        return s.to_owned();
    }
    let mut end = MAX_VALUE_BYTES;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Whole numbers print without a fraction, so `5.0` reads `5`.
fn number_text(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    match n.as_f64() {
        Some(f) if f.is_finite() && f.fract() == 0.0 && f.abs() < 1.0e15 => (f as i64).to_string(),
        Some(f) => f.to_string(),
        None => n.to_string(),
    }
}

fn scalar_text(v: &Value) -> Option<String> {
    let text = match v {
        Value::String(s) => bound(s),
        Value::Number(n) => number_text(n),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    (!text.is_empty()).then_some(text)
}

/// Sets a field, or one of the fixed address slots, from a present value.
fn put(ev: &mut Event, key: &str, val: Option<String>) {
    let Some(v) = val.map(|v| bound(&v)).filter(|v| !v.is_empty()) else {
        return;
    };
    match key {
        "src_ip" => ev.src_ip = Some(v),
        "dst_ip" => ev.dst_ip = Some(v),
        "user" => ev.user = Some(v),
        _ => {
            ev.fields.insert(key.to_owned(), v);
        }
    }
}

/// Copies each `(from, to)` pair whose source key holds a scalar.
fn copy(rec: &Rec, ev: &mut Event, pairs: &[(&str, &str)]) {
    for (from, to) in pairs {
        put(ev, to, rec.text(from));
    }
}

/// A comma list of at most [`MAX_LIST_ITEMS`] items, cut to the value limit.
fn comma_list(items: &[String]) -> Option<String> {
    let joined = items
        .iter()
        .take(MAX_LIST_ITEMS)
        .map(|s| bound(s))
        .collect::<Vec<_>>()
        .join(",");
    (!joined.is_empty()).then(|| bound(&joined))
}

/// The smallest TTL as integer text.
fn min_ttl(ttls: impl Iterator<Item = f64>) -> Option<String> {
    ttls.filter(|t| t.is_finite() && *t >= 0.0)
        .min_by(f64::total_cmp)
        .map(|t| (t as i64).to_string())
}

fn lower(s: Option<String>) -> Option<String> {
    s.map(|s| s.to_ascii_lowercase())
}

fn summary(parts: &[&str]) -> String {
    bound(
        &parts
            .iter()
            .filter(|p| !p.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// `10.0.0.5 -> 10.0.0.9:22`, or empty when the record has no addresses.
fn endpoints(ev: &Event) -> String {
    let (src, dst) = (ev.src_ip.as_deref(), ev.dst_ip.as_deref());
    if src.is_none() && dst.is_none() {
        return String::new();
    }
    let mut s = format!("{} -> {}", src.unwrap_or("?"), dst.unwrap_or("?"));
    if let Some(port) = ev.fields.get("destination.port") {
        s.push(':');
        s.push_str(port);
    }
    s
}

fn field<'a>(ev: &'a Event, key: &str) -> &'a str {
    ev.fields.get(key).map_or("", String::as_str)
}

/// Parses an ISO time: RFC 3339, a `+0000` offset without a colon, or no offset (read as UTC).
fn parse_iso(s: &str) -> Option<OffsetDateTime> {
    let s = s.trim();
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return Some(t);
    }
    if !s.contains('T') {
        return None;
    }
    if s.len() > 5 && s.is_char_boundary(s.len() - 5) {
        let (head, tail) = s.split_at(s.len() - 5);
        let tb = tail.as_bytes();
        if (tb[0] == b'+' || tb[0] == b'-') && tb[1..].iter().all(u8::is_ascii_digit) {
            let fixed = format!("{head}{}:{}", &tail[..3], &tail[3..]);
            return OffsetDateTime::parse(&fixed, &Rfc3339).ok();
        }
    }
    OffsetDateTime::parse(&format!("{s}Z"), &Rfc3339).ok()
}

fn time_from(v: &Value) -> Option<OffsetDateTime> {
    match v {
        Value::String(s) => parse_iso(s).or_else(|| parse_time(v)),
        other => parse_time(other),
    }
}

/// Lowercase log or event name safe to put in a kind.
fn kind_part(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// `TLS 1.2`, `TLSv1.3`, `TLSv12` become `1.2`, `1.3`, `1.2`; `SSLv3` becomes `ssl3`.
fn tls_version(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let digits: String = lower
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if lower.starts_with("ssl") {
        format!("ssl{}", digits.trim_matches('.'))
    } else if lower.starts_with("tls") && !digits.is_empty() {
        if !digits.contains('.') && digits.len() == 2 {
            format!("{}.{}", &digits[..1], &digits[1..])
        } else {
            digits
        }
    } else {
        lower
    }
}

/// Sets `url.path` and `url.query` from a request target.
fn put_url(ev: &mut Event, target: Option<String>) {
    let Some(target) = target else { return };
    match target.split_once('?') {
        Some((path, query)) => {
            put(ev, "url.path", Some(path.to_owned()));
            put(ev, "url.query", Some(query.to_owned()));
        }
        None => put(ev, "url.path", Some(target)),
    }
}

fn set_self_signed(ev: &mut Event) {
    let subject = ev.fields.get("tls.server.x509.subject");
    if subject.is_some() && subject == ev.fields.get("tls.server.x509.issuer") {
        ev.fields
            .insert("tls.server.self_signed".to_owned(), "true".to_owned());
    }
}

// Suricata

fn suricata(rec: &Rec, obj: &Map<String, Value>, now: OffsetDateTime) -> (Event, bool) {
    let event_type = obj
        .get("event_type")
        .and_then(Value::as_str)
        .map(kind_part)
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    let named_host = rec.text("host");
    let host = named_host.clone().unwrap_or_else(|| "suricata".to_owned());
    let mut ev = Event::new("http", &host, "");
    ev.received = now;
    ev.time = obj.get("timestamp").and_then(time_from).unwrap_or(now);
    ev.kind = format!("suricata.{event_type}");

    copy(
        rec,
        &mut ev,
        &[
            ("src_ip", "src_ip"),
            ("dest_ip", "dst_ip"),
            ("src_port", "source.port"),
            ("dest_port", "destination.port"),
            ("app_proto", "network.protocol"),
            ("flow_id", "conn.uid"),
            ("community_id", "network.community_id"),
        ],
    );
    put(&mut ev, "network.transport", lower(rec.text("proto")));

    ev.message = match event_type.as_str() {
        "alert" => suricata_alert(rec, &mut ev),
        "flow" => suricata_flow(rec, &mut ev),
        "dns" => suricata_dns(rec, &mut ev),
        "tls" => suricata_tls(rec, &mut ev),
        "http" => suricata_http(rec, &mut ev),
        "ssh" => suricata_ssh(rec, &mut ev),
        "fileinfo" => suricata_fileinfo(rec, &mut ev),
        "anomaly" => suricata_anomaly(rec, &mut ev),
        other => summary(&[other, &endpoints(&ev)]),
    };
    (ev, named_host.is_some())
}

fn suricata_alert(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("alert.signature", "ids.signature"),
            ("alert.signature_id", "ids.signature_id"),
            ("alert.category", "ids.category"),
            ("alert.severity", "ids.severity"),
            ("alert.action", "ids.action"),
        ],
    );
    ev.action = Some("ids_alert".to_owned());
    ev.severity = match rec.text("alert.severity").as_deref() {
        Some("1") => Severity::High,
        Some("2") => Severity::Medium,
        Some("3") => Severity::Low,
        _ => Severity::Info,
    };
    // Alerts carry the app-layer metadata of the flow that triggered them.
    suricata_http(rec, ev);
    suricata_tls(rec, ev);
    summary(&["alert", field(ev, "ids.signature"), &endpoints(ev)])
}

fn suricata_flow(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("flow.bytes_toserver", "network.bytes_out"),
            ("flow.bytes_toclient", "network.bytes_in"),
            ("flow.pkts_toserver", "network.packets_out"),
            ("flow.pkts_toclient", "network.packets_in"),
            ("flow.state", "suricata.flow.state"),
        ],
    );
    let start = rec.val("flow.start").and_then(time_from);
    let end = rec.val("flow.end").and_then(time_from);
    if let (Some(start), Some(end)) = (start, end) {
        let ms = (end - start).whole_milliseconds();
        if ms >= 0 {
            put(ev, "conn.duration_ms", Some(ms.to_string()));
        }
    }
    summary(&[
        "flow",
        field(ev, "network.transport"),
        &endpoints(ev),
        field(ev, "suricata.flow.state"),
    ])
}

/// Both eve DNS shapes: v2 (`rrname`, `rrtype`, `rcode`, `rdata` on the record) and v3 (`queries[]`, `answers[]`).
fn suricata_dns(rec: &Rec, ev: &mut Event) -> String {
    let query = rec
        .list("dns.queries")
        .into_iter()
        .find_map(Value::as_object);
    let from_query = |key: &str| query.and_then(|q| q.get(key)).and_then(scalar_text);
    let name = rec.text("dns.rrname").or_else(|| from_query("rrname"));
    let rtype = rec.text("dns.rrtype").or_else(|| from_query("rrtype"));
    let rcode = rec.text("dns.rcode").map(|s| s.to_ascii_uppercase());

    let mut answers: Vec<String> = rec.text("dns.rdata").into_iter().collect();
    let mut ttls: Vec<f64> = rec.num("dns.ttl").into_iter().collect();
    for item in rec.list("dns.answers") {
        match item {
            Value::Object(a) => {
                answers.extend(a.get("rdata").and_then(scalar_text));
                ttls.extend(a.get("ttl").and_then(Value::as_f64));
            }
            other => answers.extend(scalar_text(other)),
        }
    }
    put(ev, "dns.question.name", name);
    put(ev, "dns.question.type", rtype);
    put(ev, "dns.response_code", rcode);
    put(ev, "dns.answers", comma_list(&answers));
    put(ev, "dns.ttl", min_ttl(ttls.into_iter()));

    let kind = rec.text("dns.type").unwrap_or_else(|| {
        let answered = !answers.is_empty() || ev.fields.contains_key("dns.response_code");
        (if answered { "answer" } else { "query" }).to_owned()
    });
    summary(&[
        "dns",
        &kind,
        field(ev, "dns.question.name"),
        field(ev, "dns.question.type"),
        field(ev, "dns.response_code"),
    ])
}

fn suricata_tls(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("tls.sni", "tls.client.server_name"),
            ("tls.ja3.hash", "tls.client.ja3"),
            ("tls.ja3s.hash", "tls.server.ja3s"),
            ("tls.ja4", "tls.client.ja4"),
            ("tls.subject", "tls.server.x509.subject"),
            ("tls.issuerdn", "tls.server.x509.issuer"),
            ("tls.fingerprint", "tls.server.hash.sha1"),
        ],
    );
    put(
        ev,
        "tls.version",
        rec.text("tls.version").map(|v| tls_version(&v)),
    );
    put(ev, "tls.server.x509.not_after", rec.rfc3339("tls.notafter"));
    put(
        ev,
        "tls.server.x509.not_before",
        rec.rfc3339("tls.notbefore"),
    );
    set_self_signed(ev);
    summary(&[
        "tls",
        field(ev, "tls.version"),
        field(ev, "tls.client.server_name"),
    ])
}

fn suricata_http(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("http.hostname", "url.domain"),
            ("http.http_method", "http.request.method"),
            ("http.http_user_agent", "user_agent.original"),
            ("http.status", "http.response.status_code"),
            ("http.length", "http.response.body.bytes"),
        ],
    );
    put_url(ev, rec.text("http.url"));
    let target = format!("{}{}", field(ev, "url.domain"), field(ev, "url.path"));
    summary(&[
        "http",
        field(ev, "http.request.method"),
        &target,
        field(ev, "http.response.status_code"),
    ])
}

fn suricata_ssh(rec: &Rec, ev: &mut Event) -> String {
    for side in ["client", "server"] {
        let proto = rec.text(&format!("ssh.{side}.proto_version"));
        let software = rec.text(&format!("ssh.{side}.software_version"));
        if let (Some(proto), Some(software)) = (proto, software) {
            put(
                ev,
                &format!("ssh.{side}"),
                Some(format!("SSH-{proto}-{software}")),
            );
        }
    }
    copy(
        rec,
        ev,
        &[
            ("ssh.client.hassh.hash", "ssh.hassh"),
            ("ssh.server.hassh.hash", "ssh.hassh_server"),
        ],
    );
    summary(&["ssh", field(ev, "ssh.client"), &endpoints(ev)])
}

fn suricata_fileinfo(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("fileinfo.filename", "file.name"),
            ("fileinfo.sha256", "file.sha256"),
            ("fileinfo.md5", "file.md5"),
            ("fileinfo.sha1", "file.sha1"),
            ("fileinfo.size", "file.size"),
            ("fileinfo.magic", "file.type"),
            ("http.hostname", "url.domain"),
        ],
    );
    summary(&["file", field(ev, "file.name"), &endpoints(ev)])
}

fn suricata_anomaly(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("anomaly.type", "anomaly.type"),
            ("anomaly.event", "anomaly.event"),
            ("anomaly.layer", "anomaly.layer"),
        ],
    );
    ev.severity = Severity::Low;
    summary(&[
        "anomaly",
        field(ev, "anomaly.type"),
        field(ev, "anomaly.event"),
        &endpoints(ev),
    ])
}

// Zeek

/// The log a Zeek line belongs to: `_path` when present, otherwise its shape.
fn zeek_log(rec: &Rec) -> String {
    if let Some(path) = rec
        .text("_path")
        .map(|p| kind_part(&p))
        .filter(|p| !p.is_empty())
    {
        return path;
    }
    let any = |keys: &[&str]| keys.iter().any(|k| rec.has(k));
    let all = |keys: &[&str]| keys.iter().all(|k| rec.has(k));
    let log = if any(&["conn_state", "orig_bytes"]) {
        "conn"
    } else if any(&["query", "qtype_name"]) {
        "dns"
    } else if all(&["method", "uri"]) || all(&["status_code", "host"]) {
        "http"
    } else if rec.has("server_name") || all(&["version", "cipher"]) {
        "ssl"
    } else if rec.has_prefix("certificate.") {
        "x509"
    } else if any(&["hassh", "auth_success"]) || all(&["client", "server", "version"]) {
        "ssh"
    } else if any(&["assigned_addr", "msg_types"]) || all(&["host_name", "mac"]) {
        "dhcp"
    } else if rec.has("note") {
        "notice"
    } else {
        "unknown"
    };
    log.to_owned()
}

fn zeek(rec: &Rec, obj: &Map<String, Value>, now: OffsetDateTime) -> (Event, bool) {
    let log = zeek_log(rec);
    let named_host = rec.text("_system_name");
    let host = named_host.clone().unwrap_or_else(|| "zeek".to_owned());
    let mut ev = Event::new("http", &host, "");
    ev.received = now;
    ev.time = obj.get("ts").and_then(time_from).unwrap_or(now);
    ev.kind = format!("zeek.{log}");

    copy(
        rec,
        &mut ev,
        &[
            ("id.orig_h", "src_ip"),
            ("id.resp_h", "dst_ip"),
            ("id.orig_p", "source.port"),
            ("id.resp_p", "destination.port"),
            ("service", "network.protocol"),
            ("community_id", "network.community_id"),
        ],
    );
    put(&mut ev, "network.transport", lower(rec.text("proto")));
    // dhcp.log lists its connections as `uids`.
    let uid = rec
        .text("uid")
        .or_else(|| rec.list("uids").into_iter().find_map(scalar_text));
    put(&mut ev, "conn.uid", uid);

    ev.message = match log.as_str() {
        "conn" => zeek_conn(rec, &mut ev),
        "dns" => zeek_dns(rec, &mut ev),
        "http" => zeek_http(rec, &mut ev),
        "ssl" => zeek_ssl(rec, &mut ev),
        "x509" => zeek_x509(rec, &mut ev),
        "ssh" => zeek_ssh(rec, &mut ev),
        "dhcp" => zeek_dhcp(rec, &mut ev),
        "notice" => zeek_notice(rec, &mut ev),
        other => summary(&["zeek", other, &endpoints(&ev)]),
    };
    (ev, named_host.is_some())
}

fn zeek_conn(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("orig_bytes", "network.bytes_out"),
            ("resp_bytes", "network.bytes_in"),
            ("orig_pkts", "network.packets_out"),
            ("resp_pkts", "network.packets_in"),
            ("conn_state", "conn.state"),
            ("orig_l2_addr", "source.mac"),
            ("resp_l2_addr", "destination.mac"),
        ],
    );
    if let Some(secs) = rec.num("duration").filter(|d| d.is_finite() && *d >= 0.0) {
        put(
            ev,
            "conn.duration_ms",
            Some(((secs * 1000.0).round() as i64).to_string()),
        );
    }
    summary(&[
        "conn",
        field(ev, "network.transport"),
        &endpoints(ev),
        field(ev, "conn.state"),
    ])
}

fn zeek_dns(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("query", "dns.question.name"),
            ("qtype_name", "dns.question.type"),
        ],
    );
    put(ev, "dns.response_code", rec.text("rcode_name"));
    let answers: Vec<String> = rec
        .list("answers")
        .into_iter()
        .filter_map(scalar_text)
        .collect();
    put(ev, "dns.answers", comma_list(&answers));
    put(
        ev,
        "dns.ttl",
        min_ttl(rec.list("TTLs").into_iter().filter_map(Value::as_f64)),
    );
    summary(&[
        "dns",
        "query",
        field(ev, "dns.question.name"),
        field(ev, "dns.question.type"),
        field(ev, "dns.response_code"),
    ])
}

fn zeek_http(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("method", "http.request.method"),
            ("host", "url.domain"),
            ("user_agent", "user_agent.original"),
            ("status_code", "http.response.status_code"),
            ("request_body_len", "http.request.body.bytes"),
            ("response_body_len", "http.response.body.bytes"),
            ("username", "user"),
        ],
    );
    put_url(ev, rec.text("uri"));
    let target = format!("{}{}", field(ev, "url.domain"), field(ev, "url.path"));
    summary(&[
        "http",
        field(ev, "http.request.method"),
        &target,
        field(ev, "http.response.status_code"),
    ])
}

fn zeek_ssl(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("server_name", "tls.client.server_name"),
            ("ja3", "tls.client.ja3"),
            ("ja3s", "tls.server.ja3s"),
            ("ja4", "tls.client.ja4"),
            ("ja4s", "tls.server.ja4s"),
            ("next_protocol", "tls.next_protocol"),
            ("cipher", "tls.cipher"),
            ("subject", "tls.server.x509.subject"),
            ("issuer", "tls.server.x509.issuer"),
        ],
    );
    put(
        ev,
        "tls.version",
        rec.text("version").map(|v| tls_version(&v)),
    );
    let status = rec
        .text("validation_status")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if status.replace('-', " ").contains("self signed") {
        put(ev, "tls.server.self_signed", Some("true".to_owned()));
    }
    summary(&[
        "tls",
        field(ev, "tls.version"),
        field(ev, "tls.client.server_name"),
    ])
}

fn zeek_x509(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("certificate.subject", "tls.server.x509.subject"),
            ("certificate.issuer", "tls.server.x509.issuer"),
            ("fingerprint", "tls.server.x509.sha256"),
        ],
    );
    put(
        ev,
        "tls.server.x509.not_after",
        rec.rfc3339("certificate.not_valid_after"),
    );
    put(
        ev,
        "tls.server.x509.not_before",
        rec.rfc3339("certificate.not_valid_before"),
    );
    let names: Vec<String> = rec
        .list("san.dns")
        .into_iter()
        .filter_map(scalar_text)
        .collect();
    put(ev, "tls.server.x509.alternative_names", comma_list(&names));
    set_self_signed(ev);
    summary(&["x509", field(ev, "tls.server.x509.subject")])
}

fn zeek_ssh(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("client", "ssh.client"),
            ("server", "ssh.server"),
            ("hassh", "ssh.hassh"),
            ("hassh_server", "ssh.hassh_server"),
            ("auth_success", "ssh.auth_success"),
        ],
    );
    summary(&["ssh", field(ev, "ssh.client"), &endpoints(ev)])
}

fn zeek_dhcp(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("mac", "source.mac"),
            ("host_name", "dhcp.hostname"),
            ("assigned_addr", "dhcp.assigned_ip"),
            ("client_addr", "src_ip"),
        ],
    );
    summary(&[
        "dhcp",
        field(ev, "source.mac"),
        field(ev, "dhcp.hostname"),
        field(ev, "dhcp.assigned_ip"),
    ])
}

fn zeek_notice(rec: &Rec, ev: &mut Event) -> String {
    copy(
        rec,
        ev,
        &[
            ("note", "notice.name"),
            ("sub", "notice.sub"),
            ("src", "src_ip"),
            ("dst", "dst_ip"),
            ("p", "destination.port"),
        ],
    );
    ev.severity = Severity::Medium;
    rec.text("msg")
        .unwrap_or_else(|| summary(&["notice", field(ev, "notice.name"), &endpoints(ev)]))
}
