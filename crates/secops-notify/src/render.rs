//! Mail text. Everything derived from events is attacker-controlled: it is
//! escaped in the HTML part, stripped of line breaks before it reaches a
//! header, cut to a length cap, and has secret-looking values masked.

use crate::model::{IncidentInfo, Item, ItemKind};
use crate::outbox::MailKind;
use secops_core::{EntityKind, Severity};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

pub const PREFIX: &str = "[airgap-secops]";
const SUBJECT_CAP: usize = 200;

/// A mail ready for the outbox.
#[derive(Debug, Clone, PartialEq)]
pub struct Composed {
    pub kind: MailKind,
    pub subject: String,
    pub text: String,
    pub html: String,
    pub severity: Severity,
    pub incident_id: Option<Uuid>,
    /// Alerts and steps this mail reports.
    pub items: u32,
}

/// Settings the text depends on.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub base_url: String,
    pub text_cap: usize,
    pub top_groups: usize,
}

/// Makes a value safe for a header: no CR, LF or other control characters,
/// runs of space collapsed, at most `cap` characters.
pub fn header_safe(s: &str, cap: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    cut(&collapsed, cap)
}

/// Escapes text for HTML element content and attribute values.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Cuts at a character boundary, marking the cut.
pub fn cut(s: &str, cap: usize) -> String {
    if s.chars().count() <= cap {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(cap.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn secret_patterns() -> &'static [regex::Regex; 3] {
    static P: OnceLock<[regex::Regex; 3]> = OnceLock::new();
    P.get_or_init(|| {
        [
            regex::Regex::new(
                r#"(?i)\b(password|passwd|pwd|pass|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|session|cookie|auth)(\s*[=:]\s*|\s+)("[^"]*"|'[^']*'|\S+)"#,
            )
            .expect("static regex"),
            regex::Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}").expect("static regex"),
            regex::Regex::new(r"(?i)(-p|--password)(=|\s+)\S+").expect("static regex"),
        ]
    })
}

/// Masks values that look like credentials, then cuts to the cap. Applied to
/// every piece of event text a mail carries (summaries, command lines).
pub fn event_text(s: &str, cap: usize) -> String {
    let [kv, bearer, flag] = secret_patterns();
    let s = kv.replace_all(s, "$1$2[redacted]");
    let s = bearer.replace_all(&s, "$1 [redacted]");
    let s = flag.replace_all(&s, "$1$2[redacted]");
    let one_line: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cut(one_line.trim(), cap)
}

pub fn fmt_time(t: OffsetDateTime) -> String {
    t.replace_nanosecond(0)
        .unwrap_or(t)
        .format(&Rfc3339)
        .unwrap_or_default()
}

fn short_time(t: OffsetDateTime) -> String {
    format!("{:02}:{:02}:{:02} UTC", t.hour(), t.minute(), t.second())
}

fn sev(s: Severity) -> String {
    s.as_str().to_ascii_uppercase()
}

/// Percent-encodes a URL query value.
pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Ctx {
    fn base(&self) -> &str {
        self.base_url.trim_end_matches('/')
    }

    pub fn incident_link(&self, id: Uuid) -> String {
        format!("{}/#/incidents/{id}", self.base())
    }

    pub fn alert_link(&self, id: &str) -> String {
        format!("{}/#/alerts/{}", self.base(), url_encode(id))
    }

    /// A console search listing every alert in a time span.
    pub fn alerts_search(&self, from: OffsetDateTime, to: OffsetDateTime) -> String {
        format!(
            "{}/#/search?q={}&from={}&to={}",
            self.base(),
            url_encode("kind=alert"),
            url_encode(&fmt_time(from - time::Duration::seconds(1))),
            url_encode(&fmt_time(to + time::Duration::seconds(1)))
        )
    }

    pub fn page(&self, page: &str) -> String {
        format!("{}/#/{page}", self.base())
    }

    fn subject(&self, s: &str) -> String {
        header_safe(&format!("{PREFIX} {s}"), SUBJECT_CAP)
    }
}

/// A small document model so the plain-text and HTML parts say the same.
enum Block {
    Lead(String),
    Heading(String),
    Fields(Vec<(String, String)>),
    List(Vec<String>),
    Link(String, String),
}

fn text_of(blocks: &[Block]) -> String {
    let mut out = String::new();
    for b in blocks {
        match b {
            Block::Lead(s) => {
                out.push_str(s);
                out.push_str("\n\n");
            }
            Block::Heading(h) => {
                out.push_str(h);
                out.push('\n');
                out.push_str(&"-".repeat(h.chars().count().min(60)));
                out.push('\n');
            }
            Block::Fields(f) => {
                for (k, v) in f {
                    out.push_str(&format!("{k}: {v}\n"));
                }
                out.push('\n');
            }
            Block::List(l) => {
                for s in l {
                    out.push_str(&format!("- {s}\n"));
                }
                out.push('\n');
            }
            Block::Link(label, url) => {
                out.push_str(&format!("{label}: {url}\n\n"));
            }
        }
    }
    out.push_str("-- \nairgap-secops. Mail settings, mutes and the delivery log are on the Notifications page.\n");
    out
}

fn html_of(blocks: &[Block]) -> String {
    let mut out = String::from(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head>\
         <body style=\"font-family:sans-serif;font-size:14px;line-height:1.4\">",
    );
    for b in blocks {
        match b {
            Block::Lead(s) => out.push_str(&format!("<p>{}</p>", html_escape(s))),
            Block::Heading(h) => out.push_str(&format!("<h3>{}</h3>", html_escape(h))),
            Block::Fields(f) => {
                out.push_str("<table cellpadding=\"3\">");
                for (k, v) in f {
                    out.push_str(&format!(
                        "<tr><th align=\"left\" valign=\"top\">{}</th><td>{}</td></tr>",
                        html_escape(k),
                        html_escape(v)
                    ));
                }
                out.push_str("</table>");
            }
            Block::List(l) => {
                out.push_str("<ul>");
                for s in l {
                    out.push_str(&format!("<li>{}</li>", html_escape(s)));
                }
                out.push_str("</ul>");
            }
            Block::Link(label, url) => out.push_str(&format!(
                "<p><a href=\"{}\">{}</a></p>",
                html_escape(url),
                html_escape(label)
            )),
        }
    }
    out.push_str("<p style=\"color:#777;font-size:12px\">airgap-secops. Mail settings, mutes and the delivery log are on the Notifications page.</p></body></html>");
    out
}

fn uniq(items: &[Item], kind: EntityKind) -> Vec<String> {
    let mut v: Vec<String> = items.iter().flat_map(|i| i.values(kind)).collect();
    v.sort();
    v.dedup();
    v
}

fn list_or_none(v: &[String], cap: usize) -> String {
    if v.is_empty() {
        return "none".into();
    }
    let shown: Vec<&str> = v.iter().take(10).map(String::as_str).collect();
    let more = v.len().saturating_sub(shown.len());
    let s = shown.join(", ");
    let s = if more > 0 {
        format!("{s} and {more} more")
    } else {
        s
    };
    event_text(&s, cap)
}

/// `10.0.20.x` when the addresses share a /24, else a short list.
pub fn ip_summary(ips: &[String]) -> String {
    match ips.len() {
        0 => String::new(),
        1 => ips[0].clone(),
        n => {
            let nets: Vec<Option<String>> = ips
                .iter()
                .map(|ip| {
                    let p: Vec<&str> = ip.split('.').collect();
                    (p.len() == 4).then(|| format!("{}.{}.{}", p[0], p[1], p[2]))
                })
                .collect();
            if let Some(Some(first)) = nets.first()
                && nets.iter().all(|n| n.as_deref() == Some(first.as_str()))
            {
                return format!("{first}.x");
            }
            if n <= 3 {
                ips.join(", ")
            } else {
                format!("{} and {} more", ips[..3].join(", "), n - 3)
            }
        }
    }
}

fn alert_line(i: &Item, cap: usize) -> String {
    let what = match i.kind {
        ItemKind::Alert => format!("{} {}", sev(i.severity), i.title),
        ItemKind::Containment => format!("CONTAINMENT {}", i.title),
    };
    event_text(
        &format!(
            "{} on {} at {} ({})",
            what,
            i.primary(),
            short_time(i.time),
            i.reason
        ),
        cap,
    )
}

fn techniques(items: &[Item]) -> String {
    let mut t: Vec<String> = items
        .iter()
        .flat_map(|i| {
            i.techniques
                .iter()
                .map(|t| format!("{} ({})", t.id, t.tactic))
        })
        .collect();
    t.sort();
    t.dedup();
    if t.is_empty() {
        "none".into()
    } else {
        t.join(", ")
    }
}

fn next_steps(items: &[Item], cap: usize) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for i in items {
        for s in &i.next_steps {
            let s = event_text(s, cap);
            if !v.contains(&s) {
                v.push(s);
            }
        }
    }
    v.truncate(8);
    v
}

fn span(items: &[Item]) -> (OffsetDateTime, OffsetDateTime) {
    let first = items
        .iter()
        .map(|i| i.time)
        .min()
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let last = items.iter().map(|i| i.time).max().unwrap_or(first);
    (first, last)
}

/// Top alerts first: urgent, then most severe, then newest.
fn ranked(items: &[Item]) -> Vec<&Item> {
    let mut v: Vec<&Item> = items.iter().collect();
    v.sort_by(|a, b| {
        b.urgent
            .cmp(&a.urgent)
            .then(b.severity.cmp(&a.severity))
            .then(b.time.cmp(&a.time))
    });
    v
}

/// One mail for one incident: its first mail, or an update with the new alerts.
pub fn incident_mail(
    ctx: &Ctx,
    inc: &IncidentInfo,
    items: &[Item],
    risk: u32,
    update: bool,
) -> Composed {
    let cap = ctx.text_cap;
    let top = ranked(items);
    let severity = items
        .iter()
        .map(|i| i.severity)
        .max()
        .unwrap_or(inc.severity)
        .max(inc.severity);
    let host = items
        .iter()
        .map(Item::primary)
        .next()
        .unwrap_or_else(|| "-".into());
    let subject = if update {
        ctx.subject(&format!(
            "{} {} ({}) - update, {} new alert{}",
            sev(severity),
            inc.title,
            host,
            items.len(),
            if items.len() == 1 { "" } else { "s" }
        ))
    } else {
        ctx.subject(&format!("{} {} ({})", sev(severity), inc.title, host))
    };
    let lead_item = top.first().copied();
    let what = match lead_item {
        Some(i) if !i.summary.is_empty() => event_text(&i.summary, cap),
        Some(i) => event_text(&i.title, cap),
        None => String::new(),
    };
    let lead = format!(
        "{} INC-{:04} {}: {}. {} Why you got this mail: {}.",
        if update {
            "New activity on"
        } else {
            "Active malicious activity:"
        },
        inc.number,
        event_text(&inc.title, cap),
        what,
        if items.len() > 1 {
            format!("{} alerts in this mail.", items.len())
        } else {
            String::new()
        },
        lead_item.map(|i| i.reason.clone()).unwrap_or_default()
    );
    let (first, last) = span(items);
    let mut blocks = vec![
        Block::Lead(lead),
        Block::Fields(vec![
            ("Severity".into(), sev(severity)),
            ("Risk".into(), format!("{risk} points")),
            ("Status".into(), inc.status.clone()),
            (
                "Hosts".into(),
                list_or_none(&uniq(items, EntityKind::Host), cap),
            ),
            (
                "Users".into(),
                list_or_none(&uniq(items, EntityKind::User), cap),
            ),
            (
                "IPs".into(),
                list_or_none(&uniq(items, EntityKind::Ip), cap),
            ),
            ("MITRE ATT&CK".into(), techniques(items)),
            ("First seen".into(), fmt_time(first.min(inc.opened))),
            ("Last seen".into(), fmt_time(last)),
        ]),
        Block::Heading(if update { "New alerts" } else { "Top alerts" }.into()),
        Block::List(top.iter().take(10).map(|i| alert_line(i, cap)).collect()),
    ];
    if top.len() > 10 {
        blocks.push(Block::Lead(format!(
            "{} more alerts are on the incident.",
            top.len() - 10
        )));
    }
    let steps = next_steps(items, cap);
    if !steps.is_empty() {
        blocks.push(Block::Heading("Recommended next steps".into()));
        blocks.push(Block::List(steps));
    }
    blocks.push(Block::Link(
        format!("Open INC-{:04}", inc.number),
        ctx.incident_link(inc.id),
    ));
    Composed {
        kind: if update {
            MailKind::Update
        } else {
            MailKind::Incident
        },
        subject,
        text: text_of(&blocks),
        html: html_of(&blocks),
        severity,
        incident_id: Some(inc.id),
        items: items.len() as u32,
    }
}

/// Alerts grouped by rule, host and incident.
#[derive(Debug, Clone)]
pub struct Group {
    pub rule_id: String,
    pub title: String,
    pub host: String,
    pub incident: Option<(u64, Uuid)>,
    pub count: u32,
    pub first: OffsetDateTime,
    pub last: OffsetDateTime,
    pub ips: Vec<String>,
    pub severity: Severity,
    pub urgent: bool,
}

pub fn groups(items: &[Item]) -> Vec<Group> {
    let mut map: BTreeMap<(String, String, Option<Uuid>), Group> = BTreeMap::new();
    for i in items {
        let key = (i.rule_id.clone(), i.primary(), i.incident_id());
        let g = map.entry(key).or_insert_with(|| Group {
            rule_id: i.rule_id.clone(),
            title: i.title.clone(),
            host: i.primary(),
            incident: i.incident.as_ref().map(|x| (x.number, x.id)),
            count: 0,
            first: i.time,
            last: i.time,
            ips: Vec::new(),
            severity: i.severity,
            urgent: false,
        });
        g.count += 1;
        g.first = g.first.min(i.time);
        g.last = g.last.max(i.time);
        g.severity = g.severity.max(i.severity);
        g.urgent |= i.urgent;
        for ip in i.values(EntityKind::Ip) {
            if !g.ips.contains(&ip) {
                g.ips.push(ip);
            }
        }
    }
    let mut v: Vec<Group> = map.into_values().collect();
    for g in &mut v {
        g.ips.sort();
    }
    v.sort_by(|a, b| {
        b.urgent
            .cmp(&a.urgent)
            .then(b.severity.cmp(&a.severity))
            .then(b.count.cmp(&a.count))
            .then(a.rule_id.cmp(&b.rule_id))
    });
    v
}

fn group_line(g: &Group, cap: usize) -> String {
    let from = if g.ips.is_empty() {
        String::new()
    } else {
        format!(" from {}", ip_summary(&g.ips))
    };
    let inc = g
        .incident
        .map(|(n, _)| format!(" [INC-{n:04}]"))
        .unwrap_or_default();
    let when = if g.count == 1 {
        format!("at {}", short_time(g.first))
    } else {
        format!("first {}, last {}", short_time(g.first), short_time(g.last))
    };
    event_text(
        &format!(
            "{} x {} {} on {}{} ({}){}",
            g.count,
            sev(g.severity),
            g.title,
            g.host,
            from,
            when,
            inc
        ),
        cap,
    )
}

/// Which summary a batch is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryKind {
    /// Several incidents or loose alerts in one window.
    Window,
    /// One summary in a storm.
    Storm,
    /// The storm has ended.
    StormOver,
}

/// Totals a storm mail carries beyond its own batch.
#[derive(Debug, Clone, Default)]
pub struct StormTotals {
    pub total: u32,
    pub since: Option<OffsetDateTime>,
    pub mails: u32,
}

/// One mail summarizing many alerts, grouped, with the top groups in detail.
pub fn summary_mail(
    ctx: &Ctx,
    kind: SummaryKind,
    items: &[Item],
    new_incidents: &[(IncidentInfo, u32)],
    storm: Option<&StormTotals>,
    now: OffsetDateTime,
) -> Composed {
    let cap = ctx.text_cap;
    let gs = groups(items);
    let severity = items
        .iter()
        .map(|i| i.severity)
        .max()
        .unwrap_or(Severity::Info);
    let n = items.len();
    let inc_count = {
        let mut ids: Vec<Uuid> = items.iter().filter_map(Item::incident_id).collect();
        ids.sort();
        ids.dedup();
        ids.len()
    };
    let urgent: Vec<&Item> = ranked(items).into_iter().filter(|i| i.urgent).collect();
    let plural = |k: usize, w: &str| format!("{k} {w}{}", if k == 1 { "" } else { "s" });
    let totals = format!(
        "{} in {}{}",
        plural(n, "alert"),
        plural(gs.len(), "group"),
        if inc_count > 0 {
            format!(", {}", plural(inc_count, "incident"))
        } else {
            String::new()
        }
    );
    let subject = match kind {
        SummaryKind::Window => match urgent.first() {
            Some(u) => ctx.subject(&format!(
                "{} {} ({}) and {}",
                sev(severity),
                u.title,
                u.primary(),
                totals
            )),
            None => ctx.subject(&format!("{} {}", sev(severity), totals)),
        },
        SummaryKind::Storm => ctx.subject(&format!(
            "{} Alert storm: {}{}",
            sev(severity),
            totals,
            match urgent.first() {
                Some(u) => format!(", including {} on {}", u.title, u.primary()),
                None => String::new(),
            }
        )),
        SummaryKind::StormOver => ctx.subject(&format!(
            "{} Alert storm over: {} in total",
            sev(severity),
            plural(storm.map_or(n as u32, |s| s.total) as usize, "alert")
        )),
    };
    let (first, last) = span(items);
    let mut blocks = Vec::new();
    let lead = match kind {
        SummaryKind::Window => format!(
            "{} arrived together, so they come as one summary. Each group below is one rule on one host.",
            totals
        ),
        SummaryKind::Storm => {
            let s = storm.cloned().unwrap_or_default();
            format!(
                "Alert storm in progress since {}: {} so far. Mail is limited to one summary every few minutes until it ends; this one covers {}.",
                s.since.map(fmt_time).unwrap_or_default(),
                plural(s.total as usize, "alert"),
                totals
            )
        }
        SummaryKind::StormOver => {
            let s = storm.cloned().unwrap_or_default();
            format!(
                "The alert storm that began {} is over: {} in total, reported in {} mail{} including this one. This last part covers {}.",
                s.since.map(fmt_time).unwrap_or_default(),
                plural(s.total as usize, "alert"),
                s.mails + 1,
                if s.mails == 0 { "" } else { "s" },
                totals
            )
        }
    };
    if !urgent.is_empty() {
        blocks.push(Block::Heading("Urgent".into()));
        blocks.push(Block::List(
            urgent.iter().take(10).map(|i| alert_line(i, cap)).collect(),
        ));
    }
    blocks.push(Block::Lead(lead));
    if !items.is_empty() {
        blocks.push(Block::Fields(vec![
            ("Highest severity".into(), sev(severity)),
            ("Alerts".into(), n.to_string()),
            ("Groups".into(), gs.len().to_string()),
            (
                "Hosts".into(),
                list_or_none(&uniq(items, EntityKind::Host), cap),
            ),
            (
                "Users".into(),
                list_or_none(&uniq(items, EntityKind::User), cap),
            ),
            ("MITRE ATT&CK".into(), techniques(items)),
            ("First seen".into(), fmt_time(first)),
            ("Last seen".into(), fmt_time(last)),
        ]));
    }
    if !new_incidents.is_empty() {
        blocks.push(Block::Heading("New incidents".into()));
        blocks.push(Block::List(
            new_incidents
                .iter()
                .map(|(inc, risk)| {
                    event_text(
                        &format!(
                            "INC-{:04} {} {} (risk {}): {}",
                            inc.number,
                            sev(inc.severity),
                            inc.title,
                            risk,
                            ctx.incident_link(inc.id)
                        ),
                        cap.max(160),
                    )
                })
                .collect(),
        ));
    }
    if !gs.is_empty() {
        let top = ctx.top_groups.max(1);
        blocks.push(Block::Heading(format!(
            "Top {} of {}",
            plural(top.min(gs.len()), "group"),
            gs.len()
        )));
        blocks.push(Block::List(
            gs.iter().take(top).map(|g| group_line(g, cap)).collect(),
        ));
        if gs.len() > top {
            let rest: u32 = gs.iter().skip(top).map(|g| g.count).sum();
            blocks.push(Block::Lead(format!(
                "{} more groups with {} alerts are in the console.",
                gs.len() - top,
                rest
            )));
        }
    }
    let steps = next_steps(items, cap);
    if !steps.is_empty() {
        blocks.push(Block::Heading("Recommended next steps".into()));
        blocks.push(Block::List(steps));
    }
    let from = storm.and_then(|s| s.since).unwrap_or(first).min(first);
    let to = if items.is_empty() { now } else { last };
    blocks.push(Block::Link(
        "Every alert in the console".into(),
        ctx.alerts_search(from, to),
    ));
    Composed {
        kind: match kind {
            SummaryKind::Window => MailKind::Summary,
            SummaryKind::Storm => MailKind::Storm,
            SummaryKind::StormOver => MailKind::StormOver,
        },
        subject,
        text: text_of(&blocks),
        html: html_of(&blocks),
        severity,
        incident_id: None,
        items: n as u32,
    }
}

/// The one mail sent when the hourly cap held mail back.
pub fn digest_mail(ctx: &Ctx, held: u32, since: OffsetDateTime, now: OffsetDateTime) -> Composed {
    let blocks = vec![
        Block::Lead(format!(
            "The hourly mail cap was reached. {held} more alert{} arrived since {} and were not mailed one by one.",
            if held == 1 { "" } else { "s" },
            fmt_time(since)
        )),
        Block::Link(
            "See them in the console".into(),
            ctx.alerts_search(since, now),
        ),
    ];
    Composed {
        kind: MailKind::Digest,
        subject: ctx.subject(&format!(
            "Mail cap reached: {held} more alert{} suppressed, see the console",
            if held == 1 { "" } else { "s" }
        )),
        text: text_of(&blocks),
        html: html_of(&blocks),
        severity: Severity::Info,
        incident_id: None,
        items: held,
    }
}

/// What a mute held, sent when it ends.
pub fn mute_summary_mail(
    ctx: &Ctx,
    m: &crate::mute::Mute,
    held: &[(OffsetDateTime, String, u32)],
) -> Composed {
    let alerts: u32 = held.iter().map(|h| h.2).sum();
    let mut blocks = vec![
        Block::Lead(format!(
            "The mute set by {} ({}) has ended. While it ran, {} mail{} covering {} alert{} {} held back.",
            m.created_by,
            event_text(&m.reason, 200),
            held.len(),
            if held.len() == 1 { "" } else { "s" },
            alerts,
            if alerts == 1 { "" } else { "s" },
            if m.send_to.is_some() {
                "were sent to them only instead of being"
            } else {
                "were"
            }
        )),
        Block::Fields(vec![
            ("Scope".into(), event_text(&m.scope.describe(), 300)),
            ("Started".into(), fmt_time(m.created)),
            ("Ended".into(), fmt_time(m.ended.unwrap_or(m.expires))),
            (
                "Ended by".into(),
                m.ended_by.clone().unwrap_or_else(|| "expiry".into()),
            ),
        ]),
        Block::Heading("Held mail".into()),
        Block::List(
            held.iter()
                .take(30)
                .map(|(t, s, _)| event_text(&format!("{} {}", short_time(*t), s), 250))
                .collect(),
        ),
    ];
    if held.len() > 30 {
        blocks.push(Block::Lead(format!(
            "{} more are in the delivery log.",
            held.len() - 30
        )));
    }
    blocks.push(Block::Link(
        "Delivery log".into(),
        ctx.page("notifications"),
    ));
    let from = m.created;
    blocks.push(Block::Link(
        "Every alert from the muted time".into(),
        ctx.alerts_search(from, m.ended.unwrap_or(m.expires)),
    ));
    Composed {
        kind: MailKind::MuteSummary,
        subject: ctx.subject(&format!(
            "Mute ended: {} mail{} held ({})",
            held.len(),
            if held.len() == 1 { "" } else { "s" },
            m.reason
        )),
        text: text_of(&blocks),
        html: html_of(&blocks),
        severity: Severity::Info,
        incident_id: None,
        items: alerts,
    }
}

/// A change to the mute or the mail settings: always sent, whatever mutes say.
pub fn tamper_mail(ctx: &Ctx, what: &str, by: &str, detail: &str, now: OffsetDateTime) -> Composed {
    let blocks = vec![
        Block::Lead(format!(
            "{} changed the email alerting at {}: {}. If this was not you or another administrator, treat it as an intruder blinding the SOC.",
            by,
            fmt_time(now),
            event_text(what, 200)
        )),
        Block::Fields(vec![("Detail".into(), event_text(detail, 600))]),
        Block::Link("Notifications page".into(), ctx.page("notifications")),
    ];
    Composed {
        kind: MailKind::Tamper,
        subject: ctx.subject(&format!("HIGH Email alerting changed by {by}: {what}")),
        text: text_of(&blocks),
        html: html_of(&blocks),
        severity: Severity::High,
        incident_id: None,
        items: 0,
    }
}

pub fn test_mail(ctx: &Ctx, by: &str, now: OffsetDateTime) -> Composed {
    let blocks = vec![
        Block::Lead(format!(
            "This is a test mail from airgap-secops, sent by {by} at {}. Alert mail will reach this address.",
            fmt_time(now)
        )),
        Block::Link("Notifications page".into(), ctx.page("notifications")),
    ];
    Composed {
        kind: MailKind::Test,
        subject: ctx.subject("Test email"),
        text: text_of(&blocks),
        html: html_of(&blocks),
        severity: Severity::Info,
        incident_id: None,
        items: 0,
    }
}

/// A playbook's `email` step: its own subject and body, rendered from the run.
pub fn playbook_mail(
    ctx: &Ctx,
    playbook: &str,
    subject: &str,
    body: &str,
    incident: Option<Uuid>,
) -> Composed {
    let mut blocks = vec![Block::Lead(cut(body, 20_000))];
    blocks.push(Block::Fields(vec![(
        "Playbook".into(),
        event_text(playbook, 200),
    )]));
    if let Some(id) = incident {
        blocks.push(Block::Link(
            "Open the incident".into(),
            ctx.incident_link(id),
        ));
    }
    Composed {
        kind: MailKind::Playbook,
        subject: ctx.subject(subject),
        text: text_of(&blocks),
        html: html_of(&blocks),
        severity: Severity::Info,
        incident_id: incident,
        items: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_safe_strips_line_breaks_and_caps_length() {
        assert_eq!(header_safe("a\r\nBcc: x@evil\tb", 100), "a Bcc: x@evil b");
        assert_eq!(header_safe(&"x".repeat(500), 20).chars().count(), 20);
    }

    #[test]
    fn html_escape_neutralizes_markup() {
        assert_eq!(
            html_escape("<script>alert('x')</script>&\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;&quot;"
        );
    }

    #[test]
    fn secrets_in_event_text_are_masked_and_long_text_is_cut() {
        let s = event_text(
            "curl -H 'Authorization: Bearer abcdefghijklmnop' https://x --password=hunter2 token=s3cr3t", // gitleaks:allow
            400,
        );
        assert!(!s.contains("abcdefghijklmnop"), "{s}");
        assert!(!s.contains("hunter2"), "{s}");
        assert!(!s.contains("s3cr3t"), "{s}");
        assert!(s.contains("[redacted]"));
        let long = event_text(&"a".repeat(1000), 50);
        assert_eq!(long.chars().count(), 50);
        assert!(long.ends_with("..."));
    }

    #[test]
    fn ip_summary_collapses_a_shared_net() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(ip_summary(&v(&["10.0.20.3", "10.0.20.77"])), "10.0.20.x");
        assert_eq!(ip_summary(&v(&["10.0.0.1"])), "10.0.0.1");
        assert_eq!(
            ip_summary(&v(&["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"])),
            "1.1.1.1, 2.2.2.2, 3.3.3.3 and 1 more"
        );
    }

    #[test]
    fn links_are_built_from_the_base_url() {
        let c = Ctx {
            base_url: "https://secops.example/".into(),
            text_cap: 300,
            top_groups: 5,
        };
        let id = Uuid::nil();
        assert_eq!(
            c.incident_link(id),
            "https://secops.example/#/incidents/00000000-0000-0000-0000-000000000000"
        );
        assert!(
            c.alerts_search(OffsetDateTime::UNIX_EPOCH, OffsetDateTime::UNIX_EPOCH)
                .starts_with("https://secops.example/#/search?q=kind%3Dalert&from=")
        );
    }
}
