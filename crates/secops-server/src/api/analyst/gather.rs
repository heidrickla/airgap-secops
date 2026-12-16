//! Retrieval: what the platform fetches before the model sees a question. Every
//! record goes into the grounding with its id, a label and a UI route, so the
//! answer can cite it and the UI can link the citation. Only data the caller
//! may read is fetched (restricted incidents follow the caller), and nothing
//! from configuration, connectors or users is ever added.

use crate::app::App;
use crate::web::{ApiError, ApiResult};
use secops_analyst::{Grounding, Kind, Task};
use secops_case::{AlertFilter, Caller};
use secops_core::{Alert, Entity, EntityKind, Event, QueryEngine, TimeRange};
use secops_edr::{Tree, TreeLimits};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Characters `encodeURIComponent` leaves alone.
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A UI hash route, as `buildHash` in ui/util.js writes it.
pub fn route(parts: &[&str], query: &[(&str, &str)]) -> String {
    let mut s = format!(
        "#/{}",
        parts.iter().map(|p| enc(p)).collect::<Vec<_>>().join("/")
    );
    let q: Vec<String> = query
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect();
    if !q.is_empty() {
        s.push('?');
        s.push_str(&q.join("&"));
    }
    s
}

fn event_href(id: &str) -> String {
    route(
        &["search"],
        &[("q", &format!("id={id}")), ("from", "-30d"), ("to", "now")],
    )
}

fn uuid(s: &str, what: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(s.trim()).map_err(|_| ApiError::bad(format!("not an {what} id")))
}

fn alert_data(a: &Alert) -> Value {
    json!({
        "id": a.id, "time": a.time.unix_timestamp(), "time_utc": crate::util::rfc3339(a.time),
        "rule_id": a.rule_id, "title": a.title, "severity": a.severity, "risk": a.risk,
        "techniques": a.techniques, "entities": a.entities, "summary": a.summary,
        "events": a.event_ids.len(), "incident_id": a.incident_id,
    })
}

fn event_data(e: &Event) -> Value {
    json!({
        "id": e.id, "time": crate::util::rfc3339(e.time), "source": e.source, "kind": e.kind,
        "host": e.host, "severity": e.severity, "message": e.message, "user": e.user,
        "src_ip": e.src_ip, "dst_ip": e.dst_ip, "process": e.process, "action": e.action,
        "fields": e.fields, "tags": e.tags,
    })
}

fn add_alert(g: &mut Grounding, a: &Alert) -> Option<String> {
    let id = a.id.to_string();
    g.add(
        Kind::Alert,
        &id,
        &a.title,
        &route(&["alerts", &id], &[]),
        alert_data(a),
    )
}

fn add_event(g: &mut Grounding, e: &Event, for_ref: Option<&str>) -> Option<String> {
    let id = e.id.to_string();
    let mut data = event_data(e);
    if let Some(r) = for_ref {
        data["evidence_for"] = json!(r);
    }
    let label = format!(
        "{} {}",
        e.host,
        e.message.chars().take(60).collect::<String>()
    );
    g.add(Kind::Event, &id, &label, &event_href(&id), data)
}

/// Up to `per_alert` stored events of each alert, `max` in all.
fn add_alert_events(
    g: &mut Grounding,
    app: &App,
    alerts: &[(String, &Alert)],
    per_alert: usize,
    max: usize,
) -> Vec<Event> {
    let mut out = Vec::new();
    for (r, a) in alerts {
        for id in a.event_ids.iter().take(per_alert) {
            if out.len() >= max {
                return out;
            }
            if let Ok(Some(e)) = app.store.get(*id) {
                add_event(g, &e, Some(r));
                out.push(e);
            }
        }
    }
    out
}

/// Processes and their links (`Tree` and storyline JSON), as records.
fn add_processes(
    g: &mut Grounding,
    procs: &[Value],
    links: &[Value],
    max_procs: usize,
    max_links: usize,
) -> BTreeSet<String> {
    let s = |v: &Value, k: &str| v[k].as_str().unwrap_or("").to_owned();
    for p in procs.iter().take(max_procs) {
        let id = s(p, "entity_id");
        let label = format!(
            "{} pid {} on {}",
            p["name"].as_str().unwrap_or("process"),
            p["pid"]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".into()),
            s(p, "host")
        );
        let href = route(&["endpoints", "tree", &id], &[]);
        g.add(Kind::Process, &id, &label, &href, p.clone());
    }
    let mut cids = BTreeSet::new();
    for l in links.iter().take(max_links) {
        let (kind, key, owner) = (s(l, "kind"), s(l, "key"), s(l, "entity_id"));
        let (label, href) = if kind == "network" {
            cids.insert(key.clone());
            (
                format!("connection {key}"),
                route(&["network", "flow", &key], &[]),
            )
        } else {
            (
                format!("{kind} {key}"),
                route(&["endpoints", "tree", &owner], &[]),
            )
        };
        g.add(
            Kind::Link,
            &format!("{owner}|{kind}|{key}"),
            &label,
            &href,
            l.clone(),
        );
    }
    cids
}

fn add_tree(g: &mut Grounding, t: &Tree, max_procs: usize, max_links: usize) -> BTreeSet<String> {
    let v = serde_json::to_value(t).unwrap_or(Value::Null);
    let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    add_processes(g, &list("processes"), &list("links"), max_procs, max_links)
}

/// The storyline around some alerts (process trees, their connections and files).
fn add_storyline(
    g: &mut Grounding,
    app: &App,
    alerts: &[Alert],
    max_procs: usize,
    max_links: usize,
) -> BTreeSet<String> {
    let Ok(s) = crate::edr::storyline(app, alerts) else {
        return BTreeSet::new();
    };
    let list = |k: &str| s[k].as_array().cloned().unwrap_or_default();
    let (procs, links) = (list("processes"), list("links"));
    let mut cids = add_processes(g, &procs, &links, max_procs, max_links);
    for c in s["community_ids"].as_array().into_iter().flatten() {
        if let Some(c) = c.as_str() {
            cids.insert(c.to_owned());
        }
    }
    cids
}

fn intel_type(kind: EntityKind) -> bool {
    matches!(kind, EntityKind::Ip | EntityKind::Domain | EntityKind::Hash)
}

/// The entities as records, and what threat intel knows about addresses,
/// domains and hashes among them.
fn add_entities(
    g: &mut Grounding,
    app: &App,
    entities: &[Entity],
    max: usize,
    now: OffsetDateTime,
) {
    let mut looked = 0;
    for e in entities.iter().take(max) {
        let key = format!("{}:{}", e.kind.as_str(), e.value);
        let href = route(&["entities", &key], &[]);
        g.add(
            Kind::Entity,
            &key,
            &key,
            &href,
            json!({"kind": e.kind, "value": e.value}),
        );
        if !intel_type(e.kind) || looked >= 10 {
            continue;
        }
        looked += 1;
        let Ok(x) = app
            .intel
            .enrich(&e.value, None, app.matcher.score_floor(), now)
        else {
            continue;
        };
        let indicator = x.indicator.as_ref().map(|i| {
            json!({
                "score": i.score, "status": i.status, "severity": i.ioc.severity, "source": i.ioc.source,
                "sources": i.sources.iter().map(|s| &s.source).collect::<Vec<_>>(),
                "tags": i.ioc.tags, "description": i.ioc.description,
                "first_seen": crate::util::rfc3339(i.ioc.first_seen), "last_seen": crate::util::rfc3339(i.ioc.last_seen),
                "sightings": i.sightings,
            })
        });
        let data = json!({
            "value": e.value, "known_indicator": indicator,
            "covering_indicators": x.covering.iter().map(|c| json!({"value": c.ioc.value, "score": c.score})).collect::<Vec<_>>(),
            "warninglist": x.warninglist,
            "sightings": {"total": x.sightings.total, "true_positive": x.sightings.true_positive, "false_positive": x.sightings.false_positive},
            "actors": x.actors.iter().map(|n| &n.label).collect::<Vec<_>>(),
            "malware": x.malware.iter().map(|n| &n.label).collect::<Vec<_>>(),
            "reports": x.reports.iter().map(|n| &n.label).collect::<Vec<_>>(),
        });
        let href = route(&["intel"], &[("tab", "indicators"), ("q", &e.value)]);
        g.add(
            Kind::Intel,
            &e.value,
            &format!("intel on {}", e.value),
            &href,
            data,
        );
    }
}

/// The sensor's and endpoints' records of a few connections, by Community ID.
fn add_flows(
    g: &mut Grounding,
    app: &App,
    cids: &BTreeSet<String>,
    max_flows: usize,
    per_flow: usize,
    now: OffsetDateTime,
) {
    let range = TimeRange {
        from: now - Duration::days(7),
        to: now,
    };
    for cid in cids.iter().take(max_flows) {
        let q = format!("network.community_id={}", crate::util::query_term(cid));
        let Ok(r) = app.query.run(&q, range, per_flow) else {
            continue;
        };
        if r.rows.is_empty() {
            continue;
        }
        let href = route(&["network", "flow", cid], &[]);
        g.add(
            Kind::Flow,
            cid,
            &format!("connection {cid}"),
            &href,
            json!({"community_id": cid, "records": r.rows, "matched": r.matched}),
        );
    }
}

fn add_playbooks(g: &mut Grounding, app: &App, now: OffsetDateTime) {
    let db = app.db();
    let Ok(list) = secops_playbook::list_playbooks(&db, now) else {
        return;
    };
    for s in list.into_iter().filter(|p| p.enabled).take(25) {
        let Ok(pb) = secops_playbook::get_playbook(&db, &s.id) else {
            continue;
        };
        // Step names and kinds only: step settings can name connectors and URLs.
        let steps: Vec<Value> = pb
            .steps
            .iter()
            .map(|st| {
                let kind = serde_json::to_value(&st.kind)
                    .ok()
                    .and_then(|v| v["kind"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                json!({"step": st.label.clone().unwrap_or_else(|| st.id.clone()), "kind": kind})
            })
            .collect();
        g.add(
            Kind::Playbook,
            &pb.id,
            &pb.name,
            &route(&["playbooks", &pb.id], &[]),
            json!({"id": pb.id, "name": pb.name, "description": pb.description, "trigger": pb.trigger, "steps": steps, "runs_24h": s.runs_24h}),
        );
    }
}

/// The response actions the endpoint agents on these hosts accept.
const ACTIONS: &[(&str, &str, &str)] = &[
    (
        "isolate",
        "minutes",
        "Cut the host off the network, keeping only its channel to the SOC, until a release time.",
    ),
    ("release", "", "End an isolation early."),
    (
        "kill",
        "pid, entity_id",
        "Kill one process, only if the pid is still that process.",
    ),
    (
        "quarantine",
        "path",
        "Move a file into the agent's quarantine; it can be restored.",
    ),
    (
        "collect_file",
        "path",
        "Upload a copy of a file to the SOC for analysis.",
    ),
    (
        "triage",
        "",
        "Collect a triage bundle (processes, sockets, logins, persistence).",
    ),
    ("yara_scan", "paths", "Scan paths with the YARA hunt rules."),
    ("inventory", "", "Collect the installed software list."),
    (
        "live",
        "command",
        "Run one read-only allowlisted command (ps, sockets, who, last, ...).",
    ),
];

fn add_actions(g: &mut Grounding, app: &App, entities: &[Entity], now: OffsetDateTime) {
    let mut agents = Vec::new();
    for e in entities.iter().filter(|e| e.kind == EntityKind::Host) {
        if let Ok(list) = app.fleet.agents_on_host(&e.value, now) {
            agents.extend(list.into_iter().filter(|a| !a.revoked));
        }
    }
    if agents.is_empty() {
        return;
    }
    let hosts: Vec<Value> = agents
        .iter()
        .map(|a| json!({"hostname": a.hostname, "agent_id": a.id, "online": a.online, "isolated": a.isolated}))
        .collect();
    let href = if agents.len() == 1 {
        route(&["endpoints", &agents[0].id], &[])
    } else {
        route(&["endpoints"], &[])
    };
    for (name, args, what) in ACTIONS {
        g.add(
            Kind::Action,
            name,
            &format!("{name} on {}", agents.iter().map(|a| a.hostname.as_str()).collect::<Vec<_>>().join(", ")),
            &href,
            json!({"action": name, "arguments": args, "what_it_does": what, "hosts": hosts, "needs": "an analyst's click in the UI; the assistant cannot run it"}),
        );
    }
}

fn incident(app: &App, caller: &Caller, id: &str, g: &mut Grounding) -> ApiResult<()> {
    let now = OffsetDateTime::now_utc();
    let id = uuid(id, "incident")?;
    let d = secops_case::get_incident(&app.db(), id, caller, now)?;
    let i = &d.incident.incident;
    let ids = id.to_string();
    g.add(
        Kind::Incident,
        &ids,
        &format!("INC-{:04} {}", i.number, i.title),
        &route(&["incidents", &ids], &[]),
        json!({
            "number": i.number, "title": i.title, "status": i.status, "severity": i.severity,
            "assignee": i.assignee, "opened": crate::util::rfc3339(i.opened), "updated": crate::util::rfc3339(i.updated),
            "due": crate::util::rfc3339(i.due), "overdue": d.incident.overdue, "entities": i.entities,
            "techniques": i.techniques, "tags": i.tags, "alerts": d.alerts.len(),
        }),
    );
    let mut refs = Vec::new();
    for a in d.alerts.iter().take(30) {
        if let Some(r) = add_alert(g, a) {
            refs.push((r, a));
        }
    }
    let skip = d.timeline.len().saturating_sub(20);
    for e in d.timeline.iter().skip(skip) {
        let eid = e.id.to_string();
        g.add(
            Kind::Timeline,
            &eid,
            &format!("{} by {}", serde_json::to_value(e.kind).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default(), e.author),
            &route(&["incidents", &ids], &[]),
            json!({"time": crate::util::rfc3339(e.time), "author": e.author, "kind": e.kind, "text": e.text, "data": e.data}),
        );
    }
    let events = add_alert_events(g, app, &refs, 3, 30);
    let mut cids = add_storyline(g, app, &d.alerts, 40, 30);
    cids.extend(
        events
            .iter()
            .filter_map(|e| e.fields.get("network.community_id").cloned()),
    );
    add_entities(g, app, &i.entities, 15, now);
    add_flows(g, app, &cids, 3, 5, now);
    Ok(())
}

fn alert(
    app: &App,
    caller: &Caller,
    id: &str,
    next_steps: bool,
    g: &mut Grounding,
) -> ApiResult<()> {
    let now = OffsetDateTime::now_utc();
    let a = secops_case::get_alert(&app.db(), uuid(id, "alert")?, caller)?;
    let r = add_alert(g, &a);
    if let Some(inc) = a.incident_id
        && let Ok(d) = secops_case::get_incident(&app.db(), inc, caller, now)
    {
        let i = &d.incident.incident;
        let ids = inc.to_string();
        g.add(
            Kind::Incident,
            &ids,
            &format!("INC-{:04} {}", i.number, i.title),
            &route(&["incidents", &ids], &[]),
            json!({"number": i.number, "title": i.title, "status": i.status, "severity": i.severity, "assignee": i.assignee, "alerts": d.alerts.len()}),
        );
    }
    let refs: Vec<(String, &Alert)> = r.map(|r| (r, &a)).into_iter().collect();
    let events = add_alert_events(g, app, &refs, 10, 10);
    let mut cids = add_storyline(g, app, std::slice::from_ref(&a), 25, 20);
    cids.extend(
        events
            .iter()
            .filter_map(|e| e.fields.get("network.community_id").cloned()),
    );
    add_entities(g, app, &a.entities, 10, now);
    add_flows(g, app, &cids, 2, 5, now);
    if next_steps {
        add_playbooks(g, app, now);
        add_actions(g, app, &a.entities, now);
    }
    Ok(())
}

fn rule(app: &App, caller: &Caller, id: &str, g: &mut Grounding) -> ApiResult<()> {
    let rule = app
        .engine()
        .rule(id.trim())
        .cloned()
        .ok_or_else(|| ApiError::not_found("rule"))?;
    let yaml = match crate::rules::custom_yaml(&app.db(), &rule.id)? {
        Some(y) => y,
        None => app
            .shipped_rules
            .get(&rule.id)
            .map(|s| s.text.clone())
            .unwrap_or_else(|| rule.to_yaml()),
    };
    let data = json!({"rule": rule, "yaml": yaml, "source": if app.shipped_rules.contains_key(&rule.id) { "shipped" } else { "custom" }});
    g.add(
        Kind::Rule,
        &rule.id,
        &rule.title,
        &route(&["detections", &rule.id], &[]),
        data,
    );
    let recent = secops_case::list_alerts(
        &app.db(),
        &AlertFilter {
            rule: Some(rule.id.clone()),
            limit: Some(5),
            ..AlertFilter::default()
        },
        caller,
    )
    .unwrap_or_default();
    for a in &recent {
        add_alert(g, a);
    }
    Ok(())
}

fn event(app: &App, id: &str, g: &mut Grounding) -> ApiResult<()> {
    let now = OffsetDateTime::now_utc();
    let e = app
        .store
        .get(uuid(id, "event")?)
        .map_err(anyhow::Error::from)?
        .ok_or_else(|| ApiError::not_found("event"))?;
    add_event(g, &e, None);
    let mut cids = BTreeSet::new();
    if let Some(p) = e.fields.get("process.entity_id")
        && let Ok(t) = app.fleet.tree(p, TreeLimits::default())
    {
        cids = add_tree(g, &t, 30, 20);
    }
    if let Some(c) = e.fields.get("network.community_id") {
        cids.insert(c.clone());
    }
    add_entities(g, app, &e.entities(), 8, now);
    add_flows(g, app, &cids, 2, 8, now);
    Ok(())
}

fn tree(app: &App, entity_id: &str, g: &mut Grounding) -> ApiResult<()> {
    let now = OffsetDateTime::now_utc();
    let t = app
        .fleet
        .tree(entity_id.trim(), TreeLimits::default())
        .map_err(crate::edr::edr_error)?;
    let cids = add_tree(g, &t, 60, 40);
    add_flows(g, app, &cids, 3, 5, now);
    Ok(())
}

/// Retrieves the records for one task. Runs on a blocking thread.
pub fn for_task(
    app: &App,
    caller: &Caller,
    task: Task,
    id: &str,
    budget: usize,
) -> ApiResult<Grounding> {
    let mut g = Grounding::new(budget);
    match task {
        Task::IncidentSummary => incident(app, caller, id, &mut g)?,
        Task::AlertSummary => alert(app, caller, id, false, &mut g)?,
        Task::AlertNextSteps => alert(app, caller, id, true, &mut g)?,
        Task::ExplainRule => rule(app, caller, id, &mut g)?,
        Task::ExplainEvent => event(app, id, &mut g)?,
        Task::ExplainTree => tree(app, id, &mut g)?,
        Task::Query => return Err(ApiError::bad("use /api/analyst/query for search")),
    }
    Ok(g)
}

/// The field names (and a few top values) seen in a range, as data for the
/// plain-English search.
pub fn fields(app: &App, range: TimeRange, budget: usize) -> ApiResult<Grounding> {
    let mut g = Grounding::new(budget);
    let mut f = app.query.fields_summary("*", range)?;
    f.sort_by_key(|a| std::cmp::Reverse(a.count));
    for s in f.iter().take(60) {
        let top: Vec<String> = s
            .top
            .iter()
            .take(3)
            .map(|v| v.value.chars().take(60).collect())
            .collect();
        g.add(
            Kind::Field,
            &s.name,
            &s.name,
            "",
            json!({"field": s.name, "events": s.count, "top_values": top}),
        );
    }
    Ok(g)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_match_the_ui_hash_builder() {
        assert_eq!(route(&["alerts", "a b"], &[]), "#/alerts/a%20b");
        assert_eq!(event_href("0190"), "#/search?q=id%3D0190&from=-30d&to=now");
        assert_eq!(
            route(&["network", "flow", "1:Q9Z/+4="], &[]),
            "#/network/flow/1%3AQ9Z%2F%2B4%3D"
        );
        assert_eq!(
            route(&["intel"], &[("tab", "indicators"), ("q", "")]),
            "#/intel?tab=indicators"
        );
    }
}

#[cfg(test)]
mod sample_config {
    #[test]
    fn the_deploy_sample_keeps_the_analyst_off() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/secops/config.toml");
        let cfg = crate::Config::load(&p).unwrap();
        assert!(!cfg.analyst.enabled);
        assert!(cfg.analyst.allowed_endpoints.is_empty());
        assert!(cfg.analyst.api_key_file.is_none());
    }
}
