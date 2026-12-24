//! Tables and the operations on them.

use crate::graph;
use crate::model::*;
use crate::{CaseError, Result};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as Sql};
use secops_core::{
    Alert, Entity, EntityKind, Incident, IncidentStatus, QueryEngine, Severity, Technique,
    TimeRange,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// An entity on more open incidents than this is too common to group on.
const NOISY_ENTITY_OPEN_INCIDENTS: i64 = 20;
const GROUPING_WINDOW: Duration = Duration::hours(24);
/// Accounts every system has. The same name on two machines is two accounts, so sharing
/// it says nothing about whether two alerts belong together.
const BUILT_IN_ACCOUNTS: [&str; 8] = [
    "root",
    "administrator",
    "admin",
    "system",
    "nt authority\\system",
    "local service",
    "network service",
    "nobody",
];

/// Whether sharing this entity can put two alerts in one incident. A process is only a
/// name here (the same machine's process is joined by its storyline key), and `shared`
/// lists the systems most of the network talks to.
fn joins_incidents(e: &Entity, shared: &[Entity]) -> bool {
    match e.kind {
        EntityKind::Process => false,
        EntityKind::User if BUILT_IN_ACCOUNTS.contains(&e.value.as_str()) => false,
        _ => !shared.contains(e),
    }
}

pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS case_meta (
            key TEXT PRIMARY KEY, value INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS case_incidents (
            id TEXT PRIMARY KEY,
            number INTEGER NOT NULL UNIQUE,
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            assignee TEXT,
            opened INTEGER NOT NULL,
            updated INTEGER NOT NULL,
            due INTEGER NOT NULL,
            closed INTEGER,
            acknowledged INTEGER,
            tags TEXT NOT NULL DEFAULT '[]',
            techniques TEXT NOT NULL DEFAULT '[]',
            restricted INTEGER NOT NULL DEFAULT 0);
         CREATE INDEX IF NOT EXISTS case_incidents_open ON case_incidents (closed, updated);
         CREATE TABLE IF NOT EXISTS case_incident_entities (
            incident_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
            PRIMARY KEY (incident_id, kind, value));
         CREATE INDEX IF NOT EXISTS case_incident_entities_ent
            ON case_incident_entities (kind, value);
         CREATE TABLE IF NOT EXISTS case_alerts (
            id TEXT PRIMARY KEY,
            time INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            incident_id TEXT NOT NULL,
            json TEXT NOT NULL);
         CREATE INDEX IF NOT EXISTS case_alerts_time ON case_alerts (time);
         CREATE INDEX IF NOT EXISTS case_alerts_incident ON case_alerts (incident_id);
         CREATE TABLE IF NOT EXISTS case_alert_entities (
            alert_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
            PRIMARY KEY (alert_id, kind, value));
         CREATE INDEX IF NOT EXISTS case_alert_entities_ent
            ON case_alert_entities (kind, value);
         CREATE TABLE IF NOT EXISTS case_timeline (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            id TEXT NOT NULL UNIQUE,
            incident_id TEXT NOT NULL,
            time INTEGER NOT NULL,
            author TEXT NOT NULL,
            kind TEXT NOT NULL,
            text TEXT NOT NULL,
            data TEXT NOT NULL);
         CREATE INDEX IF NOT EXISTS case_timeline_incident ON case_timeline (incident_id);",
    )?;
    crate::xdr::init(conn)?;
    Ok(())
}

fn enum_str<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

fn enum_parse<T: DeserializeOwned>(s: &str) -> Result<T> {
    serde_json::from_value(Value::String(s.to_owned()))
        .map_err(|_| CaseError::Data(format!("unknown value {s:?}")))
}

fn json_col<T: DeserializeOwned>(s: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|e| CaseError::Data(e.to_string()))
}

// --- reading ---------------------------------------------------------------

struct Row {
    id: String,
    number: i64,
    title: String,
    status: String,
    severity: String,
    assignee: Option<String>,
    opened: i64,
    updated: i64,
    due: i64,
    closed: Option<i64>,
    acknowledged: Option<i64>,
    tags: String,
    techniques: String,
    restricted: bool,
}

const INCIDENT_COLS: &str = "id, number, title, status, severity, assignee, opened, updated, due, \
     closed, acknowledged, tags, techniques, restricted";

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        number: r.get(1)?,
        title: r.get(2)?,
        status: r.get(3)?,
        severity: r.get(4)?,
        assignee: r.get(5)?,
        opened: r.get(6)?,
        updated: r.get(7)?,
        due: r.get(8)?,
        closed: r.get(9)?,
        acknowledged: r.get(10)?,
        tags: r.get(11)?,
        techniques: r.get(12)?,
        restricted: r.get(13)?,
    })
}

fn visible(row: &Row, caller: &Caller) -> bool {
    !row.restricted || caller.is_admin || row.assignee.as_deref() == Some(&caller.username)
}

fn fetch_row(conn: &Connection, id: Uuid) -> Result<Option<Row>> {
    Ok(conn
        .query_row(
            &format!("SELECT {INCIDENT_COLS} FROM case_incidents WHERE id = ?1"),
            [id.to_string()],
            read_row,
        )
        .optional()?)
}

/// Loads a row the caller may see; a hidden one reads as missing so a
/// restricted incident's existence does not leak.
fn visible_row(conn: &Connection, id: Uuid, caller: &Caller) -> Result<Row> {
    fetch_row(conn, id)?
        .filter(|r| visible(r, caller))
        .ok_or_else(|| CaseError::NotFound(format!("incident {id}")))
}

fn view_of(conn: &Connection, row: Row, now: OffsetDateTime) -> Result<IncidentView> {
    let id: Uuid = row
        .id
        .parse()
        .map_err(|_| CaseError::Data("bad incident id".into()))?;
    let mut st = conn.prepare(
        "SELECT kind, value FROM case_incident_entities WHERE incident_id = ?1 ORDER BY kind, value",
    )?;
    let entities = st
        .query_map([&row.id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .filter_map(|r| r.ok())
        .filter_map(|(k, v)| EntityKind::parse(&k).map(|k| Entity { kind: k, value: v }))
        .collect();
    let mut st =
        conn.prepare("SELECT id FROM case_alerts WHERE incident_id = ?1 ORDER BY time, id")?;
    let alert_ids = st
        .query_map([&row.id], |r| r.get::<_, String>(0))?
        .filter_map(|r| r.ok()?.parse().ok())
        .collect();
    let status: IncidentStatus = enum_parse(&row.status)?;
    let due = from_ts(row.due);
    let incident = Incident {
        id,
        number: row.number as u64,
        title: row.title,
        status,
        severity: enum_parse(&row.severity)?,
        assignee: row.assignee,
        opened: from_ts(row.opened),
        updated: from_ts(row.updated),
        due,
        closed: row.closed.map(from_ts),
        alert_ids,
        entities,
        techniques: json_col(&row.techniques)?,
        tags: json_col(&row.tags)?,
    };
    Ok(IncidentView {
        overdue: !status.is_closed() && now > due,
        restricted: row.restricted,
        acknowledged: row.acknowledged.map(from_ts),
        incident,
    })
}

pub fn get_incident(
    conn: &Connection,
    id: Uuid,
    caller: &Caller,
    now: OffsetDateTime,
) -> Result<IncidentDetail> {
    let row = visible_row(conn, id, caller)?;
    let incident = view_of(conn, row, now)?;
    let alerts = alerts_where(
        conn,
        "incident_id = ?1",
        vec![Sql::Text(id.to_string())],
        None,
    )?;
    let graph = graph::build(&alerts);
    Ok(IncidentDetail {
        incident,
        alerts,
        timeline: timeline(conn, id)?,
        graph,
    })
}

fn timeline(conn: &Connection, id: Uuid) -> Result<Vec<Entry>> {
    let mut st = conn.prepare(
        "SELECT id, time, author, kind, text, data FROM case_timeline
         WHERE incident_id = ?1 ORDER BY seq",
    )?;
    let rows = st.query_map([id.to_string()], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (eid, time, author, kind, text, data) = r?;
        out.push(Entry {
            id: eid
                .parse()
                .map_err(|_| CaseError::Data("bad entry id".into()))?,
            time: from_ts(time),
            author,
            kind: EntryKind::parse(&kind).ok_or_else(|| CaseError::Data(kind))?,
            text,
            data: json_col(&data)?,
        });
    }
    Ok(out)
}

pub fn list_incidents(
    conn: &Connection,
    filter: &IncidentFilter,
    caller: &Caller,
    now: OffsetDateTime,
) -> Result<Vec<IncidentView>> {
    let mut sql = format!("SELECT {INCIDENT_COLS} FROM case_incidents WHERE 1=1");
    let mut args: Vec<Sql> = Vec::new();
    match filter.status {
        StatusFilter::Open => sql.push_str(" AND closed IS NULL"),
        StatusFilter::Closed => sql.push_str(" AND closed IS NOT NULL"),
        StatusFilter::All => {}
    }
    if let Some(a) = &filter.assignee {
        args.push(Sql::Text(a.clone()));
        sql.push_str(&format!(" AND assignee = ?{}", args.len()));
    }
    if let Some(s) = filter.severity {
        args.push(Sql::Text(s.as_str().into()));
        sql.push_str(&format!(" AND severity = ?{}", args.len()));
    }
    sql.push_str(" ORDER BY updated DESC, number DESC");
    let mut st = conn.prepare(&sql)?;
    let rows: Vec<Row> = st
        .query_map(params_from_iter(args), read_row)?
        .collect::<std::result::Result<_, _>>()?;
    let mut out = Vec::new();
    for row in rows.into_iter().filter(|r| visible(r, caller)) {
        if out.len() >= filter.limit.unwrap_or(usize::MAX) {
            break;
        }
        out.push(view_of(conn, row, now)?);
    }
    Ok(out)
}

// --- alerts ----------------------------------------------------------------

fn alerts_where(
    conn: &Connection,
    clause: &str,
    args: Vec<Sql>,
    limit: Option<usize>,
) -> Result<Vec<Alert>> {
    let sql = format!(
        "SELECT json, incident_id FROM case_alerts a WHERE {clause} ORDER BY time DESC, id DESC{}",
        limit.map(|n| format!(" LIMIT {n}")).unwrap_or_default()
    );
    let mut st = conn.prepare(&sql)?;
    let rows = st.query_map(params_from_iter(args), |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (json, inc) = r?;
        let mut alert: Alert = json_col(&json)?;
        alert.incident_id = inc.parse().ok();
        out.push(alert);
    }
    // An incident page reads oldest first; the alert list reads newest first.
    if clause.starts_with("incident_id") {
        out.reverse();
    }
    Ok(out)
}

// Apply visibility before counting or limiting a result.
const VISIBLE: &str = "EXISTS (SELECT 1 FROM case_incidents i WHERE i.id = a.incident_id \
    AND (i.restricted = 0 OR ?1 = 1 OR i.assignee = ?2))";
const NETWORK: &str = "(a.rule_id LIKE 'ndr.%' OR a.rule_id LIKE 'ndr-%')";

fn caller_args(caller: &Caller) -> Vec<Sql> {
    vec![
        Sql::Integer(caller.is_admin as i64),
        Sql::Text(caller.username.clone()),
    ]
}

pub fn network_findings(conn: &Connection, caller: &Caller, limit: usize) -> Result<Vec<Alert>> {
    alerts_where(
        conn,
        &format!("{VISIBLE} AND {NETWORK}"),
        caller_args(caller),
        Some(limit),
    )
}

pub fn network_finding_count(conn: &Connection, caller: &Caller, range: TimeRange) -> Result<i64> {
    let mut args = caller_args(caller);
    args.extend([Sql::Integer(ts(range.from)), Sql::Integer(ts(range.to))]);
    let mut statement = conn.prepare_cached(&format!(
        "SELECT COUNT(*) FROM case_alerts a WHERE {VISIBLE} AND {NETWORK} AND a.time >= ?3 AND a.time < ?4"
    ))?;
    Ok(statement.query_row(params_from_iter(args), |row| row.get(0))?)
}

pub fn list_alerts(conn: &Connection, filter: &AlertFilter, caller: &Caller) -> Result<Vec<Alert>> {
    let mut clause = String::from(VISIBLE);
    let mut args = caller_args(caller);
    if let Some(s) = &filter.status {
        args.push(Sql::Text(s.clone()));
        clause.push_str(&format!(" AND status = ?{}", args.len()));
    }
    if let Some(s) = filter.severity {
        args.push(Sql::Text(s.as_str().into()));
        clause.push_str(&format!(" AND severity = ?{}", args.len()));
    }
    if let Some(r) = &filter.rule {
        args.push(Sql::Text(r.clone()));
        clause.push_str(&format!(" AND rule_id = ?{}", args.len()));
    }
    if let Some(e) = &filter.entity {
        let ent = Entity::parse(e)
            .ok_or_else(|| CaseError::Invalid(format!("entity {e:?} is not kind:value")))?;
        args.push(Sql::Text(ent.kind.as_str().into()));
        args.push(Sql::Text(ent.value));
        clause.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM case_alert_entities x WHERE x.alert_id = a.id \
             AND x.kind = ?{} AND x.value = ?{})",
            args.len() - 1,
            args.len()
        ));
    }
    alerts_where(conn, &clause, args, filter.limit)
}

pub fn get_alert(conn: &Connection, id: Uuid, caller: &Caller) -> Result<Alert> {
    let alert = alerts_where(conn, "id = ?1", vec![Sql::Text(id.to_string())], Some(1))?
        .pop()
        .ok_or_else(|| CaseError::NotFound(format!("alert {id}")))?;
    if let Some(inc) = alert.incident_id {
        visible_row(conn, inc, caller).map_err(|_| CaseError::NotFound(format!("alert {id}")))?;
    }
    Ok(alert)
}

// --- grouping --------------------------------------------------------------

/// The open incident an alert should join, if any: shares a usable entity,
/// updated within the window; the most recently updated wins. Returned as
/// (updated, number, id) so XDR key matches can be weighed against it.
fn find_group(
    conn: &Connection,
    entities: &[Entity],
    shared: &[Entity],
    now: OffsetDateTime,
) -> Result<Option<(i64, i64, String)>> {
    let cutoff = ts(now - GROUPING_WINDOW);
    let mut best: Option<(i64, i64, String)> = None;
    for e in entities.iter().filter(|e| joins_incidents(e, shared)) {
        let kind = e.kind.as_str();
        let open_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM case_incident_entities ie
             JOIN case_incidents i ON i.id = ie.incident_id
             WHERE ie.kind = ?1 AND ie.value = ?2 AND i.closed IS NULL",
            params![kind, e.value],
            |r| r.get(0),
        )?;
        if open_count > NOISY_ENTITY_OPEN_INCIDENTS {
            continue;
        }
        let hit: Option<(i64, i64, String)> = conn
            .query_row(
                "SELECT i.updated, i.number, i.id FROM case_incident_entities ie
                 JOIN case_incidents i ON i.id = ie.incident_id
                 WHERE ie.kind = ?1 AND ie.value = ?2 AND i.closed IS NULL AND i.updated >= ?3
                 ORDER BY i.updated DESC, i.number DESC LIMIT 1",
                params![kind, e.value, cutoff],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some(h) = hit
            && best.as_ref().is_none_or(|b| (h.0, h.1) > (b.0, b.1))
        {
            best = Some(h);
        }
    }
    Ok(best)
}

fn next_number(conn: &Connection) -> Result<i64> {
    conn.execute(
        "INSERT INTO case_meta (key, value) VALUES ('incident_number', 0)
         ON CONFLICT(key) DO NOTHING",
        [],
    )?;
    conn.execute(
        "UPDATE case_meta SET value = value + 1 WHERE key = 'incident_number'",
        [],
    )?;
    Ok(conn.query_row(
        "SELECT value FROM case_meta WHERE key = 'incident_number'",
        [],
        |r| r.get(0),
    )?)
}

fn sorted_entities(mut v: Vec<Entity>) -> Vec<Entity> {
    v.sort();
    v.dedup();
    v
}

fn sorted_techniques(mut v: Vec<Technique>) -> Vec<Technique> {
    v.sort();
    v.dedup();
    v
}

/// Stores an alert and groups it into an incident (opening one if none fits).
/// Replaying a known alert id changes nothing.
pub fn ingest_alert(
    conn: &Connection,
    alert: &Alert,
    now: OffsetDateTime,
) -> Result<IngestOutcome> {
    ingest_alert_keyed(conn, alert, &[], &[], now)
}

/// [`ingest_alert`] with XDR join keys: the alert also joins an open incident
/// holding one of its storyline roots or Community IDs, whichever match
/// (entity or key) was updated last, and the incident keeps its keys. Entities in
/// `shared` stay on the alert and its incident but never join two alerts.
pub fn ingest_alert_keyed(
    conn: &Connection,
    alert: &Alert,
    keys: &[crate::xdr::GroupKey],
    shared: &[Entity],
    now: OffsetDateTime,
) -> Result<IngestOutcome> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let known: Option<String> = tx
        .query_row(
            "SELECT incident_id FROM case_alerts WHERE id = ?1",
            [alert.id.to_string()],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(inc) = known {
        let id: Uuid = inc
            .parse()
            .map_err(|_| CaseError::Data("bad incident id".into()))?;
        let row =
            fetch_row(&tx, id)?.ok_or_else(|| CaseError::NotFound(format!("incident {id}")))?;
        return Ok(IngestOutcome {
            incident: view_of(&tx, row, now)?,
            opened: false,
            new_alert: false,
        });
    }

    let entities = sorted_entities(alert.entities.clone());
    let keys = crate::xdr::clean(keys);
    let by_entity = find_group(&tx, &entities, shared, now)?;
    let by_key = crate::xdr::find(&tx, &keys, now - GROUPING_WINDOW)?;
    let best = match (by_entity, by_key) {
        (Some(e), Some(k)) => Some(if (k.0, k.1) > (e.0, e.1) { k } else { e }),
        (e, k) => e.or(k),
    };
    let group = best.and_then(|b| b.2.parse::<Uuid>().ok());
    let (incident_id, opened) = match group {
        Some(id) => {
            join_incident(&tx, id, alert, &entities, now)?;
            (id, false)
        }
        None => (open_incident(&tx, alert, &entities, now)?, true),
    };

    let mut stored = alert.clone();
    stored.incident_id = Some(incident_id);
    tx.execute(
        "INSERT INTO case_alerts (id, time, rule_id, severity, status, incident_id, json)
         VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6)",
        params![
            alert.id.to_string(),
            ts(alert.time),
            alert.rule_id,
            alert.severity.as_str(),
            incident_id.to_string(),
            serde_json::to_string(&stored).map_err(|e| CaseError::Data(e.to_string()))?
        ],
    )?;
    for e in &entities {
        tx.execute(
            "INSERT OR IGNORE INTO case_alert_entities (alert_id, kind, value) VALUES (?1, ?2, ?3)",
            params![alert.id.to_string(), e.kind.as_str(), e.value],
        )?;
    }
    crate::xdr::store(&tx, incident_id, alert.id, &keys)?;
    let row = fetch_row(&tx, incident_id)?
        .ok_or_else(|| CaseError::NotFound(format!("incident {incident_id}")))?;
    let view = view_of(&tx, row, now)?;
    tx.commit()?;
    Ok(IngestOutcome {
        incident: view,
        opened,
        new_alert: true,
    })
}

fn open_incident(
    conn: &Connection,
    alert: &Alert,
    entities: &[Entity],
    now: OffsetDateTime,
) -> Result<Uuid> {
    let id = Uuid::now_v7();
    let number = next_number(conn)?;
    let techniques = sorted_techniques(alert.techniques.clone());
    conn.execute(
        "INSERT INTO case_incidents
            (id, number, title, status, severity, opened, updated, due, techniques)
         VALUES (?1, ?2, ?3, 'new', ?4, ?5, ?5, ?6, ?7)",
        params![
            id.to_string(),
            number,
            alert.title,
            alert.severity.as_str(),
            ts(now),
            ts(now + sla_duration(alert.severity)),
            serde_json::to_string(&techniques).map_err(|e| CaseError::Data(e.to_string()))?
        ],
    )?;
    for e in entities {
        conn.execute(
            "INSERT OR IGNORE INTO case_incident_entities (incident_id, kind, value) VALUES (?1, ?2, ?3)",
            params![id.to_string(), e.kind.as_str(), e.value],
        )?;
    }
    insert_entry(
        conn,
        id,
        "system",
        EntryKind::Alert,
        &format!("Incident opened from alert: {}", alert.title),
        json!({"alert_id": alert.id, "rule_id": alert.rule_id, "severity": alert.severity}),
        now,
    )?;
    Ok(id)
}

fn join_incident(
    conn: &Connection,
    id: Uuid,
    alert: &Alert,
    entities: &[Entity],
    now: OffsetDateTime,
) -> Result<()> {
    let row = fetch_row(conn, id)?.ok_or_else(|| CaseError::NotFound(format!("incident {id}")))?;
    let severity: Severity = enum_parse(&row.severity)?;
    let new_severity = severity.max(alert.severity);
    let mut techniques: Vec<Technique> = json_col(&row.techniques)?;
    techniques.extend(alert.techniques.iter().cloned());
    let techniques = sorted_techniques(techniques);
    // A higher severity tightens the SLA, counted from when the incident opened.
    let due = if new_severity > severity {
        ts(from_ts(row.opened) + sla_duration(new_severity))
    } else {
        row.due
    };
    conn.execute(
        "UPDATE case_incidents SET severity = ?2, due = ?3, techniques = ?4, updated = ?5 WHERE id = ?1",
        params![
            id.to_string(),
            new_severity.as_str(),
            due,
            serde_json::to_string(&techniques).map_err(|e| CaseError::Data(e.to_string()))?,
            ts(now)
        ],
    )?;
    for e in entities {
        conn.execute(
            "INSERT OR IGNORE INTO case_incident_entities (incident_id, kind, value) VALUES (?1, ?2, ?3)",
            params![id.to_string(), e.kind.as_str(), e.value],
        )?;
    }
    insert_entry(
        conn,
        id,
        "system",
        EntryKind::Alert,
        &format!("Alert added: {}", alert.title),
        json!({"alert_id": alert.id, "rule_id": alert.rule_id, "severity": alert.severity}),
        now,
    )?;
    Ok(())
}

// --- timeline and updates --------------------------------------------------

fn insert_entry(
    conn: &Connection,
    incident: Uuid,
    author: &str,
    kind: EntryKind,
    text: &str,
    data: Value,
    now: OffsetDateTime,
) -> Result<Entry> {
    let entry = Entry {
        id: Uuid::now_v7(),
        time: now,
        author: author.to_owned(),
        kind,
        text: text.to_owned(),
        data,
    };
    conn.execute(
        "INSERT INTO case_timeline (id, incident_id, time, author, kind, text, data)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            entry.id.to_string(),
            incident.to_string(),
            ts(now),
            entry.author,
            kind.as_str(),
            entry.text,
            entry.data.to_string()
        ],
    )?;
    Ok(entry)
}

/// Appends an entry on behalf of the system (a playbook step, an action) and
/// bumps the incident's updated time.
pub fn add_entry(
    conn: &Connection,
    incident: Uuid,
    author: &str,
    kind: EntryKind,
    text: &str,
    data: Value,
    now: OffsetDateTime,
) -> Result<Entry> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    if fetch_row(&tx, incident)?.is_none() {
        return Err(CaseError::NotFound(format!("incident {incident}")));
    }
    let entry = insert_entry(&tx, incident, author, kind, text, data, now)?;
    tx.execute(
        "UPDATE case_incidents SET updated = MAX(updated, ?2) WHERE id = ?1",
        params![incident.to_string(), ts(now)],
    )?;
    tx.commit()?;
    Ok(entry)
}

pub fn add_note(
    conn: &Connection,
    incident: Uuid,
    caller: &Caller,
    text: &str,
    now: OffsetDateTime,
) -> Result<Entry> {
    if text.trim().is_empty() {
        return Err(CaseError::Invalid("a note needs text".into()));
    }
    visible_row(conn, incident, caller)?;
    add_entry(
        conn,
        incident,
        &caller.username,
        EntryKind::Note,
        text,
        Value::Null,
        now,
    )
}

/// What to run for an attachment: `POST /api/incidents/{id}/attach`.
#[derive(Debug, Clone, Copy)]
pub struct Attach<'a> {
    pub query: &'a str,
    pub range: TimeRange,
    pub limit: usize,
}

/// Runs a query and pins the query, its range and the result on the timeline.
pub fn attach_query(
    conn: &Connection,
    engine: &dyn QueryEngine,
    incident: Uuid,
    caller: &Caller,
    attach: Attach<'_>,
    now: OffsetDateTime,
) -> Result<Entry> {
    let Attach {
        query,
        range,
        limit,
    } = attach;
    visible_row(conn, incident, caller)?;
    let result = engine
        .run(query, range, limit)
        .map_err(|e| CaseError::Query(e.to_string()))?;
    let rows = result.rows.len();
    let rfc = &time::format_description::well_known::Rfc3339;
    let data = json!({
        "query": query,
        "from": range.from.format(rfc).unwrap_or_default(),
        "to": range.to.format(rfc).unwrap_or_default(),
        "result": result,
    });
    add_entry(
        conn,
        incident,
        &caller.username,
        EntryKind::Attachment,
        &format!("Attached query ({rows} rows): {query}"),
        data,
        now,
    )
}

pub fn update_incident(
    conn: &Connection,
    id: Uuid,
    caller: &Caller,
    patch: &IncidentPatch,
    now: OffsetDateTime,
) -> Result<IncidentView> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let row = visible_row(&tx, id, caller)?;
    let author = caller.username.as_str();
    let mut changed = false;
    let old_status: IncidentStatus = enum_parse(&row.status)?;
    let old_severity: Severity = enum_parse(&row.severity)?;
    let mut ack = row.acknowledged;
    let mut closed = row.closed;
    let mut due = row.due;

    if let Some(new) = patch.status
        && new != old_status
    {
        if old_status == IncidentStatus::New && ack.is_none() {
            ack = Some(ts(now));
        }
        closed = new.is_closed().then(|| closed.unwrap_or(ts(now)));
        tx.execute(
            "UPDATE case_incidents SET status = ?2 WHERE id = ?1",
            params![id.to_string(), enum_str(&new)],
        )?;
        tx.execute(
            "UPDATE case_alerts SET status = ?2 WHERE incident_id = ?1",
            params![
                id.to_string(),
                if new.is_closed() { "closed" } else { "open" }
            ],
        )?;
        insert_entry(
            &tx,
            id,
            author,
            EntryKind::Status,
            &format!(
                "Status changed from {} to {}",
                enum_str(&old_status),
                enum_str(&new)
            ),
            json!({"field": "status", "from": old_status, "to": new}),
            now,
        )?;
        changed = true;
    }

    if let Some(who) = &patch.assignee {
        let new = (!who.trim().is_empty()).then(|| who.trim().to_owned());
        if new != row.assignee {
            if new.is_some() && ack.is_none() {
                ack = Some(ts(now));
            }
            tx.execute(
                "UPDATE case_incidents SET assignee = ?2 WHERE id = ?1",
                params![id.to_string(), new],
            )?;
            let text = match &new {
                Some(n) => format!("Assigned to {n}"),
                None => "Unassigned".to_owned(),
            };
            insert_entry(
                &tx,
                id,
                author,
                EntryKind::Assign,
                &text,
                json!({"field": "assignee", "from": row.assignee, "to": new}),
                now,
            )?;
            changed = true;
        }
    }

    if let Some(new) = patch.severity
        && new != old_severity
    {
        due = ts(from_ts(row.opened) + sla_duration(new));
        tx.execute(
            "UPDATE case_incidents SET severity = ?2 WHERE id = ?1",
            params![id.to_string(), new.as_str()],
        )?;
        insert_entry(
            &tx,
            id,
            author,
            EntryKind::Status,
            &format!(
                "Severity changed from {} to {}",
                old_severity.as_str(),
                new.as_str()
            ),
            json!({"field": "severity", "from": old_severity, "to": new}),
            now,
        )?;
        changed = true;
    }

    if let Some(title) = &patch.title
        && *title != row.title
    {
        if title.trim().is_empty() {
            return Err(CaseError::Invalid("a title cannot be empty".into()));
        }
        tx.execute(
            "UPDATE case_incidents SET title = ?2 WHERE id = ?1",
            params![id.to_string(), title],
        )?;
        insert_entry(
            &tx,
            id,
            author,
            EntryKind::Status,
            "Title changed",
            json!({"field": "title", "from": row.title, "to": title}),
            now,
        )?;
        changed = true;
    }

    if let Some(tags) = &patch.tags {
        let old: Vec<String> = json_col(&row.tags)?;
        if *tags != old {
            tx.execute(
                "UPDATE case_incidents SET tags = ?2 WHERE id = ?1",
                params![id.to_string(), json!(tags).to_string()],
            )?;
            insert_entry(
                &tx,
                id,
                author,
                EntryKind::Status,
                &format!("Tags set to [{}]", tags.join(", ")),
                json!({"field": "tags", "from": old, "to": tags}),
                now,
            )?;
            changed = true;
        }
    }

    if let Some(restricted) = patch.restricted
        && restricted != row.restricted
    {
        if !caller.is_admin {
            return Err(CaseError::Forbidden(
                "only an admin changes restriction".into(),
            ));
        }
        tx.execute(
            "UPDATE case_incidents SET restricted = ?2 WHERE id = ?1",
            params![id.to_string(), restricted],
        )?;
        insert_entry(
            &tx,
            id,
            author,
            EntryKind::Status,
            if restricted {
                "Incident restricted"
            } else {
                "Restriction lifted"
            },
            json!({"field": "restricted", "from": row.restricted, "to": restricted}),
            now,
        )?;
        changed = true;
    }

    if changed {
        tx.execute(
            "UPDATE case_incidents SET updated = ?2, due = ?3, closed = ?4, acknowledged = ?5 WHERE id = ?1",
            params![id.to_string(), ts(now), due, closed, ack],
        )?;
    }
    let row = fetch_row(&tx, id)?.ok_or_else(|| CaseError::NotFound(format!("incident {id}")))?;
    let view = view_of(&tx, row, now)?;
    tx.commit()?;
    Ok(view)
}
