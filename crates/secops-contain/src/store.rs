//! Containment records in SQLite (`contain_actions`), so expiry survives a
//! restart: the timer lifts whatever is due, whoever started it.

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// `block-sta`: the client cannot join any network until unblocked.
    Block,
    /// A fixed IP or network override that moves it to the quarantine network.
    Quarantine,
    /// An outside address, network or domain the gateway drops traffic to and
    /// from (the `airgap-secops-blackhole` address lists).
    Blackhole,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Block => "block",
            Kind::Quarantine => "quarantine",
            Kind::Blackhole => "blackhole",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "block" => Some(Kind::Block),
            "quarantine" => Some(Kind::Quarantine),
            "blackhole" => Some(Kind::Blackhole),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Waits for an analyst's approval (a playbook asked without an approval step).
    Pending,
    /// In force until `expires`.
    Active,
    /// Lifted by an analyst or a playbook before it expired.
    Released,
    /// Lifted by the timer at `expires`.
    Expired,
    /// An analyst declined the request.
    Rejected,
    /// UniFi refused or could not be reached; nothing is in force.
    Failed,
    /// Nobody answered the request within a day.
    Lapsed,
}

impl State {
    pub const ALL: [State; 7] = [
        State::Pending,
        State::Active,
        State::Released,
        State::Expired,
        State::Rejected,
        State::Failed,
        State::Lapsed,
    ];
    pub const PAST: [State; 5] = [
        State::Released,
        State::Expired,
        State::Rejected,
        State::Failed,
        State::Lapsed,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Active => "active",
            State::Released => "released",
            State::Expired => "expired",
            State::Rejected => "rejected",
            State::Failed => "failed",
            State::Lapsed => "lapsed",
        }
    }

    pub fn parse(s: &str) -> Option<State> {
        State::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

/// One containment, from request to release.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Record {
    pub id: Uuid,
    /// The client's MAC; empty for a blackhole.
    pub mac: String,
    pub ip: Option<String>,
    /// The client's name or hostname when it was contained.
    pub label: String,
    pub action: Kind,
    pub state: State,
    pub minutes: u32,
    pub reason: String,
    pub alert_id: Option<Uuid>,
    pub incident_id: Option<Uuid>,
    /// `ui`, `api` or `playbook:<id>`.
    pub source: String,
    pub run_id: Option<String>,
    pub requested_by: String,
    pub approved_by: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ended: Option<OffsetDateTime>,
    pub ended_by: Option<String>,
    pub end_reason: Option<String>,
    /// The last UniFi error: why it failed, or why lifting it is late.
    pub last_error: Option<String>,
    /// The fixed address a quarantine handed out.
    pub quarantine_ip: Option<String>,
    /// Seconds until an active containment is lifted, at read time.
    pub seconds_left: Option<i64>,
    /// The client's UniFi settings before a quarantine, put back on release.
    #[serde(skip)]
    pub prior: Option<Value>,
    /// A blackhole's target as asked: an address, a network (CIDR) or a domain.
    pub target: Option<String>,
    /// The domain a blackhole was asked for; its addresses are in `addresses`.
    pub domain: Option<String>,
    /// The addresses and networks a blackhole drops, as they went to UniFi.
    pub addresses: Vec<String>,
    /// A blackhole wider than /24 (IPv4) or /48 (IPv6), allowed explicitly.
    pub wide: bool,
    /// Internal hosts that talked to the addresses in the 24 hours before the request.
    pub peers: Option<i64>,
}

impl Record {
    pub fn is_blackhole(&self) -> bool {
        self.action == Kind::Blackhole
    }

    /// What an audit entry names: the client's MAC, or the blackholed target.
    pub fn subject(&self) -> &str {
        if self.is_blackhole() {
            self.target.as_deref().unwrap_or(&self.label)
        } else {
            &self.mac
        }
    }

    /// "pixel-7 (aa:bb:cc:00:00:01)", "203.0.113.7", or
    /// "bad.example (203.0.113.7, 2001:db8::7)".
    pub fn who(&self) -> String {
        if !self.is_blackhole() {
            return format!("{} ({})", self.label, self.mac);
        }
        match &self.domain {
            Some(d) => format!("{d} ({})", self.addresses.join(", ")),
            None => self.subject().to_owned(),
        }
    }

    pub fn with_time_left(mut self, now: OffsetDateTime) -> Self {
        self.seconds_left = match (self.state, self.expires) {
            (State::Active, Some(e)) => Some((e - now).whole_seconds().max(0)),
            _ => None,
        };
        self
    }
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS contain_actions (
            id TEXT PRIMARY KEY,
            mac TEXT NOT NULL,
            ip TEXT,
            label TEXT NOT NULL,
            action TEXT NOT NULL,
            state TEXT NOT NULL,
            minutes INTEGER NOT NULL,
            reason TEXT NOT NULL,
            alert_id TEXT,
            incident_id TEXT,
            source TEXT NOT NULL,
            run_id TEXT,
            requested_by TEXT NOT NULL,
            approved_by TEXT,
            created INTEGER NOT NULL,
            started INTEGER,
            expires INTEGER,
            ended INTEGER,
            ended_by TEXT,
            end_reason TEXT,
            last_error TEXT,
            quarantine_ip TEXT,
            prior TEXT,
            target TEXT,
            domain TEXT,
            addresses TEXT NOT NULL DEFAULT '[]',
            wide INTEGER NOT NULL DEFAULT 0,
            peers INTEGER);
         CREATE INDEX IF NOT EXISTS contain_actions_state ON contain_actions (state, expires);
         CREATE INDEX IF NOT EXISTS contain_actions_mac ON contain_actions (mac, created);",
    )?;
    // A table made before blackholes gains their columns.
    let have: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('contain_actions')")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for (col, def) in [
        ("target", "TEXT"),
        ("domain", "TEXT"),
        ("addresses", "TEXT NOT NULL DEFAULT '[]'"),
        ("wide", "INTEGER NOT NULL DEFAULT 0"),
        ("peers", "INTEGER"),
    ] {
        if !have.iter().any(|h| h == col) {
            conn.execute_batch(&format!(
                "ALTER TABLE contain_actions ADD COLUMN {col} {def}"
            ))?;
        }
    }
    Ok(())
}

fn ts(t: OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

fn from_ts(n: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(n).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

const COLS: &str = "id, mac, ip, label, action, state, minutes, reason, alert_id, incident_id, \
    source, run_id, requested_by, approved_by, created, started, expires, ended, ended_by, \
    end_reason, last_error, quarantine_ip, prior, target, domain, addresses, wide, peers";

fn uuid_col(r: &Row<'_>, i: usize) -> rusqlite::Result<Option<Uuid>> {
    Ok(r.get::<_, Option<String>>(i)?.and_then(|s| s.parse().ok()))
}

fn read(r: &Row<'_>) -> rusqlite::Result<Record> {
    let bad = |i: usize, what: &str| {
        rusqlite::Error::FromSqlConversionFailure(
            i,
            rusqlite::types::Type::Text,
            format!("bad {what}").into(),
        )
    };
    let id: String = r.get(0)?;
    let action: String = r.get(4)?;
    let state: String = r.get(5)?;
    Ok(Record {
        id: id.parse().map_err(|_| bad(0, "id"))?,
        mac: r.get(1)?,
        ip: r.get(2)?,
        label: r.get(3)?,
        action: Kind::parse(&action).ok_or_else(|| bad(4, "action"))?,
        state: State::parse(&state).ok_or_else(|| bad(5, "state"))?,
        minutes: r.get(6)?,
        reason: r.get(7)?,
        alert_id: uuid_col(r, 8)?,
        incident_id: uuid_col(r, 9)?,
        source: r.get(10)?,
        run_id: r.get(11)?,
        requested_by: r.get(12)?,
        approved_by: r.get(13)?,
        created: from_ts(r.get(14)?),
        started: r.get::<_, Option<i64>>(15)?.map(from_ts),
        expires: r.get::<_, Option<i64>>(16)?.map(from_ts),
        ended: r.get::<_, Option<i64>>(17)?.map(from_ts),
        ended_by: r.get(18)?,
        end_reason: r.get(19)?,
        last_error: r.get(20)?,
        quarantine_ip: r.get(21)?,
        seconds_left: None,
        prior: r
            .get::<_, Option<String>>(22)?
            .and_then(|s| serde_json::from_str(&s).ok()),
        target: r.get(23)?,
        domain: r.get(24)?,
        addresses: serde_json::from_str(&r.get::<_, String>(25)?).unwrap_or_default(),
        wide: r.get(26)?,
        peers: r.get(27)?,
    })
}

pub fn insert(conn: &Connection, x: &Record) -> rusqlite::Result<()> {
    conn.execute(
        &format!(
            "INSERT INTO contain_actions ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
             ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26,
             ?27, ?28)"
        ),
        params![
            x.id.to_string(),
            x.mac,
            x.ip,
            x.label,
            x.action.as_str(),
            x.state.as_str(),
            x.minutes,
            x.reason,
            x.alert_id.map(|i| i.to_string()),
            x.incident_id.map(|i| i.to_string()),
            x.source,
            x.run_id,
            x.requested_by,
            x.approved_by,
            ts(x.created),
            x.started.map(ts),
            x.expires.map(ts),
            x.ended.map(ts),
            x.ended_by,
            x.end_reason,
            x.last_error,
            x.quarantine_ip,
            x.prior.as_ref().map(Value::to_string),
            x.target,
            x.domain,
            serde_json::to_string(&x.addresses).unwrap_or_else(|_| "[]".into()),
            x.wide,
            x.peers,
        ],
    )?;
    Ok(())
}

/// Writes the fields that change after the request.
pub fn update(conn: &Connection, x: &Record) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE contain_actions SET state = ?2, approved_by = ?3, started = ?4, expires = ?5,
            ended = ?6, ended_by = ?7, end_reason = ?8, last_error = ?9, quarantine_ip = ?10,
            prior = ?11
         WHERE id = ?1",
        params![
            x.id.to_string(),
            x.state.as_str(),
            x.approved_by,
            x.started.map(ts),
            x.expires.map(ts),
            x.ended.map(ts),
            x.ended_by,
            x.end_reason,
            x.last_error,
            x.quarantine_ip,
            x.prior.as_ref().map(Value::to_string),
        ],
    )?;
    Ok(())
}

pub fn get(conn: &Connection, id: Uuid) -> rusqlite::Result<Option<Record>> {
    conn.query_row(
        &format!("SELECT {COLS} FROM contain_actions WHERE id = ?1"),
        [id.to_string()],
        read,
    )
    .optional()
}

/// What a listing asks for; empty lists mean any.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub states: Vec<State>,
    pub mac: Option<String>,
    pub incident: Option<Uuid>,
    pub limit: usize,
}

/// Newest first.
pub fn list(conn: &Connection, f: &Filter) -> rusqlite::Result<Vec<Record>> {
    let states: Vec<&str> = f.states.iter().map(State::as_str).collect();
    let states_json = serde_json::to_string(&states).unwrap_or_else(|_| "[]".into());
    let mut st = conn.prepare_cached(&format!(
        "SELECT {COLS} FROM contain_actions
         WHERE (?1 = '[]' OR state IN (SELECT value FROM json_each(?1)))
           AND (?2 IS NULL OR mac = ?2) AND (?3 IS NULL OR incident_id = ?3)
         ORDER BY created DESC, id DESC LIMIT ?4"
    ))?;
    let limit = if f.limit == 0 { 200 } else { f.limit };
    st.query_map(
        params![
            states_json,
            f.mac,
            f.incident.map(|i| i.to_string()),
            limit as i64
        ],
        read,
    )?
    .collect()
}

/// The pending or active containment of a client, if any. Blackholes have
/// no MAC and never match.
pub fn open_for_mac(conn: &Connection, mac: &str) -> rusqlite::Result<Option<Record>> {
    conn.query_row(
        &format!(
            "SELECT {COLS} FROM contain_actions WHERE mac = ?1 AND mac != ''
               AND action != 'blackhole' AND state IN ('pending', 'active')
             ORDER BY created DESC LIMIT 1"
        ),
        [mac],
        read,
    )
    .optional()
}

/// Active containments whose time is up.
pub fn due(conn: &Connection, now: OffsetDateTime) -> rusqlite::Result<Vec<Record>> {
    let mut st = conn.prepare_cached(&format!(
        "SELECT {COLS} FROM contain_actions WHERE state = 'active' AND expires <= ?1
         ORDER BY expires"
    ))?;
    st.query_map([ts(now)], read)?.collect()
}

/// Requests nobody answered since `before`.
pub fn stale_pending(conn: &Connection, before: OffsetDateTime) -> rusqlite::Result<Vec<Record>> {
    let mut st = conn.prepare_cached(&format!(
        "SELECT {COLS} FROM contain_actions WHERE state = 'pending' AND created < ?1"
    ))?;
    st.query_map([ts(before)], read)?.collect()
}

/// Pending and active blackholes, oldest first.
pub fn open_blackholes(conn: &Connection) -> rusqlite::Result<Vec<Record>> {
    let mut st = conn.prepare_cached(&format!(
        "SELECT {COLS} FROM contain_actions
         WHERE action = 'blackhole' AND state IN ('pending', 'active') ORDER BY created"
    ))?;
    st.query_map([], read)?.collect()
}

/// The addresses of active blackholes, each listed once, except those of `skip`.
pub fn blackholed_addresses(
    conn: &Connection,
    skip: Option<Uuid>,
) -> rusqlite::Result<Vec<String>> {
    let skip = skip.map(|u| u.to_string()).unwrap_or_default();
    let mut st = conn.prepare_cached(
        "SELECT addresses FROM contain_actions
         WHERE action = 'blackhole' AND state = 'active' AND id != ?1",
    )?;
    let lists: Vec<String> = st
        .query_map([skip], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out: Vec<String> = lists
        .iter()
        .flat_map(|l| serde_json::from_str::<Vec<String>>(l).unwrap_or_default())
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// Quarantine addresses held by active containments.
pub fn quarantine_ips_in_use(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut st = conn.prepare_cached(
        "SELECT quarantine_ip FROM contain_actions
         WHERE state = 'active' AND quarantine_ip IS NOT NULL",
    )?;
    st.query_map([], |r| r.get(0))?.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rec(mac: &str, state: State, created: i64) -> Record {
        Record {
            id: Uuid::now_v7(),
            mac: mac.into(),
            ip: Some("10.0.20.50".into()),
            label: "pixel-7".into(),
            action: Kind::Block,
            state,
            minutes: 60,
            reason: "beaconing".into(),
            alert_id: Some(Uuid::now_v7()),
            incident_id: None,
            source: "ui".into(),
            run_id: None,
            requested_by: "amy".into(),
            approved_by: Some("amy".into()),
            created: from_ts(created),
            started: Some(from_ts(created)),
            expires: Some(from_ts(created + 3600)),
            ended: None,
            ended_by: None,
            end_reason: None,
            last_error: None,
            quarantine_ip: None,
            seconds_left: None,
            prior: Some(json!({"id": "u1"})),
            target: None,
            domain: None,
            addresses: Vec::new(),
            wide: false,
            peers: None,
        }
    }

    #[test]
    fn records_round_trip_and_filter_by_state_mac_and_time() {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        init(&c).unwrap();
        let a = rec("aa:bb:cc:00:00:01", State::Active, 1_000);
        let b = rec("aa:bb:cc:00:00:02", State::Pending, 2_000);
        let mut done = rec("aa:bb:cc:00:00:01", State::Expired, 500);
        done.quarantine_ip = Some("10.99.0.10".into());
        for r in [&a, &b, &done] {
            insert(&c, r).unwrap();
        }
        assert_eq!(get(&c, a.id).unwrap().unwrap(), a);
        let all = list(&c, &Filter::default()).unwrap();
        assert_eq!(
            all.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![b.id, a.id, done.id]
        );
        let past = list(
            &c,
            &Filter {
                states: State::PAST.to_vec(),
                ..Filter::default()
            },
        )
        .unwrap();
        assert_eq!(past.len(), 1);
        let mac = list(
            &c,
            &Filter {
                mac: Some("aa:bb:cc:00:00:01".into()),
                ..Filter::default()
            },
        )
        .unwrap();
        assert_eq!(mac.len(), 2);
        assert_eq!(
            open_for_mac(&c, "aa:bb:cc:00:00:01").unwrap().unwrap().id,
            a.id
        );
        assert!(open_for_mac(&c, "aa:bb:cc:00:00:09").unwrap().is_none());
        assert!(due(&c, from_ts(4_599)).unwrap().is_empty());
        assert_eq!(due(&c, from_ts(4_600)).unwrap()[0].id, a.id);
        assert_eq!(stale_pending(&c, from_ts(2_001)).unwrap()[0].id, b.id);
        assert!(quarantine_ips_in_use(&c).unwrap().is_empty());
        let mut a2 = a.clone();
        a2.state = State::Released;
        a2.ended = Some(from_ts(1_500));
        a2.ended_by = Some("bob".into());
        update(&c, &a2).unwrap();
        assert_eq!(get(&c, a.id).unwrap().unwrap(), a2);
        assert_eq!(
            a.clone().with_time_left(from_ts(1_600)).seconds_left,
            Some(3_000)
        );
        assert_eq!(a2.with_time_left(from_ts(1_600)).seconds_left, None);
    }

    #[test]
    fn blackholes_keep_their_addresses_and_never_match_a_mac() {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        let mut b = rec("", State::Active, 1_000);
        b.action = Kind::Blackhole;
        b.ip = None;
        b.label = "bad.example".into();
        b.target = Some("bad.example".into());
        b.domain = Some("bad.example".into());
        b.addresses = vec!["203.0.113.7".into(), "2001:db8:5::7".into()];
        b.peers = Some(12);
        let mut c2 = rec("", State::Active, 1_100);
        c2.action = Kind::Blackhole;
        c2.target = Some("203.0.113.7".into());
        c2.addresses = vec!["203.0.113.7".into()];
        let client = rec("aa:bb:cc:00:00:01", State::Active, 900);
        for r in [&b, &c2, &client] {
            insert(&c, r).unwrap();
        }
        assert_eq!(get(&c, b.id).unwrap().unwrap(), b);
        assert_eq!(b.subject(), "bad.example");
        assert_eq!(b.who(), "bad.example (203.0.113.7, 2001:db8:5::7)");
        assert_eq!(client.who(), "pixel-7 (aa:bb:cc:00:00:01)");
        assert!(open_for_mac(&c, "").unwrap().is_none());
        assert_eq!(open_blackholes(&c).unwrap().len(), 2);
        assert_eq!(
            blackholed_addresses(&c, None).unwrap(),
            vec!["2001:db8:5::7", "203.0.113.7"]
        );
        assert_eq!(
            blackholed_addresses(&c, Some(b.id)).unwrap(),
            vec!["203.0.113.7"]
        );
    }

    #[test]
    fn an_older_table_gains_the_blackhole_columns() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE contain_actions (id TEXT PRIMARY KEY, mac TEXT NOT NULL, ip TEXT,
             label TEXT NOT NULL, action TEXT NOT NULL, state TEXT NOT NULL,
             minutes INTEGER NOT NULL, reason TEXT NOT NULL, alert_id TEXT, incident_id TEXT,
             source TEXT NOT NULL, run_id TEXT, requested_by TEXT NOT NULL, approved_by TEXT,
             created INTEGER NOT NULL, started INTEGER, expires INTEGER, ended INTEGER,
             ended_by TEXT, end_reason TEXT, last_error TEXT, quarantine_ip TEXT, prior TEXT);",
        )
        .unwrap();
        init(&c).unwrap();
        let a = rec("aa:bb:cc:00:00:01", State::Active, 1_000);
        insert(&c, &a).unwrap();
        assert_eq!(get(&c, a.id).unwrap().unwrap(), a);
    }
}
