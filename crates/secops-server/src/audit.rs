//! Who did what. Every write through the API lands here and, as an event,
//! in the store, so the SOC can search its own administration like any log.

use rusqlite::{Connection, params};
use serde::Serialize;
use time::OffsetDateTime;

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time INTEGER NOT NULL,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            detail TEXT NOT NULL
        );",
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub id: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// `user` in the API, as the admin page reads it.
    #[serde(rename = "user")]
    pub username: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

/// Records one action and returns the matching event for the store.
pub fn record(
    conn: &Connection,
    username: &str,
    action: &str,
    target: &str,
    detail: &str,
) -> rusqlite::Result<secops_core::Event> {
    let now = OffsetDateTime::now_utc();
    conn.execute(
        "INSERT INTO audit (time, username, action, target, detail) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![now.unix_timestamp(), username, action, target, detail],
    )?;
    let mut e = secops_core::Event::new(
        "airgap-secops",
        "airgap-secops",
        &format!("{username} {action} {target}"),
    );
    e.kind = "airgap-secops".into();
    e.user = Some(username.to_owned());
    e.action = Some(action.to_owned());
    e.fields.insert("target".into(), target.to_owned());
    if !detail.is_empty() {
        e.fields.insert("detail".into(), detail.to_owned());
    }
    Ok(e)
}

pub fn list(conn: &Connection, limit: usize) -> rusqlite::Result<Vec<Entry>> {
    let mut st = conn.prepare(
        "SELECT id, time, username, action, target, detail FROM audit ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = st.query_map(params![limit as i64], |r| {
        Ok(Entry {
            id: r.get(0)?,
            time: OffsetDateTime::from_unix_timestamp(r.get(1)?)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH),
            username: r.get(2)?,
            action: r.get(3)?,
            target: r.get(4)?,
            detail: r.get(5)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_lists_newest_first_and_yields_an_event() {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        record(&c, "ana", "rule.update", "ssh-brute-force", "").unwrap();
        let e = record(&c, "bob", "incident.close", "INC-1", "benign").unwrap();
        assert_eq!(e.user.as_deref(), Some("bob"));
        assert_eq!(e.get("target").as_deref(), Some("INC-1"));
        let l = list(&c, 10).unwrap();
        assert_eq!(l[0].username, "bob");
        assert_eq!(l.len(), 2);
    }
}
