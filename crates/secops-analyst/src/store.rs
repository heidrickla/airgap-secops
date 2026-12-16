//! The analyst audit: every request and its answer, with who asked, the data
//! records the answer rested on, the model, tokens and time.

use rusqlite::{Connection, params};
use serde::Serialize;
use time::OffsetDateTime;

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS analyst_requests (
            id TEXT PRIMARY KEY,
            time INTEGER NOT NULL,
            username TEXT NOT NULL,
            task TEXT NOT NULL,
            target TEXT NOT NULL,
            question TEXT,
            data_ids TEXT NOT NULL,
            model TEXT NOT NULL,
            prompt_tokens INTEGER,
            completion_tokens INTEGER,
            duration_ms INTEGER NOT NULL,
            status TEXT NOT NULL,
            error TEXT,
            answer TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS analyst_requests_time ON analyst_requests(time);
        CREATE INDEX IF NOT EXISTS analyst_requests_user ON analyst_requests(username, time);",
    )
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Record {
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// `user` in the API, as the audit page reads it.
    #[serde(rename = "user")]
    pub username: String,
    pub task: String,
    /// What was asked about: an incident, alert, event or process id, a rule id, or `search`.
    pub target: String,
    pub question: Option<String>,
    /// `kind:id` of every record given to the model.
    pub data_ids: Vec<String>,
    pub model: String,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub duration_ms: u64,
    /// `ok` or `error`.
    pub status: String,
    pub error: Option<String>,
    /// The answer as the model wrote it (for a search, the generated query).
    pub answer: String,
}

pub fn record(conn: &Connection, r: &Record) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO analyst_requests (id, time, username, task, target, question, data_ids, model,
            prompt_tokens, completion_tokens, duration_ms, status, error, answer)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            r.id,
            r.time.unix_timestamp_nanos() as i64,
            r.username,
            r.task,
            r.target,
            r.question,
            serde_json::to_string(&r.data_ids).unwrap_or_else(|_| "[]".into()),
            r.model,
            r.prompt_tokens.map(|n| n as i64),
            r.completion_tokens.map(|n| n as i64),
            r.duration_ms as i64,
            r.status,
            r.error,
            r.answer,
        ],
    )?;
    Ok(())
}

/// Newest first; `user` narrows to one user's requests.
pub fn list(conn: &Connection, user: Option<&str>, limit: usize) -> rusqlite::Result<Vec<Record>> {
    let mut st = conn.prepare(
        "SELECT id, time, username, task, target, question, data_ids, model, prompt_tokens,
                completion_tokens, duration_ms, status, error, answer
         FROM analyst_requests WHERE (?1 IS NULL OR username = ?1)
         ORDER BY time DESC, id DESC LIMIT ?2",
    )?;
    let rows = st.query_map(params![user, limit as i64], |r| {
        let ids: String = r.get(6)?;
        Ok(Record {
            id: r.get(0)?,
            time: OffsetDateTime::from_unix_timestamp_nanos(i128::from(r.get::<_, i64>(1)?))
                .unwrap_or(OffsetDateTime::UNIX_EPOCH),
            username: r.get(2)?,
            task: r.get(3)?,
            target: r.get(4)?,
            question: r.get(5)?,
            data_ids: serde_json::from_str(&ids).unwrap_or_default(),
            model: r.get(7)?,
            prompt_tokens: r.get::<_, Option<i64>>(8)?.map(|n| n.max(0) as u64),
            completion_tokens: r.get::<_, Option<i64>>(9)?.map(|n| n.max(0) as u64),
            duration_ms: r.get::<_, i64>(10)?.max(0) as u64,
            status: r.get(11)?,
            error: r.get(12)?,
            answer: r.get(13)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: &str, user: &str, t: i64) -> Record {
        Record {
            id: id.into(),
            time: OffsetDateTime::from_unix_timestamp(t).unwrap(),
            username: user.into(),
            task: "incident_summary".into(),
            target: "inc".into(),
            question: None,
            data_ids: vec!["alert:a".into(), "event:e".into()],
            model: "m".into(),
            prompt_tokens: Some(10),
            completion_tokens: None,
            duration_ms: 5,
            status: "ok".into(),
            error: None,
            answer: "text [AL1]".into(),
        }
    }

    #[test]
    fn records_round_trip_newest_first_and_filter_by_user() {
        let c = Connection::open_in_memory().unwrap();
        init(&c).unwrap();
        init(&c).unwrap();
        record(&c, &rec("1", "ana", 100)).unwrap();
        record(&c, &rec("2", "bob", 200)).unwrap();
        let all = list(&c, None, 10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, "2");
        assert_eq!(all[1], rec("1", "ana", 100));
        let ana = list(&c, Some("ana"), 10).unwrap();
        assert_eq!(ana.len(), 1);
        assert_eq!(ana[0].data_ids, vec!["alert:a", "event:e"]);
    }
}
