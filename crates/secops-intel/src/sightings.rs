//! Sightings: one row per event an indicator matched at ingest, or per YARA hit an agent
//! reported. An analyst's true or false positive verdict feeds the indicator's score.

use crate::error::{IntelError, Result};
use crate::store::{IocStore, from_ts, ts};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Unmarked,
    TruePositive,
    FalsePositive,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Unmarked => "unmarked",
            Verdict::TruePositive => "true_positive",
            Verdict::FalsePositive => "false_positive",
        }
    }

    pub fn parse(s: &str) -> Option<Verdict> {
        Some(match s {
            "unmarked" => Verdict::Unmarked,
            "true_positive" => Verdict::TruePositive,
            "false_positive" => Verdict::FalsePositive,
            _ => return None,
        })
    }
}

/// A sighting waiting to be written.
#[derive(Debug, Clone, PartialEq)]
pub struct NewSighting {
    pub ioc_id: Option<i64>,
    pub hunt_id: Option<i64>,
    pub value: String,
    pub event_id: String,
    pub host: String,
    pub time: OffsetDateTime,
    pub field: String,
    pub matched: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Sighting {
    pub id: i64,
    pub ioc_id: Option<i64>,
    pub hunt_id: Option<i64>,
    pub value: String,
    pub event_id: String,
    pub host: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub field: String,
    pub matched: String,
    pub verdict: Verdict,
    pub note: String,
    pub marked_by: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub marked_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Default)]
pub struct SightingQuery {
    pub ioc_id: Option<i64>,
    pub hunt_id: Option<i64>,
    pub verdict: Option<Verdict>,
    pub limit: usize,
}

const COLS: &str = "id, ioc_id, hunt_id, value, event_id, host, time, field, matched, verdict, note, marked_by, marked_at";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Sighting> {
    let v: String = r.get(9)?;
    Ok(Sighting {
        id: r.get(0)?,
        ioc_id: r.get(1)?,
        hunt_id: r.get(2)?,
        value: r.get(3)?,
        event_id: r.get(4)?,
        host: r.get(5)?,
        time: from_ts(r.get(6)?),
        field: r.get(7)?,
        matched: r.get(8)?,
        verdict: Verdict::parse(&v).unwrap_or(Verdict::Unmarked),
        note: r.get(10)?,
        marked_by: r.get(11)?,
        marked_at: r.get::<_, Option<i64>>(12)?.map(from_ts),
    })
}

impl IocStore {
    /// Writes sightings in one batch. Rows of indicators or hunts deleted since the match are
    /// dropped.
    pub fn add_sightings(&self, list: &[NewSighting]) -> Result<usize> {
        if list.is_empty() {
            return Ok(0);
        }
        self.in_batch(|| {
            let conn = self.conn();
            let mut ins = conn.prepare(
                "INSERT INTO intel_sightings (ioc_id, hunt_id, value, event_id, host, time, field, matched)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
                 WHERE (?1 IS NULL OR EXISTS (SELECT 1 FROM intel_iocs WHERE id = ?1))
                   AND (?2 IS NULL OR EXISTS (SELECT 1 FROM intel_hunts WHERE id = ?2))",
            )?;
            let mut n = 0;
            for s in list {
                n += ins.execute(params![
                    s.ioc_id,
                    s.hunt_id,
                    s.value,
                    s.event_id,
                    s.host,
                    ts(s.time),
                    s.field,
                    s.matched
                ])?;
            }
            Ok(n)
        })
    }

    pub fn sightings(&self, q: &SightingQuery) -> Result<Vec<Sighting>> {
        let mut sql = format!("SELECT {COLS} FROM intel_sightings WHERE 1 = 1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(id) = q.ioc_id {
            args.push(id.into());
            sql.push_str(&format!(" AND ioc_id = ?{}", args.len()));
        }
        if let Some(id) = q.hunt_id {
            args.push(id.into());
            sql.push_str(&format!(" AND hunt_id = ?{}", args.len()));
        }
        if let Some(v) = q.verdict {
            args.push(v.as_str().to_owned().into());
            sql.push_str(&format!(" AND verdict = ?{}", args.len()));
        }
        let limit = if q.limit == 0 { 100 } else { q.limit.min(1000) };
        sql.push_str(&format!(" ORDER BY time DESC, id DESC LIMIT {limit}"));
        let conn = self.conn();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn sighting(&self, id: i64) -> Result<Option<Sighting>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLS} FROM intel_sightings WHERE id = ?1"),
                params![id],
                row,
            )
            .optional()?)
    }

    /// Marks a sighting and rescores its indicator. `None` when there is no such sighting.
    pub fn mark_sighting(
        &self,
        id: i64,
        verdict: Verdict,
        note: Option<&str>,
        by: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Sighting>> {
        if note.is_some_and(|n| n.len() > 2000) {
            return Err(IntelError::Invalid(
                "a note is at most 2000 characters".into(),
            ));
        }
        let n = self.conn().execute(
            "UPDATE intel_sightings SET verdict = ?2, note = COALESCE(?3, note),
               marked_by = CASE WHEN ?2 = 'unmarked' THEN NULL ELSE ?4 END,
               marked_at = CASE WHEN ?2 = 'unmarked' THEN NULL ELSE ?5 END
             WHERE id = ?1",
            params![id, verdict.as_str(), note, by, ts(now)],
        )?;
        if n == 0 {
            return Ok(None);
        }
        let s = self.sighting(id)?;
        if let Some(ioc) = s.as_ref().and_then(|s| s.ioc_id) {
            self.conn().execute(
                "UPDATE intel_iocs SET scored = NULL WHERE id = ?1",
                params![ioc],
            )?;
            self.rescore(now, crate::score::Rescore::One(ioc))?;
        }
        Ok(s)
    }

    /// Verdict counts of an indicator's sightings: `(total, true, false)`.
    pub fn sighting_counts(&self, ioc_id: i64) -> Result<(u64, u64, u64)> {
        let (t, tp, fp): (i64, i64, i64) = self.conn().query_row(
            "SELECT COUNT(*), COALESCE(SUM(verdict = 'true_positive'), 0),
               COALESCE(SUM(verdict = 'false_positive'), 0) FROM intel_sightings WHERE ioc_id = ?1",
            params![ioc_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok((t.max(0) as u64, tp.max(0) as u64, fp.max(0) as u64))
    }

    /// Deletes unmarked sightings older than `before`; marked ones stay, as they carry score.
    pub fn prune_sightings(&self, before: OffsetDateTime) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM intel_sightings WHERE verdict = 'unmarked' AND time < ?1",
            params![ts(before)],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{IocType, NewIoc};

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn seen(ioc: i64, ev: &str) -> NewSighting {
        NewSighting {
            ioc_id: Some(ioc),
            hunt_id: None,
            value: "198.51.100.5".into(),
            event_id: ev.into(),
            host: "web1".into(),
            time: now(),
            field: "src_ip".into(),
            matched: "198.51.100.5".into(),
        }
    }

    #[test]
    fn marking_moves_the_score_both_ways() {
        let s = IocStore::in_memory().unwrap();
        let (ioc, _) = s
            .upsert(&NewIoc::new(IocType::Ip, "198.51.100.5", "manual"), now())
            .unwrap();
        s.rescore(now(), crate::score::Rescore::All).unwrap();
        let base = s.score_of(ioc.id).unwrap().unwrap().0;
        assert_eq!(
            s.add_sightings(&[seen(ioc.id, "e1"), seen(ioc.id, "e2"), seen(999, "e3")])
                .unwrap(),
            2
        );
        let list = s
            .sightings(&SightingQuery {
                ioc_id: Some(ioc.id),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(list.len(), 2);
        let tp = s
            .mark_sighting(
                list[0].id,
                Verdict::TruePositive,
                Some("confirmed"),
                "ana",
                now(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            (tp.verdict, tp.marked_by.as_deref()),
            (Verdict::TruePositive, Some("ana"))
        );
        let up = s.score_of(ioc.id).unwrap().unwrap().0;
        assert!(up > base, "{up} > {base}");
        s.mark_sighting(list[1].id, Verdict::FalsePositive, None, "ana", now())
            .unwrap();
        let down = s.score_of(ioc.id).unwrap().unwrap().0;
        assert!(down < up, "{down} < {up}");
        assert_eq!(s.sighting_counts(ioc.id).unwrap(), (2, 1, 1));
        let back = s
            .mark_sighting(list[0].id, Verdict::Unmarked, None, "ana", now())
            .unwrap()
            .unwrap();
        assert_eq!((back.marked_by, back.note.as_str()), (None, "confirmed"));
        assert!(
            s.mark_sighting(12345, Verdict::TruePositive, None, "ana", now())
                .unwrap()
                .is_none()
        );
        let fps = s
            .sightings(&SightingQuery {
                verdict: Some(Verdict::FalsePositive),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(fps.len(), 1);
        assert_eq!(
            s.prune_sightings(now() + time::Duration::days(1)).unwrap(),
            1,
            "only the unmarked one goes"
        );
        assert_eq!(Verdict::parse("true_positive"), Some(Verdict::TruePositive));
        assert_eq!(Verdict::parse("yes"), None);
    }
}
