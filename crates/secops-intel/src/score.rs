//! Indicator scores, 0 to 99, with the evidence that produced them.
//!
//! The score is the sum of its evidence rules, so the list beside it explains every point:
//! the best source's reliability and confidence, corroboration by further sources, recent
//! observation, analyst-marked sightings, and decay of the positive part by the type's
//! half-life once no source has reported the indicator for a day.

use crate::error::Result;
use crate::model::IocType;
use crate::store::{IocStore, from_ts, ts};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use time::{Duration, OffsetDateTime};

/// The Admiralty rating of a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Reliability {
    A,
    B,
    C,
    D,
    E,
    F,
}

impl Reliability {
    pub fn parse(s: &str) -> Option<Reliability> {
        Some(match s.trim().to_ascii_uppercase().as_str() {
            "A" => Reliability::A,
            "B" => Reliability::B,
            "C" => Reliability::C,
            "D" => Reliability::D,
            "E" => Reliability::E,
            "F" => Reliability::F,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Reliability::A => "A",
            Reliability::B => "B",
            Reliability::C => "C",
            Reliability::D => "D",
            Reliability::E => "E",
            Reliability::F => "F",
        }
    }

    /// F ("cannot be judged") sits above E ("unreliable").
    pub fn points(&self) -> i32 {
        match self {
            Reliability::A => 50,
            Reliability::B => 40,
            Reliability::C => 30,
            Reliability::D => 20,
            Reliability::F => 15,
            Reliability::E => 5,
        }
    }

    /// A subscription's own rating; `manual` (an analyst) is B and any other source C.
    pub fn of_source(source: &str, ratings: &HashMap<String, Reliability>) -> Reliability {
        match ratings.get(source) {
            Some(r) => *r,
            None if source == "manual" => Reliability::B,
            None => Reliability::C,
        }
    }
}

/// A stored score, its evidence and when it was computed (none while stale).
pub type StoredScore = (u8, Vec<Evidence>, Option<OffsetDateTime>);

/// One rule's contribution to a score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub rule: String,
    pub points: i32,
    pub detail: String,
}

/// One source's report of an indicator.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Observation {
    pub source: String,
    pub reliability: Reliability,
    pub confidence: u8,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
    pub count: u64,
}

/// Analyst verdicts on an indicator's sightings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SightingCounts {
    pub total: u64,
    pub true_positive: u64,
    pub false_positive: u64,
}

/// How long the positive part of a score takes to halve once nobody reports the indicator.
/// Addresses change hands quickly; a file hash stays bad.
pub fn half_life(t: IocType) -> Duration {
    Duration::days(match t {
        IocType::Ip | IocType::Cidr => 30,
        IocType::Url => 60,
        IocType::Domain => 90,
        IocType::Email => 180,
        IocType::Fingerprint => 365,
        IocType::Hash => 730,
    })
}

/// The score and its evidence; the score is the evidence total clamped to 0..=99.
pub fn compute(
    t: IocType,
    obs: &[Observation],
    sightings: SightingCounts,
    now: OffsetDateTime,
) -> (u8, Vec<Evidence>) {
    let mut ev = Vec::new();
    let Some(best) = obs
        .iter()
        .max_by_key(|o| (o.reliability.points(), o.confidence))
    else {
        return (0, ev);
    };
    ev.push(Evidence {
        rule: "source-reliability".into(),
        points: best.reliability.points(),
        detail: format!(
            "best source {} is rated {}",
            best.source,
            best.reliability.as_str()
        ),
    });
    let conf = (i32::from(best.confidence.min(100)) - 50) / 5;
    if conf != 0 {
        ev.push(Evidence {
            rule: "source-confidence".into(),
            points: conf,
            detail: format!("{} gives confidence {}", best.source, best.confidence),
        });
    }
    if obs.len() > 1 {
        ev.push(Evidence {
            rule: "corroboration".into(),
            points: (8 * (obs.len() as i32 - 1)).min(24),
            detail: format!("reported by {} sources", obs.len()),
        });
    }
    let last = obs.iter().map(|o| o.last_seen).max().unwrap_or(now);
    let age = now - last;
    if age <= Duration::days(1) {
        ev.push(Evidence {
            rule: "recently-seen".into(),
            points: 5,
            detail: "a source reported it in the last 24 hours".into(),
        });
    }
    if sightings.true_positive > 0 {
        ev.push(Evidence {
            rule: "sighting-true-positive".into(),
            points: (10 * sightings.true_positive.min(3)) as i32,
            detail: format!(
                "{} sighting(s) marked true positive",
                sightings.true_positive
            ),
        });
    }
    let positive: i32 = ev.iter().map(|e| e.points.max(0)).sum();
    let idle = age - Duration::days(1);
    if idle > Duration::ZERO {
        let hl = half_life(t);
        let factor = 0.5f64.powf(idle.as_seconds_f64() / hl.as_seconds_f64());
        let lost = (f64::from(positive) * (1.0 - factor)).round() as i32;
        if lost > 0 {
            ev.push(Evidence {
                rule: "decay".into(),
                points: -lost,
                detail: format!(
                    "last reported {} days ago; {} half-life is {} days",
                    age.whole_days(),
                    t.as_str(),
                    hl.whole_days()
                ),
            });
        }
    }
    if sightings.false_positive > 0 {
        ev.push(Evidence {
            rule: "sighting-false-positive".into(),
            points: -25 * sightings.false_positive.min(4) as i32,
            detail: format!(
                "{} sighting(s) marked false positive",
                sightings.false_positive
            ),
        });
    }
    let total: i32 = ev.iter().map(|e| e.points).sum();
    (total.clamp(0, 99) as u8, ev)
}

/// Which rows [`IocStore::rescore`] recomputes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rescore {
    /// Rows changed since they were last scored.
    Stale,
    /// Every row; decay moves with time, so a periodic job uses this.
    All,
    One(i64),
}

impl IocStore {
    /// Subscriptions' ratings by source name.
    pub(crate) fn ratings(&self) -> Result<HashMap<String, Reliability>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT name, reliability FROM intel_feeds")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = HashMap::new();
        for row in rows {
            let (n, r) = row?;
            if let Some(r) = Reliability::parse(&r) {
                out.insert(n, r);
            }
        }
        Ok(out)
    }

    /// Each source's report of an indicator, best rated first.
    pub fn observations(&self, ioc_id: i64) -> Result<Vec<Observation>> {
        let ratings = self.ratings()?;
        let mut out = Vec::new();
        {
            let conn = self.conn();
            let mut stmt = conn.prepare(
                "SELECT source, confidence, first_seen, last_seen, count FROM intel_observations
                 WHERE ioc_id = ?1",
            )?;
            let rows = stmt.query_map(params![ioc_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            for row in rows {
                let (source, conf, first, last, count) = row?;
                out.push(Observation {
                    reliability: Reliability::of_source(&source, &ratings),
                    source,
                    confidence: conf.clamp(0, 100) as u8,
                    first_seen: from_ts(first),
                    last_seen: from_ts(last),
                    count: count.max(0) as u64,
                });
            }
        }
        if out.is_empty() {
            // A stage 1 row predates observations: its own source columns stand in.
            if let Some(i) = self.get(ioc_id)? {
                out.push(Observation {
                    reliability: Reliability::of_source(&i.source, &ratings),
                    source: i.source,
                    confidence: i.confidence,
                    first_seen: i.first_seen,
                    last_seen: i.last_seen,
                    count: 1,
                });
            }
        }
        out.sort_by(|a, b| {
            (b.reliability.points(), b.confidence).cmp(&(a.reliability.points(), a.confidence))
        });
        Ok(out)
    }

    /// Recomputes scores and evidence. Returns how many rows it wrote.
    pub fn rescore(&self, now: OffsetDateTime, which: Rescore) -> Result<usize> {
        let ratings = self.ratings()?;
        let (filter, arg) = match which {
            Rescore::Stale => ("WHERE i.scored IS NULL", None),
            Rescore::All => ("", None),
            Rescore::One(id) => ("WHERE i.id = ?1", Some(id)),
        };
        // One pass over indicators joined to their observations, ordered so each indicator's
        // rows arrive together; sighting verdicts come from a grouped subquery.
        let sql = format!(
            "SELECT i.id, i.type, i.source, i.confidence, i.first_seen, i.last_seen,
                    o.source, o.confidence, o.first_seen, o.last_seen, o.count,
                    COALESCE(s.total, 0), COALESCE(s.tp, 0), COALESCE(s.fp, 0)
             FROM intel_iocs i
             LEFT JOIN intel_observations o ON o.ioc_id = i.id
             LEFT JOIN (SELECT ioc_id, COUNT(*) AS total,
                          SUM(verdict = 'true_positive') AS tp, SUM(verdict = 'false_positive') AS fp
                        FROM intel_sightings WHERE ioc_id IS NOT NULL GROUP BY ioc_id) s ON s.ioc_id = i.id
             {filter} ORDER BY i.id"
        );
        type Row = (
            i64,
            String,
            String,
            i64,
            i64,
            i64,
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            i64,
            i64,
            i64,
        );
        let rows: Vec<Row> = {
            let conn = self.conn();
            let mut stmt = conn.prepare(&sql)?;
            let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Row> {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                ))
            };
            let it = match arg {
                Some(id) => stmt.query_map(params![id], map)?,
                None => stmt.query_map([], map)?,
            };
            it.collect::<rusqlite::Result<_>>()?
        };
        let mut results: Vec<(i64, u8, String)> = Vec::new();
        let mut i = 0;
        while i < rows.len() {
            let id = rows[i].0;
            let mut obs = Vec::new();
            let mut j = i;
            while j < rows.len() && rows[j].0 == id {
                let r = &rows[j];
                if let (Some(src), Some(conf), Some(first), Some(last), Some(count)) =
                    (&r.6, r.7, r.8, r.9, r.10)
                {
                    obs.push(Observation {
                        reliability: Reliability::of_source(src, &ratings),
                        source: src.clone(),
                        confidence: conf.clamp(0, 100) as u8,
                        first_seen: from_ts(first),
                        last_seen: from_ts(last),
                        count: count.max(0) as u64,
                    });
                }
                j += 1;
            }
            let r = &rows[i];
            if obs.is_empty() {
                obs.push(Observation {
                    reliability: Reliability::of_source(&r.2, &ratings),
                    source: r.2.clone(),
                    confidence: r.3.clamp(0, 100) as u8,
                    first_seen: from_ts(r.4),
                    last_seen: from_ts(r.5),
                    count: 1,
                });
            }
            let t = IocType::parse(&r.1).unwrap_or(IocType::Domain);
            let counts = SightingCounts {
                total: r.11.max(0) as u64,
                true_positive: r.12.max(0) as u64,
                false_positive: r.13.max(0) as u64,
            };
            let (score, evidence) = compute(t, &obs, counts, now);
            results.push((
                id,
                score,
                serde_json::to_string(&evidence).unwrap_or_else(|_| "[]".into()),
            ));
            i = j;
        }
        let n = results.len();
        if n == 0 {
            return Ok(0);
        }
        // Every indicator on an `All` pass: chunked, so other writers are not held off.
        self.in_chunks(|chunk| {
            for (id, score, evidence) in &results {
                self.conn()
                    .prepare_cached(
                        "UPDATE intel_iocs SET score = ?1, evidence = ?2, scored = ?3 WHERE id = ?4",
                    )?
                    .execute(params![score, evidence, ts(now), id])?;
                chunk.step()?;
            }
            Ok(())
        })?;
        Ok(n)
    }

    /// The stored score and evidence of one indicator.
    pub fn score_of(&self, id: i64) -> Result<Option<StoredScore>> {
        use rusqlite::OptionalExtension;
        let row: Option<(i64, String, Option<i64>)> = self
            .conn()
            .query_row(
                "SELECT score, evidence, scored FROM intel_iocs WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(row.map(|(s, e, at)| {
            (
                s.clamp(0, 99) as u8,
                serde_json::from_str(&e).unwrap_or_default(),
                at.map(from_ts),
            )
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NewIoc;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn obs(source: &str, r: Reliability, conf: u8, last: OffsetDateTime) -> Observation {
        Observation {
            source: source.into(),
            reliability: r,
            confidence: conf,
            first_seen: last,
            last_seen: last,
            count: 1,
        }
    }

    fn total(ev: &[Evidence]) -> i32 {
        ev.iter().map(|e| e.points).sum()
    }

    #[test]
    fn evidence_explains_every_point() {
        let (s, ev) = compute(
            IocType::Ip,
            &[
                obs("a", Reliability::A, 90, t0()),
                obs("b", Reliability::C, 50, t0()),
            ],
            SightingCounts::default(),
            t0(),
        );
        // A 50, confidence +8, one more source +8, recent +5.
        assert_eq!(s, 71);
        assert_eq!(total(&ev), 71);
        let rules: Vec<&str> = ev.iter().map(|e| e.rule.as_str()).collect();
        assert_eq!(
            rules,
            [
                "source-reliability",
                "source-confidence",
                "corroboration",
                "recently-seen"
            ]
        );
    }

    #[test]
    fn corroboration_and_sightings_are_capped_and_false_positives_sink_it() {
        let many: Vec<Observation> = (0..9)
            .map(|i| obs(&format!("s{i}"), Reliability::A, 100, t0()))
            .collect();
        let (s, ev) = compute(
            IocType::Hash,
            &many,
            SightingCounts {
                total: 9,
                true_positive: 9,
                false_positive: 0,
            },
            t0(),
        );
        assert_eq!(s, 99, "clamped");
        assert!(
            ev.iter()
                .any(|e| e.rule == "corroboration" && e.points == 24)
        );
        assert!(
            ev.iter()
                .any(|e| e.rule == "sighting-true-positive" && e.points == 30)
        );
        let (s, _) = compute(
            IocType::Ip,
            &[obs("a", Reliability::B, 50, t0())],
            SightingCounts {
                total: 2,
                true_positive: 0,
                false_positive: 2,
            },
            t0(),
        );
        assert_eq!(s, 0);
    }

    #[test]
    fn addresses_decay_fast_and_hashes_barely() {
        let seen = t0() - Duration::days(61);
        let one = |t| {
            compute(
                t,
                &[obs("a", Reliability::A, 50, seen)],
                SightingCounts::default(),
                t0(),
            )
        };
        let (ip, ev) = one(IocType::Ip);
        let (hash, _) = one(IocType::Hash);
        // Sixty idle days are two IP half-lives: 50 becomes about 12.
        assert_eq!(ip, 12, "{ev:?}");
        assert!(hash >= 47, "{hash}");
        assert!(ev.iter().any(|e| e.rule == "decay" && e.points == -38));
        // A score never rises as time passes with nothing new.
        let mut last = 99;
        for d in 0..400 {
            let (s, _) = compute(
                IocType::Domain,
                &[obs("a", Reliability::A, 70, t0())],
                SightingCounts::default(),
                t0() + Duration::days(d),
            );
            assert!(s <= last, "day {d}: {s} > {last}");
            last = s;
        }
    }

    #[test]
    fn reliability_order_and_defaults() {
        let mut ratings = HashMap::new();
        ratings.insert("urlhaus".to_owned(), Reliability::A);
        assert_eq!(Reliability::of_source("urlhaus", &ratings), Reliability::A);
        assert_eq!(Reliability::of_source("manual", &ratings), Reliability::B);
        assert_eq!(Reliability::of_source("folder", &ratings), Reliability::C);
        assert!(Reliability::F.points() > Reliability::E.points());
        assert_eq!(Reliability::parse("d"), Some(Reliability::D));
        assert_eq!(Reliability::parse("G"), None);
        assert_eq!(
            compute(IocType::Ip, &[], SightingCounts::default(), t0()).0,
            0
        );
    }

    #[test]
    fn rescore_writes_stale_rows_and_merges_sources() {
        let s = IocStore::in_memory().unwrap();
        let (a, _) = s
            .upsert(&NewIoc::new(IocType::Ip, "1.2.3.4", "folder-a"), t0())
            .unwrap();
        s.upsert(&NewIoc::new(IocType::Ip, "1.2.3.4", "folder-b"), t0())
            .unwrap();
        assert_eq!(s.rescore(t0(), Rescore::Stale).unwrap(), 1);
        assert_eq!(s.rescore(t0(), Rescore::Stale).unwrap(), 0, "nothing stale");
        let (score, ev, at) = s.score_of(a.id).unwrap().unwrap();
        // C 30 + corroboration 8 + recent 5.
        assert_eq!(score, 43, "{ev:?}");
        assert_eq!(at, Some(t0()));
        let o = s.observations(a.id).unwrap();
        assert_eq!(o.len(), 2);
        assert_eq!(s.rescore(t0(), Rescore::All).unwrap(), 1);
        assert_eq!(s.rescore(t0(), Rescore::One(a.id)).unwrap(), 1);
    }
}
