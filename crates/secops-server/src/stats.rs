//! Ingest counters for the Overview and Sources pages. They live in memory
//! and start from zero on each start; the store is the record of what arrived.

use secops_core::Event;
use secops_ingest::{ListenerStats, StatusHandle};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use time::OffsetDateTime;

/// Distinct (source, kind, host) rows kept; beyond this new ones are not tracked.
const MAX_SOURCES: usize = 5000;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct MinuteCount {
    #[serde(with = "time::serde::rfc3339")]
    pub t: OffsetDateTime,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SourceRow {
    pub source: String,
    pub kind: String,
    pub host: String,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
    pub events_24h: u64,
}

struct Hourly {
    last_seen: OffsetDateTime,
    /// Slot `h % 24` holds the count for unix hour `h`, when `hours[slot].0 == h`.
    hours: [(i64, u64); 24],
}

impl Hourly {
    fn total(&self, now_hour: i64) -> u64 {
        self.hours
            .iter()
            .filter(|(h, _)| *h > now_hour - 24)
            .map(|(_, n)| n)
            .sum()
    }
}

#[derive(Default)]
struct Inner {
    /// (unix minute, events) for the last hour, oldest first.
    minutes: VecDeque<(i64, u64)>,
    sources: HashMap<(String, String, String), Hourly>,
}

#[derive(Default)]
pub struct IngestStats {
    inner: Mutex<Inner>,
}

impl IngestStats {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Counts events as they are stored.
    pub fn record(&self, events: &[Event], now: OffsetDateTime) {
        let minute = now.unix_timestamp().div_euclid(60);
        let hour = now.unix_timestamp().div_euclid(3600);
        let mut g = self.lock();
        match g.minutes.back_mut() {
            Some((m, n)) if *m == minute => *n += events.len() as u64,
            _ => g.minutes.push_back((minute, events.len() as u64)),
        }
        while g.minutes.front().is_some_and(|(m, _)| minute - m >= 60) {
            g.minutes.pop_front();
        }
        for e in events {
            let key = (e.source.clone(), e.kind.clone(), e.host.clone());
            if !g.sources.contains_key(&key) {
                if g.sources.len() >= MAX_SOURCES {
                    continue;
                }
                g.sources.insert(
                    key.clone(),
                    Hourly {
                        last_seen: now,
                        hours: [(i64::MIN, 0); 24],
                    },
                );
            }
            let row = g.sources.get_mut(&key).expect("inserted above");
            row.last_seen = now;
            let slot = &mut row.hours[hour.rem_euclid(24) as usize];
            if slot.0 != hour {
                *slot = (hour, 0);
            }
            slot.1 += 1;
        }
    }

    /// Events per minute for the last 60 minutes, zero-filled, oldest first.
    pub fn per_minute(&self, now: OffsetDateTime) -> Vec<MinuteCount> {
        let minute = now.unix_timestamp().div_euclid(60);
        let g = self.lock();
        (minute - 59..=minute)
            .map(|m| MinuteCount {
                t: OffsetDateTime::from_unix_timestamp(m * 60).unwrap_or(now),
                count: g
                    .minutes
                    .iter()
                    .find(|(x, _)| *x == m)
                    .map_or(0, |(_, n)| *n),
            })
            .collect()
    }

    /// Every (source, kind, host) seen in the last 24 hours, busiest first.
    pub fn sources(&self, now: OffsetDateTime) -> Vec<SourceRow> {
        let hour = now.unix_timestamp().div_euclid(3600);
        let g = self.lock();
        let mut rows: Vec<SourceRow> = g
            .sources
            .iter()
            .map(|((source, kind, host), h)| SourceRow {
                source: source.clone(),
                kind: kind.clone(),
                host: host.clone(),
                last_seen: h.last_seen,
                events_24h: h.total(hour),
            })
            .filter(|r| r.events_24h > 0)
            .collect();
        rows.sort_by(|a, b| b.events_24h.cmp(&a.events_24h).then(a.host.cmp(&b.host)));
        rows
    }

    /// Events per source over the last 24 hours, busiest first.
    pub fn by_source(&self, now: OffsetDateTime) -> Vec<(String, u64)> {
        let mut sums: HashMap<String, u64> = HashMap::new();
        for r in self.sources(now) {
            *sums.entry(r.source).or_default() += r.events_24h;
        }
        let mut out: Vec<(String, u64)> = sums.into_iter().collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out
    }
}

/// A running listener as the Sources page names it.
pub struct ListenerInfo {
    pub proto: String,
    pub address: std::net::IpAddr,
    pub port: u16,
    pub stats: Arc<ListenerStats>,
}

pub struct GraylogInfo {
    pub url: String,
    pub status: StatusHandle,
}

/// Cumulative counters sampled once a minute, so an hour's worth is a difference.
struct Sample {
    at: OffsetDateTime,
    listeners: Vec<(u64, u64)>,
    graylog: u64,
}

pub struct Sources {
    pub listeners: Vec<ListenerInfo>,
    pub graylog: Option<GraylogInfo>,
    samples: Mutex<VecDeque<Sample>>,
}

#[derive(Debug, Serialize)]
pub struct ListenerRow {
    pub proto: String,
    pub address: std::net::IpAddr,
    pub port: u16,
    pub events_1h: u64,
    pub errors_1h: u64,
}

impl Sources {
    pub fn new(listeners: Vec<ListenerInfo>, graylog: Option<GraylogInfo>) -> Self {
        let s = Sources {
            listeners,
            graylog,
            samples: Mutex::new(VecDeque::new()),
        };
        s.sample(OffsetDateTime::now_utc());
        s
    }

    fn current(&self) -> (Vec<(u64, u64)>, u64) {
        let l = self
            .listeners
            .iter()
            .map(|l| {
                let s = l.stats.snapshot();
                (s.events, s.errors)
            })
            .collect();
        let g = self.graylog.as_ref().map_or(0, |g| g.status.get().pulled);
        (l, g)
    }

    /// Takes a sample; the minute timer calls it. Samples older than an hour go.
    pub fn sample(&self, now: OffsetDateTime) {
        let (listeners, graylog) = self.current();
        let mut q = self.samples.lock().unwrap_or_else(|p| p.into_inner());
        q.push_back(Sample {
            at: now,
            listeners,
            graylog,
        });
        while q
            .front()
            .is_some_and(|s| (now - s.at) > time::Duration::minutes(61))
        {
            q.pop_front();
        }
    }

    fn base(&self, now: OffsetDateTime) -> Option<(Vec<(u64, u64)>, u64)> {
        let q = self.samples.lock().unwrap_or_else(|p| p.into_inner());
        q.iter()
            .find(|s| (now - s.at) <= time::Duration::minutes(60))
            .map(|s| (s.listeners.clone(), s.graylog))
    }

    pub fn listener_rows(&self, now: OffsetDateTime) -> Vec<ListenerRow> {
        let (cur, _) = self.current();
        let base = self.base(now).map(|b| b.0).unwrap_or_default();
        self.listeners
            .iter()
            .zip(cur)
            .enumerate()
            .map(|(i, (l, (ev, er)))| {
                let (bev, ber) = base.get(i).copied().unwrap_or((0, 0));
                ListenerRow {
                    proto: l.proto.clone(),
                    address: l.address,
                    port: l.port,
                    events_1h: ev.saturating_sub(bev),
                    errors_1h: er.saturating_sub(ber),
                }
            })
            .collect()
    }

    pub fn graylog_events_1h(&self, now: OffsetDateTime) -> u64 {
        let (_, cur) = self.current();
        let base = self.base(now).map_or(0, |b| b.1);
        cur.saturating_sub(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn ev(source: &str, host: &str) -> Event {
        Event::new(source, host, "m")
    }

    #[test]
    fn minutes_are_zero_filled_and_sources_sum_a_day() {
        let s = IngestStats::default();
        let t0 = datetime!(2026-12-15 10:00:30 UTC);
        s.record(&[ev("syslog", "a"), ev("syslog", "a")], t0);
        s.record(&[ev("gelf", "b")], t0 + time::Duration::minutes(2));
        let pm = s.per_minute(t0 + time::Duration::minutes(2));
        assert_eq!(pm.len(), 60);
        assert_eq!(pm[57].count, 2);
        assert_eq!(pm[58].count, 0);
        assert_eq!(pm[59].count, 1);
        let later = t0 + time::Duration::hours(3);
        assert_eq!(
            s.by_source(later),
            vec![("syslog".into(), 2), ("gelf".into(), 1)]
        );
        // A day on, the counts have rolled out of the window.
        assert!(s.sources(t0 + time::Duration::hours(25)).is_empty());
    }

    #[test]
    fn listener_counts_are_differences_over_the_hour() {
        let stats = Arc::new(ListenerStats::new("syslog-udp"));
        let src = Sources::new(
            vec![ListenerInfo {
                proto: "syslog-udp".into(),
                address: std::net::Ipv4Addr::LOCALHOST.into(),
                port: 514,
                stats: stats.clone(),
            }],
            None,
        );
        for _ in 0..5 {
            stats.event();
        }
        stats.error();
        let rows = src.listener_rows(OffsetDateTime::now_utc());
        assert!(rows[0].address.is_loopback());
        assert_eq!(rows[0].events_1h, 5);
        assert_eq!(rows[0].errors_1h, 1);
    }
}
