//! Beacon scoring: how regular a source and destination pair's connection
//! starts and sizes are. Missed beats (an interval close to a multiple of the
//! typical one) are split back into beats, and outliers beyond 1.5 IQR are
//! set aside, so jitter and the odd skipped check-in do not hide a beacon.

use super::names::Answers;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Intervals and sizes kept per pair.
pub const KEEP: usize = 64;
/// Starts this close together are one connection seen twice, by two sensors or by a sensor
/// and a flow exporter.
const SAME_START_MS: i64 = 1000;
/// Traffic with the same Community ID this soon after the last record ended belongs to the
/// same connection: an exporter cut a long one into parts, or a last packet came after the
/// close. The sensor ends an idle flow after the same minute. A client that keeps its source
/// port has the same Community ID for every connection, so a longer gap is a new one.
const SAME_CONN_GAP_MS: i64 = 60_000;

/// A TLS server name the connections of a pair asked for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServerName {
    pub name: Option<String>,
    /// Start of the latest connection that asked for it, in milliseconds.
    pub last_ms: i64,
    /// A DNS answer to the source held the destination for this name.
    pub confirmed: bool,
}

/// What is known of the server a pair's connections go to.
#[derive(Debug, Clone, PartialEq)]
pub enum Server {
    /// Every named connection asked for this name, and DNS gave the source this address for it.
    Confirmed(String),
    /// The names the client sent, none of them to be relied on; empty when there are none.
    Claimed(Vec<String>),
}

impl Server {
    /// The end of a beacon alert's summary.
    pub fn describe(&self) -> String {
        match self {
            Server::Confirmed(n) => format!(", server {n} confirmed by DNS"),
            Server::Claimed(names) if names.is_empty() => String::new(),
            Server::Claimed(names) => {
                format!(", unconfirmed server name {}", names.join(" and "))
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Pair {
    pub src: String,
    pub dst: String,
    pub port: u16,
    pub proto: String,
    /// Connection starts, counted once per connection.
    pub count: u64,
    pub first_seen: i64,
    pub last_seen: i64,
    /// Start of the latest connection, in milliseconds.
    pub last_start_ms: i64,
    /// End of the latest record of that connection, in milliseconds.
    #[serde(default)]
    pub last_end_ms: i64,
    pub last_cid: Option<String>,
    pub intervals_ms: VecDeque<i64>,
    pub sizes: VecDeque<u64>,
    pub score: f64,
    pub interval_s: f64,
    pub interval_cv: f64,
    pub size_mean: f64,
    pub size_cv: f64,
    pub explain: String,
    pub alerted_at: Option<i64>,
    /// The latest event, for the alert's evidence.
    pub last_event: Option<uuid::Uuid>,
    /// The two TLS server names asked for last.
    #[serde(default)]
    pub names: Vec<ServerName>,
    #[serde(skip)]
    pub changed: bool,
}

impl Pair {
    pub fn new(src: &str, dst: &str, port: u16, proto: &str, t_ms: i64) -> Self {
        Pair {
            src: src.to_owned(),
            dst: dst.to_owned(),
            port,
            proto: proto.to_owned(),
            count: 0,
            first_seen: t_ms / 1000,
            last_seen: t_ms / 1000,
            last_start_ms: i64::MIN,
            last_end_ms: i64::MIN,
            last_cid: None,
            intervals_ms: VecDeque::new(),
            sizes: VecDeque::new(),
            score: 0.0,
            interval_s: 0.0,
            interval_cv: 0.0,
            size_mean: 0.0,
            size_cv: 0.0,
            explain: String::new(),
            alerted_at: None,
            last_event: None,
            names: Vec::new(),
            changed: true,
        }
    }

    /// Records the server name a connection that started at `t_ms` asked for, `None` when
    /// its client sent no usable one.
    pub fn add_name(&mut self, name: Option<String>, t_ms: i64) {
        if let Some(n) = self.names.iter_mut().find(|n| n.name == name) {
            n.last_ms = n.last_ms.max(t_ms);
            return;
        }
        if self.names.len() >= 2 {
            // Two are enough to tell that there is more than one.
            self.names.sort_by_key(|n| n.last_ms);
            self.names.remove(0);
        }
        self.names.push(ServerName {
            name,
            last_ms: t_ms,
            confirmed: false,
        });
    }

    /// Confirms the names a DNS answer to the source gave the destination for. True when
    /// that changed one.
    pub fn confirm(&mut self, answers: &Answers) -> bool {
        let mut changed = false;
        for n in self.names.iter_mut().filter(|n| !n.confirmed) {
            if let Some(name) = &n.name {
                n.confirmed = answers.holds(&self.src, &self.dst, name);
                changed |= n.confirmed;
            }
        }
        changed
    }

    /// The server the scored connections name. A name last asked for before the oldest of
    /// them no longer counts, so an address that moved to another service gets its new name.
    pub fn server(&self) -> Server {
        let oldest = self
            .last_start_ms
            .saturating_sub(self.intervals_ms.iter().sum::<i64>())
            .saturating_sub(SAME_START_MS);
        let mut names: Vec<&ServerName> =
            self.names.iter().filter(|n| n.last_ms >= oldest).collect();
        names.sort_by(|a, b| a.name.cmp(&b.name));
        match names.as_slice() {
            [
                ServerName {
                    name: Some(n),
                    confirmed: true,
                    ..
                },
            ] => Server::Confirmed(n.clone()),
            all => Server::Claimed(all.iter().filter_map(|n| n.name.clone()).collect()),
        }
    }

    /// Adds a record of a connection that started at `t_ms`, lasted `duration_ms`
    /// and moved `size` bytes. A further record of the connection counted last
    /// adds its size only.
    pub fn add(&mut self, t_ms: i64, duration_ms: i64, size: u64, cid: Option<&str>) {
        let end_ms = t_ms.saturating_add(duration_ms.max(0));
        self.last_seen = self.last_seen.max(t_ms / 1000);
        let continues = cid.is_some()
            && cid == self.last_cid.as_deref()
            && t_ms <= self.last_end_ms.saturating_add(SAME_CONN_GAP_MS);
        if self.count > 0 && (continues || (t_ms - self.last_start_ms).abs() < SAME_START_MS) {
            self.last_end_ms = self.last_end_ms.max(end_ms);
            if let Some(s) = self.sizes.back_mut() {
                *s += size;
            }
            return;
        }
        if self.count > 0 && t_ms < self.last_start_ms {
            // Late, out of order: count it but leave the intervals alone.
            self.count += 1;
            return;
        }
        if self.count > 0 {
            push(&mut self.intervals_ms, t_ms - self.last_start_ms);
        }
        push(&mut self.sizes, size);
        self.count += 1;
        self.last_start_ms = t_ms;
        self.last_end_ms = end_ms;
        self.last_cid = cid.map(str::to_owned);
        self.changed = true;
    }
}

fn push<T>(q: &mut VecDeque<T>, v: T) {
    if q.len() >= KEEP {
        q.pop_front();
    }
    q.push_back(v);
}

fn median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

fn quartiles(sorted: &[f64]) -> (f64, f64) {
    let n = sorted.len();
    (median(&sorted[..n / 2]), median(&sorted[n.div_ceil(2)..]))
}

fn mean_cv(v: &[f64]) -> (f64, f64) {
    if v.is_empty() {
        return (0.0, 0.0);
    }
    let n = v.len() as f64;
    let mean = v.iter().sum::<f64>() / n;
    if mean <= 0.0 {
        return (mean, 0.0);
    }
    let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n;
    (mean, var.sqrt() / mean)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Score {
    /// 0 to 100.
    pub score: f64,
    pub interval_s: f64,
    pub interval_cv: f64,
    pub size_mean: f64,
    pub size_cv: f64,
    pub explain: String,
}

/// Scores a pair's intervals and sizes. `jitter` is the fraction of the
/// typical interval a missed beat may stray from a whole multiple.
pub fn score(
    intervals_ms: &VecDeque<i64>,
    sizes: &VecDeque<u64>,
    min_connections: usize,
    jitter: f64,
) -> Option<Score> {
    if intervals_ms.len() + 1 < min_connections.max(3) {
        return None;
    }
    let mut iv: Vec<f64> = intervals_ms.iter().map(|&m| m as f64 / 1000.0).collect();
    iv.sort_by(f64::total_cmp);
    let m = median(&iv);
    if m <= 0.0 {
        return None;
    }
    // Split missed beats back into beats.
    let mut beats = Vec::with_capacity(iv.len());
    let mut missed = 0;
    for &x in &iv {
        let k = (x / m).round();
        if (2.0..=16.0).contains(&k) && (x - k * m).abs() <= jitter * m {
            for _ in 0..k as usize {
                beats.push(x / k);
            }
            missed += k as usize - 1;
        } else {
            beats.push(x);
        }
    }
    beats.sort_by(f64::total_cmp);
    let (q1, q3) = quartiles(&beats);
    let iqr = q3 - q1;
    let (lo, hi) = (q1 - 1.5 * iqr, q3 + 1.5 * iqr);
    let kept: Vec<f64> = beats
        .iter()
        .copied()
        .filter(|x| *x >= lo && *x <= hi)
        .collect();
    let dropped = beats.len() - kept.len();
    let (interval_s, interval_cv) = mean_cv(&kept);
    let sz: Vec<f64> = sizes.iter().map(|&s| s as f64).collect();
    let (size_mean, size_cv) = mean_cv(&sz);
    let interval_score = (1.0 - interval_cv / 0.5).clamp(0.0, 1.0);
    // Endpoint records carry no sizes: neither for nor against.
    let size_score = if size_mean > 0.0 {
        (1.0 - size_cv).clamp(0.0, 1.0)
    } else {
        0.5
    };
    let count_score = (beats.len() as f64 / (2.0 * min_connections as f64)).min(1.0);
    let outlier_penalty = 1.0 - 0.5 * dropped as f64 / beats.len() as f64;
    let s =
        (0.65 * interval_score + 0.25 * size_score + 0.10 * count_score) * outlier_penalty * 100.0;
    let explain = format!(
        "{} connections about every {} (interval CV {:.2}{}{}), {} bytes on average (size CV {:.2})",
        intervals_ms.len() + 1,
        human_secs(interval_s),
        interval_cv,
        if missed > 0 {
            format!(", {missed} missed beats filled")
        } else {
            String::new()
        },
        if dropped > 0 {
            format!(", {dropped} outliers set aside")
        } else {
            String::new()
        },
        size_mean.round(),
        size_cv
    );
    Some(Score {
        score: (s * 10.0).round() / 10.0,
        interval_s,
        interval_cv,
        size_mean,
        size_cv,
        explain,
    })
}

pub fn human_secs(s: f64) -> String {
    if s >= 3600.0 {
        format!("{:.1} h", s / 3600.0)
    } else if s >= 60.0 {
        format!("{:.1} min", s / 60.0)
    } else {
        format!("{s:.1} s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair_from(starts: &[i64], sizes: &[u64]) -> Pair {
        let mut p = Pair::new("10.0.0.5", "203.0.113.9", 443, "tcp", 0);
        for (i, &t) in starts.iter().enumerate() {
            p.add(t, 0, sizes[i % sizes.len()], Some(&format!("c{i}")));
        }
        p
    }

    #[test]
    fn regular_beacon_with_jitter_and_a_missed_beat_scores_high() {
        let mut starts = Vec::new();
        let mut t = 0i64;
        for i in 0..30 {
            // 60 s ± 3 s, and beat 12 is skipped.
            t += 60_000 + ((i * 7919) % 6000 - 3000);
            if i != 12 {
                starts.push(t);
            }
        }
        let p = pair_from(&starts, &[512, 530, 498]);
        let s = score(&p.intervals_ms, &p.sizes, 10, 0.25).unwrap();
        assert!(s.score >= 85.0, "{s:?}");
        assert!((s.interval_s - 60.0).abs() < 3.0);
        assert!(s.explain.contains("missed beats"), "{}", s.explain);
    }

    #[test]
    fn irregular_traffic_scores_low() {
        let mut starts = Vec::new();
        let mut t = 0i64;
        let mut x: i64 = 12345;
        for _ in 0..40 {
            x = (x * 1_103_515_245 + 12345) % 2_147_483_648;
            t += 1000 + x % 900_000;
            starts.push(t);
        }
        let p = pair_from(&starts, &[100, 50_000, 900, 7_000_000, 3]);
        let s = score(&p.intervals_ms, &p.sizes, 10, 0.25).unwrap();
        assert!(s.score < 60.0, "{s:?}");
    }

    #[test]
    fn interim_records_and_near_simultaneous_starts_do_not_add_intervals() {
        let mut p = Pair::new("a", "b", 1, "tcp", 0);
        p.add(0, 1_800_000, 10, Some("x"));
        p.add(1_800_000, 5_000, 10, Some("x"));
        p.add(300, 0, 10, Some("y"));
        assert_eq!(p.count, 1);
        assert!(p.intervals_ms.is_empty());
        assert_eq!(p.sizes.back(), Some(&30));
        assert!(score(&p.intervals_ms, &p.sizes, 10, 0.25).is_none());
    }
}
