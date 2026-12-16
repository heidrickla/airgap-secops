//! Sliding-window counters for thresholds, keyed by group.

use std::collections::{HashMap, HashSet, VecDeque};
use uuid::Uuid;

/// Hits kept per group; protects memory when a group never reaches its count.
const MAX_HITS: usize = 10_000;
const KEEP_IDS: usize = 100;

struct Hit {
    t: i64,
    id: Uuid,
    value: Option<String>,
}

#[derive(Default)]
struct Group {
    hits: VecDeque<Hit>,
    /// Hits per distinct value, kept in step with `hits`.
    values: HashMap<String, u32>,
}

impl Group {
    fn expire(&mut self, t: i64, within: i64) {
        while self.hits.front().is_some_and(|h| h.t < t - within) {
            self.pop_front();
        }
    }

    fn pop_front(&mut self) {
        if let Some(h) = self.hits.pop_front()
            && let Some(v) = h.value
            && let Some(n) = self.values.get_mut(&v)
        {
            *n -= 1;
            if *n == 0 {
                self.values.remove(&v);
            }
        }
    }
}

pub(crate) struct Windows {
    within: i64,
    groups: HashMap<String, Group>,
    pushes: u64,
}

impl Windows {
    pub(crate) fn new(within_secs: i64) -> Self {
        Windows {
            within: within_secs,
            groups: HashMap::new(),
            pushes: 0,
        }
    }

    pub(crate) fn push(&mut self, key: &str, t: i64, id: Uuid, value: Option<String>) {
        self.pushes += 1;
        if self.pushes.is_multiple_of(4096) && self.groups.len() > 1000 {
            let within = self.within;
            self.groups
                .retain(|_, g| g.hits.back().is_some_and(|h| h.t >= t - within));
        }
        let g = self.groups.entry(key.to_owned()).or_default();
        g.expire(t, self.within);
        if let Some(v) = &value {
            *g.values.entry(v.clone()).or_default() += 1;
        }
        g.hits.push_back(Hit { t, id, value });
        if g.hits.len() > MAX_HITS {
            g.pop_front();
        }
    }

    /// Hits (or distinct values, when asked) still inside the window at `t`.
    pub(crate) fn count(&mut self, key: &str, t: i64, distinct: bool) -> usize {
        let within = self.within;
        match self.groups.get_mut(key) {
            None => 0,
            Some(g) => {
                g.expire(t, within);
                if distinct {
                    g.values.len()
                } else {
                    g.hits.len()
                }
            }
        }
    }

    /// Whether any distinct value still in the group satisfies `pred`.
    pub(crate) fn any_value(&self, key: &str, pred: impl Fn(&str) -> bool) -> bool {
        self.groups
            .get(key)
            .is_some_and(|g| g.values.keys().any(|v| pred(v)))
    }

    /// Empties the group and returns the newest event ids, so one burst alerts once.
    pub(crate) fn take(&mut self, key: &str) -> Vec<Uuid> {
        let Some(g) = self.groups.remove(key) else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut ids: Vec<Uuid> = g
            .hits
            .iter()
            .rev()
            .map(|h| h.id)
            .filter(|id| seen.insert(*id))
            .take(KEEP_IDS)
            .collect();
        ids.reverse();
        ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_inside_the_window_only() {
        let mut w = Windows::new(60);
        for t in [0, 10, 20] {
            w.push("g", t, Uuid::now_v7(), None);
        }
        assert_eq!(w.count("g", 30, false), 3);
        assert_eq!(w.count("g", 75, false), 1);
        assert_eq!(w.count("other", 75, false), 0);
    }

    #[test]
    fn distinct_counts_values_and_expires_them() {
        let mut w = Windows::new(60);
        for (t, v) in [(0, "a"), (1, "a"), (2, "b")] {
            w.push("g", t, Uuid::now_v7(), Some(v.into()));
        }
        assert_eq!(w.count("g", 3, true), 2);
        assert_eq!(w.count("g", 62, true), 1);
        assert_eq!(w.take("g").len(), 1);
        assert_eq!(w.count("g", 62, true), 0);
    }
}
