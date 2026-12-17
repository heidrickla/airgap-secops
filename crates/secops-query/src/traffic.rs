//! Exact Network panels using the existing normalized term index. Only one
//! bounded slice of per-document counters is live at a time. Each panel uses
//! the same document set, including matches beyond the interactive scan cap.

use super::{QueryEngineImpl, exec::Budget, storage};
use secops_core::{QueryError, TimeRange};
use secops_store::{IndexedBatch, StoreError};
use std::collections::{BTreeMap, HashMap};
use time::Duration;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Traffic {
    pub conns: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

impl Traffic {
    pub fn bytes(self) -> u64 {
        self.bytes_out.saturating_add(self.bytes_in)
    }

    fn add(&mut self, t: Self) {
        self.conns += t.conns;
        self.bytes_out = self.bytes_out.saturating_add(t.bytes_out);
        self.bytes_in = self.bytes_in.saturating_add(t.bytes_in);
    }
}

#[derive(Default)]
pub struct Summary {
    pub total: Traffic,
    pub span_secs: i64,
    /// Keyed by UTC bucket start in seconds.
    pub chart: BTreeMap<i64, Traffic>,
    pub talkers: Vec<(String, Traffic)>,
    pub protocols: Vec<(String, Traffic)>,
    pub dns: Vec<(String, Traffic)>,
    pub tls: Vec<(String, Traffic)>,
}

type Groups = HashMap<String, Traffic>;

fn top(groups: Groups, key: fn(Traffic) -> u64) -> Vec<(String, Traffic)> {
    let order = |a: &(String, Traffic), b: &(String, Traffic)| {
        key(b.1).cmp(&key(a.1)).then_with(|| a.0.cmp(&b.0))
    };
    let mut rows = Vec::with_capacity(11);
    for row in groups {
        let pos = rows.partition_point(|r| order(r, &row).is_lt());
        if pos < 10 {
            rows.insert(pos, row);
            rows.truncate(10);
        }
    }
    rows
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Kind {
    #[default]
    Other,
    Connection,
    Dns,
    Tls,
}

#[derive(Default, Clone, Copy)]
struct Record {
    kind: Kind,
    traffic: Traffic,
    has_protocol: bool,
}

struct GroupsBudget {
    budget: Budget,
    full: bool,
}

impl GroupsBudget {
    fn add(&mut self, groups: &mut Groups, key: &str, traffic: Traffic) {
        if let Some(total) = groups.get_mut(key) {
            total.add(traffic);
        } else if self.budget.charge(192 + key.len()).is_ok() {
            groups.insert(key.into(), traffic);
        } else {
            self.full = true;
        }
    }
}

#[derive(Default)]
struct Rollup {
    out: Summary,
    talkers: Groups,
    protocols: Groups,
    dns: Groups,
    tls: Groups,
}

impl Rollup {
    fn read(
        &mut self,
        batch: &IndexedBatch<'_>,
        budget: &mut GroupsBudget,
    ) -> Result<(), StoreError> {
        let mut rows = vec![Record::default(); batch.slots()];
        batch.values("kind", |slot, kind| {
            rows[slot].kind = match kind {
                "ndr.conn" | "ndr.flow" | "zeek.conn" | "suricata.flow" => Kind::Connection,
                "ndr.dns" | "zeek.dns" | "suricata.dns" => Kind::Dns,
                "ndr.tls" | "zeek.ssl" | "suricata.tls" => Kind::Tls,
                _ => Kind::Other,
            };
        })?;
        for (field, kind, groups) in [
            ("dns.question.name", Kind::Dns, &mut self.dns),
            ("tls.client.server_name", Kind::Tls, &mut self.tls),
        ] {
            batch.values(field, |slot, name| {
                if rows[slot].kind == kind && !name.is_empty() {
                    budget.add(
                        groups,
                        name,
                        Traffic {
                            conns: 1,
                            ..Traffic::default()
                        },
                    );
                }
            })?;
        }
        let counter = |s: &str| s.trim().parse::<u64>().unwrap_or_default();
        batch.values("network.bytes_out", |slot, n| {
            rows[slot].traffic.bytes_out = counter(n)
        })?;
        batch.values("network.bytes_in", |slot, n| {
            rows[slot].traffic.bytes_in = counter(n)
        })?;
        for (slot, row) in rows.iter_mut().enumerate() {
            if row.kind == Kind::Connection {
                row.traffic.conns = 1;
                self.out.total.add(row.traffic);
                let span = self.out.span_secs;
                let bucket = batch.time_micros(slot).div_euclid(span * 1_000_000) * span;
                self.out.chart.entry(bucket).or_default().add(row.traffic);
            }
        }
        batch.values("src_ip", |slot, ip| {
            let row = rows[slot];
            if row.kind == Kind::Connection {
                budget.add(&mut self.talkers, ip, row.traffic);
            }
        })?;
        // Prefer the application protocol, falling back to its transport.
        for field in ["network.protocol", "network.transport"] {
            batch.values(field, |slot, protocol| {
                let row = &mut rows[slot];
                if row.kind == Kind::Connection && !row.has_protocol {
                    budget.add(&mut self.protocols, protocol, row.traffic);
                    row.has_protocol = true;
                }
            })?;
        }
        Ok(())
    }
}

impl QueryEngineImpl {
    pub fn traffic(&self, range: TimeRange) -> Result<Summary, QueryError> {
        let _slot = self.scans.enter();
        let mut rollup = Rollup::default();
        let span = if range.to - range.from > Duration::days(2) {
            86400
        } else {
            3600
        };
        rollup.out.span_secs = span;
        let bucket = |us: i128| (us.div_euclid(i128::from(span) * 1_000_000)) as i64;
        let first = bucket(range.from.unix_timestamp_nanos() / 1000);
        let last = bucket(range.to.unix_timestamp_nanos() / 1000 - 1);
        if last - first < 10_000 {
            for i in first..=last {
                rollup.out.chart.insert(i * span, Traffic::default());
            }
        }
        let mut budget = GroupsBudget {
            budget: Budget::new(),
            full: false,
        };
        self.store
            .indexed_batches(range, |batch| {
                rollup.read(batch, &mut budget)?;
                Ok(!budget.full)
            })
            .map_err(storage)?;
        if budget.full {
            return Err(QueryError::Capacity);
        }
        rollup.out.talkers = top(rollup.talkers, Traffic::bytes);
        rollup.out.protocols = top(rollup.protocols, |t| t.conns);
        rollup.out.dns = top(rollup.dns, |t| t.conns);
        rollup.out.tls = top(rollup.tls, |t| t.conns);
        Ok(rollup.out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_ten_breaks_ties_by_name_and_orders_by_metric() {
        let mut groups = Groups::new();
        for i in (0..15).rev() {
            groups.insert(
                format!("item{i:02}"),
                Traffic {
                    conns: 1,
                    bytes_in: i,
                    ..Traffic::default()
                },
            );
        }
        let by_name = top(groups.clone(), |t| t.conns);
        assert_eq!(by_name.len(), 10);
        assert_eq!(by_name[0].0, "item00");
        assert_eq!(by_name[9].0, "item09");
        let by_bytes = top(groups, Traffic::bytes);
        assert_eq!(by_bytes[0].0, "item14");
        assert_eq!(by_bytes[9].0, "item05");
    }

    #[test]
    fn only_new_groups_need_budget() {
        let mut budget = GroupsBudget {
            budget: Budget::new(),
            full: false,
        };
        let mut groups = Groups::new();
        let row = Traffic {
            conns: 1,
            ..Traffic::default()
        };
        budget.add(&mut groups, "a", row);
        while budget.budget.charge(128).is_ok() {}
        budget.add(&mut groups, "a", row);
        assert_eq!(groups["a"].conns, 2);
        assert!(!budget.full);
        budget.add(&mut groups, "b", row);
        assert!(budget.full);
        assert_eq!(groups.len(), 1);
    }
}
