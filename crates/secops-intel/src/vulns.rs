//! Vulnerability intelligence: the CISA KEV catalogue and the Arch Linux and Debian security
//! trackers, and matching an agent's package inventory against them.

use crate::error::{IntelError, Result};
use crate::import::ImportReport;
use crate::store::{IocStore, ts};
use crate::vercmp::{alpm_vercmp, deb_vercmp};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KevEntry {
    pub cve: String,
    pub vendor: String,
    pub product: String,
    pub name: String,
    pub date_added: String,
    pub due_date: String,
    pub ransomware: String,
    pub description: String,
}

/// A package an agent runs that a tracker lists as vulnerable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VulnHit {
    pub package: String,
    pub installed: String,
    /// The first fixed version; none while the issue is open.
    pub fixed: Option<String>,
    pub cves: Vec<String>,
    pub severity: String,
    /// The tracker's group or CVE id.
    pub advisory: String,
    /// Whether any of the CVEs is in CISA's Known Exploited Vulnerabilities catalogue.
    pub kev: bool,
    /// The earliest KEV remediation due date among them.
    pub kev_due: Option<String>,
}

fn severity_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().trim_end_matches('*') {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

#[derive(Deserialize)]
struct KevDoc {
    vulnerabilities: Vec<KevRow>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KevRow {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(default)]
    vendor_project: String,
    #[serde(default)]
    product: String,
    #[serde(default)]
    vulnerability_name: String,
    #[serde(default)]
    date_added: String,
    #[serde(default)]
    due_date: String,
    #[serde(default)]
    known_ransomware_campaign_use: String,
    #[serde(default)]
    short_description: String,
}

#[derive(Deserialize)]
struct ArchGroup {
    name: String,
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    status: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    affected: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    issues: Vec<String>,
}

#[derive(Deserialize)]
struct DebRelease {
    #[serde(default)]
    status: String,
    #[serde(default)]
    fixed_version: Option<String>,
    #[serde(default)]
    urgency: String,
}

#[derive(Deserialize)]
struct DebIssue {
    #[serde(default)]
    releases: BTreeMap<String, DebRelease>,
}

/// os, package, advisory, affected, fixed, status, severity, cves.
type VulnRow = (
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    Vec<String>,
);

fn is_cve(s: &str) -> bool {
    s.starts_with("CVE-") && s.len() <= 32
}

impl IocStore {
    /// Imports the CISA KEV JSON catalogue, replacing the stored one: every entry is written
    /// over its old row in chunked transactions, then the rows the catalogue no longer lists
    /// are deleted, so a reader never finds the table half empty.
    pub fn import_kev(&self, json: &str, now: OffsetDateTime) -> Result<ImportReport> {
        let doc: KevDoc = serde_json::from_str(json)
            .map_err(|e| IntelError::Invalid(format!("not a KEV catalogue: {e}")))?;
        self.in_chunks(|chunk| {
            let mut r = ImportReport::default();
            let mut listed = HashSet::new();
            for v in doc.vulnerabilities {
                if !is_cve(&v.cve_id) {
                    r.skipped += 1;
                    continue;
                }
                self.conn()
                    .prepare_cached(
                        "INSERT OR REPLACE INTO intel_kev (cve, vendor, product, name, date_added,
                           due_date, ransomware, description, updated)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    )?
                    .execute(params![
                        v.cve_id,
                        v.vendor_project,
                        v.product,
                        v.vulnerability_name,
                        v.date_added,
                        v.due_date,
                        v.known_ransomware_campaign_use,
                        v.short_description,
                        ts(now)
                    ])?;
                listed.insert(v.cve_id);
                r.vulns += 1;
                chunk.step()?;
            }
            let stale: Vec<String> = {
                let conn = self.conn();
                let mut stmt = conn.prepare("SELECT cve FROM intel_kev")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                rows.filter(|c| c.as_ref().map_or(true, |c| !listed.contains(c)))
                    .collect::<rusqlite::Result<_>>()?
            };
            for cve in stale {
                self.conn()
                    .execute("DELETE FROM intel_kev WHERE cve = ?1", params![cve])?;
                chunk.step()?;
            }
            Ok(r)
        })
    }

    /// Replaces the stored rows of one OS family: each row is written over its old one in
    /// chunked transactions, then the rows the tracker no longer lists are deleted, so a reader
    /// never finds the family half empty.
    fn replace_vulns(
        &self,
        os_prefix: &str,
        rows: Vec<VulnRow>,
        now: OffsetDateTime,
    ) -> Result<ImportReport> {
        self.in_chunks(|chunk| {
            let mut r = ImportReport::default();
            let mut listed = HashSet::new();
            for (os, package, advisory, affected, fixed, status, severity, cves) in rows {
                self.conn()
                    .prepare_cached(
                        "INSERT OR REPLACE INTO intel_vulns (os, package, advisory, affected, fixed,
                           status, severity, cves, updated)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    )?
                    .execute(params![
                    os,
                    package,
                    advisory,
                    affected,
                    fixed,
                    status,
                    severity,
                    serde_json::to_string(&cves).unwrap_or_else(|_| "[]".into()),
                    ts(now)
                ])?;
                listed.insert((os, package, advisory));
                r.vulns += 1;
                chunk.step()?;
            }
            let stale: Vec<(String, String, String)> = {
                let conn = self.conn();
                let mut stmt = conn.prepare(
                    "SELECT os, package, advisory FROM intel_vulns WHERE os = ?1 OR os LIKE ?2",
                )?;
                let rows = stmt.query_map(params![os_prefix, format!("{os_prefix}:%")], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?;
                rows.filter(|k| k.as_ref().map_or(true, |k| !listed.contains(k)))
                    .collect::<rusqlite::Result<_>>()?
            };
            for (os, package, advisory) in stale {
                self.conn().execute(
                    "DELETE FROM intel_vulns WHERE os = ?1 AND package = ?2 AND advisory = ?3",
                    params![os, package, advisory],
                )?;
                chunk.step()?;
            }
            Ok(r)
        })
    }

    /// Imports the Arch Linux security tracker's `all.json` (AVG groups).
    pub fn import_arch_tracker(&self, json: &str, now: OffsetDateTime) -> Result<ImportReport> {
        let groups: Vec<ArchGroup> = serde_json::from_str(json)
            .map_err(|e| IntelError::Invalid(format!("not an Arch tracker document: {e}")))?;
        let mut rows = Vec::new();
        let mut skipped = 0;
        for g in groups {
            if g.status.eq_ignore_ascii_case("not affected") {
                skipped += 1;
                continue;
            }
            let cves: Vec<String> = g.issues.into_iter().filter(|c| is_cve(c)).collect();
            for p in g.packages {
                rows.push((
                    "arch".to_owned(),
                    p,
                    g.name.clone(),
                    g.affected.clone().unwrap_or_default(),
                    g.fixed.clone().filter(|f| !f.is_empty()),
                    g.status.to_ascii_lowercase(),
                    g.severity.to_ascii_lowercase(),
                    cves.clone(),
                ));
            }
        }
        let mut r = self.replace_vulns("arch", rows, now)?;
        r.skipped += skipped;
        Ok(r)
    }

    /// Imports the Debian security tracker JSON (source package, then CVE, then release).
    /// Rows are kept for open issues and for resolved ones with a fixed version.
    pub fn import_debian_tracker(&self, json: &str, now: OffsetDateTime) -> Result<ImportReport> {
        let doc: HashMap<String, BTreeMap<String, DebIssue>> = serde_json::from_str(json)
            .map_err(|e| IntelError::Invalid(format!("not a Debian tracker document: {e}")))?;
        let mut rows = Vec::new();
        let mut skipped = 0;
        for (package, issues) in doc {
            for (cve, issue) in issues {
                if !is_cve(&cve) {
                    skipped += 1;
                    continue;
                }
                for (release, rel) in issue.releases {
                    let fixed = rel.fixed_version.filter(|f| !f.is_empty());
                    let keep = match rel.status.as_str() {
                        "open" => rel.urgency != "unimportant" && rel.urgency != "end-of-life",
                        "resolved" => fixed.as_deref().is_some_and(|f| f != "0"),
                        _ => false,
                    };
                    if !keep {
                        continue;
                    }
                    let severity = match rel.urgency.trim_end_matches('*') {
                        "high" => "high",
                        "medium" => "medium",
                        "low" => "low",
                        _ => "unknown",
                    };
                    rows.push((
                        format!("debian:{release}"),
                        package.clone(),
                        cve.clone(),
                        String::new(),
                        if rel.status == "open" { None } else { fixed },
                        rel.status.clone(),
                        severity.to_owned(),
                        vec![cve.clone()],
                    ));
                }
            }
        }
        let mut r = self.replace_vulns("debian", rows, now)?;
        r.skipped += skipped;
        Ok(r)
    }

    pub fn kev(&self, cve: &str) -> Result<Option<KevEntry>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT cve, vendor, product, name, date_added, due_date, ransomware, description
                 FROM intel_kev WHERE cve = ?1",
                params![cve.to_ascii_uppercase()],
                |r| {
                    Ok(KevEntry {
                        cve: r.get(0)?,
                        vendor: r.get(1)?,
                        product: r.get(2)?,
                        name: r.get(3)?,
                        date_added: r.get(4)?,
                        due_date: r.get(5)?,
                        ransomware: r.get(6)?,
                        description: r.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    /// KEV entries, newest first, optionally filtered by a substring of CVE, vendor or product.
    pub fn kev_list(&self, q: Option<&str>, limit: usize) -> Result<(u64, Vec<KevEntry>)> {
        let conn = self.conn();
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM intel_kev", [], |r| r.get(0))?;
        let pat = format!(
            "%{}%",
            q.unwrap_or("")
                .trim()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let mut stmt = conn.prepare(
            "SELECT cve, vendor, product, name, date_added, due_date, ransomware, description
             FROM intel_kev WHERE cve LIKE ?1 ESCAPE '\\' OR vendor LIKE ?1 ESCAPE '\\'
               OR product LIKE ?1 ESCAPE '\\' OR name LIKE ?1 ESCAPE '\\'
             ORDER BY date_added DESC, cve DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![pat, limit.clamp(1, 5000) as i64], |r| {
            Ok(KevEntry {
                cve: r.get(0)?,
                vendor: r.get(1)?,
                product: r.get(2)?,
                name: r.get(3)?,
                date_added: r.get(4)?,
                due_date: r.get(5)?,
                ransomware: r.get(6)?,
                description: r.get(7)?,
            })
        })?;
        Ok((total.max(0) as u64, rows.collect::<rusqlite::Result<_>>()?))
    }

    /// Matches an agent's package inventory (`(name, version)` pairs) against the trackers.
    /// `os_family` is `arch`, or `debian:<codename>` such as `debian:bookworm` (Debian rows
    /// are keyed by source package, so the inventory should name source packages where they
    /// differ). Any other family returns nothing. Hits in the KEV catalogue come first, then
    /// by severity, then by package.
    pub fn match_packages(
        &self,
        os_family: &str,
        packages: &[(String, String)],
    ) -> Result<Vec<VulnHit>> {
        let os = os_family.trim().to_ascii_lowercase();
        let cmp: fn(&str, &str) -> Ordering = if os == "arch" || os == "archlinux" {
            alpm_vercmp
        } else if os.starts_with("debian:") {
            deb_vercmp
        } else {
            return Ok(Vec::new());
        };
        let os = if os == "archlinux" {
            "arch".to_owned()
        } else {
            os
        };
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(
            "SELECT advisory, affected, fixed, status, severity, cves FROM intel_vulns
             WHERE os = ?1 AND package = ?2",
        )?;
        let mut kev_stmt = conn.prepare_cached("SELECT due_date FROM intel_kev WHERE cve = ?1")?;
        let mut hits = Vec::new();
        for (name, installed) in packages {
            let rows = stmt.query_map(params![os, name], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?;
            for row in rows {
                let (advisory, _affected, fixed, status, severity, cves) = row?;
                let vulnerable = match &fixed {
                    Some(f) => cmp(installed, f) == Ordering::Less,
                    // No fix yet: every installed version is taken as affected.
                    None => status != "fixed",
                };
                if !vulnerable {
                    continue;
                }
                let cves: Vec<String> = serde_json::from_str(&cves).unwrap_or_default();
                let mut kev_due: Option<String> = None;
                let mut kev = false;
                for c in &cves {
                    if let Some(d) = kev_stmt
                        .query_row(params![c], |r| r.get::<_, String>(0))
                        .optional()?
                    {
                        kev = true;
                        if kev_due.as_ref().is_none_or(|k| d < *k) {
                            kev_due = Some(d);
                        }
                    }
                }
                hits.push(VulnHit {
                    package: name.clone(),
                    installed: installed.clone(),
                    fixed,
                    cves,
                    severity,
                    advisory,
                    kev,
                    kev_due,
                });
            }
        }
        hits.sort_by(|a, b| {
            b.kev
                .cmp(&a.kev)
                .then_with(|| a.kev_due.cmp(&b.kev_due))
                .then_with(|| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)))
                .then_with(|| a.package.cmp(&b.package))
                .then_with(|| a.advisory.cmp(&b.advisory))
        });
        Ok(hits)
    }
}

/// [`IocStore::match_packages`] as a free function, for callers holding only a store.
pub fn match_packages(
    store: &IocStore,
    os_family: &str,
    packages: &[(String, String)],
) -> Result<Vec<VulnHit>> {
    store.match_packages(os_family, packages)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    const KEV: &str = include_str!("../tests/data/kev.json");
    const ARCH: &str = include_str!("../tests/data/arch-all.json");
    const DEBIAN: &str = include_str!("../tests/data/debian-tracker.json");

    fn pkgs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    #[test]
    fn arch_inventory_matches_with_vercmp_and_kev_first() {
        let s = IocStore::in_memory().unwrap();
        assert_eq!(s.import_kev(KEV, now()).unwrap().vulns, 2);
        let r = s.import_arch_tracker(ARCH, now()).unwrap();
        assert_eq!((r.vulns, r.skipped), (4, 1), "{r:?}");
        let hits = s
            .match_packages(
                "arch",
                &pkgs(&[
                    ("openssl", "3.3.1-1"),
                    ("xz", "5.6.1-2"),
                    ("curl", "8.11.0-1"),
                    ("glibc", "2.40+r16+gaa533d58ff-1"),
                    ("vim", "9.1.0000-1"),
                ]),
            )
            .unwrap();
        let names: Vec<(&str, &str)> = hits
            .iter()
            .map(|h| (h.package.as_str(), h.advisory.as_str()))
            .collect();
        // xz is in KEV and comes first although its severity is not the highest listed.
        assert_eq!(
            names,
            [("xz", "AVG-2"), ("openssl", "AVG-1"), ("vim", "AVG-5")],
            "{hits:?}"
        );
        assert!(hits[0].kev && hits[0].kev_due.as_deref() == Some("2026-04-19"));
        assert_eq!(hits[2].fixed, None, "an open issue has no fix");
        // A fixed version, or one built after the fix, is not reported.
        assert!(
            s.match_packages("arch", &pkgs(&[("openssl", "1:3.0.0-1")]))
                .unwrap()
                .is_empty(),
            "an epoch wins over any version"
        );
        assert!(
            s.match_packages("arch", &pkgs(&[("openssl", "3.3.2-1")]))
                .unwrap()
                .is_empty()
        );
        assert!(
            s.match_packages("gentoo", &pkgs(&[("openssl", "1")]))
                .unwrap()
                .is_empty()
        );
        let (total, list) = s.kev_list(Some("xz"), 10).unwrap();
        assert_eq!((total, list.len()), (2, 1));
        assert_eq!(s.kev("cve-2024-3094").unwrap().unwrap().vendor, "Tukaani");
    }

    #[test]
    fn debian_inventory_matches_per_release_with_dpkg_order() {
        let s = IocStore::in_memory().unwrap();
        s.import_kev(KEV, now()).unwrap();
        let r = s.import_debian_tracker(DEBIAN, now()).unwrap();
        assert_eq!(r.vulns, 3, "{r:?}");
        let hits = s
            .match_packages(
                "debian:bookworm",
                &pkgs(&[
                    ("openssl", "3.0.11-1~deb12u2"),
                    ("curl", "7.88.1-10+deb12u12"),
                ]),
            )
            .unwrap();
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert_eq!(hits[0].package, "openssl");
        assert!(hits[0].kev, "CVE-2023-9999 is in the fixture KEV list");
        assert_eq!(hits[1].fixed, None);
        let none = s
            .match_packages("debian:bookworm", &pkgs(&[("openssl", "3.0.11-1")]))
            .unwrap();
        assert_eq!(none.len(), 0, "the fixed version itself is not vulnerable");
        assert!(
            s.match_packages("debian:trixie", &pkgs(&[("openssl", "3.0.0-1")]))
                .unwrap()
                .is_empty(),
            "a resolved-with-0 release is not affected"
        );
        // Reimporting replaces rather than accumulates.
        assert_eq!(s.import_debian_tracker(DEBIAN, now()).unwrap().vulns, 3);
        assert!(s.import_debian_tracker("[]", now()).is_err());
    }

    #[test]
    fn kev_and_tracker_replaces_span_chunks_and_drop_only_unlisted_rows() {
        let s = IocStore::in_memory()
            .unwrap()
            .with_chunk_limits(crate::ChunkLimits {
                rows: 2,
                hold: std::time::Duration::from_secs(3600),
                pause: std::time::Duration::ZERO,
            });
        let kev = |ids: std::ops::Range<usize>| {
            let v: Vec<serde_json::Value> = ids
                .map(|i| {
                    serde_json::json!({"cveID": format!("CVE-2026-{i:04}"), "vendorProject": "V",
                    "product": "P", "vulnerabilityName": "N", "dateAdded": "2026-12-01",
                    "shortDescription": "", "dueDate": "2026-12-22",
                    "knownRansomwareCampaignUse": "Unknown"})
                })
                .collect();
            serde_json::json!({ "vulnerabilities": v }).to_string()
        };
        assert_eq!(s.import_kev(&kev(0..9), now()).unwrap().vulns, 9);
        assert_eq!(s.import_kev(&kev(5..12), now()).unwrap().vulns, 7);
        assert!(
            s.kev("CVE-2026-0004").unwrap().is_none(),
            "dropped from the catalogue"
        );
        assert!(s.kev("CVE-2026-0005").unwrap().is_some());
        assert!(s.kev("CVE-2026-0011").unwrap().is_some());
        assert_eq!(s.kev_list(None, 100).unwrap().0, 7);
        // The Debian fixture over several chunks, then again: the same rows, none lost.
        let first = s.import_debian_tracker(DEBIAN, now()).unwrap().vulns;
        assert!(first > 2, "the fixture spans chunks");
        assert_eq!(s.import_debian_tracker(DEBIAN, now()).unwrap().vulns, first);
        let rows: i64 = s
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM intel_vulns WHERE os LIKE 'debian:%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rows as usize, first);
        // An Arch import replaces only the Arch family.
        s.import_arch_tracker(ARCH, now()).unwrap();
        let after: i64 = s
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM intel_vulns WHERE os LIKE 'debian:%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(after, rows);
    }
}
