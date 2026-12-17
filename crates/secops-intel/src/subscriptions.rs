//! Remote feed definitions (subscriptions) in `intel_feeds`, the shipped set, and their run
//! state. Every shipped feed starts disabled; the server fetches nothing unless its master
//! switch is on and the feed is enabled (see [`crate::fetch`]).

use crate::error::{IntelError, Result};
use crate::score::Reliability;
use crate::store::{IocStore, from_ts, ts};
use rusqlite::{Connection, OptionalExtension, params};
use secops_core::Severity;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// What each parser reads, as `GET /api/intel/parsers` lists them.
pub const PARSERS: &[(&str, &str, &str)] = &[
    (
        "list",
        "text",
        "One value per line, # comments; types are detected",
    ),
    ("csv", "csv", "MISP-style CSV with type and value columns"),
    (
        "stix",
        "stix",
        "A STIX 2.1 bundle: indicators and knowledge graph objects",
    ),
    ("urlhaus-csv", "csv", "abuse.ch URLhaus CSV dump"),
    ("threatfox-json", "json", "abuse.ch ThreatFox JSON export"),
    (
        "feodo-json",
        "json",
        "abuse.ch Feodo Tracker IP blocklist JSON",
    ),
    ("sslbl-csv", "csv", "abuse.ch SSL Blacklist IP CSV"),
    ("spamhaus-drop", "json", "Spamhaus DROP JSON lines"),
    (
        "cisa-kev",
        "json",
        "CISA Known Exploited Vulnerabilities JSON",
    ),
    (
        "arch-tracker",
        "json",
        "Arch Linux security tracker all.json",
    ),
    ("debian-tracker", "json", "Debian security tracker JSON"),
    (
        "misp-feed",
        "misp",
        "A MISP feed folder: manifest.json and event files",
    ),
    (
        "taxii",
        "taxii",
        "A TAXII 2.1 collection's objects endpoint",
    ),
];

pub fn parser_format(parser: &str) -> Option<&'static str> {
    PARSERS.iter().find(|p| p.0 == parser).map(|p| p.1)
}

const ABUSE_CH: &str = "abuse.ch: free under fair use for non-commercial work; commercial use may need the paid API. Downloads need a free Auth-Key from auth.abuse.ch in the key file.";
const MIB: u64 = 1024 * 1024;

struct Shipped {
    name: &'static str,
    title: &'static str,
    url: &'static str,
    parser: &'static str,
    schedule: i64,
    min_interval: i64,
    reliability: &'static str,
    licence: &'static str,
    auth: &'static str,
    tags: &'static [&'static str],
    severity: &'static str,
    max_bytes: u64,
}

/// URLs a shipped feed used to have that no longer answer: (feed name, retired URL). A stored
/// shipped feed still on one of them follows the shipped URL and auth at the next start.
const RETIRED: &[(&str, &str)] = &[
    ("urlhaus", "https://urlhaus.abuse.ch/downloads/csv_recent/"),
    (
        "threatfox",
        "https://threatfox.abuse.ch/export/json/recent/",
    ),
];

/// OpenPhish is deliberately absent: its terms forbid use for an organisation's security
/// operations without written consent.
const SHIPPED: &[Shipped] = &[
    Shipped {
        name: "urlhaus",
        title: "abuse.ch URLhaus (recent URLs)",
        url: "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        parser: "urlhaus-csv",
        schedule: 3600,
        min_interval: 300,
        reliability: "B",
        licence: ABUSE_CH,
        auth: "path",
        tags: &["malware-distribution"],
        severity: "high",
        max_bytes: 64 * MIB,
    },
    Shipped {
        name: "threatfox",
        title: "abuse.ch ThreatFox (recent IOCs)",
        url: "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.json",
        parser: "threatfox-json",
        schedule: 3600,
        min_interval: 300,
        reliability: "B",
        licence: ABUSE_CH,
        auth: "path",
        tags: &[],
        severity: "high",
        max_bytes: 64 * MIB,
    },
    Shipped {
        name: "feodo",
        title: "abuse.ch Feodo Tracker botnet C2",
        url: "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        parser: "feodo-json",
        schedule: 3600,
        min_interval: 300,
        reliability: "B",
        licence: ABUSE_CH,
        auth: "header:Auth-Key",
        tags: &["botnet-c2"],
        severity: "high",
        max_bytes: 16 * MIB,
    },
    Shipped {
        name: "sslbl",
        title: "abuse.ch SSL Blacklist (botnet C2 addresses)",
        url: "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        parser: "sslbl-csv",
        schedule: 3600,
        min_interval: 300,
        reliability: "B",
        licence: ABUSE_CH,
        auth: "header:Auth-Key",
        tags: &["botnet-c2"],
        severity: "high",
        max_bytes: 16 * MIB,
    },
    Shipped {
        name: "spamhaus-drop",
        title: "Spamhaus DROP (IPv4)",
        url: "https://www.spamhaus.org/drop/drop_v4.json",
        parser: "spamhaus-drop",
        schedule: 86_400,
        min_interval: 3600,
        reliability: "A",
        licence: "Spamhaus DROP: free for any use with attribution. Fetch at most once an hour (once a day is advised); fetching more often can get the address blocked.",
        auth: "none",
        tags: &["spamhaus-drop"],
        severity: "high",
        max_bytes: 16 * MIB,
    },
    Shipped {
        name: "spamhaus-drop-v6",
        title: "Spamhaus DROP (IPv6)",
        url: "https://www.spamhaus.org/drop/drop_v6.json",
        parser: "spamhaus-drop",
        schedule: 86_400,
        min_interval: 3600,
        reliability: "A",
        licence: "Spamhaus DROP: free for any use with attribution. Fetch at most once an hour (once a day is advised); fetching more often can get the address blocked.",
        auth: "none",
        tags: &["spamhaus-drop"],
        severity: "high",
        max_bytes: 16 * MIB,
    },
    Shipped {
        name: "cisa-kev",
        title: "CISA Known Exploited Vulnerabilities",
        url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        parser: "cisa-kev",
        schedule: 86_400,
        min_interval: 3600,
        reliability: "A",
        licence: "US government data; its licence file is at https://www.cisa.gov/sites/default/files/licenses/kev/license.txt.",
        auth: "none",
        tags: &[],
        severity: "medium",
        max_bytes: 32 * MIB,
    },
    Shipped {
        name: "tor-exits",
        title: "Tor bulk exit list",
        url: "https://check.torproject.org/torbulkexitlist",
        parser: "list",
        schedule: 21_600,
        min_interval: 3600,
        reliability: "A",
        licence: "Tor Project: no terms stated; keep fetches infrequent. An exit relay is not malicious in itself.",
        auth: "none",
        tags: &["tor-exit"],
        severity: "low",
        max_bytes: 8 * MIB,
    },
    Shipped {
        name: "et-compromised",
        title: "Emerging Threats compromised IPs",
        url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        parser: "list",
        schedule: 86_400,
        min_interval: 3600,
        reliability: "C",
        licence: "ET Open (Proofpoint), BSD-style according to Proofpoint (not verified); check before commercial use.",
        auth: "none",
        tags: &["compromised"],
        severity: "medium",
        max_bytes: 8 * MIB,
    },
    Shipped {
        name: "blocklist-de",
        title: "blocklist.de attackers (last 48 hours)",
        url: "https://lists.blocklist.de/lists/all.txt",
        parser: "list",
        schedule: 21_600,
        min_interval: 1800,
        reliability: "C",
        licence: "blocklist.de: used at your own risk; no explicit commercial terms. Regenerated every 30 minutes.",
        auth: "none",
        tags: &["attacker"],
        severity: "medium",
        max_bytes: 16 * MIB,
    },
    Shipped {
        name: "circl-osint",
        title: "CIRCL OSINT MISP feed",
        url: "https://www.circl.lu/doc/misp/feed-osint/",
        parser: "misp-feed",
        schedule: 86_400,
        min_interval: 3600,
        reliability: "B",
        licence: "CIRCL: terms not stated on the page read; check the CIRCL documentation before use.",
        auth: "none",
        tags: &[],
        severity: "medium",
        max_bytes: 64 * MIB,
    },
    Shipped {
        name: "mitre-attack",
        title: "MITRE ATT&CK Enterprise (STIX 2.1)",
        url: "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
        parser: "stix",
        schedule: 604_800,
        min_interval: 86_400,
        reliability: "A",
        licence: "MITRE ATT&CK Terms of Use: royalty-free use, keeping MITRE's copyright notice.",
        auth: "none",
        tags: &[],
        severity: "medium",
        max_bytes: 160 * MIB,
    },
    Shipped {
        name: "arch-security",
        title: "Arch Linux security tracker",
        url: "https://security.archlinux.org/all.json",
        parser: "arch-tracker",
        schedule: 86_400,
        min_interval: 3600,
        reliability: "A",
        licence: "Arch Linux security tracker data; no terms stated on the endpoint.",
        auth: "none",
        tags: &[],
        severity: "medium",
        max_bytes: 32 * MIB,
    },
    Shipped {
        name: "debian-security",
        title: "Debian security tracker",
        url: "https://security-tracker.debian.org/tracker/data/json",
        parser: "debian-tracker",
        schedule: 86_400,
        min_interval: 3600,
        reliability: "A",
        licence: "Debian security tracker data; no terms stated on the endpoint, check before redistributing.",
        auth: "none",
        tags: &[],
        severity: "medium",
        max_bytes: 256 * MIB,
    },
];

pub(crate) fn seed(conn: &Connection) -> rusqlite::Result<()> {
    for f in SHIPPED {
        conn.execute(
            "INSERT OR IGNORE INTO intel_feeds (name, title, url, format, parser, schedule_secs,
               min_interval_secs, enabled, reliability, licence, auth, tags, severity, max_bytes, builtin)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?11, ?12, ?13, 1)",
            params![
                f.name,
                f.title,
                f.url,
                parser_format(f.parser).unwrap_or("text"),
                f.parser,
                f.schedule,
                f.min_interval,
                f.reliability,
                f.licence,
                f.auth,
                serde_json::to_string(f.tags).unwrap_or_else(|_| "[]".into()),
                f.severity,
                f.max_bytes as i64,
            ],
        )?;
    }
    // A feed moved to a new URL: change its URL and auth only. Enabled, key file and schedule stay,
    // and the old document's validators no longer apply.
    for (name, old) in RETIRED {
        if let Some(f) = SHIPPED.iter().find(|f| f.name == *name) {
            conn.execute(
                "UPDATE intel_feeds SET url = ?2, auth = ?3, etag = NULL, last_modified = NULL, cursor = NULL
                 WHERE name = ?1 AND builtin = 1 AND url = ?4",
                params![f.name, f.url, f.auth, old],
            )?;
        }
    }
    Ok(())
}

/// Counts of a feed's last run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub objects: usize,
    pub vulns: usize,
}

/// How a feed authenticates: the key file's contents go in a header, as a bearer token, as
/// `user:password` for HTTP Basic, or into the URL path where it has `{key}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    None,
    Header(String),
    Bearer,
    Basic,
    /// The key replaces `{key}` in the URL path (abuse.ch exports).
    Path,
}

/// The placeholder a path-keyed feed URL carries; the stored and returned URL never holds a key.
pub const KEY_PLACEHOLDER: &str = "{key}";

/// Percent-encodes a key for one path segment: everything but unreserved characters.
pub fn encode_path_segment(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The URL to request: `{key}` replaced by the encoded key.
pub fn substitute_key(url: &str, key: &str) -> String {
    url.replace(KEY_PLACEHOLDER, &encode_path_segment(key))
}

/// Removes the key, raw and encoded, from text that may have been built from the real URL.
pub fn scrub_key(text: &str, key: &str) -> String {
    if key.is_empty() {
        return text.to_owned();
    }
    text.replace(&encode_path_segment(key), "[key]")
        .replace(key, "[key]")
}

impl Auth {
    pub fn parse(s: &str) -> Option<Auth> {
        let s = s.trim();
        Some(match s {
            "" | "none" => Auth::None,
            "bearer" => Auth::Bearer,
            "basic" => Auth::Basic,
            "path" => Auth::Path,
            _ => {
                let name = s.strip_prefix("header:")?.trim();
                let ok = !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if !ok {
                    return None;
                }
                Auth::Header(name.to_owned())
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Feed {
    pub name: String,
    pub title: String,
    pub url: String,
    pub format: String,
    pub parser: String,
    pub schedule_secs: i64,
    pub min_interval_secs: i64,
    pub enabled: bool,
    pub reliability: String,
    pub licence: String,
    pub api_key_file: Option<String>,
    /// Whether the key file exists; its contents are never shown.
    pub key_set: bool,
    pub auth: String,
    pub tags: Vec<String>,
    pub severity: Severity,
    pub max_bytes: u64,
    pub builtin: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_run: Option<OffsetDateTime>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_ok: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_run: Option<OffsetDateTime>,
    pub last_counts: Counts,
    pub indicators: u64,
    #[serde(skip)]
    pub etag: Option<String>,
    #[serde(skip)]
    pub last_modified: Option<String>,
    #[serde(skip)]
    pub cursor: Option<String>,
}

/// A new feed, or the settings a change sets; absent fields are left alone.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedSpec {
    pub name: Option<String>,
    pub title: Option<String>,
    pub url: Option<String>,
    pub parser: Option<String>,
    pub schedule_secs: Option<i64>,
    pub min_interval_secs: Option<i64>,
    pub enabled: Option<bool>,
    pub reliability: Option<String>,
    pub licence: Option<String>,
    pub api_key_file: Option<String>,
    pub auth: Option<String>,
    pub tags: Option<Vec<String>>,
    pub severity: Option<Severity>,
    pub max_bytes: Option<u64>,
}

impl FeedSpec {
    /// Whether this change touches more than the enabled switch (admin only at the API).
    pub fn beyond_enabled(&self) -> bool {
        self.name.is_some()
            || self.title.is_some()
            || self.url.is_some()
            || self.parser.is_some()
            || self.schedule_secs.is_some()
            || self.min_interval_secs.is_some()
            || self.reliability.is_some()
            || self.licence.is_some()
            || self.api_key_file.is_some()
            || self.auth.is_some()
            || self.tags.is_some()
            || self.severity.is_some()
            || self.max_bytes.is_some()
    }
}

const FEED_COLS: &str = "name, title, url, format, parser, schedule_secs, min_interval_secs, enabled,
    reliability, licence, api_key_file, auth, tags, severity, max_bytes, builtin, last_run, last_status,
    last_error, last_ok, next_run, last_counts, etag, last_modified, cursor,
    (SELECT COUNT(*) FROM intel_observations o WHERE o.source = intel_feeds.name)";

fn row_to_feed(r: &rusqlite::Row<'_>) -> rusqlite::Result<Feed> {
    let tags: String = r.get(12)?;
    let sev: String = r.get(13)?;
    let counts: String = r.get(21)?;
    let key: Option<String> = r.get(10)?;
    Ok(Feed {
        name: r.get(0)?,
        title: r.get(1)?,
        url: r.get(2)?,
        format: r.get(3)?,
        parser: r.get(4)?,
        schedule_secs: r.get(5)?,
        min_interval_secs: r.get(6)?,
        enabled: r.get::<_, i64>(7)? != 0,
        reliability: r.get(8)?,
        licence: r.get(9)?,
        key_set: key
            .as_deref()
            .is_some_and(|p| std::path::Path::new(p).is_file()),
        api_key_file: key,
        auth: r.get(11)?,
        tags: serde_json::from_str(&tags).unwrap_or_default(),
        severity: serde_json::from_value(serde_json::Value::String(sev))
            .unwrap_or(Severity::Medium),
        max_bytes: r.get::<_, i64>(14)?.max(0) as u64,
        builtin: r.get::<_, i64>(15)? != 0,
        last_run: r.get::<_, Option<i64>>(16)?.map(from_ts),
        last_status: r.get(17)?,
        last_error: r.get(18)?,
        last_ok: r.get::<_, Option<i64>>(19)?.map(from_ts),
        next_run: r.get::<_, Option<i64>>(20)?.map(from_ts),
        last_counts: serde_json::from_str(&counts).unwrap_or_default(),
        etag: r.get(22)?,
        last_modified: r.get(23)?,
        cursor: r.get(24)?,
        indicators: r.get::<_, i64>(25)?.max(0) as u64,
    })
}

fn bad(m: impl Into<String>) -> IntelError {
    IntelError::Invalid(m.into())
}

/// Checks every rule a stored feed must satisfy.
fn validate(f: &Feed) -> Result<()> {
    let name_ok = !f.name.is_empty()
        && f.name.len() <= 64
        && f.name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !f.name.starts_with('-');
    if !name_ok {
        return Err(bad("a feed name is lowercase letters, digits and dashes"));
    }
    if !(f.url.starts_with("https://") || f.url.starts_with("http://"))
        || f.url.contains(char::is_whitespace)
    {
        return Err(bad("a feed URL starts with https:// or http://"));
    }
    if parser_format(&f.parser).is_none() {
        return Err(bad(format!("unknown parser {:?}", f.parser)));
    }
    if Reliability::parse(&f.reliability).is_none() {
        return Err(bad("reliability is A to F"));
    }
    if f.min_interval_secs < 60 {
        return Err(bad("the minimum interval is at least 60 seconds"));
    }
    if f.schedule_secs < f.min_interval_secs {
        return Err(bad(format!(
            "this feed may be fetched at most every {} seconds",
            f.min_interval_secs
        )));
    }
    let Some(auth) = Auth::parse(&f.auth) else {
        return Err(bad("auth is none, header:<Name>, bearer, basic or path"));
    };
    let placeholders = f.url.matches(KEY_PLACEHOLDER).count();
    if auth == Auth::Path {
        // The key goes in the path, not the host: the placeholder follows the first path slash.
        let after_scheme = f.url.split_once("://").map_or("", |(_, r)| r);
        let in_path = after_scheme
            .split_once('/')
            .is_some_and(|(_, path)| path.contains(KEY_PLACEHOLDER))
            && !after_scheme
                .split('/')
                .next()
                .unwrap_or("")
                .contains(KEY_PLACEHOLDER);
        if placeholders != 1 || !in_path {
            return Err(bad(
                "auth path needs the URL to carry {key} exactly once, in its path",
            ));
        }
    } else if placeholders > 0 {
        return Err(bad("{key} in a URL needs auth path"));
    }
    if let Some(p) = &f.api_key_file
        && !std::path::Path::new(p).is_absolute()
    {
        return Err(bad("the API key file is an absolute path"));
    }
    if !(1024..=1024 * MIB).contains(&f.max_bytes) {
        return Err(bad("max_bytes is between 1 KiB and 1 GiB"));
    }
    if f.title.trim().is_empty() {
        return Err(bad("a feed needs a title"));
    }
    Ok(())
}

impl IocStore {
    pub fn subscriptions(&self) -> Result<Vec<Feed>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {FEED_COLS} FROM intel_feeds ORDER BY builtin DESC, title COLLATE NOCASE"
        ))?;
        let rows = stmt.query_map([], row_to_feed)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn subscription(&self, name: &str) -> Result<Option<Feed>> {
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {FEED_COLS} FROM intel_feeds WHERE name = ?1"),
                params![name],
                row_to_feed,
            )
            .optional()?)
    }

    /// Adds an operator's feed; it starts disabled unless the spec enables it.
    pub fn create_subscription(&self, spec: &FeedSpec) -> Result<Feed> {
        let name = spec.name.clone().unwrap_or_default();
        if self.subscription(&name)?.is_some() {
            return Err(bad(format!("a feed named {name} exists")));
        }
        let parser = spec.parser.clone().unwrap_or_else(|| "list".into());
        let min = spec.min_interval_secs.unwrap_or(300);
        let f = Feed {
            title: spec.title.clone().unwrap_or_else(|| name.clone()),
            name,
            url: spec.url.clone().unwrap_or_default(),
            format: parser_format(&parser).unwrap_or("text").to_owned(),
            parser,
            schedule_secs: spec.schedule_secs.unwrap_or(min.max(3600)),
            min_interval_secs: min,
            enabled: spec.enabled.unwrap_or(false),
            reliability: spec
                .reliability
                .clone()
                .unwrap_or_else(|| "C".into())
                .to_ascii_uppercase(),
            licence: spec.licence.clone().unwrap_or_default(),
            api_key_file: spec.api_key_file.clone().filter(|p| !p.trim().is_empty()),
            key_set: false,
            auth: spec.auth.clone().unwrap_or_else(|| "none".into()),
            tags: spec.tags.clone().unwrap_or_default(),
            severity: spec.severity.unwrap_or(Severity::Medium),
            max_bytes: spec.max_bytes.unwrap_or(64 * MIB),
            builtin: false,
            last_run: None,
            last_status: None,
            last_error: None,
            last_ok: None,
            next_run: None,
            last_counts: Counts::default(),
            indicators: 0,
            etag: None,
            last_modified: None,
            cursor: None,
        };
        validate(&f)?;
        self.conn().execute(
            "INSERT INTO intel_feeds (name, title, url, format, parser, schedule_secs, min_interval_secs,
               enabled, reliability, licence, api_key_file, auth, tags, severity, max_bytes, builtin)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 0)",
            params![
                f.name,
                f.title,
                f.url,
                f.format,
                f.parser,
                f.schedule_secs,
                f.min_interval_secs,
                f.enabled,
                f.reliability,
                f.licence,
                f.api_key_file,
                f.auth,
                serde_json::to_string(&f.tags).unwrap_or_else(|_| "[]".into()),
                f.severity.as_str(),
                f.max_bytes as i64,
            ],
        )?;
        Ok(self.subscription(&f.name)?.expect("just stored"))
    }

    /// Changes a feed's settings. The name, parser and minimum interval of a shipped feed are
    /// fixed; enabling a feed makes it due at once.
    pub fn update_subscription(&self, name: &str, spec: &FeedSpec) -> Result<Option<Feed>> {
        let Some(mut f) = self.subscription(name)? else {
            return Ok(None);
        };
        if spec.name.as_deref().is_some_and(|n| n != name) {
            return Err(bad("a feed cannot be renamed"));
        }
        if f.builtin && (spec.parser.is_some() || spec.min_interval_secs.is_some()) {
            return Err(bad(
                "the parser and minimum interval of a shipped feed are fixed",
            ));
        }
        let was_enabled = f.enabled;
        if let Some(v) = &spec.title {
            f.title = v.clone();
        }
        if let Some(v) = &spec.url {
            f.url = v.trim().to_owned();
        }
        if let Some(v) = &spec.parser {
            f.parser = v.clone();
            f.format = parser_format(v).unwrap_or("text").to_owned();
        }
        if let Some(v) = spec.schedule_secs {
            f.schedule_secs = v;
        }
        if let Some(v) = spec.min_interval_secs {
            f.min_interval_secs = v;
        }
        if let Some(v) = spec.enabled {
            f.enabled = v;
        }
        if let Some(v) = &spec.reliability {
            f.reliability = v.to_ascii_uppercase();
        }
        if let Some(v) = &spec.licence {
            f.licence = v.clone();
        }
        if let Some(v) = &spec.api_key_file {
            f.api_key_file = Some(v.trim().to_owned()).filter(|p| !p.is_empty());
        }
        if let Some(v) = &spec.auth {
            f.auth = v.clone();
        }
        if let Some(v) = &spec.tags {
            f.tags = v.clone();
        }
        if let Some(v) = spec.severity {
            f.severity = v;
        }
        if let Some(v) = spec.max_bytes {
            f.max_bytes = v;
        }
        validate(&f)?;
        // A changed URL is a different document: its validators no longer apply.
        let url_changed = spec.url.is_some();
        self.conn().execute(
            "UPDATE intel_feeds SET title = ?2, url = ?3, format = ?4, parser = ?5, schedule_secs = ?6,
               min_interval_secs = ?7, enabled = ?8, reliability = ?9, licence = ?10, api_key_file = ?11,
               auth = ?12, tags = ?13, severity = ?14, max_bytes = ?15,
               next_run = CASE WHEN ?16 THEN NULL ELSE next_run END,
               etag = CASE WHEN ?17 THEN NULL ELSE etag END,
               last_modified = CASE WHEN ?17 THEN NULL ELSE last_modified END,
               cursor = CASE WHEN ?17 THEN NULL ELSE cursor END
             WHERE name = ?1",
            params![
                name,
                f.title,
                f.url,
                f.format,
                f.parser,
                f.schedule_secs,
                f.min_interval_secs,
                f.enabled,
                f.reliability,
                f.licence,
                f.api_key_file,
                f.auth,
                serde_json::to_string(&f.tags).unwrap_or_else(|_| "[]".into()),
                f.severity.as_str(),
                f.max_bytes as i64,
                f.enabled && !was_enabled,
                url_changed,
            ],
        )?;
        self.subscription(name)
    }

    pub fn delete_subscription(&self, name: &str) -> Result<bool> {
        match self.subscription(name)? {
            None => Ok(false),
            Some(f) if f.builtin => Err(bad("a shipped feed can be disabled, not deleted")),
            Some(_) => {
                let conn = self.conn();
                conn.execute("DELETE FROM intel_feeds WHERE name = ?1", params![name])?;
                conn.execute(
                    "DELETE FROM intel_misp_events WHERE feed = ?1",
                    params![name],
                )?;
                Ok(true)
            }
        }
    }

    /// Enabled feeds whose next run has come and whose minimum interval has passed.
    pub fn due_subscriptions(&self, now: OffsetDateTime) -> Result<Vec<Feed>> {
        Ok(self
            .subscriptions()?
            .into_iter()
            .filter(|f| f.enabled && f.next_run.is_none_or(|t| t <= now) && self.may_run(f, now))
            .collect())
    }

    /// Whether the feed's minimum interval has passed since its last run.
    pub fn may_run(&self, f: &Feed, now: OffsetDateTime) -> bool {
        f.last_run
            .is_none_or(|t| now - t >= time::Duration::seconds(f.min_interval_secs))
    }

    /// Records a run: its status, counts (kept from the last run that read something when this
    /// one did not), the validators for the next conditional request, and the next run
    /// (schedule plus `jitter_secs`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_run(
        &self,
        name: &str,
        now: OffsetDateTime,
        status: &str,
        error: Option<&str>,
        counts: &Counts,
        validators: Option<(Option<String>, Option<String>)>,
        cursor: Option<&str>,
        jitter_secs: i64,
    ) -> Result<()> {
        let ok = status != "error";
        let conn = self.conn();
        conn.execute(
            "UPDATE intel_feeds SET last_run = ?2, last_status = ?3, last_error = ?4,
               last_ok = CASE WHEN ?5 THEN ?2 ELSE last_ok END,
               last_counts = CASE WHEN ?3 = 'ok' THEN ?6 ELSE last_counts END,
               next_run = ?2 + schedule_secs + ?7,
               cursor = COALESCE(?8, cursor)
             WHERE name = ?1",
            params![
                name,
                ts(now),
                status,
                error,
                ok,
                serde_json::to_string(counts).unwrap_or_else(|_| "{}".into()),
                jitter_secs,
                cursor,
            ],
        )?;
        if let Some((etag, lm)) = validators {
            conn.execute(
                "UPDATE intel_feeds SET etag = ?2, last_modified = ?3 WHERE name = ?1",
                params![name, etag, lm],
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    #[test]
    fn shipped_feeds_are_present_disabled_and_never_openphish() {
        let s = IocStore::in_memory().unwrap();
        let all = s.subscriptions().unwrap();
        assert_eq!(all.len(), SHIPPED.len());
        assert!(all.iter().all(|f| !f.enabled && f.builtin));
        assert!(
            all.iter()
                .all(|f| !f.url.to_ascii_lowercase().contains("openphish"))
        );
        for f in &all {
            validate(f).unwrap_or_else(|e| panic!("{}: {e}", f.name));
            assert!(!f.licence.is_empty(), "{} has a licence note", f.name);
        }
        let drop = s.subscription("spamhaus-drop").unwrap().unwrap();
        assert_eq!(
            drop.min_interval_secs, 3600,
            "Spamhaus asks for at most hourly"
        );
        assert!(s.due_subscriptions(now()).unwrap().is_empty());
        let circl = s.subscription("circl-osint").unwrap().unwrap();
        assert!(circl.max_bytes >= 49_279_301, "largest CIRCL event");
        assert!(circl.max_bytes <= 64 * MIB);
        for name in [
            "urlhaus",
            "threatfox",
            "feodo",
            "sslbl",
            "cisa-kev",
            "tor-exits",
            "et-compromised",
            "blocklist-de",
            "circl-osint",
            "mitre-attack",
        ] {
            assert!(all.iter().any(|f| f.name == name), "{name}");
        }
    }

    #[test]
    fn create_update_delete_and_the_rules_they_keep() {
        let s = IocStore::in_memory().unwrap();
        let spec = FeedSpec {
            name: Some("my-feed".into()),
            url: Some("https://feeds.example/list.txt".into()),
            parser: Some("list".into()),
            reliability: Some("d".into()),
            ..Default::default()
        };
        let f = s.create_subscription(&spec).unwrap();
        assert_eq!(
            (f.reliability.as_str(), f.enabled, f.format.as_str()),
            ("D", false, "text")
        );
        assert!(s.create_subscription(&spec).is_err(), "duplicate");
        for bad in [
            FeedSpec {
                name: Some("Bad Name".into()),
                ..spec.clone()
            },
            FeedSpec {
                url: Some("ftp://x".into()),
                name: Some("a".into()),
                ..spec.clone()
            },
            FeedSpec {
                parser: Some("nope".into()),
                name: Some("b".into()),
                ..spec.clone()
            },
            FeedSpec {
                reliability: Some("G".into()),
                name: Some("c".into()),
                ..spec.clone()
            },
            FeedSpec {
                auth: Some("header:bad header".into()),
                name: Some("d".into()),
                ..spec.clone()
            },
            FeedSpec {
                api_key_file: Some("relative/key".into()),
                name: Some("e".into()),
                ..spec.clone()
            },
            FeedSpec {
                schedule_secs: Some(10),
                name: Some("g".into()),
                ..spec.clone()
            },
        ] {
            assert!(s.create_subscription(&bad).is_err(), "{bad:?}");
        }
        let on = FeedSpec {
            enabled: Some(true),
            ..Default::default()
        };
        assert!(!on.beyond_enabled());
        let f = s.update_subscription("my-feed", &on).unwrap().unwrap();
        assert!(f.enabled && f.next_run.is_none());
        assert_eq!(s.due_subscriptions(now()).unwrap().len(), 1);
        s.record_run(
            "my-feed",
            now(),
            "ok",
            None,
            &Counts {
                added: 3,
                ..Default::default()
            },
            Some((Some("\"e1\"".into()), None)),
            None,
            7,
        )
        .unwrap();
        let f = s.subscription("my-feed").unwrap().unwrap();
        assert_eq!(f.last_counts.added, 3);
        assert_eq!(f.etag.as_deref(), Some("\"e1\""));
        assert_eq!(f.next_run, Some(now() + time::Duration::seconds(3600 + 7)));
        assert!(s.due_subscriptions(now()).unwrap().is_empty());
        assert!(!s.may_run(&f, now() + time::Duration::seconds(10)));
        // A failed run keeps the last good counts.
        s.record_run(
            "my-feed",
            now(),
            "error",
            Some("boom"),
            &Counts::default(),
            None,
            None,
            0,
        )
        .unwrap();
        let f = s.subscription("my-feed").unwrap().unwrap();
        assert_eq!(
            (f.last_counts.added, f.last_error.as_deref()),
            (3, Some("boom"))
        );
        let url = FeedSpec {
            url: Some("https://feeds.example/other.txt".into()),
            ..Default::default()
        };
        assert!(url.beyond_enabled());
        assert_eq!(
            s.update_subscription("my-feed", &url)
                .unwrap()
                .unwrap()
                .etag,
            None
        );
        assert!(s.update_subscription("nope", &on).unwrap().is_none());
        let fixed = FeedSpec {
            parser: Some("list".into()),
            ..Default::default()
        };
        assert!(s.update_subscription("urlhaus", &fixed).is_err());
        let too_often = FeedSpec {
            schedule_secs: Some(600),
            ..Default::default()
        };
        assert!(s.update_subscription("spamhaus-drop", &too_often).is_err());
        assert!(s.delete_subscription("urlhaus").is_err());
        assert!(s.delete_subscription("my-feed").unwrap());
        assert!(!s.delete_subscription("my-feed").unwrap());
        assert_eq!(
            Auth::parse("header:Auth-Key"),
            Some(Auth::Header("Auth-Key".into()))
        );
    }

    #[test]
    fn path_auth_rules_substitution_and_encoding() {
        assert_eq!(Auth::parse("path"), Some(Auth::Path));
        assert_eq!(encode_path_segment("aB3-._~"), "aB3-._~");
        assert_eq!(encode_path_segment("a/b c?#%"), "a%2Fb%20c%3F%23%25");
        assert_eq!(
            substitute_key("https://h.example/v2/{key}/recent.csv", "k/1"),
            "https://h.example/v2/k%2F1/recent.csv"
        );
        assert_eq!(
            scrub_key("failed https://h/k%2F1/x and k/1", "k/1"),
            "failed https://h/[key]/x and [key]"
        );
        let s = IocStore::in_memory().unwrap();
        let mk = |url: &str, auth: &str| FeedSpec {
            name: Some("p".into()),
            url: Some(url.into()),
            auth: Some(auth.into()),
            ..Default::default()
        };
        assert!(
            s.create_subscription(&mk("https://h.example/{key}/x.csv", "none"))
                .is_err()
        );
        assert!(
            s.create_subscription(&mk("https://h.example/{key}/x.csv", "header:Auth-Key"))
                .is_err()
        );
        assert!(
            s.create_subscription(&mk("https://h.example/x.csv", "path"))
                .is_err()
        );
        assert!(
            s.create_subscription(&mk("https://{key}.example/x.csv", "path"))
                .is_err()
        );
        assert!(
            s.create_subscription(&mk("https://h.example/{key}/{key}", "path"))
                .is_err()
        );
        let f = s
            .create_subscription(&mk("https://h.example/{key}/x.csv", "path"))
            .unwrap();
        assert_eq!(f.url, "https://h.example/{key}/x.csv");
    }

    #[test]
    fn shipped_abusech_feeds_use_path_keys_and_retired_urls_migrate() {
        let s = IocStore::in_memory().unwrap();
        for n in ["urlhaus", "threatfox"] {
            let f = s.subscription(n).unwrap().unwrap();
            assert_eq!(f.auth, "path");
            assert!(f.url.contains("{key}") && f.url.contains("/v2/files/exports/"));
        }
        // An old database: retired URL and header auth, with the operator's settings.
        {
            let c = s.conn();
            c.execute(
                "UPDATE intel_feeds SET url = ?1, auth = 'header:Auth-Key', enabled = 1,
                   api_key_file = '/etc/k', schedule_secs = 7200, etag = 'e' WHERE name = 'urlhaus'",
                params!["https://urlhaus.abuse.ch/downloads/csv_recent/"],
            )
            .unwrap();
            c.execute(
                "UPDATE intel_feeds SET url = 'https://mirror.example/tf/' WHERE name = 'threatfox'",
                [],
            )
            .unwrap();
            seed(&c).unwrap();
        }
        let u = s.subscription("urlhaus").unwrap().unwrap();
        assert_eq!(u.auth, "path");
        assert!(
            u.url
                .starts_with("https://urlhaus-api.abuse.ch/v2/files/exports/{key}/")
        );
        assert!(
            u.enabled && u.api_key_file.as_deref() == Some("/etc/k") && u.schedule_secs == 7200
        );
        assert_eq!(u.etag, None);
        // A URL the operator chose is left alone.
        let t = s.subscription("threatfox").unwrap().unwrap();
        assert_eq!(t.url, "https://mirror.example/tf/");
    }
}
