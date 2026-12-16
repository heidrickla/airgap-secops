//! IOC types, values and their normal forms.

use crate::error::{IntelError, Result};
use ipnet::IpNet;
use secops_core::Severity;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::LazyLock;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IocType {
    Ip,
    Cidr,
    Domain,
    Url,
    Hash,
    Email,
    /// A TLS or SSH client or server fingerprint: JA3, JA3S, JA4, JA4S, HASSH.
    Fingerprint,
}

impl IocType {
    pub fn as_str(&self) -> &'static str {
        match self {
            IocType::Ip => "ip",
            IocType::Cidr => "cidr",
            IocType::Domain => "domain",
            IocType::Url => "url",
            IocType::Hash => "hash",
            IocType::Email => "email",
            IocType::Fingerprint => "fingerprint",
        }
    }

    pub fn parse(s: &str) -> Option<IocType> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "ip" => IocType::Ip,
            "cidr" => IocType::Cidr,
            "domain" => IocType::Domain,
            "url" => IocType::Url,
            "hash" => IocType::Hash,
            "email" => IocType::Email,
            "fingerprint" => IocType::Fingerprint,
            _ => return None,
        })
    }
}

/// A stored indicator, in the shape of the API's `Ioc`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ioc {
    pub id: i64,
    #[serde(rename = "type")]
    pub ioc_type: IocType,
    pub value: String,
    pub source: String,
    /// 0 to 100.
    pub confidence: u8,
    pub severity: Severity,
    pub tags: Vec<String>,
    pub description: String,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    pub hits: u64,
}

/// An indicator to add or update.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewIoc {
    #[serde(rename = "type")]
    pub ioc_type: IocType,
    pub value: String,
    pub source: String,
    pub confidence: u8,
    pub severity: Severity,
    pub tags: Vec<String>,
    pub description: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
    /// When the feed first saw it; defaults to the import time.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub first_seen: Option<OffsetDateTime>,
}

impl NewIoc {
    pub fn new(ioc_type: IocType, value: &str, source: &str) -> Self {
        NewIoc {
            ioc_type,
            value: value.to_owned(),
            source: source.to_owned(),
            confidence: 50,
            severity: Severity::Medium,
            tags: Vec::new(),
            description: String::new(),
            expires: None,
            first_seen: None,
        }
    }
}

static DOMAIN: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")
        .expect("domain pattern")
});

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_hash(s: &str) -> bool {
    is_hex(s) && matches!(s.len(), 32 | 40 | 64 | 128)
}

/// JA3, JA3S and HASSH are MD5 hex; JA4 and JA4S are `_`-joined parts such as
/// `t13d1516h2_8daaf6152771_e5627efa2ab1`.
fn valid_fingerprint(s: &str) -> bool {
    (8..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

static JA4: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^[tqd][0-9a-z]{2,10}_[0-9a-f]{4,12}_[0-9a-f]{12}$").expect("ja4 pattern")
});

fn valid_email(s: &str) -> bool {
    match s.split_once('@') {
        Some((l, d)) => !l.is_empty() && !l.contains(char::is_whitespace) && DOMAIN.is_match(d),
        None => false,
    }
}

/// Undoes the defanging threat reports use: `hxxp`, `[.]`, `(.)`, `[@]`, `[at]`.
pub fn refang(s: &str) -> String {
    let mut out = s.trim().to_owned();
    for (from, to) in [
        ("[.]", "."),
        ("(.)", "."),
        ("[@]", "@"),
        ("[at]", "@"),
        ("[:]", ":"),
    ] {
        out = out.replace(from, to);
    }
    let lower = out.to_ascii_lowercase();
    if lower.starts_with("hxxp") {
        out.replace_range(..4, "http");
    }
    out
}

/// Returns the normal form of a value for its type, or says why it is not one.
pub fn normalize(t: IocType, value: &str) -> Result<String> {
    let v = value.trim();
    let bad = || IntelError::Invalid(format!("`{v}` is not a valid {}", t.as_str()));
    match t {
        IocType::Ip => v
            .parse::<IpAddr>()
            .map(|ip| ip.to_string())
            .map_err(|_| bad()),
        IocType::Cidr => v
            .parse::<IpNet>()
            .map(|n| n.trunc().to_string())
            .map_err(|_| bad()),
        IocType::Domain => {
            let d = v.trim_end_matches('.').to_ascii_lowercase();
            let d = d.strip_prefix("*.").unwrap_or(&d).to_owned();
            // A last label of digits only is a mistyped address, not a top-level domain.
            let tld_ok = d
                .rsplit('.')
                .next()
                .is_some_and(|l| !l.bytes().all(|b| b.is_ascii_digit()));
            if DOMAIN.is_match(&d) && d.len() <= 253 && tld_ok {
                Ok(d)
            } else {
                Err(bad())
            }
        }
        IocType::Url => {
            let (scheme, rest) = v.split_once("://").ok_or_else(bad)?;
            if scheme.is_empty() || rest.is_empty() || v.contains(char::is_whitespace) {
                return Err(bad());
            }
            // Scheme and host are case-insensitive; the path is not.
            let (host, path) = match rest.find('/') {
                Some(i) => rest.split_at(i),
                None => (rest, ""),
            };
            Ok(format!(
                "{}://{}{}",
                scheme.to_ascii_lowercase(),
                host.to_ascii_lowercase(),
                path
            ))
        }
        IocType::Hash => {
            if valid_hash(v) {
                Ok(v.to_ascii_lowercase())
            } else {
                Err(bad())
            }
        }
        IocType::Email => {
            if valid_email(&v.to_ascii_lowercase()) {
                Ok(v.to_ascii_lowercase())
            } else {
                Err(bad())
            }
        }
        IocType::Fingerprint => {
            let f = v.to_ascii_lowercase();
            if valid_fingerprint(&f) {
                Ok(f)
            } else {
                Err(bad())
            }
        }
    }
}

/// Guesses the type of a bare value from a plain list. Returns the type and normal form.
pub fn detect(raw: &str) -> Option<(IocType, String)> {
    let v = refang(raw);
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let t = if v.contains("://") {
        IocType::Url
    } else if v.parse::<IpAddr>().is_ok() {
        IocType::Ip
    } else if v.contains('/') && v.parse::<IpNet>().is_ok() {
        IocType::Cidr
    } else if v.contains('@') {
        IocType::Email
    } else if valid_hash(v) {
        IocType::Hash
    } else if JA4.is_match(&v.to_ascii_lowercase()) {
        IocType::Fingerprint
    } else {
        IocType::Domain
    };
    normalize(t, v).ok().map(|n| (t, n))
}

/// The host part of a URL, lowercase, without port or credentials.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(stripped) = host.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        host.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_each_type() {
        assert_eq!(normalize(IocType::Ip, " 10.0.0.1 ").unwrap(), "10.0.0.1");
        assert_eq!(
            normalize(IocType::Ip, "2001:DB8::1").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            normalize(IocType::Cidr, "10.1.2.3/8").unwrap(),
            "10.0.0.0/8"
        );
        assert_eq!(
            normalize(IocType::Domain, "Evil.Example.").unwrap(),
            "evil.example"
        );
        assert_eq!(
            normalize(IocType::Domain, "*.evil.example").unwrap(),
            "evil.example"
        );
        assert_eq!(
            normalize(IocType::Url, "HTTP://Evil.Example/Path?A=1").unwrap(),
            "http://evil.example/Path?A=1"
        );
        let md5 = "D41D8CD98F00B204E9800998ECF8427E";
        assert_eq!(
            normalize(IocType::Hash, md5).unwrap(),
            md5.to_ascii_lowercase()
        );
        assert_eq!(
            normalize(IocType::Email, "Bad@Evil.Example").unwrap(),
            "bad@evil.example"
        );
    }

    #[test]
    fn rejects_values_of_the_wrong_shape() {
        assert!(normalize(IocType::Ip, "999.1.1.1").is_err());
        assert!(normalize(IocType::Cidr, "10.0.0.0/40").is_err());
        assert!(normalize(IocType::Domain, "nodots").is_err());
        assert!(normalize(IocType::Domain, "999.1.1.1").is_err());
        assert!(normalize(IocType::Domain, "bad domain.com").is_err());
        assert!(normalize(IocType::Url, "evil.example/x").is_err());
        assert!(normalize(IocType::Hash, "abc123").is_err());
        assert!(normalize(IocType::Email, "no-at-sign").is_err());
        assert!(normalize(IocType::Fingerprint, "short").is_err());
        assert!(normalize(IocType::Fingerprint, "t13d_bad-chars_x").is_err());
    }

    #[test]
    fn detects_types_and_refangs() {
        assert_eq!(detect("1.2.3.4").unwrap().0, IocType::Ip);
        assert_eq!(detect("1.2.3.0/24").unwrap().0, IocType::Cidr);
        assert_eq!(
            detect("evil[.]example").unwrap(),
            (IocType::Domain, "evil.example".into())
        );
        assert_eq!(
            detect("hxxps://evil[.]example/a").unwrap(),
            (IocType::Url, "https://evil.example/a".into())
        );
        assert_eq!(detect("a@b.example").unwrap().0, IocType::Email);
        assert_eq!(detect(&"a".repeat(64)).unwrap().0, IocType::Hash);
        assert_eq!(
            detect("T13D1516H2_8daaf6152771_e5627efa2ab1").unwrap(),
            (
                IocType::Fingerprint,
                "t13d1516h2_8daaf6152771_e5627efa2ab1".into()
            )
        );
        assert_eq!(detect("not valid"), None);
        assert_eq!(detect(""), None);
    }

    #[test]
    fn url_host_strips_port_and_credentials() {
        assert_eq!(
            url_host("http://User:pw@Evil.Example:8080/x?y").as_deref(),
            Some("evil.example")
        );
        assert_eq!(url_host("http://[::1]:80/").as_deref(), Some("::1"));
        assert_eq!(url_host("nourl"), None);
    }
}
