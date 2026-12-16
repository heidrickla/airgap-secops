//! Small helpers the routes share: time ranges, secret comparison, ids.

use crate::web::{ApiError, ApiResult};
use secops_core::TimeRange;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

/// Compares two secrets in constant time. Hashing first makes the comparison
/// independent of the lengths as well as the contents.
pub fn same_secret(a: &str, b: &str) -> bool {
    let (ha, hb) = (Sha256::digest(a.as_bytes()), Sha256::digest(b.as_bytes()));
    ha.ct_eq(&hb).into()
}

/// Reads a time bound: `now`, `-24h`, `-7d@d`, RFC 3339, epoch seconds, or the
/// `YYYY-MM-DDTHH:MM` form the browser's date-time picker gives, taken as UTC.
pub fn parse_time(s: &str, now: OffsetDateTime) -> Option<OffsetDateTime> {
    let s = s.trim();
    if let Some(spec) = secops_query::parse_time_spec(s) {
        return Some(secops_query::resolve_time(spec, now));
    }
    let long = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]");
    let short = format_description!("[year]-[month]-[day]T[hour]:[minute]");
    PrimitiveDateTime::parse(s, long)
        .or_else(|_| PrimitiveDateTime::parse(s, short))
        .ok()
        .map(PrimitiveDateTime::assume_utc)
}

/// The range of a request; `from` defaults to the last 24 hours, `to` to now.
pub fn range(from: Option<&str>, to: Option<&str>, now: OffsetDateTime) -> ApiResult<TimeRange> {
    let pick = |v: Option<&str>, default: &str, name: &str| {
        let v = v.filter(|v| !v.trim().is_empty()).unwrap_or(default);
        parse_time(v, now).ok_or_else(|| ApiError::bad(format!("{name} {v:?} is not a time")))
    };
    let from = pick(from, "-24h", "from")?;
    let to = pick(to, "now", "to")?;
    if from >= to {
        return Err(ApiError::bad("from must be before to"));
    }
    Ok(TimeRange { from, to })
}

/// Ids that appear in URLs and file names: dashboards, rules, playbooks, connectors.
pub fn valid_slug(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !s.starts_with('.')
}

pub fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Quotes a value for a secops-query search term unless it is a bare word.
pub fn query_term(v: &str) -> String {
    if !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        v.to_owned()
    } else {
        format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn times_take_every_form_the_ui_sends() {
        let now = datetime!(2026-12-15 12:00 UTC);
        assert_eq!(parse_time("now", now), Some(now));
        assert_eq!(
            parse_time("-24h", now),
            Some(datetime!(2026-12-14 12:00 UTC))
        );
        assert_eq!(
            parse_time("2026-12-01T08:30", now),
            Some(datetime!(2026-12-01 08:30 UTC))
        );
        assert_eq!(
            parse_time("2026-12-01T08:30:00Z", now),
            Some(datetime!(2026-12-01 08:30 UTC))
        );
        assert_eq!(parse_time("yesterday-ish", now), None);
    }

    #[test]
    fn ranges_default_and_refuse_backwards() {
        let now = datetime!(2026-12-15 12:00 UTC);
        let r = range(None, None, now).unwrap();
        assert_eq!(r.to, now);
        assert_eq!(r.from, datetime!(2026-12-14 12:00 UTC));
        assert!(range(Some("now"), Some("-1h"), now).is_err());
        assert!(range(Some("bogus"), None, now).is_err());
    }

    #[test]
    fn secrets_compare_by_content() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abc", "abd"));
        assert!(!same_secret("abc", "abcd"));
    }

    #[test]
    fn slugs_and_terms() {
        assert!(valid_slug("ssh-brute-force"));
        assert!(!valid_slug("../etc"));
        assert!(!valid_slug(""));
        assert_eq!(query_term("10.0.0.1"), "10.0.0.1");
        assert_eq!(query_term("a b\"c"), "\"a b\\\"c\"");
    }
}
