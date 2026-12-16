//! The optional refresh helper: downloads DB-IP's free Lite databases. It is
//! off unless the operator switches it on, runs only when an admin asks, and
//! goes through the intel proxy when one is configured. The usual refresh is
//! an offline download dropped into the inbox (docs/GEO.md).

use crate::GeoError;
use std::io::Read;
use std::time::Duration;
use time::Date;

/// DB-IP's free downloads, `<base>/dbip-<kind>-lite-YYYY-MM.mmdb.gz`.
pub const DBIP_BASE: &str = "https://download.db-ip.com/free";
/// Largest compressed download accepted.
const MAX_DOWNLOAD: u64 = 256 * 1024 * 1024;

/// The file names to try: this month's, then last month's, since a month's
/// file appears some days into the month.
pub fn dbip_names(kind: &str, today: Date) -> [String; 2] {
    let prev = today
        .replace_day(1)
        .ok()
        .and_then(|d| d.previous_day())
        .unwrap_or(today);
    let name = |d: Date| {
        format!(
            "dbip-{kind}-lite-{}-{:02}.mmdb.gz",
            d.year(),
            u8::from(d.month())
        )
    };
    [name(today), name(prev)]
}

pub struct FetchOptions {
    pub base: String,
    pub proxy: Option<String>,
    pub timeout: Duration,
}

/// Downloads one DB-IP Lite database (`city` or `asn`); returns the file name and its bytes.
pub fn fetch_dbip(
    kind: &str,
    today: Date,
    opts: &FetchOptions,
) -> Result<(String, Vec<u8>), GeoError> {
    let mut b = reqwest::blocking::Client::builder()
        .timeout(opts.timeout)
        .connect_timeout(Duration::from_secs(20))
        .user_agent(concat!("airgap-secops/", env!("CARGO_PKG_VERSION")));
    b = match &opts.proxy {
        Some(p) => b.proxy(
            reqwest::Proxy::all(p)
                .map_err(|_| GeoError::Invalid("the proxy is not a proxy URL".into()))?,
        ),
        None => b.no_proxy(),
    };
    let client = b
        .build()
        .map_err(|e| GeoError::Fetch(format!("the HTTP client could not start: {e}")))?;
    let mut last = String::new();
    for name in dbip_names(kind, today) {
        let url = format!("{}/{name}", opts.base.trim_end_matches('/'));
        let resp = client
            .get(&url)
            .send()
            .map_err(|e| GeoError::Fetch(format!("{url}: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            last = format!("{url} is not published");
            continue;
        }
        if !resp.status().is_success() {
            return Err(GeoError::Fetch(format!("{url} answered {}", resp.status())));
        }
        let mut body = Vec::new();
        resp.take(MAX_DOWNLOAD + 1)
            .read_to_end(&mut body)
            .map_err(|e| GeoError::Fetch(format!("reading {url}: {e}")))?;
        if body.len() as u64 > MAX_DOWNLOAD {
            return Err(GeoError::Fetch(format!("{url} is larger than 256 MiB")));
        }
        return Ok((name, body));
    }
    Err(GeoError::Fetch(last))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Month;

    #[test]
    fn names_fall_back_to_last_month_across_a_year() {
        let d = Date::from_calendar_date(2027, Month::January, 3).unwrap();
        assert_eq!(
            dbip_names("city", d),
            [
                "dbip-city-lite-2027-01.mmdb.gz".to_string(),
                "dbip-city-lite-2026-12.mmdb.gz".to_string()
            ]
        );
    }
}
