//! Fetching a feed: one conditional HTTP request (ETag, Last-Modified) with a size cap, or a
//! MISP feed's manifest and changed events, or a TAXII collection's new objects, then the
//! feed's parser. Blocking: the server runs it on a blocking thread.
//!
//! Nothing here decides whether a feed may run; the server checks its master switch and the
//! feed's enabled flag and minimum interval first.

use crate::error::{IntelError, Result};
use crate::import::{ImportReport, import_csv, import_stix_objects, stix_objects};
use crate::model::IocType;
use crate::parsers::{Defaults, parse, store_parsed};
use crate::store::IocStore;
use crate::subscriptions::{Auth, Counts, Feed, scrub_key, substitute_key};
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::header::{
    ACCEPT, CONTENT_LENGTH, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED,
};
use rusqlite::params;
use serde::Serialize;
use std::collections::HashMap;
use std::io::Read;
use std::sync::PoisonError;
use std::time::Duration as StdDuration;
use time::{Duration, OffsetDateTime};

/// How the server reaches the outside: an optional proxy and a timeout.
#[derive(Debug, Clone)]
pub struct FetchOptions {
    /// `http://host:port` (or https, socks5 when built in); none goes direct and ignores the
    /// environment's proxy variables.
    pub proxy: Option<String>,
    pub timeout: StdDuration,
    /// MISP events fetched per run at most; the rest come on later runs.
    pub max_misp_events: usize,
    /// TAXII pages fetched per run at most.
    pub max_taxii_pages: usize,
}

impl Default for FetchOptions {
    fn default() -> Self {
        FetchOptions {
            proxy: None,
            timeout: StdDuration::from_secs(120),
            max_misp_events: 200,
            max_taxii_pages: 20,
        }
    }
}

/// The result of one run, as `POST /api/intel/subscriptions/{name}/run` returns it.
#[derive(Debug, Clone, Serialize)]
pub struct RunOutcome {
    pub feed: String,
    /// `ok`, `not_modified` or `error`.
    pub status: String,
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub objects: usize,
    pub vulns: usize,
    pub error: Option<String>,
    /// The indicators that are new, for a retrohunt; not serialized.
    #[serde(skip)]
    pub report: ImportReport,
}

const TAXII_ACCEPT: &str = "application/taxii+json;version=2.1";

struct Request<'a> {
    client: Client,
    auth: Auth,
    key: Option<String>,
    feed: &'a Feed,
}

impl Request<'_> {
    fn get(&self, url: &str) -> RequestBuilder {
        // Only a path-keyed feed's URL carries the key, and only from here on.
        let url = match (&self.auth, &self.key) {
            (Auth::Path, Some(k)) => substitute_key(url, k),
            _ => url.to_owned(),
        };
        let r = self.client.get(url);
        match (&self.auth, &self.key) {
            (Auth::Header(name), Some(k)) => r.header(name.as_str(), k.as_str()),
            (Auth::Bearer, Some(k)) => r.bearer_auth(k),
            (Auth::Basic, Some(k)) => {
                let (u, p) = k.split_once(':').unwrap_or((k.as_str(), ""));
                r.basic_auth(u, Some(p))
            }
            _ => r,
        }
    }

    /// Sends and reads the body up to the feed's size cap. A 304 gives `None`.
    fn fetch(&self, rb: RequestBuilder) -> Result<Option<(Response, Vec<u8>)>> {
        let resp = rb.send().map_err(|e| fault(&e))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(IntelError::Invalid(format!("the server answered {status}")));
        }
        let max = self.feed.max_bytes;
        let declared = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if let Some(size) = declared.filter(|&n| n > max) {
            return Err(IntelError::Invalid(format!(
                "the download declares {size} bytes, above the cap of {max} bytes"
            )));
        }
        let mut body = Vec::new();
        let mut resp = resp;
        (&mut resp)
            .take(max + 1)
            .read_to_end(&mut body)
            .map_err(|e| {
                // reqwest's own text can name the full URL, which may hold the key.
                IntelError::Invalid(format!("reading the body failed ({})", e.kind()))
            })?;
        if body.len() as u64 > max {
            return Err(too_big(max));
        }
        Ok(Some((resp, body)))
    }
}

fn too_big(max: u64) -> IntelError {
    IntelError::Invalid(format!(
        "the download is larger than the cap of {max} bytes"
    ))
}

/// A transport fault without the request's headers (which may hold the feed's key).
fn fault(e: &reqwest::Error) -> IntelError {
    let kind = if e.is_timeout() {
        "timed out"
    } else if e.is_connect() {
        "could not connect"
    } else if e.is_redirect() {
        "too many redirects"
    } else {
        "request failed"
    };
    let host = e
        .url()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    IntelError::Invalid(format!("{kind} ({host})"))
}

fn header(resp: &Response, name: reqwest::header::HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Reads the key file of a feed that needs one; the contents never reach a log or message.
fn read_key(feed: &Feed, auth: &Auth) -> Result<Option<String>> {
    if *auth == Auth::None {
        return Ok(None);
    }
    let Some(path) = feed.api_key_file.as_deref() else {
        return Err(IntelError::Invalid(format!(
            "feed {} needs an API key file",
            feed.name
        )));
    };
    let key = std::fs::read_to_string(path).map_err(|_| {
        IntelError::Invalid(format!(
            "the key file of feed {} is not readable",
            feed.name
        ))
    })?;
    let key = key.trim().to_owned();
    if key.is_empty() || key.contains(['\r', '\n']) {
        return Err(IntelError::Invalid(format!(
            "the key file of feed {} is empty or has more than one line",
            feed.name
        )));
    }
    Ok(Some(key))
}

fn client(opts: &FetchOptions) -> Result<Client> {
    let mut b = secops_tls::blocking_client()
        .timeout(opts.timeout)
        .connect_timeout(StdDuration::from_secs(20))
        .user_agent(concat!("airgap-secops/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::limited(5));
    b = match &opts.proxy {
        Some(p) => b.proxy(
            reqwest::Proxy::all(p)
                .map_err(|_| IntelError::Invalid("intel.proxy is not a proxy URL".into()))?,
        ),
        None => b.no_proxy(),
    };
    b.build()
        .map_err(|e| IntelError::Invalid(format!("the HTTP client could not start: {e}")))
}

/// How long a feed's value stays valid after a run lists it, by type: addresses churn, hashes
/// do not.
fn ttl_factor(t: IocType) -> i32 {
    match t {
        IocType::Ip | IocType::Cidr => 1,
        IocType::Domain | IocType::Url | IocType::Email => 2,
        IocType::Hash | IocType::Fingerprint => 12,
    }
}

impl IocStore {
    /// Runs one feed now and records the outcome on it (status, counts, validators, next run
    /// with jitter). The caller has checked that it may run.
    pub fn run_feed(
        &self,
        name: &str,
        opts: &FetchOptions,
        now: OffsetDateTime,
    ) -> Result<RunOutcome> {
        let Some(feed) = self.subscription(name)? else {
            return Err(IntelError::Invalid(format!("no feed named {name}")));
        };
        {
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            if !running.insert(feed.name.clone()) {
                return Err(IntelError::Invalid(format!(
                    "feed {name} is already running"
                )));
            }
        }
        let result = self.run_inner(&feed, opts, now);
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&feed.name);
        let cap = (feed.schedule_secs / 10).clamp(0, 900);
        let jitter = if cap > 0 {
            rand::random_range(0..=cap)
        } else {
            0
        };
        let (status, report, validators, cursor, error) = match result {
            Ok(Run::NotModified) => ("not_modified", ImportReport::default(), None, None, None),
            Ok(Run::Done {
                report,
                validators,
                cursor,
            }) => ("ok", report, validators, cursor, None),
            Err(e) => (
                "error",
                ImportReport::default(),
                None,
                None,
                Some(e.to_string()),
            ),
        };
        let counts = Counts {
            added: report.added,
            updated: report.updated,
            skipped: report.skipped,
            objects: report.objects,
            vulns: report.vulns,
        };
        if let Some(e) = &error {
            tracing::warn!(feed = %feed.name, error = %e, "intel feed run failed");
        }
        self.record_run(
            &feed.name,
            now,
            status,
            error.as_deref(),
            &counts,
            validators,
            cursor.as_deref(),
            jitter,
        )?;
        Ok(RunOutcome {
            feed: feed.name,
            status: status.to_owned(),
            added: counts.added,
            updated: counts.updated,
            skipped: counts.skipped,
            objects: counts.objects,
            vulns: counts.vulns,
            error,
            report,
        })
    }

    fn run_inner(&self, feed: &Feed, opts: &FetchOptions, now: OffsetDateTime) -> Result<Run> {
        let auth = Auth::parse(&feed.auth)
            .ok_or_else(|| IntelError::Invalid("the feed's auth setting is not valid".into()))?;
        let key = read_key(feed, &auth)?;
        let req = Request {
            client: client(opts)?,
            auth,
            key,
            feed,
        };
        let run = match feed.parser.as_str() {
            "misp-feed" => self.run_misp(&req, opts, now),
            "taxii" => self.run_taxii(&req, opts, now),
            _ => self.run_document(&req, now),
        };
        // Whatever an error says, a path key never leaves here.
        run.map_err(|e| match (&req.auth, &req.key) {
            (Auth::Path, Some(k)) => IntelError::Invalid(scrub_key(&e.to_string(), k)),
            _ => e,
        })
    }

    fn run_document(&self, req: &Request<'_>, now: OffsetDateTime) -> Result<Run> {
        let feed = req.feed;
        let mut rb = req.get(&feed.url);
        if let Some(e) = &feed.etag {
            rb = rb.header(IF_NONE_MATCH, e.as_str());
        }
        if let Some(lm) = &feed.last_modified {
            rb = rb.header(IF_MODIFIED_SINCE, lm.as_str());
        }
        let Some((resp, body)) = req.fetch(rb)? else {
            return Ok(Run::NotModified);
        };
        let validators = Some((header(&resp, ETAG), header(&resp, LAST_MODIFIED)));
        let text = String::from_utf8_lossy(&body);
        let source = feed.name.as_str();
        let report = match feed.parser.as_str() {
            "stix" => {
                let doc: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| IntelError::Invalid(format!("not JSON: {e}")))?;
                let objects = stix_objects(&doc)?;
                self.in_chunks(|chunk| import_stix_objects(self, chunk, &objects, source, now))?
            }
            "csv" => import_csv(self, &text, source, now)?,
            "cisa-kev" => self.import_kev(&text, now)?,
            "arch-tracker" => self.import_arch_tracker(&text, now)?,
            "debian-tracker" => self.import_debian_tracker(&text, now)?,
            parser => {
                let out = parse(parser, &text, source)?;
                let ttl = Duration::seconds((feed.schedule_secs * 3).max(14 * 86_400));
                let d = Defaults {
                    tags: &feed.tags,
                    severity: Some(feed.severity),
                    ttl,
                    ttl_factor,
                };
                store_parsed(self, out, &d, source, now)?
            }
        };
        Ok(Run::Done {
            report,
            validators,
            cursor: None,
        })
    }

    /// A MISP feed: the manifest says which events changed since we last read them.
    fn run_misp(&self, req: &Request<'_>, opts: &FetchOptions, now: OffsetDateTime) -> Result<Run> {
        let feed = req.feed;
        let base = feed.url.trim_end_matches('/');
        let mut rb = req.get(&format!("{base}/manifest.json"));
        if let Some(e) = &feed.etag {
            rb = rb.header(IF_NONE_MATCH, e.as_str());
        }
        if let Some(lm) = &feed.last_modified {
            rb = rb.header(IF_MODIFIED_SINCE, lm.as_str());
        }
        let Some((resp, body)) = req.fetch(rb)? else {
            return Ok(Run::NotModified);
        };
        let manifest: HashMap<String, serde_json::Value> = serde_json::from_slice(&body)
            .map_err(|e| IntelError::Invalid(format!("not a MISP manifest: {e}")))?;
        let seen: HashMap<String, i64> = {
            let conn = self.conn();
            let mut stmt =
                conn.prepare("SELECT uuid, timestamp FROM intel_misp_events WHERE feed = ?1")?;
            let rows = stmt.query_map(params![feed.name], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut changed: Vec<(i64, String)> = manifest
            .iter()
            .filter(|(uuid, _)| uuid::Uuid::parse_str(uuid).is_ok())
            .map(|(uuid, m)| {
                let t = match &m["timestamp"] {
                    serde_json::Value::String(s) => s.parse().unwrap_or(0),
                    v => v.as_i64().unwrap_or(0),
                };
                (t, uuid.clone())
            })
            .filter(|(t, uuid)| seen.get(uuid).is_none_or(|old| t > old))
            .collect();
        changed.sort();
        let complete = changed.len() <= opts.max_misp_events;
        changed.truncate(opts.max_misp_events);
        let mut report = ImportReport::default();
        for (t, uuid) in changed {
            let Some((_, body)) = req.fetch(req.get(&format!("{base}/{uuid}.json")))? else {
                continue;
            };
            let doc: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(d) => d,
                Err(_) => {
                    report.skipped += 1;
                    continue;
                }
            };
            report.merge(crate::misp::import_misp_event(self, &doc, &feed.name, now)?);
            self.conn().execute(
                "INSERT INTO intel_misp_events (feed, uuid, timestamp) VALUES (?1, ?2, ?3)
                 ON CONFLICT(feed, uuid) DO UPDATE SET timestamp = excluded.timestamp",
                params![feed.name, uuid, t],
            )?;
        }
        // Keep the manifest's validators only once every changed event has been read.
        let validators = if complete {
            Some((header(&resp, ETAG), header(&resp, LAST_MODIFIED)))
        } else {
            Some((None, None))
        };
        Ok(Run::Done {
            report,
            validators,
            cursor: None,
        })
    }

    /// A TAXII 2.1 collection: objects added after the cursor, page by page.
    fn run_taxii(
        &self,
        req: &Request<'_>,
        opts: &FetchOptions,
        now: OffsetDateTime,
    ) -> Result<Run> {
        let feed = req.feed;
        let mut report = ImportReport::default();
        let mut cursor = feed.cursor.clone();
        let mut next: Option<String> = None;
        for _ in 0..opts.max_taxii_pages.max(1) {
            let mut rb = req.get(&feed.url).header(ACCEPT, TAXII_ACCEPT);
            let mut q: Vec<(&str, String)> = Vec::new();
            if let Some(c) = &feed.cursor {
                q.push(("added_after", c.clone()));
            }
            if let Some(n) = &next {
                q.push(("next", n.clone()));
            }
            if !q.is_empty() {
                rb = rb.query(&q);
            }
            let Some((resp, body)) = req.fetch(rb)? else {
                break;
            };
            let env: serde_json::Value = serde_json::from_slice(&body)
                .map_err(|e| IntelError::Invalid(format!("not a TAXII envelope: {e}")))?;
            let objects: Vec<&serde_json::Value> =
                env["objects"].as_array().into_iter().flatten().collect();
            if !objects.is_empty() {
                report.merge(self.in_chunks(|chunk| {
                    import_stix_objects(self, chunk, &objects, &feed.name, now)
                })?);
            }
            if let Some(last) = header(
                &resp,
                "x-taxii-date-added-last".parse().expect("header name"),
            ) {
                cursor = Some(last);
            }
            next = env["next"].as_str().map(str::to_owned);
            if env["more"].as_bool() != Some(true) || next.is_none() {
                break;
            }
        }
        Ok(Run::Done {
            report,
            validators: None,
            cursor,
        })
    }
}

enum Run {
    NotModified,
    Done {
        report: ImportReport,
        validators: Option<(Option<String>, Option<String>)>,
        cursor: Option<String>,
    },
}

#[cfg(test)]
pub(crate) mod testserver {
    //! A one-thread HTTP/1.1 server on 127.0.0.1 for tests: each request is answered by a
    //! closure from the request line and headers. No test reaches the internet.

    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    pub struct Req {
        pub path: String,
        pub headers: Vec<(String, String)>,
    }

    impl Req {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    pub struct Resp {
        pub status: u16,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
    }

    impl Resp {
        pub fn ok(body: impl Into<Vec<u8>>) -> Resp {
            Resp {
                status: 200,
                headers: Vec::new(),
                body: body.into(),
            }
        }

        pub fn with(mut self, k: &str, v: &str) -> Resp {
            self.headers.push((k.into(), v.into()));
            self
        }

        pub fn status(status: u16) -> Resp {
            Resp {
                status,
                headers: Vec::new(),
                body: Vec::new(),
            }
        }
    }

    pub struct Server {
        pub base: String,
        pub log: Arc<Mutex<Vec<String>>>,
    }

    pub fn serve(handler: impl Fn(&Req) -> Resp + Send + 'static) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let path = line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let mut headers = Vec::new();
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                            break;
                        }
                        if let Some((k, v)) = h.trim_end().split_once(':') {
                            headers.push((k.trim().to_owned(), v.trim().to_owned()));
                        }
                    }
                    log2.lock().expect("log").push(path.clone());
                    let r = handler(&Req { path, headers });
                    let mut head = format!(
                        "HTTP/1.1 {} X\r\ncontent-length: {}\r\n",
                        r.status,
                        r.body.len()
                    );
                    for (k, v) in &r.headers {
                        head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    head.push_str("\r\n");
                    if stream.write_all(head.as_bytes()).is_err()
                        || stream.write_all(&r.body).is_err()
                    {
                        break;
                    }
                }
            }
        });
        Server { base, log }
    }
}

#[cfg(test)]
mod tests {
    use super::testserver::{Resp, serve};
    use super::*;
    use crate::subscriptions::FeedSpec;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn add(store: &IocStore, name: &str, url: &str, parser: &str) {
        store
            .create_subscription(&FeedSpec {
                name: Some(name.into()),
                url: Some(url.into()),
                parser: Some(parser.into()),
                enabled: Some(true),
                tags: Some(vec!["test-tag".into()]),
                ..Default::default()
            })
            .unwrap();
    }

    #[test]
    fn conditional_requests_size_cap_and_auth_header() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, "s3cret-key\n").unwrap();
        let srv = serve(|r| match r.path.as_str() {
            "/list.txt" if r.header("if-none-match") == Some("\"v1\"") => Resp::status(304),
            "/list.txt" => {
                Resp::ok("# test\n198.51.100.1\nbad.example\n???\n").with("etag", "\"v1\"")
            }
            "/big" => Resp::ok(vec![b'1'; 4096]),
            "/keyed" if r.header("auth-key") == Some("s3cret-key") => Resp::ok("203.0.113.77\n"),
            "/keyed" => Resp::status(401),
            _ => Resp::status(404),
        });
        let s = IocStore::in_memory().unwrap();
        let opts = FetchOptions::default();
        add(&s, "plain", &format!("{}/list.txt", srv.base), "list");
        let r = s.run_feed("plain", &opts, now()).unwrap();
        assert_eq!(
            (r.status.as_str(), r.added, r.skipped),
            ("ok", 2, 1),
            "{r:?}"
        );
        let ip = s.find(IocType::Ip, "198.51.100.1").unwrap().unwrap();
        assert!(ip.tags.contains(&"test-tag".to_owned()));
        assert!(ip.expires.is_some(), "feed values expire unless re-listed");
        let f = s.subscription("plain").unwrap().unwrap();
        assert_eq!(f.etag.as_deref(), Some("\"v1\""));
        assert_eq!(f.last_counts.added, 2);
        assert!(f.next_run.unwrap() >= now() + Duration::seconds(3600));
        let r = s.run_feed("plain", &opts, now()).unwrap();
        assert_eq!(r.status, "not_modified");
        assert_eq!(
            s.subscription("plain").unwrap().unwrap().last_counts.added,
            2
        );

        add(&s, "big", &format!("{}/big", srv.base), "list");
        s.update_subscription(
            "big",
            &FeedSpec {
                max_bytes: Some(1024),
                ..Default::default()
            },
        )
        .unwrap();
        let r = s.run_feed("big", &opts, now()).unwrap();
        assert_eq!(r.status, "error");
        let msg = r.error.unwrap();
        assert!(msg.contains("4096 bytes") && msg.contains("cap of 1024 bytes"));

        add(&s, "keyed", &format!("{}/keyed", srv.base), "list");
        let r = s.run_feed("keyed", &opts, now()).unwrap();
        assert!(r.error.as_deref().unwrap().contains("401"), "{r:?}");
        let header = FeedSpec {
            auth: Some("header:Auth-Key".into()),
            ..Default::default()
        };
        s.update_subscription("keyed", &header).unwrap();
        let r = s.run_feed("keyed", &opts, now()).unwrap();
        assert!(
            r.error
                .as_deref()
                .unwrap()
                .contains("needs an API key file")
        );
        let file = FeedSpec {
            api_key_file: Some(key.to_string_lossy().into_owned()),
            ..Default::default()
        };
        s.update_subscription("keyed", &file).unwrap();
        let r = s.run_feed("keyed", &opts, now()).unwrap();
        assert_eq!((r.status.as_str(), r.added), ("ok", 1), "{r:?}");
        let f = s.subscription("keyed").unwrap().unwrap();
        assert!(f.key_set);
        let json = serde_json::to_string(&f).unwrap();
        assert!(!json.contains("s3cret"), "the key is never shown");

        add(&s, "gone", &format!("{}/nothing", srv.base), "list");
        let r = s.run_feed("gone", &opts, now()).unwrap();
        assert!(r.error.unwrap().contains("404"));
        assert!(s.run_feed("nope", &opts, now()).is_err());
    }

    /// Ten rows a chunk, no pause: a feed of a few dozen values spans several chunks.
    fn chunked_store() -> IocStore {
        IocStore::in_memory()
            .unwrap()
            .with_chunk_limits(crate::ChunkLimits {
                rows: 10,
                hold: std::time::Duration::from_secs(3600),
                pause: std::time::Duration::ZERO,
            })
    }

    fn list_of(n: usize) -> String {
        (1..=n).map(|i| format!("198.51.100.{i}\n")).collect()
    }

    #[test]
    fn counts_and_validators_span_the_chunks_of_a_run() {
        let srv = serve(|r| match r.header("if-none-match") {
            None => Resp::ok(list_of(95)).with("etag", "\"v1\""),
            Some("\"v1\"") => Resp::ok(list_of(100)).with("etag", "\"v2\""),
            _ => Resp::status(304),
        });
        let s = chunked_store();
        let opts = FetchOptions::default();
        add(&s, "big", &format!("{}/list.txt", srv.base), "list");
        let r = s.run_feed("big", &opts, now()).unwrap();
        assert_eq!((r.status.as_str(), r.added, r.updated), ("ok", 95, 0));
        assert_eq!(r.report.new_iocs.len(), 95);
        let f = s.subscription("big").unwrap().unwrap();
        assert_eq!(f.etag.as_deref(), Some("\"v1\""));
        assert_eq!(f.last_counts.added, 95);
        let r = s.run_feed("big", &opts, now()).unwrap();
        assert_eq!((r.status.as_str(), r.added, r.updated), ("ok", 5, 95));
        let f = s.subscription("big").unwrap().unwrap();
        assert_eq!(f.etag.as_deref(), Some("\"v2\""));
        assert_eq!((f.last_counts.added, f.last_counts.updated), (5, 95));
        assert_eq!(s.count().unwrap(), 100);
    }

    fn threatfox_of(ips: impl Iterator<Item = usize>) -> String {
        let entries: Vec<serde_json::Value> = ips
            .map(|i| {
                serde_json::json!({"ioc_value": format!("203.0.113.{i}:443"), "ioc_type": "ip:port",
                    "malware_printable": "Cobalt Strike", "confidence_level": 80})
            })
            .collect();
        serde_json::json!({ "1001": entries }).to_string()
    }

    #[test]
    fn a_run_failing_in_a_later_chunk_keeps_its_validator_and_the_next_run_completes_it() {
        let srv = serve(|r| match r.header("if-none-match") {
            None => Resp::ok(threatfox_of(1..=5)).with("etag", "\"v1\""),
            Some("\"v1\"") => Resp::ok(threatfox_of(1..=30)).with("etag", "\"v2\""),
            _ => Resp::status(304),
        });
        let s = chunked_store();
        let opts = FetchOptions::default();
        add(
            &s,
            "tf",
            &format!("{}/export.json", srv.base),
            "threatfox-json",
        );
        let r = s.run_feed("tf", &opts, now()).unwrap();
        assert_eq!((r.status.as_str(), r.added), ("ok", 5), "{r:?}");
        // The 25th value's malware edge fails, in the third chunk of the second run.
        s.conn()
            .execute_batch(
                "CREATE TRIGGER fault BEFORE INSERT ON intel_relations
                 WHEN NEW.from_ref = 'ip:203.0.113.25'
                 BEGIN SELECT RAISE(ABORT, 'injected fault'); END;",
            )
            .unwrap();
        let r = s.run_feed("tf", &opts, now()).unwrap();
        assert_eq!(r.status, "error", "{r:?}");
        assert!(r.error.as_deref().unwrap().contains("injected fault"));
        let f = s.subscription("tf").unwrap().unwrap();
        assert_eq!(
            f.etag.as_deref(),
            Some("\"v1\""),
            "the validator did not move"
        );
        assert_eq!(
            f.last_counts.added, 5,
            "a failed run leaves the last counts"
        );
        let held = |i: usize| {
            s.find(IocType::Ip, &format!("203.0.113.{i}"))
                .unwrap()
                .is_some()
        };
        assert!(held(20), "the two chunks before the fault committed");
        assert!(!held(21) && !held(25), "the failing chunk rolled back");
        assert!(s.conn().is_autocommit());
        // Without the fault, the next run fetches the same document again and completes it.
        s.conn().execute_batch("DROP TRIGGER fault").unwrap();
        let r = s.run_feed("tf", &opts, now()).unwrap();
        assert_eq!(
            (r.status.as_str(), r.added, r.updated),
            ("ok", 10, 20),
            "{r:?}"
        );
        let f = s.subscription("tf").unwrap().unwrap();
        assert_eq!(f.etag.as_deref(), Some("\"v2\""));
        assert!((1..=30).all(held));
        let edges = s.relations_for_ref("ip:203.0.113.25").unwrap();
        assert_eq!(edges.len(), 1);
    }

    #[test]
    fn a_taxii_page_failing_in_a_later_chunk_does_not_move_the_cursor() {
        let indicators = |first: usize, n: usize| -> Vec<serde_json::Value> {
            (first..first + n)
                .map(|i| {
                    serde_json::json!({"type": "indicator",
                        "id": format!("indicator--00000000-0000-4000-8000-{i:012}"),
                        "pattern": format!("[ipv4-addr:value = '192.0.2.{i}']"),
                        "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00Z"})
                })
                .collect()
        };
        let page1 = serde_json::json!({"more": true, "next": "p2", "objects": indicators(1, 15)});
        let page2 = serde_json::json!({"more": false, "objects": indicators(16, 15)});
        let srv = serve(move |r| {
            let (body, last) = if r.path.contains("next=p2") {
                (&page2, "2026-12-01T00:00:02Z")
            } else {
                (&page1, "2026-12-01T00:00:01Z")
            };
            Resp::ok(body.to_string()).with("X-TAXII-Date-Added-Last", last)
        });
        let s = chunked_store();
        add(&s, "peer", &format!("{}/objects/", srv.base), "taxii");
        s.conn()
            .execute_batch(
                "CREATE TRIGGER fault BEFORE INSERT ON intel_relations
                 WHEN NEW.from_ref = 'indicator--00000000-0000-4000-8000-000000000028'
                 BEGIN SELECT RAISE(ABORT, 'injected fault'); END;",
            )
            .unwrap();
        let r = s.run_feed("peer", &FetchOptions::default(), now()).unwrap();
        assert_eq!(r.status, "error", "{r:?}");
        assert!(r.error.as_deref().unwrap().contains("injected fault"));
        let f = s.subscription("peer").unwrap().unwrap();
        assert_eq!(f.cursor, None, "neither page's date moved the cursor");
        assert!(s.find(IocType::Ip, "192.0.2.15").unwrap().is_some());
        assert!(s.conn().is_autocommit());
        s.conn().execute_batch("DROP TRIGGER fault").unwrap();
        let r = s.run_feed("peer", &FetchOptions::default(), now()).unwrap();
        assert_eq!(r.status, "ok", "{r:?}");
        assert_eq!(r.added + r.updated, 30);
        let f = s.subscription("peer").unwrap().unwrap();
        assert_eq!(f.cursor.as_deref(), Some("2026-12-01T00:00:02Z"));
        assert!(s.find(IocType::Ip, "192.0.2.30").unwrap().is_some());
    }

    #[test]
    fn misp_size_failure_retries_only_the_unfinished_event() {
        let srv = serve(|r| match r.path.as_str() {
            "/feed/manifest.json" => Resp::ok(
                r#"{"00000000-0000-0000-0000-000000000001":{"timestamp":1},
                    "00000000-0000-0000-0000-000000000002":{"timestamp":2}}"#,
            )
            .with("etag", "\"v1\""),
            "/feed/00000000-0000-0000-0000-000000000001.json" => Resp::ok(
                r#"{"Event":{"uuid":"00000000-0000-0000-0000-000000000001","info":"first"}}"#,
            ),
            "/feed/00000000-0000-0000-0000-000000000002.json" => {
                Resp::ok(include_str!("../tests/data/misp-event.json"))
            }
            _ => Resp::status(404),
        });
        let store = IocStore::in_memory().unwrap();
        add(&store, "misp", &format!("{}/feed/", srv.base), "misp-feed");
        let run = |cap| {
            store
                .update_subscription(
                    "misp",
                    &FeedSpec {
                        max_bytes: Some(cap),
                        ..Default::default()
                    },
                )
                .unwrap();
            store
                .run_feed("misp", &FetchOptions::default(), now())
                .unwrap()
        };
        let failed = run(1024);
        assert_eq!(failed.status, "error");
        assert!(failed.error.unwrap().contains("cap"));
        assert!(store.subscription("misp").unwrap().unwrap().etag.is_none());
        let retried = run(4096);
        assert_eq!((retried.status.as_str(), retried.added), ("ok", 3));
        let feed = store.subscription("misp").unwrap().unwrap();
        assert_eq!(feed.etag.as_deref(), Some("\"v1\""));
        assert!(feed.last_error.is_none());
        let log = srv.log.lock().unwrap();
        assert_eq!(log.iter().filter(|p| p.ends_with("0001.json")).count(), 1);
        assert_eq!(log.iter().filter(|p| p.ends_with("0002.json")).count(), 2);
    }

    #[test]
    fn misp_feed_reads_only_changed_events() {
        let event = include_str!("../tests/data/misp-event.json");
        let srv = serve(move |r| match r.path.as_str() {
            "/feed/manifest.json" => Resp::ok(
                r#"{"5bfb0a4e-0a2c-4b65-9d34-0a0b0c0d0e0f": {"timestamp": "1795000000", "info": "x"},
                    "not-a-uuid": {"timestamp": "1"}}"#,
            ),
            "/feed/5bfb0a4e-0a2c-4b65-9d34-0a0b0c0d0e0f.json" => Resp::ok(event),
            _ => Resp::status(404),
        });
        let s = IocStore::in_memory().unwrap();
        add(&s, "misp", &format!("{}/feed/", srv.base), "misp-feed");
        let opts = FetchOptions::default();
        let r = s.run_feed("misp", &opts, now()).unwrap();
        assert_eq!((r.status.as_str(), r.added), ("ok", 3), "{r:?}");
        assert!(r.objects >= 3);
        let r = s.run_feed("misp", &opts, now()).unwrap();
        assert_eq!(
            r.added + r.updated,
            0,
            "an unchanged event is not fetched again"
        );
        let fetched = srv
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.ends_with("0e0f.json"))
            .count();
        assert_eq!(fetched, 1);
    }

    #[test]
    fn taxii_client_pages_and_keeps_its_cursor() {
        let srv = serve(|r| {
            assert_eq!(r.header("accept"), Some(TAXII_ACCEPT));
            if r.header("authorization") != Some("Bearer tok") {
                return Resp::status(401);
            }
            let page2 = r.path.contains("next=p2");
            let body = if page2 {
                r#"{"more": false, "objects": [{"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000002",
                    "pattern": "[domain-name:value = 'two.example']", "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00Z"}]}"#
            } else {
                r#"{"more": true, "next": "p2", "objects": [{"type": "indicator", "id": "indicator--00000000-0000-4000-8000-000000000001",
                    "pattern": "[ipv4-addr:value = '198.51.100.31']", "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00Z"}]}"#
            };
            Resp::ok(body)
                .with("content-type", "application/taxii+json;version=2.1")
                .with(
                    "X-TAXII-Date-Added-Last",
                    if page2 {
                        "2026-12-01T00:00:02Z"
                    } else {
                        "2026-12-01T00:00:01Z"
                    },
                )
        });
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("token");
        std::fs::write(&key, "tok").unwrap();
        let s = IocStore::in_memory().unwrap();
        add(
            &s,
            "peer",
            &format!("{}/api/collections/x/objects/", srv.base),
            "taxii",
        );
        s.update_subscription(
            "peer",
            &FeedSpec {
                auth: Some("bearer".into()),
                api_key_file: Some(key.to_string_lossy().into_owned()),
                ..Default::default()
            },
        )
        .unwrap();
        let r = s.run_feed("peer", &FetchOptions::default(), now()).unwrap();
        assert_eq!((r.status.as_str(), r.added), ("ok", 2), "{r:?}");
        let f = s.subscription("peer").unwrap().unwrap();
        assert_eq!(f.cursor.as_deref(), Some("2026-12-01T00:00:02Z"));
        s.run_feed("peer", &FetchOptions::default(), now()).unwrap();
        let log = srv.log.lock().unwrap();
        assert!(
            log.last()
                .unwrap()
                .contains("added_after=2026-12-01T00%3A00%3A02Z"),
            "{log:?}"
        );
    }

    #[test]
    fn path_key_reaches_the_server_and_never_a_result() {
        let secret = "fake/key 42";
        let dir = tempfile::tempdir().unwrap();
        let kf = dir.path().join("key");
        std::fs::write(&kf, format!("{secret}\n")).unwrap();
        let srv = serve(|r| match r.path.as_str() {
            "/v2/files/exports/fake%2Fkey%2042/ok.txt" => Resp::ok("203.0.113.5\n"),
            "/v2/files/exports/fake%2Fkey%2042/gone.txt" => Resp::status(410),
            _ => Resp::status(404),
        });
        let s = IocStore::in_memory().unwrap();
        let opts = FetchOptions::default();
        let mut outputs = Vec::new();
        for (name, file) in [
            ("okp", "ok.txt"),
            ("gonep", "gone.txt"),
            ("nopath", "x.txt"),
        ] {
            s.create_subscription(&FeedSpec {
                name: Some(name.into()),
                url: Some(format!("{}/v2/files/exports/{{key}}/{file}", srv.base)),
                auth: Some("path".into()),
                api_key_file: Some(kf.to_string_lossy().into_owned()),
                enabled: Some(true),
                ..Default::default()
            })
            .unwrap();
            let r = s.run_feed(name, &opts, now()).unwrap();
            outputs.push(format!("{r:?}"));
            let f = s.subscription(name).unwrap().unwrap();
            assert!(f.url.contains("{key}"), "the view shows the placeholder");
            outputs.push(serde_json::to_string(&f).unwrap());
            outputs.push(format!("{f:?}"));
        }
        assert_eq!(
            s.subscription("okp")
                .unwrap()
                .unwrap()
                .last_status
                .as_deref(),
            Some("ok")
        );
        let gone = s.subscription("gonep").unwrap().unwrap();
        assert!(gone.last_error.unwrap().contains("410"));
        // No stored or returned text holds the key, raw or encoded.
        for o in &outputs {
            for needle in [secret, "fake%2Fkey%2042", "key 42"] {
                assert!(!o.contains(needle), "key leaked: {o}");
            }
        }
        // Transport faults (nothing listens) name the host only.
        s.create_subscription(&FeedSpec {
            name: Some("down".into()),
            url: Some("http://127.0.0.1:1/{key}/x".into()),
            auth: Some("path".into()),
            api_key_file: Some(kf.to_string_lossy().into_owned()),
            ..Default::default()
        })
        .unwrap();
        let r = s.run_feed("down", &opts, now()).unwrap();
        let e = r.error.unwrap();
        assert!(!e.contains("fake") && !e.contains("42"), "{e}");
    }
}
