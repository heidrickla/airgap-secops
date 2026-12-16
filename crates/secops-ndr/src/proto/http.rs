//! HTTP/1.x request and response heads over a reassembled stream, with
//! Content-Length and chunked bodies skipped without buffering so keep-alive
//! connections yield every transaction. Heads are capped at 16 KiB; a
//! close-delimited body or anything unparsable ends the inspection.

use crate::stream::Stream;
use base64::Engine as _;
use std::collections::VecDeque;

const MAX_HEAD: usize = 16 * 1024;
const MAX_TX: usize = 64;
const MAX_FIELD: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub host: String,
    pub user_agent: String,
    pub body_bytes: Option<u64>,
    /// The request carried `Authorization: Basic`; only the user name is kept.
    pub basic_auth: bool,
    pub basic_user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Transaction {
    pub request: Option<Request>,
    pub status: Option<u16>,
    pub response_body_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Body {
    /// Waiting for a head.
    Head,
    /// In a chunked body, waiting for a chunk-size line; the sum so far.
    ChunkSize(u64),
    /// After the last chunk, waiting for the empty line that ends trailers.
    Trailer(u64),
    /// Inspection of this direction is over.
    Done,
}

#[derive(Debug)]
pub struct HttpParser {
    queue: VecDeque<Request>,
    body: [Body; 2],
    /// A response whose chunked body is still being counted.
    open: Option<Transaction>,
    txs: usize,
}

pub enum Head<'a> {
    Incomplete,
    Invalid,
    Complete { lines: Vec<&'a str>, len: usize },
}

/// Splits a head that ends with an empty line into its lines.
pub fn split_head(buf: &[u8]) -> Head<'_> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if buf.len() > MAX_HEAD {
            Head::Invalid
        } else {
            Head::Incomplete
        };
    };
    let Ok(text) = std::str::from_utf8(&buf[..end]) else {
        return Head::Invalid;
    };
    Head::Complete {
        lines: text.split("\r\n").collect(),
        len: end + 4,
    }
}

fn cut(s: &str) -> String {
    s.chars().take(MAX_FIELD).collect()
}

const METHODS: [&str; 9] = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];

/// Whether a payload starts like an HTTP/1.x request or response.
pub fn looks_like_http(p: &[u8]) -> bool {
    p.starts_with(b"HTTP/1.")
        || METHODS
            .iter()
            .any(|m| p.len() > m.len() && p.starts_with(m.as_bytes()) && p[m.len()] == b' ')
}

struct Framing {
    length: Option<u64>,
    chunked: bool,
}

fn header(line: &str) -> Option<(String, &str)> {
    let (k, v) = line.split_once(':')?;
    Some((k.trim().to_ascii_lowercase(), v.trim()))
}

fn framing(lines: &[&str]) -> Framing {
    let mut f = Framing {
        length: None,
        chunked: false,
    };
    for (k, v) in lines.iter().skip(1).filter_map(|l| header(l)) {
        match k.as_str() {
            "content-length" => f.length = v.parse().ok(),
            "transfer-encoding" => f.chunked = v.to_ascii_lowercase().contains("chunked"),
            _ => {}
        }
    }
    f
}

fn basic_user(v: &str) -> Option<Option<String>> {
    let (scheme, cred) = v.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    // Decode only to read the user name; the password half is dropped here.
    let user = base64::engine::general_purpose::STANDARD
        .decode(cred.trim())
        .ok()
        .and_then(|raw| {
            let text = String::from_utf8_lossy(&raw).into_owned();
            text.split_once(':').map(|(u, _)| cut(u))
        });
    Some(user)
}

fn request(lines: &[&str]) -> Option<Request> {
    let mut first = lines.first()?.split(' ');
    let method = first.next()?;
    let target = first.next()?;
    if !first.next()?.starts_with("HTTP/1.") || !METHODS.contains(&method) {
        return None;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut r = Request {
        method: method.to_owned(),
        path: cut(path),
        query: cut(query),
        ..Request::default()
    };
    for (k, v) in lines.iter().skip(1).filter_map(|l| header(l)) {
        match k.as_str() {
            "host" => r.host = cut(&v.to_ascii_lowercase()),
            "user-agent" => r.user_agent = cut(v),
            "authorization" => {
                if let Some(user) = basic_user(v) {
                    r.basic_auth = true;
                    r.basic_user = user;
                }
            }
            _ => {}
        }
    }
    Some(r)
}

impl Default for HttpParser {
    fn default() -> Self {
        HttpParser {
            queue: VecDeque::new(),
            body: [Body::Head, Body::Head],
            open: None,
            txs: 0,
        }
    }
}

impl HttpParser {
    /// True once both directions have stopped.
    pub fn done(&self) -> bool {
        self.body.iter().all(|b| *b == Body::Done)
    }

    /// Consumes what `dir` (0 client to server, 1 back) has pending and pushes
    /// finished transactions to `out`.
    pub fn on_data(&mut self, dir: usize, s: &mut Stream, out: &mut Vec<Transaction>) {
        if s.broken {
            self.body[dir] = Body::Done;
        }
        loop {
            match self.body[dir] {
                Body::Done => return,
                Body::ChunkSize(sum) | Body::Trailer(sum) => {
                    let Some(nl) = s.pending.windows(2).position(|w| w == b"\r\n") else {
                        if s.pending.len() > 1024 {
                            self.body[dir] = Body::Done;
                        }
                        return;
                    };
                    let line = String::from_utf8_lossy(&s.pending[..nl]).into_owned();
                    s.consume(nl as u64 + 2);
                    if let Body::Trailer(_) = self.body[dir] {
                        if line.is_empty() {
                            self.end_body(dir, sum, out);
                        }
                        continue;
                    }
                    let size = line.split(';').next().unwrap_or("").trim();
                    match u64::from_str_radix(size, 16) {
                        Ok(0) => self.body[dir] = Body::Trailer(sum),
                        Ok(n) => {
                            s.consume(n.saturating_add(2));
                            self.body[dir] = Body::ChunkSize(sum.saturating_add(n));
                        }
                        Err(_) => self.body[dir] = Body::Done,
                    }
                }
                Body::Head => {
                    let (lines, len) = match split_head(&s.pending) {
                        Head::Incomplete => return,
                        Head::Invalid => {
                            self.body[dir] = Body::Done;
                            return;
                        }
                        Head::Complete { lines, len } => (
                            lines.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>(),
                            len,
                        ),
                    };
                    s.consume(len as u64);
                    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
                    if !self.head(dir, &lines, s, out) {
                        self.body[dir] = Body::Done;
                    }
                }
            }
        }
    }

    /// Handles one head; false stops this direction.
    fn head(
        &mut self,
        dir: usize,
        lines: &[&str],
        s: &mut Stream,
        out: &mut Vec<Transaction>,
    ) -> bool {
        let f = framing(lines);
        if dir == 0 {
            let Some(mut r) = request(lines) else {
                return false;
            };
            if self.txs >= MAX_TX || self.queue.len() >= 16 {
                return false;
            }
            self.txs += 1;
            r.body_bytes = f.length;
            self.queue.push_back(r);
            if f.chunked {
                self.body[0] = Body::ChunkSize(0);
            } else if let Some(n) = f.length {
                s.consume(n);
            }
            return true;
        }
        let first = lines.first().copied().unwrap_or("");
        let mut parts = first.splitn(3, ' ');
        if !parts.next().unwrap_or("").starts_with("HTTP/1.") {
            return false;
        }
        let Some(status) = parts.next().and_then(|c| c.parse::<u16>().ok()) else {
            return false;
        };
        if (100..200).contains(&status) {
            return true; // interim response; the real one follows
        }
        let request = self.queue.pop_front();
        let no_body =
            request.as_ref().is_some_and(|r| r.method == "HEAD") || status == 204 || status == 304;
        let mut tx = Transaction {
            request,
            status: Some(status),
            response_body_bytes: None,
        };
        if no_body {
            tx.response_body_bytes = Some(0);
            out.push(tx);
        } else if f.chunked {
            self.open = Some(tx);
            self.body[1] = Body::ChunkSize(0);
        } else if let Some(n) = f.length {
            tx.response_body_bytes = Some(n);
            out.push(tx);
            s.consume(n);
        } else {
            // The body runs to the close; nothing after it can be framed.
            out.push(tx);
            return false;
        }
        true
    }

    fn end_body(&mut self, dir: usize, sum: u64, out: &mut Vec<Transaction>) {
        self.body[dir] = Body::Head;
        if dir == 0 {
            if let Some(r) = self.queue.back_mut() {
                r.body_bytes = Some(sum);
            }
        } else if let Some(mut tx) = self.open.take() {
            tx.response_body_bytes = Some(sum);
            out.push(tx);
        }
    }

    /// Requests that never got a response, and a response cut short.
    pub fn finish(&mut self, out: &mut Vec<Transaction>) {
        out.extend(self.open.take());
        out.extend(self.queue.drain(..).map(|r| Transaction {
            request: Some(r),
            ..Transaction::default()
        }));
        self.body = [Body::Done, Body::Done];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn feed(
        p: &mut HttpParser,
        s: &mut [Stream; 2],
        dir: usize,
        seq: &mut [u32; 2],
        data: &[u8],
        out: &mut Vec<Transaction>,
    ) {
        s[dir].push(seq[dir], data);
        seq[dir] = seq[dir].wrapping_add(data.len() as u32);
        p.on_data(dir, &mut s[dir], out);
    }

    #[test]
    fn keep_alive_with_length_chunked_and_basic_auth() {
        let mut p = HttpParser::default();
        let mut s = [Stream::new(MAX_HEAD * 2), Stream::new(MAX_HEAD * 2)];
        let mut seq = [0, 0];
        let mut out = Vec::new();
        let auth = base64::engine::general_purpose::STANDARD.encode("alice:hunter2");
        let req1 = format!(
            "GET /a/b?x=1 HTTP/1.1\r\nHost: Example.com\r\nUser-Agent: curl/8.5\r\nAuthorization: Basic {auth}\r\n\r\n"
        );
        feed(&mut p, &mut s, 0, &mut seq, req1.as_bytes(), &mut out);
        feed(
            &mut p,
            &mut s,
            1,
            &mut seq,
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel",
            &mut out,
        );
        assert_eq!(out.len(), 1);
        let r = out[0].request.as_ref().unwrap();
        assert_eq!(
            (
                r.method.as_str(),
                r.path.as_str(),
                r.query.as_str(),
                r.host.as_str()
            ),
            ("GET", "/a/b", "x=1", "example.com")
        );
        assert!(r.basic_auth);
        assert_eq!(r.basic_user.as_deref(), Some("alice"));
        assert_eq!(out[0].response_body_bytes, Some(5));
        feed(
            &mut p,
            &mut s,
            0,
            &mut seq,
            b"POST /up HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc",
            &mut out,
        );
        feed(&mut p, &mut s, 1, &mut seq, b"lo", &mut out);
        feed(&mut p, &mut s, 1, &mut seq, b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n", &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].status, Some(201));
        assert_eq!(out[1].response_body_bytes, Some(6));
        assert_eq!(out[1].request.as_ref().unwrap().body_bytes, Some(3));
        feed(
            &mut p,
            &mut s,
            0,
            &mut seq,
            b"GET /z HTTP/1.1\r\n\r\n",
            &mut out,
        );
        p.finish(&mut out);
        assert_eq!(out.len(), 3);
        assert_eq!(out[2].status, None);
    }

    #[test]
    fn non_http_stops_inspection() {
        let mut p = HttpParser::default();
        let mut s = Stream::new(MAX_HEAD);
        s.push(0, b"\x16\x03\x01garbage\r\n\r\n");
        let mut out = Vec::new();
        p.on_data(0, &mut s, &mut out);
        assert!(out.is_empty());
        assert!(looks_like_http(b"GET / HTTP/1.1"));
        assert!(!looks_like_http(b"GETTER"));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]
        #[test]
        fn never_panics(a in prop::collection::vec(any::<u8>(), 0..400), b in prop::collection::vec(any::<u8>(), 0..400), prefix in prop::sample::select(vec!["", "GET / HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"])) {
            let mut p = HttpParser::default();
            let mut s = [Stream::new(4096), Stream::new(4096)];
            let mut out = Vec::new();
            let mut x = prefix.as_bytes().to_vec();
            x.extend_from_slice(&a);
            s[0].push(0, &x);
            p.on_data(0, &mut s[0], &mut out);
            let mut y = prefix.as_bytes().to_vec();
            y.extend_from_slice(&b);
            s[1].push(0, &y);
            p.on_data(1, &mut s[1], &mut out);
            p.finish(&mut out);
        }
    }
}
