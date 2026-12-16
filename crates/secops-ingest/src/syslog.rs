//! Syslog parsing (RFC 3164 and RFC 5424) and TCP framing.

use secops_core::{Event, Severity};
use std::collections::BTreeMap;
use std::net::IpAddr;
use time::{Date, Month, OffsetDateTime, Time};

const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

/// What the header and body of one syslog datagram or frame held.
#[derive(Debug, Clone, PartialEq)]
pub struct SyslogMessage {
    pub facility: Option<u8>,
    pub severity: Option<u8>,
    pub time: Option<OffsetDateTime>,
    pub host: Option<String>,
    pub app: Option<String>,
    pub pid: Option<String>,
    pub msgid: Option<String>,
    /// RFC 5424 structured data as `id.param` keys.
    pub sd: BTreeMap<String, String>,
    pub message: String,
}

impl SyslogMessage {
    /// Builds the raw event; parsers refine `kind` and the entity fields later.
    pub fn into_event(self, peer: Option<IpAddr>, now: OffsetDateTime) -> Event {
        let host = self
            .host
            .or_else(|| peer.map(|p| p.to_string()))
            .unwrap_or_else(|| "unknown".to_owned());
        let mut ev = Event::new("syslog", &host, &self.message);
        ev.kind = "syslog".to_owned();
        ev.received = now;
        ev.time = self.time.unwrap_or(now);
        if let Some(s) = self.severity {
            ev.severity = Severity::from_syslog(s);
        }
        if let Some(f) = self.facility {
            ev.fields.insert(
                "syslog.facility".into(),
                FACILITIES
                    .get(f as usize)
                    .map_or_else(|| f.to_string(), |n| (*n).to_owned()),
            );
        }
        ev.process = self.app;
        if let Some(p) = self.pid {
            ev.fields.insert("process.pid".into(), p);
        }
        if let Some(m) = self.msgid {
            ev.fields.insert("syslog.msgid".into(), m);
        }
        for (k, v) in self.sd {
            ev.fields.insert(format!("sd.{k}"), v);
        }
        ev
    }
}

/// Parses one syslog message. Never fails: input that is not syslog becomes a
/// bare message so nothing is lost. `now` anchors RFC 3164's missing year.
pub fn parse_syslog(raw: &[u8], now: OffsetDateTime) -> SyslogMessage {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_end_matches(['\n', '\r', '\0']);
    let mut msg = SyslogMessage {
        facility: None,
        severity: None,
        time: None,
        host: None,
        app: None,
        pid: None,
        msgid: None,
        sd: BTreeMap::new(),
        message: String::new(),
    };
    let mut rest = text;
    if let Some((pri, after)) = parse_pri(rest) {
        msg.facility = Some(pri / 8);
        msg.severity = Some(pri % 8);
        rest = after;
    }
    if rest.starts_with("1 ") && msg.facility.is_some() {
        if !parse_5424(&rest[2..], &mut msg) {
            msg.message = rest.to_owned();
        }
    } else {
        parse_3164(rest, now, &mut msg);
    }
    msg
}

/// `<PRI>` of 1 to 3 digits, at most 191.
fn parse_pri(s: &str) -> Option<(u8, &str)> {
    let body = s.strip_prefix('<')?;
    let end = body.find('>')?;
    if end == 0 || end > 3 || !body[..end].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u16 = body[..end].parse().ok()?;
    (n <= 191).then(|| (n as u8, &body[end + 1..]))
}

fn nil(s: &str) -> Option<String> {
    (s != "-" && !s.is_empty()).then(|| s.to_owned())
}

fn parse_5424(s: &str, msg: &mut SyslogMessage) -> bool {
    let mut parts = s.splitn(6, ' ');
    let (Some(ts), Some(host), Some(app), Some(procid), Some(msgid), Some(tail)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    msg.time = if ts == "-" {
        None
    } else {
        match OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339) {
            Ok(t) => Some(t),
            Err(_) => return false,
        }
    };
    msg.host = nil(host);
    msg.app = nil(app);
    msg.pid = nil(procid);
    msg.msgid = nil(msgid);
    let (sd, body) = parse_sd(tail);
    msg.sd = sd;
    msg.message = body.strip_prefix('\u{feff}').unwrap_or(body).to_owned();
    true
}

/// Structured data: `-` or one or more `[id k="v" ...]`. Returns the rest as the message.
fn parse_sd(s: &str) -> (BTreeMap<String, String>, &str) {
    const MAX_PARAMS: usize = 128;
    let mut out = BTreeMap::new();
    if let Some(rest) = s.strip_prefix('-') {
        return (out, rest.strip_prefix(' ').unwrap_or(rest));
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b'[' {
        i += 1;
        let id_start = i;
        while i < bytes.len() && !matches!(bytes[i], b' ' | b']') {
            i += 1;
        }
        let id = s.get(id_start..i).unwrap_or("");
        loop {
            while i < bytes.len() && bytes[i] == b' ' {
                i += 1;
            }
            if i >= bytes.len() {
                return (out, "");
            }
            if bytes[i] == b']' {
                i += 1;
                break;
            }
            let k_start = i;
            while i < bytes.len() && !matches!(bytes[i], b'=' | b' ' | b']') {
                i += 1;
            }
            let key = s.get(k_start..i).unwrap_or("");
            if i + 1 < bytes.len() && bytes[i] == b'=' && bytes[i + 1] == b'"' {
                i += 2;
                let mut val = Vec::new();
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                    }
                    val.push(bytes[i]);
                    i += 1;
                }
                i += 1;
                if out.len() < MAX_PARAMS {
                    out.insert(
                        format!("{id}.{key}"),
                        String::from_utf8_lossy(&val).into_owned(),
                    );
                }
            } else if i < bytes.len() && bytes[i] != b']' {
                i += 1;
            }
        }
    }
    let rest = s.get(i..).unwrap_or("");
    (out, rest.strip_prefix(' ').unwrap_or(rest))
}

fn parse_3164(s: &str, now: OffsetDateTime, msg: &mut SyslogMessage) {
    let mut rest = s;
    if let Some((t, after)) = parse_bsd_time(rest, now) {
        msg.time = Some(t);
        rest = after;
    } else if let Some((first, after)) = rest.split_once(' ')
        && first.len() >= 19
        && let Ok(t) = OffsetDateTime::parse(first, &time::format_description::well_known::Rfc3339)
    {
        // rsyslog's default format uses an RFC 3339 stamp with a 3164 body.
        msg.time = Some(t);
        rest = after;
    }
    // The next word is the host unless it already looks like a tag.
    if msg.time.is_some()
        && let Some((word, after)) = rest.split_once(' ')
        && !word.ends_with(':')
        && !word.contains('[')
    {
        msg.host = Some(word.to_owned());
        rest = after;
    }
    match split_tag(rest) {
        Some((app, pid, body)) => {
            msg.app = Some(app);
            msg.pid = pid;
            msg.message = body.to_owned();
        }
        None => msg.message = rest.to_owned(),
    }
}

/// `tag[pid]: body` or `tag: body`. The tag must be a short word without spaces.
fn split_tag(s: &str) -> Option<(String, Option<String>, &str)> {
    let colon = s.find(':')?;
    let head = &s[..colon];
    if head.is_empty() || head.len() > 64 || head.contains(' ') {
        return None;
    }
    let body = s[colon + 1..].strip_prefix(' ').unwrap_or(&s[colon + 1..]);
    if let Some(open) = head.find('[')
        && head.ends_with(']')
    {
        let app = &head[..open];
        let pid = &head[open + 1..head.len() - 1];
        if app.is_empty() {
            return None;
        }
        return Some((app.to_owned(), Some(pid.to_owned()), body));
    }
    Some((head.to_owned(), None, body))
}

/// `Mmm dd hh:mm:ss `, with the day space-padded; the year is borrowed from `now`.
fn parse_bsd_time(s: &str, now: OffsetDateTime) -> Option<(OffsetDateTime, &str)> {
    let b = s.as_bytes();
    if b.len() < 16 || b[3] != b' ' || b[6] != b' ' || b[9] != b':' || b[12] != b':' {
        return None;
    }
    let month = match s.get(..3)? {
        "Jan" => Month::January,
        "Feb" => Month::February,
        "Mar" => Month::March,
        "Apr" => Month::April,
        "May" => Month::May,
        "Jun" => Month::June,
        "Jul" => Month::July,
        "Aug" => Month::August,
        "Sep" => Month::September,
        "Oct" => Month::October,
        "Nov" => Month::November,
        "Dec" => Month::December,
        _ => return None,
    };
    let day: u8 = s.get(4..6)?.trim().parse().ok()?;
    let h: u8 = s.get(7..9)?.parse().ok()?;
    let m: u8 = s.get(10..12)?.parse().ok()?;
    let sec: u8 = s.get(13..15)?.parse().ok()?;
    if b[15] != b' ' {
        return None;
    }
    let build = |year: i32| -> Option<OffsetDateTime> {
        let date = Date::from_calendar_date(year, month, day).ok()?;
        let t = Time::from_hms(h, m, sec).ok()?;
        Some(OffsetDateTime::new_utc(date, t))
    };
    let mut t = build(now.year())?;
    // A December line read in January belongs to last year.
    if t > now + time::Duration::days(1) {
        t = build(now.year() - 1)?;
    }
    Some((t, &s[16..]))
}

/// Why a TCP stream stopped yielding frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// A frame is larger than the limit; the stream cannot be resynchronized.
    Oversize,
}

/// Splits a TCP byte stream into syslog messages, by octet counting (RFC 6587)
/// or newline, whichever the next frame starts with.
pub struct Framer {
    buf: Vec<u8>,
    max: usize,
}

impl Framer {
    pub fn new(max_message_size: usize) -> Self {
        Framer {
            buf: Vec::new(),
            max: max_message_size,
        }
    }

    /// Adds bytes and returns every complete frame; an error means close the connection.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
        self.buf.extend_from_slice(data);
        let mut frames = Vec::new();
        let mut pos = 0;
        loop {
            while pos < self.buf.len() && matches!(self.buf[pos], b'\n' | b'\r') {
                pos += 1;
            }
            let rest = &self.buf[pos..];
            if rest.is_empty() {
                break;
            }
            if let Some((len, header)) = octet_header(rest) {
                if len > self.max {
                    return Err(FrameError::Oversize);
                }
                if rest.len() < header + len {
                    break;
                }
                frames.push(rest[header..header + len].to_vec());
                pos += header + len;
            } else if let Some(nl) = rest.iter().position(|&b| b == b'\n') {
                if nl > self.max {
                    return Err(FrameError::Oversize);
                }
                let line = &rest[..nl];
                frames.push(line.strip_suffix(b"\r").unwrap_or(line).to_vec());
                pos += nl + 1;
            } else {
                if rest.len() > self.max {
                    return Err(FrameError::Oversize);
                }
                break;
            }
        }
        self.buf.drain(..pos);
        Ok(frames)
    }
}

/// `<digits> ` at the start: the frame length and the header size.
fn octet_header(b: &[u8]) -> Option<(usize, usize)> {
    let digits = b.iter().take(8).take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || digits >= 8 || b.get(digits) != Some(&b' ') {
        return None;
    }
    let len = std::str::from_utf8(&b[..digits]).ok()?.parse().ok()?;
    Some((len, digits + 1))
}
