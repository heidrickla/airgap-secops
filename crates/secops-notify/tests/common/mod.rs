//! Test helpers: an in-process SMTP server on loopback (no network beyond
//! 127.0.0.1), a recording mailer, and alert and incident builders.
#![allow(dead_code)]

use secops_core::{Alert, Entity, EntityKind, Severity, Technique};
use secops_notify::{
    AlertInput, IncidentInfo, LogEntry, Mailer, Notifier, NotifyConfig, OutMail, SendError,
    Settings,
};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;

/// A fixed start time, well away from midnight and any quiet hours.
pub const T0: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

#[derive(Debug, Clone, Default)]
pub struct Received {
    pub from: String,
    pub rcpt: Vec<String>,
    pub data: String,
}

/// One-thread-per-connection SMTP server speaking just enough of RFC 5321.
pub struct MockSmtp {
    pub port: u16,
    pub messages: Arc<Mutex<Vec<Received>>>,
    pub commands: Arc<Mutex<Vec<String>>>,
    /// Answer `451` to this many MAIL commands before accepting.
    pub fail_next: Arc<AtomicU32>,
}

impl MockSmtp {
    /// `starttls`: whether EHLO advertises STARTTLS (the mock cannot do TLS;
    /// it answers 454 if asked).
    pub fn start(starttls: bool) -> MockSmtp {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let messages = Arc::new(Mutex::new(Vec::new()));
        let commands = Arc::new(Mutex::new(Vec::new()));
        let fail_next = Arc::new(AtomicU32::new(0));
        let (m, c, f) = (messages.clone(), commands.clone(), fail_next.clone());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(s) = s else { break };
                let (m, c, f) = (m.clone(), c.clone(), f.clone());
                std::thread::spawn(move || {
                    let _ = session(s, starttls, &m, &c, &f);
                });
            }
        });
        MockSmtp {
            port,
            messages,
            commands,
            fail_next,
        }
    }

    pub fn received(&self) -> Vec<Received> {
        self.messages.lock().unwrap().clone()
    }

    pub fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }
}

fn session(
    s: TcpStream,
    starttls: bool,
    msgs: &Mutex<Vec<Received>>,
    cmds: &Mutex<Vec<String>>,
    fail: &AtomicU32,
) -> std::io::Result<()> {
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let mut w = s.try_clone()?;
    let mut r = BufReader::new(s);
    w.write_all(b"220 mock.test ESMTP\r\n")?;
    let mut cur = Received::default();
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let cmd = line.trim_end().to_owned();
        cmds.lock().unwrap().push(cmd.clone());
        let up = cmd.to_ascii_uppercase();
        if up.starts_with("EHLO") || up.starts_with("HELO") {
            if starttls {
                w.write_all(b"250-mock.test\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n")?;
            } else {
                w.write_all(b"250-mock.test\r\n250-8BITMIME\r\n250 AUTH PLAIN LOGIN\r\n")?;
            }
        } else if up.starts_with("STARTTLS") {
            w.write_all(b"454 TLS not available\r\n")?;
        } else if up.starts_with("AUTH") {
            w.write_all(b"235 ok\r\n")?;
        } else if up.starts_with("MAIL FROM") {
            let left = fail.load(Ordering::SeqCst);
            if left > 0
                && fail
                    .compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                w.write_all(b"451 try again later\r\n")?;
                continue;
            }
            cur = Received {
                from: cmd[10..].trim().to_owned(),
                ..Default::default()
            };
            w.write_all(b"250 ok\r\n")?;
        } else if up.starts_with("RCPT TO") {
            cur.rcpt.push(cmd[8..].trim().to_owned());
            w.write_all(b"250 ok\r\n")?;
        } else if up == "DATA" {
            w.write_all(b"354 go on\r\n")?;
            let mut data = String::new();
            loop {
                line.clear();
                if r.read_line(&mut line)? == 0 {
                    return Ok(());
                }
                if line == ".\r\n" {
                    break;
                }
                data.push_str(&line);
            }
            cur.data = data;
            msgs.lock().unwrap().push(std::mem::take(&mut cur));
            w.write_all(b"250 queued\r\n")?;
        } else if up == "QUIT" {
            w.write_all(b"221 bye\r\n")?;
            return Ok(());
        } else if up == "RSET" || up == "NOOP" {
            w.write_all(b"250 ok\r\n")?;
        } else {
            w.write_all(b"500 unknown\r\n")?;
        }
    }
}

/// Decodes quoted-printable soft breaks and escapes, so tests read bodies as text.
pub fn qp_decode(s: &str) -> String {
    let s = s.replace("=\r\n", "");
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'='
            && i + 2 < b.len()
            && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Records every mail instead of sending it.
#[derive(Default, Clone)]
pub struct Recorder {
    pub sent: Arc<Mutex<Vec<OutMail>>>,
}

impl Mailer for Recorder {
    fn send(&self, mail: &OutMail) -> Result<(), SendError> {
        self.sent.lock().unwrap().push(mail.clone());
        Ok(())
    }
}

impl Recorder {
    pub fn mails(&self) -> Vec<OutMail> {
        self.sent.lock().unwrap().clone()
    }
}

pub fn config() -> NotifyConfig {
    NotifyConfig {
        enabled: true,
        recipients: vec!["alice@example.org".into()],
        ..NotifyConfig::default()
    }
}

/// A notifier on an in-memory database with a recording mailer.
pub fn notifier() -> (Notifier, Recorder) {
    let rec = Recorder::default();
    let n = Notifier::open(
        config(),
        rusqlite::Connection::open_in_memory().unwrap(),
        Some(Box::new(rec.clone())),
    )
    .unwrap();
    (n, rec)
}

pub fn with_settings(n: &Notifier, f: impl FnOnce(&mut Settings)) {
    let mut s = n.settings().unwrap();
    f(&mut s);
    n.save_settings(&s, "test", T0).unwrap();
}

pub fn incident(number: u64, title: &str, sev: Severity) -> IncidentInfo {
    IncidentInfo {
        id: Uuid::now_v7(),
        number,
        title: title.into(),
        severity: sev,
        status: "new".into(),
        entities: vec![],
        techniques: vec![],
        opened: T0,
    }
}

pub fn alert(rule: &str, sev: Severity, host: &str, ip: &str, at: OffsetDateTime) -> Alert {
    Alert {
        id: Uuid::now_v7(),
        time: at,
        rule_id: rule.into(),
        title: format!("Rule {rule}"),
        severity: sev,
        risk: 10,
        techniques: vec![Technique {
            id: "T1110".into(),
            tactic: "credential-access".into(),
        }],
        entities: vec![
            Entity::new(EntityKind::Host, host),
            Entity::new(EntityKind::Ip, ip),
        ],
        event_ids: vec![],
        summary: format!("{rule} fired on {host}"),
        server_name: None,
        incident_id: None,
    }
}

/// An alert on an incident, ready to submit.
pub fn on_incident(a: Alert, inc: &IncidentInfo) -> AlertInput {
    let mut a = a;
    a.incident_id = Some(inc.id);
    let mut i = AlertInput::new(a);
    i.incident = Some(inc.clone());
    i
}

pub fn no_open(_: &str) -> Option<Severity> {
    None
}

/// Ticks every `step` seconds from `from` to `to` inclusive, delivering each time.
pub fn run(n: &Notifier, from: OffsetDateTime, to: OffsetDateTime, step: i64) {
    let mut t = from;
    while t <= to {
        n.tick(t).unwrap();
        n.deliver(t).unwrap();
        t += time::Duration::seconds(step);
    }
}

pub fn sent_log(n: &Notifier) -> Vec<LogEntry> {
    let mut l = n.log(None, 1000).unwrap();
    l.reverse();
    l
}

/// The log without tamper notices and tests, oldest first.
pub fn alert_log(n: &Notifier) -> Vec<LogEntry> {
    use secops_notify::MailKind;
    sent_log(n)
        .into_iter()
        .filter(|e| !matches!(e.kind, MailKind::Tamper | MailKind::Test))
        .collect()
}
