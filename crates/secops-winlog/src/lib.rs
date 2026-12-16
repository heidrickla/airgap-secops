//! secops-winlog: Windows event logs for airgap-secops.
//!
//! A Windows event reaches the platform in one of three shapes: the event XML
//! the Windows agent renders with `EvtRender`, a Winlogbeat document, or an
//! NXLog JSON record (over HTTP ingest, syslog or GELF). Each is read into one
//! [`WinEvent`], kept whole under `winlog.*` fields, and [`normalize`]d onto
//! the event contract of docs/DESIGN-XDR.md: Sysmon and Security events become
//! the same `edr.process`, `edr.network`, `edr.file` and `edr.auth` records the
//! Linux agent sends, so rules, the storyline and incident grouping work on
//! Windows hosts unchanged. What has no Linux counterpart gets its own kind
//! (`edr.registry`, `edr.service`, `edr.task`, `edr.script`, `edr.account`,
//! `edr.audit`, `edr.dns`, `edr.wmi`); everything else stays `edr.winlog`.

mod ids;
mod json;
mod normalize;
mod xml;

use std::collections::BTreeMap;

use secops_core::Event;
use time::OffsetDateTime;

pub use ids::{audit_entity_id, guid_entity_id};
pub use json::{from_fields, from_json, from_json_text};
pub use normalize::{apply, normalize};
pub use xml::parse_xml;

/// The kind of a Windows event before normalization, as the agent sends it.
pub const RAW_KIND: &str = "edr.winlog";

/// Field the Windows agent sets on Security 4688 events while it also
/// collects Sysmon, whose event 1 then is the process start of record.
pub const SYSMON_PRESENT: &str = "winlog.agent.sysmon";

/// Channel names the normalizer knows.
pub mod channel {
    pub const SECURITY: &str = "Security";
    pub const SYSTEM: &str = "System";
    pub const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
    pub const POWERSHELL: &str = "Microsoft-Windows-PowerShell/Operational";
    pub const POWERSHELL_CLASSIC: &str = "Windows PowerShell";
    pub const DEFENDER: &str = "Microsoft-Windows-Windows Defender/Operational";
    pub const TASK_SCHEDULER: &str = "Microsoft-Windows-TaskScheduler/Operational";
    pub const WMI: &str = "Microsoft-Windows-WMI-Activity/Operational";
    pub const BITS: &str = "Microsoft-Windows-Bits-Client/Operational";
    pub const DNS_CLIENT: &str = "Microsoft-Windows-DNS-Client/Operational";
    pub const CODE_INTEGRITY: &str = "Microsoft-Windows-CodeIntegrity/Operational";
}

/// One Windows event, from whichever shape it arrived in.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WinEvent {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub version: Option<String>,
    pub level: Option<u8>,
    pub task: Option<String>,
    pub opcode: Option<String>,
    pub keywords: Option<String>,
    pub record_id: Option<u64>,
    pub computer: String,
    pub time: Option<OffsetDateTime>,
    /// The process that logged the event (`System/Execution`).
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    /// `System/Security@UserID`, a SID.
    pub user_sid: Option<String>,
    /// `EventData` (unnamed items as `param1`, `param2`, ...) or the leaves of `UserData`.
    pub data: BTreeMap<String, String>,
    /// The rendered message, when the source had one.
    pub message: Option<String>,
}

impl WinEvent {
    /// An event data item that says something: empty, `-` and `%%` placeholders do not.
    pub fn data(&self, name: &str) -> Option<&str> {
        self.data
            .get(name)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "-" && *s != "N/A")
    }

    /// Whether this is the channel named, ignoring case.
    pub fn is(&self, channel: &str) -> bool {
        self.channel.eq_ignore_ascii_case(channel)
    }

    /// Writes the whole original under `winlog.*`.
    pub fn to_fields(&self, ev: &mut Event) {
        let mut set = |k: &str, v: String| {
            if !v.is_empty() {
                ev.fields.insert(k.to_owned(), v);
            }
        };
        set("winlog.channel", self.channel.clone());
        set("winlog.provider", self.provider.clone());
        set("winlog.event_id", self.event_id.to_string());
        set("winlog.computer", self.computer.clone());
        let opt = |o: &Option<String>| o.clone().unwrap_or_default();
        set("winlog.version", opt(&self.version));
        set("winlog.task", opt(&self.task));
        set("winlog.opcode", opt(&self.opcode));
        set("winlog.keywords", opt(&self.keywords));
        set("winlog.user.identifier", opt(&self.user_sid));
        let num = |o: Option<u64>| o.map(|n| n.to_string()).unwrap_or_default();
        set("winlog.record_id", num(self.record_id));
        set("winlog.level", num(self.level.map(u64::from)));
        set("winlog.process.pid", num(self.process_id.map(u64::from)));
        set(
            "winlog.process.thread.id",
            num(self.thread_id.map(u64::from)),
        );
        if let Some(t) = self.time {
            set("winlog.time", rfc3339(t));
        }
        for (k, v) in &self.data {
            if !v.is_empty() {
                ev.fields
                    .insert(format!("winlog.event_data.{k}"), v.clone());
            }
        }
    }

    /// The event the Windows agent sends: kind [`RAW_KIND`], the original
    /// under `winlog.*`, for the server to normalize.
    pub fn to_raw_event(&self) -> Event {
        let message = self.message.clone().unwrap_or_else(|| {
            format!(
                "{} event {} from {}",
                self.channel, self.event_id, self.provider
            )
        });
        let mut e = Event::new("agent", "", &message);
        e.kind = RAW_KIND.to_owned();
        e.action = Some("winlog".to_owned());
        if let Some(t) = self.time {
            e.time = t;
        }
        self.to_fields(&mut e);
        e
    }
}

pub(crate) fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Parses the times Windows writes: RFC 3339 (`SystemTime`, Winlogbeat) and
/// Sysmon's `2026-12-15 10:00:00.123` (UTC), and NXLog's `2026-12-15 10:00:00`.
pub fn parse_time(s: &str) -> Option<OffsetDateTime> {
    use time::format_description::well_known::Rfc3339;
    let s = s.trim();
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return Some(t);
    }
    if s.len() >= 19 && s.as_bytes().get(10) == Some(&b' ') {
        let iso = format!("{}T{}Z", &s[..10], &s[11..]);
        return OffsetDateTime::parse(&iso, &Rfc3339).ok();
    }
    None
}

#[cfg(test)]
mod tests;
