use super::Parser;
use secops_core::Event;

/// Windows event log records shipped by Winlogbeat or NXLog: as JSON over
/// HTTP ingest (nested `winlog.*`, flattened by the HTTP reader), as GELF
/// (NXLog's keys as additional fields), or as a JSON document in a syslog
/// message. `secops-winlog` maps them onto the platform's kinds and fields
/// and keeps the record under `winlog.*`. Records are recognized by their
/// fields, whatever program the transport names.
pub struct Winlog;

impl Parser for Winlog {
    fn name(&self) -> &'static str {
        "winlog"
    }

    fn matches_program(&self, _program: &str) -> bool {
        true
    }

    fn parse(&self, ev: &mut Event) -> bool {
        if ev.kind.starts_with("edr.") || ev.kind.starts_with("ndr.") {
            return false;
        }
        if secops_winlog::normalize(ev) {
            return true;
        }
        if ev.message.trim_start().starts_with('{')
            && let Some(we) = secops_winlog::from_json_text(&ev.message)
        {
            secops_winlog::apply(&we, ev);
            return true;
        }
        false
    }
}
