//! Cloudflare Access and account audit records, as the Cloudflare pull connector
//! (`crate::cloudflare`) writes them: the API's own JSON record with a `stream`
//! key added (`access` or `audit`), `process = "cloudflare"`.
//!
//! Access request (`/accounts/{id}/access/logs/access_requests`):
//! `{"stream":"access","user_email":"alice@example.com","ip_address":"198.51.100.7","app_domain":"ha.example.com","action":"login","allowed":false,"created_at":"...","connection":"onetimepin","country":"us","ray_id":"..."}`.
//! Audit log (`/accounts/{id}/audit_logs`):
//! `{"stream":"audit","id":"...","when":"...","action":{"type":"update","result":true},"actor":{"email":"...","ip":"...","type":"user"},"resource":{"type":"access_policy","id":"..."},"metadata":{...}}`.

use super::{Parser, set_addr};
use crate::fields::{parse_time, raise, value_text};
use secops_core::{Event, Severity};
use serde_json::{Map, Value};

pub struct Cloudflare;

/// What an audit record's resource type is about: (cloudflare.event).
pub fn audit_event(resource_type: &str, action_type: &str) -> &'static str {
    let r = resource_type
        .to_ascii_lowercase()
        .replace([' ', '-', '.'], "_");
    let a = action_type.to_ascii_lowercase();
    if r.contains("tunnel") || r.contains("argo") || r.contains("cfd") {
        return "tunnel_change";
    }
    if r.contains("dns") || a.contains("dns") {
        return "dns_change";
    }
    if r.contains("access") || r.contains("zero_trust") || r.contains("identity_provider") {
        return "access_policy_change";
    }
    if r.contains("waf") || r.contains("firewall") || r.contains("ruleset") {
        return "firewall_change";
    }
    if r.contains("token") || r.contains("member") || r.contains("account") || a == "login" {
        return "account_change";
    }
    "other_change"
}

fn get<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |cur, k| cur.get(*k))
}

impl Cloudflare {
    fn access(ev: &mut Event, rec: &Value) {
        let t = |k: &str| rec.get(k).map(value_text).filter(|s| !s.is_empty());
        if let Some(u) = t("user_email") {
            ev.user = Some(u);
        }
        if let Some(ip) = t("ip_address") {
            set_addr(ev, "src_ip", &ip);
        }
        if let Some(when) = rec.get("created_at").and_then(parse_time) {
            ev.time = when;
        }
        for (k, f) in [
            ("app_domain", "cloudflare.app"),
            ("app_uid", "cloudflare.app_id"),
            ("connection", "cloudflare.connection"),
            ("country", "cloudflare.country"),
            ("ray_id", "cloudflare.ray_id"),
            ("app_type", "cloudflare.app_type"),
        ] {
            if let Some(v) = t(k) {
                ev.fields.insert(f.into(), v);
            }
        }
        let allowed = rec.get("allowed").and_then(Value::as_bool).unwrap_or(false);
        if allowed {
            ev.action = Some("login_success".to_owned());
            ev.fields
                .insert("cloudflare.event".into(), "access_login".into());
        } else {
            ev.action = Some("login_failure".to_owned());
            ev.fields
                .insert("cloudflare.event".into(), "access_denied".into());
            raise(ev, Severity::Low);
        }
        ev.message = format!(
            "Cloudflare Access {} {} to {} from {}",
            if allowed { "allowed" } else { "denied" },
            ev.user.as_deref().unwrap_or("unknown user"),
            t("app_domain").unwrap_or_default(),
            ev.src_ip.as_deref().unwrap_or("unknown address"),
        );
    }

    fn audit(ev: &mut Event, rec: &Value) {
        let s = |p: &[&str]| get(rec, p).map(value_text).filter(|s| !s.is_empty());
        if let Some(u) = s(&["actor", "email"]) {
            ev.user = Some(u);
        }
        if let Some(ip) = s(&["actor", "ip"]) {
            set_addr(ev, "src_ip", &ip);
        }
        if let Some(when) = rec.get("when").and_then(parse_time) {
            ev.time = when;
        }
        let rtype = s(&["resource", "type"]).unwrap_or_default();
        let atype = s(&["action", "type"]).unwrap_or_default();
        let result = get(rec, &["action", "result"])
            .and_then(Value::as_bool)
            .unwrap_or(true);
        for (p, f) in [
            (&["id"][..], "cloudflare.audit_id"),
            (&["resource", "id"][..], "cloudflare.resource_id"),
            (&["actor", "type"][..], "cloudflare.actor_type"),
            (&["metadata", "zone_name"][..], "cloudflare.zone"),
            (&["metadata", "name"][..], "cloudflare.resource_name"),
            (&["metadata", "type"][..], "cloudflare.record_type"),
        ] {
            if let Some(v) = s(p) {
                ev.fields.insert(f.into(), v);
            }
        }
        ev.fields
            .insert("cloudflare.resource_type".into(), rtype.clone());
        ev.fields
            .insert("cloudflare.action_type".into(), atype.clone());
        ev.fields
            .insert("cloudflare.result".into(), result.to_string());
        let event = audit_event(&rtype, &atype);
        ev.fields.insert("cloudflare.event".into(), event.into());
        ev.action = Some("config_change".to_owned());
        if event != "other_change" {
            raise(ev, Severity::Low);
        }
        ev.message = format!(
            "Cloudflare {atype} on {rtype} {} by {}",
            ev.fields
                .get("cloudflare.resource_name")
                .or_else(|| ev.fields.get("cloudflare.resource_id"))
                .cloned()
                .unwrap_or_default(),
            ev.user.as_deref().unwrap_or("unknown actor"),
        );
    }
}

impl Parser for Cloudflare {
    fn name(&self) -> &'static str {
        "cloudflare"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(
            program,
            "cloudflare" | "cloudflare-access" | "cloudflare-audit"
        )
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.trim();
        if !msg.starts_with('{') {
            return false;
        }
        let Ok(obj) = serde_json::from_str::<Map<String, Value>>(msg) else {
            return false;
        };
        let rec = Value::Object(obj);
        let stream = rec.get("stream").and_then(Value::as_str).unwrap_or("");
        match stream {
            "access" if rec.get("allowed").is_some() => Cloudflare::access(ev, &rec),
            "audit" if rec.get("action").is_some_and(Value::is_object) => {
                Cloudflare::audit(ev, &rec)
            }
            _ => return false,
        }
        ev.kind = "cloudflare".to_owned();
        ev.fields.insert("cloudflare.stream".into(), stream.into());
        if ev.process.is_none() {
            ev.process = Some("cloudflare".to_owned());
        }
        true
    }
}
