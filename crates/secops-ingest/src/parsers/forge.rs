//! The forge (Gitea or Forgejo): its access log, router log, failed
//! authentication lines, and the `forge-audit` lines from the post-receive hook
//! in `deploy/forge/` (force pushes) or any script that reports a change the
//! web logs cannot show (a visibility change made in a form body).
//!
//! Access log (Gitea's default `ACCESS_LOG_TEMPLATE`):
//! `10.0.0.9 - alice [15/Dec/2026:10:00:00 +0000] "POST /user/settings/keys HTTP/1.1" 303 0 "-" "Mozilla/5.0"`.
//! Router log: `router: completed POST /user/login for 10.0.0.9:51234, 303 See Other in 25.1ms @ auth/auth.go:178(auth.SignInPost)`.
//! The path and method say what changed; the form body (key type, token name)
//! is never logged, so the event names are as precise as the path allows.

use super::{Parser, re, set_addr};
use crate::fields::{raise, set_field};
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

pub struct Forge;

static ACCESS: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?P<ip>[0-9a-fA-F:.]+) - (?P<user>\S+) \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>\S+) HTTP/[\d.]+" (?P<status>\d{3})"#,
    )
});
static ROUTER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"router: completed (?P<method>[A-Z]+) (?P<path>\S+) for (?P<ip>\[[0-9a-fA-F:.]+\]|[0-9a-fA-F:.]+?)(?::\d+)?, (?P<status>\d{3})",
    )
});
static FAILED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"Failed authentication attempt for (?P<user>\S+) from (?P<ip>\[[0-9a-fA-F:.]+\]|[0-9a-fA-F:.]+?)(?::\d+)?: (?P<reason>.+?)(?: \[|$)",
    )
});
static AUDIT: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|\s)forge-audit:?\s+(?P<rest>.*)$"));
static PAIR: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?P<k>[a-z_]+)=(?:"(?P<q>[^"]*)"|(?P<v>\S*))"#));

/// What a request did, from its method and path: (forge.event, action).
/// Only requests that changed something or signed in are named; the rest are
/// plain access by a known user.
pub fn classify(method: &str, path: &str, status: u16) -> Option<(&'static str, &'static str)> {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let p = path.trim_end_matches('/');
    let write = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
    let ok = (200..400).contains(&status);
    if method == "POST" && (p == "/user/login" || p == "/user/sign_in") {
        // A good sign-in redirects (303); a bad one renders the form again (200).
        return Some(match status {
            300..=399 => ("login", "login_success"),
            _ => ("login_failed", "login_failure"),
        });
    }
    if !write || !ok {
        return None;
    }
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    let has = |s: &str| parts.contains(&s);
    let ends = |s: &str| p.ends_with(s);
    // Webhooks first: they live under admin and settings paths alike.
    if has("hooks") || has("system-hooks") || has("default-hooks") {
        return Some(("webhook_change", "config_change"));
    }
    if p.starts_with("/api/v1/user/gpg_keys") || p.contains("/gpg_keys") {
        return Some(if method == "DELETE" {
            ("key_removed", "config_change")
        } else {
            ("gpg_key_added", "config_change")
        });
    }
    if p == "/user/settings/keys" {
        // The web form adds SSH and GPG keys alike; the type is in the body.
        return Some(("key_added", "config_change"));
    }
    if p.starts_with("/api/v1/user/keys") || ends("/keys") {
        return Some(if method == "DELETE" {
            ("key_removed", "config_change")
        // /{owner}/{repo}/settings/keys and /api/v1/repos/{o}/{r}/keys are deploy keys.
        } else if has("repos") || (has("settings") && parts.len() >= 4) {
            ("deploy_key_added", "config_change")
        } else {
            ("ssh_key_added", "config_change")
        });
    }
    if p.starts_with("/user/settings/keys/delete") || (has("keys") && method == "DELETE") {
        return Some(("key_removed", "config_change"));
    }
    if p == "/user/settings/applications" || (p.starts_with("/api/v1/users/") && ends("/tokens")) {
        return Some(if method == "DELETE" {
            ("token_deleted", "config_change")
        } else {
            ("token_created", "config_change")
        });
    }
    if p.starts_with("/user/settings/applications/oauth2") || (has("oauth2") && has("applications"))
    {
        return Some(("oauth_app_change", "config_change"));
    }
    if p.starts_with("/-/admin")
        || p.starts_with("/admin/")
        || p == "/admin"
        || p.starts_with("/api/v1/admin")
    {
        return Some(("admin_change", "config_change"));
    }
    if (has("branches") && has("settings")) || has("branch_protections") {
        return Some(("branch_protection_change", "config_change"));
    }
    if has("collaboration") || has("collaborators") {
        return Some(("collaborator_change", "config_change"));
    }
    // /{owner}/{repo}/settings (the main form, which holds visibility) and the API's repo PATCH.
    if (parts.len() == 3 && parts[2] == "settings")
        || (method == "PATCH" && parts.len() == 5 && parts[..3] == ["api", "v1", "repos"])
    {
        return Some(("repo_settings_change", "config_change"));
    }
    None
}

/// `owner/repo` when the path is under one.
fn repo_of(path: &str) -> Option<String> {
    let parts: Vec<&str> = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let (o, r) = match parts.as_slice() {
        ["api", "v1", "repos", o, r, ..] => (*o, *r),
        [o, r, "settings", ..] if !o.starts_with('-') && *o != "user" && *o != "org" => (*o, *r),
        _ => return None,
    };
    Some(format!("{o}/{}", r.trim_end_matches(".git")))
}

impl Forge {
    fn by_program(ev: &Event) -> bool {
        ev.process.as_deref().is_some_and(|p| {
            matches!(
                p.to_ascii_lowercase().as_str(),
                "gitea" | "forgejo" | "forge" | "gitea-access" | "forgejo-access"
            )
        })
    }

    fn request(ev: &mut Event, method: &str, path: &str, status: &str, ip: &str) {
        let code: u16 = status.parse().unwrap_or(0);
        set_addr(ev, "src_ip", ip);
        ev.fields
            .insert("http.request.method".into(), method.into());
        ev.fields.insert(
            "url.path".into(),
            path.split('?').next().unwrap_or("").to_owned(),
        );
        ev.fields
            .insert("http.response.status_code".into(), status.into());
        if let Some(repo) = repo_of(path) {
            ev.fields.insert("forge.repo".into(), repo);
        }
        match classify(method, path, code) {
            Some((event, action)) => {
                ev.fields.insert("forge.event".into(), event.into());
                ev.action = Some(action.to_owned());
                if matches!(action, "login_failure" | "config_change") {
                    raise(ev, Severity::Low);
                }
            }
            None => {
                ev.fields.insert("forge.event".into(), "access".into());
            }
        }
    }
}

impl Parser for Forge {
    fn name(&self) -> &'static str {
        "forge"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(
            program,
            "gitea" | "forgejo" | "forge" | "gitea-access" | "forgejo-access" | "forge-audit"
        )
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        // The hook's tag is the program when syslog splits it off, or the line's first word.
        let audit = match AUDIT.captures(&msg) {
            Some(c) => Some(c["rest"].to_owned()),
            None if ev.process.as_deref() == Some("forge-audit") => Some(msg.clone()),
            None => None,
        };
        if let Some(rest) = audit {
            return audit_line(ev, &rest);
        }
        if let Some(c) = FAILED.captures(&msg) {
            ev.kind = "forge".to_owned();
            ev.action = Some("login_failure".to_owned());
            ev.user = Some(c["user"].to_owned());
            set_addr(ev, "src_ip", &c["ip"]);
            ev.fields
                .insert("forge.event".into(), "login_failed".into());
            ev.fields
                .insert("forge.reason".into(), c["reason"].trim().to_owned());
            raise(ev, Severity::Low);
            return true;
        }
        if let Some(c) = ROUTER.captures(&msg) {
            ev.kind = "forge".to_owned();
            let (m, p, s, ip) = (
                c["method"].to_owned(),
                c["path"].to_owned(),
                c["status"].to_owned(),
                c["ip"].to_owned(),
            );
            Forge::request(ev, &m, &p, &s, &ip);
            return true;
        }
        // The access log is the common log format, so only a forge program claims it.
        if Forge::by_program(ev)
            && let Some(c) = ACCESS.captures(&msg)
        {
            ev.kind = "forge".to_owned();
            let user = c["user"].to_owned();
            if user != "-" {
                ev.user = Some(user);
            }
            let (m, p, s, ip) = (
                c["method"].to_owned(),
                c["path"].to_owned(),
                c["status"].to_owned(),
                c["ip"].to_owned(),
            );
            Forge::request(ev, &m, &p, &s, &ip);
            return true;
        }
        false
    }
}

/// `forge-audit event=push repo=o/r ref=refs/heads/main old=<sha> new=<sha> forced=true pusher=alice`
/// and `forge-audit event=visibility repo=o/r private=false actor=alice`.
fn audit_line(ev: &mut Event, rest: &str) -> bool {
    let mut event = String::new();
    for c in PAIR.captures_iter(rest).take(32) {
        let k = &c["k"];
        let v = c
            .name("q")
            .or_else(|| c.name("v"))
            .map_or("", |m| m.as_str());
        match k {
            "event" => event = v.to_owned(),
            "pusher" | "actor" | "user" => ev.user = Some(v.to_owned()),
            "ip" | "src_ip" => set_addr(ev, "src_ip", v),
            other => set_field(ev, &format!("forge.{other}"), v),
        }
    }
    if event.is_empty() {
        return false;
    }
    ev.kind = "forge".to_owned();
    if ev.process.is_none() {
        ev.process = Some("forge-audit".to_owned());
    }
    let flag = |k: &str| ev.fields.get(k).map(String::as_str) == Some("true");
    let (forced, deleted) = (flag("forge.forced"), flag("forge.deleted"));
    let name = match event.as_str() {
        "push" if deleted => "branch_deleted",
        "push" if forced => "force_push",
        "visibility" => "visibility_change",
        other => other,
    }
    .to_owned();
    if let Some(r) = ev.fields.get("forge.ref") {
        let branch = r.strip_prefix("refs/heads/").unwrap_or(r).to_owned();
        ev.fields.insert("forge.branch".into(), branch);
    }
    ev.action = Some(match name.as_str() {
        "push" | "force_push" | "branch_deleted" => "push".to_owned(),
        _ => "config_change".to_owned(),
    });
    if name == "force_push" || name == "branch_deleted" {
        raise(ev, Severity::Medium);
    }
    ev.fields.insert("forge.event".into(), name);
    true
}
