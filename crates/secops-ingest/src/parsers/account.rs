use super::{Parser, re};
use crate::fields::raise;
use regex::Regex;
use secops_core::{Event, Severity};
use std::sync::LazyLock;

/// Local account and group changes from shadow-utils.
pub struct Account;

static USERADD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^new user: name=(?P<name>[^,\s]+)(?:, UID=(?P<uid>\d+))?(?:, GID=(?P<gid>\d+))?(?:, home=(?P<home>[^,]+))?(?:, shell=(?P<shell>\S+))?",
    )
});
static GROUP_ADD: LazyLock<Regex> =
    LazyLock::new(|| re(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"));
static GPASSWD: LazyLock<Regex> =
    LazyLock::new(|| re(r"^user (?P<user>\S+) added by (?P<by>\S+) to group (?P<group>\S+)"));

impl Parser for Account {
    fn name(&self) -> &'static str {
        "account"
    }

    fn matches_program(&self, program: &str) -> bool {
        matches!(program, "useradd" | "adduser" | "usermod" | "gpasswd")
    }

    fn parse(&self, ev: &mut Event) -> bool {
        let msg = ev.message.clone();
        if let Some(c) = USERADD.captures(&msg) {
            ev.action = Some("account_created".to_owned());
            ev.user = Some(c["name"].to_owned());
            for (key, grp) in [
                ("account.uid", "uid"),
                ("account.gid", "gid"),
                ("account.home", "home"),
                ("account.shell", "shell"),
            ] {
                if let Some(v) = c.name(grp) {
                    ev.fields.insert(key.into(), v.as_str().to_owned());
                }
            }
            raise(ev, Severity::Low);
            ev.kind = "account".to_owned();
            return true;
        }
        let (user, group) = if let Some(c) = GROUP_ADD.captures(&msg) {
            (c["user"].to_owned(), c["group"].to_owned())
        } else if let Some(c) = GPASSWD.captures(&msg) {
            ev.fields
                .insert("account.changed_by".into(), c["by"].to_owned());
            (c["user"].to_owned(), c["group"].to_owned())
        } else {
            return false;
        };
        ev.action = Some("config_change".to_owned());
        ev.user = Some(user);
        if matches!(group.as_str(), "sudo" | "wheel" | "admin" | "root") {
            raise(ev, Severity::Medium);
        }
        ev.fields.insert("account.group".into(), group);
        ev.kind = "account".to_owned();
        true
    }
}
