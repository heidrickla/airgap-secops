//! The `[notify]` section of `config.toml`: the SMTP relay and the limits an
//! administrator cannot raise from the UI. Recipients, the trigger policy and
//! the spam guards are seeded from here on first start and then edited on
//! the Notifications page (they live in `notify_settings`).

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    /// Master switch. Off: nothing is queued or sent.
    pub enabled: bool,
    /// Where links in a mail point.
    pub base_url: String,
    /// First-start seed for the default recipient list.
    pub recipients: Vec<String>,
    /// First-start seed for the list that also gets critical mail.
    pub critical_recipients: Vec<String>,
    /// The relay; without one, mail is queued but not delivered.
    pub smtp: Option<SmtpConfig>,
    /// A mute with no expiry given lasts this long.
    pub mute_default_minutes: u32,
    /// No mute may last longer.
    pub mute_max_minutes: u32,
    /// Queued mails kept; past this the oldest non-urgent one is dropped.
    pub outbox_max: u32,
    /// Delivery attempts before a mail is marked failed.
    pub max_attempts: u32,
    /// Days of delivery log kept.
    pub log_days: u32,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        NotifyConfig {
            enabled: false,
            base_url: "https://secops.example".into(),
            recipients: Vec::new(),
            critical_recipients: Vec::new(),
            smtp: None,
            mute_default_minutes: 60,
            mute_max_minutes: 24 * 60,
            outbox_max: 1000,
            max_attempts: 8,
            log_days: 30,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    /// Plain connection upgraded with STARTTLS; refused when the server does not offer it.
    Starttls,
    /// TLS from the first byte (port 465).
    Tls,
    /// No TLS at all. Allowed only for a relay on a loopback address.
    Plain,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_security")]
    pub security: Security,
    /// PEM CA to trust in place of the built-in web roots.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub username: Option<String>,
    /// File holding the password, readable by its owner only. Never in config.
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// `Name <address>` or a bare address.
    pub from: String,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    /// Name sent in EHLO; the machine's host name by default.
    #[serde(default)]
    pub hello_name: Option<String>,
}

fn default_port() -> u16 {
    587
}

fn default_security() -> Security {
    Security::Starttls
}

fn default_timeout() -> u64 {
    30
}

/// Whether a host names the local machine.
pub fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// An address is accepted when lettre parses it and it carries no line break.
pub fn valid_address(s: &str) -> bool {
    !s.contains(['\r', '\n']) && s.trim().parse::<lettre::message::Mailbox>().is_ok()
}

impl NotifyConfig {
    /// Checks what the server must refuse to start with.
    pub fn validate(&self) -> Result<(), String> {
        if !self.base_url.starts_with("https://") && !self.base_url.starts_with("http://") {
            return Err("notify.base_url must be an http or https URL".into());
        }
        if self.base_url.contains(['"', '<', '>', ' ', '\r', '\n']) {
            return Err("notify.base_url has characters a URL cannot carry".into());
        }
        if !(1..=7 * 24 * 60).contains(&self.mute_max_minutes) {
            return Err("notify.mute_max_minutes must be between 1 and 10080".into());
        }
        if self.mute_default_minutes == 0 || self.mute_default_minutes > self.mute_max_minutes {
            return Err(
                "notify.mute_default_minutes must be between 1 and mute_max_minutes".into(),
            );
        }
        if !(1..=100_000).contains(&self.outbox_max) {
            return Err("notify.outbox_max must be between 1 and 100000".into());
        }
        if !(1..=50).contains(&self.max_attempts) {
            return Err("notify.max_attempts must be between 1 and 50".into());
        }
        if !(1..=3650).contains(&self.log_days) {
            return Err("notify.log_days must be between 1 and 3650".into());
        }
        for a in self.recipients.iter().chain(&self.critical_recipients) {
            if !valid_address(a) {
                return Err(format!("notify recipient {a:?} is not an email address"));
            }
        }
        if let Some(s) = &self.smtp {
            s.validate()?;
        }
        Ok(())
    }
}

impl SmtpConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.host.trim().is_empty() || self.host.contains(['/', ' ', '\r', '\n']) {
            return Err("notify.smtp.host must be a host name or address".into());
        }
        if self.security == Security::Plain && !is_loopback(&self.host) {
            return Err(
                "notify.smtp.security = \"plain\" is allowed only for a relay on loopback; \
                 use starttls or tls"
                    .into(),
            );
        }
        if !valid_address(&self.from) {
            return Err("notify.smtp.from is not an email address".into());
        }
        if self.username.is_some() != self.password_file.is_some() {
            return Err("notify.smtp.username and password_file go together".into());
        }
        if !(1..=600).contains(&self.timeout_seconds) {
            return Err("notify.smtp.timeout_seconds must be between 1 and 600".into());
        }
        Ok(())
    }

    /// Reads the password file. It must be readable by its owner only; the
    /// value is never logged, and errors name the file, not its content.
    pub fn read_password(&self) -> Result<Option<String>, String> {
        let Some(p) = &self.password_file else {
            return Ok(None);
        };
        read_private_file(p).map(Some)
    }
}

/// Reads a secret file whose mode gives nothing to group or others.
pub fn read_private_file(p: &Path) -> Result<String, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta =
            std::fs::metadata(p).map_err(|e| format!("password file {}: {e}", p.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "password file {} has mode {mode:o}; make it 0600 or 0400 (owner only)",
                p.display()
            ));
        }
    }
    let s =
        std::fs::read_to_string(p).map_err(|e| format!("password file {}: {e}", p.display()))?;
    let s = s.trim_end_matches(['\r', '\n']).to_owned();
    if s.is_empty() {
        return Err(format!("password file {} is empty", p.display()));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smtp(host: &str, security: Security) -> SmtpConfig {
        SmtpConfig {
            host: host.into(),
            port: 25,
            security,
            ca_file: None,
            username: None,
            password_file: None,
            from: "soc@example.org".into(),
            timeout_seconds: 10,
            hello_name: None,
        }
    }

    #[test]
    fn plain_is_refused_unless_the_relay_is_on_loopback() {
        assert!(smtp("127.0.0.1", Security::Plain).validate().is_ok());
        assert!(smtp("localhost", Security::Plain).validate().is_ok());
        assert!(smtp("[::1]", Security::Plain).validate().is_ok());
        assert!(smtp("smtp.gmail.com", Security::Plain).validate().is_err());
        assert!(smtp("10.0.10.9", Security::Plain).validate().is_err());
        assert!(
            smtp("smtp.gmail.com", Security::Starttls)
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn defaults_are_off_and_parse_from_an_empty_section() {
        let c: NotifyConfig = toml_like("");
        assert!(!c.enabled);
        assert!(c.smtp.is_none());
        assert_eq!(c.mute_max_minutes, 1440);
        assert_eq!(c.mute_default_minutes, 60);
        assert!(c.validate().is_ok());
    }

    fn toml_like(s: &str) -> NotifyConfig {
        serde_json::from_str(if s.is_empty() { "{}" } else { s }).unwrap()
    }

    #[test]
    fn addresses_with_line_breaks_are_refused() {
        assert!(valid_address("alice@example.org"));
        assert!(valid_address("SOC <soc@example.org>"));
        assert!(!valid_address("a@example.org\r\nBcc: x@evil.example"));
        assert!(!valid_address("not an address"));
    }

    #[test]
    fn a_password_file_readable_by_others_is_refused_and_its_value_never_shown() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("pw");
        std::fs::write(&p, "fake-password-123\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            let e = read_private_file(&p).unwrap_err();
            assert!(e.contains("644") && !e.contains("fake-password"));
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(read_private_file(&p).unwrap(), "fake-password-123");
    }
}
