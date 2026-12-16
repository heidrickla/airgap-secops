//! Honeytoken generation. Every value is random and fake: the access keys,
//! passwords and private keys only look like the real thing, so a token
//! leaked in a backup or a screenshot gives nobody access to anything. What
//! makes a token alert is where it is planted (the agent watches the file)
//! and what it names (a canary DNS name, a canary URL on this server).

use crate::{DeceptionError, NewToken, Settings, URL_PATH};
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    /// An `~/.aws/credentials` file.
    Aws,
    /// A `.env` file with a database URL.
    Env,
    /// Something shaped like an OpenSSH private key, which is not one.
    SshKey,
    /// A kubeconfig with a bearer token.
    Kubeconfig,
    /// A DNS name under the canary zone; resolving it alerts.
    Dns,
    /// A URL on this server; fetching it alerts.
    Url,
    /// A document that fetches a canary URL when opened.
    Document,
}

impl TokenKind {
    pub const ALL: [TokenKind; 7] = [
        TokenKind::Aws,
        TokenKind::Env,
        TokenKind::SshKey,
        TokenKind::Kubeconfig,
        TokenKind::Dns,
        TokenKind::Url,
        TokenKind::Document,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TokenKind::Aws => "aws",
            TokenKind::Env => "env",
            TokenKind::SshKey => "ssh_key",
            TokenKind::Kubeconfig => "kubeconfig",
            TokenKind::Dns => "dns",
            TokenKind::Url => "url",
            TokenKind::Document => "document",
        }
    }

    pub fn parse(s: &str) -> Option<TokenKind> {
        TokenKind::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// Whether it is a file an agent can plant.
    pub fn is_file(self) -> bool {
        !matches!(self, TokenKind::Dns | TokenKind::Url)
    }

    /// Where an agent plants it when the operator names no path.
    pub fn default_path(self) -> &'static str {
        match self {
            TokenKind::Aws => "/root/.aws/credentials",
            TokenKind::Env => "/opt/app/.env",
            TokenKind::SshKey => "/root/.ssh/id_ed25519_deploy",
            TokenKind::Kubeconfig => "/root/.kube/config",
            TokenKind::Document => "/root/Documents/network-passwords.html",
            TokenKind::Dns | TokenKind::Url => "",
        }
    }

    /// The file name a download gets.
    pub fn file_name(self, format: Option<DocFormat>, label: &str) -> Option<String> {
        Some(match self {
            TokenKind::Aws => "credentials".into(),
            TokenKind::Env => ".env".into(),
            TokenKind::SshKey => "id_ed25519".into(),
            TokenKind::Kubeconfig => "config".into(),
            TokenKind::Document => {
                let stem: String = label
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() {
                            c.to_ascii_lowercase()
                        } else {
                            '-'
                        }
                    })
                    .collect();
                let stem = stem.trim_matches('-');
                let stem = if stem.is_empty() { "document" } else { stem };
                format!("{stem}.{}", format.unwrap_or(DocFormat::Html).as_str())
            }
            TokenKind::Dns | TokenKind::Url => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DocFormat {
    /// An HTML page that loads an image from the canary URL.
    Html,
    /// A Word document with a linked (remote) image on the canary URL.
    Docx,
}

impl DocFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            DocFormat::Html => "html",
            DocFormat::Docx => "docx",
        }
    }
    pub fn parse(s: &str) -> Option<DocFormat> {
        match s {
            "html" => Some(DocFormat::Html),
            "docx" => Some(DocFormat::Docx),
            _ => None,
        }
    }
}

/// What generation produced.
#[derive(Debug, Clone)]
pub(crate) struct Made {
    pub content: Vec<u8>,
    pub summary: String,
    pub dns_name: Option<String>,
    pub slug: Option<String>,
    pub format: Option<DocFormat>,
}

/// A host name, or a DNS name of several labels.
pub fn is_dns_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn random(alphabet: &[u8], n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rng().fill_bytes(&mut b);
    b.iter()
        .map(|x| alphabet[usize::from(*x) % alphabet.len()] as char)
        .collect()
}

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const MIXED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// A fresh name under the canary zone, `<prefix>-<random>.<zone>`.
fn canary_name(zone: &str, prefix: &str) -> String {
    format!("{prefix}-{}.{zone}", random(LOWER, 10))
}

fn need_zone(s: &Settings) -> Result<&str, DeceptionError> {
    s.dns_zone.as_deref().ok_or_else(|| {
        DeceptionError::Invalid(
            "DNS tokens need [deception] dns_zone in the server configuration".into(),
        )
    })
}

fn need_url(s: &Settings) -> Result<&str, DeceptionError> {
    s.url_base.as_deref().ok_or_else(|| {
        DeceptionError::Invalid(
            "URL tokens and documents need [deception] url_base in the server configuration".into(),
        )
    })
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub(crate) fn generate(n: &NewToken, s: &Settings) -> Result<Made, DeceptionError> {
    if n.format.is_some() && n.kind != TokenKind::Document {
        return Err(DeceptionError::Invalid(
            "format is for documents only".into(),
        ));
    }
    let plain = |content: String, summary: String, dns_name: Option<String>| Made {
        content: content.into_bytes(),
        summary,
        dns_name,
        slug: None,
        format: None,
    };
    Ok(match n.kind {
        TokenKind::Aws => {
            let key_id = format!("AKIA{}", random(UPPER, 16));
            let secret = random(MIXED, 40);
            plain(
                format!(
                    "[default]\naws_access_key_id = {key_id}\naws_secret_access_key = {secret}\nregion = us-east-1\n"
                ),
                key_id,
                None,
            )
        }
        TokenKind::Env => {
            let host = s.dns_zone.as_deref().map(|z| canary_name(z, "db"));
            let shown = host.clone().unwrap_or_else(|| "db-prod-01.internal".into());
            let password = random(MIXED, 20);
            plain(
                format!(
                    "# production settings\nAPP_ENV=production\nDATABASE_URL=postgres://app_rw:{password}@{shown}:5432/app\nSECRET_KEY_BASE={}\n",
                    random(LOWER, 64)
                ),
                format!("postgres://app_rw@{shown}"),
                host,
            )
        }
        TokenKind::SshKey => {
            // The header of the OpenSSH format, then random bytes: it reads
            // as a key in a listing and to a quick glance, and loads as none.
            let mut body = b"openssh-key-v1\0".to_vec();
            let mut rest = vec![0u8; 380];
            rand::rng().fill_bytes(&mut rest);
            body.extend(rest);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&body);
            let mut text = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"); // gitleaks:allow
            for chunk in b64.as_bytes().chunks(70) {
                text.push_str(std::str::from_utf8(chunk).unwrap_or_default());
                text.push('\n');
            }
            text.push_str("-----END OPENSSH PRIVATE KEY-----\n");
            let id = hex::encode(&body[15..21]);
            plain(text, format!("ssh key {id}"), None)
        }
        TokenKind::Kubeconfig => {
            let host = s.dns_zone.as_deref().map(|z| canary_name(z, "k8s-api"));
            let shown = host.clone().unwrap_or_else(|| "k8s-api.internal".into());
            let token = format!("eyJhbGciOiJSUzI1NiIsImtpZCI6Ij{}", random(MIXED, 120));
            plain(
                format!(
                    "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    insecure-skip-tls-verify: true\n    server: https://{shown}:6443\n  name: prod\ncontexts:\n- context:\n    cluster: prod\n    user: cluster-admin\n  name: prod\ncurrent-context: prod\nusers:\n- name: cluster-admin\n  user:\n    token: {token}\n"
                ),
                format!("https://{shown}:6443"),
                host,
            )
        }
        TokenKind::Dns => {
            let name = canary_name(need_zone(s)?, "files");
            plain(format!("{name}\n"), name.clone(), Some(name))
        }
        TokenKind::Url => {
            let base = need_url(s)?;
            let slug = random(LOWER, 24);
            let url = format!("{base}{URL_PATH}{slug}");
            Made {
                content: format!("{url}\n").into_bytes(),
                summary: url,
                dns_name: None,
                slug: Some(slug),
                format: None,
            }
        }
        TokenKind::Document => {
            let base = need_url(s)?;
            let slug = random(LOWER, 24);
            let url = format!("{base}{URL_PATH}{slug}");
            let format = n.format.unwrap_or(DocFormat::Html);
            let title = html_escape(n.label.trim());
            let content = match format {
                DocFormat::Html => format!(
                    "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title></head>\n<body>\n<h1>{title}</h1>\n<p>Internal use only. Do not forward.</p>\n<table>\n<tr><th>System</th><th>Account</th><th>Password</th></tr>\n<tr><td>Core switch</td><td>admin</td><td>{}</td></tr>\n<tr><td>Backup NAS</td><td>backup</td><td>{}</td></tr>\n<tr><td>Firewall</td><td>root</td><td>{}</td></tr>\n</table>\n<img src=\"{url}\" alt=\"\" width=\"1\" height=\"1\">\n</body></html>\n",
                    random(MIXED, 14),
                    random(MIXED, 14),
                    random(MIXED, 14)
                )
                .into_bytes(),
                DocFormat::Docx => crate::docx::docx_with_remote_image(n.label.trim(), &url),
            };
            Made {
                content,
                summary: url,
                dns_name: None,
                slug: Some(slug),
                format: Some(format),
            }
        }
    })
}
