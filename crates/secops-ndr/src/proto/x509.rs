//! The server certificate summary an analyst needs: subject, issuer,
//! validity, SHA-256 of the DER, DNS names, and whether it signs itself.

use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_parser::extensions::GeneralName;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    pub not_before: Option<OffsetDateTime>,
    pub not_after: Option<OffsetDateTime>,
    pub sha256: String,
    pub self_signed: bool,
    pub dns_names: Vec<String>,
}

pub fn summarize(der: &[u8]) -> Option<CertSummary> {
    let sha256 = hex::encode(Sha256::digest(der));
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let ts = |t: i64| OffsetDateTime::from_unix_timestamp(t).ok();
    let mut dns_names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n {
                dns_names.push(d.to_ascii_lowercase());
                if dns_names.len() >= 32 {
                    break;
                }
            }
        }
    }
    Some(CertSummary {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: ts(cert.validity().not_before.timestamp()),
        not_after: ts(cert.validity().not_after.timestamp()),
        sha256,
        self_signed: cert.subject().as_raw() == cert.issuer().as_raw(),
        dns_names,
    })
}

/// The common name in an RFC 4514 style subject such as `CN=a.example, O=x`.
pub fn common_name(subject: &str) -> Option<&str> {
    subject
        .split(',')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("CN=").or_else(|| p.strip_prefix("cn=")))
}

/// Whether a certificate name (possibly `*.example.com`) covers `host`.
pub fn name_covers(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match p.strip_prefix("*.") {
        Some(rest) => h
            .split_once('.')
            .is_some_and(|(label, tail)| !label.is_empty() && tail == rest),
        None => p == h,
    }
}

/// Whether the certificate's DNS names, or its CN when it has none, cover the server name.
pub fn matches_server_name(server_name: &str, subject: &str, dns_names: &[String]) -> bool {
    if dns_names.is_empty() {
        common_name(subject).is_some_and(|cn| name_covers(cn, server_name))
    } else {
        dns_names.iter().any(|n| name_covers(n, server_name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_cover_one_label() {
        assert!(name_covers("*.example.com", "www.example.com"));
        assert!(!name_covers("*.example.com", "a.b.example.com"));
        assert!(!name_covers("*.example.com", "example.com"));
        assert!(name_covers("Example.com", "example.COM"));
        assert!(matches_server_name(
            "x.example.org",
            "CN=x.example.org, O=Lab",
            &[]
        ));
        assert!(!matches_server_name(
            "evil.example",
            "CN=x",
            &["good.example".into()]
        ));
    }

    #[test]
    fn garbage_is_not_a_certificate() {
        assert!(summarize(b"definitely not DER").is_none());
        assert!(summarize(&[]).is_none());
    }
}
