//! Use the same name and certificate for setup, the browser and local readiness checks.
use anyhow::{Context, Result, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::{client::verify_server_name, server::ParsedCertificate, sign::CertifiedKey};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::time::Duration;
use time::OffsetDateTime;
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
pub(super) struct Address {
    pub host: String,
    pub listen: SocketAddr,
}

impl Address {
    pub fn parse(input: &str, port: u16) -> Result<Self> {
        ensure!(port != 0, "Choose a port from 1 to 65535.");
        let host = input.to_ascii_lowercase();
        let ip = match host.parse::<IpAddr>() {
            Ok(ip) => {
                ensure!(
                    !ip.is_unspecified() && !ip.is_multicast() && ip != Ipv4Addr::BROADCAST,
                    "Use this server's own address, for example 192.0.2.10."
                );
                ip
            }
            Err(_) => {
                ensure!(
                    host.len() <= 253
                        && host.split('.').all(|part| (1..=63).contains(&part.len())
                            && !part.starts_with('-')
                            && !part.ends_with('-')
                            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
                        && host
                            .split('.')
                            .next_back()
                            .is_some_and(|s| s.bytes().any(|b| b.is_ascii_alphabetic())),
                    "Enter just a name or IP, for example secops.example.org or 192.0.2.10."
                );
                ensure!(
                    reqwest::Url::parse(&format!("https://{host}"))
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .as_deref()
                        == Some(&host),
                    "Use a valid DNS name for this server."
                );
                if host == "localhost" {
                    Ipv4Addr::LOCALHOST.into()
                } else {
                    Ipv4Addr::UNSPECIFIED.into()
                }
            }
        };
        Ok(Self {
            host,
            listen: SocketAddr::new(ip, port),
        })
    }

    pub fn url(&self) -> String {
        let name = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.listen.port() {
            443 => format!("https://{name}"),
            port => format!("https://{name}:{port}"),
        }
    }

    pub fn available(&self) -> Result<()> {
        TcpListener::bind(self.listen).with_context(|| format!("Cannot listen on {}. Use an address on this server and a free port, for example 8443.", self.listen))?;
        Ok(())
    }
}

// Existing appliance configurations predate browser_host. Use an exact name
// from the installed certificate without changing those configurations.
pub(super) fn certificate_host(path: &std::path::Path) -> Option<String> {
    use x509_parser::extensions::GeneralName;
    if !path.is_absolute() || !path.is_file() || path.metadata().ok()?.len() > 1024 * 1024 {
        return None;
    }
    let cert = CertificateDer::from_pem_file(path).ok()?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&cert).ok()?;
    let names = parsed.subject_alternative_name().ok()??;
    names.value.general_names.iter().find_map(|name| {
        let host = match name {
            GeneralName::DNSName(s) => s.to_string(),
            GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                Ipv4Addr::from(<[u8; 4]>::try_from(*bytes).ok()?).to_string()
            }
            GeneralName::IPAddress(bytes) if bytes.len() == 16 => {
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*bytes).ok()?).to_string()
            }
            _ => return None,
        };
        Address::parse(&host, 443).ok().map(|a| a.host)
    })
}

pub(super) struct Pair {
    pub pem: String,
    pub key: Zeroizing<String>,
}

impl Pair {
    pub fn generate(host: &str) -> Result<Self> {
        // A single-use issuer avoids trusting a permanent CA key on the host.
        let mut server = CertificateParams::new(vec![host.to_owned()])?;
        let now = OffsetDateTime::now_utc();
        server.not_before = now - time::Duration::minutes(5);
        server.not_after = now + time::Duration::days(365);
        server.distinguished_name = DistinguishedName::new();
        server
            .distinguished_name
            .push(DnType::CommonName, "Airgap SecOps");
        server.key_usages.push(KeyUsagePurpose::DigitalSignature);
        server
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        server.use_authority_key_identifier_extension = true;
        let mut ca = CertificateParams::default();
        ca.not_before = server.not_before;
        ca.not_after = server.not_after;
        ca.distinguished_name = DistinguishedName::new();
        ca.distinguished_name
            .push(DnType::CommonName, "Airgap SecOps setup");
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages.push(KeyUsagePurpose::KeyCertSign);
        let signing = KeyPair::generate()?;
        let issuer = ca.self_signed(&signing)?;
        let key = KeyPair::generate()?;
        let cert = server.signed_by(&key, &Issuer::new(ca, signing))?;
        Ok(Self {
            pem: cert.pem() + issuer.pem().as_str(),
            key: Zeroizing::new(key.serialize_pem()),
        })
    }

    pub fn inspect(&self, address: &Address) -> Result<Probe> {
        ensure!(
            !self.pem.contains("PRIVATE KEY"),
            "Choose a certificate file without private keys."
        );
        let chain =
            CertificateDer::pem_slice_iter(self.pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
        let leaf = chain.first().context("No PEM certificate in this file.")?;
        let key = PrivateKeyDer::from_pem_slice(self.key.as_bytes())
            .context("Choose an unencrypted PEM key file.")?;
        let pair = CertifiedKey::from_der(
            chain.clone(),
            key,
            rustls::crypto::CryptoProvider::get_default().context("TLS provider unavailable")?,
        )
        .context("Check that the private key matches the certificate.")?;
        pair.keys_match()?;
        let name = ServerName::try_from(address.host.as_str())?;
        verify_server_name(&ParsedCertificate::try_from(leaf)?, &name)
            .with_context(|| format!("The certificate does not cover {}.", address.host))?;
        let (_, parsed) = x509_parser::parse_x509_certificate(leaf)
            .map_err(|_| anyhow::anyhow!("Cannot read this certificate."))?;
        ensure!(
            parsed.validity().is_valid(),
            "Certificate outside its validity period. Check the server clock and certificate dates."
        );
        let expires = parsed.validity().not_after.to_datetime().date();
        let digest = hex::encode_upper(Sha256::digest(leaf));
        let mut dest = address.listen;
        if dest.ip().is_unspecified() {
            dest.set_ip(if dest.is_ipv6() {
                std::net::Ipv6Addr::LOCALHOST.into()
            } else {
                Ipv4Addr::LOCALHOST.into()
            });
        }
        // Connect locally even when DNS has not been set up yet.
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .tls_info(true)
            .timeout(Duration::from_secs(3))
            .resolve(&address.host, dest);
        if let Some(issuer) = chain.last() {
            client = client.add_root_certificate(reqwest::Certificate::from_der(issuer)?);
        }
        Ok(Probe {
            url: address.url(),
            digest,
            expires,
            client: client.build()?,
        })
    }
}

pub(super) struct Probe {
    url: String,
    digest: String,
    expires: time::Date,
    client: reqwest::Client,
}

impl Probe {
    async fn get(&self, path: &str, expected: u16) -> Result<reqwest::Response> {
        let res = self
            .client
            .get(format!("{}{path}", self.url))
            .send()
            .await?;
        let cert = res
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|t| t.peer_certificate())
            .context("Missing HTTPS certificate.")?;
        ensure!(
            hex::encode_upper(Sha256::digest(cert)) == self.digest,
            "A different certificate is being served."
        );
        ensure!(
            res.status().as_u16() == expected,
            "{path} returned {} instead of {expected}.",
            res.status()
        );
        Ok(res)
    }

    async fn check(&self) -> Result<()> {
        let health: serde_json::Value = self.get("/api/updates/health", 200).await?.json().await?;
        ensure!(
            health["status"] == "ok" && health["db"] == true && health["store"] == true,
            "Check the database and event storage."
        );
        ensure!(
            health["version"] == env!("CARGO_PKG_VERSION"),
            "The running version differs from the installed package. Restart airgap-secops when ready."
        );
        let login = self.get("/login.html", 200).await?.text().await?;
        ensure!(
            login.contains("id=\"login\"") && login.contains("name=\"password\""),
            "The sign-in form is missing."
        );
        self.get("/api/me", 401).await?;
        Ok(())
    }

    pub fn wait(&self) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            match runtime.block_on(self.check()) {
                Ok(()) => return Ok(()),
                Err(e) if std::time::Instant::now() >= deadline => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(400)),
            }
        }
    }

    pub fn describe(&self) {
        println!("Open {} in your browser.", self.url);
        println!(
            "Certificate SHA-256  {}\nValid through {} UTC",
            self.digest, self.expires
        );
        println!(
            "If your browser shows a warning, compare the certificate fingerprint here before signing in."
        );
        if self.expires <= OffsetDateTime::now_utc().date() + time::Duration::days(30) {
            println!("Renew soon with sudo airgap-secops setup --https.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_hosts_reject_urls_wildcards_and_ambiguous_addresses() {
        for input in [
            "",
            ":",
            "http://example.org",
            "192.168.1",
            "1234",
            "0x7f000001",
            "x:443",
            "x y",
            "-x",
            "foo..bar",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "host\nfoo",
        ] {
            assert!(Address::parse(input, 443).is_err(), "{input}");
        }
        assert!(Address::parse("example.org", 0).is_err());
        assert_eq!(
            Address::parse("SecOps.EXAMPLE.org", 443).unwrap().url(),
            "https://secops.example.org"
        );
        assert_eq!(
            Address::parse("::1", 8443).unwrap().url(),
            "https://[::1]:8443"
        );
        assert!(
            Address::parse("localhost", 8443)
                .unwrap()
                .listen
                .ip()
                .is_loopback()
        );
    }

    #[test]
    fn older_configurations_can_use_an_exact_certificate_name() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        for name in ["secops.example.org", "192.0.2.10", "2001:db8::f"] {
            std::fs::write(&cert, Pair::generate(name).unwrap().pem).unwrap();
            assert_eq!(certificate_host(&cert).as_deref(), Some(name));
        }
        std::fs::write(&cert, "not a certificate").unwrap();
        assert!(certificate_host(&cert).is_none());
    }

    #[test]
    fn certificate_covers_only_the_requested_name_and_matches_its_key() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let address = Address::parse("secops.example.org", 443).unwrap();
        let mut pair = Pair::generate(&address.host).unwrap();
        assert!(pair.inspect(&address).is_ok());
        assert!(
            pair.inspect(&Address::parse("other.example.org", 443).unwrap())
                .is_err()
        );
        pair.key = Pair::generate(&address.host).unwrap().key;
        assert!(pair.inspect(&address).is_err());
    }
}
