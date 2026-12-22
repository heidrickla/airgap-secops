//! Joining a server from the computer itself: the questions both installers share, each
//! answered by the server before anything on this computer changes, and what goes wrong said
//! in one sentence.

use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail};
use secops_core::agent::EnrollResponse;
use zeroize::Zeroizing;

use crate::identity::{Host, Identity};
use crate::transport::{HttpError, Server, Transport, status_of};

/// How often a refused token may be typed again.
const TRIES: usize = 3;

#[derive(Debug, Clone, Default, clap::Args)]
pub struct JoinArgs {
    /// The server's address, https://host:port. Not needed when this computer already has one.
    #[arg(long)]
    pub server_url: Option<String>,
    /// The CA certificate (PEM) the server's certificate must come from. Without it, only
    /// publicly trusted certificates are accepted.
    #[arg(long)]
    pub ca_file: Option<PathBuf>,
    /// Read the enrollment token from this file instead of asking for it.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Make the changes without asking.
    #[arg(short, long)]
    pub yes: bool,
}

/// What an earlier install left.
#[derive(Debug, Clone)]
pub struct Earlier {
    pub url: String,
    pub ca_file: Option<PathBuf>,
}

/// A server that answered, and whether it knows this computer.
pub struct Joined {
    pub transport: Transport,
    /// The CA to keep, when the server's certificate needs one.
    pub ca: Option<String>,
    pub known: bool,
}

impl JoinArgs {
    /// Reaches the server, and signs in with the identity in `state` if there is one. An error
    /// is a sentence for the person at this computer.
    pub async fn join(&self, earlier: Option<&Earlier>, state: &Path) -> anyhow::Result<Joined> {
        let url = self
            .server_url
            .as_deref()
            .or(earlier.map(|e| e.url.as_str()))
            .ok_or_else(|| {
                anyhow!("give the server's address with --server-url, or copy the command from Endpoints in the console")
            })?;
        let server = Server::parse(url)?;
        let same = earlier
            .and_then(|e| Server::parse(&e.url).ok())
            .is_some_and(|was| was == server);
        // A CA from before goes with its server only; an address given anew comes with its own.
        let ca_file = self.ca_file.as_deref().or(earlier
            .filter(|_| same && self.server_url.is_none())
            .and_then(|e| e.ca_file.as_deref()));
        let ca = ca_file
            .map(|p| std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display())))
            .transpose()?;
        let transport = Transport::new(server, ca.as_deref().map(str::as_bytes))
            .with_context(|| ca_file.unwrap_or(Path::new("")).display().to_string())?;
        transport.reach().await?;

        // The identity is shown only to the server it came from.
        let known = match Identity::load(state)?.filter(|_| same) {
            None => false,
            Some(id) => {
                transport.set_identity(&id.agent_id, &id.secret);
                match transport.policy().await {
                    Ok(_) => true,
                    Err(e) if status_of(&e) == Some(401) => false,
                    Err(e) => bail!(explain(&transport.server, &e)),
                }
            }
        };
        Ok(Joined {
            transport,
            ca,
            known,
        })
    }

    /// Enrolls with the token from the file, or as typed; a mistyped one is asked for again.
    pub async fn enroll(&self, joined: &Joined, host: &Host) -> anyhow::Result<EnrollResponse> {
        let mut tries = 0;
        loop {
            tries += 1;
            let token = match &self.token_file {
                Some(p) => std::fs::read_to_string(p)
                    .map(Zeroizing::new)
                    .with_context(|| format!("reading the token file {}", p.display()))?,
                None => rpassword::prompt_password(
                    "Enrollment token from the console (hidden as you paste it; Enter alone stops): ",
                )
                .map(Zeroizing::new)
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::Interrupted => anyhow!("stopped at the enrollment token"),
                    _ => anyhow!("the token cannot be typed here; run this in a terminal, or name a file that holds it with --token-file: {e}"),
                })?,
            };
            if token.trim().is_empty() {
                bail!("no enrollment token was given");
            }
            match joined
                .transport
                .enroll(&host.clone().request(token.trim()))
                .await
            {
                Ok(r) => return Ok(r),
                Err(e) if status_of(&e) == Some(401) => {
                    let why = "The server did not accept this token: it is mistyped, already used, expired or revoked.";
                    if self.token_file.is_some() || tries == TRIES {
                        bail!("{why} Create a new one under Endpoints in the console");
                    }
                    println!("{why}");
                }
                Err(e) => bail!(explain(&joined.transport.server, &e)),
            }
        }
    }
}

impl Transport {
    /// Whether an Airgap SecOps server answers at the address, with a certificate this computer
    /// may trust; if not, why, in one sentence.
    pub async fn reach(&self) -> anyhow::Result<()> {
        let s = &self.server;
        if s.addresses().await.unwrap_or_default().is_empty() {
            bail!(
                "this computer cannot find a computer named {}; check the address, or this computer's DNS",
                s.host
            );
        }
        let health: serde_json::Value = self
            .get_json("/api/updates/health")
            .await
            .map_err(|e| anyhow!(explain(s, &e)))?;
        if health["version"].is_string() {
            Ok(())
        } else {
            Err(anyhow!(explain(s, &anyhow!("no version"))))
        }
    }
}

/// Why a request failed, as one sentence for the person at this computer.
pub fn explain(s: &Server, e: &anyhow::Error) -> String {
    if let Some(HttpError(status, why)) = e.downcast_ref() {
        return match status {
            404 => format!(
                "{} answers, but it is not an Airgap SecOps server that takes agents; check the address and port",
                s.url
            ),
            _ => format!("the server at {} answered {status}: {why}", s.url),
        };
    }
    for cause in e.chain() {
        // An io::Error's source skips the error it wraps, and hyper wraps one in another.
        let mut io = cause.downcast_ref::<std::io::Error>();
        let mut tls = cause.downcast_ref::<rustls::Error>();
        while let Some(inner) = io.and_then(std::io::Error::get_ref) {
            tls = inner.downcast_ref().or(tls);
            match inner.downcast_ref() {
                Some(e) => io = Some(e),
                None => break,
            }
        }
        if let Some(tls) = tls {
            return certificate(s, tls);
        }
        match io.map(std::io::Error::kind) {
            Some(std::io::ErrorKind::ConnectionRefused) => {
                return format!(
                    "nothing answers on port {} of {}; check the address and port, and that the server is running",
                    s.port, s.host
                );
            }
            Some(
                std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::TimedOut,
            ) => return silent(s),
            _ => {}
        }
    }
    match e.downcast_ref::<reqwest::Error>() {
        Some(r) if r.is_timeout() => silent(s),
        Some(r) if r.is_connect() || r.is_request() => {
            format!("the connection to {} failed: {:#}", s.url, e)
        }
        _ => format!(
            "{} answers, but not as an Airgap SecOps server; check the address and port",
            s.url
        ),
    }
}

fn silent(s: &Server) -> String {
    format!(
        "{} does not answer on port {}; check the address, and that no firewall between this computer and the server blocks that port",
        s.host, s.port
    )
}

fn certificate(s: &Server, e: &rustls::Error) -> String {
    use rustls::CertificateError as C;
    let rustls::Error::InvalidCertificate(why) = e else {
        return format!("{} does not answer with HTTPS ({e}); check the port", s.url);
    };
    match why {
        C::NotValidForName | C::NotValidForNameContext { .. } => format!(
            "the server's certificate is not for the name {}; use the address the certificate was made for, the one in the console's command",
            s.host
        ),
        C::Expired | C::ExpiredContext { .. } => {
            "the server's certificate has expired; renew it on the server with: sudo airgap-secops setup --https".into()
        }
        C::NotValidYet | C::NotValidYetContext { .. } => {
            "the server's certificate is not valid yet; check this computer's clock".into()
        }
        _ => format!(
            "this computer does not trust the certificate of {}; copy a new command from the console, which brings the server's current CA certificate ({why})",
            s.host
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use std::net::SocketAddr;

    /// A server with a certificate for `names`; returns its port and CA.
    async fn server(names: &[&str], app: axum::Router) -> (u16, String) {
        secops_tls::install();
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let ck = rcgen::generate_simple_self_signed(names).unwrap();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
            ck.cert.pem().into_bytes(),
            ck.signing_key.serialize_pem().into_bytes(),
        )
        .await
        .unwrap();
        let handle = axum_server::Handle::new();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        tokio::spawn(
            axum_server::bind_rustls(any, tls)
                .handle(handle.clone())
                .serve(app.into_make_service()),
        );
        (handle.listening().await.unwrap().port(), ck.cert.pem())
    }

    fn app() -> axum::Router {
        axum::Router::new()
            .route(
                "/api/updates/health",
                get(|| async { axum::Json(serde_json::json!({"version": "0.3.0"})) }),
            )
            .route(
                "/api/agent/enroll",
                post(|| async { (axum::http::StatusCode::UNAUTHORIZED, "{\"error\":\"no\"}") }),
            )
    }

    async fn why(url: String, ca: Option<&str>, dir: &Path) -> String {
        let ca_file = ca.map(|pem| {
            std::fs::write(dir.join("given.pem"), pem).unwrap();
            dir.join("given.pem")
        });
        let args = JoinArgs {
            server_url: Some(url),
            ca_file,
            ..Default::default()
        };
        match args.join(None, dir).await {
            Ok(_) => "joined".into(),
            Err(e) => format!("{e:#}"),
        }
    }

    #[tokio::test]
    async fn a_wrong_address_or_certificate_is_one_clear_sentence() {
        let d = tempfile::tempdir().unwrap();
        let (port, ca) = server(&["localhost"], app()).await;
        let at = |host: &str| format!("https://{host}:{port}");
        assert_eq!(why(at("localhost"), Some(&ca), d.path()).await, "joined");
        let (_, other) = server(&["localhost"], app()).await;
        let (plain, plain_ca) = server(&["localhost"], axum::Router::new()).await;
        for (url, ca, says) in [
            (at("localhost"), None, "does not trust the certificate"),
            (
                at("localhost"),
                Some(&other),
                "does not trust the certificate",
            ),
            (at("127.0.0.1"), Some(&ca), "is not for the name 127.0.0.1"),
            (
                at("nowhere.invalid"),
                Some(&ca),
                "cannot find a computer named",
            ),
            (
                "https://127.0.0.1:1".into(),
                Some(&ca),
                "nothing answers on port 1",
            ),
            (
                format!("https://localhost:{plain}"),
                Some(&plain_ca),
                "not an Airgap SecOps server",
            ),
            ("http://localhost".into(), None, "must start with https://"),
            (
                at("localhost"),
                Some(&"nonsense".to_owned()),
                "not a PEM certificate",
            ),
        ] {
            let got = why(url.clone(), ca.map(String::as_str), d.path()).await;
            assert!(got.contains(says), "{url}: {got}");
            assert!(!got.contains('\n'), "{got}");
        }
    }

    #[tokio::test]
    async fn an_identity_is_shown_only_to_the_server_it_came_from() {
        let d = tempfile::tempdir().unwrap();
        let id = Identity {
            agent_id: "a".into(),
            secret: "s".into(),
        };
        std::fs::write(d.path().join(crate::identity::IDENTITY), id.text().unwrap()).unwrap();
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = seen.clone();
        let (port, ca) = server(
            &["localhost"],
            app().route(
                "/api/agent/policy",
                get(move || async move {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    axum::Json(serde_json::json!({"policy_version": "1"}))
                }),
            ),
        )
        .await;
        std::fs::write(d.path().join("ca.pem"), &ca).unwrap();
        let args = JoinArgs {
            server_url: Some(format!("https://localhost:{port}/")),
            ca_file: Some(d.path().join("ca.pem")),
            ..Default::default()
        };
        let mut was = Earlier {
            url: "https://elsewhere.example:8443".into(),
            ca_file: None,
        };
        assert!(!args.join(Some(&was), d.path()).await.unwrap().known);
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
        was.url = format!("https://localhost:{port}");
        assert!(args.join(Some(&was), d.path()).await.unwrap().known);

        let token = d.path().join("token");
        std::fs::write(&token, "spent\n").unwrap();
        let args = JoinArgs {
            token_file: Some(token),
            ..args
        };
        let joined = args.join(None, d.path()).await.unwrap();
        let host = Host {
            hostname: "h".into(),
            machine_id: "m".into(),
            os: "o".into(),
            kernel: "k".into(),
        };
        let e = args.enroll(&joined, &host).await.unwrap_err().to_string();
        assert!(e.contains("did not accept this token"), "{e}");
    }
}
