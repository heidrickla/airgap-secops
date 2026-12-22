//! SMTP delivery on lettre with rustls. STARTTLS is required by default
//! (lettre refuses to go on when the server does not offer it), implicit TLS
//! is the other choice, and plain is accepted only for a relay on loopback.

use crate::config::{Security, SmtpConfig};
use crate::outbox::{Mailer, OutMail, SendError};
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{Message, SmtpTransport, Transport};
use std::time::Duration;

pub struct SmtpMailer {
    transport: SmtpTransport,
}

impl std::fmt::Debug for SmtpMailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SmtpMailer")
    }
}

impl SmtpMailer {
    /// Builds the transport. The password comes from the root-only file the
    /// config names; it is held by lettre and never logged.
    pub fn new(cfg: &SmtpConfig) -> Result<Self, String> {
        cfg.validate()?;
        let password = cfg.read_password()?;
        secops_tls::install();
        let tls_params = || -> Result<TlsParameters, String> {
            let mut b = TlsParameters::builder(
                cfg.host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned(),
            );
            if let Some(ca) = &cfg.ca_file {
                let pem = std::fs::read(ca)
                    .map_err(|e| format!("notify.smtp.ca_file {}: {e}", ca.display()))?;
                let cert = Certificate::from_pem(&pem)
                    .map_err(|e| format!("notify.smtp.ca_file {}: {e}", ca.display()))?;
                b = b.add_root_certificate(cert);
            }
            b.build_rustls()
                .map_err(|e| format!("TLS setup for {}: {e}", cfg.host))
        };
        let tls = match cfg.security {
            Security::Starttls => Tls::Required(tls_params()?),
            Security::Tls => Tls::Wrapper(tls_params()?),
            Security::Plain => Tls::None,
        };
        let mut b = SmtpTransport::builder_dangerous(cfg.host.as_str())
            .port(cfg.port)
            .tls(tls)
            .timeout(Some(Duration::from_secs(cfg.timeout_seconds)));
        if let Some(h) = &cfg.hello_name {
            b = b.hello_name(ClientId::Domain(h.clone()));
        }
        if let (Some(u), Some(p)) = (&cfg.username, password) {
            b = b.credentials(Credentials::new(u.clone(), p));
        }
        Ok(SmtpMailer {
            transport: b.build(),
        })
    }
}

/// Builds the MIME message: plain text and HTML alternatives.
pub fn message(mail: &OutMail) -> Result<Message, SendError> {
    let bad = |m: String| SendError {
        permanent: true,
        message: m,
    };
    let from: Mailbox = mail
        .from
        .parse()
        .map_err(|e| bad(format!("from address: {e}")))?;
    let mut b = Message::builder()
        .from(from)
        .subject(crate::render::header_safe(&mail.subject, 200))
        .message_id(Some(format!("<{}@airgap-secops>", mail.id)));
    if mail.to.is_empty() {
        return Err(bad("no recipients".into()));
    }
    for r in &mail.to {
        let mb: Mailbox = r
            .parse()
            .map_err(|e| bad(format!("recipient {r:?}: {e}")))?;
        b = b.to(mb);
    }
    b.multipart(MultiPart::alternative_plain_html(
        mail.text.clone(),
        mail.html.clone(),
    ))
    .map_err(|e| bad(format!("building the message: {e}")))
}

impl Mailer for SmtpMailer {
    fn send(&self, mail: &OutMail) -> Result<(), SendError> {
        let msg = message(mail)?;
        self.transport
            .send(&msg)
            .map(|_| ())
            .map_err(|e| SendError {
                // A missing STARTTLS (a client error), a failed TLS check and a 5xx
                // will not fix themselves; connection trouble and 4xx are retried.
                permanent: e.is_permanent() || e.is_client() || e.is_tls(),
                message: e.to_string(),
            })
    }
}
