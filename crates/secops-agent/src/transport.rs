//! HTTPS to the SOC server: enrollment, heartbeats, events, results and
//! uploads. The server's address can be pinned, so the agent still reaches
//! it while isolation blocks DNS.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::RwLock;
use std::time::Duration;

use anyhow::{Context, bail};
use secops_core::Event;
use secops_core::agent::{
    AUTH_SCHEME, CommandResult, EnrollRequest, EnrollResponse, Heartbeat, HeartbeatResponse, Policy,
};
use serde::de::DeserializeOwned;

use crate::config::AgentConfig;

/// An HTTP status the server answered with.
#[derive(Debug)]
pub struct HttpError(pub u16, pub String);

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the server answered {}: {}", self.0, self.1)
    }
}

impl std::error::Error for HttpError {}

pub fn status_of(e: &anyhow::Error) -> Option<u16> {
    e.downcast_ref::<HttpError>().map(|h| h.0)
}

pub struct Transport {
    base: String,
    host: String,
    ca: Option<reqwest::Certificate>,
    client: RwLock<reqwest::Client>,
    auth: RwLock<Option<String>>,
}

fn build(
    ca: Option<&reqwest::Certificate>,
    pin: Option<(&str, &[SocketAddr])>,
) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .user_agent(concat!("airgap-agent/", env!("CARGO_PKG_VERSION")))
        .https_only(true);
    if let Some(ca) = ca {
        b = b
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca.clone());
    }
    if let Some((host, addrs)) = pin {
        b = b.resolve_to_addrs(host, addrs);
    }
    Ok(b.build()?)
}

impl Transport {
    pub fn new(cfg: &AgentConfig) -> anyhow::Result<Transport> {
        let ca = match &cfg.ca_file {
            Some(p) => {
                let pem = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
                Some(
                    reqwest::Certificate::from_pem(&pem)
                        .context("ca_file is not a PEM certificate")?,
                )
            }
            None => None,
        };
        let client = build(ca.as_ref(), None)?;
        Ok(Transport {
            base: cfg.server_url.trim_end_matches('/').to_owned(),
            host: cfg.server_host_port().0,
            ca,
            client: RwLock::new(client),
            auth: RwLock::new(None),
        })
    }

    pub fn set_identity(&self, agent_id: &str, secret: &str) {
        *self.auth.write().unwrap_or_else(|e| e.into_inner()) =
            Some(format!("{AUTH_SCHEME} {agent_id}:{secret}"));
    }

    /// Pins the server's host name to these addresses (isolation), or
    /// returns to normal resolution with `None`.
    pub fn pin(&self, addrs: Option<&[SocketAddr]>) -> anyhow::Result<()> {
        let c = build(self.ca.as_ref(), addrs.map(|a| (self.host.as_str(), a)))?;
        *self.client.write().unwrap_or_else(|e| e.into_inner()) = c;
        Ok(())
    }

    fn client(&self) -> reqwest::Client {
        self.client
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut r = self
            .client()
            .request(method, format!("{}{path}", self.base));
        if let Some(a) = self.auth.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            r = r.header(reqwest::header::AUTHORIZATION, a);
        }
        r
    }

    async fn send<T: DeserializeOwned>(rb: reqwest::RequestBuilder) -> anyhow::Result<T> {
        let resp = rb.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let msg = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or_else(|| body.chars().take(200).collect());
            bail!(HttpError(status.as_u16(), msg));
        }
        Ok(resp.json().await?)
    }

    fn gzip_json<T: serde::Serialize>(v: &T) -> anyhow::Result<Vec<u8>> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        serde_json::to_writer(&mut gz, v)?;
        gz.flush()?;
        Ok(gz.finish()?)
    }

    pub async fn enroll(&self, req: &EnrollRequest) -> anyhow::Result<EnrollResponse> {
        Self::send(
            self.request(reqwest::Method::POST, "/api/agent/enroll")
                .json(req),
        )
        .await
    }

    pub async fn heartbeat(&self, hb: &Heartbeat) -> anyhow::Result<HeartbeatResponse> {
        Self::send(
            self.request(reqwest::Method::POST, "/api/agent/heartbeat")
                .json(hb),
        )
        .await
    }

    pub async fn policy(&self) -> anyhow::Result<(Policy, String)> {
        let mut v: serde_json::Value =
            Self::send(self.request(reqwest::Method::GET, "/api/agent/policy")).await?;
        let version = v["policy_version"].as_str().unwrap_or_default().to_owned();
        if let Some(o) = v.as_object_mut() {
            o.remove("policy_version");
        }
        Ok((serde_json::from_value(v)?, version))
    }

    pub async fn events(&self, events: &[Event]) -> anyhow::Result<serde_json::Value> {
        let body = Self::gzip_json(&events)?;
        Self::send(
            self.request(reqwest::Method::POST, "/api/agent/events")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(reqwest::header::CONTENT_ENCODING, "gzip")
                .body(body),
        )
        .await
    }

    pub async fn result(&self, id: &str, r: &CommandResult) -> anyhow::Result<serde_json::Value> {
        Self::send(
            self.request(
                reqwest::Method::POST,
                &format!("/api/agent/commands/{id}/result"),
            )
            .json(r),
        )
        .await
    }

    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        Self::send(self.request(reqwest::Method::GET, path)).await
    }

    /// A binary download, capped so a bad server cannot fill the disk.
    pub async fn get_bytes(&self, path: &str) -> anyhow::Result<Vec<u8>> {
        const MAX: usize = 512 << 20;
        let mut resp = self.request(reqwest::Method::GET, path).send().await?;
        if !resp.status().is_success() {
            bail!(HttpError(resp.status().as_u16(), format!("GET {path}")));
        }
        let mut out = Vec::new();
        while let Some(c) = resp.chunk().await? {
            if out.len() + c.len() > MAX {
                bail!("the download from {path} is over {MAX} bytes");
            }
            out.extend_from_slice(&c);
        }
        Ok(out)
    }

    pub async fn post_json<T: serde::Serialize>(&self, path: &str, body: &T) -> anyhow::Result<()> {
        Self::send::<serde_json::Value>(self.request(reqwest::Method::POST, path).json(body))
            .await
            .map(|_| ())
    }

    pub async fn upload(&self, id: &str, data: Vec<u8>) -> anyhow::Result<serde_json::Value> {
        Self::send(
            self.request(reqwest::Method::PUT, &format!("/api/agent/files/{id}"))
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(data),
        )
        .await
    }
}

/// Events per request; the server takes at most 10000.
pub const BATCH: usize = 2000;
