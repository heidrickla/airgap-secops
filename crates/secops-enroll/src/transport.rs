//! HTTPS to the SOC server: enrollment, heartbeats, events, results and
//! uploads. The server's address can be pinned, so the agent still reaches
//! it while isolation blocks DNS.

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::RwLock;
use std::time::Duration;

use anyhow::{Context, bail};
use secops_core::Event;
use secops_core::agent::{
    AUTH_SCHEME, CommandResult, EnrollRequest, EnrollResponse, Heartbeat, HeartbeatResponse, Policy,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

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

/// A server's address, checked: HTTPS and a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// `https://host:port`, without a trailing slash.
    pub url: String,
    pub host: String,
    pub port: u16,
}

impl Server {
    pub fn parse(url: &str) -> anyhow::Result<Server> {
        let u = reqwest::Url::parse(url.trim()).with_context(|| {
            format!("{url:?} is not an address like https://secops.example:8443")
        })?;
        if u.scheme() != "https" {
            bail!("the server address must start with https://; nothing is sent in clear text");
        }
        let host = u.host_str().unwrap_or_default();
        if host.is_empty() {
            bail!("the server address has no host name");
        }
        Ok(Server {
            url: u.as_str().trim_end_matches('/').to_owned(),
            host: host.trim_matches(['[', ']']).to_owned(),
            port: u.port_or_known_default().unwrap_or(443),
        })
    }

    pub async fn addresses(&self) -> std::io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        let found = tokio::net::lookup_host((self.host.as_str(), self.port)).await?;
        Ok(found.collect())
    }
}

/// The certificates of a PEM file; one at least.
pub fn certificates(pem: &[u8]) -> anyhow::Result<Vec<reqwest::Certificate>> {
    let found = reqwest::Certificate::from_pem_bundle(pem).unwrap_or_default();
    if found.is_empty() {
        bail!("it is not a PEM certificate");
    }
    Ok(found)
}

pub struct Transport {
    pub server: Server,
    /// The only CAs trusted; the public roots when there are none.
    ca: Vec<reqwest::Certificate>,
    client: RwLock<reqwest::Client>,
    auth: RwLock<Option<String>>,
}

fn build(
    ca: &[reqwest::Certificate],
    pin: Option<(&str, &[SocketAddr])>,
) -> anyhow::Result<reqwest::Client> {
    let mut b = secops_tls::client()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(300))
        .user_agent(concat!("airgap-agent/", env!("CARGO_PKG_VERSION")))
        .https_only(true);
    if !ca.is_empty() {
        b = b.tls_built_in_root_certs(false);
    }
    for c in ca {
        b = b.add_root_certificate(c.clone());
    }
    if let Some((host, addrs)) = pin {
        b = b.resolve_to_addrs(host, addrs);
    }
    Ok(b.build()?)
}

impl Transport {
    /// `ca`: the PEM certificates the server's must chain to.
    pub fn new(server: Server, ca: Option<&[u8]>) -> anyhow::Result<Transport> {
        let ca = ca.map(certificates).transpose()?.unwrap_or_default();
        let client = build(&ca, None)?;
        Ok(Transport {
            server,
            ca,
            client: RwLock::new(client),
            auth: RwLock::new(None),
        })
    }

    pub fn open(server: Server, ca_file: Option<&Path>) -> anyhow::Result<Transport> {
        let Some(p) = ca_file else {
            return Self::new(server, None);
        };
        let pem = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        Self::new(server, Some(&pem)).with_context(|| format!("using {}", p.display()))
    }

    pub fn set_identity(&self, agent_id: &str, secret: &str) {
        *self.auth.write().unwrap_or_else(|e| e.into_inner()) =
            Some(format!("{AUTH_SCHEME} {agent_id}:{secret}"));
    }

    /// The server's addresses now; none, with a line in the log, when its name does not resolve.
    pub async fn addresses(&self) -> Vec<SocketAddr> {
        self.server.addresses().await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "resolving the SOC server failed");
            Vec::new()
        })
    }

    /// Pins the server's host name to these addresses (isolation), or
    /// returns to normal resolution with `None`.
    pub fn pin(&self, addrs: Option<&[SocketAddr]>) -> anyhow::Result<()> {
        let c = build(&self.ca, addrs.map(|a| (self.server.host.as_str(), a)))?;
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
            .request(method, format!("{}{path}", self.server.url));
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
            let msg = serde_json::from_str::<Value>(&body)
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
        let mut v: Value =
            Self::send(self.request(reqwest::Method::GET, "/api/agent/policy")).await?;
        let version = v["policy_version"].as_str().unwrap_or_default().to_owned();
        if let Some(o) = v.as_object_mut() {
            o.remove("policy_version");
        }
        Ok((serde_json::from_value(v)?, version))
    }

    pub async fn events(&self, events: &[Event]) -> anyhow::Result<Value> {
        let body = Self::gzip_json(&events)?;
        Self::send(
            self.request(reqwest::Method::POST, "/api/agent/events")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(reqwest::header::CONTENT_ENCODING, "gzip")
                .body(body),
        )
        .await
    }

    async fn result(&self, id: &str, r: &CommandResult) -> anyhow::Result<Value> {
        Self::send(
            self.request(
                reqwest::Method::POST,
                &format!("/api/agent/commands/{id}/result"),
            )
            .json(r),
        )
        .await
    }

    /// Delivers what a command came to: its file first, then the result, retried for a few
    /// minutes; the server expires the command after that anyway.
    pub async fn answer(&self, id: &str, ok: bool, mut output: Value, file: Option<Vec<u8>>) {
        let mut status = if ok { "done" } else { "failed" };
        if let Some(data) = file {
            match self.upload(id, data).await {
                Ok(file) => output["file"] = file,
                Err(e) => {
                    status = "failed";
                    output["error"] = format!("the result file did not upload: {e}").into();
                }
            }
        }
        let result = CommandResult {
            status: status.into(),
            output,
        };
        for attempt in 0..10 {
            match self.result(id, &result).await {
                Ok(_) => return,
                Err(e) if matches!(status_of(&e), Some(404 | 409)) => {
                    tracing::warn!(command = %id, error = %e, "the server no longer wants this result");
                    return;
                }
                Err(e) => {
                    tracing::warn!(command = %id, attempt, error = %e, "sending the result failed");
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            }
        }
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
        Self::send::<Value>(self.request(reqwest::Method::POST, path).json(body))
            .await
            .map(|_| ())
    }

    async fn upload(&self, id: &str, data: Vec<u8>) -> anyhow::Result<Value> {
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
