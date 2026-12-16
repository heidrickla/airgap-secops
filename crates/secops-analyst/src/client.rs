//! The model client: one OpenAI-compatible chat completions endpoint (llama.cpp
//! server, vLLM, Ollama's `/v1`). It refuses any URL outside the allowlist,
//! follows no redirects, ignores proxy settings from the environment, and sends
//! no tools, so the model can only write text.

use crate::config::{self, Config};
use crate::error::AnalystError;
use reqwest::Url;
use serde::Serialize;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::sync::mpsc;

/// Largest answer kept, whatever the server sends.
const MAX_ANSWER_BYTES: usize = 512 * 1024;
/// Largest unparsed line kept while reading a stream.
const MAX_LINE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Message {
    pub role: &'static str,
    pub content: String,
}

impl Message {
    pub fn system(text: impl Into<String>) -> Self {
        Message {
            role: "system",
            content: text.into(),
        }
    }
    pub fn user(text: impl Into<String>) -> Self {
        Message {
            role: "user",
            content: text.into(),
        }
    }
}

/// What the model wrote, with the server's token counts when it reports them.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Completion {
    pub text: String,
    /// The model name the server reported, or the configured one.
    pub model: String,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub finish_reason: Option<String>,
}

pub struct ModelClient {
    http: reqwest::Client,
    endpoint: Url,
    cfg: Config,
    /// Bearer key from `api_key_file`; never logged or sent anywhere but the header.
    key: Option<String>,
}

impl std::fmt::Debug for ModelClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelClient")
            .field("endpoint", &self.endpoint.as_str())
            .field("model", &self.cfg.model)
            .field("key_set", &self.key.is_some())
            .finish()
    }
}

impl ModelClient {
    pub fn new(cfg: &Config) -> Result<Self, AnalystError> {
        cfg.validate().map_err(AnalystError::Config)?;
        let endpoint = config::endpoint(&cfg.url).map_err(AnalystError::Config)?;
        if !config::is_allowed(&endpoint, &cfg.allowed_endpoints) {
            return Err(AnalystError::NotAllowed(
                endpoint.origin().ascii_serialization(),
            ));
        }
        let key = match &cfg.api_key_file {
            Some(p) => {
                let k = std::fs::read_to_string(p).map_err(|e| {
                    AnalystError::Config(format!(
                        "reading analyst.api_key_file {}: {e}",
                        p.display()
                    ))
                })?;
                let k = k.trim().to_owned();
                if k.is_empty() {
                    return Err(AnalystError::Config(format!(
                        "analyst.api_key_file {} is empty",
                        p.display()
                    )));
                }
                Some(k)
            }
            None => None,
        };
        let mut b = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_seconds))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("airgap-secops-analyst/", env!("CARGO_PKG_VERSION")));
        if let Some(ca) = &cfg.ca_file {
            let pem = std::fs::read(ca).map_err(|e| {
                AnalystError::Config(format!("reading analyst.ca_file {}: {e}", ca.display()))
            })?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| AnalystError::Config(format!("analyst.ca_file: {e}")))?;
            b = b.add_root_certificate(cert);
        }
        let http = b
            .build()
            .map_err(|e| AnalystError::Config(format!("building the model client: {e}")))?;
        Ok(ModelClient {
            http,
            endpoint,
            cfg: cfg.clone(),
            key,
        })
    }

    pub fn model(&self) -> &str {
        &self.cfg.model
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// The JSON body for one call: the messages, the limits, and the operator's
    /// extra keys. Never tools, never configuration.
    pub fn body(&self, messages: &[Message]) -> Value {
        let mut body = json!({
            "model": self.cfg.model,
            "messages": messages,
            "max_tokens": self.cfg.max_tokens,
            "temperature": self.cfg.temperature,
            "stream": self.cfg.stream,
        });
        if self.cfg.stream {
            body["stream_options"] = json!({"include_usage": true});
        }
        for (k, v) in &self.cfg.extra_body {
            if !config::RESERVED_KEYS.contains(&k.as_str()) {
                body[k] = v.clone();
            }
        }
        body
    }

    /// Asks the model. With a sink, each piece of text is sent to it as it
    /// arrives (a non-streaming server's answer arrives as one piece).
    pub async fn chat(
        &self,
        messages: &[Message],
        sink: Option<mpsc::Sender<String>>,
    ) -> Result<Completion, AnalystError> {
        // Checked again here so no code path reaches a URL the allowlist does not hold.
        if !config::is_allowed(&self.endpoint, &self.cfg.allowed_endpoints) {
            return Err(AnalystError::NotAllowed(
                self.endpoint.origin().ascii_serialization(),
            ));
        }
        let mut req = self
            .http
            .post(self.endpoint.clone())
            .json(&self.body(messages));
        if let Some(k) = &self.key {
            req = req.bearer_auth(k);
        }
        let mut resp = req.send().await.map_err(net_error)?;
        let status = resp.status();
        if !status.is_success() {
            let mut text = Vec::new();
            while let Some(c) = resp.chunk().await.map_err(net_error)? {
                text.extend_from_slice(&c);
                if text.len() > 2048 {
                    break;
                }
            }
            let msg = String::from_utf8_lossy(&text[..text.len().min(300)]).into_owned();
            return Err(AnalystError::Status(status.as_u16(), one_line(&msg)));
        }
        let mut out = Completion {
            model: self.cfg.model.clone(),
            ..Completion::default()
        };
        if !self.cfg.stream {
            let mut raw = Vec::new();
            while let Some(c) = resp.chunk().await.map_err(net_error)? {
                raw.extend_from_slice(&c);
                if raw.len() > MAX_ANSWER_BYTES * 2 {
                    return Err(AnalystError::BadResponse("the answer is too large".into()));
                }
            }
            let v: Value = serde_json::from_slice(&raw)
                .map_err(|e| AnalystError::BadResponse(format!("not JSON: {e}")))?;
            let choice = &v["choices"][0];
            out.text = choice["message"]["content"]
                .as_str()
                .ok_or_else(|| AnalystError::BadResponse("no message content".into()))?
                .to_owned();
            truncate_bytes(&mut out.text, MAX_ANSWER_BYTES);
            out.finish_reason = choice["finish_reason"].as_str().map(str::to_owned);
            read_meta(&v, &mut out);
            if let Some(s) = &sink {
                let _ = s.send(out.text.clone()).await;
            }
            return Ok(out);
        }
        let mut sse = SseParser::default();
        'read: while let Some(c) = resp.chunk().await.map_err(net_error)? {
            for data in sse.push(&c)? {
                if data == "[DONE]" {
                    break 'read;
                }
                let v: Value = match serde_json::from_str(&data) {
                    Ok(v) => v,
                    Err(_) => continue, // keep-alive comments and the like
                };
                if let Some(e) = v.get("error") {
                    return Err(AnalystError::BadResponse(one_line(
                        e["message"]
                            .as_str()
                            .unwrap_or("the model server sent an error"),
                    )));
                }
                read_meta(&v, &mut out);
                let choice = &v["choices"][0];
                if let Some(r) = choice["finish_reason"].as_str() {
                    out.finish_reason = Some(r.to_owned());
                }
                if let Some(piece) = choice["delta"]["content"].as_str()
                    && !piece.is_empty()
                {
                    if out.text.len() + piece.len() > MAX_ANSWER_BYTES {
                        return Err(AnalystError::BadResponse("the answer is too large".into()));
                    }
                    out.text.push_str(piece);
                    if let Some(s) = &sink {
                        let _ = s.send(piece.to_owned()).await;
                    }
                }
            }
        }
        Ok(out)
    }
}

fn read_meta(v: &Value, out: &mut Completion) {
    if let Some(m) = v["model"].as_str().filter(|m| !m.is_empty()) {
        out.model = m.to_owned();
    }
    if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
        if let Some(p) = u["prompt_tokens"].as_u64() {
            out.prompt_tokens = Some(p);
        }
        if let Some(c) = u["completion_tokens"].as_u64() {
            out.completion_tokens = Some(c);
        }
    }
}

fn one_line(s: &str) -> String {
    let s: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    s.chars().take(300).collect()
}

fn truncate_bytes(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

fn net_error(e: reqwest::Error) -> AnalystError {
    if e.is_timeout() {
        AnalystError::Timeout
    } else if e.is_connect() {
        AnalystError::Unreachable("could not connect to the model server".into())
    } else if e.is_redirect() {
        AnalystError::Unreachable("the model server redirected; redirects are not followed".into())
    } else {
        AnalystError::Unreachable(format!(
            "the model call failed: {}",
            one_line(&e.to_string())
        ))
    }
}

/// Splits a `text/event-stream` body into its `data:` payloads, across chunk
/// boundaries.
#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
}

impl SseParser {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, AnalystError> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(nl) = self.buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=nl).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\n', '\r']);
            if let Some(data) = line.strip_prefix("data:") {
                out.push(data.strip_prefix(' ').unwrap_or(data).to_owned());
            }
        }
        if self.buf.len() > MAX_LINE_BYTES {
            return Err(AnalystError::BadResponse(
                "a stream line is too long".into(),
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_lines_split_across_chunks() {
        let mut p = SseParser::default();
        assert!(p.push(b"data: {\"a\":").unwrap().is_empty());
        let got = p.push(b"1}\r\n\r\n: keep-alive\ndata: [DONE]\n").unwrap();
        assert_eq!(got, vec!["{\"a\":1}".to_owned(), "[DONE]".to_owned()]);
        assert!(p.push(&vec![b'x'; MAX_LINE_BYTES + 1]).is_err());
    }

    fn client(extra: &str) -> ModelClient {
        let cfg: Config = toml::from_str(&format!(
            "enabled = true\nurl = \"http://127.0.0.1:9/v1\"\nmodel = \"m\"\nallowed_endpoints = [\"http://127.0.0.1:9\"]\n{extra}"
        ))
        .unwrap();
        ModelClient::new(&cfg).unwrap()
    }

    #[test]
    fn the_body_has_no_tools_and_keeps_operator_extras() {
        let c = client("[extra_body.chat_template_kwargs]\nenable_thinking = false");
        let b = c.body(&[Message::user("hi")]);
        assert!(b.get("tools").is_none() && b.get("functions").is_none());
        assert_eq!(b["stream"], true);
        assert_eq!(b["stream_options"]["include_usage"], true);
        assert_eq!(b["chat_template_kwargs"]["enable_thinking"], false);
        assert_eq!(b["messages"][0]["role"], "user");
    }

    #[test]
    fn a_url_outside_the_allowlist_is_refused_at_construction() {
        let cfg = Config {
            enabled: true,
            url: "http://127.0.0.1:9/v1".into(),
            allowed_endpoints: vec!["http://127.0.0.1:10".into()],
            ..Config::default()
        };
        assert!(ModelClient::new(&cfg).is_err());
    }

    #[test]
    fn debug_output_never_shows_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("key");
        std::fs::write(&f, "fake-key-for-tests\n").unwrap();
        let c = client(&format!("api_key_file = {:?}", f));
        let d = format!("{c:?}");
        assert!(
            d.contains("key_set: true") && !d.contains("fake-key-for-tests"),
            "{d}"
        );
    }
}
