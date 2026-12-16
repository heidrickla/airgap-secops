//! The `[analyst]` section of `config.toml`. Off by default: nothing is sent
//! anywhere until an operator names a model endpoint and allowlists it.

use reqwest::Url;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::path::PathBuf;

/// Request keys `extra_body` may not set: the server owns the conversation,
/// the model and the streaming switch, and the model never gets tools.
pub const RESERVED_KEYS: &[&str] = &[
    "model",
    "messages",
    "stream",
    "stream_options",
    "max_tokens",
    "tools",
    "tool_choice",
    "functions",
    "function_call",
    "parallel_tool_calls",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Master switch. While false no request leaves the server.
    pub enabled: bool,
    /// Base URL of an OpenAI-compatible API (llama.cpp server, vLLM, Ollama's
    /// `/v1`); `/chat/completions` is appended unless the URL already ends with it.
    pub url: String,
    /// The model name sent with each request.
    pub model: String,
    /// Root-only file holding a bearer key, for servers that want one.
    pub api_key_file: Option<PathBuf>,
    /// Origins (`http://host:port`, optionally with a path prefix) the client may
    /// call. The configured URL must be inside one of them, or the server refuses it.
    pub allowed_endpoints: Vec<String>,
    /// PEM CA to trust for an HTTPS endpoint; the system roots otherwise.
    pub ca_file: Option<PathBuf>,
    /// Seconds one model call may take, streaming included.
    pub timeout_seconds: u64,
    /// Most tokens the model may generate per answer.
    pub max_tokens: u32,
    pub temperature: f32,
    /// Ask the model server to stream; answers reach the browser as they are written.
    pub stream: bool,
    /// Model calls at once across all users (each user has at most one).
    pub max_concurrent: usize,
    /// Characters of retrieved data a prompt may carry; records past it are left out.
    pub max_context_chars: usize,
    /// Extra keys merged into every request body, e.g.
    /// `chat_template_kwargs = { enable_thinking = false }` for Qwen3.
    pub extra_body: Map<String, Value>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            enabled: false,
            url: "http://127.0.0.1:8080/v1".into(),
            model: "local".into(),
            api_key_file: None,
            allowed_endpoints: Vec::new(),
            ca_file: None,
            timeout_seconds: 120,
            max_tokens: 1024,
            temperature: 0.2,
            stream: true,
            max_concurrent: 2,
            max_context_chars: 48_000,
            extra_body: Map::new(),
        }
    }
}

/// The full chat completions URL for a configured base URL.
pub fn endpoint(url: &str) -> Result<Url, String> {
    let trimmed = url.trim().trim_end_matches('/');
    let full = if trimmed.ends_with("/chat/completions") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/chat/completions")
    };
    let u = Url::parse(&full).map_err(|e| format!("analyst.url is not a URL: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err("analyst.url must be http or https".into());
    }
    if u.host_str().is_none() {
        return Err("analyst.url has no host".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("analyst.url must not carry credentials; use api_key_file".into());
    }
    Ok(u)
}

fn parse_allowed(entry: &str) -> Result<Url, String> {
    let u = Url::parse(entry.trim())
        .map_err(|e| format!("analyst.allowed_endpoints entry {entry:?} is not a URL: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err(format!(
            "analyst.allowed_endpoints entry {entry:?} must be an http or https origin"
        ));
    }
    Ok(u)
}

/// Whether `url` is inside one of the allowlisted origins: same scheme, host and
/// port, and under the entry's path when it names one.
pub fn is_allowed(url: &Url, allowed: &[String]) -> bool {
    allowed
        .iter()
        .filter_map(|a| parse_allowed(a).ok())
        .any(|a| {
            a.scheme() == url.scheme()
                && a.host_str().map(str::to_ascii_lowercase)
                    == url.host_str().map(str::to_ascii_lowercase)
                && a.port_or_known_default() == url.port_or_known_default()
                && {
                    let prefix = a.path().trim_end_matches('/');
                    prefix.is_empty()
                        || url.path() == prefix
                        || url.path().starts_with(&format!("{prefix}/"))
                }
        })
}

impl Config {
    /// Checks the section; the server refuses to start on an error.
    pub fn validate(&self) -> Result<(), String> {
        if !(5..=1800).contains(&self.timeout_seconds) {
            return Err("analyst.timeout_seconds must be between 5 and 1800".into());
        }
        if !(16..=32_768).contains(&self.max_tokens) {
            return Err("analyst.max_tokens must be between 16 and 32768".into());
        }
        if !(0.0..=2.0).contains(&self.temperature) {
            return Err("analyst.temperature must be between 0 and 2".into());
        }
        if !(1..=64).contains(&self.max_concurrent) {
            return Err("analyst.max_concurrent must be between 1 and 64".into());
        }
        if !(2_000..=1_000_000).contains(&self.max_context_chars) {
            return Err("analyst.max_context_chars must be between 2000 and 1000000".into());
        }
        if let Some(k) = RESERVED_KEYS
            .iter()
            .find(|k| self.extra_body.contains_key(**k))
        {
            return Err(format!(
                "analyst.extra_body may not set {k:?}; the server sets it, and the model gets no tools"
            ));
        }
        for a in &self.allowed_endpoints {
            parse_allowed(a)?;
        }
        if !self.enabled {
            return Ok(());
        }
        if self.model.trim().is_empty() {
            return Err("analyst.model must name the model to ask".into());
        }
        let url = endpoint(&self.url)?;
        if self.allowed_endpoints.is_empty() {
            return Err(
                "analyst.allowed_endpoints is empty; list the model server's origin".into(),
            );
        }
        if !is_allowed(&url, &self.allowed_endpoints) {
            return Err(format!(
                "analyst.url {} is not in analyst.allowed_endpoints",
                url.origin().ascii_serialization()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(toml_text: &str) -> Config {
        toml::from_str(toml_text).unwrap()
    }

    #[test]
    fn off_by_default_and_valid_while_off() {
        let c = Config::default();
        assert!(!c.enabled);
        assert!(c.allowed_endpoints.is_empty());
        c.validate().unwrap();
    }

    #[test]
    fn enabling_needs_an_allowlisted_url() {
        let c = cfg("enabled = true\nurl = \"http://10.0.0.5:8080/v1\"\nmodel = \"m\"");
        assert!(
            c.validate()
                .unwrap_err()
                .contains("allowed_endpoints is empty")
        );
        let c = cfg(
            "enabled = true\nurl = \"http://10.0.0.5:8080/v1\"\nmodel = \"m\"\nallowed_endpoints = [\"http://10.0.0.6:8080\"]",
        );
        assert!(
            c.validate()
                .unwrap_err()
                .contains("not in analyst.allowed_endpoints")
        );
        let c = cfg(
            "enabled = true\nurl = \"http://10.0.0.5:8080/v1\"\nmodel = \"m\"\nallowed_endpoints = [\"http://10.0.0.5:8080\"]",
        );
        c.validate().unwrap();
    }

    #[test]
    fn allowlist_matches_scheme_host_port_and_path_prefix() {
        let allow = vec!["http://10.0.0.5:8080/v1".to_owned()];
        let ok = endpoint("http://10.0.0.5:8080/v1").unwrap();
        assert!(is_allowed(&ok, &allow));
        for bad in [
            "https://10.0.0.5:8080/v1",
            "http://10.0.0.5:8081/v1",
            "http://10.0.0.50:8080/v1",
            "http://10.0.0.5:8080/v10",
            "http://10.0.0.5:8080/other/v1",
        ] {
            assert!(!is_allowed(&endpoint(bad).unwrap(), &allow), "{bad}");
        }
        let any_path = vec!["http://model.example".to_owned()];
        assert!(is_allowed(
            &endpoint("http://MODEL.example:80/x").unwrap(),
            &any_path
        ));
    }

    #[test]
    fn endpoint_appends_the_route_once_and_refuses_credentials() {
        assert_eq!(
            endpoint("http://h:1/v1/").unwrap().as_str(),
            "http://h:1/v1/chat/completions"
        );
        assert_eq!(
            endpoint("http://h:1/v1/chat/completions").unwrap().as_str(),
            "http://h:1/v1/chat/completions"
        );
        assert!(endpoint("ftp://h/v1").is_err());
        assert!(endpoint("http://u:p@h/v1").is_err());
    }

    #[test]
    fn extra_body_cannot_add_tools_or_take_over_the_request() {
        let c = cfg("[extra_body]\ntools = []");
        assert!(c.validate().unwrap_err().contains("tools"));
        let c = cfg("[extra_body]\nmessages = []");
        assert!(c.validate().is_err());
        let c = cfg("[extra_body.chat_template_kwargs]\nenable_thinking = false");
        c.validate().unwrap();
        assert_eq!(
            c.extra_body["chat_template_kwargs"]["enable_thinking"],
            Value::Bool(false)
        );
    }

    #[test]
    fn limits_are_checked() {
        assert!(cfg("max_tokens = 1").validate().is_err());
        assert!(cfg("timeout_seconds = 1").validate().is_err());
        assert!(cfg("max_concurrent = 0").validate().is_err());
        assert!(
            cfg("allowed_endpoints = [\"not a url\"]")
                .validate()
                .is_err()
        );
        assert!(toml::from_str::<Config>("bogus = 1").is_err());
    }
}
