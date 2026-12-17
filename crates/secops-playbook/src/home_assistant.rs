//! A notify step creates one persistent notification per playbook and incident.
//! The bearer token belongs only on the configured Home Assistant service.

use crate::{Connector, ConnectorBackend, ConnectorCall, Operation};
use reqwest::{Certificate, Url, blocking::Client, redirect::Policy};
use serde_json::{Value, json};
use std::io::Read;
use std::time::Duration;

#[derive(Default)]
pub struct HomeAssistant {
    pub ca_file: Option<std::path::PathBuf>,
}

pub fn origin(base: &str) -> Result<Url, String> {
    Url::parse(base)
        .ok()
        .filter(|url| {
            url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none()
        })
        .ok_or_else(|| "Home Assistant needs an HTTPS origin without credentials or a path".into())
}

fn notification(call: &ConnectorCall) -> Result<Value, String> {
    if call.operation != Operation::Notify {
        return Err("Home Assistant only accepts notify steps".into());
    }
    let body = &call.body;
    let message = body["message"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or("Home Assistant needs a message")?;
    let mut payload = json!({"title": "Airgap SecOps", "message": message});
    // A retry updates the same notice. Manual runs without an incident get
    // separate notifications instead of overwriting an unrelated message.
    if let (Some(playbook), Some(id)) = (body["playbook"].as_str(), body["incident"].as_str()) {
        payload["notification_id"] = json!(format!("secops_{playbook}_{id}"));
    }
    Ok(payload)
}

impl ConnectorBackend for HomeAssistant {
    fn call(
        &self,
        c: &Connector,
        secret: Option<&str>,
        call: &ConnectorCall,
    ) -> Result<Value, String> {
        let payload = notification(call)?;
        let token = secret
            .filter(|s| !s.trim().is_empty())
            .ok_or("Home Assistant needs a token")?;
        let mut url = origin(&c.base_url)?;
        url.set_path("/api/services/persistent_notification/create");
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10));
        // Fail only this delivery when a private CA is missing.
        if let Some(path) = &self.ca_file {
            let pem = std::fs::read(path).map_err(|e| format!("reading Home Assistant CA: {e}"))?;
            let roots = Certificate::from_pem_bundle(&pem).map_err(|e| e.to_string())?;
            if roots.is_empty() {
                return Err("Home Assistant CA file has no certificates".into());
            }
            for root in roots {
                builder = builder.add_root_certificate(root);
            }
        }
        let response = builder
            .build()
            .map_err(|e| e.to_string())?
            .post(url)
            .bearer_auth(token)
            .json(&payload)
            .send()
            .map_err(|e| format!("Home Assistant notification failed: {}", e.without_url()))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!("Home Assistant answered {}", response.status()));
        }
        // The service endpoint returns an array of changed states, often [].
        // Never attach unrelated states or an HTML login page to an incident.
        serde_json::from_reader::<_, Vec<serde::de::IgnoredAny>>(response.take(1024 * 1024))
            .map_err(|_| "invalid Home Assistant service response")?;
        Ok(json!({"status": 200}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clean_https_origin_can_receive_a_token() {
        assert!(origin("https://home.example:8123/").is_ok());
        for bad in [
            "http://home",
            "https://user:pass@home",
            "https://home/path",
            "https://home?token=value",
            "https://home/#fragment",
        ] {
            let error = origin(bad).unwrap_err();
            assert!(!error.contains(bad));
        }
        assert_eq!(
            origin("https://HOME:443").unwrap(),
            origin("https://home/").unwrap()
        );
    }

    #[test]
    fn notify_only_and_no_incident_means_no_shared_id() {
        let mut call = ConnectorCall {
            operation: Operation::Notify,
            action: None,
            method: None,
            path: None,
            body: json!({"message":"check", "playbook":"manual", "data":{"private":true}}),
        };
        assert_eq!(
            notification(&call).unwrap(),
            json!({"title":"Airgap SecOps", "message":"check"})
        );
        for op in [Operation::Http, Operation::Action] {
            call.operation = op;
            assert!(notification(&call).is_err());
        }
    }
}
