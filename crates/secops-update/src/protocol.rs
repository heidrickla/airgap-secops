//! What the appliances' update helper and the agents send to the server, and what they get
//! back. Appliances authenticate with the appliance token (`updates.appliance_token_file` on
//! the server); agents with their usual agent credentials.

use crate::health::{Check, Role};
use crate::news::NewsItem;
use crate::snapshot::Snapshot;
use crate::window::Window;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A package that the probed snapshot would change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgChange {
    pub name: String,
    /// None when the package is new.
    pub from: Option<String>,
    pub to: String,
}

/// `POST /api/updates/appliance/checkin`, once per helper run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkin {
    pub name: String,
    pub role: Role,
    pub os_snapshot: Option<Snapshot>,
    /// Installed application components and their versions (`server`, `sensor`).
    #[serde(default)]
    pub versions: BTreeMap<String, String>,
    pub window: Window,
    #[serde(default)]
    pub reboot_required: bool,
    /// The newest snapshot the helper looked at, and what it would change.
    #[serde(default)]
    pub probe_snapshot: Option<Snapshot>,
    #[serde(default)]
    pub pending: Vec<PkgChange>,
    /// Installed packages, `(name, version)`, for the vulnerability view.
    #[serde(default)]
    pub packages: Vec<(String, String)>,
    /// News items holding an update, until an operator acknowledges them.
    #[serde(default)]
    pub held: Vec<NewsItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppTarget {
    pub version: String,
    /// sha256 of the bundle file, its name on the server.
    pub bundle: String,
    pub rollout: String,
    /// Going back to an older version on purpose.
    #[serde(default)]
    pub rollback: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckinResponse {
    /// The snapshot this box's ring is released to, if any.
    pub os_target: Option<Snapshot>,
    pub os_rollout: Option<String>,
    pub app_target: Option<AppTarget>,
    /// "Patch now": apply and reboot without waiting for the window.
    #[serde(default)]
    pub run_now: bool,
    /// News links an operator acknowledged on the Updates page.
    #[serde(default)]
    pub acknowledged: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Os,
    App,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::Os => "os",
            Kind::App => "app",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    News,
    Preflight,
    Keyring,
    Apply,
    Postflight,
    Reboot,
    Rollback,
    Checkpoint,
    Backup,
    Download,
    Verify,
    Swap,
    Migrate,
    Health,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Failed,
    /// Stopped on purpose: a news item or an unchecked feed.
    Held,
    /// Applied; the reboot waits for the window.
    RebootPending,
    RolledBack,
    /// The rollback itself failed: someone has to look.
    RollbackFailed,
    Skipped,
}

impl Outcome {
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            Outcome::Failed | Outcome::RolledBack | Outcome::RollbackFailed
        )
    }
}

/// `POST /api/updates/appliance/report`: one step's outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub name: String,
    pub kind: Kind,
    #[serde(default)]
    pub rollout: Option<String>,
    pub target: String,
    pub step: Step,
    pub outcome: Outcome,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub checks: Vec<Check>,
}

/// A manifest exactly as signed, with its signature, both base64. Agents and sensors check
/// it against their pinned key before they fetch the one file they need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    pub manifest: String,
    pub signature: String,
}

impl SignedManifest {
    pub fn new(raw: &[u8], sig: &[u8]) -> Self {
        let b = base64::engine::general_purpose::STANDARD;
        SignedManifest {
            manifest: b.encode(raw),
            signature: b.encode(sig),
        }
    }

    pub fn verify(
        &self,
        key: &crate::bundle::PublicKey,
    ) -> crate::bundle::Result<crate::bundle::Manifest> {
        let b = base64::engine::general_purpose::STANDARD;
        let raw = b
            .decode(&self.manifest)
            .map_err(|_| crate::bundle::BundleError::Format("manifest is not base64".into()))?;
        let sig = b
            .decode(&self.signature)
            .map_err(|_| crate::bundle::BundleError::Format("signature is not base64".into()))?;
        crate::bundle::verify_manifest(&raw, &sig, key)
    }
}

/// `POST /api/agent/update/report`: how an agent's update trial ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentReport {
    pub version: String,
    pub previous: String,
    /// `confirmed`, `reverted` or `failed` (it never got as far as a trial).
    pub result: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub rollout: Option<String>,
}

/// A host name or box name: letters, digits, `.`, `_` and `-`.
pub fn is_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with(['-', '.'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkins_refuse_unknown_fields_and_round_trip() {
        let c = Checkin {
            name: "sensor1".into(),
            role: Role::Sensor,
            os_snapshot: Some("2026-12-01".parse().unwrap()),
            versions: [("sensor".to_string(), "0.1.0".to_string())].into(),
            window: Window::default(),
            reboot_required: false,
            probe_snapshot: None,
            pending: vec![],
            packages: vec![("openssl".into(), "3.4.0-1".into())],
            held: vec![],
        };
        let mut v = serde_json::to_value(&c).unwrap();
        assert_eq!(serde_json::from_value::<Checkin>(v.clone()).unwrap(), c);
        v["shell"] = serde_json::json!("rm -rf /");
        assert!(serde_json::from_value::<Checkin>(v).is_err());
    }

    #[test]
    fn names_and_hashes_are_strict() {
        assert!(is_name("sensor-1.example"));
        for bad in ["", "-x", "a b", "a/b", "../x", ".hidden"] {
            assert!(!is_name(bad), "{bad}");
        }
        assert!(is_sha256(&"a".repeat(64)));
        assert!(!is_sha256(&"A".repeat(64)));
        assert!(!is_sha256("abc"));
    }
}
