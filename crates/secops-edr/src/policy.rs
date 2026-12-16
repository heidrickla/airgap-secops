//! Policies: one default and an optional override per agent. The policy an
//! agent receives is its override (or the default) with the YARA rules the
//! provider supplies filled in. Its version is a hash of exactly what is
//! served, so any change, including new rules, reaches the agent.

use crate::{EdrError, Fleet, Result, from_secs, secs};
use rusqlite::{OptionalExtension, params};
use secops_core::agent::{Policy, YaraRule};
use serde::Serialize;
use time::OffsetDateTime;

const DEFAULT_SCOPE: &str = "default";

/// Supplies the YARA rules agents scan with. secops-intel's hunt rules plug in
/// here; until then policies carry no rules.
pub trait YaraRulesProvider: Send + Sync {
    fn rules(&self) -> Vec<YaraRule>;
}

pub struct NoYaraRules;

/// Supplies an agent's `deception` section (its decoy listeners and the
/// honeytoken files planted on it). secops-deceive plugs in here; the
/// section is never stored with a policy.
pub trait DeceptionProvider: Send + Sync {
    fn for_agent(&self, agent_id: &str) -> secops_core::deception::Deception;
}

impl YaraRulesProvider for NoYaraRules {
    fn rules(&self) -> Vec<YaraRule> {
        Vec::new()
    }
}

/// A stored policy as the API shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PolicyView {
    /// `default` or the agent id the override belongs to.
    pub scope: String,
    pub policy: Policy,
    /// Whether this is an agent's own override rather than the default.
    pub is_override: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub updated: Option<OffsetDateTime>,
    pub author: Option<String>,
    /// The version agents under it run (for an agent scope, its effective version).
    pub version: String,
}

/// The version of a served policy: the first 8 bytes of the sha256 of its JSON, as hex.
pub fn policy_version(p: &Policy) -> String {
    let json = serde_json::to_vec(p).unwrap_or_default();
    crate::sha256_hex(&json)[..16].to_owned()
}

impl Fleet {
    fn stored_policy(&self, scope: &str) -> Result<Option<(Policy, i64, String)>> {
        let found: Option<(String, i64, String)> = self
            .db()
            .query_row(
                "SELECT policy, updated, author FROM edr_policies WHERE scope = ?1",
                [scope],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        found
            .map(|(text, t, a)| {
                serde_json::from_str(&text)
                    .map(|p| (p, t, a))
                    .map_err(|e| EdrError::Data(format!("policy {scope}: {e}")))
            })
            .transpose()
    }

    /// The policy an agent runs, with rules filled in, and its version.
    pub fn effective_policy(&self, agent_id: &str) -> Result<(Policy, String)> {
        let mut p = match self.stored_policy(agent_id)? {
            Some((p, _, _)) => p,
            None => self
                .stored_policy(DEFAULT_SCOPE)?
                .map(|(p, _, _)| p)
                .unwrap_or_default(),
        };
        p.yara.rules = self.yara().rules();
        p.deception = match self.deception() {
            Some(d) => d.for_agent(agent_id),
            None => Default::default(),
        };
        let v = policy_version(&p);
        Ok((p, v))
    }

    /// The default policy, or an agent's override when `agent` is given and
    /// it has one (otherwise the default it inherits).
    pub fn policy_view(&self, agent: Option<&str>) -> Result<PolicyView> {
        let scope = agent.unwrap_or(DEFAULT_SCOPE);
        let own = self.stored_policy(scope)?;
        let is_override = agent.is_some() && own.is_some();
        let (policy, updated, author) = match own {
            Some((p, t, a)) => (p, Some(from_secs(t)), Some(a)),
            None => match self.stored_policy(DEFAULT_SCOPE)? {
                Some((p, t, a)) => (p, Some(from_secs(t)), Some(a)),
                None => (Policy::default(), None, None),
            },
        };
        let version = match agent {
            Some(a) => self.effective_policy(a)?.1,
            None => {
                let mut served = policy.clone();
                served.yara.rules = self.yara().rules();
                policy_version(&served)
            }
        };
        Ok(PolicyView {
            scope: scope.to_owned(),
            policy,
            is_override,
            updated,
            author,
            version,
        })
    }

    /// Stores the default policy (`agent` none) or an agent's override.
    /// Rules are never stored: the provider supplies them when served.
    pub fn put_policy(
        &self,
        agent: Option<&str>,
        mut policy: Policy,
        author: &str,
        now: OffsetDateTime,
    ) -> Result<PolicyView> {
        if let Some(a) = agent {
            self.agent(a, now)?;
        }
        validate(&policy)?;
        policy.yara.rules.clear();
        policy.deception = Default::default();
        let text = serde_json::to_string(&policy).map_err(|e| EdrError::Invalid(e.to_string()))?;
        self.db().execute(
            "INSERT INTO edr_policies (scope, policy, updated, author) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(scope) DO UPDATE SET policy = ?2, updated = ?3, author = ?4",
            params![agent.unwrap_or(DEFAULT_SCOPE), text, secs(now), author],
        )?;
        self.policy_view(agent)
    }

    /// Removes an agent's override, so it follows the default again.
    pub fn delete_override(&self, agent: &str) -> Result<()> {
        self.db()
            .execute("DELETE FROM edr_policies WHERE scope = ?1", [agent])?;
        Ok(())
    }
}

fn validate(p: &Policy) -> Result<()> {
    let bad = |m: &str| Err(EdrError::Invalid(m.to_owned()));
    let abs = |v: &[String]| v.iter().all(|s| s.starts_with('/') && !s.contains('\0'));
    if !abs(&p.fim.paths) || !abs(&p.fim.read_paths) || !abs(&p.canary.paths) {
        return bad("policy paths must be absolute");
    }
    if !abs(&p.ransomware.paths) {
        return bad("ransomware paths must be absolute");
    }
    if p.ransomware.window_secs == 0 || p.ransomware.min_files < 2 {
        return bad("ransomware needs a window of at least 1 second and at least 2 files");
    }
    if !(0.0..=8.0).contains(&p.ransomware.min_entropy) {
        return bad("ransomware min_entropy is bits per byte, 0 to 8");
    }
    if p.telemetry.network_poll_secs == 0 {
        return bad("telemetry.network_poll_secs must be at least 1");
    }
    if !p
        .live
        .allowed
        .iter()
        .all(|c| secops_core::agent::is_token(c))
    {
        return bad("live.allowed holds command names");
    }
    if !p
        .emulate
        .allowed
        .iter()
        .all(|c| secops_core::agent::is_token(c))
    {
        return bad("emulate.allowed holds test ids");
    }
    if let Err(e) = p.edge_filter.validate() {
        return Err(EdrError::Invalid(format!("edge_filter: {e}")));
    }
    Ok(())
}
