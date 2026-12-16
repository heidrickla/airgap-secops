//! A small ATT&CK table: the tactics, and the techniques the shipped rules use.

use crate::rule::Rule;
use serde::Serialize;
use std::collections::BTreeMap;

/// Enterprise tactics in kill-chain order: (id as used in `Technique.tactic`, display name).
pub const TACTICS: &[(&str, &str)] = &[
    ("reconnaissance", "Reconnaissance"),
    ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
];

/// (technique id, tactic id, name) for every technique a shipped rule or UEBA finding names.
pub const TECHNIQUES: &[(&str, &str, &str)] = &[
    (
        "T1003.001",
        "credential-access",
        "OS Credential Dumping: LSASS Memory",
    ),
    ("T1046", "discovery", "Network Service Discovery"),
    (
        "T1053.005",
        "persistence",
        "Scheduled Task/Job: Scheduled Task",
    ),
    ("T1059", "execution", "Command and Scripting Interpreter"),
    ("T1059.001", "execution", "PowerShell"),
    ("T1059.004", "execution", "Unix Shell"),
    ("T1070.001", "defense-evasion", "Clear Windows Event Logs"),
    (
        "T1070.002",
        "defense-evasion",
        "Clear Linux or Mac System Logs",
    ),
    ("T1078", "initial-access", "Valid Accounts"),
    ("T1078.003", "persistence", "Local Accounts"),
    ("T1098", "persistence", "Account Manipulation"),
    ("T1098.004", "persistence", "SSH Authorized Keys"),
    ("T1110", "credential-access", "Brute Force"),
    ("T1110.001", "credential-access", "Password Guessing"),
    ("T1110.003", "credential-access", "Password Spraying"),
    ("T1136.001", "persistence", "Create Account: Local Account"),
    ("T1021.004", "lateral-movement", "Remote Services: SSH"),
    (
        "T1027",
        "defense-evasion",
        "Obfuscated Files or Information",
    ),
    ("T1053.003", "persistence", "Scheduled Task/Job: Cron"),
    (
        "T1053.006",
        "persistence",
        "Scheduled Task/Job: Systemd Timers",
    ),
    (
        "T1071.004",
        "command-and-control",
        "Application Layer Protocol: DNS",
    ),
    ("T1105", "command-and-control", "Ingress Tool Transfer"),
    (
        "T1190",
        "initial-access",
        "Exploit Public-Facing Application",
    ),
    (
        "T1543.003",
        "persistence",
        "Create or Modify System Process: Windows Service",
    ),
    ("T1548.003", "privilege-escalation", "Sudo and Sudo Caching"),
    (
        "T1562.001",
        "defense-evasion",
        "Impair Defenses: Disable or Modify Tools",
    ),
    (
        "T1562.004",
        "defense-evasion",
        "Impair Defenses: Disable or Modify System Firewall",
    ),
    (
        "T1566.001",
        "initial-access",
        "Phishing: Spearphishing Attachment",
    ),
    ("T1571", "command-and-control", "Non-Standard Port"),
    ("T1595", "reconnaissance", "Active Scanning"),
    ("T1133", "initial-access", "External Remote Services"),
    (
        "T1543.002",
        "persistence",
        "Create or Modify System Process: Systemd Service",
    ),
    ("T1499", "impact", "Endpoint Denial of Service"),
    (
        "T1095",
        "command-and-control",
        "Non-Application Layer Protocol",
    ),
    (
        "T1210",
        "lateral-movement",
        "Exploitation of Remote Services",
    ),
    (
        "T1003.008",
        "credential-access",
        "OS Credential Dumping: /etc/passwd and /etc/shadow",
    ),
    (
        "T1552.004",
        "credential-access",
        "Unsecured Credentials: Private Keys",
    ),
    (
        "T1574.006",
        "persistence",
        "Hijack Execution Flow: Dynamic Linker Hijacking",
    ),
    (
        "T1546.004",
        "persistence",
        "Event Triggered Execution: Unix Shell Configuration Modification",
    ),
    (
        "T1547.006",
        "persistence",
        "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
    ),
    ("T1486", "impact", "Data Encrypted for Impact"),
    ("T1083", "discovery", "File and Directory Discovery"),
    // Network analytics and network rules (secops-ndr).
    ("T1018", "discovery", "Remote System Discovery"),
    ("T1040", "credential-access", "Network Sniffing"),
    ("T1041", "exfiltration", "Exfiltration Over C2 Channel"),
    (
        "T1048",
        "exfiltration",
        "Exfiltration Over Alternative Protocol",
    ),
    ("T1071", "command-and-control", "Application Layer Protocol"),
    (
        "T1071.001",
        "command-and-control",
        "Application Layer Protocol: Web Protocols",
    ),
    ("T1200", "initial-access", "Hardware Additions"),
    ("T1552", "credential-access", "Unsecured Credentials"),
    ("T1557", "credential-access", "Adversary-in-the-Middle"),
    (
        "T1568.002",
        "command-and-control",
        "Dynamic Resolution: Domain Generation Algorithms",
    ),
    ("T1572", "command-and-control", "Protocol Tunneling"),
    ("T1573", "command-and-control", "Encrypted Channel"),
    // Crown-jewel sources (secops-crown, docs/CROWN.md).
    ("T1003", "credential-access", "OS Credential Dumping"),
    ("T1021", "lateral-movement", "Remote Services"),
    (
        "T1098.001",
        "persistence",
        "Account Manipulation: Additional Cloud Credentials",
    ),
    ("T1136", "persistence", "Create Account"),
    (
        "T1195.002",
        "initial-access",
        "Supply Chain Compromise: Compromise Software Supply Chain",
    ),
    (
        "T1213.003",
        "collection",
        "Data from Information Repositories: Code Repositories",
    ),
    (
        "T1484",
        "defense-evasion",
        "Domain or Tenant Policy Modification",
    ),
    ("T1505", "persistence", "Server Software Component"),
    ("T1529", "impact", "System Shutdown/Reboot"),
    (
        "T1555",
        "credential-access",
        "Credentials from Password Stores",
    ),
    (
        "T1562.006",
        "defense-evasion",
        "Impair Defenses: Indicator Blocking",
    ),
    (
        "T1562.007",
        "defense-evasion",
        "Impair Defenses: Disable or Modify Cloud Firewall",
    ),
    (
        "T1565.001",
        "impact",
        "Data Manipulation: Stored Data Manipulation",
    ),
    (
        "T1567.004",
        "exfiltration",
        "Exfiltration Over Web Service: Exfiltration Over Webhook",
    ),
    (
        "T1584.002",
        "resource-development",
        "Compromise Infrastructure: DNS Server",
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TechniqueCoverage {
    pub id: String,
    pub name: String,
    /// Enabled rules naming this technique.
    pub rules: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TacticCoverage {
    pub id: String,
    pub name: String,
    pub techniques: Vec<TechniqueCoverage>,
}

/// The shape of `GET /api/attack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub tactics: Vec<TacticCoverage>,
}

pub fn technique_name(id: &str) -> Option<&'static str> {
    TECHNIQUES.iter().find(|t| t.0 == id).map(|t| t.2)
}

/// Counts enabled rules per technique. Every tactic is listed, in order, with the table's
/// techniques that have rules or are in the table; a technique a rule names that the table
/// lacks is added under its tactic so nothing a rule claims goes missing.
pub fn coverage<'a>(rules: impl IntoIterator<Item = &'a Rule>) -> Coverage {
    let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for r in rules.into_iter().filter(|r| r.enabled) {
        for t in &r.techniques {
            *counts.entry((t.tactic.clone(), t.id.clone())).or_default() += 1;
        }
    }
    let mut tactics: Vec<TacticCoverage> = TACTICS
        .iter()
        .map(|(id, name)| TacticCoverage {
            id: (*id).to_owned(),
            name: (*name).to_owned(),
            techniques: TECHNIQUES
                .iter()
                .filter(|t| t.1 == *id)
                .map(|t| TechniqueCoverage {
                    id: t.0.to_owned(),
                    name: t.2.to_owned(),
                    rules: 0,
                })
                .collect(),
        })
        .collect();
    for ((tactic, id), n) in counts {
        let idx = match tactics.iter().position(|t| t.id == tactic) {
            Some(i) => i,
            None => {
                tactics.push(TacticCoverage {
                    id: tactic.clone(),
                    name: tactic.clone(),
                    techniques: Vec::new(),
                });
                tactics.len() - 1
            }
        };
        let list = &mut tactics[idx].techniques;
        match list.iter_mut().find(|t| t.id == id) {
            Some(t) => t.rules += n,
            None => list.push(TechniqueCoverage {
                name: technique_name(&id)
                    .unwrap_or("Unknown technique")
                    .to_owned(),
                id,
                rules: n,
            }),
        }
    }
    for t in &mut tactics {
        t.techniques.sort_by(|a, b| a.id.cmp(&b.id));
    }
    Coverage { tactics }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_tactics_are_known_and_ids_unique() {
        for (id, tactic, _) in TECHNIQUES {
            assert!(
                TACTICS.iter().any(|t| t.0 == *tactic),
                "{id} has unknown tactic {tactic}"
            );
        }
        let mut ids: Vec<_> = TECHNIQUES.iter().map(|t| (t.0, t.1)).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), TECHNIQUES.len());
    }

    #[test]
    fn coverage_counts_enabled_rules_and_keeps_unknown_techniques() {
        let mk = |enabled: bool, id: &str, tactic: &str| {
            Rule::from_yaml(&format!(
                "id: r{id}{enabled}\ntitle: t\nkind: scheduled\nquery: q\nevery: 1m\nenabled: {enabled}\ntechniques: [{{id: {id}, tactic: {tactic}}}]\n"
            ))
            .unwrap()
        };
        let rules = [
            mk(true, "T1110.001", "credential-access"),
            mk(true, "T1110.001", "credential-access"),
            mk(false, "T1110.003", "credential-access"),
            mk(true, "T9999", "impact"),
        ];
        let cov = coverage(&rules);
        assert_eq!(cov.tactics.len(), TACTICS.len());
        let cred = cov
            .tactics
            .iter()
            .find(|t| t.id == "credential-access")
            .unwrap();
        assert_eq!(
            cred.techniques
                .iter()
                .find(|t| t.id == "T1110.001")
                .unwrap()
                .rules,
            2
        );
        assert_eq!(
            cred.techniques
                .iter()
                .find(|t| t.id == "T1110.003")
                .unwrap()
                .rules,
            0
        );
        let impact = cov.tactics.iter().find(|t| t.id == "impact").unwrap();
        assert!(
            impact
                .techniques
                .iter()
                .any(|t| t.id == "T9999" && t.rules == 1)
        );
        let json = serde_json::to_value(&cov).unwrap();
        assert_eq!(json["tactics"][0]["id"], "reconnaissance");
        assert!(json["tactics"][7]["techniques"][0]["rules"].is_number());
    }
}
