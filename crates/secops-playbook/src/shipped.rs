//! The playbooks that ship with the product, from the repo's `playbooks/`.

use crate::model::Playbook;

const FILES: [(&str, &str); 6] = [
    (
        "brute-force-triage.yaml",
        include_str!("../../../playbooks/brute-force-triage.yaml"),
    ),
    (
        "ioc-hit-enrichment.yaml",
        include_str!("../../../playbooks/ioc-hit-enrichment.yaml"),
    ),
    (
        "risk-threshold-escalation.yaml",
        include_str!("../../../playbooks/risk-threshold-escalation.yaml"),
    ),
    (
        "new-admin-account-review.yaml",
        include_str!("../../../playbooks/new-admin-account-review.yaml"),
    ),
    (
        "endpoint-containment.yaml",
        include_str!("../../../playbooks/endpoint-containment.yaml"),
    ),
    (
        "new-device-beaconing.yaml",
        include_str!("../../../playbooks/new-device-beaconing.yaml"),
    ),
];

/// The prebuilt playbooks, parsed and validated. A bad shipped file is a build
/// defect that the tests catch, so it panics with the file name.
pub fn shipped() -> Vec<Playbook> {
    FILES
        .iter()
        .map(|(name, text)| {
            Playbook::from_yaml(text).unwrap_or_else(|e| panic!("shipped playbook {name}: {e}"))
        })
        .collect()
}
