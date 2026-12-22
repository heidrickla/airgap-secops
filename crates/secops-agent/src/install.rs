//! `airgap-agent install` and `uninstall` on Linux.

use std::path::{Path, PathBuf};

use guided_setup::{Action, Run, Step, Ui};
use secops_core::deception::Deception;
use secops_enroll::JoinArgs;
use secops_enroll::identity::saved_policy;
use secops_enroll::join::Earlier;
use secops_enroll::linux::{Guided, Service};

use crate::config::{AgentConfig, DEFAULT_PATH, STATE_DIR};
use crate::respond::{SystemRunner, isolate};

const UNIT: &str = include_str!("../../../deploy/agent/airgap-agent.service");
const RELEASE_KEY: &str = include_str!("../../../deploy/update/release.pub");
const NEW: &str = "# Written by airgap-agent install. deploy/agent/agent.toml in the source describes every setting.
server_url = \"\"

[update]
public_key_file = \"/etc/airgap-agent/release.pub\"
";

/// The text of the configuration there is, and what it says.
fn existing() -> anyhow::Result<Option<(String, AgentConfig)>> {
    let path = Path::new(DEFAULT_PATH);
    if !path.exists() {
        return Ok(None);
    }
    let cfg = AgentConfig::load(path)?;
    Ok(Some((std::fs::read_to_string(path)?, cfg)))
}

fn service(state: PathBuf) -> Service {
    Service {
        name: "airgap-agent",
        unit_text: UNIT,
        state,
        user: "root",
    }
}

pub fn install(args: &JoinArgs) -> anyhow::Result<()> {
    Guided::attended(args.yes)?;
    // Before the configuration is read: only root can.
    let mut guided = Guided::start("airgap-agent", "install")?;
    let was = existing()?;
    let earlier = was.as_ref().map(|(_, c)| Earlier {
        url: c.server_url.clone(),
        ca_file: c.ca_file.clone(),
    });
    let (text, state, host) = match was {
        Some((text, c)) => (text, c.state_dir.clone(), c.host()),
        None => (NEW.into(), STATE_DIR.into(), secops_enroll::linux::host()),
    };
    let s = service(state);
    if !["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
        .iter()
        .any(|p| Path::new(p).exists())
    {
        guided.ui.say("nftables is not installed; without it the console cannot cut this computer off from the network. Install the nftables package if you want that.");
    }
    let session = guided.join(&s, args, earlier.as_ref())?;
    let ca = session.joined.ca.is_some().then(|| s.ca());
    let config = AgentConfig::with_server(&text, session.url(), ca.as_deref())?;
    let files = vec![
        s.file(DEFAULT_PATH.into(), config, true),
        s.file(s.etc().join("release.pub"), RELEASE_KEY.into(), false),
    ];
    guided.install(&s, session, args, host, files)
}

pub fn uninstall(purge: bool, yes: bool) -> anyhow::Result<()> {
    Guided::attended(yes)?;
    let guided = Guided::start("airgap-agent", "uninstall")?;
    let state = existing()
        .ok()
        .flatten()
        .map_or_else(|| STATE_DIR.into(), |(_, c)| c.state_dir);
    let undo = vec![Action::Step(Box::new(TakeBack(state.clone())))];
    guided.uninstall(&service(state), purge, yes, undo)
}

/// What the agent did outside its own folders: network isolation and decoy files.
#[derive(Debug)]
struct TakeBack(PathBuf);

impl TakeBack {
    fn canaries(&self) -> Vec<String> {
        saved_policy(&self.0).map_or_else(Vec::new, |(p, _)| p.canary.paths)
    }
}

impl Step for TakeBack {
    fn about(&self) -> String {
        "lift any network isolation the agent set, and remove the decoy files it made".into()
    }

    fn done(&self, _: &Path) -> bool {
        isolate::load(&self.0).is_none()
            && !self.0.join(crate::deceive::files::STATE_FILE).exists()
            && self.canaries().is_empty()
    }

    fn run(&self, _: &mut Run<'_>) -> guided_setup::Result<()> {
        if isolate::load(&self.0).is_some() {
            isolate::lift(&SystemRunner, &self.0)
                .map_err(|e| guided_setup::Error::new(format!("lifting the isolation: {e}")))?;
        }
        crate::deceive::files::sync(&Deception::default(), &self.0);
        let _ = std::fs::remove_file(self.0.join(crate::deceive::files::STATE_FILE));
        crate::canary::take_back(&self.canaries());
        Ok(())
    }
}
