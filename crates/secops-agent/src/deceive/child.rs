//! The decoy listener process (`airgap-agent deception-child`). The agent
//! starts it with its configuration on stdin. It binds every listener while
//! it still may (ports under 1024 need the agent's CAP_NET_BIND_SERVICE),
//! then drops to `nobody` with no capabilities and no way back before it
//! reads a byte from the network, so the code that parses attackers' input
//! never runs as root. It writes one JSON line per event or status to
//! stdout and exits when stdin closes or the agent dies.

use std::io::{BufRead, Read, Write};
use std::sync::Arc;

use base64::Engine;
use secops_core::Event;
use secops_core::deception::Deception;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use super::serve::{Ctx, Limits, Secrets};

/// The user the listeners run as.
pub const NOBODY: u32 = 65534;

/// What the agent hands the child on stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildConfig {
    pub deception: Deception,
    /// The host name prompts show when a listener names none.
    pub hostname: String,
    /// Hex key for the password hashes.
    pub hash_key: String,
    /// The SSH host key, PKCS#8, base64.
    pub host_key: String,
}

/// One line of the child's stdout.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildMsg {
    Event(Box<Event>),
    /// A listener came up (`error` none, with the port it bound) or failed.
    Status {
        listener: String,
        #[serde(default)]
        error: Option<String>,
        #[serde(default)]
        port: Option<u16>,
    },
}

/// Gives up root for good: no supplementary groups, `nobody` for every
/// uid and gid, and no new privileges. Not root to begin with is fine.
pub fn drop_privileges() -> Result<(), String> {
    // SAFETY: plain syscalls with valid arguments; failure is checked.
    unsafe {
        if libc::geteuid() == 0 {
            if libc::setgroups(0, std::ptr::null()) != 0 {
                return Err(format!("setgroups: {}", std::io::Error::last_os_error()));
            }
            if libc::setresgid(NOBODY, NOBODY, NOBODY) != 0 {
                return Err(format!("setresgid: {}", std::io::Error::last_os_error()));
            }
            if libc::setresuid(NOBODY, NOBODY, NOBODY) != 0 {
                return Err(format!("setresuid: {}", std::io::Error::last_os_error()));
            }
            if libc::getuid() == 0 || libc::geteuid() == 0 || libc::setuid(0) == 0 {
                return Err("root could be regained".into());
            }
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(format!("no_new_privs: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn emit(out: &mut impl Write, msg: &ChildMsg) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    line.push(b'\n');
    out.write_all(&line)?;
    out.flush()
}

/// The child's main: never returns while it serves.
pub fn main() -> anyhow::Result<()> {
    // SAFETY: prctl with a signal number; if the agent dies, so do we.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
    }
    let mut text = String::new();
    std::io::stdin()
        .lock()
        .by_ref()
        .take(8 * 1024 * 1024)
        .read_line(&mut text)?;
    let cfg: ChildConfig = serde_json::from_str(&text)?;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let secrets = Arc::new(
        Secrets::new(
            &hex::decode(&cfg.hash_key)?,
            Some(&base64::engine::general_purpose::STANDARD.decode(&cfg.host_key)?),
        )
        .map_err(anyhow::Error::msg)?,
    );
    let mut bound = Vec::new();
    for l in &cfg.deception.listeners {
        match std::net::TcpListener::bind((l.bind.as_str(), l.port)) {
            Ok(s) => {
                s.set_nonblocking(true)?;
                bound.push((l.clone(), s));
            }
            Err(e) => emit(
                &mut out,
                &ChildMsg::Status {
                    listener: l.id.clone(),
                    error: Some(format!("binding {}:{}: {e}", l.bind, l.port)),
                    port: None,
                },
            )?,
        }
    }
    if let Err(e) = drop_privileges() {
        for (l, _) in &bound {
            emit(
                &mut out,
                &ChildMsg::Status {
                    listener: l.id.clone(),
                    error: Some(format!("not started: could not drop privileges ({e})")),
                    port: None,
                },
            )?;
        }
        anyhow::bail!("could not drop privileges: {e}");
    }
    // The agent closing stdin is the signal to stop.
    std::thread::spawn(|| {
        let mut sink = Vec::new();
        let _ = std::io::stdin().lock().read_to_end(&mut sink);
        std::process::exit(0);
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let limits = Arc::new(Limits::from(&cfg.deception));
    let (tx, mut rx) = mpsc::channel::<Event>(1024);
    rt.block_on(async move {
        for (l, std_listener) in bound {
            let port = std_listener.local_addr().map(|a| a.port()).ok();
            let listener = tokio::net::TcpListener::from_std(std_listener)?;
            let ctx = Arc::new(Ctx {
                hostname: l.hostname.clone().unwrap_or_else(|| cfg.hostname.clone()),
                listener: l.clone(),
                secrets: secrets.clone(),
            });
            emit(
                &mut out,
                &ChildMsg::Status {
                    listener: l.id.clone(),
                    error: None,
                    port,
                },
            )?;
            tokio::spawn(super::serve::serve(
                listener,
                ctx,
                limits.clone(),
                tx.clone(),
            ));
        }
        drop(tx);
        while let Some(e) = rx.recv().await {
            emit(&mut out, &ChildMsg::Event(Box::new(e)))?;
        }
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_as_single_json_lines() {
        let m = ChildMsg::Status {
            listener: "l1".into(),
            error: Some("binding 0.0.0.0:22: in use".into()),
            port: None,
        };
        let s = serde_json::to_string(&m).unwrap();
        assert!(!s.contains('\n'));
        assert_eq!(serde_json::from_str::<ChildMsg>(&s).unwrap(), m);
        let e = crate::events::event("deception.ssh", "probe", "x".into());
        let s = serde_json::to_string(&ChildMsg::Event(Box::new(e.clone()))).unwrap();
        assert!(s.starts_with("{\"event\":"));
    }
}
