//! Quarantine, restore and file collection on Windows. A quarantined file
//! moves into `state_dir\quarantine`, which inherits the state folder's ACL
//! (SYSTEM and Administrators only, set by `win::sys::acl`), beside a record
//! of its path, size and sha256; restore puts it back only where nothing
//! took its place, and only with the same content.

use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{Ctx, Outcome};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub quarantined: String,
}

pub fn sha256_file(p: &Path) -> io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn qdir(state: &Path) -> io::Result<PathBuf> {
    let d = state.join("quarantine");
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

/// Lowercase with `/` and `\` alike, for comparing Windows paths.
fn norm(p: &Path) -> String {
    p.to_string_lossy().replace('/', "\\").to_ascii_lowercase()
}

/// The Windows directory, whose files the agent never moves.
fn windows_dir() -> String {
    std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".into())
        .to_ascii_lowercase()
}

fn refused(ctx: &Ctx<'_>, path: &Path) -> Option<String> {
    if !path.is_absolute() && !secops_core::agent::is_windows_absolute(&path.to_string_lossy()) {
        return Some(format!("{} is not an absolute path", path.display()));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Some("a path with .. is refused".into());
    }
    let p = norm(path);
    let under = |dir: &str| {
        let d = dir.trim_end_matches('\\');
        p == d || p.starts_with(&format!("{d}\\"))
    };
    if under(&norm(&ctx.state_dir)) {
        return Some("the agent's own state is not quarantined".into());
    }
    if ctx.own_exe.as_deref().map(norm).is_some_and(|e| e == p) {
        return Some("the agent's own executable is not quarantined".into());
    }
    if under(&windows_dir()) {
        return Some(
            "files under the Windows directory are not quarantined; Windows needs them".into(),
        );
    }
    None
}

/// Rename, or copy and remove when the file is on another volume.
fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(_) => {
            std::fs::copy(from, to)?;
            std::fs::remove_file(from)
        }
    }
}

pub fn quarantine(ctx: &mut Ctx<'_>, path: &str) -> io::Result<Outcome> {
    let p = Path::new(path);
    if let Some(why) = refused(ctx, p) {
        return Ok(Outcome::failed(why));
    }
    let meta = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) => return Ok(Outcome::failed(format!("{path}: {e}"))),
    };
    if !meta.is_file() {
        return Ok(Outcome::failed(format!("{path} is not a regular file")));
    }
    let sha256 = sha256_file(p)?;
    let id = uuid::Uuid::now_v7().simple().to_string();
    let dir = qdir(&ctx.state_dir)?;
    let rec = QuarantineRecord {
        id: id.clone(),
        path: path.to_owned(),
        sha256: sha256.clone(),
        size: meta.len(),
        quarantined: crate::win::rfc3339(ctx.now),
    };
    std::fs::write(
        dir.join(format!("{id}.json")),
        serde_json::to_vec_pretty(&rec)?,
    )?;
    if let Err(e) = move_file(p, &dir.join(format!("{id}.bin"))) {
        let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
        return Ok(Outcome::failed(format!(
            "{path} could not be moved (in use or protected?): {e}"
        )));
    }
    Ok(Outcome::done(json!({
        "quarantine_id": id, "path": path, "sha256": sha256, "size": rec.size,
    })))
}

pub fn restore(ctx: &mut Ctx<'_>, id: &str) -> io::Result<Outcome> {
    let dir = qdir(&ctx.state_dir)?;
    let Ok(raw) = std::fs::read(dir.join(format!("{id}.json"))) else {
        return Ok(Outcome::failed(format!("no quarantined file {id}")));
    };
    let rec: QuarantineRecord = serde_json::from_slice(&raw)?;
    let held = dir.join(format!("{id}.bin"));
    let target = Path::new(&rec.path);
    if target.exists() {
        return Ok(Outcome::failed(format!(
            "{} exists again; restore does not overwrite it",
            rec.path
        )));
    }
    if sha256_file(&held)? != rec.sha256 {
        return Ok(Outcome::failed(
            "the quarantined copy no longer matches its recorded sha256",
        ));
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    move_file(&held, target)?;
    std::fs::remove_file(dir.join(format!("{id}.json")))?;
    Ok(Outcome::done(json!({
        "quarantine_id": id, "path": rec.path, "sha256": rec.sha256,
    })))
}

pub fn collect(ctx: &mut Ctx<'_>, path: &str) -> io::Result<Outcome> {
    let p = Path::new(path);
    let meta = match std::fs::metadata(p) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Ok(Outcome::failed(format!("{path} is not a regular file"))),
        Err(e) => return Ok(Outcome::failed(format!("{path}: {e}"))),
    };
    if meta.len() > ctx.policy.collect_max_bytes {
        return Ok(Outcome::failed(format!(
            "{path} is {} bytes, over the policy's collect_max_bytes",
            meta.len()
        )));
    }
    let data = std::fs::read(p)?;
    let mut o = Outcome::done(json!({
        "path": path, "size": data.len(), "sha256": hex::encode(Sha256::digest(&data)),
    }));
    o.file = Some(data);
    Ok(o)
}

#[cfg(test)]
mod tests {
    use crate::win::respond::tests::Harness;
    use secops_core::agent::Action;

    #[test]
    fn quarantine_moves_the_file_in_and_restore_puts_it_back() {
        let h = Harness::new();
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("upd.exe");
        std::fs::write(&f, b"MZ evil").unwrap();
        let path = f.to_string_lossy().into_owned();
        let o = h.run(Action::Quarantine { path: path.clone() });
        assert!(o.ok, "{}", o.output);
        assert!(!f.exists());
        let id = o.output["quarantine_id"].as_str().unwrap().to_owned();
        use sha2::Digest;
        assert_eq!(
            o.output["sha256"],
            hex::encode(sha2::Sha256::digest(b"MZ evil"))
        );
        assert!(
            h.state
                .path()
                .join("quarantine")
                .join(format!("{id}.bin"))
                .exists()
        );
        // Something took its place: restore refuses to overwrite.
        std::fs::write(&f, b"new").unwrap();
        let o = h.run(Action::Restore {
            quarantine_id: id.clone(),
        });
        assert!(!o.ok);
        std::fs::remove_file(&f).unwrap();
        let o = h.run(Action::Restore {
            quarantine_id: id.clone(),
        });
        assert!(o.ok, "{}", o.output);
        assert_eq!(std::fs::read(&f).unwrap(), b"MZ evil");
        let o = h.run(Action::Restore { quarantine_id: id });
        assert!(!o.ok, "restored once");
    }

    #[test]
    fn the_agent_state_its_binary_and_windows_files_are_refused() {
        let h = Harness::new();
        let inside = h.state.path().join("identity.json");
        std::fs::write(&inside, b"{}").unwrap();
        for p in [
            inside.to_string_lossy().into_owned(),
            "C:\\Program Files\\airgap-agent\\airgap-agent.exe".into(),
            "C:\\Windows\\System32\\lsass.exe".into(),
            "c:/windows/system32/drivers/etc/hosts".into(),
        ] {
            let o = h.run(Action::Quarantine { path: p.clone() });
            assert!(!o.ok, "{p}");
            let e = o.output["error"].as_str().unwrap();
            assert!(e.contains("agent") || e.contains("Windows"), "{p}: {e}");
        }
        assert!(inside.exists());
    }

    #[test]
    fn collect_caps_the_size() {
        let mut h = Harness::new();
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("x.log");
        std::fs::write(&f, vec![b'a'; 100]).unwrap();
        let o = h.run(Action::CollectFile {
            path: f.to_string_lossy().into(),
        });
        assert_eq!(o.file.as_ref().map(Vec::len), Some(100));
        h.policy.collect_max_bytes = 10;
        let o = h.run(Action::CollectFile {
            path: f.to_string_lossy().into(),
        });
        assert!(!o.ok);
    }
}
