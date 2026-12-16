//! Honeytoken files: planting the policy's file tokens, taking back the ones
//! the policy no longer names, and the record of what the agent planted
//! (`state_dir/deception-tokens.json`) so it never removes a file it did not
//! write. The fanotify collector watches what [`sync`] returns.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use base64::Engine;
use secops_core::deception::Deception;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const STATE_FILE: &str = "deception-tokens.json";

/// One file the agent planted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Planted {
    pub path: String,
    pub sha256: String,
    /// Directories the agent created for it, deepest last.
    pub dirs: Vec<String>,
}

/// What a sync did: the tokens now watched (path to token id) and what failed.
#[derive(Debug, Default)]
pub struct Synced {
    pub watched: BTreeMap<String, String>,
    pub errors: Vec<String>,
    pub removed: Vec<String>,
}

fn sha256_file(path: &Path) -> Option<String> {
    std::fs::read(path)
        .ok()
        .map(|b| hex::encode(Sha256::digest(&b)))
}

fn load(state: &Path) -> BTreeMap<String, Planted> {
    std::fs::read(state)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(state: &Path, planted: &BTreeMap<String, Planted>) -> std::io::Result<()> {
    let tmp = state.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(&serde_json::to_vec(planted).map_err(std::io::Error::other)?)?;
    f.sync_all()?;
    std::fs::rename(tmp, state)
}

/// The owner of the nearest existing ancestor, so a token planted in a
/// user's home belongs to that user like the files around it.
fn owner_near(path: &Path) -> Option<(u32, u32)> {
    path.ancestors()
        .skip(1)
        .find_map(|a| std::fs::metadata(a).ok())
        .map(|m| (m.uid(), m.gid()))
}

fn plant(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<Vec<String>> {
    let mut created = Vec::new();
    let mut missing: Vec<&Path> = path
        .ancestors()
        .skip(1)
        .take_while(|a| !a.exists())
        .collect();
    missing.reverse();
    let owner = owner_near(path);
    for d in missing {
        std::fs::DirBuilder::new().mode(0o700).create(d)?;
        if let Some((u, g)) = owner {
            let _ = std::os::unix::fs::chown(d, Some(u), Some(g));
        }
        created.push(d.to_string_lossy().into_owned());
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode & 0o777)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    if let Some((u, g)) = owner {
        let _ = std::os::unix::fs::chown(path, Some(u), Some(g));
    }
    Ok(created)
}

fn take_back(p: &Planted, removed: &mut Vec<String>) {
    let path = Path::new(&p.path);
    match sha256_file(path) {
        Some(h) if h == p.sha256 => {
            if std::fs::remove_file(path).is_ok() {
                removed.push(p.path.clone());
            }
        }
        // Changed by someone since: no longer ours to delete.
        Some(_) => {
            tracing::warn!(path = %p.path, "a withdrawn honeytoken was changed; left in place")
        }
        None => {}
    }
    for d in p.dirs.iter().rev() {
        // Only removes an empty directory.
        let _ = std::fs::remove_dir(d);
    }
}

/// Plants the policy's file tokens that are missing, takes back withdrawn
/// ones (only when unchanged since planting), and returns what to watch.
/// A path that holds a file the agent did not plant is left alone and not
/// watched: alerting on someone's real file would cry wolf.
pub fn sync(d: &Deception, state_dir: &Path) -> Synced {
    let state = state_dir.join(STATE_FILE);
    let mut planted = load(&state);
    let mut out = Synced::default();
    let wanted: BTreeMap<&str, _> = if d.enabled {
        d.files.iter().map(|f| (f.id.as_str(), f)).collect()
    } else {
        BTreeMap::new()
    };
    let gone: Vec<String> = planted
        .iter()
        .filter(|(id, p)| wanted.get(id.as_str()).is_none_or(|f| f.path != p.path))
        .map(|(id, _)| id.clone())
        .collect();
    for id in gone {
        if let Some(p) = planted.remove(&id) {
            take_back(&p, &mut out.removed);
        }
    }
    for (id, f) in wanted {
        let path = PathBuf::from(&f.path);
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&f.content_b64) else {
            out.errors
                .push(format!("{}: the token content is not base64", f.path));
            continue;
        };
        let ours = planted.get(id).is_some_and(|p| p.path == f.path);
        if ours {
            if path.exists() {
                out.watched.insert(f.path.clone(), id.to_owned());
                continue;
            }
            // Deleted since: plant it again.
            planted.remove(id);
        } else if path.exists() {
            out.errors.push(format!(
                "{}: a file the agent did not plant is there; the token was not planted",
                f.path
            ));
            continue;
        }
        match plant(&path, &bytes, f.mode) {
            Ok(dirs) => {
                planted.insert(
                    id.to_owned(),
                    Planted {
                        path: f.path.clone(),
                        sha256: hex::encode(Sha256::digest(&bytes)),
                        dirs,
                    },
                );
                out.watched.insert(f.path.clone(), id.to_owned());
            }
            Err(e) => out.errors.push(format!("{}: {e}", f.path)),
        }
    }
    if let Err(e) = save(&state, &planted) {
        out.errors.push(format!("{}: {e}", state.display()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use secops_core::deception::FileToken;

    fn token(id: &str, path: &Path, text: &str) -> FileToken {
        FileToken {
            id: id.into(),
            path: path.to_string_lossy().into_owned(),
            content_b64: base64::engine::general_purpose::STANDARD.encode(text),
            mode: 0o600,
        }
    }

    #[test]
    fn tokens_are_planted_kept_and_taken_back_but_foreign_files_are_left_alone() {
        let state = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let aws = home.path().join(".aws/credentials");
        let env = home.path().join("app/.env");
        std::fs::create_dir_all(home.path().join("app")).unwrap();
        let mine = home.path().join("app/config.yml");
        std::fs::write(&mine, "real: config").unwrap();
        let mut d = Deception {
            enabled: true,
            files: vec![
                token(
                    "t-aws",
                    &aws,
                    "[default]\naws_access_key_id = AKIAEXAMPLE\n",
                ),
                token("t-env", &env, "DATABASE_URL=postgres://u:p@db/x\n"),
                token("t-mine", &mine, "fake"),
            ],
            ..Deception::default()
        };
        let s = sync(&d, state.path());
        assert_eq!(s.watched.len(), 2, "{:?}", s.errors);
        assert_eq!(s.watched[&aws.to_string_lossy().into_owned()], "t-aws");
        assert_eq!(s.errors.len(), 1, "the foreign file is reported");
        assert_eq!(std::fs::read_to_string(&mine).unwrap(), "real: config");
        assert!(
            std::fs::read_to_string(&aws)
                .unwrap()
                .contains("AKIAEXAMPLE")
        );
        let mode = std::fs::metadata(&aws).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Planted again after a delete; kept as is otherwise.
        std::fs::remove_file(&env).unwrap();
        let s = sync(&d, state.path());
        assert!(env.exists() && s.watched.len() == 2);

        // Withdrawn: the file and the directory the agent made go away.
        d.files.retain(|f| f.id != "t-aws");
        let s = sync(&d, state.path());
        assert_eq!(s.removed, vec![aws.to_string_lossy().into_owned()]);
        assert!(!aws.exists() && !home.path().join(".aws").exists());

        // Switched off: everything planted is taken back, the user's file stays.
        d.enabled = false;
        let s = sync(&d, state.path());
        assert!(s.watched.is_empty());
        assert!(!env.exists());
        assert!(
            home.path().join("app").exists(),
            "a directory it did not make stays"
        );
        assert!(mine.exists());
    }

    #[test]
    fn a_changed_withdrawn_token_is_not_deleted() {
        let state = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("kubeconfig");
        let mut d = Deception {
            enabled: true,
            files: vec![token("t1", &p, "apiVersion: v1\n")],
            ..Deception::default()
        };
        sync(&d, state.path());
        std::fs::write(&p, "someone edited this").unwrap();
        d.files.clear();
        let s = sync(&d, state.path());
        assert!(s.removed.is_empty());
        assert!(p.exists());
    }
}
