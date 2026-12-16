//! Agent installers: the files an admin puts in `{data_dir}/agent-installers/`
//! (the Windows `airgap-agent.exe`, `install.ps1`, the server's `ca.pem`, a
//! Linux build), listed with their SHA-256 for signed-in users and served to
//! the hosts that install them.
//!
//! A download needs no session: an installer is not a secret, and the install
//! command on the Endpoints page checks the SHA-256 the signed-in page showed
//! before it runs anything. Only plain files directly in the folder, with
//! plain names, are listed or served. No folder means nothing is offered.

use crate::app::App;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::SystemTime;
use time::OffsetDateTime;

/// The folder under `data_dir`.
pub const DIR: &str = "agent-installers";
/// Most files listed; the rest are ignored.
const MAX_FILES: usize = 64;
/// Largest file served (a release build is about 20 MB).
const MAX_BYTES: u64 = 512 * 1024 * 1024;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/fleet/installers", get(list))
        .route("/api/agent/installers/{name}", get(download))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Installer {
    pub name: String,
    /// `windows`, `linux` or `any` (a CA certificate), from the name.
    pub platform: &'static str,
    pub size: u64,
    pub sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    pub modified: OffsetDateTime,
}

/// A name served as is: letters, digits, `.`, `-`, `_`, not starting with a dot.
pub fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub fn platform(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if [".exe", ".msi", ".ps1", ".zip"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        "windows"
    } else if [".pem", ".crt", ".cer"].iter().any(|e| lower.ends_with(e)) {
        "any"
    } else {
        "linux"
    }
}

type Key = (PathBuf, u64, SystemTime);

/// SHA-256 by path, size and modification time: a file is hashed once.
fn hash_cache() -> &'static Mutex<HashMap<Key, String>> {
    static CACHE: OnceLock<Mutex<HashMap<Key, String>>> = OnceLock::new();
    CACHE.get_or_init(Mutex::default)
}

fn sha256(path: &Path, size: u64, modified: SystemTime) -> std::io::Result<String> {
    let key = (path.to_owned(), size, modified);
    if let Some(h) = hash_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return Ok(h.clone());
    }
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let hex = hex::encode(h.finalize());
    let mut cache = hash_cache().lock().unwrap_or_else(PoisonError::into_inner);
    if cache.len() > 4 * MAX_FILES {
        cache.clear();
    }
    cache.insert(key, hex.clone());
    Ok(hex)
}

/// The installers in `dir`, by name. Links, folders and odd names are skipped.
pub fn scan(dir: &Path) -> Vec<Installer> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let Some(name) = e.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !plain_name(&name) {
            continue;
        }
        // symlink_metadata: a link is not followed out of the folder.
        let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_BYTES {
            continue;
        }
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let Ok(sha256) = sha256(&e.path(), meta.len(), modified) else {
            continue;
        };
        out.push(Installer {
            platform: platform(&name),
            name,
            size: meta.len(),
            sha256,
            modified: OffsetDateTime::from(modified),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.truncate(MAX_FILES);
    out
}

fn dir(app: &App) -> PathBuf {
    app.cfg.data_dir.join(DIR)
}

async fn list(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let d = dir(&app);
    let installers = blocking(move || Ok(scan(&d))).await?;
    Ok(Json(serde_json::json!({ "folder": DIR, "installers": installers })).into_response())
}

async fn download(
    State(app): State<Arc<App>>,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<Response> {
    if !app.cfg.edr.enabled || !plain_name(&name) {
        return Err(ApiError::not_found("installer"));
    }
    let d = dir(&app);
    let wanted = name.clone();
    // Served only if the listing has it, so the same rules apply to both.
    let found = blocking(move || Ok(scan(&d).into_iter().find(|i| i.name == wanted))).await?;
    let Some(i) = found else {
        return Err(ApiError::not_found("installer"));
    };
    let path = dir(&app).join(&i.name);
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", i.name)) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&i.sha256) {
        h.insert("x-sha256", v);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_files_with_plain_names_are_listed() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("airgap-agent.exe"), b"MZ agent").unwrap();
        std::fs::write(d.path().join("ca.pem"), b"-----BEGIN CERTIFICATE-----").unwrap();
        std::fs::write(d.path().join(".hidden"), b"x").unwrap();
        std::fs::write(d.path().join("with space.exe"), b"x").unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", d.path().join("passwd")).unwrap();
        let l = scan(d.path());
        let names: Vec<&str> = l.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["airgap-agent.exe", "ca.pem"]);
        assert_eq!(l[0].platform, "windows");
        assert_eq!(l[1].platform, "any");
        assert_eq!(l[0].size, 8);
        assert_eq!(l[0].sha256, hex::encode(Sha256::digest(b"MZ agent")));
        assert!(scan(&d.path().join("missing")).is_empty());
        assert!(!plain_name("../etc/passwd") && !plain_name("a/b") && !plain_name(""));
        assert_eq!(platform("airgap-agent"), "linux");
    }
}
