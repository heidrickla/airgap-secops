//! Agent installers: the agent and sensor programs the server's package brings
//! (the `agents` folder beside the UI) and the files an admin puts in
//! `{data_dir}/agent-installers/`, which win over the package's by name. They
//! are listed with their SHA-256 for signed-in users and served to the hosts
//! that install them, with the CA of the server's certificate as `ca.pem`.
//!
//! A download needs no session: an installer is not a secret, and the install
//! command on the Endpoints page checks the SHA-256 the signed-in page showed
//! before it runs anything. Only plain files directly in the folders, with
//! plain names, are listed or served.

use crate::app::App;
use crate::web::{ApiError, ApiResult, Auth, blocking};
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::SystemTime;
use time::OffsetDateTime;

/// The admin's folder under `data_dir`.
pub const DIR: &str = "agent-installers";
/// The package's folder, beside `ui_dir`.
const SHIPPED: &str = "agents";
const CA: &str = "ca.pem";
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

/// The admin's files, then those of the package whose names the admin did not use.
fn offered(app: &App) -> Vec<(Installer, PathBuf)> {
    let own = app.cfg.data_dir.join(DIR);
    let shipped = app.cfg.ui_dir.with_file_name(SHIPPED);
    let mut out: Vec<(Installer, PathBuf)> = Vec::new();
    for dir in [own, shipped] {
        for i in scan(&dir) {
            if !out.iter().any(|(o, _)| o.name == i.name) {
                let path = dir.join(&i.name);
                out.push((i, path));
            }
        }
    }
    out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    out
}

/// What another computer needs to trust the server's certificate.
#[derive(Debug, PartialEq, Eq)]
enum Trust {
    /// It comes from a CA that every computer trusts.
    Public,
    /// This certificate, in PEM.
    Ca(String),
    /// Its CA is neither public nor in the file.
    Unknown,
}

/// Reads it from the last certificate of the server's chain, the one nearest the root.
fn trust(chain: &Path) -> Trust {
    let last = CertificateDer::pem_file_iter(chain)
        .ok()
        .and_then(|certs| certs.filter_map(Result::ok).last());
    let Some(der) = last else {
        return Trust::Unknown;
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&der) else {
        return Trust::Unknown;
    };
    let issuer = cert.issuer().as_raw();
    // A root's name is kept without the outer sequence's header.
    if webpki_roots::TLS_SERVER_ROOTS.iter().any(|r| {
        issuer.len() - r.subject.len().min(issuer.len()) <= 4 && issuer.ends_with(&r.subject)
    }) {
        return Trust::Public;
    }
    if cert.is_ca() || cert.subject().as_raw() == issuer {
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in base64::engine::general_purpose::STANDARD
            .encode(&der)
            .as_bytes()
            .chunks(64)
        {
            pem.push_str(&String::from_utf8_lossy(line));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        return Trust::Ca(pem);
    }
    Trust::Unknown
}

/// The server's own CA as a file to download, unless the admin put a `ca.pem` in the folder.
fn own_ca(app: &App) -> Trust {
    let made = crate::tls::dev_cert(&app.cfg.data_dir);
    trust(app.cfg.web.cert.as_deref().unwrap_or(&made))
}

async fn list(State(app): State<Arc<App>>, _a: Auth) -> ApiResult<Response> {
    let (installers, trust) = blocking(move || {
        let mut l: Vec<Installer> = offered(&app).into_iter().map(|(i, _)| i).collect();
        if l.iter().any(|i| i.name == CA) {
            return Ok((l, "ca"));
        }
        let trust = match own_ca(&app) {
            Trust::Public => "public",
            Trust::Unknown => "unknown",
            Trust::Ca(pem) => {
                l.push(Installer {
                    name: CA.into(),
                    platform: platform(CA),
                    size: pem.len() as u64,
                    sha256: hex::encode(Sha256::digest(pem.as_bytes())),
                    modified: OffsetDateTime::now_utc(),
                });
                "ca"
            }
        };
        Ok((l, trust))
    })
    .await?;
    Ok(Json(serde_json::json!({
        "folder": DIR, "installers": installers, "trust": trust
    }))
    .into_response())
}

async fn download(
    State(app): State<Arc<App>>,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<Response> {
    if !app.cfg.edr.enabled || !plain_name(&name) {
        return Err(ApiError::not_found("installer"));
    }
    // Served only if the listing has it, so the same rules apply to both.
    let found = blocking(move || {
        if let Some((i, path)) = offered(&app).into_iter().find(|(i, _)| i.name == name) {
            let bytes = std::fs::read(&path)
                .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
            return Ok(Some((name, i.sha256, bytes)));
        }
        Ok(match own_ca(&app) {
            Trust::Ca(pem) if name == CA => Some((
                name,
                hex::encode(Sha256::digest(pem.as_bytes())),
                pem.into_bytes(),
            )),
            _ => None,
        })
    })
    .await?;
    let Some((name, sha256, bytes)) = found else {
        return Err(ApiError::not_found("installer"));
    };
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&sha256) {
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

    #[test]
    fn the_ca_offered_is_the_one_nearest_the_root() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("cert.pem");
        let of = |pem: &str| {
            std::fs::write(&file, pem).unwrap();
            trust(&file)
        };
        let ca = |name: &str| {
            let mut p = CertificateParams::default();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.distinguished_name.push(DnType::CommonName, name);
            let key = KeyPair::generate().unwrap();
            let cert = p.self_signed(&key).unwrap();
            (cert.pem().replace("\r\n", "\n"), Issuer::new(p, key))
        };
        let (pem, issuer) = ca("Home CA");
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["soc".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap()
            .pem();
        assert_eq!(of(&format!("{leaf}{pem}")), Trust::Ca(pem.clone()));
        assert_eq!(of(&leaf), Trust::Unknown, "its CA is not in the file");
        let alone = rcgen::generate_simple_self_signed(vec!["soc".to_owned()]).unwrap();
        assert!(matches!(of(&alone.cert.pem()), Trust::Ca(_)));
        assert_eq!(trust(&d.path().join("none")), Trust::Unknown);

        // A leaf whose issuer has the name of a public root.
        let root = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .find(|r| String::from_utf8_lossy(&r.subject).ends_with("ISRG Root X1"))
            .unwrap();
        assert!(!root.subject.is_empty());
        let mut p = CertificateParams::default();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(
            DnType::CountryName,
            rcgen::DnValue::PrintableString("US".try_into().unwrap()),
        );
        p.distinguished_name.push(
            DnType::OrganizationName,
            rcgen::DnValue::PrintableString("Internet Security Research Group".try_into().unwrap()),
        );
        p.distinguished_name.push(
            DnType::CommonName,
            rcgen::DnValue::PrintableString("ISRG Root X1".try_into().unwrap()),
        );
        let public = Issuer::new(p, KeyPair::generate().unwrap());
        let leaf = CertificateParams::new(vec!["soc".to_owned()])
            .unwrap()
            .signed_by(&key, &public)
            .unwrap();
        assert_eq!(of(&leaf.pem()), Trust::Public);
    }
}
