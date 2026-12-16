//! Taking release bundles in: an upload on the Updates page, a file dropped in the inbox
//! folder, or the optional fetch. Each is checked against the pinned release key and every
//! file's sha256 before it is stored, under its own sha256.

use super::store::{self, BundleRow};
use crate::app::App;
use secops_core::Severity;
use secops_update::bundle::Bundle;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn tmp_path(dir: &Path) -> PathBuf {
    dir.join(format!(".incoming-{}", uuid::Uuid::now_v7()))
}

/// Checks the bundle at `tmp` (already in `bundles_dir`) and keeps it as `<sha256>.agb`.
/// The file at `tmp` is gone afterwards either way.
pub fn accept(app: &App, tmp: &Path, source: &str, user: &str) -> Result<BundleRow, String> {
    let out = (|| -> Result<BundleRow, String> {
        let key = app.cfg.updates.key()?;
        let b = Bundle::open(tmp, &key).map_err(|e| e.to_string())?;
        let size = std::fs::metadata(tmp).map_err(|e| e.to_string())?.len();
        let dest = app
            .cfg
            .updates
            .bundles_dir
            .join(format!("{}.agb", b.sha256));
        std::fs::rename(tmp, &dest).map_err(|e| e.to_string())?;
        let row = BundleRow {
            sha256: b.sha256.clone(),
            version: b.manifest.version.to_string(),
            received: super::now(),
            source: source.into(),
            size: size as i64,
            manifest: serde_json::to_value(&b.manifest).unwrap_or_default(),
        };
        let new = store::add_bundle(&app.db(), &row).map_err(|e| e.to_string())?;
        if new {
            super::audit(
                app,
                user,
                "updates.bundle_accepted",
                &row.sha256,
                &format!(
                    "version {} from {source}, signed by key {}, {} files",
                    row.version,
                    b.manifest.key_id,
                    b.manifest.files.len()
                ),
            );
        }
        Ok(row)
    })();
    let _ = std::fs::remove_file(tmp);
    if let Err(e) = &out {
        super::audit(app, user, "updates.bundle_refused", source, e);
        super::alert(
            app,
            None,
            "bundle-refused",
            Severity::High,
            "Release bundle refused",
            None,
            &format!("A release bundle from {source} failed verification: {e}"),
        );
    }
    out
}

/// Writes `data` next to the stored bundles and accepts it.
pub fn accept_bytes(app: &App, data: &[u8], source: &str, user: &str) -> Result<BundleRow, String> {
    let dir = &app.cfg.updates.bundles_dir;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let tmp = tmp_path(dir);
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    accept(app, &tmp, source, user)
}

/// Takes every `*.agb` file in the inbox. Accepted files are removed; refused ones move to
/// `inbox/refused/` so they are not tried again.
pub fn scan_inbox(app: &App) {
    let Some(inbox) = &app.cfg.updates.inbox else {
        return;
    };
    let Ok(rd) = std::fs::read_dir(inbox) else {
        return;
    };
    let max = app.cfg.updates.max_bundle_mb << 20;
    for e in rd.flatten() {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_file() || p.extension().and_then(|x| x.to_str()) != Some("agb") {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let result = (|| -> Result<BundleRow, String> {
            let len = e.metadata().map_err(|e| e.to_string())?.len();
            if len > max {
                return Err(format!("{len} bytes is over updates.max_bundle_mb"));
            }
            let dir = &app.cfg.updates.bundles_dir;
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            let tmp = tmp_path(dir);
            // A copy, not a rename: the inbox may be another file system.
            std::fs::copy(&p, &tmp).map_err(|e| e.to_string())?;
            accept(app, &tmp, &format!("inbox:{name}"), "system")
        })();
        match result {
            Ok(_) => {
                let _ = std::fs::remove_file(&p);
            }
            Err(err) => {
                tracing::warn!(file = %name, error = %err, "inbox bundle refused");
                let rej = inbox.join("refused");
                let _ = std::fs::create_dir_all(&rej);
                let _ = std::fs::rename(&p, rej.join(&name));
            }
        }
    }
}

/// The optional fetch: off unless `updates.fetch_url` is set.
pub async fn fetch_if_due(app: &Arc<App>) {
    let Some(url) = app.cfg.updates.fetch_url.clone() else {
        return;
    };
    let last: i64 = store::setting(&app.db(), "last_fetch")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if super::now() - last < app.cfg.updates.fetch_hours as i64 * 3600 {
        return;
    }
    let _ = store::set_setting(&app.db(), "last_fetch", &super::now().to_string());
    if let Err(e) = fetch(app, &url).await {
        tracing::warn!(error = %e, "release fetch failed");
        super::audit(app, "system", "updates.fetch_failed", &url, &e);
    }
}

pub async fn fetch(app: &Arc<App>, base: &str) -> Result<BundleRow, String> {
    let mut b = reqwest::Client::builder().timeout(std::time::Duration::from_secs(600));
    if let Some(ca) = &app.cfg.updates.fetch_ca_file {
        let pem = std::fs::read(ca).map_err(|e| e.to_string())?;
        for c in reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| e.to_string())? {
            b = b.add_root_certificate(c);
        }
    }
    let client = b.build().map_err(|e| e.to_string())?;
    let url = format!("{}/latest.agb", base.trim_end_matches('/'));
    let mut resp = client
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.to_string())?;
    let max = app.cfg.updates.max_bundle_mb << 20;
    let dir = app.cfg.updates.bundles_dir.clone();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tmp = tmp_path(&dir);
    let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    let mut got = 0u64;
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        got += chunk.len() as u64;
        if got > max {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err("the download is over updates.max_bundle_mb".into());
        }
        f.write_all(&chunk).map_err(|e| e.to_string())?;
    }
    drop(f);
    let a = app.clone();
    tokio::task::spawn_blocking(move || accept(&a, &tmp, "fetch", "system"))
        .await
        .map_err(|e| e.to_string())?
}

/// The stored bundle file for a sha256 the database knows.
pub fn path(app: &App, sha: &str) -> Option<PathBuf> {
    if !secops_update::protocol::is_sha256(sha) {
        return None;
    }
    store::bundle(&app.db(), sha).ok().flatten()?;
    let p = app.cfg.updates.bundles_dir.join(format!("{sha}.agb"));
    p.is_file().then_some(p)
}

/// Opens a stored bundle, checking it again.
pub fn open(app: &App, sha: &str) -> Result<Bundle, String> {
    let p = path(app, sha).ok_or("no such bundle")?;
    Bundle::open(&p, &app.cfg.updates.key()?).map_err(|e| e.to_string())
}
