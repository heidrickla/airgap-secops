//! TLS for the web server. A real certificate comes from config; without one,
//! a self-signed pair is made once under `data_dir/tls/` so development works.

use anyhow::Context;
use std::path::{Path, PathBuf};

pub struct Pair {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// The certificate used when none is configured.
pub fn dev_cert(data_dir: &Path) -> PathBuf {
    data_dir.join("tls/dev-cert.pem")
}

/// Returns the configured pair, or the development pair, creating it if missing.
pub fn resolve(
    cert: Option<&Path>,
    key: Option<&Path>,
    data_dir: &Path,
    names: &[String],
) -> anyhow::Result<Pair> {
    if let (Some(c), Some(k)) = (cert, key) {
        return Ok(Pair {
            cert: c.to_owned(),
            key: k.to_owned(),
        });
    }
    let dir = data_dir.join("tls");
    let pair = Pair {
        cert: dev_cert(data_dir),
        key: dir.join("dev-key.pem"),
    };
    if pair.cert.exists() && pair.key.exists() {
        return Ok(pair);
    }
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let ck = rcgen::generate_simple_self_signed(names.to_vec())
        .context("making a self-signed certificate")?;
    std::fs::write(&pair.cert, ck.cert.pem())?;
    write_private(&pair.key, ck.signing_key.serialize_pem().as_bytes())?;
    tracing::warn!(cert = %pair.cert.display(), "no web.cert configured; using a self-signed development certificate");
    Ok(pair)
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn development_pair_is_made_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let a = resolve(None, None, dir.path(), &["soc".into()]).unwrap();
        let first = std::fs::read(&a.cert).unwrap();
        let b = resolve(None, None, dir.path(), &["soc".into()]).unwrap();
        assert_eq!(first, std::fs::read(&b.cert).unwrap());
        let mode = std::fs::metadata(&b.key).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.mode() & 0o777, 0o600);
    }
}
