//! The ed25519 checkpoint key. The private key is a PKCS#8 PEM file readable
//! only by root (systemd hands it to the service as a credential); the public
//! key goes in a one-line text file beside the config, to be copied off the box.

use crate::{IntegrityError, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub fn from_bytes(b: &[u8]) -> Result<PublicKey> {
        Ok(PublicKey(b.try_into().map_err(|_| {
            IntegrityError::Key(format!(
                "an ed25519 public key has 32 bytes, not {}",
                b.len()
            ))
        })?))
    }

    /// The first 8 bytes of the key's SHA-256, in hex: short enough to read
    /// aloud when comparing with the copy kept off the box.
    pub fn id(&self) -> String {
        hex::encode(&Sha256::digest(self.0)[..8])
    }

    pub fn to_base64(&self) -> String {
        B64.encode(self.0)
    }

    /// The public key file's one line: `ed25519 <base64 key> <key id>`.
    pub fn to_line(&self) -> String {
        format!("ed25519 {} {}", self.to_base64(), self.id())
    }

    /// Reads the public key file's form; comment lines start with `#`.
    pub fn parse(text: &str) -> Result<PublicKey> {
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .ok_or_else(|| IntegrityError::Key("the public key file is empty".into()))?;
        let mut parts = line.split_whitespace();
        let (Some("ed25519"), Some(b64)) = (parts.next(), parts.next()) else {
            return Err(IntegrityError::Key(
                "the public key file does not hold an `ed25519 <base64>` line".into(),
            ));
        };
        let bytes = B64
            .decode(b64)
            .map_err(|e| IntegrityError::Key(format!("public key base64: {e}")))?;
        PublicKey::from_bytes(&bytes)
    }

    pub fn load(path: &Path) -> Result<PublicKey> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| IntegrityError::Key(format!("reading {}: {e}", path.display())))?;
        PublicKey::parse(&text)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, self.0)
            .verify(message, signature)
            .is_ok()
    }
}

pub struct SigningKey {
    pair: Ed25519KeyPair,
    public: PublicKey,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SigningKey({})", self.public.id())
    }
}

impl SigningKey {
    pub fn generate() -> Result<(SigningKey, Vec<u8>)> {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| IntegrityError::Key("the system random source failed".into()))?;
        let key = SigningKey::from_pkcs8(doc.as_ref())?;
        Ok((key, doc.as_ref().to_vec()))
    }

    fn from_pkcs8(der: &[u8]) -> Result<SigningKey> {
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
            .map_err(|e| IntegrityError::Key(format!("not an ed25519 PKCS#8 key: {e}")))?;
        let public = PublicKey::from_bytes(pair.public_key().as_ref())?;
        Ok(SigningKey { pair, public })
    }

    pub fn from_pem(text: &str) -> Result<SigningKey> {
        let start = text
            .find(PEM_BEGIN)
            .ok_or_else(|| IntegrityError::Key("no PRIVATE KEY block".into()))?;
        let body = &text[start + PEM_BEGIN.len()..];
        let end = body
            .find(PEM_END)
            .ok_or_else(|| IntegrityError::Key("the PRIVATE KEY block has no end".into()))?;
        let b64: String = body[..end].split_whitespace().collect();
        let der = B64
            .decode(b64)
            .map_err(|e| IntegrityError::Key(format!("private key base64: {e}")))?;
        SigningKey::from_pkcs8(&der)
    }

    pub fn load(path: &Path) -> Result<SigningKey> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| IntegrityError::Key(format!("reading {}: {e}", path.display())))?;
        SigningKey::from_pem(&text)
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.pair.sign(message).as_ref().to_vec()
    }
}

fn pem(der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = format!("{PEM_BEGIN}\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(PEM_END);
    out.push('\n');
    out
}

/// The public key file that goes with a key file: `integrity.key` gives `integrity.pub`.
pub fn default_public_path(key_file: &Path) -> PathBuf {
    key_file.with_extension("pub")
}

/// Creates a key file (mode 0600, refusing to overwrite one) and writes its
/// public key file (mode 0644, replaced).
pub fn generate_files(key_file: &Path, public_file: &Path) -> Result<SigningKey> {
    let (key, der) = SigningKey::generate()?;
    if let Some(dir) = key_file.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(key_file)
        .map_err(|e| IntegrityError::Key(format!("creating {}: {e}", key_file.display())))?;
    f.write_all(pem(&der).as_bytes())?;
    f.sync_all()?;
    write_public(public_file, key.public())?;
    Ok(key)
}

pub fn write_public(path: &Path, key: &PublicKey) -> Result<()> {
    let text = format!(
        "# airgap-secops integrity public key. Keep a copy off this server: verify checks\n# every checkpoint signature against it.\n{}\n",
        key.to_line()
    );
    std::fs::write(path, text)?;
    #[cfg(unix)]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_files_load_back_and_sign() {
        let dir = tempfile::tempdir().unwrap();
        let (k, p) = (dir.path().join("i.key"), dir.path().join("i.pub"));
        let key = generate_files(&k, &p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&k).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let again = SigningKey::load(&k).unwrap();
        let public = PublicKey::load(&p).unwrap();
        assert_eq!(again.public(), key.public());
        assert_eq!(&public, key.public());
        let sig = again.sign(b"checkpoint");
        assert!(public.verify(b"checkpoint", &sig));
        assert!(!public.verify(b"checkpoinT", &sig));
        assert_eq!(public.id().len(), 16);
        assert!(
            generate_files(&k, &p).is_err(),
            "an existing key is never overwritten"
        );
    }
}
