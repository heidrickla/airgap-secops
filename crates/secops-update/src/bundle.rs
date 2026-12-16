//! Signed release bundles.
//!
//! A bundle is one file:
//!
//! ```text
//! b"AIRGAPBUNDLE1\n"                 magic
//! u32, big-endian                     length of the manifest
//! manifest                            JSON, see [`Manifest`]
//! 64 bytes                            Ed25519 signature over DOMAIN || manifest
//! file data                           each file in manifest order, `size` bytes each
//! ```
//!
//! The signature covers the manifest, and the manifest holds the sha256 and size of every
//! file, so one signature covers everything. Opening a bundle checks the signature against the
//! pinned public key before the manifest is even parsed, then every size and hash; nothing in
//! a bundle is used before both pass. The private key never enters the repository: the build
//! host signs with `airgap-bundle build --key <file>`, or with `--signer`, a command that holds
//! the key elsewhere (a signing host reached over SSH) and returns only a signature.

use crate::version::Version;
use base64::Engine;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

pub const MAGIC: &[u8] = b"AIRGAPBUNDLE1\n";
/// Signatures are over this prefix and the manifest, so a signature made for anything else
/// with the same key can never pass as a bundle signature.
pub const DOMAIN: &[u8] = b"airgap-secops release bundle v1\0";
pub const SIG_LEN: usize = 64;
/// A manifest larger than this is refused before it is read.
pub const MAX_MANIFEST: u32 = 4 * 1024 * 1024;
/// Most files one bundle may hold.
pub const MAX_FILES: usize = 20_000;
pub const FORMAT: u32 = 1;
pub const PRODUCT: &str = "airgap-secops";

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("not a release bundle: {0}")]
    Format(String),
    #[error(
        "the signature does not verify with the pinned release key {pinned} (the bundle names key {named}); it was signed by another key or changed after signing"
    )]
    BadSignature { pinned: String, named: String },
    #[error("{path}: the sha256 does not match the manifest")]
    HashMismatch { path: String },
    #[error("{path}: the bundle ends before the file does")]
    Truncated { path: String },
    #[error("the bundle has data after its last file")]
    TrailingData,
    #[error(
        "version {new} is older than the installed {current}; a downgrade needs an explicit rollback"
    )]
    Downgrade { current: Version, new: Version },
    #[error("version {0} is already installed")]
    AlreadyInstalled(Version),
    #[error("a rollback goes to an older version; {new} is not older than {current}")]
    NotARollback { current: Version, new: Version },
    #[error(
        "{component} {current} is older than {min}, the oldest this bundle upgrades; install {min} first"
    )]
    Incompatible {
        component: String,
        current: Version,
        min: Version,
    },
    #[error("the bundle has no {0} file")]
    Missing(String),
    #[error("key: {0}")]
    Key(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, BundleError>;

/// What a file in a bundle is, which decides where it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum FileKind {
    /// `bin/airgap-secops`
    Server,
    /// `bin/airgap-sensor`
    Sensor,
    /// `bin/airgap-agent`
    AgentLinux,
    /// `bin/airgap-agent.exe`, once the Windows build ships.
    AgentWindows,
    /// `ui/...`
    Ui,
    /// `rules/...`
    Rules,
    /// `playbooks/...`
    Playbooks,
}

impl FileKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FileKind::Server => "server",
            FileKind::Sensor => "sensor",
            FileKind::AgentLinux => "agent-linux",
            FileKind::AgentWindows => "agent-windows",
            FileKind::Ui => "ui",
            FileKind::Rules => "rules",
            FileKind::Playbooks => "playbooks",
        }
    }

    pub fn parse(s: &str) -> Option<FileKind> {
        Some(match s {
            "server" => FileKind::Server,
            "sensor" => FileKind::Sensor,
            "agent-linux" => FileKind::AgentLinux,
            "agent-windows" => FileKind::AgentWindows,
            "ui" => FileKind::Ui,
            "rules" => FileKind::Rules,
            "playbooks" => FileKind::Playbooks,
            _ => return None,
        })
    }

    /// The one path a binary kind has, or the folder a tree kind lives under.
    pub fn path(&self) -> &'static str {
        match self {
            FileKind::Server => "bin/airgap-secops",
            FileKind::Sensor => "bin/airgap-sensor",
            FileKind::AgentLinux => "bin/airgap-agent",
            FileKind::AgentWindows => "bin/airgap-agent.exe",
            FileKind::Ui => "ui",
            FileKind::Rules => "rules",
            FileKind::Playbooks => "playbooks",
        }
    }

    pub fn is_binary(&self) -> bool {
        matches!(
            self,
            FileKind::Server | FileKind::Sensor | FileKind::AgentLinux | FileKind::AgentWindows
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub kind: FileKind,
    pub size: u64,
    pub sha256: String,
    /// Unix mode bits the file is installed with.
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinCompatible {
    pub server: Version,
    pub sensor: Version,
    pub agent: Version,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Migration {
    pub id: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub product: String,
    pub version: Version,
    /// RFC 3339.
    pub created: String,
    /// The first 8 bytes of sha256 over the public key, in hex.
    pub key_id: String,
    /// The oldest installed version of each component that may update straight to this one.
    pub min_compatible: MinCompatible,
    /// Schema migrations the server runs when it first starts on this version.
    #[serde(default)]
    pub migrations: Vec<Migration>,
    pub files: Vec<FileEntry>,
}

impl Manifest {
    pub fn file(&self, kind: FileKind) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.kind == kind)
    }

    pub fn has(&self, kind: FileKind) -> bool {
        self.files.iter().any(|f| f.kind == kind)
    }

    /// The minimum version for the component that `kind` updates.
    pub fn min_for(&self, kind: FileKind) -> Version {
        match kind {
            FileKind::Sensor => self.min_compatible.sensor,
            FileKind::AgentLinux | FileKind::AgentWindows => self.min_compatible.agent,
            _ => self.min_compatible.server,
        }
    }

    /// Structural checks that hold for every valid manifest.
    pub fn validate(&self) -> Result<()> {
        let bad = |m: String| Err(BundleError::Format(m));
        if self.format != FORMAT {
            return bad(format!("format {} is not supported", self.format));
        }
        if self.product != PRODUCT {
            return bad(format!("the bundle is for {:?}", self.product));
        }
        if self.files.is_empty() || self.files.len() > MAX_FILES {
            return bad(format!("{} files", self.files.len()));
        }
        let mut seen = std::collections::HashSet::new();
        for f in &self.files {
            check_path(&f.path, f.kind)?;
            if !seen.insert(f.path.as_str()) {
                return bad(format!("{} appears twice", f.path));
            }
            if f.sha256.len() != 64 || !f.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return bad(format!("{}: the sha256 is not 64 hex digits", f.path));
            }
            if f.mode & !0o777 != 0 || f.mode & 0o022 != 0 {
                return bad(format!(
                    "{}: mode {:o} is not allowed (no setuid, no group or world write)",
                    f.path, f.mode
                ));
            }
        }
        for m in &self.migrations {
            if !is_word(&m.id) {
                return bad(format!("migration id {:?}", m.id));
            }
        }
        Ok(())
    }
}

fn is_word(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A bundle path is relative, has no `.` or `..` parts, uses plain characters, and sits where
/// its kind belongs.
pub fn check_path(p: &str, kind: FileKind) -> Result<()> {
    let bad = || {
        Err(BundleError::Format(format!(
            "unsafe or misplaced path {p:?}"
        )))
    };
    if p.is_empty() || p.len() > 255 || p.starts_with('/') || p.contains('\\') {
        return bad();
    }
    if !p
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'+'))
    {
        return bad();
    }
    for c in Path::new(p).components() {
        match c {
            Component::Normal(s) if !s.to_string_lossy().starts_with('.') || s == ".keep" => {}
            _ => return bad(),
        }
    }
    let ok = if kind.is_binary() {
        p == kind.path()
    } else {
        p.strip_prefix(kind.path())
            .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
    };
    if ok { Ok(()) } else { bad() }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// The pinned release public key: 32 raw bytes, kept as one line of base64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    /// Reads the text form; `#` comment lines and blank lines are skipped.
    pub fn parse(text: &str) -> Result<PublicKey> {
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .ok_or_else(|| BundleError::Key("the public key file is empty".into()))?;
        let line = line.strip_prefix("ed25519:").unwrap_or(line);
        let raw = base64::engine::general_purpose::STANDARD
            .decode(line)
            .map_err(|_| BundleError::Key("the public key is not base64".into()))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| BundleError::Key("an Ed25519 public key is 32 bytes".into()))?;
        Ok(PublicKey(arr))
    }

    pub fn load(path: &Path) -> Result<PublicKey> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            BundleError::Key(format!("reading the public key {}: {e}", path.display()))
        })?;
        PublicKey::parse(&text)
    }

    pub fn to_text(&self) -> String {
        format!(
            "ed25519:{}\n",
            base64::engine::general_purpose::STANDARD.encode(self.0)
        )
    }

    pub fn key_id(&self) -> String {
        hex::encode(&Sha256::digest(self.0)[..8])
    }

    pub fn verify(&self, message: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(message, sig)
            .is_ok()
    }
}

/// The release signing key, held only on the build host.
pub struct SigningKey(Ed25519KeyPair);

impl SigningKey {
    /// A new key pair as a PKCS#8 document; write it to a 0600 file outside the repository.
    pub fn generate_pkcs8() -> Result<Vec<u8>> {
        let rng = ring::rand::SystemRandom::new();
        Ed25519KeyPair::generate_pkcs8(&rng)
            .map(|d| d.as_ref().to_vec())
            .map_err(|_| BundleError::Key("generating the key pair failed".into()))
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<SigningKey> {
        Ed25519KeyPair::from_pkcs8(der)
            .map(SigningKey)
            .map_err(|_| BundleError::Key("the private key is not an Ed25519 PKCS#8 key".into()))
    }

    /// Reads a private key file: raw PKCS#8 DER, or the same in base64.
    pub fn load(path: &Path) -> Result<SigningKey> {
        let raw = std::fs::read(path).map_err(|e| {
            BundleError::Key(format!("reading the private key {}: {e}", path.display()))
        })?;
        if let Ok(k) = SigningKey::from_pkcs8(&raw) {
            return Ok(k);
        }
        let text = String::from_utf8_lossy(&raw);
        let der = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|_| BundleError::Key("the private key is not PKCS#8".into()))?;
        SigningKey::from_pkcs8(&der)
    }

    pub fn public(&self) -> PublicKey {
        let mut k = [0u8; 32];
        k.copy_from_slice(self.0.public_key().as_ref());
        PublicKey(k)
    }

    fn sign_manifest(&self, manifest: &[u8]) -> [u8; SIG_LEN] {
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(manifest);
        let mut out = [0u8; SIG_LEN];
        out.copy_from_slice(self.0.sign(&msg).as_ref());
        out
    }
}

/// Signs a bundle manifest: the key itself, or a command that holds it.
pub trait Signer {
    fn public_key(&self) -> PublicKey;
    /// The Ed25519 signature over [`DOMAIN`] and the manifest.
    fn sign(&self, manifest: &[u8]) -> Result<[u8; SIG_LEN]>;
}

impl Signer for SigningKey {
    fn public_key(&self) -> PublicKey {
        self.public()
    }
    fn sign(&self, manifest: &[u8]) -> Result<[u8; SIG_LEN]> {
        Ok(self.sign_manifest(manifest))
    }
}

/// Signs through a command that holds the key elsewhere, such as
/// `ssh signer 'release.sign {}'`. The command reads the manifest on stdin and
/// prints a line `signature=<base64>`; anything else it prints is ignored, and its stderr
/// passes through. The signature is checked against `public` before it is used, so a command
/// that signs with any other key, or signs something else, fails the build.
pub struct CommandSigner {
    pub program: String,
    pub args: Vec<String>,
    pub public: PublicKey,
}

impl CommandSigner {
    fn signature_line(stdout: &[u8]) -> Option<Vec<u8>> {
        let text = std::str::from_utf8(stdout).ok()?;
        let b64 = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("signature="))?;
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .ok()
    }
}

impl Signer for CommandSigner {
    fn public_key(&self) -> PublicKey {
        self.public
    }
    fn sign(&self, manifest: &[u8]) -> Result<[u8; SIG_LEN]> {
        use std::process::{Command, Stdio};
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| BundleError::Key(format!("running the signer {}: {e}", self.program)))?;
        let mut stdin = child.stdin.take().expect("stdin is piped");
        let data = manifest.to_vec();
        let writer = std::thread::spawn(move || stdin.write_all(&data));
        let out = child
            .wait_with_output()
            .map_err(|e| BundleError::Key(format!("waiting for the signer: {e}")))?;
        let _ = writer.join();
        if !out.status.success() {
            return Err(BundleError::Key(format!(
                "the signer {} exited with {}",
                self.program, out.status
            )));
        }
        let sig: [u8; SIG_LEN] = Self::signature_line(&out.stdout)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                BundleError::Key("the signer printed no 64-byte signature= line".into())
            })?;
        let mut msg = DOMAIN.to_vec();
        msg.extend_from_slice(manifest);
        if !self.public.verify(&msg, &sig) {
            return Err(BundleError::Key(format!(
                "the signer's signature does not verify with release key {}",
                self.public.key_id()
            )));
        }
        Ok(sig)
    }
}

/// A file to put in a new bundle.
pub struct Source {
    pub path: String,
    pub kind: FileKind,
    pub mode: u32,
    pub data: SourceData,
}

pub enum SourceData {
    Bytes(Vec<u8>),
    File(PathBuf),
}

impl SourceData {
    fn read(&self) -> Result<Vec<u8>> {
        match self {
            SourceData::Bytes(b) => Ok(b.clone()),
            SourceData::File(p) => Ok(std::fs::read(p)?),
        }
    }
}

/// What goes into a manifest besides the files.
pub struct BuildInfo {
    pub version: Version,
    pub created: String,
    pub min_compatible: MinCompatible,
    pub migrations: Vec<Migration>,
}

/// Writes a signed bundle and returns its manifest.
pub fn build(
    info: BuildInfo,
    mut sources: Vec<Source>,
    key: &dyn Signer,
    out: &mut impl Write,
) -> Result<Manifest> {
    sources.sort_by(|a, b| a.path.cmp(&b.path));
    let mut files = Vec::with_capacity(sources.len());
    let mut blobs = Vec::with_capacity(sources.len());
    for s in &sources {
        let data = s.data.read()?;
        files.push(FileEntry {
            path: s.path.clone(),
            kind: s.kind,
            size: data.len() as u64,
            sha256: sha256_hex(&data),
            mode: s.mode,
        });
        blobs.push(data);
    }
    let manifest = Manifest {
        format: FORMAT,
        product: PRODUCT.into(),
        version: info.version,
        created: info.created,
        key_id: key.public_key().key_id(),
        min_compatible: info.min_compatible,
        migrations: info.migrations,
        files,
    };
    manifest.validate()?;
    let raw = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| BundleError::Format(format!("serializing the manifest: {e}")))?;
    let len = u32::try_from(raw.len())
        .ok()
        .filter(|l| *l <= MAX_MANIFEST)
        .ok_or_else(|| BundleError::Format("the manifest is too large".into()))?;
    // Signed before anything is written, so a signer that fails leaves no partial bundle.
    let sig = key.sign(&raw)?;
    out.write_all(MAGIC)?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(&raw)?;
    out.write_all(&sig)?;
    for b in &blobs {
        out.write_all(b)?;
    }
    out.flush()?;
    Ok(manifest)
}

/// Checks a detached manifest and its signature (what agents fetch), then parses and
/// validates it. Nothing is parsed before the signature passes.
pub fn verify_manifest(raw: &[u8], sig: &[u8], key: &PublicKey) -> Result<Manifest> {
    let mut msg = DOMAIN.to_vec();
    msg.extend_from_slice(raw);
    if sig.len() != SIG_LEN || !key.verify(&msg, sig) {
        // Only for the message: an unsigned manifest's key id is not trusted for anything.
        let named = serde_json::from_slice::<serde_json::Value>(raw)
            .ok()
            .and_then(|v| v.get("key_id").and_then(|k| k.as_str()).map(String::from))
            .filter(|s| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or_else(|| "unknown".into());
        return Err(BundleError::BadSignature {
            pinned: key.key_id(),
            named,
        });
    }
    let m: Manifest = serde_json::from_slice(raw)
        .map_err(|e| BundleError::Format(format!("the manifest: {e}")))?;
    m.validate()?;
    Ok(m)
}

/// A bundle whose signature and every file hash have been checked.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub path: PathBuf,
    pub manifest: Manifest,
    /// The manifest exactly as signed, and its signature, for passing on to agents.
    pub manifest_raw: Vec<u8>,
    pub signature: Vec<u8>,
    /// sha256 of the whole bundle file, its name in the server's store.
    pub sha256: String,
    data_offset: u64,
}

fn read_exact_or(r: &mut impl Read, buf: &mut [u8], what: &str) -> Result<()> {
    r.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            BundleError::Format(format!("the file ends inside the {what}"))
        } else {
            BundleError::Io(e)
        }
    })
}

impl Bundle {
    /// Opens and fully verifies a bundle: magic, signature, manifest, then the size and sha256
    /// of every file, and that nothing follows the last one.
    pub fn open(path: &Path, key: &PublicKey) -> Result<Bundle> {
        let f = File::open(path)?;
        let mut whole = Sha256::new();
        let mut r = HashingReader {
            inner: BufReader::with_capacity(1 << 16, f),
            hash: &mut whole,
        };
        let mut magic = vec![0u8; MAGIC.len()];
        read_exact_or(&mut r, &mut magic, "header")?;
        if magic != MAGIC {
            return Err(BundleError::Format("the magic bytes are wrong".into()));
        }
        let mut len = [0u8; 4];
        read_exact_or(&mut r, &mut len, "header")?;
        let len = u32::from_be_bytes(len);
        if len == 0 || len > MAX_MANIFEST {
            return Err(BundleError::Format(format!("manifest length {len}")));
        }
        let mut raw = vec![0u8; len as usize];
        read_exact_or(&mut r, &mut raw, "manifest")?;
        let mut sig = vec![0u8; SIG_LEN];
        read_exact_or(&mut r, &mut sig, "signature")?;
        let manifest = verify_manifest(&raw, &sig, key)?;
        let data_offset = (MAGIC.len() + 4 + raw.len() + SIG_LEN) as u64;
        let mut buf = vec![0u8; 1 << 16];
        for f in &manifest.files {
            let mut h = Sha256::new();
            let mut left = f.size;
            while left > 0 {
                let n = (left as usize).min(buf.len());
                r.read_exact(&mut buf[..n]).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        BundleError::Truncated {
                            path: f.path.clone(),
                        }
                    } else {
                        BundleError::Io(e)
                    }
                })?;
                h.update(&buf[..n]);
                left -= n as u64;
            }
            if hex::encode(h.finalize()) != f.sha256.to_ascii_lowercase() {
                return Err(BundleError::HashMismatch {
                    path: f.path.clone(),
                });
            }
        }
        if r.read(&mut buf[..1])? != 0 {
            return Err(BundleError::TrailingData);
        }
        drop(r);
        Ok(Bundle {
            path: path.to_owned(),
            manifest,
            manifest_raw: raw,
            signature: sig,
            sha256: hex::encode(whole.finalize()),
            data_offset,
        })
    }

    fn offset_of(&self, entry: &FileEntry) -> u64 {
        let mut off = self.data_offset;
        for f in &self.manifest.files {
            if f.path == entry.path {
                break;
            }
            off += f.size;
        }
        off
    }

    /// One file's bytes, hashed again as they are read, so a bundle changed on disk after
    /// [`Bundle::open`] is caught.
    pub fn read(&self, entry: &FileEntry) -> Result<Vec<u8>> {
        use std::io::Seek;
        let mut f = File::open(&self.path)?;
        f.seek(std::io::SeekFrom::Start(self.offset_of(entry)))?;
        let mut data = vec![
            0u8;
            usize::try_from(entry.size).map_err(|_| {
                BundleError::Format(format!("{} is too large for this host", entry.path))
            })?
        ];
        f.read_exact(&mut data)
            .map_err(|_| BundleError::Truncated {
                path: entry.path.clone(),
            })?;
        if sha256_hex(&data) != entry.sha256.to_ascii_lowercase() {
            return Err(BundleError::HashMismatch {
                path: entry.path.clone(),
            });
        }
        Ok(data)
    }

    pub fn read_kind(&self, kind: FileKind) -> Result<Vec<u8>> {
        let e = self
            .manifest
            .file(kind)
            .ok_or_else(|| BundleError::Missing(kind.as_str().into()))?;
        self.read(e)
    }

    /// Writes every file of `kind` under `dest`, keeping its path below the kind's folder
    /// (`ui/app.js` goes to `dest/app.js`). Paths were checked when the manifest was.
    pub fn extract_tree(&self, kind: FileKind, dest: &Path) -> Result<usize> {
        let mut n = 0;
        for f in self.manifest.files.iter().filter(|f| f.kind == kind) {
            let rel = f
                .path
                .strip_prefix(kind.path())
                .and_then(|r| r.strip_prefix('/'))
                .ok_or_else(|| BundleError::Format(format!("misplaced path {}", f.path)))?;
            let out = dest.join(rel);
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out, self.read(f)?)?;
            set_mode(&out, f.mode)?;
            n += 1;
        }
        Ok(n)
    }
}

#[cfg(unix)]
pub fn set_mode(p: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
pub fn set_mode(_: &Path, _: u32) -> std::io::Result<()> {
    Ok(())
}

struct HashingReader<'a, R> {
    inner: R,
    hash: &'a mut Sha256,
}

impl<R: Read> Read for HashingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

/// Whether to install `new` over `current`. An update must move forward; going back is only
/// allowed as an explicit rollback, and then it must go back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    Upgrade,
    Rollback,
}

pub fn check_version(current: Option<Version>, new: Version, intent: Intent) -> Result<()> {
    let Some(current) = current else {
        return match intent {
            Intent::Upgrade => Ok(()),
            Intent::Rollback => Err(BundleError::Format(
                "a rollback needs a known installed version".into(),
            )),
        };
    };
    match intent {
        Intent::Upgrade if new > current => Ok(()),
        Intent::Upgrade if new == current => Err(BundleError::AlreadyInstalled(new)),
        Intent::Upgrade => Err(BundleError::Downgrade { current, new }),
        Intent::Rollback if new < current => Ok(()),
        Intent::Rollback => Err(BundleError::NotARollback { current, new }),
    }
}

/// Checks the downgrade rule and the bundle's minimum compatible version for one component.
pub fn check_install(
    manifest: &Manifest,
    kind: FileKind,
    current: Option<Version>,
    intent: Intent,
) -> Result<()> {
    check_version(current, manifest.version, intent)?;
    if let (Intent::Upgrade, Some(cur)) = (intent, current) {
        let min = manifest.min_for(kind);
        if cur < min {
            return Err(BundleError::Incompatible {
                component: kind.as_str().into(),
                current: cur,
                min,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn key() -> SigningKey {
        SigningKey::from_pkcs8(&SigningKey::generate_pkcs8().unwrap()).unwrap()
    }

    pub fn info(v: &str) -> BuildInfo {
        BuildInfo {
            version: v.parse().unwrap(),
            created: "2026-12-15T00:00:00Z".into(),
            min_compatible: MinCompatible {
                server: Version::new(0, 1, 0),
                sensor: Version::new(0, 1, 0),
                agent: Version::new(0, 1, 0),
            },
            migrations: vec![Migration {
                id: "0002-updates".into(),
                description: "patching tables".into(),
            }],
        }
    }

    pub fn sources() -> Vec<Source> {
        let s = |path: &str, kind, data: &[u8], mode| Source {
            path: path.into(),
            kind,
            mode,
            data: SourceData::Bytes(data.to_vec()),
        };
        vec![
            s(
                "bin/airgap-secops",
                FileKind::Server,
                b"server binary v2",
                0o755,
            ),
            s("bin/airgap-sensor", FileKind::Sensor, b"sensor v2", 0o755),
            s("bin/airgap-agent", FileKind::AgentLinux, b"agent v2", 0o755),
            s("ui/index.html", FileKind::Ui, b"<html>", 0o644),
            s("ui/pages/a.js", FileKind::Ui, b"export {}", 0o644),
            s("rules/r.yml", FileKind::Rules, b"id: r", 0o644),
            s("playbooks/p.yml", FileKind::Playbooks, b"id: p", 0o644),
        ]
    }

    /// A signed bundle written to `dir/name`.
    pub fn write_bundle(dir: &Path, name: &str, v: &str, key: &SigningKey) -> PathBuf {
        let p = dir.join(name);
        let mut f = File::create(&p).unwrap();
        build(info(v), sources(), key, &mut f).unwrap();
        p
    }

    #[test]
    fn signs_and_verifies_a_bundle_and_reads_each_file() {
        let d = tempfile::tempdir().unwrap();
        let k = key();
        let p = write_bundle(d.path(), "b.agb", "0.2.0", &k);
        let b = Bundle::open(&p, &k.public()).unwrap();
        assert_eq!(b.manifest.version, Version::new(0, 2, 0));
        assert_eq!(b.manifest.key_id, k.public().key_id());
        assert_eq!(b.read_kind(FileKind::Sensor).unwrap(), b"sensor v2");
        assert_eq!(b.sha256, sha256_hex(&std::fs::read(&p).unwrap()));
        let out = d.path().join("ui");
        assert_eq!(b.extract_tree(FileKind::Ui, &out).unwrap(), 2);
        assert_eq!(std::fs::read(out.join("pages/a.js")).unwrap(), b"export {}");
        // The detached manifest verifies on its own, as agents check it.
        let m = verify_manifest(&b.manifest_raw, &b.signature, &k.public()).unwrap();
        assert_eq!(m, b.manifest);
    }

    /// A command signer that prints a fixed line, as the broker would.
    fn echo_signer(line: &str, public: PublicKey) -> CommandSigner {
        CommandSigner {
            program: "sh".into(),
            args: vec![
                "-c".into(),
                format!("cat >/dev/null; echo key_id=x; echo '{line}'"),
            ],
            public,
        }
    }

    #[test]
    fn a_command_signer_builds_the_same_bundle_as_the_key() {
        let k = key();
        let mut direct = Vec::new();
        build(info("0.2.0"), sources(), &k, &mut direct).unwrap();
        // The manifest is deterministic for the same inputs, so the signature the key made
        // is the one a broker holding that key would return.
        let mlen = u32::from_be_bytes(direct[MAGIC.len()..MAGIC.len() + 4].try_into().unwrap());
        let start = MAGIC.len() + 4 + mlen as usize;
        let sig = &direct[start..start + SIG_LEN];
        let line = format!(
            "signature={}",
            base64::engine::general_purpose::STANDARD.encode(sig)
        );
        let mut via = Vec::new();
        build(
            info("0.2.0"),
            sources(),
            &echo_signer(&line, k.public()),
            &mut via,
        )
        .unwrap();
        assert_eq!(via, direct);
    }

    #[test]
    fn a_command_signer_with_another_key_writes_nothing() {
        let (k, other) = (key(), key());
        let mut direct = Vec::new();
        build(info("0.2.0"), sources(), &other, &mut direct).unwrap();
        let mlen = u32::from_be_bytes(direct[MAGIC.len()..MAGIC.len() + 4].try_into().unwrap());
        let start = MAGIC.len() + 4 + mlen as usize;
        let line = format!(
            "signature={}",
            base64::engine::general_purpose::STANDARD.encode(&direct[start..start + SIG_LEN])
        );
        let mut out = Vec::new();
        let err = build(
            info("0.2.0"),
            sources(),
            &echo_signer(&line, k.public()),
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not verify"), "{err}");
        assert!(out.is_empty());
        // No signature line, or a failing command, is an error too.
        for s in [
            echo_signer("nothing here", k.public()),
            CommandSigner {
                program: "false".into(),
                args: vec![],
                public: k.public(),
            },
        ] {
            assert!(build(info("0.2.0"), sources(), &s, &mut out).is_err());
            assert!(out.is_empty());
        }
    }

    #[test]
    fn a_tampered_file_fails_its_hash() {
        let d = tempfile::tempdir().unwrap();
        let k = key();
        let p = write_bundle(d.path(), "b.agb", "0.2.0", &k);
        let mut bytes = std::fs::read(&p).unwrap();
        let at = bytes
            .windows(9)
            .position(|w| w == b"sensor v2")
            .expect("payload present");
        bytes[at] = b'S';
        std::fs::write(&p, &bytes).unwrap();
        match Bundle::open(&p, &k.public()) {
            Err(BundleError::HashMismatch { path }) => assert_eq!(path, "bin/airgap-sensor"),
            other => panic!("expected a hash mismatch, got {other:?}"),
        }
    }

    #[test]
    fn a_tampered_manifest_or_a_wrong_key_fails_the_signature() {
        let d = tempfile::tempdir().unwrap();
        let k = key();
        let p = write_bundle(d.path(), "b.agb", "0.2.0", &k);
        let other = key();
        match Bundle::open(&p, &other.public()) {
            Err(BundleError::BadSignature { pinned, named }) => {
                assert_eq!(pinned, other.public().key_id());
                assert_eq!(named, k.public().key_id());
            }
            r => panic!("expected a bad signature, got {r:?}"),
        }
        // Raising the version inside the signed manifest breaks the signature.
        let mut bytes = std::fs::read(&p).unwrap();
        let at = bytes.windows(5).position(|w| w == b"0.2.0").unwrap();
        bytes[at + 2] = b'9';
        std::fs::write(&p, &bytes).unwrap();
        assert!(matches!(
            Bundle::open(&p, &k.public()),
            Err(BundleError::BadSignature { .. })
        ));
    }

    #[test]
    fn truncation_and_trailing_bytes_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let k = key();
        let p = write_bundle(d.path(), "b.agb", "0.2.0", &k);
        let bytes = std::fs::read(&p).unwrap();
        std::fs::write(&p, &bytes[..bytes.len() - 3]).unwrap();
        assert!(matches!(
            Bundle::open(&p, &k.public()),
            Err(BundleError::Truncated { .. })
        ));
        let mut more = bytes.clone();
        more.push(0);
        std::fs::write(&p, &more).unwrap();
        assert!(matches!(
            Bundle::open(&p, &k.public()),
            Err(BundleError::TrailingData)
        ));
        std::fs::write(&p, b"PK\x03\x04 not a bundle").unwrap();
        assert!(matches!(
            Bundle::open(&p, &k.public()),
            Err(BundleError::Format(_))
        ));
    }

    #[test]
    fn downgrades_are_refused_unless_they_are_an_explicit_rollback() {
        let v = |s: &str| s.parse::<Version>().unwrap();
        assert!(check_version(Some(v("0.1.0")), v("0.2.0"), Intent::Upgrade).is_ok());
        assert!(matches!(
            check_version(Some(v("0.2.0")), v("0.1.0"), Intent::Upgrade),
            Err(BundleError::Downgrade { .. })
        ));
        assert!(matches!(
            check_version(Some(v("0.2.0")), v("0.2.0"), Intent::Upgrade),
            Err(BundleError::AlreadyInstalled(_))
        ));
        assert!(check_version(Some(v("0.2.0")), v("0.1.0"), Intent::Rollback).is_ok());
        assert!(matches!(
            check_version(Some(v("0.1.0")), v("0.2.0"), Intent::Rollback),
            Err(BundleError::NotARollback { .. })
        ));
    }

    #[test]
    fn minimum_compatible_versions_are_enforced() {
        let k = key();
        let mut out = Vec::new();
        let mut i = info("0.5.0");
        i.min_compatible.agent = Version::new(0, 3, 0);
        let m = build(i, sources(), &k, &mut out).unwrap();
        let v = |s: &str| Some(s.parse::<Version>().unwrap());
        assert!(matches!(
            check_install(&m, FileKind::AgentLinux, v("0.2.0"), Intent::Upgrade),
            Err(BundleError::Incompatible { .. })
        ));
        assert!(check_install(&m, FileKind::AgentLinux, v("0.3.0"), Intent::Upgrade).is_ok());
        assert!(check_install(&m, FileKind::Sensor, v("0.2.0"), Intent::Upgrade).is_ok());
    }

    #[test]
    fn unsafe_paths_and_modes_are_refused_when_building() {
        let k = key();
        for (path, kind, mode) in [
            ("ui/../../etc/shadow", FileKind::Ui, 0o644),
            ("/bin/airgap-secops", FileKind::Server, 0o755),
            ("bin/sh", FileKind::Server, 0o755),
            ("rules", FileKind::Rules, 0o644),
            ("ui/.hidden", FileKind::Ui, 0o644),
            ("bin/airgap-agent", FileKind::AgentLinux, 0o4755),
            ("ui/x.js", FileKind::Ui, 0o666),
        ] {
            let src = vec![Source {
                path: path.into(),
                kind,
                mode,
                data: SourceData::Bytes(b"x".to_vec()),
            }];
            assert!(
                build(info("0.2.0"), src, &k, &mut Vec::new()).is_err(),
                "{path} {mode:o}"
            );
        }
    }

    #[test]
    fn public_keys_round_trip_through_text() {
        let k = key().public();
        let t = k.to_text();
        assert_eq!(PublicKey::parse(&format!("# release key\n{t}")).unwrap(), k);
        assert!(PublicKey::parse("ed25519:AAAA").is_err());
        assert!(PublicKey::parse("").is_err());
    }
}
