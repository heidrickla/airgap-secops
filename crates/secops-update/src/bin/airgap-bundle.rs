//! `airgap-bundle`: makes the release key pair and builds and signs release bundles on the
//! build host. The private key stays outside the repository; its path is passed in.
//!
//! ```text
//! airgap-bundle keygen --private /media/key/release.key --public release.pub
//! airgap-bundle build --key /media/key/release.key --version 0.2.0 \
//!     --server target/release/airgap-secops --sensor target/release/airgap-sensor \
//!     --agent target/release/airgap-agent --ui ui --rules rules --playbooks playbooks \
//!     --out airgap-secops-0.2.0.agb
//! airgap-bundle verify --public release.pub airgap-secops-0.2.0.agb
//! ```

use anyhow::Context;
use clap::{Parser, Subcommand};
use secops_update::Version;
use secops_update::bundle::{
    self, BuildInfo, Bundle, CommandSigner, FileKind, Migration, MinCompatible, PublicKey, Signer,
    SigningKey, Source, SourceData,
};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "airgap-bundle",
    version,
    about = "Build and sign airgap-secops release bundles"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

// Parsed once at start; the size of the build arguments does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Makes a new release key pair. Keep the private key offline.
    Keygen {
        #[arg(long)]
        private: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    /// Builds and signs a bundle, with a key file (`--key`) or a command that holds the key
    /// (`--signer` and `--public`).
    Build {
        /// The private key file.
        #[arg(long, conflicts_with = "signer", required_unless_present = "signer")]
        key: Option<PathBuf>,
        /// A program that reads the manifest on stdin and prints `signature=<base64>`, such as
        /// `ssh` with `--signer-arg signer --signer-arg 'release.sign {}'`.
        #[arg(long, requires = "public")]
        signer: Option<String>,
        /// An argument for the signer, once per argument.
        #[arg(long = "signer-arg", allow_hyphen_values = true)]
        signer_args: Vec<String>,
        /// The release public key the signer's signature must verify with.
        #[arg(long)]
        public: Option<PathBuf>,
        #[arg(long)]
        version: Version,
        #[arg(long)]
        server: Option<PathBuf>,
        #[arg(long)]
        sensor: Option<PathBuf>,
        #[arg(long)]
        agent: Option<PathBuf>,
        #[arg(long)]
        agent_windows: Option<PathBuf>,
        #[arg(long)]
        ui: Option<PathBuf>,
        #[arg(long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        playbooks: Option<PathBuf>,
        /// The oldest installed version each component may update from.
        #[arg(long, default_value = "0.1.0")]
        min_server: Version,
        #[arg(long, default_value = "0.1.0")]
        min_sensor: Version,
        #[arg(long, default_value = "0.1.0")]
        min_agent: Version,
        /// `id=description`, once per schema migration this release runs.
        #[arg(long)]
        migration: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Checks a bundle against a public key and prints its manifest.
    Verify {
        #[arg(long)]
        public: PathBuf,
        bundle: PathBuf,
    },
}

fn tree(root: &Path, kind: FileKind, out: &mut Vec<Source>) -> anyhow::Result<()> {
    fn walk(dir: &Path, rel: &str, kind: FileKind, out: &mut Vec<Source>) -> anyhow::Result<()> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .with_context(|| dir.display().to_string())?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let ft = e.file_type()?;
            let child = format!("{rel}/{name}");
            if ft.is_dir() {
                walk(&e.path(), &child, kind, out)?;
            } else if ft.is_file() {
                out.push(Source {
                    path: child,
                    kind,
                    mode: 0o644,
                    data: SourceData::File(e.path()),
                });
            }
        }
        Ok(())
    }
    walk(root, kind.path(), kind, out)
}

fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen { private, public } => {
            let der = SigningKey::generate_pkcs8()?;
            let k = SigningKey::from_pkcs8(&der)?;
            write_private(&private, &der)?;
            std::fs::write(&public, k.public().to_text())?;
            println!(
                "key id {}; private key {} ({} bytes, mode 0600); public key {}",
                k.public().key_id(),
                private.display(),
                der.len(),
                public.display()
            );
            Ok(())
        }
        Cmd::Build {
            key,
            signer,
            signer_args,
            public,
            version,
            server,
            sensor,
            agent,
            agent_windows,
            ui,
            rules,
            playbooks,
            min_server,
            min_sensor,
            min_agent,
            migration,
            out,
        } => {
            let k: Box<dyn Signer> = match (key, signer) {
                (Some(key), _) => Box::new(SigningKey::load(&key)?),
                (None, Some(program)) => Box::new(CommandSigner {
                    program,
                    args: signer_args,
                    public: PublicKey::load(&public.expect("clap requires --public"))?,
                }),
                (None, None) => anyhow::bail!("give --key or --signer"),
            };
            let mut sources = Vec::new();
            for (p, kind) in [
                (server, FileKind::Server),
                (sensor, FileKind::Sensor),
                (agent, FileKind::AgentLinux),
                (agent_windows, FileKind::AgentWindows),
            ] {
                if let Some(p) = p {
                    sources.push(Source {
                        path: kind.path().into(),
                        kind,
                        mode: 0o755,
                        data: SourceData::File(p),
                    });
                }
            }
            for (p, kind) in [
                (ui, FileKind::Ui),
                (rules, FileKind::Rules),
                (playbooks, FileKind::Playbooks),
            ] {
                if let Some(p) = p {
                    tree(&p, kind, &mut sources)?;
                }
            }
            anyhow::ensure!(!sources.is_empty(), "nothing to put in the bundle");
            let migrations = migration
                .iter()
                .map(|m| {
                    let (id, d) = m.split_once('=').unwrap_or((m, ""));
                    Migration {
                        id: id.trim().into(),
                        description: d.trim().into(),
                    }
                })
                .collect();
            let created = time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)?;
            let tmp = secops_update::swap::sibling(&out, ".tmp");
            let mut f = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
            let m = bundle::build(
                BuildInfo {
                    version,
                    created,
                    min_compatible: MinCompatible {
                        server: min_server,
                        sensor: min_sensor,
                        agent: min_agent,
                    },
                    migrations,
                },
                sources,
                k.as_ref(),
                &mut f,
            )?;
            drop(f);
            // Check what was written before calling it done.
            let b = Bundle::open(&tmp, &k.public_key())?;
            std::fs::rename(&tmp, &out)?;
            println!(
                "{} {} files, signed by key {}, sha256 {}",
                out.display(),
                m.files.len(),
                m.key_id,
                b.sha256
            );
            Ok(())
        }
        Cmd::Verify { public, bundle } => {
            let b = Bundle::open(&bundle, &PublicKey::load(&public)?)?;
            println!("{}", String::from_utf8_lossy(&b.manifest_raw));
            println!("verified; sha256 {}", b.sha256);
            Ok(())
        }
    }
}
