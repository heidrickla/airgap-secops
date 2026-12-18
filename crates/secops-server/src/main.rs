//! `airgap-secops --config <path>` runs the server. `user add` and `user passwd`
//! manage local accounts. Setup sends passwords over a pipe and keeps them out of argv.

mod setup;

use anyhow::Context;
use clap::{Parser, Subcommand};
use secops_server::auth::{self, Role};
use secops_server::{App, Config, db, router, tls};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "airgap-secops",
    version,
    about = "Self-hosted security operations: SIEM, XDR, NDR and threat intelligence"
)]
struct Cli {
    /// The configuration file.
    #[arg(long, default_value = "/etc/airgap-secops/config.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Set up a single server, or check an existing installation.
    Setup(setup::Options),
    /// Local users.
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Checks every hash chain, checkpoint signature and witness copy; exits 1 on a break.
    Verify {
        /// Also read every sealed event day in full.
        #[arg(long)]
        deep: bool,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
        /// Check signatures against this public key file (the copy kept off the box).
        #[arg(long)]
        public_key: Option<PathBuf>,
    },
    /// Creates the integrity signing key when absent and prints its public key. Run as root.
    IntegrityKey,
    /// Brings the database schema up to this version and exits; the update helper runs it
    /// between swapping the binary in and starting the service.
    Migrate,
}

#[derive(Subcommand)]
enum UserAction {
    /// List administrator names without changing the database.
    Admins,
    /// Creates a user: `user add <name> <viewer|analyst|admin> --password-file <file>`.
    Add {
        name: String,
        role: String,
        /// Refuse to create a second administrator during first-run setup.
        #[arg(long, hide = true)]
        first_admin: bool,
        /// A file holding the password; `-` reads it from standard input.
        #[arg(long)]
        password_file: PathBuf,
    },
    /// Sets a user's password and ends their sessions.
    Passwd {
        name: String,
        #[arg(long, hide = true)]
        admin_only: bool,
        #[arg(long)]
        password_file: PathBuf,
    },
}

fn read_password(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(String::new());
    if path == Path::new("-") {
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw)?;
    } else {
        let mut file =
            std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
        std::io::Read::read_to_string(&mut file, &mut raw)?;
    }
    // Only the line ending goes; spaces inside a passphrase are kept.
    let len = raw.trim_end_matches(['\r', '\n']).len();
    raw.truncate(len);
    Ok(raw)
}

fn user_command(cfg: &Config, action: UserAction) -> anyhow::Result<()> {
    let path = cfg.data_dir.join("soc.db");
    if matches!(action, UserAction::Admins) {
        if path.try_exists()? {
            let db = rusqlite::Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            // A first run interrupted before db::init can leave an empty SQLite file.
            if !db.table_exists(None, "users")? {
                anyhow::ensure!(
                    db.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r
                        .get::<_, i64>(0))?
                        == 0,
                    "The existing database has no users table. Restore it before continuing."
                );
                return Ok(());
            }
            for user in auth::list_users(&db)? {
                if user.role == Role::Admin {
                    anyhow::ensure!(
                        auth::valid_username(&user.username),
                        "invalid administrator name"
                    );
                    println!("{}", user.username);
                }
            }
        }
        return Ok(());
    }
    // Read the pipe before acquiring a database write lock.
    let password = match &action {
        UserAction::Add { password_file, .. } | UserAction::Passwd { password_file, .. } => {
            read_password(password_file)?
        }
        UserAction::Admins => unreachable!(),
    };
    std::fs::create_dir_all(&cfg.data_dir)?;
    let mut db = db::open(&path)?;
    db::init(&db)?;
    let conn = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    match action {
        UserAction::Admins => unreachable!(),
        UserAction::Add {
            name,
            role,
            first_admin,
            ..
        } => {
            let role = Role::parse(&role)
                .ok_or_else(|| anyhow::anyhow!("role must be viewer, analyst or admin"))?;
            if first_admin {
                anyhow::ensure!(
                    role == Role::Admin
                        && !auth::list_users(&conn)?
                            .iter()
                            .any(|u| u.role == Role::Admin),
                    "an administrator already exists"
                );
            }
            auth::create_user(&conn, &name, &password, role)?;
            secops_server::audit::record(&conn, "cli", "user.create", &name, role.as_str())?;
            conn.commit()?;
            println!("created {name} ({})", role.as_str());
        }
        UserAction::Passwd {
            name, admin_only, ..
        } => {
            if admin_only {
                anyhow::ensure!(
                    auth::list_users(&conn)?
                        .iter()
                        .any(|u| u.username == name && u.role == Role::Admin),
                    "Choose an existing administrator."
                );
            }
            auth::set_password(&conn, &name, &password)?;
            secops_server::audit::record(&conn, "cli", "user.password", &name, "")?;
            conn.commit()?;
            println!("password changed for {name}; their sessions ended");
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = term.recv() => tracing::info!("SIGTERM received, shutting down"),
        _ = tokio::signal::ctrl_c() => tracing::info!("interrupt received, shutting down"),
    }
}

async fn serve(cfg: Config) -> anyhow::Result<()> {
    let names = vec!["localhost".to_owned(), "127.0.0.1".to_owned(), hostname()];
    let pair = tls::resolve(
        cfg.web.cert.as_deref(),
        cfg.web.key.as_deref(),
        &cfg.data_dir,
        &names,
    )?;
    let rustls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&pair.cert, &pair.key)
        .await
        .context("loading the TLS certificate and key")?;
    let bind = cfg.web.bind;
    let (app, background) = App::start(cfg).await?;
    let handle = axum_server::Handle::new();
    let h = handle.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        h.graceful_shutdown(Some(Duration::from_secs(10)));
    });
    tracing::info!(%bind, "serving HTTPS");
    let served = axum_server::bind_rustls(bind, rustls)
        .handle(handle)
        .serve(router(app.clone()).into_make_service_with_connect_info::<SocketAddr>())
        .await;
    background.shutdown(&app).await;
    served.context("web server")
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "airgap-secops".into())
}

fn main() -> anyhow::Result<()> {
    // Colour only on a terminal; under systemd the journal would store the escapes.
    tracing_subscriber::fmt()
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tantivy=warn".into()),
        )
        .init();
    // One crypto provider for every TLS user in the process (web and Graylog).
    // ring, as reqwest already uses it; aws-lc-rs would add a C toolchain to the build.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    if let Some(Command::Setup(options)) = cli.command {
        return setup::run(&cli.config, options);
    }
    let cfg = Config::load(&cli.config)?;
    match cli.command {
        Some(Command::Setup(_)) => unreachable!(),
        Some(Command::User { action }) => {
            // Match the service's UMask for the database and WAL on first creation.
            // SAFETY: umask only sets the creation mask for this short-lived CLI process.
            unsafe { libc::umask(0o027) };
            user_command(&cfg, action)
        }
        Some(Command::Verify {
            deep,
            json,
            public_key,
        }) => {
            let ok =
                secops_server::integrity::verify_command(&cfg, deep, json, public_key.as_deref())?;
            if !ok {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Command::IntegrityKey) => secops_server::integrity::key_command(&cfg),
        Some(Command::Migrate) => {
            std::fs::create_dir_all(&cfg.data_dir)?;
            db::init(&db::open(&cfg.data_dir.join("soc.db"))?)?;
            println!("schema up to date for {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        None => tokio::runtime::Runtime::new()?.block_on(serve(cfg)),
    }
}
