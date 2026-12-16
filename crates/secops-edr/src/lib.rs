//! secops-edr: the server side of the endpoint agent (docs/DESIGN-XDR.md).
//!
//! [`Fleet`] keeps enrollment tokens, agents, their command queue, policies,
//! collected files and the process storyline in SQLite tables prefixed
//! `edr_`, on its own connection. Times are explicit arguments so tests
//! control the clock. The server wires it to HTTP; the agent protocol types
//! are in [`secops_core::agent`].

mod agents;
mod commands;
mod files;
mod policy;
mod storyline;
#[cfg(test)]
mod tests;
mod tokens;

pub use agents::{AgentInfo, AuthedAgent};
pub use commands::CommandView;
pub use files::{FileInfo, FileStore};
pub use policy::{DeceptionProvider, NoYaraRules, PolicyView, YaraRulesProvider, policy_version};
pub use storyline::{Link, ProcNode, Tree, TreeLimits, XdrKeys};
pub use tokens::{NewToken, TokenInfo};

use rusqlite::Connection;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

#[derive(Debug, thiserror::Error)]
pub enum EdrError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("{0} not found")]
    NotFound(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A token, agent secret or header that does not check out. Kept vague on purpose.
    #[error("not authorized")]
    Unauthorized,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("file store: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored data is unreadable: {0}")]
    Data(String),
}

pub type Result<T> = std::result::Result<T, EdrError>;

/// Settings from the server's `[edr]` section.
#[derive(Debug, Clone)]
pub struct FleetConfig {
    /// Where collected files, triage bundles and pcaps are kept.
    pub files_dir: PathBuf,
    pub max_file_bytes: u64,
    /// An agent silent this long is offline.
    pub offline_seconds: i64,
    /// Storyline rows older than this are pruned.
    pub storyline_days: i64,
    /// Most processes the storyline keeps; the least recently seen go first.
    pub storyline_max_procs: i64,
}

impl Default for FleetConfig {
    fn default() -> Self {
        FleetConfig {
            files_dir: "data/agent-files".into(),
            max_file_bytes: 256 * 1024 * 1024,
            offline_seconds: 180,
            storyline_days: 7,
            storyline_max_procs: 1_000_000,
        }
    }
}

/// A package an inventory reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
}

/// Told about every inventory an agent reports, for vulnerability matching.
pub trait InventoryObserver: Send + Sync {
    fn inventory(&self, agent: &AgentInfo, packages: &[Package]);
}

/// The fleet: one SQLite connection behind a lock, the file store and the
/// hooks other crates fill in (YARA rules, inventory matching).
pub struct Fleet {
    db: Mutex<Connection>,
    pub cfg: FleetConfig,
    pub files: FileStore,
    yara: RwLock<Arc<dyn YaraRulesProvider>>,
    inventory: RwLock<Option<Arc<dyn InventoryObserver>>>,
    deception: RwLock<Option<Arc<dyn DeceptionProvider>>>,
}

impl Fleet {
    pub fn new(conn: Connection, cfg: FleetConfig) -> Result<Fleet> {
        init(&conn)?;
        let files = FileStore::new(cfg.files_dir.clone(), cfg.max_file_bytes);
        Ok(Fleet {
            db: Mutex::new(conn),
            cfg,
            files,
            yara: RwLock::new(Arc::new(NoYaraRules)),
            inventory: RwLock::new(None),
            deception: RwLock::new(None),
        })
    }

    pub(crate) fn db(&self) -> MutexGuard<'_, Connection> {
        // A poisoned lock means a caller panicked mid-statement; SQLite rolled
        // it back, so the connection is still usable.
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Where policies get their YARA rules (secops-intel's hunts, at merge).
    pub fn set_yara_provider(&self, p: Arc<dyn YaraRulesProvider>) {
        *self.yara.write().unwrap_or_else(|p| p.into_inner()) = p;
    }

    pub(crate) fn yara(&self) -> Arc<dyn YaraRulesProvider> {
        self.yara.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Where each agent's decoy listeners and honeytoken files come from
    /// (secops-deceive). None: agents get none.
    pub fn set_deception_provider(&self, p: Arc<dyn DeceptionProvider>) {
        *self.deception.write().unwrap_or_else(|p| p.into_inner()) = Some(p);
    }

    pub(crate) fn deception(&self) -> Option<Arc<dyn DeceptionProvider>> {
        self.deception
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Who hears about inventories (vulnerability matching, at merge).
    pub fn set_inventory_observer(&self, o: Arc<dyn InventoryObserver>) {
        *self.inventory.write().unwrap_or_else(|p| p.into_inner()) = Some(o);
    }

    pub(crate) fn inventory_observer(&self) -> Option<Arc<dyn InventoryObserver>> {
        self.inventory
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// Creates every `edr_` table.
pub fn init(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS edr_tokens (
            id TEXT PRIMARY KEY,
            hash TEXT NOT NULL UNIQUE,
            label TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created INTEGER NOT NULL,
            expires INTEGER NOT NULL,
            max_uses INTEGER NOT NULL,
            uses INTEGER NOT NULL DEFAULT 0,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS edr_agents (
            id TEXT PRIMARY KEY,
            secret_hash TEXT NOT NULL,
            hostname TEXT NOT NULL,
            machine_id TEXT NOT NULL,
            os TEXT NOT NULL,
            kernel TEXT NOT NULL,
            version TEXT NOT NULL,
            first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            address TEXT,
            isolated INTEGER NOT NULL DEFAULT 0,
            isolated_until INTEGER,
            policy_version TEXT NOT NULL DEFAULT '',
            uptime_s INTEGER NOT NULL DEFAULT 0,
            stats TEXT NOT NULL DEFAULT '{}',
            offline INTEGER NOT NULL DEFAULT 0,
            token_id TEXT,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS edr_agents_machine ON edr_agents(machine_id);
        CREATE TABLE IF NOT EXISTS edr_commands (
            id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL REFERENCES edr_agents(id) ON DELETE CASCADE,
            action TEXT NOT NULL,
            args TEXT NOT NULL,
            state TEXT NOT NULL,
            author TEXT NOT NULL,
            incident_id TEXT,
            created INTEGER NOT NULL,
            sent INTEGER,
            finished INTEGER,
            expires INTEGER NOT NULL,
            output TEXT,
            file_sha256 TEXT,
            file_size INTEGER
        );
        CREATE INDEX IF NOT EXISTS edr_commands_agent ON edr_commands(agent_id, state);
        CREATE TABLE IF NOT EXISTS edr_policies (
            scope TEXT PRIMARY KEY,
            policy TEXT NOT NULL,
            updated INTEGER NOT NULL,
            author TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edr_inventory (
            agent_id TEXT PRIMARY KEY REFERENCES edr_agents(id) ON DELETE CASCADE,
            collected INTEGER NOT NULL,
            packages TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edr_files (
            sha256 TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            stored INTEGER NOT NULL,
            agent_id TEXT NOT NULL,
            command_id TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edr_procs (
            entity_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            host TEXT NOT NULL,
            pid INTEGER,
            ppid INTEGER,
            parent_entity_id TEXT,
            name TEXT,
            executable TEXT,
            command_line TEXT,
            user TEXT,
            sha256 TEXT,
            start INTEGER,
            end INTEGER,
            exit_code INTEGER,
            last_seen INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS edr_procs_parent ON edr_procs(parent_entity_id);
        CREATE INDEX IF NOT EXISTS edr_procs_seen ON edr_procs(last_seen);
        CREATE INDEX IF NOT EXISTS edr_procs_pid ON edr_procs(agent_id, pid);
        CREATE TABLE IF NOT EXISTS edr_proc_links (
            entity_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            key TEXT NOT NULL,
            detail TEXT NOT NULL,
            time INTEGER NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY (entity_id, kind, key)
        );
        CREATE INDEX IF NOT EXISTS edr_proc_links_key ON edr_proc_links(kind, key);
        CREATE INDEX IF NOT EXISTS edr_proc_links_time ON edr_proc_links(time);",
    )?;
    Ok(())
}

/// Unix seconds, the form every `edr_` time column holds.
pub(crate) fn secs(t: time::OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

pub(crate) fn from_secs(s: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(s).unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

pub(crate) fn rfc3339(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// sha256 of a text, as lowercase hex.
pub(crate) fn sha256_hex(s: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(s))
}

/// A random secret of 32 bytes, as hex.
pub(crate) fn random_secret() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}
