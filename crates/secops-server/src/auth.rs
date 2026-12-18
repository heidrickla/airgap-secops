//! Local users, sessions and roles.
//!
//! Passwords are argon2id hashes. A session is a random 256-bit token kept in
//! an HttpOnly cookie; only its SHA-256 is stored, so a stolen database does
//! not hand out live sessions. Writes also need the session's CSRF token.

use anyhow::{Context, bail};
use argon2::password_hash::{PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Argon2, PasswordHash};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use time::{Duration, OffsetDateTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Analyst,
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "viewer" => Some(Role::Viewer),
            "analyst" => Some(Role::Analyst),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Analyst => "analyst",
            Role::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub username: String,
    pub role: Role,
    pub csrf: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub username: String,
    pub role: Role,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
}

pub fn init(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            hash TEXT NOT NULL,
            role TEXT NOT NULL,
            created INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_sha TEXT PRIMARY KEY,
            username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
            csrf TEXT NOT NULL,
            expires INTEGER NOT NULL
        );",
    )
}

/// A random argon2 salt from the OS generator (through `rand`).
fn new_salt() -> SaltString {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    SaltString::encode_b64(&b).expect("16 bytes is a valid salt length")
}

fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn sha(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub fn valid_username(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

pub fn create_user(
    conn: &Connection,
    username: &str,
    password: &str,
    role: Role,
) -> anyhow::Result<()> {
    if !valid_username(username) {
        bail!("usernames are 1 to 64 letters, digits, dots, dashes or underscores");
    }
    if password.chars().count() < 12 {
        bail!("passwords need at least 12 characters");
    }
    let salt = new_salt();
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("hashing: {e}"))?
        .to_string();
    conn.execute(
        "INSERT INTO users (username, hash, role, created) VALUES (?1, ?2, ?3, ?4)",
        params![
            username,
            hash,
            role.as_str(),
            OffsetDateTime::now_utc().unix_timestamp()
        ],
    )
    .context("creating the user")?;
    Ok(())
}

pub fn set_password(conn: &Connection, username: &str, password: &str) -> anyhow::Result<()> {
    if password.chars().count() < 12 {
        bail!("passwords need at least 12 characters");
    }
    let salt = new_salt();
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("hashing: {e}"))?
        .to_string();
    let n = conn.execute(
        "UPDATE users SET hash = ?2 WHERE username = ?1",
        params![username, hash],
    )?;
    if n == 0 {
        bail!("no such user");
    }
    // A password change ends every session of that user.
    conn.execute(
        "DELETE FROM sessions WHERE username = ?1",
        params![username],
    )?;
    Ok(())
}

pub fn set_role(conn: &Connection, username: &str, role: Role) -> anyhow::Result<()> {
    let n = conn.execute(
        "UPDATE users SET role = ?2 WHERE username = ?1",
        params![username, role.as_str()],
    )?;
    if n == 0 {
        bail!("no such user");
    }
    Ok(())
}

pub fn delete_user(conn: &Connection, username: &str) -> anyhow::Result<()> {
    conn.execute(
        "DELETE FROM sessions WHERE username = ?1",
        params![username],
    )?;
    let n = conn.execute("DELETE FROM users WHERE username = ?1", params![username])?;
    if n == 0 {
        bail!("no such user");
    }
    Ok(())
}

pub fn list_users(conn: &Connection) -> anyhow::Result<Vec<User>> {
    let mut st = conn.prepare("SELECT username, role, created FROM users ORDER BY username")?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (username, role, created) = row?;
        out.push(User {
            username,
            role: Role::parse(&role).unwrap_or(Role::Viewer),
            created: OffsetDateTime::from_unix_timestamp(created)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH),
        });
    }
    Ok(out)
}

pub fn user_count(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
}

/// Checks the password and opens a session; returns the cookie token and the session.
pub fn login(
    conn: &Connection,
    username: &str,
    password: &str,
    hours: u32,
) -> anyhow::Result<Option<(String, Session)>> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT hash, role FROM users WHERE username = ?1",
            params![username],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    // An unknown user still costs one hash check so timing does not reveal names.
    let (hash, role) = match row {
        Some(r) => r,
        None => {
            let salt = new_salt();
            let _ = Argon2::default().hash_password(password.as_bytes(), &salt);
            return Ok(None);
        }
    };
    let parsed = PasswordHash::new(&hash).map_err(|e| anyhow::anyhow!("stored hash: {e}"))?;
    if Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_err()
    {
        return Ok(None);
    }
    let token = random_token();
    let csrf = random_token();
    let expires = OffsetDateTime::now_utc() + Duration::hours(i64::from(hours));
    conn.execute(
        "INSERT INTO sessions (token_sha, username, csrf, expires) VALUES (?1, ?2, ?3, ?4)",
        params![sha(&token), username, csrf, expires.unix_timestamp()],
    )?;
    conn.execute(
        "DELETE FROM sessions WHERE expires < ?1",
        params![OffsetDateTime::now_utc().unix_timestamp()],
    )?;
    let role = Role::parse(&role).unwrap_or(Role::Viewer);
    Ok(Some((
        token,
        Session {
            username: username.to_owned(),
            role,
            csrf,
        },
    )))
}

pub fn session(conn: &Connection, token: &str) -> anyhow::Result<Option<Session>> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let s = conn
        .query_row(
            "SELECT s.username, u.role, s.csrf FROM sessions s JOIN users u USING (username)
             WHERE s.token_sha = ?1 AND s.expires >= ?2",
            params![sha(token), now],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    Ok(s.map(|(username, role, csrf)| Session {
        username,
        role: Role::parse(&role).unwrap_or(Role::Viewer),
        csrf,
    }))
}

pub fn logout(conn: &Connection, token: &str) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM sessions WHERE token_sha = ?1",
        params![sha(token)],
    )?;
    Ok(())
}

/// Failed logins per client address: five in fifteen minutes locks that address
/// out until the window passes.
#[derive(Default)]
pub struct LoginLimiter {
    failures: Mutex<HashMap<String, Vec<OffsetDateTime>>>,
}

impl LoginLimiter {
    const WINDOW: Duration = Duration::minutes(15);
    const MAX: usize = 5;

    pub fn allowed(&self, addr: &str) -> bool {
        let now = OffsetDateTime::now_utc();
        let mut map = self.failures.lock().expect("limiter lock");
        let list = map.entry(addr.to_owned()).or_default();
        list.retain(|t| now - *t < Self::WINDOW);
        list.len() < Self::MAX
    }

    pub fn failed(&self, addr: &str) {
        let mut map = self.failures.lock().expect("limiter lock");
        map.entry(addr.to_owned())
            .or_default()
            .push(OffsetDateTime::now_utc());
    }

    pub fn succeeded(&self, addr: &str) {
        self.failures.lock().expect("limiter lock").remove(addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        init(&c).unwrap();
        c
    }

    #[test]
    fn login_opens_a_session_and_a_wrong_password_does_not() {
        let c = db();
        create_user(&c, "ana", "correct horse battery", Role::Analyst).unwrap();
        assert!(
            login(&c, "ana", "wrong password here", 1)
                .unwrap()
                .is_none()
        );
        assert!(
            login(&c, "nobody", "correct horse battery", 1)
                .unwrap()
                .is_none()
        );
        let (token, s) = login(&c, "ana", "correct horse battery", 1)
            .unwrap()
            .unwrap();
        assert_eq!(s.role, Role::Analyst);
        let back = session(&c, &token).unwrap().unwrap();
        assert_eq!(back.username, "ana");
        assert_eq!(back.csrf, s.csrf);
        logout(&c, &token).unwrap();
        assert!(session(&c, &token).unwrap().is_none());
    }

    #[test]
    fn password_change_ends_sessions() {
        let c = db();
        create_user(&c, "ana", "correct horse battery", Role::Admin).unwrap();
        let (token, _) = login(&c, "ana", "correct horse battery", 1)
            .unwrap()
            .unwrap();
        set_password(&c, "ana", "another long password").unwrap();
        assert!(session(&c, &token).unwrap().is_none());
    }

    #[test]
    fn short_passwords_and_odd_names_are_refused() {
        let c = db();
        assert!(create_user(&c, "ana", "short", Role::Admin).is_err());
        assert!(create_user(&c, "a b", "correct horse battery", Role::Admin).is_err());
    }

    #[test]
    fn limiter_locks_after_five_failures() {
        let l = LoginLimiter::default();
        for _ in 0..5 {
            assert!(l.allowed("10.0.0.9"));
            l.failed("10.0.0.9");
        }
        assert!(!l.allowed("10.0.0.9"));
        assert!(l.allowed("10.0.0.8"));
        l.succeeded("10.0.0.9");
        assert!(l.allowed("10.0.0.9"));
    }

    #[test]
    fn roles_order_by_privilege() {
        assert!(Role::Admin > Role::Analyst && Role::Analyst > Role::Viewer);
    }
}
