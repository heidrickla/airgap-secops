//! Enrollment tokens: an admin makes one, an agent spends it once (or up to
//! `max_uses` times) to get its own identity. Only the sha256 of a token is
//! stored; the token itself is shown once, at creation.

use crate::{EdrError, Fleet, Result, from_secs, random_secret, secs, sha256_hex};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TokenInfo {
    pub id: String,
    pub label: String,
    pub created_by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires: OffsetDateTime,
    pub max_uses: u32,
    pub uses: u32,
    pub revoked: bool,
    /// Whether it can still enroll an agent now.
    pub usable: bool,
}

/// A new token: its listing plus the token itself, which is never shown again.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NewToken {
    #[serde(flatten)]
    pub info: TokenInfo,
    pub token: String,
}

const COLS: &str = "id, label, created_by, created, expires, max_uses, uses, revoked";

fn row(r: &rusqlite::Row<'_>, now: OffsetDateTime) -> rusqlite::Result<TokenInfo> {
    let expires = from_secs(r.get(4)?);
    let max_uses: u32 = r.get(5)?;
    let uses: u32 = r.get(6)?;
    let revoked: bool = r.get(7)?;
    Ok(TokenInfo {
        id: r.get(0)?,
        label: r.get(1)?,
        created_by: r.get(2)?,
        created: from_secs(r.get(3)?),
        expires,
        max_uses,
        uses,
        revoked,
        usable: !revoked && expires > now && uses < max_uses,
    })
}

impl Fleet {
    /// Makes a token that enrolls up to `max_uses` agents for `hours`.
    pub fn create_token(
        &self,
        label: &str,
        hours: u32,
        max_uses: u32,
        author: &str,
        now: OffsetDateTime,
    ) -> Result<NewToken> {
        if !(1..=24 * 90).contains(&hours) {
            return Err(EdrError::Invalid(
                "a token lasts 1 hour to 90 days".to_owned(),
            ));
        }
        if !(1..=10_000).contains(&max_uses) {
            return Err(EdrError::Invalid(
                "a token enrolls 1 to 10000 agents".to_owned(),
            ));
        }
        let token = random_secret();
        let id = random_secret()[..16].to_owned();
        let expires = now + time::Duration::hours(i64::from(hours));
        let label = label.trim();
        self.db().execute(
            "INSERT INTO edr_tokens (id, hash, label, created_by, created, expires, max_uses)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                sha256_hex(token.as_bytes()),
                label,
                author,
                secs(now),
                secs(expires),
                max_uses
            ],
        )?;
        Ok(NewToken {
            info: self.token(&id, now)?,
            token,
        })
    }

    pub fn token(&self, id: &str, now: OffsetDateTime) -> Result<TokenInfo> {
        self.db()
            .query_row(
                &format!("SELECT {COLS} FROM edr_tokens WHERE id = ?1"),
                [id],
                |r| row(r, now),
            )
            .optional()?
            .ok_or_else(|| EdrError::NotFound(format!("token {id}")))
    }

    pub fn list_tokens(&self, now: OffsetDateTime) -> Result<Vec<TokenInfo>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {COLS} FROM edr_tokens ORDER BY created DESC"
        ))?;
        let rows = st.query_map([], |r| row(r, now))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn revoke_token(&self, id: &str, now: OffsetDateTime) -> Result<TokenInfo> {
        let n = self
            .db()
            .execute("UPDATE edr_tokens SET revoked = 1 WHERE id = ?1", [id])?;
        if n == 0 {
            return Err(EdrError::NotFound(format!("token {id}")));
        }
        self.token(id, now)
    }

    /// Spends one use of a token inside the caller's transaction; returns its id.
    pub(crate) fn spend_token(
        tx: &rusqlite::Transaction<'_>,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<String> {
        let found: Option<(String, i64, u32, u32, bool)> = tx
            .query_row(
                "SELECT id, expires, max_uses, uses, revoked FROM edr_tokens WHERE hash = ?1",
                [sha256_hex(token.trim().as_bytes())],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((id, expires, max_uses, uses, revoked)) = found else {
            return Err(EdrError::Unauthorized);
        };
        if revoked || expires <= secs(now) || uses >= max_uses {
            return Err(EdrError::Unauthorized);
        }
        tx.execute("UPDATE edr_tokens SET uses = uses + 1 WHERE id = ?1", [&id])?;
        Ok(id)
    }
}
