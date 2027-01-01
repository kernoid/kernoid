// SPDX-License-Identifier: AGPL-3.0-or-later
//! Links to files for people without an account (KPR 0005, 11.3): one file, or one directory with all below it, to
//! read – or a directory to add files to, or both –, with an expiry and a password if wanted. Adding and removing a link are events on the owning account; the
//! token (SHA-256) and the password (Argon2id) are written to `file_links` in the transaction of the event. Who may
//! link what is the caller's to decide (JMAP checks `mayShare`). Opening a link causes no events: wrong passwords are
//! counted in `file_link_failures`, a link opened with its password gets an access token for a while.

use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_crypt::secret::{self, lookup_hash};
use kernoid_store::events::{InlineFuture, inline};
use uuid::Uuid;

use kernoid_core::policy::{
    kernoid::names,
    links::{Closed, Link, Open, origin},
};
use kernoid_store::policies::Policies;

use crate::{Identity, IdentityError, Result, account::AccountEvent};

/// How long a link opened with its password stays open.
pub const ACCESS_LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
/// Wrong passwords a link takes in a window before it refuses for the rest of it.
const MAX_FAILURES: i32 = 10;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);

/// What a link lets people do – at least one of them. Adding is for directories only: it puts new files in, never
/// replaces one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkRights {
    pub read: bool,
    /// Save what can be read; without it, files a browser shows are shown and others are not sent.
    pub download: bool,
    pub add: bool,
}

impl Default for LinkRights {
    fn default() -> Self {
        Self { read: true, download: true, add: false }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLinkInfo {
    pub id: Uuid,
    pub owner: Uuid,
    pub node: Uuid,
    pub expires_at: Option<Timestamp>,
    pub password: bool,
    pub rights: LinkRights,
    pub created_by: String,
    pub created_at: Timestamp,
    /// What it lets people do now, by the policies in force – or why it is closed.
    pub now: std::result::Result<Open, Closed>,
}

impl FileLinkInfo {
    fn link(&self) -> Link {
        Link {
            created: self.created_at.as_second(),
            expires: self.expires_at.map(Timestamp::as_second),
            password: self.password,
            read: self.rights.read,
            download: self.rights.download,
            add: self.rights.add,
        }
    }
}

/// What came in through one link since its last notice, for whoever is told: the link's maker, or the store's owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkArrivals {
    pub link: Uuid,
    pub owner: Uuid,
    /// The account that made the link (`account:<id>`); none if an operator did.
    pub maker: Option<Uuid>,
    /// The name of the directory the link names.
    pub folder: String,
    /// Names and sizes, in the order they came.
    pub files: Vec<(String, u64)>,
}

/// A link that is valid now: where it leads, and whether it needs its password.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenLink {
    pub id: Uuid,
    pub owner: Uuid,
    pub node: Uuid,
    pub needs_password: bool,
    /// What it lets people do by the policies in force now.
    pub rights: LinkRights,
    /// What holds for the store it leads into.
    pub policies: Policies,
}

impl Identity {
    /// A link to `node` of `owner`'s files; returns its id and its token – shown once.
    pub async fn add_file_link(
        &self,
        owner: Uuid,
        node: Uuid,
        rights: LinkRights,
        expires_at: Option<Timestamp>,
        password: Option<&str>,
        creator: &str,
    ) -> Result<(Uuid, String)> {
        if expires_at.is_some_and(|expires| expires <= Timestamp::now()) {
            return Err(IdentityError::Refused("the link would have expired already".into()));
        }
        if !rights.read && !rights.add {
            return Err(IdentityError::Refused("a link lets people read, add or both".into()));
        }
        let node_type =
            sqlx::query_scalar!("SELECT node_type FROM file_nodes WHERE id = $1 AND account_id = $2", node, owner)
                .fetch_optional(self.pool())
                .await?
                .ok_or(IdentityError::NotFound("the file"))?;
        if rights.add && node_type != "directory" {
            return Err(IdentityError::Refused("files can be added through a link to a directory only".into()));
        }
        let policies = Policies::of_store(self.pool(), owner).await?;
        let now = Timestamp::now();
        let wanted = Link {
            created: now.as_second(),
            expires: expires_at.map(Timestamp::as_second),
            password: password.is_some(),
            read: rights.read,
            download: rights.download,
            add: rights.add,
        };
        let admitted = policies.links().admit(wanted).map_err(|closed| IdentityError::Policy {
            policy: closed.policy().unwrap_or(names::LINKS_ALLOWED).to_owned(),
            origin: origin(closed, |policy| policies.get(policy)),
            message: closed.to_string(),
        })?;
        let expires_at = match expires_at {
            None => admitted.expires.and_then(|expires| Timestamp::from_second(expires).ok()),
            given => given,
        };
        let password_hash = match password {
            Some(password) => {
                let password = zeroize::Zeroizing::new(password.to_owned());
                Some(
                    tokio::task::spawn_blocking(move || crate::password::hash(&password))
                        .await
                        .map_err(|error| IdentityError::Refused(error.to_string()))??,
                )
            }
            None => None,
        };
        let (instance, tenant) = self.account_owner(owner).await?;
        let id = Uuid::now_v7();
        let token = secret::token()?;
        let token_hash = lookup_hash(&token);
        let who = creator.to_owned();
        let store = inline(move |connection, events| {
            let (password_hash, who) = (password_hash.clone(), who.clone());
            Box::pin(async move {
                crate::account::project(connection, events).await?;
                sqlx::query!(
                    "INSERT INTO file_links (id, owner_id, node_id, token_hash, password_hash, expires_at, created_by,
                                             created_at, may_read, may_add, may_download)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, now(), $8, $9, $10)",
                    id,
                    owner,
                    node,
                    &token_hash[..],
                    password_hash,
                    expires_at.map(|t| t.to_sqlx()),
                    who,
                    rights.read,
                    rights.add,
                    rights.download,
                )
                .execute(&mut *connection)
                .await?;
                Ok(())
            }) as InlineFuture<'_>
        });
        let has_password = password.is_some();
        self.events
            .execute_with(
                instance,
                tenant,
                &owner.to_string(),
                creator,
                |state: &crate::account::Account| {
                    crate::account::existing(state)?;
                    Ok(vec![AccountEvent::FileLinkAdded {
                        id,
                        node,
                        expires_at,
                        password: has_password,
                        read: rights.read,
                        add: rights.add,
                        download: rights.download,
                    }])
                },
                store,
            )
            .await?;
        Ok((id, token))
    }

    pub async fn remove_file_link(&self, owner: Uuid, id: Uuid, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(owner).await?;
        self.account_command(instance, tenant, owner, creator, None, |state| {
            if !state.file_links.contains(&id) {
                return Err(IdentityError::NotFound("the link"));
            }
            Ok(vec![AccountEvent::FileLinkRemoved { id }])
        })
        .await
    }

    /// The links to `owner`'s files – to one node, or all.
    pub async fn file_links(&self, owner: Uuid, node: Option<Uuid>) -> Result<Vec<FileLinkInfo>> {
        let rows = sqlx::query!(
            "SELECT id, node_id, expires_at, password_hash IS NOT NULL AS \"password!\", created_by, created_at,
                    may_read, may_add, may_download
             FROM file_links WHERE owner_id = $1 AND ($2::uuid IS NULL OR node_id = $2) ORDER BY created_at",
            owner,
            node,
        )
        .fetch_all(self.pool())
        .await?;
        let rules = Policies::of_store(self.pool(), owner).await?.links();
        let now = Timestamp::now().as_second();
        let mut links: Vec<FileLinkInfo> = rows
            .into_iter()
            .map(|row| FileLinkInfo {
                id: row.id,
                owner,
                node: row.node_id,
                expires_at: row.expires_at.map(|t| t.to_jiff()),
                password: row.password,
                rights: LinkRights { read: row.may_read, download: row.may_download, add: row.may_add },
                created_by: row.created_by,
                created_at: row.created_at.to_jiff(),
                now: Err(Closed::Ended),
            })
            .collect();
        for link in &mut links {
            link.now = rules.open(&link.link(), now);
        }
        Ok(links)
    }

    /// The rules of links into `owner`'s files, for who makes one.
    pub async fn link_policies(&self, owner: Uuid) -> Result<Policies> {
        Ok(Policies::of_store(self.pool(), owner).await?)
    }

    /// The link of `token` at `instance`, if it has not expired, its owner and tenant are active and the policies in
    /// force now let it open (KPR 0027, 5.1) – whatever they were when it was made.
    pub async fn open_file_link(&self, instance: Uuid, token: &str) -> Result<Option<OpenLink>> {
        let row = sqlx::query!(
            "SELECT l.id, l.owner_id, l.node_id, l.password_hash IS NOT NULL AS \"needs_password!\", l.may_read, l.may_add,
                    l.may_download, l.created_at, l.expires_at
             FROM file_links l
             JOIN accounts a ON a.id = l.owner_id
             JOIN tenants t ON t.id = a.tenant_id
             WHERE l.token_hash = $1 AND t.instance_id = $2 AND a.active AND t.active
               AND (l.expires_at IS NULL OR l.expires_at > now())",
            &lookup_hash(token)[..],
            instance,
        )
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else { return Ok(None) };
        let policies = Policies::of_store(self.pool(), row.owner_id).await?;
        let link = Link {
            created: row.created_at.to_jiff().as_second(),
            expires: row.expires_at.map(|expires| expires.to_jiff().as_second()),
            password: row.needs_password,
            read: row.may_read,
            download: row.may_download,
            add: row.may_add,
        };
        let Ok(open) = policies.links().open(&link, Timestamp::now().as_second()) else { return Ok(None) };
        Ok(Some(OpenLink {
            id: row.id,
            owner: row.owner_id,
            node: row.node_id,
            needs_password: row.needs_password,
            rights: LinkRights { read: open.read, download: open.download, add: open.add },
            policies,
        }))
    }

    /// Opens a link with its password: an access token, valid for [`ACCESS_LIFETIME`]. Wrong passwords are
    /// `InvalidCredentials`; too many in a while, `TooManyAttempts`.
    pub async fn unlock_file_link(&self, link: Uuid, password: &str) -> Result<String> {
        // Every attempt counts as a failure before its password is looked at, so that many at once are no more than one
        // after the other; the right password takes the count away.
        let attempt = sqlx::query!(
            r#"INSERT INTO file_link_failures AS f (link_id, failures, window_start)
               SELECT id, 1, now() FROM file_links WHERE id = $1
               ON CONFLICT (link_id) DO UPDATE SET
                   failures = CASE WHEN f.window_start + make_interval(secs => $2) > now()
                                   THEN least(f.failures, $3) + 1 ELSE 1 END,
                   window_start = CASE WHEN f.window_start + make_interval(secs => $2) > now()
                                       THEN f.window_start ELSE now() END
               RETURNING failures, extract(epoch FROM window_start - now())::float8 + $2 AS "left!""#,
            link,
            FAILURE_WINDOW.as_secs() as f64,
            MAX_FAILURES,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::InvalidCredentials)?;
        if attempt.failures > MAX_FAILURES {
            let retry_after = std::time::Duration::try_from_secs_f64(attempt.left).unwrap_or_default();
            return Err(IdentityError::TooManyAttempts { retry_after });
        }
        let stored = sqlx::query_scalar!("SELECT password_hash FROM file_links WHERE id = $1", link)
            .fetch_optional(self.pool())
            .await?
            .flatten();
        let protected = stored.is_some();
        let given = zeroize::Zeroizing::new(password.to_owned());
        let matches = tokio::task::spawn_blocking(move || crate::password::verify(stored.as_deref(), &given))
            .await
            .map_err(|error| IdentityError::Refused(error.to_string()))?;
        if !matches || !protected {
            return Err(IdentityError::InvalidCredentials);
        }
        let token = secret::token()?;
        sqlx::query!(
            "INSERT INTO file_link_access (token_hash, link_id, expires_at)
             VALUES ($1, $2, now() + make_interval(secs => $3))",
            &lookup_hash(&token)[..],
            link,
            ACCESS_LIFETIME.as_secs() as f64,
        )
        .execute(self.pool())
        .await?;
        sqlx::query!("DELETE FROM file_link_failures WHERE link_id = $1", link).execute(self.pool()).await?;
        Ok(token)
    }

    /// Whether `access` – from [`Identity::unlock_file_link`] – opens `link` now.
    pub async fn file_link_unlocked(&self, link: Uuid, access: &str) -> Result<bool> {
        let found = sqlx::query_scalar!(
            "SELECT link_id FROM file_link_access WHERE token_hash = $1 AND link_id = $2 AND expires_at > now()",
            &lookup_hash(access)[..],
            link,
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(found.is_some())
    }

    /// Notes a file added through `link`, for the notice to its maker.
    pub async fn record_file_link_arrival(&self, link: Uuid, name: &str, size: u64) -> Result<()> {
        sqlx::query!(
            "INSERT INTO file_link_arrivals (id, link_id, name, size) VALUES ($1, $2, $3, $4)",
            Uuid::now_v7(),
            link,
            name,
            i64::try_from(size).unwrap_or(i64::MAX),
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Takes what came in through links nothing has come in through for `quiet` – one notice for a batch of files,
    /// not one each. What is taken is gone: a notice that cannot be delivered is not tried again.
    pub async fn take_file_link_arrivals(&self, quiet: Duration) -> Result<Vec<LinkArrivals>> {
        let mut rows = sqlx::query!(
            "DELETE FROM file_link_arrivals
             WHERE link_id IN (SELECT link_id FROM file_link_arrivals GROUP BY link_id
                               HAVING max(added_at) <= now() - make_interval(secs => $1))
             RETURNING link_id, name, size, added_at",
            quiet.as_secs_f64(),
        )
        .fetch_all(self.pool())
        .await?;
        rows.sort_by_key(|row| row.added_at);
        let links: Vec<Uuid> = rows.iter().map(|row| row.link_id).collect();
        let found = sqlx::query!(
            "SELECT l.id, l.owner_id, l.created_by, n.name FROM file_links l JOIN file_nodes n ON n.id = l.node_id
             WHERE l.id = ANY($1)",
            &links,
        )
        .fetch_all(self.pool())
        .await?;
        let mut out: Vec<LinkArrivals> = found
            .into_iter()
            .map(|link| LinkArrivals {
                link: link.id,
                owner: link.owner_id,
                maker: link.created_by.strip_prefix("account:").and_then(|id| Uuid::parse_str(id).ok()),
                folder: link.name,
                files: Vec::new(),
            })
            .collect();
        for row in rows {
            if let Some(arrivals) = out.iter_mut().find(|arrivals| arrivals.link == row.link_id) {
                arrivals.files.push((row.name, u64::try_from(row.size).unwrap_or_default()));
            }
        }
        out.sort_by_key(|arrivals| arrivals.link);
        Ok(out)
    }

    /// Removes expired access tokens of links; returns how many.
    pub async fn clean_up_file_link_access(&self) -> Result<u64> {
        let done = sqlx::query!("DELETE FROM file_link_access WHERE expires_at <= now()").execute(self.pool()).await?;
        Ok(done.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Links shared before are found by the same hash: SHA-256 of the token.
    #[test]
    fn link_hashes_stay_as_they_were() {
        assert_eq!(
            kernoid_codec::base64::hex::encode(lookup_hash("link-token")),
            "ad6fe9d88840916c1d51f8e395b7c76a767186787fc878d2a9f3fe516f8aa8ec"
        );
        let token = secret::token().unwrap();
        assert_eq!(token.len(), 43);
        assert_ne!(token, secret::token().unwrap());
    }
}
