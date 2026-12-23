// SPDX-License-Identifier: AGPL-3.0-or-later
//! Requests with an idempotency key (KPR 0024, 4): the answer to one is kept for a day and given again when the same
//! request comes again, so that a client that lost the answer does not create the object twice.
//!
//! What is kept is the answer to a request that succeeded, without the secrets shown in it. A request that failed
//! leaves nothing: it may be sent again.

use uuid::Uuid;

use crate::{Identity, IdentityError, Result};

/// Hours an answer is kept.
const KEPT_HOURS: i32 = 24;
/// Seconds after which a request that never finished – its process ended – no longer blocks its key. Longer than a
/// request may take.
const ABANDONED_SECONDS: f64 = 60.0;

/// Whose work on a key it is: whoever takes over an abandoned one gets another, so the first comes too late.
pub type Turn = Uuid;

/// Whose request it is, and which.
#[derive(Debug, Clone, Copy)]
pub struct RequestKey<'a> {
    pub instance: Uuid,
    /// Who asks, for which tenant: the same key of someone else is another request.
    pub scope: &'a str,
    pub key: &'a str,
}

/// An answer kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptAnswer {
    pub status: u16,
    pub etag: Option<String>,
    pub body: Vec<u8>,
}

/// What is known of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Begun {
    /// Nothing: work on it, then [`Identity::finish_request`] or [`Identity::drop_request`] with this turn.
    New(Turn),
    /// It was answered before.
    Repeated(KeptAnswer),
}

impl Identity {
    /// What a request is recognised by. It may hold a password or a secret someone chose, so what is kept is a hash under
    /// the main key: without it nobody can try guesses against the table.
    fn digests(&self, asked: &[u8]) -> Vec<[u8; 32]> {
        match &self.secrets {
            Some(keys) => keys.digests("idempotency", asked),
            None => vec![kernoid_crypt::secret::lookup_hash(asked)],
        }
    }

    /// Takes the key for the request `asked` – its target and its body. The key of another request, or of one still
    /// being worked on, is [`IdentityError::KeyReused`] or [`IdentityError::InProgress`].
    pub async fn begin_request(&self, key: RequestKey<'_>, asked: &[u8]) -> Result<Begun> {
        let RequestKey { instance, scope, key } = key;
        let digests = self.digests(asked);
        let turn = Turn::now_v7();
        // One statement decides who works on it: the row is ours if there was none, or only one that is over.
        let taken = sqlx::query!(
            "INSERT INTO idempotent_requests AS r (instance_id, scope, key, request_hash, turn)
             VALUES ($1, $2, $3, $4, $7)
             ON CONFLICT (instance_id, scope, key) DO UPDATE
             SET request_hash = excluded.request_hash, status = NULL, etag = NULL, body = NULL, created_at = now(),
                 turn = excluded.turn
             WHERE r.created_at < now() - make_interval(hours => $5)
                OR (r.status IS NULL AND r.created_at < now() - make_interval(secs => $6))",
            instance,
            scope,
            key,
            &digests[0][..],
            KEPT_HOURS,
            ABANDONED_SECONDS,
            turn,
        )
        .execute(self.pool())
        .await?
        .rows_affected();
        if taken == 1 {
            return Ok(Begun::New(turn));
        }
        let row = sqlx::query!(
            "SELECT request_hash, status, etag, body FROM idempotent_requests
             WHERE instance_id = $1 AND scope = $2 AND key = $3",
            instance,
            scope,
            key,
        )
        .fetch_optional(self.pool())
        .await?;
        match row {
            Some(row) if !digests.iter().any(|digest| row.request_hash == digest) => Err(IdentityError::KeyReused),
            Some(row) => match row.status {
                Some(status) => Ok(Begun::Repeated(KeptAnswer {
                    status: u16::try_from(status).unwrap_or(200),
                    etag: row.etag,
                    body: row.body.unwrap_or_default(),
                })),
                None => Err(IdentityError::InProgress),
            },
            // Failed and gone in this moment.
            None => Err(IdentityError::InProgress),
        }
    }

    /// Keeps the answer to a request, unless another has taken it over meanwhile.
    pub async fn finish_request(&self, key: RequestKey<'_>, turn: Turn, answer: &KeptAnswer) -> Result<()> {
        sqlx::query!(
            "UPDATE idempotent_requests SET status = $4, etag = $5, body = $6
             WHERE instance_id = $1 AND scope = $2 AND key = $3 AND turn = $7 AND status IS NULL",
            key.instance,
            key.scope,
            key.key,
            i16::try_from(answer.status).unwrap_or(200),
            answer.etag,
            answer.body,
            turn,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Forgets a request that failed, or whose answer is not to be kept.
    pub async fn drop_request(&self, key: RequestKey<'_>, turn: Turn) -> Result<()> {
        sqlx::query!(
            "DELETE FROM idempotent_requests
             WHERE instance_id = $1 AND scope = $2 AND key = $3 AND turn = $4 AND status IS NULL",
            key.instance,
            key.scope,
            key.key,
            turn,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Removes the answers whose time is over.
    pub(crate) async fn clean_up_requests(&self) -> Result<()> {
        sqlx::query!(
            "DELETE FROM idempotent_requests WHERE created_at < now() - make_interval(hours => $1)",
            KEPT_HOURS
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }
}
