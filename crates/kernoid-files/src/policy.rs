// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the administration lets a store take (KPR 0027, 5.2): the largest file, and types that are kept out. Looked at
//! whenever a file is written, renamed, given another type, copied or moved here – whoever does it and however.
//! Files that are here already stay.

use kernoid_core::{media, policy::kernoid::names};
use kernoid_store::policies::Policies;
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::{FilesError, Result};

/// A file as it would be: its name, its media type, and its size where that is new.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Taken<'a> {
    pub name: &'a str,
    pub media_type: &'a str,
    pub size: Option<u64>,
}

/// Refuses what the store of `account` does not take.
pub(crate) async fn check(executor: impl PgExecutor<'_>, account: Uuid, files: &[Taken<'_>]) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let policies = Policies::of_store(executor, account).await?;
    if let Some(limit) = largest(&policies)
        && files.iter().any(|file| file.size.is_some_and(|size| size > limit))
    {
        return Err(too_large(&policies, limit));
    }
    let types = policies.get(names::UPLOADS_BLOCKED_TYPES);
    let blocked = types.value.words();
    for file in files {
        if let Some(word) = media::blocked(&blocked, file.name, file.media_type) {
            return Err(FilesError::Policy {
                policy: names::UPLOADS_BLOCKED_TYPES,
                origin: types.origin,
                message: format!("files of the type {word} are not taken here: {}", file.name),
            });
        }
    }
    Ok(())
}

/// The largest file by the policies.
pub(crate) fn largest(policies: &Policies) -> Option<u64> {
    policies.get(names::UPLOADS_MAX_BYTES).value.number()
}

pub(crate) fn too_large(policies: &Policies, limit: u64) -> FilesError {
    FilesError::Policy {
        policy: names::UPLOADS_MAX_BYTES,
        origin: policies.get(names::UPLOADS_MAX_BYTES).origin,
        message: format!("files larger than {limit} bytes are not taken here"),
    }
}
