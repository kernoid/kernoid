// SPDX-License-Identifier: AGPL-3.0-or-later
//! `FilesRights` (draft-ietf-jmap-filenode, 5) and `shareWith` of a directory (KPR 0005, 11.2).

use kernoid_accounts::role::Principal;
use kernoid_files::{FileAccess, Files, Rights};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Jmap,
    method::SetError,
    request::Context,
    sharing::{Shares, Sharing, refused},
};

/// A `FilesRights` object.
pub(crate) fn rights_object(rights: Rights) -> Value {
    json!({
        "mayRead": rights.contains(Rights::READ),
        "mayAddChildren": rights.contains(Rights::ADD),
        "mayRename": rights.contains(Rights::RENAME),
        "mayDelete": rights.contains(Rights::DELETE),
        "mayModifyContent": rights.contains(Rights::WRITE),
        "mayShare": rights.contains(Rights::SHARE),
    })
}

/// Rights from a `FilesRights` object; missing members are false.
fn rights_from(value: &Value) -> Option<Rights> {
    let object = value.as_object()?;
    let mut rights = Rights::NONE;
    for (name, right) in [
        ("mayRead", Rights::READ),
        ("mayAddChildren", Rights::ADD),
        ("mayRename", Rights::RENAME),
        ("mayDelete", Rights::DELETE),
        ("mayModifyContent", Rights::WRITE),
        ("mayShare", Rights::SHARE),
    ] {
        if object.get(name).and_then(Value::as_bool).unwrap_or(false) {
            rights |= right;
        }
    }
    Some(rights)
}

impl Jmap {
    /// The grants on the directories of a store, as `shareWith` shows them.
    pub(super) async fn file_shares(&self, owner: Uuid) -> Shares {
        let mut shares = Shares::default();
        let Some(identity) = &self.identity else { return shares };
        for grant in identity.file_access(owner, None).await.unwrap_or_default() {
            if let Some(node) = grant.object() {
                shares.add(node, grant.grantee, rights_object(Rights::parse(&grant.rights)));
            }
        }
        shares
    }
}

impl Context<'_> {
    /// Writes what `sharing` says about the grants on a directory; needs `mayShare`, and nobody grants more than they
    /// have. A grant of no rights ends it.
    pub(super) async fn share_node(
        &self,
        files: &Files,
        access: &FileAccess,
        node: Uuid,
        sharing: Sharing,
    ) -> Result<(), SetError> {
        let identity = self.grants_keeper()?;
        let own = files.rights(access, node).await?;
        if !own.contains(Rights::SHARE) {
            return Err(SetError::forbidden("sharing this needs mayShare"));
        }
        let owner = access.owner;
        let existing: Vec<Principal> = identity
            .file_access(owner, Some(node))
            .await
            .map_err(refused)?
            .into_iter()
            .map(|grant| grant.grantee)
            .collect();
        let grants = self
            .grants(sharing, owner, &existing, |value| {
                let granted = rights_from(value).ok_or_else(|| SetError::invalid("rights are FilesRights"))?;
                if !own.contains(granted) {
                    return Err(SetError::forbidden("you cannot grant rights you do not have"));
                }
                Ok((!granted.is_empty()).then_some(granted))
            })
            .await?;
        let who = format!("account:{}", self.caller.account);
        // Grants are not the store's: with `ifInState`, a change of the store comes first, which can be refused.
        if files.expects() {
            files.touch(owner, Some(node)).await?;
        }
        let tell = files.touching(owner, Some(node));
        for (grantee, rights) in grants.set {
            let rights = rights.letters();
            let set = identity.set_file_access_telling(owner, Some(node), grantee, &rights, &who, tell.clone());
            set.await.map_err(refused)?;
        }
        for grantee in grants.remove {
            let removed = identity.remove_file_access_telling(owner, Some(node), grantee, &who, tell.clone());
            removed.await.map_err(refused)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_round_trip() {
        let rights = Rights::READ | Rights::WRITE;
        assert_eq!(rights_from(&rights_object(rights)), Some(rights));
    }
}
