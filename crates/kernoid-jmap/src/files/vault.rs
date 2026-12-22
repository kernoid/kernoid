// SPDX-License-Identifier: AGPL-3.0-or-later
//! `VaultKey/get` and `VaultKey/set` (KPR 0006, 6): who can open a vault.

use kernoid_files::FilesError;
use serde_json::json;

use crate::{
    method::{Found, Object, Set, SetError},
    openpgp::member_keys,
    request::{Context, MethodResult},
};

impl Context<'_> {
    /// For each vault asked for (`ids`, required), the caller's wrapped key (`sealed`, base64, null until a member gave
    /// it) and the accounts that have one (`members`).
    pub async fn vault_key_get(&self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let mut found = Found::default();
        for id in self.get(&args)?.required()? {
            let Some(vault) = self.id(&id) else {
                found.not_found.push(id);
                continue;
            };
            let keys = async {
                Ok::<_, FilesError>((
                    files.vault_key(&access, vault).await?,
                    files.vault_members(&access, vault).await?,
                ))
            };
            match keys.await {
                Ok((sealed, members)) => found.list.push(json!({
                    "id": id,
                    "sealed": sealed.map(|sealed| kernoid_codec::base64::STANDARD.encode(sealed)),
                    "members": members,
                })),
                Err(FilesError::NotFound(_) | FilesError::Forbidden(_)) => found.not_found.push(id),
                Err(error) => return Err(error.into()),
            }
        }
        found.stateless("VaultKey/get", owner)
    }

    /// `update` of a vault with `members/<account id>` set to a wrapped key (base64) or null – a member who may share
    /// gives the vault's key to another account, or takes it away.
    pub async fn vault_key_set(&self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let mut set = Set::stateless(&args, owner)?;
        let only_updates = SetError::forbidden("the keys of a vault are updated, member by member");
        set.refuse_creates(&only_updates);
        set.refuse_destroys(&only_updates);
        for (id, patch) in set.updates() {
            let result = async {
                let vault = self.id(&id).ok_or_else(SetError::not_found)?;
                for (member, sealed) in member_keys(&patch)? {
                    match sealed {
                        Some(sealed) => files.set_vault_key(&access, vault, member, &sealed).await?,
                        None => files.remove_vault_key(&access, vault, member).await?,
                    }
                }
                Ok(())
            };
            let result = result.await;
            set.updated(id, result);
        }
        set.finish_stateless("VaultKey/set")
    }
}
