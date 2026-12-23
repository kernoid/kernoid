// SPDX-License-Identifier: AGPL-3.0-or-later
//! The file store as a holder of personal data (KPR 0020, 3): a person's own store – every directory, file, version and
//! vault in it, the trash too, whoever else could see it – is theirs: exported as it is, and gone when they are erased.
//! What lies in the stores of others and in drives is not, even if the person wrote it: there only their locks go. Parts
//! of a content that a copy in another store names stay for that copy.

use std::collections::{BTreeSet, HashMap};

use futures_util::StreamExt;
use kernoid_privacy::holder::{
    ArchiveWriter, BoxFuture, DataKind, Erased, Holder, HolderError, Location, Scope, Subject,
};
use kernoid_store::{
    garbage,
    subject::{person, uuids},
};
use serde_json::json;
use uuid::Uuid;

use crate::{Files, FilesError};

/// The kind of data of the file store.
pub const KIND: &str = "files";

/// The file store as a [`Holder`].
#[derive(Debug, Clone)]
pub struct FilesHolder {
    files: Files,
}

impl FilesHolder {
    pub fn new(files: Files) -> Self {
        Self { files }
    }

    async fn has_store(&self, account: Uuid) -> Result<bool, FilesError> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM file_accounts WHERE account_id = $1) AS "has!""#,
            account
        )
        .fetch_one(self.files.pool())
        .await?)
    }

    async fn erase_store(&self, tenant: Uuid, account: Uuid) -> Result<(), FilesError> {
        // Locks the person holds on what is in the stores of others.
        sqlx::query!("DELETE FROM file_locks WHERE holder_id = $1", account).execute(self.files.pool()).await?;
        if !self.has_store(account).await? {
            return Ok(());
        }
        while self.files.remove_leaves(account, None).await? > 0 {}
        let mut tx = self.files.pool().begin().await?;
        sqlx::query!("DELETE FROM file_locks WHERE account_id = $1", account).execute(&mut *tx).await?;
        sqlx::query!("DELETE FROM file_changes WHERE account_id = $1", account).execute(&mut *tx).await?;
        // Fails, and is tried again, if a node came meanwhile.
        sqlx::query!("DELETE FROM file_accounts WHERE account_id = $1", account).execute(&mut *tx).await?;
        // Contents stored for a file that never got them.
        garbage::sooner(&mut tx, tenant, &format!("files/{account}/")).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn export_store(&self, account: Uuid, out: &mut dyn ArchiveWriter) -> Result<(), HolderError> {
        if !self.has_store(account).await.map_err(HolderError::new)? {
            return Ok(());
        }
        let nodes = sqlx::query!(
            r#"SELECT id, parent_id, node_type, name, role, content_id, created, modified, encrypted_name, vault_key,
                      vault_id, space_id
               FROM file_nodes WHERE account_id = $1 ORDER BY id"#,
            account,
        )
        .fetch_all(self.files.pool())
        .await
        .map_err(HolderError::new)?;
        let contents = sqlx::query!(
            "SELECT id, node_id, media_type, size, modified, malware FROM file_contents WHERE account_id = $1
             ORDER BY node_id, created_at, id",
            account,
        )
        .fetch_all(self.files.pool())
        .await
        .map_err(HolderError::new)?;
        // Every node's path: names are checked when they are given and fit an archive; two that are the same – the
        // name of a file and `versions` – are told apart by the id.
        let by_id: HashMap<Uuid, usize> = nodes.iter().enumerate().map(|(n, node)| (node.id, n)).collect();
        let path_of = |node: Uuid| {
            let mut parts = Vec::new();
            let mut next = Some(node);
            while let Some(node) = next.and_then(|id| by_id.get(&id)).map(|n| &nodes[*n]) {
                parts.push(node.name.as_str());
                next = node.parent_id;
                if parts.len() > nodes.len() {
                    break;
                }
            }
            parts.reverse();
            parts.join("/")
        };
        let mut taken: BTreeSet<String> = BTreeSet::new();
        let mut written: HashMap<Uuid, Vec<serde_json::Value>> = HashMap::new();
        for content in &contents {
            let Some(node) = by_id.get(&content.node_id).map(|n| &nodes[*n]) else { continue };
            let current = node.content_id == Some(content.id);
            let mut path = if current {
                format!("store/{}", path_of(node.id))
            } else {
                format!("versions/{}/{}", node.id, content.id)
            };
            if !taken.insert(path.clone()) {
                path = format!("store/{}-{}", path_of(node.id), content.id);
                taken.insert(path.clone());
            }
            let mut entry = json!({
                "path": path,
                "current": current,
                "size": content.size,
                "media_type": content.media_type,
                "modified": content.modified.to_jiff(),
            });
            let failed = match &content.malware {
                Some(malware) => Some(format!("not exported: malware ({malware})")),
                None => self.export_content(content.id, &path, out).await?,
            };
            if let Some(failed) = failed {
                entry["error"] = json!(failed);
            }
            written.entry(node.id).or_default().push(entry);
        }
        let listed: Vec<_> = nodes
            .iter()
            .map(|node| {
                json!({
                    "id": node.id,
                    "type": node.node_type,
                    "path": path_of(node.id),
                    "role": node.role,
                    "created": node.created.to_jiff(),
                    "modified": node.modified.to_jiff(),
                    // In a vault: what is exported is ciphertext, and so is the name.
                    "vault": node.vault_id,
                    "vault_key": node.vault_key.as_deref().map(hex),
                    "encrypted_name": node.encrypted_name.as_deref().map(hex),
                    "space": node.space_id,
                    "contents": written.remove(&node.id).unwrap_or_default(),
                })
            })
            .collect();
        let bytes = serde_json::to_vec_pretty(&listed).map_err(HolderError::new)?;
        out.entry("nodes.json", &bytes).map_err(HolderError::new)
    }

    /// Writes one content as an entry; the reason if it could not be read to its end – the rest is exported anyway.
    async fn export_content(
        &self,
        content: Uuid,
        path: &str,
        out: &mut dyn ArchiveWriter,
    ) -> Result<Option<String>, HolderError> {
        let content = match self.files.existing(content).await {
            Ok(content) => content,
            Err(error) => return Ok(Some(error.to_string())),
        };
        let mut parts = std::pin::pin!(self.files.read(&content, 0, content.stored.size));
        let mut failed = None;
        out.start(path).map_err(HolderError::new)?;
        while let Some(part) = parts.next().await {
            match part {
                Ok(part) => {
                    out.push(&part).map_err(HolderError::new)?;
                    out.ready().await;
                }
                Err(error) => {
                    failed = Some(format!("incomplete: {error}"));
                    break;
                }
            }
        }
        out.end().map_err(HolderError::new)?;
        out.ready().await;
        Ok(failed)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl Holder for FilesHolder {
    fn name(&self) -> &str {
        "files"
    }

    fn inventory(&self) -> Vec<DataKind> {
        vec![DataKind {
            kind: KIND.into(),
            purpose: "keeping the person's files, their versions and vaults, and sharing them".into(),
            basis: "the use of the service".into(),
            location: Location::Server,
            retention: "until the person deletes them; the trash as long as the tenant keeps it".into(),
        }]
    }

    /// Files and folders by their ids, and the vaults whose space is named.
    fn objects<'a>(
        &'a self,
        subject: &'a Subject,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, HolderError>> {
        Box::pin(async move {
            let person = person(self.files.pool(), subject).await?;
            let theirs = sqlx::query!(
                "SELECT id, space_id FROM file_nodes WHERE account_id = $1 AND (id = ANY($2) OR space_id = ANY($3))",
                person.account,
                &uuids(ids),
                ids,
            )
            .fetch_all(self.files.pool())
            .await
            .map_err(HolderError::new)?;
            let named = |id: &String| ids.contains(id);
            let theirs = theirs.into_iter().flat_map(|node| [Some(node.id.to_string()), node.space_id]).flatten();
            Ok(theirs.filter(named).map(|id| (id, KIND.to_owned())).collect())
        })
    }

    /// Files and folders by their ids, and vaults also by their space.
    fn kind_of<'a>(&'a self, tenant: &'a str, id: &'a str) -> BoxFuture<'a, Result<Option<String>, HolderError>> {
        Box::pin(async move {
            let Ok(tenant) = Uuid::parse_str(tenant) else { return Ok(None) };
            let found = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM file_nodes n JOIN accounts a ON a.id = n.account_id
                                  WHERE (n.id = $1 OR n.space_id = $2) AND a.tenant_id = $3) AS "found!""#,
                Uuid::parse_str(id).ok(),
                id,
                tenant,
            )
            .fetch_one(self.files.pool())
            .await
            .map_err(HolderError::new)?;
            Ok(found.then(|| KIND.to_owned()))
        })
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            let person = person(self.files.pool(), subject).await?;
            self.export_store(person.account, out).await
        })
    }

    fn erase<'a>(&'a self, subject: &'a Subject, scope: &'a Scope) -> BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(async move {
            if !scope.includes(KIND) {
                return Ok(Erased::default());
            }
            let person = person(self.files.pool(), subject).await?;
            self.erase_store(person.tenant, person.account).await.map_err(HolderError::new)?;
            Ok(Erased { erased: vec![KIND.into()], held: Vec::new() })
        })
    }

    /// Nothing to do: nobody logs in to a restricted account, and what it shares and links to is only shown while it is
    /// active (`access`).
    fn restrict<'a>(&'a self, _subject: &'a Subject, _on: bool) -> BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}
