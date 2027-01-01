// SPDX-License-Identifier: AGPL-3.0-or-later
//! Copying a node – a directory with what it holds – into a store, the same or another of the tenant, and moving one
//! to another store (WebDAV's `COPY` and `MOVE`, JMAP's `FileNode/copy`; KPR 0005, 8 and 9). A file's copy shares its
//! content's parts, and only what the user may read is copied.
//!
//! Each is one transaction under the rows of the stores involved: what is copied is read there, what it replaces goes
//! there, and either all of it happens or nothing.

use std::collections::HashMap;

use kernoid_store::scan;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    FileAccess, Files, FilesError, Locked, NodeInfo, OnExists, Result, Rights, Role, SetOptions, View, changes,
    changes::Change,
    check_name, content, node,
    policy::{self, Taken},
};

/// A copy to make: of `node` in the store `from` reaches, below `parent` of the store `to` reaches, as `name`; with
/// `options` for the node itself.
#[derive(Debug, Clone)]
pub struct Copying<'a> {
    pub from: &'a FileAccess,
    pub node: Uuid,
    pub to: &'a FileAccess,
    pub parent: Option<Uuid>,
    pub name: String,
    pub options: SetOptions,
    /// Of a directory, itself alone (WebDAV's `Depth: 0`).
    pub alone: bool,
}

/// A copy made.
#[derive(Debug, Clone)]
pub struct Copied {
    pub node: NodeInfo,
    pub original: Original,
    /// The nodes it replaced ([`OnExists::Replace`]).
    pub destroyed: Vec<Uuid>,
}

/// What was copied, as it was: for removing it only as long as it still is (`Files::destroy_copied`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Original {
    pub id: Uuid,
    /// Every node: the directory it lies in, its name, its content and when it changed.
    nodes: HashMap<Uuid, (Option<Uuid>, String, Option<Uuid>, i64)>,
}

impl Original {
    /// How many nodes it has.
    #[must_use]
    pub fn size(&self) -> usize {
        self.nodes.len()
    }
}

/// A node to copy.
struct Row {
    id: Uuid,
    parent: Option<Uuid>,
    level: usize,
    directory: bool,
    name: String,
    changed: i64,
    vault: bool,
    content: Option<Uuid>,
    size: i64,
    media_type: Option<String>,
    prefix: Option<String>,
    malware: Option<String>,
}

/// A node and everything below it, the parents first.
async fn read(connection: &mut PgConnection, account: Uuid, id: Uuid) -> Result<Vec<Row>> {
    let rows = sqlx::query!(
        r#"WITH RECURSIVE tree AS (
               SELECT id, 0 AS level FROM file_nodes WHERE id = $1 AND account_id = $2
               UNION ALL
               SELECT n.id, tree.level + 1 FROM file_nodes n JOIN tree ON n.parent_id = tree.id)
           SELECT n.id, n.parent_id, tree.level AS "level!", n.node_type = 'directory' AS "directory!", n.name,
                  n.changed, n.space_id IS NOT NULL AS "vault!", n.content_id,
                  coalesce(n.size, 0) AS "size!", n.media_type, c.prefix AS "prefix?", c.malware AS "malware?"
           FROM tree JOIN file_nodes n ON n.id = tree.id LEFT JOIN file_contents c ON c.id = n.content_id
           ORDER BY tree.level, n.id"#,
        id,
        account,
    )
    .fetch_all(connection)
    .await?;
    let rows = rows.into_iter().map(|row| Row {
        id: row.id,
        parent: row.parent_id,
        level: row.level as usize,
        directory: row.directory,
        name: row.name,
        changed: row.changed.to_jiff().as_microsecond(),
        vault: row.vault,
        content: row.content_id,
        size: row.size,
        media_type: row.media_type,
        prefix: row.prefix,
        malware: row.malware,
    });
    Ok(rows.collect())
}

fn original(id: Uuid, rows: &[Row]) -> Original {
    let node = |row: &Row| (row.id, (row.parent, row.name.clone(), row.content, row.changed));
    Original { id, nodes: rows.iter().map(node).collect() }
}

impl Files {
    /// Makes a copy, in the same store or another.
    pub async fn copy(&self, copying: Copying<'_>) -> Result<Copied> {
        self.transfer(copying, false).await
    }

    /// Moves a node with all it holds into another store: the copy there and the removal here are one change. The
    /// versions of its files do not go along; a file saved into another ([`OnExists::Keep`]) that has some, or links, stays
    /// in the trash here.
    pub async fn move_across(&self, copying: Copying<'_>) -> Result<Copied> {
        if copying.from.owner == copying.to.owner {
            return Err(FilesError::Invalid("within a store a node is moved by changing it".into()));
        }
        self.transfer(Copying { alone: false, ..copying }, true).await
    }

    async fn transfer(&self, copying: Copying<'_>, moving: bool) -> Result<Copied> {
        let Copying { from, node, to, parent, name, options, alone } = copying;
        check_name(&name)?;
        let mut tx = self.pool.begin().await?;
        // Two stores always in the same order, so that no two of these wait for each other.
        let (mut target, mut other) = if from.owner == to.owner {
            (self.lock_store(&mut tx, to.owner).await?, None)
        } else if from.owner < to.owner {
            let source = self.lock_store(&mut tx, from.owner).await?;
            (self.lock_store(&mut tx, to.owner).await?, Some(source))
        } else {
            let target = self.lock_store(&mut tx, to.owner).await?;
            (target, Some(self.lock_store(&mut tx, from.owner).await?))
        };
        if other.as_ref().is_some_and(|source| source.tenant != target.tenant) {
            return Err(FilesError::Invalid("the content belongs to another tenant".into()));
        }

        // What is copied.
        let wanted = if moving { Rights::READ | Rights::DELETE } else { Rights::READ };
        let top = node::acting_on(&mut tx, from, node, wanted).await?;
        // What lies in a trash has the rights of where it came from: all of it is for who may read the whole store.
        if top.role == Some(Role::Trash) && !alone && !from.owned && !from.store.contains(Rights::READ) {
            return Err(FilesError::Forbidden("it holds what you cannot see".into()));
        }
        let mut rows = read(&mut tx, from.owner, node).await?;
        if alone {
            rows.truncate(1);
        }
        if rows.iter().any(|row| row.vault) {
            return Err(FilesError::HoldsVault);
        }
        let id = Uuid::now_v7();
        node::check_vault(&mut tx, to.owner, parent, false).await?;
        if let Some(malware) = rows.iter().find_map(|row| row.malware.clone()) {
            return Err(FilesError::Refused(scan::Refused::Infected(malware)));
        }
        let limit = self.limits.max_file_size;
        if rows.iter().any(|row| row.size as u64 > limit) {
            return Err(FilesError::TooLarge { limit });
        }

        // Where it goes: into a file of that name, which keeps what it had as a version, or beside what is there.
        let into =
            if rows[0].directory { None } else { node::saved_into(&mut tx, to, parent, &name, None, &options).await? };
        if into.is_none() {
            let height = rows.iter().map(|row| row.level).max().unwrap_or(0);
            node::check_parent(&mut tx, to, parent, height).await?;
        }
        let replaced = match options.on_exists {
            OnExists::Replace | OnExists::Keep => {
                node::sibling(&mut tx, to.owner, parent, &name, None, options.case_insensitive).await?
            }
            _ => None,
        };
        if other.is_none() {
            if let Some(parent) = parent
                && (parent == node || node::ancestors(&mut tx, parent).await?.contains(&node))
            {
                return Err(FilesError::Forbidden("a directory is not copied into itself".into()));
            }
            if let Some(replaced) = replaced
                && (replaced == node || node::ancestors(&mut tx, node).await?.contains(&replaced))
            {
                return Err(FilesError::Forbidden("a copy does not replace what it is of".into()));
            }
        }
        // All at once: what is copied and what it replaces, in this store and the other.
        let mut prefixes: Vec<String> = rows.iter().filter_map(|row| row.prefix.clone()).collect();
        for tree in replaced.into_iter().chain(moving.then_some(node)) {
            prefixes.extend(content::prefixes_below(&mut tx, tree).await?);
        }
        content::lock_prefixes(&mut tx, &prefixes.iter().map(String::as_str).collect::<Vec<_>>()).await?;

        let modseq = target.next_modseq(&mut tx).await?;
        let mut destroyed = Vec::new();
        let made = if let Some(file) = &into {
            target.guard_node(&mut tx, to, file.id, false).await?;
            node::save_into(&mut tx, &mut target, modseq, &top, file, false, self.limits.versions_kept).await?;
            file.id
        } else {
            target.guard_members(&mut tx, to, parent).await?;
            let (name, gone) =
                node::place(&mut tx, &mut target, to, modseq, parent, name.clone(), None, &options).await?;
            destroyed = gone;
            target.charge(&mut tx, rows.iter().map(|row| row.size).sum()).await?;
            insert(&mut tx, &target, &rows, id, parent, &name, modseq).await?;
            id
        };
        let taken: Vec<Taken<'_>> = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| !row.directory)
            .map(|(n, row)| Taken {
                name: if n == 0 { &name } else { &row.name },
                media_type: row.media_type.as_deref().unwrap_or_default(),
                size: Some(row.size as u64),
            })
            .collect();
        policy::check(&mut *tx, to.owner, &taken).await?;
        let original = original(node, &rows);
        if let Some(source) = &mut other {
            if moving {
                let modseq = source.next_modseq(&mut tx).await?;
                // The file it went into has a history of its own: that of the one moved stays in its store's trash.
                if into.is_some() && node::more_than_content(&mut tx, source, node).await? {
                    node::leave_behind(&mut tx, source, from, modseq, node, Rights::DELETE).await?;
                } else {
                    node::destroy_in(&mut tx, source, from, modseq, node, true).await?;
                }
            } else if let Some(expected) = &source.expected {
                // Read in the state the call expects: what others do from here on came later.
                expected.changing(&mut tx, from.owner).await?;
            }
        }
        let node = node::load_one(&mut tx, to.owner, made).await?;
        tx.commit().await?;
        Ok(Copied { node, original, destroyed })
    }

    /// Removes what was copied – if it still is what was copied: anything put in, changed or taken away since stays,
    /// with all the rest ([`FilesError::Changed`]).
    pub async fn destroy_copied(&self, access: &FileAccess, copied: &Original) -> Result<Vec<Uuid>> {
        let mut tx = self.pool.begin().await?;
        let mut locked = self.lock_store(&mut tx, access.owner).await?;
        node::acting_on(&mut tx, access, copied.id, Rights::DELETE).await?;
        if original(copied.id, &read(&mut tx, access.owner, copied.id).await?) != *copied {
            return Err(FilesError::Changed);
        }
        let modseq = locked.next_modseq(&mut tx).await?;
        let gone = node::destroy_in(&mut tx, &mut locked, access, modseq, copied.id, true).await?;
        tx.commit().await?;
        Ok(gone)
    }
}

/// Writes the copies of `rows` – the first of them as `id`, below `parent`, called `name` – into the locked store.
#[allow(clippy::too_many_arguments, reason = "one step of a copy, with all it needs")]
async fn insert(
    tx: &mut PgConnection,
    target: &Locked,
    rows: &[Row],
    id: Uuid,
    parent: Option<Uuid>,
    name: &str,
    modseq: i64,
) -> Result<()> {
    let old: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let new: Vec<Uuid> = std::iter::once(id).chain(rows.iter().skip(1).map(|_| Uuid::now_v7())).collect();
    let made: HashMap<Uuid, Uuid> = old.iter().copied().zip(new.iter().copied()).collect();
    let parents: Vec<Option<Uuid>> = rows
        .iter()
        .enumerate()
        .map(|(n, row)| if n == 0 { parent } else { row.parent.and_then(|parent| made.get(&parent).copied()) })
        .collect();
    let contents: Vec<Option<Uuid>> = rows.iter().map(|row| (!row.directory).then(Uuid::now_v7)).collect();
    // The constraint between a file and its content is checked at the commit.
    sqlx::query!(
        "INSERT INTO file_contents (id, account_id, node_id, prefix, parts, size, sha256, media_type, modified)
         SELECT m.content, $1, m.new, c.prefix, c.parts, c.size, c.sha256, c.media_type, c.modified
         FROM unnest($2::uuid[], $3::uuid[], $4::uuid[]) AS m (old, new, content)
         JOIN file_nodes n ON n.id = m.old JOIN file_contents c ON c.id = n.content_id",
        target.account,
        &old,
        &new,
        contents.as_slice() as &[Option<Uuid>],
    )
    .execute(&mut *tx)
    .await?;
    // One statement: the references among the nodes are checked at its end.
    sqlx::query!(
        "INSERT INTO file_nodes (id, account_id, parent_id, node_type, name, content_id, size, media_type, executable,
                                 created, modified, accessed)
         SELECT m.new, $1, m.parent, n.node_type, CASE WHEN m.new = $6 THEN $7 ELSE n.name END, m.content, n.size,
                n.media_type, n.executable, n.created, n.modified, now()
         FROM unnest($2::uuid[], $3::uuid[], $4::uuid[], $5::uuid[]) AS m (old, new, parent, content)
         JOIN file_nodes n ON n.id = m.old",
        target.account,
        &old,
        &new,
        parents.as_slice() as &[Option<Uuid>],
        contents.as_slice() as &[Option<Uuid>],
        id,
        name,
    )
    .execute(&mut *tx)
    .await?;
    changes::record_all(tx, target.account, modseq, &new, Change::Created).await
}

/// The children of a node in a view, by name.
pub fn children(view: &View, parent: Option<Uuid>) -> Vec<&NodeInfo> {
    let mut out: Vec<&NodeInfo> = view.nodes().filter(|node| node.parent == parent).collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}
