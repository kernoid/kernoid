// SPDX-License-Identifier: AGPL-3.0-or-later
//! Directories and files (KPR 0005, 3–6): creating, changing, moving and destroying them, with names unique among
//! siblings, a limited depth, the content in object storage, its versions, and the rights of whoever acts (11).

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_store::holds::Held;
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    FileAccess, Files, FilesError, Locked, Result, Rights,
    changes::{Change, record, record_all},
    content::{self, Content, ContentInfo, Readable, Released},
    holder::KIND,
};

/// Most levels of the tree (`maxFileNodeDepth`): a top-level node is at depth 0, the deepest at 63.
pub const MAX_DEPTH: usize = 64;
/// Longest name, in bytes of UTF-8 (`maxSizeFileNodeName`).
pub const MAX_NAME: usize = 255;
/// Most nodes one destroy removes (KPR 0005, 7).
pub const MAX_DESTROY: usize = 10_000;
/// Characters no name may hold (`forbiddenNameChars`), besides control characters.
pub const FORBIDDEN_CHARS: &str = "/<>:\"\\|?*";
/// What a file's media type is when nobody said.
const DEFAULT_MEDIA_TYPE: &str = "application/octet-stream";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeType {
    Directory,
    File,
}

impl NodeType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::File => "file",
        }
    }

    fn parse(value: &str) -> Self {
        if value == "file" { Self::File } else { Self::Directory }
    }
}

/// The role of a directory (the draft's registry); kernoid creates and knows only the trash for now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Trash,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trash => "trash",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        (value == "trash").then_some(Self::Trash)
    }
}

/// A node as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    pub id: Uuid,
    pub parent: Option<Uuid>,
    pub node_type: NodeType,
    pub name: String,
    pub role: Option<Role>,
    /// Files: the id of the object with the content (the blob `f-<id>` in JMAP), its size and type, the flag.
    pub content: Option<Uuid>,
    pub size: Option<u64>,
    pub media_type: Option<String>,
    pub executable: Option<bool>,
    pub created: Timestamp,
    pub modified: Timestamp,
    pub accessed: Timestamp,
    pub changed: Timestamp,
    pub is_subscribed: bool,
    /// The vault it lies in (KPR 0006, 6) – its own id for a vault's root –, the vault's public key (on the root), and
    /// its real name, encrypted to the vault.
    pub vault: Option<Uuid>,
    pub vault_key: Option<Vec<u8>>,
    pub encrypted_name: Option<Vec<u8>>,
    /// A vault on a space (KPR 0006, 10): the space of the relay that holds it – on its directory, which holds
    /// nothing.
    pub space: Option<String>,
    /// In a trash: the directory it lay in before (none if it lay at the top); its rights come from there.
    pub trashed_from: Option<Uuid>,
}

impl NodeInfo {
    #[cfg(test)]
    pub(crate) fn directory_for_tests(id: Uuid, parent: Option<Uuid>, name: &str) -> Self {
        let now = Timestamp::now();
        Self {
            id,
            parent,
            node_type: NodeType::Directory,
            name: name.into(),
            role: None,
            content: None,
            size: None,
            media_type: None,
            executable: None,
            created: now,
            modified: now,
            accessed: now,
            changed: now,
            is_subscribed: true,
            vault: None,
            vault_key: None,
            encrypted_name: None,
            space: None,
            trashed_from: None,
        }
    }
}

/// A node to create. A file needs its content, stored already (empty for an empty file); times not given are now.
#[derive(Debug, Clone)]
pub struct NewNode {
    pub parent: Option<Uuid>,
    pub node_type: NodeType,
    pub name: String,
    pub content: Option<Content>,
    pub media_type: Option<String>,
    pub executable: bool,
    pub created: Option<Timestamp>,
    pub modified: Option<Timestamp>,
    pub accessed: Option<Timestamp>,
    pub is_subscribed: bool,
    /// A directory made a vault.
    pub vault: Option<NewVault>,
    /// Inside a vault: the real name, encrypted to it (`name` is then an id the client chose).
    pub encrypted_name: Option<Vec<u8>>,
}

/// What makes a new directory a vault: a space of this installation's relay (KPR 0006, 10), founded by the creator, and
/// the creator's recovery code of it encrypted to the creator's key. Nothing lies in its directory. OpenPGP vaults
/// (KPR 0006, 6) are no longer made; those there are stay as they are.
#[derive(Debug, Clone)]
pub struct NewVault {
    pub space: String,
    pub sealed: Vec<u8>,
}

impl NewNode {
    pub fn directory(parent: Option<Uuid>, name: impl Into<String>) -> Self {
        Self {
            parent,
            node_type: NodeType::Directory,
            name: name.into(),
            content: None,
            media_type: None,
            executable: false,
            created: None,
            modified: None,
            accessed: None,
            is_subscribed: true,
            vault: None,
            encrypted_name: None,
        }
    }

    pub fn file(parent: Option<Uuid>, name: impl Into<String>, content: Content, media_type: Option<String>) -> Self {
        Self { node_type: NodeType::File, content: Some(content), media_type, ..Self::directory(parent, name) }
    }
}

/// What changes in a node; `None` leaves a property as it is. `parent: Some(None)` moves it to the top.
#[derive(Debug, Clone, Default)]
pub struct NodeUpdate {
    pub parent: Option<Option<Uuid>>,
    /// Moves it into the store's trash, which whoever may delete it need not see (KPR 0005, 4). What lies in the trash
    /// already stays as it is, whatever else the update says.
    pub trash: bool,
    pub name: Option<String>,
    pub content: Option<Content>,
    pub media_type: Option<String>,
    pub executable: Option<bool>,
    pub modified: Option<Timestamp>,
    pub accessed: Option<Timestamp>,
    pub is_subscribed: Option<bool>,
    /// Inside a vault: the real name, encrypted anew with a rename.
    pub encrypted_name: Option<Vec<u8>>,
}

/// What happens when a name is taken among the siblings (JMAP `onExists`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnExists {
    /// Refused (`alreadyExists`).
    #[default]
    Refuse,
    /// The node holding the name is destroyed; what a file held goes into the store's trash as a new one (KPR 0005, 8).
    Replace,
    /// What the node holding the name holds is kept (WebDAV's `Overwrite: T`, KPR 0005, 9): a file that another replaces
    /// takes that one's content and has its own as a version; anything else goes into the store's trash. What lies in
    /// the trash already is destroyed.
    Keep,
    /// The new name gets a number: `report (2).pdf`.
    Rename,
}

/// How a create, update or destroy treats names and children (the extra arguments of `FileNode/set`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SetOptions {
    pub on_exists: OnExists,
    /// Names that differ only in case count as the same (`compareCaseInsensitively`).
    pub case_insensitive: bool,
    /// Destroying a directory destroys what it holds (`onDestroyRemoveChildren`).
    pub remove_children: bool,
}

/// A node created or changed, and the nodes destroyed on the way (`onExists: replace`). A file moved onto another with
/// [`OnExists::Keep`] is saved into it: the node is the other then, and the one moved is destroyed or in the trash.
#[derive(Debug, Clone)]
pub struct Written {
    pub node: NodeInfo,
    pub destroyed: Vec<Uuid>,
}

/// Checks a name (KPR 0005, 3): 1–255 bytes, none of [`FORBIDDEN_CHARS`] or control characters, not `.` or `..`.
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(FilesError::Invalid(format!("a name has 1 to {MAX_NAME} bytes")));
    }
    if name == "." || name == ".." {
        return Err(FilesError::Invalid(format!("{name} is not a name")));
    }
    if name.chars().any(|c| c.is_control() || FORBIDDEN_CHARS.contains(c)) {
        return Err(FilesError::Invalid(format!("a name holds none of {FORBIDDEN_CHARS} and no control characters")));
    }
    Ok(())
}

/// Checks a media type – `type/subtype` as RFC 6838 (4.2) names them, without parameters – and gives it in lower case.
pub fn check_media_type(value: &str) -> Result<String> {
    let name = |part: &str| {
        let mut chars = part.chars();
        part.len() <= 127
            && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
            && chars.all(|c| c.is_ascii_alphanumeric() || "!#$&-^_.+".contains(c))
    };
    match value.split_once('/') {
        Some((kind, subtype)) if name(kind) && name(subtype) => Ok(value.to_ascii_lowercase()),
        _ => Err(FilesError::Invalid(format!("{value:?} is not a media type"))),
    }
}

/// `name` with a number before its extension: `report.pdf` → `report (2).pdf`, cut to fit [`MAX_NAME`].
fn numbered(name: &str, number: impl std::fmt::Display) -> String {
    let (stem, extension) = match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    };
    let suffix = format!(" ({number}){extension}");
    let mut stem = stem.to_owned();
    while stem.len() + suffix.len() > MAX_NAME && stem.pop().is_some() {}
    format!("{stem}{suffix}")
}

/// Builds a [`NodeInfo`] from a row of the select list every read of nodes uses.
macro_rules! node_info {
    ($row:expr) => {{
        let row = $row;
        NodeInfo {
            id: row.id,
            parent: row.parent_id,
            node_type: NodeType::parse(&row.node_type),
            name: row.name,
            role: row.role.as_deref().and_then(Role::parse),
            content: row.content_id,
            size: row.size.map(|size| size as u64),
            media_type: row.media_type,
            executable: row.executable,
            created: row.created.to_jiff(),
            modified: row.modified.to_jiff(),
            accessed: row.accessed.to_jiff(),
            changed: row.changed.to_jiff(),
            is_subscribed: row.is_subscribed,
            vault: row.vault_id,
            vault_key: row.vault_key,
            encrypted_name: row.encrypted_name,
            space: row.space_id,
            trashed_from: row.trashed_from,
        }
    }};
}

/// The vault a node lies in, if any.
pub(crate) async fn vault_of(connection: &mut PgConnection, account: Uuid, node: Option<Uuid>) -> Result<Option<Uuid>> {
    let Some(node) = node else { return Ok(None) };
    Ok(sqlx::query_scalar!("SELECT vault_id FROM file_nodes WHERE id = $1 AND account_id = $2", node, account)
        .fetch_optional(connection)
        .await?
        .flatten())
}

/// The tenant's rule for vaults (KPR 0006, 8.1): `allowed`, `required` or `forbidden`.
async fn vault_rule(connection: &mut PgConnection, account: Uuid) -> Result<String> {
    Ok(sqlx::query_scalar!(
        "SELECT t.e2e_vaults FROM file_accounts f JOIN tenants t ON t.id = f.tenant_id WHERE f.account_id = $1",
        account,
    )
    .fetch_optional(connection)
    .await?
    .unwrap_or_else(|| "allowed".to_owned()))
}

/// Whether a node is the directory of a vault on a space, which holds nothing itself.
async fn is_space_vault(connection: &mut PgConnection, account: Uuid, node: Option<Uuid>) -> Result<bool> {
    let Some(node) = node else { return Ok(false) };
    Ok(sqlx::query_scalar!(
        r#"SELECT space_id IS NOT NULL AS "space!" FROM file_nodes WHERE id = $1 AND account_id = $2"#,
        node,
        account
    )
    .fetch_optional(connection)
    .await?
    .unwrap_or(false))
}

/// Checks where a node may be in respect of vaults, and returns the vault it lies in: a new vault only outside one and
/// where the tenant allows it; inside a vault only with an encrypted name, outside only without; outside any vault only
/// where the tenant does not require vaults.
pub(crate) async fn placed_in_vault(
    connection: &mut PgConnection,
    account: Uuid,
    id: Uuid,
    parent: Option<Uuid>,
    vault: Option<&NewVault>,
    encrypted_name: bool,
) -> Result<Option<Uuid>> {
    if is_space_vault(&mut *connection, account, parent).await? {
        return Err(FilesError::Invalid("a vault on a space holds nothing in the file store".into()));
    }
    let around = vault_of(&mut *connection, account, parent).await?;
    let inside = match (vault, around) {
        (Some(_), Some(_)) => return Err(FilesError::Invalid("a vault cannot lie in a vault".into())),
        (Some(_), None) => {
            if vault_rule(&mut *connection, account).await? == "forbidden" {
                return Err(FilesError::Forbidden("the tenant does not allow vaults".into()));
            }
            Some(id)
        }
        (None, around) => around,
    };
    match (inside, encrypted_name) {
        // A vault on a space: its name is in the space.
        (Some(_), false) if vault.is_some() => Ok(inside),
        (Some(_), false) => Err(FilesError::Invalid("a name in a vault is encrypted (kernoid:encryptedName)".into())),
        (None, true) => Err(FilesError::Invalid("only a name in a vault is encrypted".into())),
        (None, false) if vault_rule(&mut *connection, account).await? == "required" => {
            Err(FilesError::Forbidden("the tenant requires files in vaults".into()))
        }
        _ => Ok(inside),
    }
}

/// The nodes of `account` among `ids`.
pub(crate) async fn load(connection: &mut PgConnection, account: Uuid, ids: &[Uuid]) -> Result<Vec<NodeInfo>> {
    let rows = sqlx::query!(
        "SELECT id, parent_id, node_type, name, role, content_id, size, media_type, executable,
                created, modified, accessed, changed, is_subscribed, vault_id, vault_key, encrypted_name, space_id,
                trashed_from
         FROM file_nodes WHERE account_id = $1 AND id = ANY($2) ORDER BY id",
        account,
        ids,
    )
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().map(|row| node_info!(row)).collect())
}

pub(crate) async fn load_one(connection: &mut PgConnection, account: Uuid, id: Uuid) -> Result<NodeInfo> {
    load(connection, account, &[id]).await?.pop().ok_or(FilesError::NotFound("the node"))
}

/// The ancestors of a node, its parent first.
pub(crate) async fn ancestors(connection: &mut PgConnection, id: Uuid) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar!(
        r#"WITH RECURSIVE up AS (
               SELECT parent_id AS id, 1 AS depth FROM file_nodes WHERE id = $1 AND parent_id IS NOT NULL
               UNION ALL
               SELECT n.parent_id, up.depth + 1 FROM file_nodes n JOIN up ON n.id = up.id
               WHERE n.parent_id IS NOT NULL AND up.depth < $2)
           SELECT id AS "id!" FROM up ORDER BY depth"#,
        id,
        MAX_DEPTH as i32,
    )
    .fetch_all(connection)
    .await?)
}

/// The directories a node's rights come from, the nearest first: its ancestors – but a node in a trash takes the
/// place it came from (`trashed_from`) and what lies above that, instead of the trash.
async fn rights_ancestors(connection: &mut PgConnection, id: Uuid) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar!(
        r#"WITH RECURSIVE up AS (
               SELECT CASE WHEN p.role = 'trash' THEN n.trashed_from ELSE n.parent_id END AS id, 1 AS depth
               FROM file_nodes n JOIN file_nodes p ON p.id = n.parent_id WHERE n.id = $1
               UNION ALL
               SELECT CASE WHEN p.role = 'trash' THEN n.trashed_from ELSE n.parent_id END, up.depth + 1
               FROM file_nodes n JOIN up ON n.id = up.id JOIN file_nodes p ON p.id = n.parent_id
               WHERE up.depth < $2)
           SELECT id AS "id!" FROM up WHERE id IS NOT NULL ORDER BY depth"#,
        id,
        MAX_DEPTH as i32,
    )
    .fetch_all(connection)
    .await?)
}

/// What `access` may do with a node of its store.
pub(crate) async fn rights_of(connection: &mut PgConnection, access: &FileAccess, id: Uuid) -> Result<Rights> {
    if access.owned {
        return Ok(Rights::ALL);
    }
    Ok(access.rights(id, &rights_ancestors(connection, id).await?))
}

/// Whether something is granted on only one of two lists of directories, which rights come from.
async fn shared_otherwise(
    connection: &mut PgConnection,
    account: Uuid,
    before: &[Uuid],
    after: &[Uuid],
) -> Result<bool> {
    let left = before.iter().filter(|id| !after.contains(id));
    let entered = after.iter().filter(|id| !before.contains(id));
    let differing: Vec<Uuid> = left.chain(entered).copied().collect();
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM file_access WHERE owner_id = $1 AND node_id = ANY($2)) AS "shared!""#,
        account,
        &differing,
    )
    .fetch_one(connection)
    .await?)
}

/// A node and all that lies below it.
async fn subtree(connection: &mut PgConnection, id: Uuid) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar!(
        r#"WITH RECURSIVE tree AS (
               SELECT id FROM file_nodes WHERE id = $1
               UNION ALL
               SELECT n.id FROM file_nodes n JOIN tree ON n.parent_id = tree.id)
           SELECT id AS "id!" FROM tree"#,
        id,
    )
    .fetch_all(connection)
    .await?)
}

/// The trash of a store.
async fn trash_of(connection: &mut PgConnection, account: Uuid) -> Result<Uuid> {
    sqlx::query_scalar!("SELECT id FROM file_nodes WHERE account_id = $1 AND role = 'trash'", account)
        .fetch_optional(connection)
        .await?
        .ok_or(FilesError::NotFound("the trash"))
}

/// The trash of a store, if `parent` is it.
async fn is_trash(connection: &mut PgConnection, account: Uuid, parent: Option<Uuid>) -> Result<bool> {
    let Some(parent) = parent else { return Ok(false) };
    Ok(sqlx::query_scalar!(
        r#"SELECT role = 'trash' AS "trash!" FROM file_nodes WHERE id = $1 AND account_id = $2 AND role IS NOT NULL"#,
        parent,
        account,
    )
    .fetch_optional(connection)
    .await?
    .unwrap_or(false))
}

/// Loads a node `access` may act on, needing `wanted`: a node without any right is unknown (it does not show), one
/// without the right wanted is refused.
pub(crate) async fn acting_on(
    connection: &mut PgConnection,
    access: &FileAccess,
    id: Uuid,
    wanted: Rights,
) -> Result<NodeInfo> {
    let node = load_one(connection, access.owner, id).await?;
    let rights = rights_of(connection, access, id).await?;
    if rights.is_empty() && !access.nodes.contains_key(&id) {
        return Err(FilesError::NotFound("the node"));
    }
    if !rights.contains(wanted) {
        return Err(FilesError::Forbidden("not allowed".into()));
    }
    Ok(node)
}

/// How many levels lie below a node: 0 for a file or an empty directory.
async fn height(connection: &mut PgConnection, id: Uuid) -> Result<usize> {
    let height = sqlx::query_scalar!(
        r#"WITH RECURSIVE down AS (
               SELECT id, 0 AS height FROM file_nodes WHERE id = $1
               UNION ALL
               SELECT n.id, down.height + 1 FROM file_nodes n JOIN down ON n.parent_id = down.id
               WHERE down.height < $2)
           SELECT max(height) AS "height!" FROM down"#,
        id,
        MAX_DEPTH as i32,
    )
    .fetch_one(connection)
    .await?;
    Ok(height as usize)
}

/// The sibling under `parent` called `name` (or so in another case), other than `own`.
pub(crate) async fn sibling(
    connection: &mut PgConnection,
    account: Uuid,
    parent: Option<Uuid>,
    name: &str,
    own: Option<Uuid>,
    case_insensitive: bool,
) -> Result<Option<Uuid>> {
    Ok(sqlx::query_scalar!(
        "SELECT id FROM file_nodes
         WHERE account_id = $1 AND parent_id IS NOT DISTINCT FROM $2
           AND (name = $3 OR ($5 AND lower(name) = lower($3)))
           AND id IS DISTINCT FROM $4
         ORDER BY name = $3 DESC LIMIT 1",
        account,
        parent,
        name,
        own,
        case_insensitive,
    )
    .fetch_optional(connection)
    .await?)
}

/// Checks that `access` may put a subtree `height` levels high into `parent` (a directory of the store) or at the
/// top.
pub(crate) async fn check_parent(
    connection: &mut PgConnection,
    access: &FileAccess,
    parent: Option<Uuid>,
    height: usize,
) -> Result<()> {
    let Some(parent) = parent else {
        if !access.may_create_top_level() {
            return Err(FilesError::Forbidden("nothing may be put at the top of this store".into()));
        }
        return if height < MAX_DEPTH { Ok(()) } else { Err(too_deep()) };
    };
    let node = load(connection, access.owner, &[parent]).await?.pop().ok_or(FilesError::NotFound("the parent"))?;
    if node.node_type != NodeType::Directory {
        return Err(FilesError::Invalid("the parent is not a directory".into()));
    }
    let above = ancestors(connection, parent).await?;
    if !access.rights(parent, &rights_ancestors(connection, parent).await?).contains(Rights::ADD) {
        return Err(FilesError::Forbidden("nothing may be added to this directory".into()));
    }
    if above.len() + 1 + height >= MAX_DEPTH {
        return Err(too_deep());
    }
    Ok(())
}

fn too_deep() -> FilesError {
    FilesError::Invalid(format!("the tree is at most {MAX_DEPTH} levels deep"))
}

/// Creates the default directories of a new store (KPR 0005, 4): the trash, a drive's too.
pub(crate) async fn create_defaults(tx: &mut PgConnection, locked: &mut Locked) -> Result<()> {
    let modseq = locked.next_modseq(tx).await?;
    let id = Uuid::now_v7();
    sqlx::query!(
        "INSERT INTO file_nodes (id, account_id, node_type, name, role, created, modified, accessed)
         VALUES ($1, $2, 'directory', 'Trash', 'trash', now(), now(), now())",
        id,
        locked.account,
    )
    .execute(&mut *tx)
    .await?;
    record(tx, locked.account, modseq, id, Change::Created).await
}

/// A node and everything below it; no more than one over what goes at once.
async fn tree(connection: &mut PgConnection, account: Uuid, id: Uuid) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar!(
        r#"WITH RECURSIVE tree AS (
               SELECT id FROM file_nodes WHERE id = $1 AND account_id = $2
               UNION ALL
               SELECT n.id FROM file_nodes n JOIN tree ON n.parent_id = tree.id)
           SELECT id AS "id!" FROM tree LIMIT $3"#,
        id,
        account,
        (MAX_DESTROY + 1) as i64,
    )
    .fetch_all(connection)
    .await?)
}

/// Whether a hold keeps something of these nodes, which hang together below `top`: all files of the account, one of them,
/// a directory above them, or the space of a vault among them. Directories with nothing in them are not kept for their
/// kind.
async fn kept(tx: &mut PgConnection, held: &Held, top: Uuid, ids: &[Uuid]) -> Result<bool> {
    if held.is_empty() {
        return Ok(false);
    }
    if held.one_of(ids) || held.one_of(&ancestors(tx, top).await?) {
        return Ok(true);
    }
    let found = sqlx::query!(
        r#"SELECT bool_or(node_type <> 'directory' OR vault_id IS NOT NULL) AS "contents!",
                  array_agg(space_id) FILTER (WHERE space_id IS NOT NULL) AS spaces
           FROM file_nodes WHERE id = ANY($1)"#,
        ids,
    )
    .fetch_one(tx)
    .await?;
    let spaces = found.spaces.unwrap_or_default();
    Ok(found.contents && held.all_of(KIND) || spaces.iter().any(|space| held.space(space)))
}

/// Whether a hold keeps something of a node or of what lies below it, however much that is.
pub(crate) async fn kept_below(tx: &mut PgConnection, locked: &Locked, id: Uuid) -> Result<bool> {
    let held = locked.held(tx).await?;
    if held.is_empty() {
        return Ok(false);
    }
    let below = subtree(tx, id).await?;
    kept(tx, &held, id, &below).await
}

/// Whether something of a vault is among these nodes.
async fn holds_vault(connection: &mut PgConnection, ids: &[Uuid]) -> Result<bool> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM file_nodes WHERE id = ANY($1) AND vault_id IS NOT NULL) AS "holds!""#,
        ids,
    )
    .fetch_one(connection)
    .await?)
}

/// Destroys a node – with all it holds, if `remove_children` – in the change in progress; returns the ids gone.
pub(crate) async fn destroy_in(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    access: &FileAccess,
    modseq: i64,
    id: Uuid,
    remove_children: bool,
) -> Result<Vec<Uuid>> {
    let node = acting_on(tx, access, id, Rights::DELETE).await?;
    if node.role.is_some() {
        return Err(FilesError::Forbidden("a directory with a role stays".into()));
    }
    let ids = tree(tx, locked.account, id).await?;
    if ids.len() > 1 && !remove_children {
        return Err(FilesError::HasChildren);
    }
    if ids.len() > MAX_DESTROY {
        return Err(FilesError::TooMany(MAX_DESTROY));
    }
    // Only who can see all of it removes a subtree (draft, section 5).
    if ids.len() > 1 && !rights_of(tx, access, id).await?.contains(Rights::READ) {
        return Err(FilesError::Forbidden("it holds what you cannot see".into()));
    }
    locked.guard_node(tx, access, id, true).await?;
    locked.guard_members(tx, access, node.parent).await?;
    if locked.guard.is_some() && holds_vault(tx, &ids).await? {
        return Err(FilesError::HoldsVault);
    }
    let held = locked.held(tx).await?;
    if kept(tx, &held, id, &ids).await? {
        return Err(FilesError::Held);
    }
    remove_nodes(tx, locked, modseq, &ids).await?;
    Ok(ids)
}

/// Removes nodes – all that lies below them among them – with their contents, whoever they belong to.
pub(crate) async fn remove_nodes(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    modseq: i64,
    ids: &[Uuid],
) -> Result<()> {
    sqlx::query!("DELETE FROM file_locks WHERE node_id = ANY($1)", ids).execute(&mut **tx).await?;
    let gone = sqlx::query_as!(
        Released,
        "DELETE FROM file_contents WHERE node_id = ANY($1) RETURNING prefix, parts, size",
        ids
    )
    .fetch_all(&mut **tx)
    .await?;
    // One statement: the references among the nodes are checked at its end, when all of them are gone.
    let spaces =
        sqlx::query_scalar!(r#"DELETE FROM file_nodes WHERE id = ANY($1) RETURNING space_id AS "space?""#, ids)
            .fetch_all(&mut **tx)
            .await?;
    // The spaces of vaults destroyed: the worker removes them from the relay (KPR 0006, 10).
    for space in spaces.into_iter().flatten() {
        sqlx::query!("INSERT INTO relay_space_removals (space) VALUES ($1) ON CONFLICT DO NOTHING", space)
            .execute(&mut **tx)
            .await?;
    }
    content::released(tx, locked, gone).await?;
    record_all(tx, locked.account, modseq, ids, Change::Destroyed).await
}

/// Records where a node that leaves `parent` lay, for a hold that covers it there (KPR 0020, 5.3); the directories it lay
/// in, all the way up, if anything is held.
async fn leaves(tx: &mut PgConnection, held: &Held, tenant: Uuid, id: Uuid, parent: Uuid) -> Result<Vec<Uuid>> {
    if held.objects().is_empty() {
        return Ok(Vec::new());
    }
    let mut above = vec![parent];
    above.extend(ancestors(tx, parent).await?);
    held.left(tx, tenant, id, &above).await?;
    Ok(above)
}

/// Records all below a node that was moved as changed, if it is shared with others now than where its rights came from
/// `before`: for them it came or went, node by node.
async fn shared_anew(tx: &mut PgConnection, account: Uuid, modseq: i64, id: Uuid, before: &[Uuid]) -> Result<()> {
    let now = rights_ancestors(tx, id).await?;
    if shared_otherwise(tx, account, before, &now).await? {
        let below = subtree(tx, id).await?;
        record_all(tx, account, modseq, &below, Change::Updated).await?;
    }
    Ok(())
}

/// The name a node gets in the trash. Whoever cannot see all of the trash learns nothing from it: it has the time whether
/// or not there is another of that name.
fn name_in_trash(access: &FileAccess, name: String) -> String {
    if access.owned || access.store.contains(Rights::READ) {
        name
    } else {
        numbered(&name, Timestamp::now().strftime("%Y-%m-%d %H.%M.%S%.3f"))
    }
}

/// The name the node `id` gets in the trash when it is put there as part of another change.
async fn free_in_trash(
    tx: &mut PgConnection,
    access: &FileAccess,
    trash: Uuid,
    id: Uuid,
    name: String,
) -> Result<String> {
    let wanted = name_in_trash(access, name);
    let mut name = wanted.clone();
    let mut number = 2;
    while sibling(tx, access.owner, Some(trash), &name, Some(id), false).await?.is_some() {
        if number == 10_000 {
            return Err(FilesError::AlreadyExists(id));
        }
        name = numbered(&wanted, number);
        number += 1;
    }
    Ok(name)
}

/// Destroys a file another takes the name of ([`OnExists::Replace`]), and puts what it held – its content and the
/// versions – into the trash as a new file (KPR 0005, 8): the id is gone, as the draft wants it, nothing else.
async fn replaced(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    access: &FileAccess,
    modseq: i64,
    file: NodeInfo,
    trash: Uuid,
) -> Result<Vec<Uuid>> {
    let id = Uuid::now_v7();
    let name = free_in_trash(tx, access, trash, file.id, file.name).await?;
    // First, so that they do not go with it; the references are checked at the commit.
    sqlx::query!("UPDATE file_contents SET node_id = $2 WHERE node_id = $1", file.id, id).execute(&mut **tx).await?;
    let destroyed = destroy_in(tx, locked, access, modseq, file.id, false).await?;
    sqlx::query!(
        "INSERT INTO file_nodes (id, account_id, parent_id, trashed_from, node_type, name, content_id, size, media_type,
                                 executable, created, modified, accessed, is_subscribed)
         VALUES ($1, $2, $3, $4, 'file', $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        id,
        locked.account,
        trash,
        file.parent,
        name,
        file.content,
        file.size.map(|size| size as i64),
        file.media_type,
        file.executable,
        file.created.to_sqlx(),
        file.modified.to_sqlx(),
        file.accessed.to_sqlx(),
        file.is_subscribed,
    )
    .execute(&mut **tx)
    .await?;
    record(tx, locked.account, modseq, id, Change::Created).await?;
    Ok(destroyed)
}

/// Moves a node into the store's trash as part of another change, which needs `wanted` on it: what was replaced, or what
/// a file moved onto another leaves (KPR 0005, 9).
async fn put_away(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    access: &FileAccess,
    modseq: i64,
    id: Uuid,
    trash: Uuid,
    wanted: Rights,
) -> Result<()> {
    let node = acting_on(tx, access, id, wanted).await?;
    if node.role.is_some() {
        return Err(FilesError::Forbidden("a directory with a role stays".into()));
    }
    locked.guard_node(tx, access, id, true).await?;
    locked.guard_members(tx, access, node.parent).await?;
    let below = subtree(tx, id).await?;
    if holds_vault(tx, &below).await? {
        return Err(FilesError::HoldsVault);
    }
    let above = rights_ancestors(tx, id).await?;
    let name = free_in_trash(tx, access, trash, id, node.name).await?;
    sqlx::query!(
        "UPDATE file_nodes SET parent_id = $3, trashed_from = parent_id, name = $4, changed = now()
         WHERE id = $1 AND account_id = $2",
        id,
        locked.account,
        trash,
        name,
    )
    .execute(&mut **tx)
    .await?;
    if let Some(parent) = node.parent {
        let held = locked.held(tx).await?;
        leaves(tx, &held, locked.tenant, id, parent).await?;
    }
    shared_anew(tx, locked.account, modseq, id, &above).await?;
    record(tx, locked.account, modseq, id, Change::Updated).await
}

/// The file that another one put under `parent` as `name` is saved into (KPR 0005, 9), if there is one: with
/// [`OnExists::Keep`], and not in the trash. It is as writing to it: it needs `mayWrite` on it and nothing on the directory.
pub(crate) async fn saved_into(
    tx: &mut PgConnection,
    access: &FileAccess,
    parent: Option<Uuid>,
    name: &str,
    own: Option<Uuid>,
    options: &SetOptions,
) -> Result<Option<NodeInfo>> {
    if options.on_exists != OnExists::Keep {
        return Ok(None);
    }
    let Some(existing) = sibling(tx, access.owner, parent, name, own, options.case_insensitive).await? else {
        return Ok(None);
    };
    let target = load_one(tx, access.owner, existing).await?;
    let trash = trash_of(tx, access.owner).await?;
    if target.node_type != NodeType::File || ancestors(tx, existing).await?.contains(&trash) {
        return Ok(None);
    }
    let rights = rights_of(tx, access, existing).await?;
    if rights.is_empty() {
        return Err(FilesError::Forbidden("the name is taken".into()));
    }
    if !rights.contains(Rights::WRITE) {
        return Err(FilesError::Forbidden("not allowed".into()));
    }
    Ok(Some(target))
}

/// Saves the content of `source` into `target`, whose own becomes a version: a copy of it – or, with `take`, the content
/// itself, and `source`, in the same store, is gone. The time and the type go along, but a type that says nothing leaves the
/// one the file has.
pub(crate) async fn save_into(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    modseq: i64,
    source: &NodeInfo,
    target: &NodeInfo,
    take: bool,
    versions_kept: u32,
) -> Result<()> {
    let content = source.content.ok_or(FilesError::NotFound("the content"))?;
    let kind = match source.media_type.as_deref() {
        Some(kind) if kind != DEFAULT_MEDIA_TYPE => Some(kind),
        _ => target.media_type.as_deref(),
    };
    let kind = kind.unwrap_or(DEFAULT_MEDIA_TYPE);
    let content = if take {
        content::hand_over(tx, content, target.id, kind).await?;
        // First: a content belongs to one file.
        remove_nodes(tx, locked, modseq, &[source.id]).await?;
        content
    } else {
        content::copy_to(tx, locked, content, target.id, kind).await?
    };
    sqlx::query!(
        "UPDATE file_nodes SET content_id = $3, size = $4, media_type = $5, modified = $6, changed = now()
         WHERE id = $1 AND account_id = $2",
        target.id,
        locked.account,
        content,
        source.size.unwrap_or_default() as i64,
        kind,
        source.modified.to_sqlx(),
    )
    .execute(&mut **tx)
    .await?;
    let held = locked.held(tx).await?;
    // All versions of a held file stay (KPR 0020, 5.3).
    if !kept(tx, &held, target.id, &[target.id]).await? {
        content::prune_versions(tx, locked, target.id, versions_kept).await?;
    }
    record(tx, locked.account, modseq, target.id, Change::Updated).await
}

/// Whether a file is more than its content: it has an earlier one that is not empty, links, is shared by itself, or a
/// hold keeps it. Programs that save by moving a new file over the old one make files that are not.
pub(crate) async fn more_than_content(tx: &mut PgConnection, locked: &Locked, id: Uuid) -> Result<bool> {
    let more = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM file_contents c JOIN file_nodes n ON n.id = c.node_id
                          JOIN file_contents now ON now.id = n.content_id
                          WHERE c.node_id = $1 AND c.size > 0 AND c.sha256 <> now.sha256)
                  OR EXISTS (SELECT 1 FROM file_links WHERE node_id = $1)
                  OR EXISTS (SELECT 1 FROM file_access WHERE owner_id = $2 AND node_id = $1) AS "more!""#,
        id,
        locked.account,
    )
    .fetch_one(&mut *tx)
    .await?;
    if more {
        return Ok(true);
    }
    let held = locked.held(tx).await?;
    kept(tx, &held, id, &[id]).await
}

/// Puts a file whose content was copied into another where nothing of it is lost: into the trash of its store, if it does
/// not lie there already.
pub(crate) async fn leave_behind(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    access: &FileAccess,
    modseq: i64,
    id: Uuid,
    wanted: Rights,
) -> Result<()> {
    let trash = trash_of(tx, locked.account).await?;
    if ancestors(tx, id).await?.contains(&trash) {
        return Ok(());
    }
    put_away(tx, locked, access, modseq, id, trash, wanted).await
}

/// The name a node gets under `parent` when another may hold it already, following `options`; nodes destroyed
/// for it are returned.
#[allow(clippy::too_many_arguments, reason = "one step of a change, with all it needs")]
pub(crate) async fn place(
    tx: &mut Transaction<'static, Postgres>,
    locked: &mut Locked,
    access: &FileAccess,
    modseq: i64,
    parent: Option<Uuid>,
    name: String,
    own: Option<Uuid>,
    options: &SetOptions,
) -> Result<(String, Vec<Uuid>)> {
    let Some(existing) = sibling(tx, locked.account, parent, &name, own, options.case_insensitive).await? else {
        return Ok((name, Vec::new()));
    };
    match options.on_exists {
        OnExists::Refuse => {
            // A sibling the user cannot see is not named (draft, 3.2.3).
            if rights_of(tx, access, existing).await?.is_empty() {
                return Err(FilesError::Forbidden("the name is taken".into()));
            }
            Err(FilesError::AlreadyExists(existing))
        }
        OnExists::Replace | OnExists::Keep => {
            if rights_of(tx, access, existing).await?.is_empty() {
                return Err(FilesError::Forbidden("the name is taken".into()));
            }
            if let Some(own) = own
                && ancestors(tx, own).await?.contains(&existing)
            {
                return Err(FilesError::Forbidden("a node does not replace what it lies in".into()));
            }
            let trash = trash_of(tx, locked.account).await?;
            if !ancestors(tx, existing).await?.contains(&trash) {
                if options.on_exists == OnExists::Keep {
                    put_away(tx, locked, access, modseq, existing, trash, Rights::DELETE).await?;
                    return Ok((name, Vec::new()));
                }
                let node = load_one(tx, locked.account, existing).await?;
                // What is in a vault is readable only there.
                if node.node_type == NodeType::File && node.vault.is_none() {
                    let destroyed = replaced(tx, locked, access, modseq, node, trash).await?;
                    return Ok((name, destroyed));
                }
            }
            let destroyed = destroy_in(tx, locked, access, modseq, existing, options.remove_children).await?;
            Ok((name, destroyed))
        }
        OnExists::Rename => {
            for number in 2..10_000 {
                let candidate = numbered(&name, number);
                if sibling(tx, locked.account, parent, &candidate, own, options.case_insensitive).await?.is_none() {
                    return Ok((candidate, Vec::new()));
                }
            }
            Err(FilesError::AlreadyExists(existing))
        }
    }
}

impl Files {
    /// All nodes of the account, whoever may see them.
    pub async fn nodes(&self, account: Uuid) -> Result<Vec<NodeInfo>> {
        let mut tx = self.pool.begin().await?;
        self.open(&mut tx, account).await?;
        let rows = sqlx::query!(
            "SELECT id, parent_id, node_type, name, role, content_id, size, media_type, executable,
                    created, modified, accessed, changed, is_subscribed, vault_id, vault_key, encrypted_name, space_id,
                    trashed_from
             FROM file_nodes WHERE account_id = $1 ORDER BY id",
            account,
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|row| node_info!(row)).collect())
    }

    /// The nodes of the account among `ids`, whoever may see them; unknown ids are left out.
    pub async fn get(&self, account: Uuid, ids: &[Uuid]) -> Result<Vec<NodeInfo>> {
        let mut tx = self.pool.begin().await?;
        self.open(&mut tx, account).await?;
        let nodes = load(&mut tx, account, ids).await?;
        tx.commit().await?;
        Ok(nodes)
    }

    /// The rights `access` has on a node.
    pub async fn rights(&self, access: &FileAccess, id: Uuid) -> Result<Rights> {
        let mut connection = self.pool.acquire().await?;
        rights_of(&mut connection, access, id).await
    }

    /// The contents of a file `access` may read: the current one first, then its versions, newest first.
    pub async fn versions(&self, access: &FileAccess, node: Uuid) -> Result<Vec<ContentInfo>> {
        let mut connection = self.pool.acquire().await?;
        let node = acting_on(&mut connection, access, node, Rights::READ).await?;
        if node.node_type != NodeType::File {
            return Err(FilesError::Invalid("not a file".into()));
        }
        content::contents(&mut connection, node.id).await
    }

    /// A content of the store – current or a version – that `access` may read, to read it.
    pub async fn readable(&self, access: &FileAccess, content: Uuid) -> Result<Readable> {
        let mut connection = self.pool.acquire().await?;
        let node = sqlx::query_scalar!(
            "SELECT node_id FROM file_contents WHERE id = $1 AND account_id = $2",
            content,
            access.owner,
        )
        .fetch_optional(&mut *connection)
        .await?
        .ok_or(FilesError::NotFound("the content"))?;
        acting_on(&mut connection, access, node, Rights::READ)
            .await
            .map_err(|_| FilesError::NotFound("the content"))?;
        let info = content::contents(&mut connection, node)
            .await?
            .into_iter()
            .find(|info| info.id == content)
            .ok_or(FilesError::NotFound("the content"))?;
        drop(connection);
        Ok(Readable { info, content: self.existing(content).await? })
    }

    /// Creates a node.
    pub async fn create(&self, access: &FileAccess, new: NewNode, options: &SetOptions) -> Result<Written> {
        check_name(&new.name)?;
        let media_type = match new.node_type {
            NodeType::File => {
                new.media_type.as_deref().map(check_media_type).transpose()?.unwrap_or(DEFAULT_MEDIA_TYPE.into())
            }
            NodeType::Directory if new.content.is_some() || new.media_type.is_some() || new.executable => {
                return Err(FilesError::Invalid("a directory has no content".into()));
            }
            NodeType::Directory => String::new(),
        };
        if new.node_type == NodeType::File && new.content.is_none() {
            return Err(FilesError::Invalid("a file needs its content".into()));
        }
        if new.vault.is_some() && new.node_type != NodeType::Directory {
            return Err(FilesError::Invalid("a vault is a directory".into()));
        }
        let account = access.owner;
        let mut tx = self.pool.begin().await?;
        let mut locked = self.lock_store(&mut tx, account).await?;
        check_parent(&mut tx, access, new.parent, 0).await?;
        locked.guard_members(&mut tx, access, new.parent).await?;
        let modseq = locked.next_modseq(&mut tx).await?;
        let (name, destroyed) =
            place(&mut tx, &mut locked, access, modseq, new.parent, new.name, None, options).await?;
        let id = Uuid::now_v7();
        let vault =
            placed_in_vault(&mut tx, account, id, new.parent, new.vault.as_ref(), new.encrypted_name.is_some()).await?;
        if let Some(NewVault { space, .. }) = &new.vault {
            // A space of kernoid's own at this relay, founded by whoever makes the vault, and not a vault yet.
            let founded = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM relay_spaces WHERE space = $1 AND account_id = $2 AND domain = 'kernoid')
                   AS "founded!""#,
                space,
                access.user,
            )
            .fetch_one(&mut *tx)
            .await?;
            if !founded {
                return Err(FilesError::Invalid("no space of yours on this relay".into()));
            }
        }
        let now = Timestamp::now();
        let modified = new.modified.unwrap_or(now);
        let content = match &new.content {
            Some(content) => Some((
                content::attach(&mut tx, &mut locked, self.limits.max_file_size, id, content, &media_type, modified)
                    .await?,
                content.stored.size as i64,
            )),
            None => None,
        };
        let file = new.node_type == NodeType::File;
        sqlx::query!(
            "INSERT INTO file_nodes (id, account_id, parent_id, node_type, name, content_id, size, media_type,
                                     executable, created, modified, accessed, is_subscribed, vault_id,
                                     encrypted_name, space_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
            id,
            account,
            new.parent,
            new.node_type.as_str(),
            name,
            content.map(|(content, _)| content),
            content.map(|(_, size)| size),
            file.then_some(media_type),
            file.then_some(new.executable),
            new.created.unwrap_or(now).to_sqlx(),
            modified.to_sqlx(),
            new.accessed.unwrap_or(now).to_sqlx(),
            new.is_subscribed,
            vault,
            new.encrypted_name,
            new.vault.as_ref().map(|vault| vault.space.as_str()),
        )
        .execute(&mut *tx)
        .await?;
        if let Some(created) = &new.vault {
            sqlx::query!(
                "INSERT INTO file_vault_keys (vault_id, account_id, sealed) VALUES ($1, $2, $3)",
                id,
                access.user,
                created.sealed,
            )
            .execute(&mut *tx)
            .await?;
        }
        record(&mut tx, account, modseq, id, Change::Created).await?;
        let node = load_one(&mut tx, account, id).await?;
        tx.commit().await?;
        Ok(Written { node, destroyed })
    }

    /// Changes a node: moves or renames it, gives a file new content (the old one becomes a version), sets its
    /// properties.
    pub async fn update(
        &self,
        access: &FileAccess,
        id: Uuid,
        update: NodeUpdate,
        options: &SetOptions,
    ) -> Result<Written> {
        if let Some(name) = &update.name {
            check_name(name)?;
        }
        let media_type = update.media_type.as_deref().map(check_media_type).transpose()?;
        let account = access.owner;
        let mut tx = self.pool.begin().await?;
        let mut locked = self.lock_store(&mut tx, account).await?;
        let node = acting_on(&mut tx, access, id, Rights::NONE).await?;
        let rights = rights_of(&mut tx, access, id).await?;
        let parent = if update.trash {
            if update.parent.is_some() {
                return Err(FilesError::Invalid("a node goes into the trash or to a parent".into()));
            }
            let trash = trash_of(&mut tx, account).await?;
            if ancestors(&mut tx, id).await?.contains(&trash) {
                if !rights.contains(Rights::DELETE) {
                    return Err(FilesError::Forbidden("not allowed".into()));
                }
                return Ok(Written { node, destroyed: Vec::new() });
            }
            Some(trash)
        } else {
            update.parent.unwrap_or(node.parent)
        };
        let name = update.name.unwrap_or_else(|| node.name.clone());
        let moved = parent != node.parent;
        // In a vault the encrypted name is the name.
        let renamed = moved || name != node.name || update.encrypted_name.is_some();
        let content_changes = update.content.is_some()
            || media_type.is_some()
            || update.executable.is_some()
            || update.modified.is_some()
            || update.accessed.is_some();
        if node.role.is_some() && renamed {
            return Err(FilesError::Forbidden("a directory with a role stays where it is".into()));
        }
        // Into the trash goes what one may delete, whatever one may do with the trash itself; out of it, as any move.
        let to_trash = moved && is_trash(&mut tx, account, parent).await?;
        let from_trash = moved && is_trash(&mut tx, account, node.parent).await?;
        let may_move = if to_trash { rights.contains(Rights::DELETE) } else { rights.contains(Rights::RENAME) };
        if renamed && !may_move || content_changes && !rights.contains(Rights::WRITE) {
            return Err(FilesError::Forbidden("not allowed".into()));
        }
        if renamed
            && !content_changes
            && !update.trash
            && node.node_type == NodeType::File
            && let Some(target) = saved_into(&mut tx, access, parent, &name, Some(id), options).await?
        {
            let destroyed = self.move_into(&mut tx, &mut locked, access, &node, &target).await?;
            let node = load_one(&mut tx, account, target.id).await?;
            tx.commit().await?;
            return Ok(Written { node, destroyed });
        }
        locked.guard_node(&mut tx, access, id, renamed).await?;
        if renamed {
            locked.guard_members(&mut tx, access, node.parent).await?;
        }
        // A lock on the trash is not told to who puts something there: it may be hidden from them.
        if moved && !to_trash {
            locked.guard_members(&mut tx, access, parent).await?;
        }
        if to_trash && locked.guard.is_some() {
            let ids = subtree(&mut tx, id).await?;
            if holds_vault(&mut tx, &ids).await? {
                return Err(FilesError::HoldsVault);
            }
        }
        if node.node_type == NodeType::Directory
            && (update.content.is_some() || media_type.is_some() || update.executable.is_some())
        {
            return Err(FilesError::Invalid("a directory has no content".into()));
        }
        if moved {
            if let Some(parent) = parent
                && (parent == id || ancestors(&mut tx, parent).await?.contains(&id))
            {
                return Err(FilesError::Invalid("a node cannot move below itself".into()));
            }
            let height = height(&mut tx, id).await?;
            if !to_trash {
                check_parent(&mut tx, access, parent, height).await?;
            }
            // What lies in a vault stays in it – or goes to the Trash, and back –, and a vault's root stays outside any
            // other (KPR 0006, 6).
            let around = vault_of(&mut tx, account, parent).await?;
            let fits = to_trash
                || match node.vault {
                    Some(vault) if vault == id => around.is_none(),
                    Some(vault) => around == Some(vault),
                    None => around.is_none(),
                };
            if !fits {
                return Err(FilesError::Invalid("nothing moves into, out of or between vaults".into()));
            }
        }
        if update.encrypted_name.is_some() && node.vault.is_none() {
            return Err(FilesError::Invalid("only a name in a vault is encrypted".into()));
        }
        let above = if moved { rights_ancestors(&mut tx, id).await? } else { Vec::new() };
        let modseq = locked.next_modseq(&mut tx).await?;
        let (name, destroyed) = if to_trash {
            let sees_all = access.owned || access.store.contains(Rights::READ);
            let name = if node.encrypted_name.is_some() { name } else { name_in_trash(access, name) };
            let options = if sees_all && !update.trash {
                *options
            } else {
                SetOptions { on_exists: OnExists::Rename, ..SetOptions::default() }
            };
            place(&mut tx, &mut locked, access, modseq, parent, name, Some(id), &options).await?
        } else if renamed {
            place(&mut tx, &mut locked, access, modseq, parent, name, Some(id), options).await?
        } else {
            (name, Vec::new())
        };
        let modified = update.modified.or(update.content.as_ref().map(|_| Timestamp::now()));
        let new_content = match &update.content {
            Some(content) => {
                let kind = media_type.clone().or(node.media_type.clone()).unwrap_or(DEFAULT_MEDIA_TYPE.into());
                let at = modified.unwrap_or(node.modified);
                let max = self.limits.max_file_size;
                Some((content::attach(&mut tx, &mut locked, max, id, content, &kind, at).await?, content.stored.size))
            }
            None => None,
        };
        // Only the owner's own display setting is stored (draft: per user); others' are not kept (OPEN).
        let is_subscribed = update.is_subscribed.filter(|_| access.owned);
        sqlx::query!(
            "UPDATE file_nodes SET parent_id = $3, name = $4, content_id = coalesce($5, content_id),
                    size = coalesce($6, size), media_type = coalesce($7, media_type),
                    executable = coalesce($8, executable), modified = coalesce($9, modified),
                    accessed = coalesce($10, accessed), is_subscribed = coalesce($11, is_subscribed),
                    encrypted_name = coalesce($12, encrypted_name), changed = now()
             WHERE id = $1 AND account_id = $2",
            id,
            account,
            parent,
            name,
            new_content.map(|(content, _)| content),
            new_content.map(|(_, size)| size as i64),
            media_type,
            update.executable,
            modified.map(|t| t.to_sqlx()),
            update.accessed.map(|t| t.to_sqlx()),
            is_subscribed,
            update.encrypted_name,
        )
        .execute(&mut *tx)
        .await?;
        if new_content.is_some() || moved {
            let held = locked.held(&mut tx).await?;
            let above = match node.parent {
                Some(parent) if moved => leaves(&mut tx, &held, locked.tenant, id, parent).await?,
                _ => Vec::new(),
            };
            // All versions of a held file stay (KPR 0020, 5.3).
            if new_content.is_some() && !held.one_of(&above) && !kept(&mut tx, &held, id, &[id]).await? {
                content::prune_versions(&mut tx, &mut locked, id, self.limits.versions_kept).await?;
            }
        }
        // In the trash, a node remembers where it lay – its rights come from there; out of it, it forgets.
        if to_trash || from_trash {
            let origin = if to_trash { node.parent } else { None };
            sqlx::query!(
                "UPDATE file_nodes SET trashed_from = $3 WHERE id = $1 AND account_id = $2",
                id,
                account,
                origin
            )
            .execute(&mut *tx)
            .await?;
        }
        if moved {
            shared_anew(&mut tx, account, modseq, id, &above).await?;
        }
        record(&mut tx, account, modseq, id, Change::Updated).await?;
        let node = load_one(&mut tx, account, id).await?;
        tx.commit().await?;
        Ok(Written { node, destroyed })
    }

    /// Moves a file onto another of its store: that one keeps its id, links and versions and gets the content; the file
    /// moved is gone – or, if it was more than its content, in the trash with all it had. Returns the ids gone.
    async fn move_into(
        &self,
        tx: &mut Transaction<'static, Postgres>,
        locked: &mut Locked,
        access: &FileAccess,
        node: &NodeInfo,
        target: &NodeInfo,
    ) -> Result<Vec<Uuid>> {
        locked.guard_node(tx, access, node.id, true).await?;
        locked.guard_members(tx, access, node.parent).await?;
        locked.guard_node(tx, access, target.id, false).await?;
        if node.vault != target.vault {
            return Err(FilesError::Invalid("nothing moves into, out of or between vaults".into()));
        }
        content::clean(tx, node.id).await?;
        let mut prefixes = content::prefixes_below(tx, node.id).await?;
        prefixes.extend(content::prefixes_below(tx, target.id).await?);
        content::lock_prefixes(tx, &prefixes.iter().map(String::as_str).collect::<Vec<_>>()).await?;
        let more = more_than_content(tx, locked, node.id).await?;
        let modseq = locked.next_modseq(tx).await?;
        save_into(tx, locked, modseq, node, target, !more, self.limits.versions_kept).await?;
        if more {
            // It is moved, not deleted: that needs no more than any move of it.
            leave_behind(tx, locked, access, modseq, node.id, Rights::RENAME).await?;
            return Ok(Vec::new());
        }
        Ok(vec![node.id])
    }

    /// Moves a node into its store's trash (KPR 0005, 4), which takes the right to delete it.
    pub async fn trash(&self, access: &FileAccess, id: Uuid) -> Result<NodeInfo> {
        let update = NodeUpdate { trash: true, ..NodeUpdate::default() };
        Ok(self.update(access, id, update, &SetOptions::default()).await?.node)
    }

    /// Moves a node into its store's trash, and destroys what lies there already, with all it holds – what WebDAV's
    /// `DELETE` does (KPR 0005, 9). Where the node lies is read under the store's lock: one that has just been taken out of
    /// the trash is not destroyed.
    pub async fn discard(&self, access: &FileAccess, id: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let mut locked = self.lock_store(&mut tx, access.owner).await?;
        let trash = trash_of(&mut tx, access.owner).await?;
        if ancestors(&mut tx, id).await?.contains(&trash) {
            let modseq = locked.next_modseq(&mut tx).await?;
            destroy_in(&mut tx, &mut locked, access, modseq, id, true).await?;
            tx.commit().await?;
        } else {
            tx.rollback().await?;
            self.trash(access, id).await?;
        }
        Ok(())
    }

    /// Gives a file new content and media type, and sets its modification time to now (the draft's direct write).
    pub async fn write(
        &self,
        access: &FileAccess,
        id: Uuid,
        content: Content,
        media_type: Option<&str>,
    ) -> Result<NodeInfo> {
        let node = self.get(access.owner, &[id]).await?.pop().ok_or(FilesError::NotFound("the node"))?;
        if node.node_type != NodeType::File {
            return Err(FilesError::Invalid("not a file".into()));
        }
        let update = NodeUpdate {
            content: Some(content),
            media_type: Some(media_type.unwrap_or(DEFAULT_MEDIA_TYPE).to_owned()),
            modified: Some(Timestamp::now()),
            ..NodeUpdate::default()
        };
        Ok(self.update(access, id, update, &SetOptions::default()).await?.node)
    }

    /// Makes an earlier version a file's content again; the content it had becomes a version.
    pub async fn restore(&self, access: &FileAccess, id: Uuid, version: Uuid) -> Result<NodeInfo> {
        let account = access.owner;
        let mut tx = self.pool.begin().await?;
        let mut locked = self.lock_store(&mut tx, account).await?;
        let node = acting_on(&mut tx, access, id, Rights::WRITE).await?;
        let found = content::contents(&mut tx, id).await?.into_iter().find(|content| content.id == version);
        let version = found.filter(|content| !content.current).ok_or(FilesError::NotFound("the version"))?;
        if node.node_type != NodeType::File {
            return Err(FilesError::Invalid("not a file".into()));
        }
        let modseq = locked.next_modseq(&mut tx).await?;
        // The content it had keeps the time it had; the restored one is the file's content as of now.
        sqlx::query!("UPDATE file_contents SET created_at = now() WHERE id = $1", version.id).execute(&mut *tx).await?;
        sqlx::query!(
            "UPDATE file_nodes SET content_id = $2, size = $3, media_type = $4, modified = now(), changed = now()
             WHERE id = $1",
            id,
            version.id,
            version.size as i64,
            version.media_type,
        )
        .execute(&mut *tx)
        .await?;
        record(&mut tx, account, modseq, id, Change::Updated).await?;
        let node = load_one(&mut tx, account, id).await?;
        tx.commit().await?;
        Ok(node)
    }

    /// Destroys a node – with all it holds, if `remove_children` –, unless a hold keeps something of it; returns the ids of
    /// the nodes gone.
    pub async fn destroy(&self, access: &FileAccess, id: Uuid, remove_children: bool) -> Result<Vec<Uuid>> {
        let mut tx = self.pool.begin().await?;
        let mut locked = self.lock_store(&mut tx, access.owner).await?;
        let modseq = locked.next_modseq(&mut tx).await?;
        let destroyed = destroy_in(&mut tx, &mut locked, access, modseq, id, remove_children).await?;
        tx.commit().await?;
        Ok(destroyed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_rules() {
        for good in ["report.pdf", "Ä ö ü", ".hidden", "a".repeat(255).as_str()] {
            assert!(check_name(good).is_ok(), "{good}");
        }
        for bad in ["", ".", "..", "a/b", "a:b", "tab\there", "a".repeat(256).as_str(), "q?"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn media_types_are_type_and_subtype() {
        assert_eq!(check_media_type("Application/PDF").unwrap(), "application/pdf");
        assert!(check_media_type("text/plain; charset=utf-8").is_err());
        assert!(check_media_type("text").is_err());
        assert!(check_media_type("/plain").is_err());
    }

    #[test]
    fn numbered_names_keep_the_extension() {
        assert_eq!(numbered("report.pdf", 2), "report (2).pdf");
        assert_eq!(numbered("Folder", 3), "Folder (3)");
        assert_eq!(numbered(".hidden", 2), ".hidden (2)");
        assert!(numbered(&"a".repeat(255), 2).len() <= MAX_NAME);
    }
}
