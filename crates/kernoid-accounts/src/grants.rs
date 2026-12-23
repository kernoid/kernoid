// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who may use what an account keeps: its mail (KPR 0002, 12), its files or a drive (KPR 0005, 11–12), its calendars
//! and address books (KPR 0004, 9). Whatever is shared, a grant says the same: whose, on what, to an account or a group
//! of the same tenant, with which rights. The content is data of the service's crate; a grant is an event of the owner
//! here, one grant for each grantee and place – a new one replaces the one before.

use kernoid_store::events::{InlineFuture, inline};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Address, Identity, IdentityError, Result,
    account::{Account, AccountEvent, project},
    role::{Admin, Permission, Principal},
};

/// The rights on mail of RFC 4314, in their canonical order.
pub const MAIL_RIGHTS: &str = "lrswipkxtea";
/// The rights on files of KPR 0005, 11.1: read, add children, rename, delete, write content, share.
pub const FILE_RIGHTS: &str = "randws";
/// The levels on calendars and address books of KPR 0004, 9, lowest first; each includes the ones before.
pub const LEVELS: [&str; 5] = ["freebusy", "read", "rsvp", "write", "admin"];

/// Rights as letters of `known`, checked and in canonical order; at least one.
pub fn normalize_rights(known: &str, rights: &str) -> Result<String> {
    if let Some(unknown) = rights.chars().find(|c| !known.contains(*c)) {
        let refused = format!("{unknown:?} is not a right; rights are letters of {known}");
        return Err(IdentityError::Refused(refused).at("rights"));
    }
    let normalized: String = known.chars().filter(|c| rights.contains(*c)).collect();
    if normalized.is_empty() {
        return Err(IdentityError::Refused("a grant needs at least one right".into()).at("rights"));
    }
    Ok(normalized)
}

/// What a grant is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The whole mail store, or one mailbox.
    Mail(Option<Uuid>),
    /// The whole file store, or one directory with what lies below it.
    Files(Option<Uuid>),
    Calendar(Uuid),
    AddressBook(Uuid),
}

/// What an account shares, for listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Mail,
    Files,
    Collections,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Mail => "mail",
            Self::Files => "files",
            Self::Collections => "collections",
        }
    }
}

/// A grant on what an account keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub owner: Uuid,
    pub place: Place,
    pub grantee: Principal,
    /// The grantee's primary or contact address or name, or `$` and a group's name.
    pub grantee_name: String,
    /// Letters of [`MAIL_RIGHTS`] or [`FILE_RIGHTS`]; for a calendar or address book, one of [`LEVELS`].
    pub rights: String,
    /// Mail: the grantee may also send as the owner.
    pub send_as: bool,
}

impl Grant {
    /// The mailbox, directory, calendar or address book; `None` for the whole store.
    pub fn object(&self) -> Option<Uuid> {
        match self.place {
            Place::Mail(id) | Place::Files(id) => id,
            Place::Calendar(id) | Place::AddressBook(id) => Some(id),
        }
    }
}

fn by(account: Uuid) -> String {
    format!("account:{account}")
}

impl Identity {
    /// Writes what `decide` says about the owner's grants.
    async fn grant_command(
        &self,
        owner: Uuid,
        creator: &str,
        decide: impl Fn(&Account) -> Result<Option<AccountEvent>>,
    ) -> Result<()> {
        self.grant_command_with(owner, creator, decide, |_| Box::pin(async { Ok(()) })).await
    }

    /// The same; `tell` has the store the grant is on record it, in the same transaction.
    async fn grant_command_with(
        &self,
        owner: Uuid,
        creator: &str,
        decide: impl Fn(&Account) -> Result<Option<AccountEvent>>,
        tell: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        let (instance, tenant) = self.account_owner(owner).await?;
        let decide = |state: &Account| {
            crate::account::existing(state)?;
            Ok(decide(state)?.into_iter().collect())
        };
        let store = inline(move |connection, events| {
            let tell = tell.clone();
            Box::pin(async move {
                project(connection, events).await?;
                tell(connection).await
            }) as InlineFuture<'_>
        });
        self.events.execute_with(instance, tenant, &owner.to_string(), creator, decide, store).await?;
        Ok(())
    }

    /// A grantee is someone else than the owner: an account or a group of its tenant.
    async fn check_grantee(&self, owner: Uuid, grantee: Principal) -> Result<()> {
        if grantee == Principal::Account(owner) {
            let refused = "an owner has every right on what is its own";
            return Err(IdentityError::Refused(refused.into()).at("grantee_id"));
        }
        let (_, tenant) = self.account_owner(owner).await?;
        let found = sqlx::query_scalar!(
            r#"SELECT CASE WHEN $2 THEN EXISTS (SELECT 1 FROM accounts WHERE id = $1 AND tenant_id = $3 AND removed_at IS NULL)
                      ELSE EXISTS (SELECT 1 FROM groups WHERE id = $1 AND tenant_id = $3) END AS "found!""#,
            grantee.id(),
            matches!(grantee, Principal::Account(_)),
            tenant,
        )
        .fetch_one(self.pool())
        .await?;
        match (found, grantee) {
            (true, _) => Ok(()),
            (false, Principal::Account(_)) => Err(IdentityError::NotFound("the account").at("grantee_id")),
            (false, Principal::Group(_)) => Err(IdentityError::NotFound("the group").at("grantee_id")),
        }
    }

    /// What an id of the tenant names, for sharing: a person's account or a group; `None` for anything else.
    pub async fn principal(&self, tenant: Uuid, id: Uuid) -> Result<Option<Principal>> {
        let row = sqlx::query!(
            r#"SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1 AND tenant_id = $2 AND kind = 'person') AS "account!",
                      EXISTS (SELECT 1 FROM groups WHERE id = $1 AND tenant_id = $2) AS "group!""#,
            id,
            tenant,
        )
        .fetch_one(self.pool())
        .await?;
        Ok(match (row.account, row.group) {
            (true, _) => Some(Principal::Account(id)),
            (_, true) => Some(Principal::Group(id)),
            _ => None,
        })
    }

    /// The grantee an identifier names in `tenant`: an address of an account, or `$` and a group's name (IMAP ACL).
    pub async fn mail_grantee(&self, tenant: Uuid, identifier: &str) -> Result<Principal> {
        if let Some(name) = identifier.strip_prefix('$') {
            return sqlx::query_scalar!("SELECT id FROM groups WHERE tenant_id = $1 AND name = $2", tenant, name)
                .fetch_optional(self.pool())
                .await?
                .map(Principal::Group)
                .ok_or(IdentityError::NotFound("the group"));
        }
        let address = Address::parse(identifier).map_err(|_| IdentityError::NotFound("the account"))?;
        match self.account_by_address(&address).await? {
            Some(account) if account.tenant == tenant => Ok(Principal::Account(account.id)),
            _ => Err(IdentityError::NotFound("the account")),
        }
    }

    /// The grants on one kind of what an account keeps, or on one object of it: those on the whole store first.
    async fn grants(&self, owner: Uuid, kind: Kind, object: Option<Uuid>) -> Result<Vec<Grant>> {
        let rows = sqlx::query!(
            r#"SELECT s.place AS "place!", s.object, s.grantee_account, s.grantee_group, s.rights AS "rights!",
                      s.send_as AS "send_as!", coalesce(a.primary_address, a.email, a.display_name, '$' || g.name) AS "name!"
               FROM (SELECT 'mail' AS place, mailbox_id AS object, grantee_account, grantee_group, rights, send_as
                       FROM mail_access WHERE owner_id = $1 AND $2 = 'mail'
                     UNION ALL
                     SELECT 'files', node_id, grantee_account, grantee_group, rights, false
                       FROM file_access WHERE owner_id = $1 AND $2 = 'files'
                     UNION ALL
                     SELECT collection_type, collection_id, grantee_account, grantee_group, level, false
                       FROM collection_access WHERE owner_id = $1 AND $2 = 'collections') s
               LEFT JOIN accounts a ON a.id = s.grantee_account
               LEFT JOIN groups g ON g.id = s.grantee_group
               WHERE $3::uuid IS NULL OR s.object = $3
               ORDER BY s.object NULLS FIRST, 7"#,
            owner,
            kind.as_str(),
            object,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let grantee = match (row.grantee_account, row.grantee_group) {
                    (Some(account), _) => Principal::Account(account),
                    (_, Some(group)) => Principal::Group(group),
                    _ => return None,
                };
                let place = match (row.place.as_str(), row.object) {
                    ("mail", mailbox) => Place::Mail(mailbox),
                    ("files", node) => Place::Files(node),
                    ("calendar", Some(calendar)) => Place::Calendar(calendar),
                    (_, Some(book)) => Place::AddressBook(book),
                    _ => return None,
                };
                Some(Grant { owner, place, grantee, grantee_name: row.name, rights: row.rights, send_as: row.send_as })
            })
            .collect())
    }

    // Mail

    /// The grants on an account's mail.
    pub async fn mail_access(&self, owner: Uuid) -> Result<Vec<Grant>> {
        self.grants(owner, Kind::Mail, None).await
    }

    /// Grants `grantee` `rights` on `owner`'s mail – its whole store, or one mailbox of it. Unchecked: the callers decide
    /// who may (KPR 0002, 12.2).
    pub async fn set_mail_access(
        &self,
        owner: Uuid,
        grantee: Principal,
        mailbox: Option<Uuid>,
        rights: &str,
        send_as: bool,
        creator: &str,
    ) -> Result<()> {
        let rights = normalize_rights(MAIL_RIGHTS, rights)?;
        if send_as && mailbox.is_some() {
            let refused = "sending as the owner is granted for the whole store only";
            return Err(IdentityError::Refused(refused.into()).at("send_as"));
        }
        self.check_grantee(owner, grantee).await?;
        if let Some(mailbox) = mailbox {
            let known = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM mailboxes WHERE id = $1 AND account_id = $2) AS "known!""#,
                mailbox,
                owner,
            )
            .fetch_one(self.pool())
            .await?;
            if !known {
                return Err(IdentityError::NotFound("the mailbox").at("mailbox"));
            }
        }
        // Written even when nothing changed: removing a group removes its grants from the read model.
        self.grant_command(owner, creator, |_| {
            Ok(Some(AccountEvent::MailAccessSet { grantee, mailbox, rights: rights.clone(), send_as }))
        })
        .await
    }

    pub async fn remove_mail_access(
        &self,
        owner: Uuid,
        grantee: Principal,
        mailbox: Option<Uuid>,
        creator: &str,
    ) -> Result<()> {
        self.grant_command(owner, creator, |state| {
            if !state.mail_access.contains_key(&(grantee, mailbox)) {
                return Err(IdentityError::NotFound("the grant").at("grantee_id"));
            }
            Ok(Some(AccountEvent::MailAccessRemoved { grantee, mailbox }))
        })
        .await
    }

    /// An account shares its own mail; sending as it stays the administrators' to grant.
    pub async fn share_own_mail(
        &self,
        account: Uuid,
        grantee: Principal,
        mailbox: Option<Uuid>,
        rights: &str,
    ) -> Result<()> {
        self.set_mail_access(account, grantee, mailbox, rights, false, &by(account)).await
    }

    pub async fn unshare_own_mail(&self, account: Uuid, grantee: Principal, mailbox: Option<Uuid>) -> Result<()> {
        // A grant with send as stays the administrators' to remove as well.
        let place = Place::Mail(mailbox);
        if self.mail_access(account).await?.iter().any(|g| g.grantee == grantee && g.place == place && g.send_as) {
            return Err(IdentityError::Refused("an administrator granted this; ask them to remove it".into()));
        }
        self.remove_mail_access(account, grantee, mailbox, &by(account)).await
    }

    // Files

    /// The grants on an account's files, or on one directory of them.
    pub async fn file_access(&self, owner: Uuid, node: Option<Uuid>) -> Result<Vec<Grant>> {
        self.grants(owner, Kind::Files, node).await
    }

    /// Grants `grantee` `rights` on one of `owner`'s directories, or on the whole store, without a word to the file store:
    /// use [`Self::set_file_access_telling`] where somebody may be looking.
    pub async fn set_file_access(
        &self,
        owner: Uuid,
        node: Option<Uuid>,
        grantee: Principal,
        rights: &str,
        creator: &str,
    ) -> Result<()> {
        self.set_file_access_telling(owner, node, grantee, rights, creator, |_| Box::pin(async { Ok(()) })).await
    }

    /// Grants `grantee` `rights` on one of `owner`'s directories, or on the whole store; `tell` records it in the file
    /// store's journal in the same transaction. Unchecked: the callers decide who may.
    pub async fn set_file_access_telling(
        &self,
        owner: Uuid,
        node: Option<Uuid>,
        grantee: Principal,
        rights: &str,
        creator: &str,
        tell: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        let rights = normalize_rights(FILE_RIGHTS, rights)?;
        self.check_grantee(owner, grantee).await?;
        if let Some(node) = node {
            let directory = sqlx::query_scalar!(
                "SELECT node_type = 'directory' FROM file_nodes WHERE id = $1 AND account_id = $2",
                node,
                owner,
            )
            .fetch_optional(self.pool())
            .await?
            .flatten()
            .ok_or_else(|| IdentityError::NotFound("the directory").at("node"))?;
            if !directory {
                return Err(IdentityError::Refused("files are shared with their directory".into()).at("node"));
            }
        }
        let decide = |state: &Account| {
            let unchanged = state.file_access.get(&(grantee, node)) == Some(&rights);
            Ok((!unchanged).then(|| AccountEvent::FileAccessSet { grantee, node, rights: rights.clone() }))
        };
        self.grant_command_with(owner, creator, decide, tell).await
    }

    /// Without a word to the file store, as [`Self::set_file_access`].
    pub async fn remove_file_access(
        &self,
        owner: Uuid,
        node: Option<Uuid>,
        grantee: Principal,
        creator: &str,
    ) -> Result<()> {
        self.remove_file_access_telling(owner, node, grantee, creator, |_| Box::pin(async { Ok(()) })).await
    }

    /// Ends a grant; `tell` as in [`Self::set_file_access_telling`].
    pub async fn remove_file_access_telling(
        &self,
        owner: Uuid,
        node: Option<Uuid>,
        grantee: Principal,
        creator: &str,
        tell: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        let decide = |state: &Account| {
            if !state.file_access.contains_key(&(grantee, node)) {
                return Err(IdentityError::NotFound("the grant").at("grantee_id"));
            }
            Ok(Some(AccountEvent::FileAccessRemoved { grantee, node }))
        };
        self.grant_command_with(owner, creator, decide, tell).await
    }

    // Calendars and address books

    /// The grants on an account's calendars and address books, or on one of them.
    pub async fn collection_access(&self, owner: Uuid, collection: Option<Uuid>) -> Result<Vec<Grant>> {
        self.grants(owner, Kind::Collections, collection).await
    }

    /// Grants `grantee` `level` on one of `owner`'s calendars or address books. Unchecked: the callers decide who may.
    pub async fn set_collection_access(
        &self,
        owner: Uuid,
        collection: Uuid,
        grantee: Principal,
        level: &str,
        creator: &str,
    ) -> Result<()> {
        if !LEVELS.contains(&level) {
            let refused = format!("{level:?} is not a level; levels are {}", LEVELS.join(", "));
            return Err(IdentityError::Refused(refused).at("level"));
        }
        let collection_type = sqlx::query_scalar!(
            r#"SELECT 'calendar' AS "type!" FROM calendars WHERE id = $1 AND account_id = $2
               UNION ALL SELECT 'addressbook' FROM addressbooks WHERE id = $1 AND account_id = $2"#,
            collection,
            owner,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or_else(|| IdentityError::NotFound("the calendar or address book").at("collection"))?;
        if collection_type == "addressbook" && !matches!(level, "read" | "write" | "admin") {
            return Err(IdentityError::Refused("address books are shared at read, write or admin".into()).at("level"));
        }
        self.check_grantee(owner, grantee).await?;
        self.grant_command(owner, creator, |_| {
            Ok(Some(AccountEvent::CollectionAccessSet {
                grantee,
                collection_type: collection_type.clone(),
                collection,
                level: level.to_owned(),
            }))
        })
        .await
    }

    pub async fn remove_collection_access(
        &self,
        owner: Uuid,
        collection: Uuid,
        grantee: Principal,
        creator: &str,
    ) -> Result<()> {
        self.grant_command(owner, creator, |state| {
            if !state.collection_access.contains_key(&(grantee, collection)) {
                return Err(IdentityError::NotFound("the grant").at("grantee_id"));
            }
            Ok(Some(AccountEvent::CollectionAccessRemoved { grantee, collection }))
        })
        .await
    }

    /// Refuses unless `user` may share `owner`'s collection: the owner, or a grantee with `admin` on it (directly or
    /// through a group).
    async fn check_may_share(&self, user: Uuid, owner: Uuid, collection: Uuid) -> Result<()> {
        let may = user == owner
            || sqlx::query_scalar!(
                r#"SELECT EXISTS (
                       SELECT 1 FROM collection_access
                       WHERE owner_id = $2 AND collection_id = $3 AND level = 'admin'
                         AND (grantee_account = $1
                              OR grantee_group IN (SELECT group_id FROM group_members WHERE account_id = $1))) AS "may!""#,
                user,
                owner,
                collection,
            )
            .fetch_one(self.pool())
            .await?;
        if may { Ok(()) } else { Err(IdentityError::NotFound("the calendar or address book")) }
    }

    /// The grants on a collection, for its owner or a grantee with `admin` on it.
    pub async fn user_collection_access(&self, user: Uuid, owner: Uuid, collection: Uuid) -> Result<Vec<Grant>> {
        self.check_may_share(user, owner, collection).await?;
        self.collection_access(owner, Some(collection)).await
    }

    pub async fn share_collection(
        &self,
        user: Uuid,
        owner: Uuid,
        collection: Uuid,
        grantee: Principal,
        level: &str,
    ) -> Result<()> {
        self.check_may_share(user, owner, collection).await?;
        self.set_collection_access(owner, collection, grantee, level, &by(user)).await
    }

    pub async fn unshare_collection(
        &self,
        user: Uuid,
        owner: Uuid,
        collection: Uuid,
        grantee: Principal,
    ) -> Result<()> {
        self.check_may_share(user, owner, collection).await?;
        self.remove_collection_access(owner, collection, grantee, &by(user)).await
    }

    // Administration: whoever manages the account (`accounts.manage`), and to let someone in, holds what it holds

    /// The commands of an administrator that take away grants of `owner`, an account of the tenant. Whoever ends one
    /// gains nothing; giving one takes [`over_contents`](Self::over_contents).
    async fn ungranting(&self, admin: &Admin, owner: Uuid) -> Result<Self> {
        self.managed_account(admin, owner).await?;
        Ok(self.acting(admin, Permission::AccountsManage))
    }

    pub async fn admin_mail_access(&self, admin: &Admin, owner: Uuid) -> Result<Vec<Grant>> {
        self.managed_account(admin, owner).await?;
        self.mail_access(owner).await
    }

    pub async fn admin_set_mail_access(
        &self,
        admin: &Admin,
        owner: Uuid,
        grantee: Principal,
        mailbox: Option<Uuid>,
        rights: &str,
        send_as: bool,
    ) -> Result<()> {
        let identity = self.over_contents(admin, owner).await?;
        identity.set_mail_access(owner, grantee, mailbox, rights, send_as, &admin.creator()).await
    }

    pub async fn admin_remove_mail_access(
        &self,
        admin: &Admin,
        owner: Uuid,
        grantee: Principal,
        mailbox: Option<Uuid>,
    ) -> Result<()> {
        self.ungranting(admin, owner).await?.remove_mail_access(owner, grantee, mailbox, &admin.creator()).await
    }

    pub async fn admin_file_access(&self, admin: &Admin, owner: Uuid) -> Result<Vec<Grant>> {
        self.managed_account(admin, owner).await?;
        self.file_access(owner, None).await
    }

    /// The grant of one account or group on one directory, or on the whole store.
    pub async fn admin_one_file_access(
        &self,
        admin: &Admin,
        owner: Uuid,
        node: Option<Uuid>,
        grantee: Principal,
    ) -> Result<Grant> {
        let grants = self.admin_file_access(admin, owner).await?;
        let found = grants.into_iter().find(|grant| grant.object() == node && grant.grantee == grantee);
        found.ok_or(IdentityError::NotFound("the grant"))
    }

    pub async fn admin_set_file_access(
        &self,
        admin: &Admin,
        owner: Uuid,
        node: Option<Uuid>,
        grantee: Principal,
        rights: &str,
        tell: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        let identity = self.over_contents(admin, owner).await?;
        identity.set_file_access_telling(owner, node, grantee, rights, &admin.creator(), tell).await
    }

    pub async fn admin_remove_file_access(
        &self,
        admin: &Admin,
        owner: Uuid,
        node: Option<Uuid>,
        grantee: Principal,
        tell: impl for<'c> Fn(&'c mut PgConnection) -> InlineFuture<'c> + Clone + Send + Sync + 'static,
    ) -> Result<()> {
        let identity = self.ungranting(admin, owner).await?;
        identity.remove_file_access_telling(owner, node, grantee, &admin.creator(), tell).await
    }

    pub async fn admin_collection_access(&self, admin: &Admin, owner: Uuid) -> Result<Vec<Grant>> {
        self.managed_account(admin, owner).await?;
        self.collection_access(owner, None).await
    }

    pub async fn admin_set_collection_access(
        &self,
        admin: &Admin,
        owner: Uuid,
        collection: Uuid,
        grantee: Principal,
        level: &str,
    ) -> Result<()> {
        let identity = self.over_contents(admin, owner).await?;
        identity.set_collection_access(owner, collection, grantee, level, &admin.creator()).await
    }

    pub async fn admin_remove_collection_access(
        &self,
        admin: &Admin,
        owner: Uuid,
        collection: Uuid,
        grantee: Principal,
    ) -> Result<()> {
        self.ungranting(admin, owner)
            .await?
            .remove_collection_access(owner, collection, grantee, &admin.creator())
            .await
    }
}
