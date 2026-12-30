// SPDX-License-Identifier: AGPL-3.0-or-later
//! Provisioning by a tenant's directory (KPR 0023, 3): SCIM tokens, the directory's identifiers (`externalId`), and
//! what SCIM may change. A SCIM token acts with `directory.read`, `accounts.manage` and `groups.manage` – no more: it
//! changes neither how an account that holds other permissions logs in, nor the members of a group that holds roles.

use std::collections::HashMap;

use jiff::Timestamp;
use kernoid_crypt::secret::{self, lookup_hash};
use kernoid_store::events::{InlineFuture, inline};
use uuid::Uuid;

use crate::{
    Address, AtMember, Identity, IdentityError, Result,
    account::{AccountEvent, AccountInfo, on_verified_domain},
    group::GroupEvent,
    role::{Admin, Permission},
    tenant::TenantEvent,
};

/// What a SCIM token may do.
pub const SCIM_PERMISSIONS: [Permission; 3] =
    [Permission::DirectoryRead, Permission::AccountsManage, Permission::GroupsManage];

const TOKEN_PREFIX: &str = "kscim1.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimTokenInfo {
    pub id: Uuid,
    pub name: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

/// The tenant a SCIM request acts for, found by its token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScimClient {
    pub instance: Uuid,
    pub tenant: Uuid,
    pub token: Uuid,
}

impl ScimClient {
    /// Who the events of this client name as their creator.
    pub fn creator(&self) -> String {
        format!("scim:{}", self.token)
    }
}

/// An account as SCIM shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimUser {
    pub account: AccountInfo,
    pub external_id: Option<String>,
    /// Every address, the primary one first.
    pub addresses: Vec<String>,
    pub meta: ScimMeta,
}

/// When a resource was made and last changed, and its version – the sequence of its last event (SCIM `meta`, ETags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScimMeta {
    pub created: Timestamp,
    pub last_modified: Timestamp,
    pub version: i64,
}

impl ScimMeta {
    /// The weak ETag (RFC 7644, 3.14).
    pub fn etag(&self) -> String {
        format!("W/\"{}\"", self.version)
    }
}

/// The orders the database puts a whole list in (`sortBy`, `sortOrder`); others are made from the resources as shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScimSort {
    /// In the order they were made.
    #[default]
    Created,
    Id,
    UserName,
    DisplayName,
    ExternalId,
}

impl ScimSort {
    fn key(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Id => "id",
            Self::UserName => "username",
            Self::DisplayName => "displayname",
            Self::ExternalId => "externalid",
        }
    }
}

/// A group as SCIM shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimGroup {
    pub id: Uuid,
    pub name: String,
    pub external_id: Option<String>,
    pub members: Vec<(Uuid, String)>,
    pub meta: ScimMeta,
}

/// What finds resources without reading all of a tenant's. It finds every one the value is right for, and may find
/// more: whoever asks compares the resources themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScimLookup {
    Id(Uuid),
    /// In lower case.
    UserName(String),
    ExternalId(String),
    /// In lower case.
    DisplayName(String),
    /// Groups with this member.
    Member(Uuid),
}

pub(crate) fn valid_external_id(external_id: Option<&str>) -> Result<Option<String>> {
    match external_id {
        Some(value) if value.is_empty() || value.len() > 255 || value.chars().any(char::is_control) => {
            Err(IdentityError::Refused("an externalId has 1 to 255 characters".into()))
        }
        other => Ok(other.map(str::to_owned)),
    }
}

impl Identity {
    // Tokens

    /// A new SCIM token for the tenant; returns its id and the token – shown once.
    pub async fn add_scim_token(&self, tenant: Uuid, name: &str, creator: &str) -> Result<(Uuid, String)> {
        let name = crate::valid_name(name).at("name")?;
        let instance = self.tenant_instance(tenant).await?;
        let id = Uuid::now_v7();
        let token = format!("{TOKEN_PREFIX}{}", kernoid_codec::base64::hex::encode(secret::random::<32>()?));
        let token_hash = lookup_hash(&token);
        let stored_name = name.clone();
        let store = inline(move |connection, events| {
            let name = stored_name.clone();
            Box::pin(async move {
                crate::tenant::project(connection, events).await?;
                sqlx::query!(
                    "INSERT INTO scim_tokens (id, tenant_id, name, token_hash) VALUES ($1, $2, $3, $4)",
                    id,
                    tenant,
                    name,
                    &token_hash[..],
                )
                .execute(&mut *connection)
                .await?;
                Ok(())
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                tenant,
                &tenant.to_string(),
                creator,
                |state: &crate::tenant::Tenant| {
                    crate::existing_tenant(state)?;
                    Ok(vec![TenantEvent::ScimTokenAdded { id, name: name.clone() }])
                },
                store,
            )
            .await?;
        Ok((id, token))
    }

    pub async fn remove_scim_token(&self, tenant: Uuid, id: Uuid, creator: &str) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        self.tenant_command(instance, tenant, creator, None, |state| {
            crate::existing_tenant(state)?;
            if !state.scim_tokens.contains(&id) {
                return Err(IdentityError::NotFound("the SCIM token"));
            }
            Ok(vec![TenantEvent::ScimTokenRemoved { id }])
        })
        .await
    }

    pub async fn scim_tokens(&self, tenant: Uuid) -> Result<Vec<ScimTokenInfo>> {
        let rows = sqlx::query!(
            "SELECT id, name, created_at, last_used_at FROM scim_tokens WHERE tenant_id = $1 ORDER BY created_at",
            tenant,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| ScimTokenInfo {
                id: row.id,
                name: row.name,
                created_at: row.created_at.to_jiff(),
                last_used_at: row.last_used_at.map(|t| t.to_jiff()),
            })
            .collect())
    }

    /// The tenant of a SCIM token at `instance`, if the token is valid and its tenant active.
    pub async fn scim_client(&self, instance: Uuid, token: &str) -> Result<Option<ScimClient>> {
        if !token.starts_with(TOKEN_PREFIX) {
            return Ok(None);
        }
        let row = sqlx::query!(
            "UPDATE scim_tokens s SET last_used_at = now()
             FROM tenants t
             WHERE s.token_hash = $1 AND t.id = s.tenant_id AND t.instance_id = $2 AND t.active
             RETURNING s.id, s.tenant_id",
            &lookup_hash(token)[..],
            instance,
        )
        .fetch_optional(self.pool())
        .await?;
        if row.is_some() {
            crate::recognised::mark();
        }
        Ok(row.map(|row| ScimClient { instance, tenant: row.tenant_id, token: row.id }))
    }

    pub async fn admin_scim_tokens(&self, admin: &Admin) -> Result<Vec<ScimTokenInfo>> {
        admin.require(Permission::DirectoryRead)?;
        self.scim_tokens(admin.tenant()).await
    }

    pub async fn admin_add_scim_token(&self, admin: &Admin, name: &str) -> Result<(Uuid, String)> {
        // The token manages accounts and groups: only for someone who may do so themselves.
        for permission in std::iter::once(Permission::ProvisioningManage).chain(SCIM_PERMISSIONS) {
            admin.require(permission)?;
        }
        let identity =
            self.acting(admin, Permission::ProvisioningManage).under(|c| c.gives.tenant.extend(SCIM_PERMISSIONS));
        identity.add_scim_token(admin.tenant(), name, &admin.creator()).await
    }

    pub async fn admin_remove_scim_token(&self, admin: &Admin, id: Uuid) -> Result<()> {
        admin.require(Permission::ProvisioningManage)?;
        self.acting(admin, Permission::ProvisioningManage).remove_scim_token(admin.tenant(), id, &admin.creator()).await
    }

    // Identifiers of the directory

    pub async fn set_account_external_id(&self, account: Uuid, external_id: Option<&str>, creator: &str) -> Result<()> {
        let external_id = valid_external_id(external_id)?;
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            crate::account::existing(state)?;
            Ok(if state.external_id == external_id {
                Vec::new()
            } else {
                vec![AccountEvent::ExternalIdSet { external_id: external_id.clone() }]
            })
        })
        .await
    }

    pub async fn set_group_external_id(
        &self,
        tenant: Uuid,
        group: Uuid,
        external_id: Option<&str>,
        creator: &str,
    ) -> Result<()> {
        let external_id = valid_external_id(external_id)?;
        self.group_of(tenant, group).await?;
        self.group_command(tenant, group, creator, |state| {
            if !state.exists {
                return Err(IdentityError::NotFound("the group"));
            }
            Ok(if state.external_id == external_id {
                Vec::new()
            } else {
                vec![GroupEvent::ExternalIdSet { external_id: external_id.clone() }]
            })
        })
        .await
    }

    // What SCIM reads

    /// The users of a tenant – its accounts of people – in the order they were made, or those `lookup` finds.
    pub async fn scim_user_ids(&self, tenant: Uuid, lookup: Option<&ScimLookup>) -> Result<Vec<Uuid>> {
        let (mut id, mut user_name, mut external_id, mut display_name) = (None, None, None, None);
        match lookup {
            None => {}
            Some(ScimLookup::Id(value)) => id = Some(*value),
            Some(ScimLookup::UserName(value)) => user_name = Some(value.as_str()),
            Some(ScimLookup::ExternalId(value)) => external_id = Some(value.as_str()),
            Some(ScimLookup::DisplayName(value)) => display_name = Some(value.as_str()),
            Some(ScimLookup::Member(_)) => return Ok(Vec::new()),
        }
        // What lower case is outside of ASCII depends on the database: such names are left to the caller.
        Ok(sqlx::query_scalar!(
            "SELECT a.id FROM accounts a
             WHERE a.tenant_id = $1 AND a.kind = 'person' AND a.removed_at IS NULL
               AND ($2::uuid IS NULL OR a.id = $2)
               AND ($3::text IS NULL OR coalesce(a.primary_address, a.username, a.email) = $3)
               AND ($4::text IS NULL OR a.external_id = $4)
               AND ($5::text IS NULL OR lower(a.display_name) = $5
                    OR octet_length(a.display_name) <> char_length(a.display_name))
             ORDER BY a.created_at, a.id",
            tenant,
            id,
            user_name,
            external_id,
            display_name,
        )
        .fetch_all(self.pool())
        .await?)
    }

    /// A page of all users of a tenant for SCIM (`start` from 1); returns the total and the page.
    pub async fn scim_users(
        &self,
        tenant: Uuid,
        start: i64,
        count: i64,
        sort: ScimSort,
        descending: bool,
    ) -> Result<(i64, Vec<ScimUser>)> {
        // Counted apart, for a page behind the last one shows no rows to count.
        let total = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM accounts
               WHERE tenant_id = $1 AND kind = 'person' AND removed_at IS NULL"#,
            tenant,
        )
        .fetch_one(self.pool())
        .await?;
        let page = sqlx::query_scalar!(
            r#"SELECT a.id
               FROM accounts a
               WHERE a.tenant_id = $1 AND a.kind = 'person' AND a.removed_at IS NULL
               ORDER BY
                 CASE WHEN $4 = 'username' AND NOT $5 THEN lower(coalesce(a.primary_address, a.username, a.email)) END ASC,
                 CASE WHEN $4 = 'username' AND $5 THEN lower(coalesce(a.primary_address, a.username, a.email)) END DESC,
                 CASE WHEN $4 = 'displayname' AND NOT $5 THEN lower(a.display_name) END ASC,
                 CASE WHEN $4 = 'displayname' AND $5 THEN lower(a.display_name) END DESC,
                 CASE WHEN $4 = 'externalid' AND NOT $5 THEN a.external_id COLLATE "C" END ASC,
                 CASE WHEN $4 = 'externalid' AND $5 THEN a.external_id COLLATE "C" END DESC,
                 CASE WHEN $4 = 'id' AND NOT $5 THEN a.id END ASC,
                 CASE WHEN $4 = 'id' AND $5 THEN a.id END DESC,
                 CASE WHEN $4 = 'created' AND $5 THEN a.created_at END DESC,
                 a.created_at, a.id
               OFFSET $2 LIMIT $3"#,
            tenant,
            (start.max(1) - 1),
            count.max(0),
            sort.key(),
            descending,
        )
        .fetch_all(self.pool())
        .await?;
        Ok((total, self.scim_users_of(tenant, &page).await?))
    }

    /// The users with these ids, in this order; what is no user of the tenant is left out.
    pub async fn scim_users_of(&self, tenant: Uuid, ids: &[Uuid]) -> Result<Vec<ScimUser>> {
        // Shared mailboxes, drives and service accounts are no users, and an erased account is none any more.
        let rows = sqlx::query!(
            r#"SELECT a.id, t.instance_id, a.display_name, a.active, a.external_id,
                      coalesce(a.primary_address, a.username, a.email, '') AS "address!",
                      a.primary_address IS NOT NULL AS "native!",
                      ARRAY(SELECT ad.address FROM addresses ad WHERE ad.account_id = a.id
                            ORDER BY ad.is_primary DESC, ad.address) AS "addresses!",
                      first.created_at AS "created!", last.created_at AS "modified!", last.sequence AS "version!"
               FROM unnest($2::uuid[]) WITH ORDINALITY AS wanted(id, place)
               JOIN accounts a ON a.id = wanted.id
               JOIN tenants t ON t.id = a.tenant_id
               CROSS JOIN LATERAL (
                 SELECT e.created_at FROM events e
                 WHERE e.instance_id = t.instance_id AND e.aggregate_type = 'account' AND e.aggregate_id = a.id::text
                 ORDER BY e.sequence LIMIT 1) first
               CROSS JOIN LATERAL (
                 SELECT e.created_at, e.sequence FROM events e
                 WHERE e.instance_id = t.instance_id AND e.aggregate_type = 'account' AND e.aggregate_id = a.id::text
                 ORDER BY e.sequence DESC LIMIT 1) last
               WHERE a.tenant_id = $1 AND a.kind = 'person' AND a.removed_at IS NULL
               ORDER BY wanted.place"#,
            tenant,
            ids,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| ScimUser {
                account: AccountInfo {
                    instance: row.instance_id,
                    tenant,
                    id: row.id,
                    display_name: row.display_name,
                    address: row.address,
                    native: row.native,
                    active: row.active,
                    shared: false,
                    drive: false,
                    service: false,
                    removed: false,
                },
                external_id: row.external_id,
                addresses: row.addresses,
                meta: ScimMeta {
                    created: row.created.to_jiff(),
                    last_modified: row.modified.to_jiff(),
                    version: row.version,
                },
            })
            .collect())
    }

    /// Those of the addresses a directory names that a user can get as aliases: on verified domains of the tenant and
    /// nobody's yet. A directory names others too – private ones, the user's own –, which are left out.
    pub async fn scim_aliases(&self, tenant: Uuid, addresses: Vec<Address>) -> Result<Vec<Address>> {
        let instance = self.tenant_instance(tenant).await?;
        let state = self.tenant(instance, tenant).await?.state;
        let given: Vec<String> = addresses.iter().map(|address| address.as_str().to_owned()).collect();
        let taken = sqlx::query_scalar!("SELECT address FROM addresses WHERE address = ANY($1)", &given)
            .fetch_all(self.pool())
            .await?;
        Ok(addresses
            .into_iter()
            .filter(|address| on_verified_domain(&state, address).is_ok())
            .filter(|address| !taken.iter().any(|taken| taken == address.as_str()))
            .collect())
    }

    /// One user of the tenant for SCIM.
    pub async fn scim_user(&self, tenant: Uuid, account: Uuid) -> Result<ScimUser> {
        self.scim_users_of(tenant, &[account]).await?.pop().ok_or(IdentityError::NotFound("the account"))
    }

    /// The groups of a tenant in the order they were made, or those `lookup` finds.
    pub async fn scim_group_ids(&self, tenant: Uuid, lookup: Option<&ScimLookup>) -> Result<Vec<Uuid>> {
        let (mut id, mut name, mut external_id, mut member) = (None, None, None, None);
        match lookup {
            None => {}
            Some(ScimLookup::Id(value)) => id = Some(*value),
            Some(ScimLookup::DisplayName(value)) => name = Some(value.as_str()),
            Some(ScimLookup::ExternalId(value)) => external_id = Some(value.as_str()),
            Some(ScimLookup::Member(value)) => member = Some(*value),
            Some(ScimLookup::UserName(_)) => return Ok(Vec::new()),
        }
        Ok(sqlx::query_scalar!(
            "SELECT g.id FROM groups g
             WHERE g.tenant_id = $1
               AND ($2::uuid IS NULL OR g.id = $2)
               AND ($3::text IS NULL OR lower(g.name) = $3 OR octet_length(g.name) <> char_length(g.name))
               AND ($4::text IS NULL OR g.external_id = $4)
               AND ($5::uuid IS NULL OR g.id IN (SELECT m.group_id FROM group_members m WHERE m.account_id = $5))
             ORDER BY g.created_at, g.id",
            tenant,
            id,
            name,
            external_id,
            member,
        )
        .fetch_all(self.pool())
        .await?)
    }

    /// A page of all groups of a tenant for SCIM, with their `members` or without.
    pub async fn scim_groups(
        &self,
        tenant: Uuid,
        start: i64,
        count: i64,
        sort: ScimSort,
        descending: bool,
        members: bool,
    ) -> Result<(i64, Vec<ScimGroup>)> {
        let total = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM groups WHERE tenant_id = $1"#, tenant)
            .fetch_one(self.pool())
            .await?;
        let page = sqlx::query_scalar!(
            r#"SELECT id FROM groups
               WHERE tenant_id = $1
               ORDER BY
                 CASE WHEN $4 = 'displayname' AND NOT $5 THEN lower(name) END ASC,
                 CASE WHEN $4 = 'displayname' AND $5 THEN lower(name) END DESC,
                 CASE WHEN $4 = 'externalid' AND NOT $5 THEN external_id COLLATE "C" END ASC,
                 CASE WHEN $4 = 'externalid' AND $5 THEN external_id COLLATE "C" END DESC,
                 CASE WHEN $4 = 'id' AND NOT $5 THEN id END ASC,
                 CASE WHEN $4 = 'id' AND $5 THEN id END DESC,
                 CASE WHEN $4 = 'created' AND $5 THEN created_at END DESC,
                 created_at, id
               OFFSET $2 LIMIT $3"#,
            tenant,
            (start.max(1) - 1),
            count.max(0),
            sort.key(),
            descending,
        )
        .fetch_all(self.pool())
        .await?;
        Ok((total, self.scim_groups_of(tenant, &page, members).await?))
    }

    /// The groups with these ids, in this order, with their `members` or without; what is no group of the tenant is
    /// left out.
    pub async fn scim_groups_of(&self, tenant: Uuid, ids: &[Uuid], members: bool) -> Result<Vec<ScimGroup>> {
        let rows = sqlx::query!(
            r#"SELECT g.id, g.name, g.external_id, first.created_at AS "created!", last.created_at AS "modified!",
                      last.sequence AS "version!"
               FROM unnest($2::uuid[]) WITH ORDINALITY AS wanted(id, place)
               JOIN groups g ON g.id = wanted.id
               JOIN tenants t ON t.id = g.tenant_id
               CROSS JOIN LATERAL (
                 SELECT e.created_at FROM events e
                 WHERE e.instance_id = t.instance_id AND e.aggregate_type = 'group' AND e.aggregate_id = g.id::text
                 ORDER BY e.sequence LIMIT 1) first
               CROSS JOIN LATERAL (
                 SELECT e.created_at, e.sequence FROM events e
                 WHERE e.instance_id = t.instance_id AND e.aggregate_type = 'group' AND e.aggregate_id = g.id::text
                 ORDER BY e.sequence DESC LIMIT 1) last
               WHERE g.tenant_id = $1
               ORDER BY wanted.place"#,
            tenant,
            ids,
        )
        .fetch_all(self.pool())
        .await?;
        let mut groups: Vec<ScimGroup> = rows
            .into_iter()
            .map(|row| ScimGroup {
                id: row.id,
                name: row.name,
                external_id: row.external_id,
                members: Vec::new(),
                meta: ScimMeta {
                    created: row.created.to_jiff(),
                    last_modified: row.modified.to_jiff(),
                    version: row.version,
                },
            })
            .collect();
        if members && !groups.is_empty() {
            let theirs: Vec<Uuid> = groups.iter().map(|group| group.id).collect();
            let rows = sqlx::query!(
                r#"SELECT m.group_id, a.id, coalesce(a.primary_address, a.username, a.email, '') AS "address!"
                   FROM group_members m JOIN accounts a ON a.id = m.account_id
                   WHERE m.group_id = ANY($1) ORDER BY a.primary_address, a.id"#,
                &theirs,
            )
            .fetch_all(self.pool())
            .await?;
            let mut of: HashMap<Uuid, Vec<(Uuid, String)>> = HashMap::new();
            for row in rows {
                of.entry(row.group_id).or_default().push((row.id, row.address));
            }
            for group in &mut groups {
                group.members = of.remove(&group.id).unwrap_or_default();
            }
        }
        Ok(groups)
    }

    pub async fn scim_group(&self, tenant: Uuid, group: Uuid) -> Result<ScimGroup> {
        self.scim_groups_of(tenant, &[group], true).await?.pop().ok_or(IdentityError::NotFound("the group"))
    }

    // What SCIM may change

    /// The identity whose commands change the credentials or the state of an account for a directory: refused, when
    /// they take effect, for an account holding any permission beyond SCIM's own.
    pub fn scim_over(&self, client: &ScimClient, account: Uuid) -> Self {
        self.under(|c| {
            c.instance = Some(client.instance);
            c.at_most.push((account, SCIM_PERMISSIONS.into_iter().collect()));
        })
    }

    /// The identity whose commands change the members of a group for a directory: refused for a group with roles, and,
    /// if someone joins, for one with which an account shares its contents that holds any permission beyond SCIM's own.
    pub fn scim_over_group(&self, client: &ScimClient, group: Uuid, joining: bool) -> Self {
        self.under(|c| {
            c.instance = Some(client.instance);
            c.bare_groups.push((group, Some(Permission::RolesManage)));
            if joining {
                c.joins.push((group, Some(SCIM_PERMISSIONS.into_iter().collect())));
            }
        })
    }
}
