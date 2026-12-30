// SPDX-License-Identifier: AGPL-3.0-or-later
//! Groups: accounts of one tenant together – holders of roles, distribution lists with addresses of their own
//! (KPR 0002, 9.2), owners of shared folders later (KPR 0001). A group is owned by its tenant.

use std::collections::BTreeSet;

use kernoid_store::events::{
    Error, Event,
    aggregate::{Aggregate, DomainEvent},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Address, AtMember, Identity, IdentityError, Result,
    account::on_verified_domain,
    page::{Page, Paged},
    valid_name,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum GroupEvent {
    #[serde(rename = "group.added")]
    Added { name: String },
    #[serde(rename = "group.renamed")]
    Renamed { name: String },
    #[serde(rename = "group.member_added")]
    MemberAdded { account: Uuid },
    #[serde(rename = "group.member_removed")]
    MemberRemoved { account: Uuid },
    #[serde(rename = "group.removed")]
    Removed,
    /// The identifier a directory knows the group by (SCIM `externalId`).
    #[serde(rename = "group.external_id_set")]
    ExternalIdSet { external_id: Option<String> },
    /// Mail to this address goes to every member.
    #[serde(rename = "group.address_added")]
    AddressAdded { address: Address },
    #[serde(rename = "group.address_removed")]
    AddressRemoved { address: Address },
    /// Whether the members may send from the group's addresses.
    #[serde(rename = "group.send_as_set")]
    SendAsSet { send_as: bool },
}

impl DomainEvent for GroupEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Group {
    pub exists: bool,
    pub name: String,
    pub members: BTreeSet<Uuid>,
    pub external_id: Option<String>,
    pub addresses: BTreeSet<Address>,
    pub members_send_as: bool,
}

impl Aggregate for Group {
    const TYPE: &'static str = "group";
    type Event = GroupEvent;

    fn apply(&mut self, event: GroupEvent) {
        match event {
            GroupEvent::Added { name } => *self = Self { exists: true, name, ..Self::default() },
            GroupEvent::Renamed { name } => self.name = name,
            GroupEvent::MemberAdded { account } => {
                self.members.insert(account);
            }
            GroupEvent::MemberRemoved { account } => {
                self.members.remove(&account);
            }
            GroupEvent::Removed => *self = Self::default(),
            GroupEvent::ExternalIdSet { external_id } => self.external_id = external_id,
            GroupEvent::AddressAdded { address } => {
                self.addresses.insert(address);
            }
            GroupEvent::AddressRemoved { address } => {
                self.addresses.remove(&address);
            }
            GroupEvent::SendAsSet { send_as } => self.members_send_as = send_as,
        }
    }
}

async fn project(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let tenant = event.owner;
        let id = Uuid::parse_str(&event.aggregate.aggregate_id).map_err(|error| Error::Decode {
            event_type: event.event_type.clone(),
            revision: event.revision,
            message: format!("group id: {error}"),
        })?;
        match GroupEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            GroupEvent::Added { name } => {
                sqlx::query!("INSERT INTO groups (id, tenant_id, name) VALUES ($1, $2, $3)", id, tenant, name)
                    .execute(&mut *connection)
                    .await?;
            }
            GroupEvent::Renamed { name } => {
                sqlx::query!("UPDATE groups SET name = $2 WHERE id = $1", id, name).execute(&mut *connection).await?;
            }
            GroupEvent::MemberAdded { account } => {
                sqlx::query!("INSERT INTO group_members (group_id, account_id) VALUES ($1, $2)", id, account)
                    .execute(&mut *connection)
                    .await?;
            }
            GroupEvent::MemberRemoved { account } => {
                sqlx::query!("DELETE FROM group_members WHERE group_id = $1 AND account_id = $2", id, account)
                    .execute(&mut *connection)
                    .await?;
            }
            GroupEvent::Removed => {
                sqlx::query!(
                    "DELETE FROM scim_target_assignments WHERE principal_kind = 'group' AND principal_id = $1",
                    id
                )
                .execute(&mut *connection)
                .await?;
                sqlx::query!("DELETE FROM groups WHERE id = $1", id).execute(&mut *connection).await?;
            }
            GroupEvent::ExternalIdSet { external_id } => {
                sqlx::query!("UPDATE groups SET external_id = $2 WHERE id = $1", id, external_id)
                    .execute(&mut *connection)
                    .await?;
            }
            GroupEvent::AddressAdded { address } => {
                crate::account::hold_domain(connection, tenant, None, &address).await?;
                let domain = address.domain();
                sqlx::query!(
                    "INSERT INTO addresses (address, tenant_id, group_id, is_primary, domain) VALUES ($1, $2, $3, false, $4)",
                    address.as_str(),
                    tenant,
                    id,
                    domain.as_str(),
                )
                .execute(&mut *connection)
                .await?;
            }
            GroupEvent::AddressRemoved { address } => {
                sqlx::query!("DELETE FROM addresses WHERE address = $1 AND group_id = $2", address.as_str(), id)
                    .execute(&mut *connection)
                    .await?;
            }
            GroupEvent::SendAsSet { send_as } => {
                sqlx::query!("UPDATE groups SET members_send_as = $2 WHERE id = $1", id, send_as)
                    .execute(&mut *connection)
                    .await?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfo {
    pub id: Uuid,
    pub tenant: Uuid,
    pub name: String,
    pub members: Vec<Uuid>,
    /// Addresses mail to the group arrives at.
    pub addresses: Vec<String>,
    /// The members may send from these addresses.
    pub members_send_as: bool,
}

/// What [`Identity::update_group`] changes; what is `None` stays.
#[derive(Debug, Clone, Default)]
pub struct GroupUpdate {
    pub name: Option<String>,
    pub members_send_as: Option<bool>,
    pub external_id: Option<Option<String>>,
    pub members: Option<BTreeSet<Uuid>>,
}

fn existing(group: &Group) -> Result<()> {
    if group.exists { Ok(()) } else { Err(IdentityError::NotFound("the group")) }
}

impl Identity {
    pub(crate) async fn group_command(
        &self,
        tenant: Uuid,
        group: Uuid,
        creator: &str,
        decide: impl Fn(&Group) -> Result<Vec<GroupEvent>>,
    ) -> Result<()> {
        self.group_command_for(tenant, group, creator, None, decide).await
    }

    /// As `group_command`; a unique violation on `address` means it is taken.
    async fn group_command_for(
        &self,
        tenant: Uuid,
        group: Uuid,
        creator: &str,
        address: Option<&Address>,
        decide: impl Fn(&Group) -> Result<Vec<GroupEvent>>,
    ) -> Result<()> {
        let instance = self.tenant_instance(tenant).await?;
        let result = self
            .events
            .execute_with(instance, tenant, &group.to_string(), creator, decide, |c, e| Box::pin(project(c, e)))
            .await
            .map(drop);
        match address {
            Some(address) => result.map_err(|error| crate::account::address_error(error, Some(address), "address")),
            None => result.map_err(IdentityError::from),
        }
    }

    /// Refuses a group of another tenant as if it did not exist.
    pub(crate) async fn group_of(&self, tenant: Uuid, group: Uuid) -> Result<()> {
        if self.group_tenant(group).await? == tenant { Ok(()) } else { Err(IdentityError::NotFound("the group")) }
    }

    /// The tenant a group belongs to.
    pub async fn group_tenant(&self, group: Uuid) -> Result<Uuid> {
        sqlx::query_scalar!("SELECT tenant_id FROM groups WHERE id = $1", group)
            .fetch_optional(self.pool())
            .await?
            .ok_or(IdentityError::NotFound("the group"))
    }

    pub async fn add_group(&self, tenant: Uuid, name: &str, creator: &str) -> Result<Uuid> {
        self.add_group_with(tenant, name, None, &BTreeSet::new(), creator).await
    }

    /// The same, at once with its identifier in a directory and its members: what is refused leaves no group behind.
    pub async fn add_group_with(
        &self,
        tenant: Uuid,
        name: &str,
        external_id: Option<&str>,
        members: &BTreeSet<Uuid>,
        creator: &str,
    ) -> Result<Uuid> {
        let name = valid_name(name).at("name")?;
        let external_id = crate::provisioning::valid_external_id(external_id)?;
        self.all_of_tenant(tenant, members).await?;
        let id = Uuid::now_v7();
        self.group_command(tenant, id, creator, |group| {
            if group.exists {
                return Err(IdentityError::Exists("the group"));
            }
            let mut events = vec![GroupEvent::Added { name: name.clone() }];
            if external_id.is_some() {
                events.push(GroupEvent::ExternalIdSet { external_id: external_id.clone() });
            }
            events.extend(members.iter().map(|account| GroupEvent::MemberAdded { account: *account }));
            Ok(events)
        })
        .await?;
        Ok(id)
    }

    /// Refuses a list of members naming an account that is not the tenant's.
    async fn all_of_tenant(&self, tenant: Uuid, members: &BTreeSet<Uuid>) -> Result<()> {
        let wanted: Vec<Uuid> = members.iter().copied().collect();
        let theirs = sqlx::query_scalar!(
            "SELECT id FROM accounts WHERE tenant_id = $1 AND id = ANY($2) AND removed_at IS NULL",
            tenant,
            &wanted,
        )
        .fetch_all(self.pool())
        .await?;
        match wanted.iter().find(|account| !theirs.contains(account)) {
            Some(unknown) => Err(IdentityError::NotFound("the account").at_item("members", unknown)),
            None => Ok(()),
        }
    }

    pub async fn rename_group(&self, tenant: Uuid, group: Uuid, name: &str, creator: &str) -> Result<()> {
        let name = valid_name(name).at("name")?;
        self.group_of(tenant, group).await?;
        self.group_command(tenant, group, creator, |state| {
            existing(state)?;
            Ok(vec![GroupEvent::Renamed { name: name.clone() }])
        })
        .await
    }

    /// Changes several things of a group in one command. `members` is the whole new list, all of the tenant.
    pub async fn update_group(&self, tenant: Uuid, group: Uuid, change: &GroupUpdate, creator: &str) -> Result<()> {
        let name = change.name.as_deref().map(valid_name).transpose().at("name")?;
        let external_id = match &change.external_id {
            Some(external_id) => Some(crate::provisioning::valid_external_id(external_id.as_deref())?),
            None => None,
        };
        self.group_of(tenant, group).await?;
        if let Some(members) = &change.members {
            self.all_of_tenant(tenant, members).await?;
        }
        let instance = self.tenant_instance(tenant).await?;
        let identity = self.under(|c| {
            c.instance = Some(instance);
            if change.members.is_some() {
                c.keep_admin.get_or_insert_default().insert(tenant);
                c.secrets_expire = true;
            }
        });
        identity
            .group_command(tenant, group, creator, |state| {
                existing(state)?;
                let mut events = Vec::new();
                if let Some(name) = name.as_ref().filter(|name| **name != state.name) {
                    events.push(GroupEvent::Renamed { name: name.clone() });
                }
                if let Some(send_as) = change.members_send_as.filter(|send_as| *send_as != state.members_send_as) {
                    events.push(GroupEvent::SendAsSet { send_as });
                }
                if let Some(external_id) = external_id.as_ref().filter(|new| **new != state.external_id) {
                    events.push(GroupEvent::ExternalIdSet { external_id: external_id.clone() });
                }
                if let Some(members) = &change.members {
                    let added = members.difference(&state.members);
                    let removed = state.members.difference(members);
                    events.extend(added.map(|account| GroupEvent::MemberAdded { account: *account }));
                    events.extend(removed.map(|account| GroupEvent::MemberRemoved { account: *account }));
                }
                Ok(events)
            })
            .await
    }

    /// Adds an account of the same tenant to the group; adding a member twice changes nothing.
    pub async fn add_group_member(&self, tenant: Uuid, group: Uuid, account: Uuid, creator: &str) -> Result<()> {
        self.group_of(tenant, group).await?;
        let (instance, account_tenant) = self.account_owner(account).await.at("account")?;
        let removed =
            sqlx::query_scalar!(r#"SELECT removed_at IS NOT NULL AS "removed!" FROM accounts WHERE id = $1"#, account)
                .fetch_one(self.pool())
                .await?;
        if account_tenant != tenant || removed {
            return Err(IdentityError::NotFound("the account").at("account"));
        }
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.secrets_expire = true;
        });
        identity
            .group_command(tenant, group, creator, |state| {
                existing(state)?;
                Ok(if state.members.contains(&account) {
                    Vec::new()
                } else {
                    vec![GroupEvent::MemberAdded { account }]
                })
            })
            .await
    }

    pub async fn remove_group_member(&self, tenant: Uuid, group: Uuid, account: Uuid, creator: &str) -> Result<()> {
        self.group_of(tenant, group).await?;
        let instance = self.tenant_instance(tenant).await?;
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.keep_admin.get_or_insert_default().insert(tenant);
        });
        identity
            .group_command(tenant, group, creator, |state| {
                existing(state)?;
                if !state.members.contains(&account) {
                    return Err(IdentityError::NotFound("the member").at("account"));
                }
                Ok(vec![GroupEvent::MemberRemoved { account }])
            })
            .await
    }

    /// Removes a group – only once it holds no roles, so that no permission disappears unnoticed.
    pub async fn remove_group(&self, tenant: Uuid, group: Uuid, creator: &str) -> Result<()> {
        self.group_of(tenant, group).await?;
        let instance = self.tenant_instance(tenant).await?;
        let identity = self.under(|c| {
            c.instance = Some(instance);
            c.bare_groups.push((group, None));
        });
        identity
            .group_command(tenant, group, creator, |state| {
                existing(state)?;
                let mut events: Vec<_> =
                    state.members.iter().map(|account| GroupEvent::MemberRemoved { account: *account }).collect();
                events.extend(
                    state.addresses.iter().map(|address| GroupEvent::AddressRemoved { address: address.clone() }),
                );
                events.push(GroupEvent::Removed);
                Ok(events)
            })
            .await
    }

    /// Gives the group an address on a verified domain of the tenant: mail to it goes to every member.
    pub async fn add_group_address(&self, tenant: Uuid, group: Uuid, address: &Address, creator: &str) -> Result<()> {
        self.group_of(tenant, group).await?;
        let instance = self.tenant_instance(tenant).await?;
        on_verified_domain(&self.tenant(instance, tenant).await?.state, address).at("address")?;
        self.group_command_for(tenant, group, creator, Some(address), |state| {
            existing(state)?;
            if state.addresses.contains(address) {
                return Err(IdentityError::Exists("the address").at("address"));
            }
            Ok(vec![GroupEvent::AddressAdded { address: address.clone() }])
        })
        .await
    }

    pub async fn remove_group_address(
        &self,
        tenant: Uuid,
        group: Uuid,
        address: &Address,
        creator: &str,
    ) -> Result<()> {
        self.group_of(tenant, group).await?;
        self.group_command(tenant, group, creator, |state| {
            existing(state)?;
            if !state.addresses.contains(address) {
                return Err(IdentityError::NotFound("the address").at("address"));
            }
            Ok(vec![GroupEvent::AddressRemoved { address: address.clone() }])
        })
        .await
    }

    /// Lets the members send from the group's addresses, or stops it.
    pub async fn set_group_send_as(&self, tenant: Uuid, group: Uuid, send_as: bool, creator: &str) -> Result<()> {
        self.group_of(tenant, group).await?;
        self.group_command(tenant, group, creator, |state| {
            existing(state)?;
            Ok(if state.members_send_as == send_as { Vec::new() } else { vec![GroupEvent::SendAsSet { send_as }] })
        })
        .await
    }

    /// The tenant's groups by name.
    pub async fn groups(&self, tenant: Uuid) -> Result<Vec<GroupInfo>> {
        let mut list = self.groups_page(tenant, &Page::all()).await?.items;
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    /// A page of them, in the order of their creation.
    pub async fn groups_page(&self, tenant: Uuid, page: &Page) -> Result<Paged<GroupInfo>> {
        let list = self.groups_where(tenant, None, page.after_id()?, page.rows()).await?;
        Ok(page.of(list, |item| item.id.to_string()))
    }

    pub async fn group(&self, tenant: Uuid, group: Uuid) -> Result<GroupInfo> {
        self.groups_where(tenant, Some(group), None, 1).await?.pop().ok_or(IdentityError::NotFound("the group"))
    }

    async fn groups_where(
        &self,
        tenant: Uuid,
        id: Option<Uuid>,
        after: Option<Uuid>,
        rows: i64,
    ) -> Result<Vec<GroupInfo>> {
        let rows = sqlx::query!(
            r#"SELECT g.id, g.tenant_id, g.name, g.members_send_as,
                      coalesce(array_agg(m.account_id ORDER BY m.account_id) FILTER (WHERE m.account_id IS NOT NULL), '{}')
                          AS "members!: Vec<Uuid>",
                      array(SELECT ad.address FROM addresses ad WHERE ad.group_id = g.id ORDER BY ad.address)
                          AS "addresses!"
               FROM groups g LEFT JOIN group_members m ON m.group_id = g.id
               WHERE g.tenant_id = $1
                 AND ($2::uuid IS NULL OR g.id > $2) AND ($3::uuid IS NULL OR g.id = $3)
               GROUP BY g.id ORDER BY g.id LIMIT $4"#,
            tenant,
            after,
            id,
            rows,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| GroupInfo {
                id: row.id,
                tenant: row.tenant_id,
                name: row.name,
                members: row.members,
                addresses: row.addresses,
                members_send_as: row.members_send_as,
            })
            .collect())
    }
}
