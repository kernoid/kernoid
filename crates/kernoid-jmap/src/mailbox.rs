// SPDX-License-Identifier: AGPL-3.0-or-later
//! `Mailbox/get`, `/query` and `/set` (RFC 8621, 2).

use kernoid_accounts::role::Principal;
use kernoid_mail::sending::LimitError;
use kernoid_mail::{Access, Mail, MailError, MailboxInfo, MailboxUpdate, NewMailbox, Rights, Role};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    method::{Object, Page, Set, SetError, comparators, filter, matches, parents_first},
    request::{Context, MethodError, MethodResult},
    sharing::{Shares, Sharing, refused},
};

impl From<MailError> for SetError {
    fn from(error: MailError) -> Self {
        let kind = match &error {
            MailError::Store(_) | MailError::Blob(_) | MailError::Sending(LimitError::Database(_)) => {
                return Self::internal(&error);
            }
            // RFC 8621, 7.5 and RFC 8620, 5.3.
            MailError::Sending(LimitError::Refused(refusal)) if refusal.blocked => "forbiddenToSend",
            MailError::Sending(_) => "rateLimit",
            MailError::NotFound(_) => "notFound",
            MailError::Invalid(_) | MailError::Exists(_) | MailError::Unparsable => "invalidProperties",
            MailError::MailboxHasChild => "mailboxHasChild",
            MailError::MailboxHasEmail => "mailboxHasEmail",
            MailError::OverQuota => "overQuota",
            MailError::TooLarge { .. } => "tooLarge",
            _ => "forbidden",
        };
        Self::new(kind, error.to_string())
    }
}

const PROPERTIES: [&str; 12] = [
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
    "myRights",
    "isSubscribed",
    "shareWith",
];

/// `myRights` (RFC 8621, 2) from the caller's rights (KPR 0002, 12.2).
fn rights(mailbox: &MailboxInfo, access: &Access) -> Value {
    let inbox = mailbox.role == Some(Role::Inbox);
    let rights = access.mailbox(mailbox.id);
    json!({
        "mayReadItems": rights.contains(Rights::READ),
        "mayAddItems": rights.contains(Rights::INSERT),
        "mayRemoveItems": rights.contains(Rights::DELETE | Rights::EXPUNGE),
        "maySetSeen": rights.contains(Rights::SEEN),
        "maySetKeywords": rights.contains(Rights::WRITE),
        "mayCreateChild": rights.contains(Rights::CREATE),
        "mayRename": rights.contains(Rights::DELETE_MAILBOX),
        "mayDelete": !inbox && rights.contains(Rights::DELETE_MAILBOX),
        "maySubmit": access.send_as,
        "mayShare": rights.contains(Rights::ADMIN),
    })
}

/// The rights a `shareWith` entry shows (RFC 9670, 4; the mailbox rights of RFC 8621, 2, with `mayShare`).
fn share_rights(rights: Rights) -> Value {
    json!({
        "mayReadItems": rights.contains(Rights::READ),
        "mayAddItems": rights.contains(Rights::INSERT),
        "mayRemoveItems": rights.contains(Rights::DELETE | Rights::EXPUNGE),
        "maySetSeen": rights.contains(Rights::SEEN),
        "maySetKeywords": rights.contains(Rights::WRITE),
        "mayCreateChild": rights.contains(Rights::CREATE),
        "mayRename": rights.contains(Rights::DELETE_MAILBOX),
        "mayDelete": rights.contains(Rights::DELETE_MAILBOX),
        "maySubmit": false,
        "mayShare": rights.contains(Rights::ADMIN),
    })
}

/// IMAP rights (RFC 4314) from a `shareWith` entry; seeing the mailbox comes with any right.
fn rights_from_share(value: &Value) -> Option<Rights> {
    let object = value.as_object()?;
    let set = |name: &str| object.get(name).and_then(Value::as_bool).unwrap_or(false);
    let mut rights = Rights::NONE;
    for (name, granted) in [
        ("mayReadItems", Rights::READ),
        ("mayAddItems", Rights::INSERT),
        ("mayRemoveItems", Rights::DELETE | Rights::EXPUNGE),
        ("maySetSeen", Rights::SEEN),
        ("maySetKeywords", Rights::WRITE),
        ("mayCreateChild", Rights::CREATE),
        ("mayRename", Rights::DELETE_MAILBOX),
        ("mayDelete", Rights::DELETE_MAILBOX),
        ("mayShare", Rights::ADMIN),
    ] {
        if set(name) {
            rights |= granted;
        }
    }
    if !rights.is_empty() {
        rights |= Rights::LOOKUP;
    }
    Some(rights)
}

/// The mailboxes of the store the caller may see.
pub(crate) fn visible(mailboxes: Vec<MailboxInfo>, access: &Access) -> Vec<MailboxInfo> {
    mailboxes.into_iter().filter(|mailbox| access.mailbox(mailbox.id).contains(Rights::LOOKUP)).collect()
}

fn object(mailbox: &MailboxInfo, access: &Access, shares: &Shares, properties: &[String]) -> Value {
    let mut out = Map::new();
    for property in properties {
        let value = match property.as_str() {
            "id" => json!(mailbox.id.to_string()),
            "name" => json!(mailbox.name),
            "parentId" => json!(mailbox.parent_id.map(|id| id.to_string())),
            "role" => json!(mailbox.role.map(Role::as_str)),
            "sortOrder" => json!(mailbox.sort_order),
            "totalEmails" => json!(mailbox.total_emails),
            "unreadEmails" => json!(mailbox.unread_emails),
            "totalThreads" => json!(mailbox.total_threads),
            "unreadThreads" => json!(mailbox.unread_threads),
            "myRights" => rights(mailbox, access),
            "isSubscribed" => json!(mailbox.is_subscribed),
            "shareWith" => shares.of(mailbox.id, access.mailbox(mailbox.id).contains(Rights::ADMIN)),
            _ => continue,
        };
        out.insert(property.clone(), value);
    }
    out.insert("id".into(), json!(mailbox.id.to_string()));
    Value::Object(out)
}

fn role(value: &Value) -> Result<Option<Role>, String> {
    match value {
        Value::Null => Ok(None),
        Value::String(role) => Role::parse(role).map(Some).ok_or_else(|| format!("kernoid has no role {role:?}")),
        _ => Err("role is a string or null".into()),
    }
}

impl Context<'_> {
    pub async fn mailbox_get(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let get = self.get(&args)?;
        let properties = get.properties_or(&PROPERTIES);
        let mailboxes = visible(self.jmap.mail().mailboxes(access.owner).await?, &access);
        let state = self.jmap.mail().state(access.owner).await?;
        let shares = if properties.iter().any(|property| property == "shareWith") {
            self.mail_shares(access.owner).await
        } else {
            Shares::default()
        };
        get.choose(
            &mailboxes,
            |mailbox| mailbox.id.to_string(),
            |mailbox| object(mailbox, &access, &shares, &properties),
        )
        .answer("Mailbox/get", access.owner, state)
    }

    /// The grants on single mailboxes of `owner`'s store.
    async fn mail_shares(&self, owner: Uuid) -> Shares {
        let mut shares = Shares::default();
        let Some(identity) = &self.jmap.identity else { return shares };
        for grant in identity.mail_access(owner).await.unwrap_or_default() {
            if let Some(mailbox) = grant.object() {
                shares.add(mailbox, grant.grantee, share_rights(Rights::parse(&grant.rights)));
            }
        }
        shares
    }

    /// Grants on one mailbox. Only the owner shares; sending as the account stays the administrators' (KPR 0002,
    /// 12.2).
    async fn share_mailbox(
        &self,
        mail: &Mail,
        access: &Access,
        mailbox: Uuid,
        sharing: Sharing,
    ) -> Result<(), SetError> {
        let identity = self.grants_keeper()?;
        if !access.owned {
            return Err(SetError::forbidden("only the owner shares a mailbox"));
        }
        let owner = access.owner;
        let existing: Vec<Principal> = identity
            .mail_access(owner)
            .await
            .map_err(refused)?
            .into_iter()
            .filter(|grant| grant.object() == Some(mailbox))
            .map(|grant| grant.grantee)
            .collect();
        let grants = self
            .grants(sharing, owner, &existing, |value| {
                let rights = rights_from_share(value).ok_or_else(|| SetError::invalid("rights are MailboxRights"))?;
                Ok(Some(rights).filter(|rights| !rights.is_empty()))
            })
            .await?;
        // Grants are not the store's: with `ifInState`, a change of the store comes first, which can be refused.
        if mail.expects() {
            mail.update_mailbox(owner, mailbox, MailboxUpdate::default()).await?;
        }
        for (grantee, rights) in grants.set {
            identity.share_own_mail(owner, grantee, Some(mailbox), &rights.letters()).await.map_err(refused)?;
        }
        for grantee in grants.remove {
            identity.unshare_own_mail(owner, grantee, Some(mailbox)).await.map_err(refused)?;
        }
        Ok(())
    }

    pub async fn mailbox_query(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let mut mailboxes = visible(self.jmap.mail().mailboxes(access.owner).await?, &access);
        let filter = filter(&args, &["parentId", "name", "role", "hasAnyRole", "isSubscribed"])?;
        let mut wanted = Vec::with_capacity(mailboxes.len());
        for mailbox in mailboxes.drain(..) {
            let matched = matches(&filter, &mut |key, value| {
                let flag = value.as_bool().unwrap_or(true);
                Ok(match key {
                    "parentId" => mailbox.parent_id == value.as_str().and_then(|id| self.id(id)),
                    "name" => mailbox.name.to_lowercase().contains(&value.as_str().unwrap_or_default().to_lowercase()),
                    "role" => mailbox.role == role(value).map_err(MethodError::invalid)?,
                    "hasAnyRole" => mailbox.role.is_some() == flag,
                    _ => mailbox.is_subscribed == flag,
                })
            })?;
            if matched {
                wanted.push(mailbox);
            }
        }
        for comparator in comparators(&args, &["name", "sortOrder"])?.iter().rev() {
            match comparator.property.as_str() {
                "name" => wanted.sort_by_key(|mailbox| mailbox.name.to_lowercase()),
                _ => wanted.sort_by_key(|mailbox| mailbox.sort_order),
            }
            if !comparator.ascending {
                wanted.reverse();
            }
        }
        let ids: Vec<String> = wanted.iter().map(|mailbox| mailbox.id.to_string()).collect();
        let state = self.jmap.mail().state(access.owner).await?;
        Page::new(&args)?.answer("Mailbox/query", access.owner, state, &ids)
    }

    pub async fn mailbox_set(&mut self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let (mut set, mail) = Set::of_mail(&args, account, self.jmap.mail()).await?;
        for (creation, object) in parents_first(set.creates()) {
            let result = self.create_mailbox(&mail, &access, &object).await;
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let result = self.update_mailbox(&mail, &access, &id, patch).await;
            set.updated(id, result);
        }
        let remove_emails = args.get("onDestroyRemoveEmails").and_then(Value::as_bool).unwrap_or(false);
        for id in set.destroys() {
            let result = async {
                let mailbox = self.id(&id).ok_or(MailError::NotFound("the mailbox"))?;
                if !access.mailbox(mailbox).contains(Rights::DELETE_MAILBOX) {
                    return Err(SetError::forbidden("no right to delete this mailbox"));
                }
                Ok(mail.destroy_mailbox(account, mailbox, remove_emails).await?)
            };
            let result = result.await;
            set.destroyed(id, result);
        }
        set.finish("Mailbox/set", mail.state(account).await?)
    }

    async fn create_mailbox(&self, mail: &Mail, access: &Access, object: &Object) -> Result<Value, SetError> {
        let new = self.new_mailbox(object).map_err(SetError::invalid)?;
        let may = match new.parent_id {
            Some(parent) => access.mailbox(parent).contains(Rights::CREATE),
            None => access.store.contains(Rights::CREATE),
        };
        if !may || (!access.owned && new.role.is_some()) {
            return Err(SetError::forbidden("no right to create this mailbox"));
        }
        let is_subscribed = new.is_subscribed;
        let id = mail.create_mailbox(access.owner, new).await?;
        Ok(json!({
            "id": id.to_string(),
            "totalEmails": 0, "unreadEmails": 0, "totalThreads": 0, "unreadThreads": 0,
            "isSubscribed": is_subscribed,
        }))
    }

    async fn update_mailbox(&self, mail: &Mail, access: &Access, id: &str, mut patch: Object) -> Result<(), SetError> {
        let mailbox = self.id(id).ok_or_else(SetError::not_found)?;
        // Sharing first: `shareWith` and `shareWith/<principal>`.
        if let Some(sharing) = Sharing::take(&mut patch)? {
            self.share_mailbox(mail, access, mailbox, sharing).await?;
            if patch.is_empty() {
                return Ok(());
            }
        }
        let change = self.mailbox_update(&patch).map_err(SetError::invalid)?;
        // Others change a mailbox only with `x`, move it only where they may create, and leave roles and subscriptions
        // to the owner.
        let may = access.owned
            || (access.mailbox(mailbox).contains(Rights::DELETE_MAILBOX)
                && change.role.is_none()
                && change.is_subscribed.is_none()
                && match change.parent_id {
                    Some(Some(parent)) => access.mailbox(parent).contains(Rights::CREATE),
                    Some(None) => access.store.contains(Rights::CREATE),
                    None => true,
                });
        if !may {
            return Err(SetError::forbidden("no right to change this mailbox"));
        }
        Ok(mail.update_mailbox(access.owner, mailbox, change).await?)
    }

    fn new_mailbox(&self, value: &Object) -> Result<NewMailbox, String> {
        let name = value.get("name").and_then(Value::as_str).ok_or("name is required")?.to_owned();
        let parent_id = match value.get("parentId") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) => Some(self.id(id).ok_or("no such parent")?),
            Some(_) => return Err("parentId is a string or null".into()),
        };
        Ok(NewMailbox {
            parent_id,
            name,
            role: role(value.get("role").unwrap_or(&Value::Null))?,
            sort_order: value.get("sortOrder").and_then(Value::as_u64).unwrap_or(0) as u32,
            is_subscribed: value.get("isSubscribed").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    fn mailbox_update(&self, patch: &Object) -> Result<MailboxUpdate, String> {
        let mut update = MailboxUpdate::default();
        for (key, value) in patch {
            match key.as_str() {
                "name" => update.name = Some(value.as_str().ok_or("name is a string")?.to_owned()),
                "parentId" => {
                    update.parent_id = Some(match value.as_str() {
                        Some(id) => Some(self.id(id).ok_or("no such parent")?),
                        None => None,
                    })
                }
                "role" => update.role = Some(role(value)?),
                "sortOrder" => update.sort_order = Some(value.as_u64().ok_or("sortOrder is a number")? as u32),
                "isSubscribed" => update.is_subscribed = Some(value.as_bool().ok_or("isSubscribed is true or false")?),
                other => return Err(format!("{other} cannot be changed")),
            }
        }
        Ok(update)
    }
}

/// The id of a mailbox, as JMAP writes it.
pub(crate) fn mailbox_ids(ids: &[(Uuid, u32)]) -> Value {
    Value::Object(ids.iter().map(|(id, _)| (id.to_string(), Value::Bool(true))).collect())
}
