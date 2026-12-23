// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP Sharing's principals (RFC 9670, 2; KPR 0005, 8): the people and groups of the caller's tenant, so that a
//! program can find whom to share with. Read-only: `Principal/get` and `Principal/query`. A group names its members'
//! accounts in kernoid's `kernoid:members` – what an app needs to make each of them a member of a vault on a space
//! (KPR 0006, 10).

use kernoid_accounts::Identity;
use serde_json::{Value, json};

use crate::{
    method::{Object, Page, account_id, account_not_found, comparators, filter, matches},
    request::{Context, MethodError, MethodResult},
};

/// A principal: a person's account or a group.
struct Principal {
    id: String,
    kind: &'static str,
    name: String,
    email: Option<String>,
    /// A group's members, by their accounts' ids.
    members: Option<Vec<String>>,
}

impl Principal {
    fn object(&self) -> Value {
        json!({
            "id": self.id,
            "type": self.kind,
            "name": self.name,
            "description": null,
            "email": self.email,
            "timeZone": null,
            "capabilities": {},
            "accounts": null,
            "kernoid:members": self.members,
        })
    }
}

/// The people and groups of the tenant – not shared mailboxes, drives or service accounts, which nobody is.
async fn principals(identity: &Identity, tenant: uuid::Uuid) -> Result<Vec<Principal>, MethodError> {
    let mut out: Vec<Principal> = identity
        .accounts(tenant)
        .await
        .map_err(MethodError::server_fail)?
        .into_iter()
        .filter(|account| account.active && !account.shared && !account.drive && !account.service)
        .map(|account| Principal {
            id: account.id.to_string(),
            kind: "individual",
            name: account.display_name,
            email: Some(account.address).filter(|address| !address.is_empty()),
            members: None,
        })
        .collect();
    out.extend(identity.groups(tenant).await.map_err(MethodError::server_fail)?.into_iter().map(|group| Principal {
        id: group.id.to_string(),
        kind: "group",
        name: group.name,
        email: group.addresses.first().cloned(),
        members: Some(group.members.iter().map(ToString::to_string).collect()),
    }));
    out.sort_by_key(|principal| principal.name.to_lowercase());
    Ok(out)
}

impl Context<'_> {
    fn directory(&self, args: &Object) -> Result<&Identity, MethodError> {
        let identity =
            self.jmap.identity.as_ref().ok_or_else(|| MethodError::new("unknownMethod", "no principals here"))?;
        // Principals are in the caller's own account.
        if account_id(args)? != self.caller.account {
            return Err(account_not_found());
        }
        Ok(identity)
    }

    pub async fn principal_get(&self, args: Object) -> MethodResult {
        let all = principals(self.directory(&args)?, self.caller.tenant).await?;
        self.get(&args)?.choose(all, |principal| principal.id.clone(), Principal::object).answer(
            "Principal/get",
            self.caller.account,
            "0",
        )
    }

    pub async fn principal_query(&self, args: Object) -> MethodResult {
        let identity = self.directory(&args)?;
        let filter = filter(&args, &["name", "email", "text", "type"])?;
        comparators(&args, &[])?;
        let has = |text: Option<&str>, value: &Value| {
            let wanted = value.as_str().unwrap_or_default().to_lowercase();
            text.is_some_and(|text| text.to_lowercase().contains(&wanted))
        };
        let mut ids = Vec::new();
        for principal in principals(identity, self.caller.tenant).await? {
            let (name, email) = (Some(principal.name.as_str()), principal.email.as_deref());
            let matched = matches(&filter, &mut |key, value| {
                Ok(match key {
                    "name" => has(name, value),
                    "email" => has(email, value),
                    "text" => has(name, value) || has(email, value),
                    _ => value.as_str() == Some(principal.kind),
                })
            })?;
            if matched {
                ids.push(principal.id);
            }
        }
        Page::new(&args)?.with_total().answer("Principal/query", self.caller.account, "0", &ids)
    }
}
