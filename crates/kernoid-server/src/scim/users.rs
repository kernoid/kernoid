// SPDX-License-Identifier: AGPL-3.0-or-later
//! Users: the accounts of people of the tenant.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use kernoid_accounts::{
    Address, Identity, IdentityError,
    account::{AccountUpdate, NewAccount},
    provisioning::{ScimClient, ScimUser},
    version::Versioned,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    Body, Scim, bad, body,
    draft::{Draft, operations},
    expected, id, identity_error, known, meta_json, resource,
    returned::Selection,
    schema::{Kind, USER},
};
use crate::AppState;

pub(super) fn user_json(user: &ScimUser, base: &str) -> Value {
    let emails: Vec<Value> = user
        .addresses
        .iter()
        .map(|address| json!({ "value": address, "type": "work", "primary": address == &user.account.address }))
        .collect();
    let mut value = json!({
        "schemas": [USER],
        "id": user.account.id.to_string(),
        "userName": user.account.address,
        "displayName": user.account.display_name,
        "name": { "formatted": user.account.display_name },
        "emails": emails,
        "active": user.account.active,
        "meta": meta_json("User", format!("{base}/Users/{}", user.account.id), &user.meta),
    });
    if let Some(external) = &user.external_id {
        value["externalId"] = json!(external);
    }
    value
}

pub(crate) async fn get_user(
    State(state): State<AppState>,
    Scim(client, base): Scim,
    shown: Selection,
    Path(user): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let user = state.identity.scim_user(client.tenant, id(&user)?).await.map_err(identity_error)?;
    let thing = Versioned::whole_account(user.account.id);
    Ok(known(&headers, &thing, &user.meta)
        .unwrap_or_else(|| resource(StatusCode::OK, user_json(&user, &base), &user.meta, &shown)))
}

pub(crate) async fn create_user(
    State(state): State<AppState>,
    Scim(client, base): Scim,
    shown: Selection,
    bytes: Body,
) -> Result<Response, Response> {
    let draft = Draft::of_body(Kind::User, &body(bytes)?)?;
    let Some(user_name) = draft.text("userName") else { return Err(bad("userName is required")) };
    let identity = &state.identity;
    let created = async {
        let login = login_name(user_name)?;
        let (address, username) = match &login {
            LoginName::Address(address) => (Some(address), None),
            LoginName::Username(username) => (None, Some(username.as_str())),
        };
        let aliases = match address {
            Some(_) => identity.scim_aliases(client.tenant, emails(&draft)).await?,
            None => Vec::new(),
        };
        let name = draft.person_name().unwrap_or_else(|| user_name.trim().to_owned());
        let new = NewAccount {
            display_name: &name,
            address,
            aliases,
            username,
            password: draft.text("password"),
            external_id: draft.text("externalId"),
            inactive: draft.value("active") == Some(&Value::Bool(false)),
            ..NewAccount::default()
        };
        let account = identity.create_account(client.tenant, &new, &client.creator()).await?;
        identity.scim_user(client.tenant, account).await
    };
    let user = created.await.map_err(identity_error)?;
    Ok(resource(StatusCode::CREATED, user_json(&user, &base), &user.meta, &shown))
}

/// What a `userName` is.
enum LoginName {
    Address(Address),
    Username(String),
}

/// An address, or a username – which never has an `@`.
fn login_name(name: &str) -> Result<LoginName, IdentityError> {
    if name.contains('@') {
        Address::parse(name).map(LoginName::Address).map_err(|error| IdentityError::Refused(error.to_string()))
    } else {
        Ok(LoginName::Username(name.to_owned()))
    }
}

/// The addresses among a user's `emails`.
fn emails(draft: &Draft) -> Vec<Address> {
    draft.values("emails").filter_map(|address| Address::parse(address).ok()).collect()
}

/// What a PUT or PATCH changes of a user.
#[derive(Default)]
struct UserChange {
    user_name: Option<String>,
    display_name: Option<String>,
    active: Option<bool>,
    external_id: Option<Option<String>>,
    password: Option<String>,
    emails: Vec<Address>,
}

impl UserChange {
    /// What the request says something about; the rest stays.
    fn of(draft: &Draft) -> Self {
        Self {
            user_name: draft.text("userName").map(str::to_owned),
            display_name: draft.person_name(),
            active: draft.value("active").and_then(Value::as_bool),
            external_id: draft.said("externalId").then(|| draft.text("externalId").map(str::to_owned)),
            password: draft.text("password").map(str::to_owned),
            emails: emails(draft),
        }
    }

    /// Makes the change in one command, by `identity` – which carries the version the client expects.
    async fn apply(
        self,
        state: &AppState,
        identity: Identity,
        client: &ScimClient,
        account: Uuid,
    ) -> Result<(), IdentityError> {
        let creator = client.creator();
        let current = state.identity.scim_user(client.tenant, account).await?;
        // The login name as it was shown changes nothing.
        let (primary_address, username) = match self
            .user_name
            .as_deref()
            .filter(|name| !name.trim().eq_ignore_ascii_case(&current.account.address))
        {
            Some(name) => match login_name(name)? {
                LoginName::Address(address) => ((current.account.address != address.as_str()).then_some(address), None),
                LoginName::Username(username) => (None, Some(username)),
            },
            None => (None, None),
        };
        // An account without an address of its own has no aliases either.
        let add_aliases = if current.account.native || primary_address.is_some() {
            state.identity.scim_aliases(client.tenant, self.emails).await?
        } else {
            Vec::new()
        };
        // Restricted (KPR 0020) is not deactivated: what the directory says holds once the restriction ends.
        let deactivated = state.identity.account_deactivated(account).await?;
        let change = AccountUpdate {
            display_name: self.display_name,
            primary_address,
            new_address: true,
            external_id: self.external_id,
            active: self.active.filter(|active| *active == deactivated),
            password: self.password,
            add_aliases,
            username,
            ..AccountUpdate::default()
        };
        // The login name is one of these: whoever sets it can have a new password sent to it.
        let identity = if change.touches_access() { identity.scim_over(client, account) } else { identity };
        identity.update_account(account, &change, &creator).await
    }
}

pub(crate) async fn replace_user(
    State(state): State<AppState>,
    Scim(client, base): Scim,
    shown: Selection,
    Path(user): Path<String>,
    headers: HeaderMap,
    bytes: Body,
) -> Result<Response, Response> {
    let account = id(&user)?;
    let draft = Draft::of_body(Kind::User, &body(bytes)?)?;
    if draft.text("userName").is_none() {
        return Err(bad("userName is required"));
    }
    let mut change = UserChange::of(&draft);
    // A directory that no longer names its identifier takes it back.
    change.external_id = Some(change.external_id.flatten());
    answer(&state, &client, &base, &shown, &headers, account, change).await
}

pub(crate) async fn patch_user(
    State(state): State<AppState>,
    Scim(client, base): Scim,
    shown: Selection,
    Path(user): Path<String>,
    headers: HeaderMap,
    bytes: Body,
) -> Result<Response, Response> {
    let account = id(&user)?;
    let operations = operations(&body(bytes)?)?;
    let current = state.identity.scim_user(client.tenant, account).await.map_err(identity_error)?;
    let draft = Draft::patched(Kind::User, user_json(&current, &base), &operations)?;
    let mut change = UserChange::of(&draft);
    if draft.said("displayName") && change.display_name.is_none() {
        // Without a name of its own an account is called as it logs in, as when it is created.
        change.display_name = Some(change.user_name.clone().unwrap_or(current.account.address));
    }
    answer(&state, &client, &base, &shown, &headers, account, change).await
}

/// Makes the change and shows the user as it is then.
async fn answer(
    state: &AppState,
    client: &ScimClient,
    base: &str,
    shown: &Selection,
    headers: &HeaderMap,
    account: Uuid,
    change: UserChange,
) -> Result<Response, Response> {
    let identity = expected(&state.identity, client, headers, Versioned::whole_account(account));
    let changed = async {
        change.apply(state, identity, client, account).await?;
        state.identity.scim_user(client.tenant, account).await
    };
    let user = changed.await.map_err(identity_error)?;
    Ok(resource(StatusCode::OK, user_json(&user, base), &user.meta, shown))
}

/// Deactivates the account and ends its sessions – kernoid does not delete accounts on a directory's word.
pub(crate) async fn delete_user(
    State(state): State<AppState>,
    Scim(client, _): Scim,
    Path(user): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Response> {
    let account = id(&user)?;
    let identity = expected(&state.identity, &client, &headers, Versioned::whole_account(account));
    let change = UserChange { active: Some(false), ..UserChange::default() };
    change.apply(&state, identity, &client, account).await.map_err(identity_error)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
