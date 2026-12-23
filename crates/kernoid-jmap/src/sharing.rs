// SPDX-License-Identifier: AGPL-3.0-or-later
//! `shareWith` (RFC 9670, 4), once for every type that is shared: what a create or a patch says about it – the whole
//! map, or `shareWith/<principal>` one at a time –, checked as a whole before a grant is written. What the rights are,
//! who may give them and where they are kept is the type's.

use std::collections::{HashMap, HashSet};

use kernoid_accounts::{Identity, IdentityError, role::Principal};
use kernoid_groupware::{Groupware, Level};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    method::{Object, SetError},
    request::Context,
};

/// The grants on the objects of an account, as `shareWith` shows them: object → principal id → rights.
#[derive(Default)]
pub(crate) struct Shares(HashMap<Uuid, Object>);

impl Shares {
    pub fn add(&mut self, object: Uuid, grantee: Principal, rights: Value) {
        self.0.entry(object).or_default().insert(principal_id(grantee).to_string(), rights);
    }

    /// `shareWith` of an object: `null` when it is shared with nobody – or `shown` is false: only who may share sees
    /// with whom it is shared.
    pub fn of(&self, object: Uuid, shown: bool) -> Value {
        self.0.get(&object).filter(|_| shown).map_or(Value::Null, |grants| Value::Object(grants.clone()))
    }
}

fn principal_id(principal: Principal) -> Uuid {
    match principal {
        Principal::Account(id) | Principal::Group(id) => id,
    }
}

/// What a patch asks for.
pub(crate) struct Sharing {
    wanted: Vec<(String, Value)>,
    /// The whole map: grants it does not name end.
    whole: bool,
}

/// The grants to write: all of them checked.
pub(crate) struct Grants<R> {
    pub set: Vec<(Principal, R)>,
    pub remove: Vec<Principal>,
}

impl Sharing {
    /// Whether it names nobody: on a new object that says nothing.
    pub fn is_empty(&self) -> bool {
        self.wanted.is_empty()
    }

    /// Takes what a patch or a new object says about sharing out of it.
    pub fn take(patch: &mut Object) -> Result<Option<Self>, SetError> {
        let keys: Vec<String> = patch.keys().filter(|key| key.starts_with("shareWith/")).cloned().collect();
        let mut wanted = Vec::with_capacity(keys.len());
        for key in keys {
            let value = patch.remove(&key).unwrap_or_default();
            wanted.push((key["shareWith/".len()..].to_owned(), value));
        }
        match patch.remove("shareWith") {
            None if wanted.is_empty() => Ok(None),
            None => Ok(Some(Self { wanted, whole: false })),
            Some(_) if !wanted.is_empty() => {
                Err(SetError::new("invalidPatch", "shareWith as a whole or one principal at a time"))
            }
            Some(Value::Null) => Ok(Some(Self { wanted, whole: true })),
            Some(Value::Object(map)) => Ok(Some(Self { wanted: map.into_iter().collect(), whole: true })),
            Some(_) => Err(SetError::invalid("shareWith is an object or null")),
        }
    }
}

impl Context<'_> {
    /// The identity, which keeps the grants.
    pub fn grants_keeper(&self) -> Result<&Identity, SetError> {
        self.jmap.identity.as_ref().ok_or_else(|| SetError::forbidden("sharing is not available here"))
    }

    /// What `sharing` changes on an object of `owner` that is shared with `existing` now. `rights` reads one entry –
    /// `None` when it gives no right, which ends the grant as `null` does.
    pub async fn grants<R>(
        &self,
        sharing: Sharing,
        owner: Uuid,
        existing: &[Principal],
        rights: impl Fn(&Value) -> Result<Option<R>, SetError>,
    ) -> Result<Grants<R>, SetError> {
        let identity = self.grants_keeper()?;
        let mut grants = Grants { set: Vec::new(), remove: Vec::new() };
        let mut named = HashSet::new();
        for (principal, value) in sharing.wanted {
            let id = Uuid::parse_str(&principal).map_err(|_| SetError::invalid("shareWith names principals"))?;
            // Whom it is shared with already stays nameable, whatever an administrator gave the grant to.
            let grantee = match existing.iter().find(|grantee| principal_id(**grantee) == id) {
                Some(grantee) => *grantee,
                None => identity
                    .principal(self.caller.tenant, id)
                    .await
                    .map_err(refused)?
                    .ok_or_else(|| SetError::invalid(format!("{principal} is no person or group of the tenant")))?,
            };
            if grantee == Principal::Account(owner) {
                return Err(SetError::invalid("the owner is not in shareWith"));
            }
            named.insert(grantee);
            match if value.is_null() { None } else { rights(&value)? } {
                Some(rights) => grants.set.push((grantee, rights)),
                None if existing.contains(&grantee) => grants.remove.push(grantee),
                None => {}
            }
        }
        if sharing.whole {
            grants.remove.extend(existing.iter().filter(|grantee| !named.contains(grantee)));
        }
        Ok(grants)
    }
}

/// What a level allows, as `myRights` and `shareWith` say it; the second argument is whether it is the owner.
type RightsOf = fn(Option<Level>, bool) -> Value;

/// The level whose rights are those of `value` – a set of rights that is no level's cannot be given (KPR 0004, 9).
/// Members that are missing are false.
fn level_from(value: &Value, rights_of: RightsOf, levels: &[Level]) -> Result<Option<Level>, SetError> {
    let mut rights = rights_of(None, false);
    for (name, may) in value.as_object().ok_or_else(|| SetError::invalid("rights are an object"))? {
        match rights.get_mut(name) {
            Some(right) if may.is_boolean() => *right = may.clone(),
            _ => return Err(SetError::invalid(format!("{name} is no right that can be given"))),
        }
    }
    if rights == rights_of(None, false) {
        return Ok(None);
    }
    let level = levels.iter().copied().find(|level| rights_of(Some(*level), false) == rights);
    level.map(Some).ok_or_else(|| SetError::invalid("these rights together are none of the levels that are shared"))
}

/// Calendars and address books (KPR 0004, 9): shared at a level, by their owner and by who has `admin` on them.
impl Context<'_> {
    /// Whom `owner`'s collections are shared with, if `shareWith` is among the properties asked for.
    pub async fn collection_shares(&self, owner: Uuid, properties: &[String], rights_of: RightsOf) -> Shares {
        let mut shares = Shares::default();
        let Some(identity) = self.jmap.identity.as_ref().filter(|_| properties.iter().any(|p| p == "shareWith")) else {
            return shares;
        };
        for grant in identity.collection_access(owner, None).await.unwrap_or_default() {
            let rights = rights_of(Level::parse(&grant.rights), false);
            // Who may only see when the owner is busy has no right to a task list, and is not shown there.
            if let Some(collection) = grant.object().filter(|_| rights != rights_of(None, false)) {
                shares.add(collection, grant.grantee, rights);
            }
        }
        shares
    }

    pub async fn collection_levels(
        &self,
        sharing: Sharing,
        owner: Uuid,
        existing: &[Principal],
        rights_of: RightsOf,
        levels: &[Level],
    ) -> Result<Grants<Level>, SetError> {
        self.grants(sharing, owner, existing, |value| level_from(value, rights_of, levels)).await
    }

    /// Writes grants on a collection, and that it changed: who reads its `shareWith` sees the new one.
    pub async fn write_collection_levels(
        &self,
        groupware: &Groupware,
        owner: Uuid,
        collection: Uuid,
        grants: Grants<Level>,
    ) -> Result<(), SetError> {
        let identity = self.grants_keeper()?;
        let user = self.caller.account;
        // Grants are not the store's: with `ifInState`, a change of the store comes first, which can be refused.
        if groupware.mail().expects() {
            groupware.touch_collection(owner, collection).await?;
        }
        for (grantee, level) in grants.set {
            identity.share_collection(user, owner, collection, grantee, level.as_str()).await.map_err(refused)?;
        }
        // Last, as who shares may be ending its own grant.
        for grantee in grants.remove {
            identity.unshare_collection(user, owner, collection, grantee).await.map_err(refused)?;
        }
        Ok(groupware.touch_collection(owner, collection).await?)
    }

    pub async fn share_collection(
        &self,
        groupware: &Groupware,
        owner: Uuid,
        collection: Uuid,
        sharing: Sharing,
        rights_of: RightsOf,
        levels: &[Level],
    ) -> Result<(), SetError> {
        let existing: Vec<Principal> = self
            .grants_keeper()?
            .user_collection_access(self.caller.account, owner, collection)
            .await
            .map_err(refused)?
            .into_iter()
            .map(|grant| grant.grantee)
            .collect();
        let grants = self.collection_levels(sharing, owner, &existing, rights_of, levels).await?;
        self.write_collection_levels(groupware, owner, collection, grants).await
    }
}

/// What the identity refused about a grant.
pub(crate) fn refused(error: IdentityError) -> SetError {
    match error.cause() {
        IdentityError::Refused(_) | IdentityError::NotFound(_) => SetError::invalid(error.to_string()),
        IdentityError::Store(_) => SetError::internal(&error),
        other => SetError::forbidden(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn take(patch: Value) -> (Object, Result<Option<Sharing>, SetError>) {
        let mut patch = patch.as_object().unwrap().clone();
        let sharing = Sharing::take(&mut patch);
        (patch, sharing)
    }

    #[test]
    fn only_the_rights_of_a_level_can_be_given() {
        fn rights(level: Option<Level>, owned: bool) -> Value {
            let at_least = |wanted: Level| level.is_some_and(|level| level >= wanted);
            json!({ "mayRead": at_least(Level::Read), "mayWrite": at_least(Level::Write), "mayDelete": owned })
        }
        let level = |value: Value| level_from(&value, rights, &[Level::Read, Level::Write]);
        assert_eq!(level(json!({ "mayRead": true })), Ok(Some(Level::Read)));
        assert_eq!(level(json!({ "mayRead": true, "mayWrite": true, "mayDelete": false })), Ok(Some(Level::Write)));
        assert_eq!(level(json!({ "mayRead": false })), Ok(None));
        assert_eq!(level(json!({})), Ok(None));
        for refused in [
            json!({ "mayWrite": true }),
            json!({ "mayRead": true, "mayDelete": true }),
            json!({ "mayRead": "yes" }),
            json!({ "mayRead": true, "mayFly": true }),
            json!([]),
        ] {
            assert!(level(refused).is_err());
        }
    }

    #[test]
    fn a_patch_shares_as_a_whole_or_one_at_a_time() {
        let (rest, sharing) = take(json!({ "name": "x" }));
        assert!(rest.contains_key("name") && sharing.unwrap().is_none());
        let (rest, sharing) = take(json!({ "name": "x", "shareWith/a": {}, "shareWith/b": null }));
        let sharing = sharing.unwrap().unwrap();
        assert!(rest.len() == 1 && !sharing.whole && sharing.wanted.len() == 2);
        assert_eq!(sharing.wanted[0].0, "a");
        let sharing = take(json!({ "shareWith": null })).1.unwrap().unwrap();
        assert!(sharing.whole && sharing.wanted.is_empty());
        assert!(take(json!({ "shareWith": { "a": {} }, "shareWith/b": null })).1.is_err());
        assert!(take(json!({ "shareWith": [] })).1.is_err());
    }
}
