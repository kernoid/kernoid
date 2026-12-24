// SPDX-License-Identifier: AGPL-3.0-or-later
//! `TaskList/get` and `/set` (KPR 0004, 11 and 14). The owner's name, colour, order, visibility, time zone and default
//! alerts are the collection's; each other person has their own.

use std::collections::HashSet;

use kernoid_groupware::{
    CalendarInfo, CalendarUpdate, Groupware, GroupwareError, Level, ListPersonal, NewCalendar, Side,
};
use kernoid_pim::task;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Tasks, difference, set::invalid};
use crate::{
    js,
    method::{Object, Set, SetError},
    request::{Context, MethodResult},
    sharing::{Shares, Sharing},
};

const PROPERTIES: [&str; 14] = [
    "id",
    "name",
    "description",
    "color",
    "sortOrder",
    "isSubscribed",
    "isVisible",
    "isDefault",
    "defaultAlertsWithTime",
    "defaultAlertsWithoutTime",
    "timeZone",
    "shareWith",
    "myRights",
    "kernoid:collectionKey",
];
const MAX_SORT_ORDER: u64 = (1 << 31) - 1;

/// What a level allows in a task list.
fn list_rights(level: Option<Level>, owned: bool) -> Value {
    let at_least = |wanted: Level| level.is_some_and(|level| level >= wanted);
    json!({
        "mayReadItems": at_least(Level::Read),
        "mayWrite": at_least(Level::Write),
        "mayUpdatePrivate": at_least(Level::Read),
        "mayShare": at_least(Level::Admin),
        "mayDelete": owned,
    })
}

/// The levels a task list is shared at. `rsvp` allows what `read` does here and is written as it.
const LIST_LEVELS: [Level; 3] = [Level::Read, Level::Write, Level::Admin];

fn list_object(list: &CalendarInfo, tasks: &Tasks, shares: &Shares, properties: &[String]) -> Object {
    let alerts = |key: &str| {
        let alerts = list.task_alerts.as_ref().and_then(|alerts| alerts.get(key));
        alerts.filter(|alerts| alerts.as_object().is_some_and(|alerts| !alerts.is_empty())).cloned()
    };
    let mut out = Object::new();
    for property in properties {
        let value = match property.as_str() {
            "name" => json!(list.name),
            "description" => json!(list.description),
            "color" => json!(list.color),
            "sortOrder" => json!(list.sort_order.max(0)),
            "isSubscribed" => json!(list.is_subscribed),
            "isVisible" => json!(list.is_visible),
            "isDefault" => json!(list.is_default_tasks && tasks.owned()),
            "defaultAlertsWithTime" => json!(alerts("withTime")),
            "defaultAlertsWithoutTime" => json!(alerts("withoutTime")),
            "timeZone" => json!(list.timezone),
            "shareWith" => shares.of(list.id, tasks.access.allows(list.id, Level::Admin)),
            "myRights" => list_rights(tasks.access.level(list.id), tasks.owned()),
            // Encrypted (KPR 0006, 7): the collection's public key; its entries are `SealedItem`s.
            "kernoid:collectionKey" => crate::openpgp::b64_or_null(list.collection_key.as_deref()),
            _ => continue,
        };
        out.insert(property.clone(), value);
    }
    out.insert("id".into(), json!(list.id.to_string()));
    out
}

/// What a create or a patch says about a list, each `None` if nothing.
#[derive(Default)]
struct Wanted {
    name: Option<String>,
    description: Option<Option<String>>,
    color: Option<Option<String>>,
    sort_order: Option<i64>,
    is_subscribed: Option<bool>,
    is_visible: Option<bool>,
    time_zone: Option<Option<String>>,
    alerts: Option<Value>,
}

impl Wanted {
    /// Reads the properties `changed`, `list` being the whole list as it shall be; `others` are the ids of the default
    /// alerts of the other lists.
    fn new(changed: &Object, list: &Object, others: &HashSet<String>) -> Result<Self, SetError> {
        fn text(key: &str, value: &Value) -> Result<Option<String>, SetError> {
            match value {
                Value::Null => Ok(None),
                Value::String(text) => Ok(Some(text.clone())),
                _ => Err(invalid(key, "a string or null")),
            }
        }
        let flag = |key: &str, value: &Value| value.as_bool().ok_or_else(|| invalid(key, "true or false"));
        let mut wanted = Self::default();
        for (key, value) in changed {
            match key.as_str() {
                "name" => {
                    let name = text(key, value)?.filter(|name| !name.trim().is_empty());
                    wanted.name = Some(name.ok_or_else(|| invalid(key, "a name is needed"))?);
                }
                "description" => wanted.description = Some(text(key, value)?),
                "color" => wanted.color = Some(text(key, value)?),
                "timeZone" => {
                    let zone = text(key, value)?;
                    if zone.as_deref().is_some_and(|zone| kernoid_pim::tz::iana(zone).is_none()) {
                        return Err(invalid(key, "a time zone of the IANA database"));
                    }
                    wanted.time_zone = Some(zone);
                }
                "sortOrder" => {
                    let order = value.as_u64().filter(|order| *order <= MAX_SORT_ORDER);
                    wanted.sort_order =
                        Some(order.ok_or_else(|| invalid(key, "an integer from 0 to 2147483647"))? as i64);
                }
                "isSubscribed" => wanted.is_subscribed = Some(flag(key, value)?),
                "isVisible" => wanted.is_visible = Some(flag(key, value)?),
                "defaultAlertsWithTime" | "defaultAlertsWithoutTime" => wanted.alerts = Some(alerts(list, others)?),
                _ => return Err(invalid(key, "it cannot be set")),
            }
        }
        Ok(wanted)
    }
}

/// The default alerts of a list as they are stored, checked (the draft, 3): each an Alert, none at a fixed time, no id
/// twice in the account.
fn alerts(list: &Object, others: &HashSet<String>) -> Result<Value, SetError> {
    let mut known = others.clone();
    let mut out = json!({});
    for (property, stored) in [("defaultAlertsWithTime", "withTime"), ("defaultAlertsWithoutTime", "withoutTime")] {
        let alerts = match list.get(property) {
            None | Some(Value::Null) => continue,
            Some(Value::Object(alerts)) => alerts,
            Some(_) => return Err(invalid(property, "an object or null")),
        };
        for (id, alert) in alerts {
            let alert = alert.as_object().ok_or_else(|| invalid(property, "an alert is an object"))?;
            task::check_alert(alert).map_err(|reason| invalid(property, reason))?;
            if alert.get("trigger").and_then(|trigger| trigger.get("offset")).is_none() {
                return Err(invalid(property, "a default alert is relative to the task"));
            }
            if !known.insert(id.clone()) {
                return Err(invalid(property, format!("the id {id} is already a default alert's")));
            }
        }
        if !alerts.is_empty() {
            out[stored] = json!(alerts);
        }
    }
    Ok(if out.as_object().is_some_and(Object::is_empty) { Value::Null } else { out })
}

/// The ids of the default alerts of all lists but one.
fn alert_ids(tasks: &Tasks, but: Option<Uuid>) -> HashSet<String> {
    tasks
        .lists
        .iter()
        .filter(|list| Some(list.id) != but)
        .filter_map(|list| list.task_alerts.as_ref()?.as_object())
        .flat_map(|alerts| alerts.values())
        .filter_map(Value::as_object)
        .flat_map(|alerts| alerts.keys().cloned())
        .collect()
}

impl Context<'_> {
    pub async fn task_list_get(&self, args: Object) -> MethodResult {
        let tasks = self.task_access(&args).await?;
        let state = self.groupware()?.state(tasks.owner).await?;
        let get = self.get(&args)?;
        let properties = get.properties_or(&PROPERTIES);
        let shares = self.collection_shares(tasks.owner, &properties, list_rights).await;
        get.choose(
            &tasks.lists,
            |list| list.id.to_string(),
            |list| Value::Object(list_object(list, &tasks, &shares, &properties)),
        )
        .answer("TaskList/get", tasks.owner, state)
    }

    pub async fn task_list_set(&mut self, args: Object) -> MethodResult {
        let mut tasks = self.task_access(&args).await?;
        let owner = tasks.owner;
        let (mut set, groupware) = Set::of_groupware(&args, owner, self.groupware()?).await?;
        let default = |tasks: &Tasks| tasks.lists.iter().find(|list| list.is_default_tasks).map(|list| list.id);
        let default_before = default(&tasks).filter(|_| tasks.owned());
        for (creation, object) in set.creates() {
            let result = self.create_list(&groupware, &tasks, object).await;
            if result.is_ok() {
                tasks = self.task_access_of(owner).await?;
            }
            set.created(&mut self.created, creation, result);
        }
        for (id, patch) in set.updates() {
            let result = self.update_list(&groupware, &tasks, &id, patch).await;
            if result.is_ok() {
                tasks = self.task_access_of(owner).await?;
            }
            set.updated(id, result);
        }
        let remove = args.get("onDestroyRemoveTasks").and_then(Value::as_bool).unwrap_or(false);
        for id in set.destroys() {
            let result = match self.id(&id).filter(|id| tasks.list(*id).is_some()) {
                None => Err(SetError::not_found()),
                Some(_) if !tasks.owned() => Err(SetError::forbidden("only the owner destroys task lists")),
                Some(list) => {
                    groupware.destroy_side(tasks.viewer(), list, Side::Tasks, remove).await.map_err(|error| match error
                    {
                        GroupwareError::NotEmpty => SetError::of("taskListHasTask"),
                        error => error.into(),
                    })
                }
            };
            set.destroyed(id, result);
        }
        // Only if all of it worked; what cannot be the default is not an error (the draft, 3.3).
        if let Some(target) = args.get("onSuccessSetIsDefault").and_then(Value::as_str)
            && set.all_worked()
            && let Some(list) = self.id(target).filter(|_| tasks.owned())
            && Some(list) != default_before
        {
            let update = CalendarUpdate { is_default_tasks: Some(true), ..CalendarUpdate::default() };
            if groupware.update_calendar(owner, list, update).await.is_ok() {
                set.also_changed(&list.to_string(), "isDefault", json!(true));
                if let Some(before) = default_before.filter(|before| !set.is_destroyed(&before.to_string())) {
                    set.also_changed(&before.to_string(), "isDefault", json!(false));
                }
            }
        }
        set.finish("TaskList/set", groupware.state(owner).await?)
    }

    async fn create_list(&self, groupware: &Groupware, tasks: &Tasks, mut object: Object) -> Result<Value, SetError> {
        let owner = tasks.owner;
        if !tasks.owned() {
            return Err(SetError::forbidden("only the owner creates task lists"));
        }
        let levels = match Sharing::take(&mut object)? {
            Some(sharing) => Some(self.collection_levels(sharing, owner, &[], list_rights, &LIST_LEVELS).await?),
            None => None,
        };
        let encrypted: Object = object.remove_entry("kernoid:newEncrypted").into_iter().collect();
        // What has a default may be left out or null.
        object.retain(|key, value| key == "name" || !value.is_null());
        object.entry("name").or_insert(Value::Null);
        let wanted = Wanted::new(&object, &object, &alert_ids(tasks, None))?;
        let new = NewCalendar {
            name: wanted.name.unwrap_or_default(),
            description: wanted.description.flatten(),
            color: wanted.color.flatten(),
            sort_order: wanted.sort_order.unwrap_or(0),
            timezone: wanted.time_zone.flatten(),
            components: vec![Side::Tasks.component().into()],
            ..NewCalendar::default()
        };
        let keys = crate::openpgp::new_encrypted(&encrypted)?;
        let id = groupware.create_calendar(owner, new).await?;
        let id = crate::openpgp::seal_new(groupware, owner, self.caller.account, id, keys).await?;
        let rest = CalendarUpdate {
            is_subscribed: wanted.is_subscribed.filter(|on| !on),
            is_visible: wanted.is_visible.filter(|on| !on),
            task_alerts: wanted.alerts.filter(|alerts| !alerts.is_null()).map(Some),
            ..CalendarUpdate::default()
        };
        if rest.is_subscribed.is_some() || rest.is_visible.is_some() || rest.task_alerts.is_some() {
            groupware.update_calendar(owner, id, rest).await?;
        }
        if let Some(levels) = levels {
            self.write_collection_levels(groupware, owner, id, levels).await?;
        }
        Ok(json!({ "id": id.to_string(), "isDefault": false, "myRights": list_rights(Some(Level::Admin), true) }))
    }

    async fn update_list(
        &self,
        groupware: &Groupware,
        tasks: &Tasks,
        id: &str,
        mut patch: Object,
    ) -> Result<(), SetError> {
        let id = self.id(id).ok_or_else(SetError::not_found)?;
        let list = tasks.list(id).ok_or_else(SetError::not_found)?;
        let sharing = Sharing::take(&mut patch)?;
        let properties: Vec<String> =
            PROPERTIES.iter().filter(|property| **property != "shareWith").map(|p| (*p).to_owned()).collect();
        let before = list_object(list, tasks, &Shares::default(), &properties);
        let mut after = before.clone();
        js::patch(&mut after, &patch).map_err(|error| SetError::new("invalidPatch", error))?;
        let mut changed = difference(&before, &after);
        // What the patch removes has its default again; an unknown property is refused although it changes nothing.
        for (key, _) in patch.iter().filter(|(key, value)| value.is_null() && !key.contains('/')) {
            if before.contains_key(key) {
                continue;
            }
            changed.insert(key.clone(), Value::Null);
        }
        for (key, default) in
            [("sortOrder", json!(0)), ("isVisible", json!(true)), ("isSubscribed", json!(tasks.owned()))]
        {
            if changed.get(key).is_some_and(Value::is_null) {
                changed.insert(key.into(), default);
            }
        }
        let wanted = Wanted::new(&changed, &after, &alert_ids(tasks, Some(id)))?;
        let admin = tasks.access.allows(id, Level::Admin);
        if (sharing.is_some() || wanted.description.is_some()) && !admin {
            return Err(SetError::forbidden("this needs the right to share the task list"));
        }
        if let Some(sharing) = sharing {
            self.share_list(groupware, tasks.owner, id, sharing).await?;
        }
        if changed.is_empty() {
            return Ok(());
        }
        if tasks.owned() {
            let update = CalendarUpdate {
                name: wanted.name,
                description: wanted.description,
                color: wanted.color,
                sort_order: wanted.sort_order,
                timezone: wanted.time_zone,
                is_subscribed: wanted.is_subscribed,
                is_visible: wanted.is_visible,
                task_alerts: wanted.alerts.map(|alerts| Some(alerts).filter(|alerts| !alerts.is_null())),
                ..CalendarUpdate::default()
            };
            return Ok(groupware.update_calendar(tasks.owner, id, update).await?);
        }
        if wanted.description.is_some() {
            let update = CalendarUpdate { description: wanted.description, ..CalendarUpdate::default() };
            groupware.update_calendar(tasks.owner, id, update).await?;
            changed.remove("description");
        }
        if changed.is_empty() {
            return Ok(());
        }
        // `null` is the owner's again.
        let personal = ListPersonal {
            is_subscribed: wanted.is_subscribed,
            name: wanted.name,
            color: wanted.color.map(Option::unwrap_or_default),
            sort_order: wanted.sort_order,
            is_visible: wanted.is_visible,
            time_zone: wanted.time_zone.map(Option::unwrap_or_default),
            alerts: wanted.alerts,
        };
        Ok(groupware.update_list_personal(tasks.viewer(), id, personal).await?)
    }

    /// Shares a list as `sharing` says. A grant of `freebusy` is not shown and stays whatever the others become; one of
    /// `rsvp` shows as `read`, and written back like that it stays what it is.
    async fn share_list(
        &self,
        groupware: &Groupware,
        owner: Uuid,
        list: Uuid,
        sharing: Sharing,
    ) -> Result<(), SetError> {
        let identity = self.grants_keeper()?;
        let grants =
            identity.user_collection_access(self.caller.account, owner, list).await.map_err(crate::sharing::refused)?;
        let shown: Vec<_> = grants
            .into_iter()
            .filter_map(|grant| Some((grant.grantee, Level::parse(&grant.rights)?)))
            .filter(|(_, level)| *level >= Level::Read)
            .collect();
        let existing: Vec<_> = shown.iter().map(|(grantee, _)| *grantee).collect();
        let mut grants = self.collection_levels(sharing, owner, &existing, list_rights, &LIST_LEVELS).await?;
        grants.set.retain(|(grantee, level)| {
            let now = shown.iter().find(|(known, _)| known == grantee).map(|(_, level)| *level);
            now.is_none_or(|now| list_rights(Some(now), false) != list_rights(Some(*level), false))
        });
        if grants.set.is_empty() && grants.remove.is_empty() {
            return Ok(());
        }
        self.write_collection_levels(groupware, owner, list, grants).await
    }
}
