// SPDX-License-Identifier: AGPL-3.0-or-later
//! `Task/set` and `Task/copy` (KPR 0004, 12 to 14 and 20): tasks and single instances of those that recur. Whoever may
//! read a list keeps their own keywords, colour and alerts of its tasks; everything else needs the right to write.

use std::collections::HashSet;

use jiff::Timestamp;
use kernoid_groupware::{Attempts, EventChange, Expect, Groupware, GroupwareError, Viewer};
use kernoid_pim::{jmap::pointer_parts, jscalendar, task, time};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{PERSONAL, Stored, Tasks, difference, one};
use crate::{
    attached::{Known, Within},
    instances::Named,
    js,
    method::{Object, Set, SetError, state_mismatch},
    request::{Context, MethodError, MethodResult},
};

/// `invalidProperties`, naming the property.
pub(super) fn invalid(property: &str, reason: impl std::fmt::Display) -> SetError {
    SetError::invalid(format!("{property}: {reason}")).with("properties", json!([property]))
}

/// Checks a task as a whole. What was already wrong before – data of another program – does not stand in the way of a
/// change to something else.
fn check(task: &Object, before: Option<&Object>) -> Result<(), SetError> {
    let Err(error) = checked(task) else { return Ok(()) };
    match before.map(checked) {
        Some(Err(known)) if known == error => Ok(()),
        _ => Err(invalid(&error.property, &error.reason)),
    }
}

fn checked(object: &Object) -> Result<(), task::Invalid> {
    task::check(object)?;
    // `minDateTime`: years are written with four digits, so `maxDateTime` cannot be passed.
    let dates = ["start", "due"].iter().filter_map(|key| Some((*key, object.get(*key)?.as_str()?)));
    let overrides = object.get("recurrenceOverrides").and_then(Value::as_object);
    let keys = overrides.into_iter().flat_map(|overrides| overrides.keys());
    match dates.chain(keys.map(|key| ("recurrenceOverrides", key.as_str()))).find(|(_, date)| date.starts_with("0000"))
    {
        Some((property, _)) => {
            Err(task::Invalid { property: property.into(), reason: "earlier than minDateTime".into() })
        }
        None => Ok(()),
    }
}

/// The first segment of a patch's key: the property it changes.
fn property(pointer: &str) -> String {
    pointer_parts(pointer).into_iter().next().unwrap_or_default()
}

/// Whether two versions of a task differ only in what each person has for themselves.
fn only_personal(before: &Object, after: &Object) -> bool {
    let personal = |key: &str| PERSONAL.contains(&property(key).as_str());
    let overrides = |object: &Object| object.get("recurrenceOverrides").and_then(Value::as_object).cloned();
    let (old, new) = (overrides(before).unwrap_or_default(), overrides(after).unwrap_or_default());
    let empty = json!({});
    difference(before, after).keys().filter(|key| *key != "recurrenceOverrides").all(|key| personal(key))
        && old.keys().chain(new.keys()).all(|key| {
            let of = |all: &Object| all.get(key).unwrap_or(&empty).as_object().cloned().unwrap_or_default();
            difference(&of(&old), &of(&new)).keys().all(|key| personal(key))
        })
}

/// The one list of a `taskListIds`.
fn one_list(value: &Value) -> Result<&str, SetError> {
    match value.as_object().map(|lists| lists.iter().collect::<Vec<_>>()).as_deref() {
        Some([(list, Value::Bool(true))]) => Ok(list),
        _ => Err(invalid("taskListIds", "exactly one task list, with true")),
    }
}

/// The current time, to the second as tasks have it.
fn now() -> Timestamp {
    Timestamp::from_second(Timestamp::now().as_second()).unwrap_or_default()
}

impl Context<'_> {
    /// What programs keep about a task (KPR 0004, 20): a token writes only the entry of its application's project; with
    /// any login an entry can be removed, and none set.
    fn check_external(&self, before: Option<&Object>, after: &Object) -> Result<(), SetError> {
        let entries = |object: Option<&Object>| {
            object.and_then(|object| object.get(task::EXTERNAL)?.as_object().cloned()).unwrap_or_default()
        };
        let mine = self.caller.program.map(|program| program.to_string());
        let check = |old: &Object, new: &Object| match new
            .iter()
            .find(|(program, entry)| old.get(*program) != Some(*entry) && mine.as_ref() != Some(program))
        {
            Some((program, _)) => Err(SetError::forbidden(format!("only the program {program} sets its entry"))
                .with("properties", json!([task::EXTERNAL]))),
            None => Ok(()),
        };
        let whole = entries(before);
        check(&whole, &entries(Some(after)))?;
        // An instance may have its own.
        let patches = |object: Option<&Object>| {
            object.and_then(|object| object.get("recurrenceOverrides")?.as_object().cloned()).unwrap_or_default()
        };
        let old = patches(before);
        for (key, patch) in &patches(Some(after)) {
            let Some(patch) = patch.as_object().filter(|_| old.get(key) != Some(patch)) else { continue };
            for (pointer, value) in patch.iter().filter(|(pointer, _)| property(pointer) == task::EXTERNAL) {
                let known = old.get(key).and_then(|patch| patch.get(pointer));
                if known == Some(value) || value.is_null() {
                    continue;
                }
                let new = match (pointer_parts(pointer).get(1), value.as_object()) {
                    (None, Some(entries)) => entries.clone(),
                    (Some(program), _) => Object::from_iter([(program.clone(), value.clone())]),
                    (None, None) => continue,
                };
                let mut old = whole.clone();
                old.extend(known.and_then(Value::as_object).cloned().unwrap_or_default());
                check(&old, &new)?;
            }
        }
        Ok(())
    }

    pub async fn task_set(&mut self, args: Object) -> MethodResult {
        let tasks = self.task_access(&args).await?;
        let (mut set, groupware) = Set::of_groupware(&args, tasks.owner, self.groupware()?).await?;
        for (creation, object) in set.creates() {
            let result = self.create_task(&groupware, &tasks, object, None).await;
            set.created(&mut self.created, creation, result);
        }
        let updates = set.updates();
        let destroys = set.destroys();
        // Tasks this call names as a whole: their instances are not changed as well (KPR 0004, 13.4).
        let whole: HashSet<Uuid> =
            updates.iter().map(|(id, _)| id).chain(&destroys).filter_map(|id| self.id(id)).collect();
        for (id, patch) in updates {
            let mut attempts = Attempts::default();
            let result = loop {
                match self.update_task(&groupware, &tasks, &id, &patch, &whole).await {
                    Err(error) if error.is_changed() && attempts.again().await => {}
                    result => break result,
                }
            };
            set.updated_with(id, result);
        }
        for id in destroys {
            let mut attempts = Attempts::default();
            let result = loop {
                match self.destroy_task(&groupware, &tasks, &id, &whole).await {
                    Err(error) if error.is_changed() && attempts.again().await => {}
                    result => break result,
                }
            };
            set.destroyed(id, result);
        }
        set.finish("Task/set", groupware.state(tasks.owner).await?)
    }

    /// Creates a task; `original` is the one it is a copy of, with what the blobs in it stand for here.
    async fn create_task(
        &self,
        groupware: &Groupware,
        tasks: &Tasks,
        mut object: Object,
        original: Option<(&Object, &Known)>,
    ) -> Result<Value, SetError> {
        let (original, known) = original.unzip();
        object.retain(|_, value| !value.is_null());
        for (key, why) in [
            ("id", "the server gives it"),
            ("baseTaskId", "the server gives it"),
            ("recurrenceId", "an instance is changed through its task"),
        ] {
            if object.contains_key(key) {
                return Err(invalid(key, why));
            }
        }
        let list = match object.remove("taskListIds") {
            Some(lists) => self.id(one_list(&lists)?),
            None => tasks.lists.iter().find(|list| list.is_default_tasks && tasks.owned()).map(|list| list.id),
        };
        let list = tasks.writable(list)?;
        let now = now();
        object.entry("@type").or_insert(json!("Task"));
        object.entry("version").or_insert(json!(task::VERSION));
        object.entry("uid").or_insert_with(|| json!(jscalendar::new_uid()));
        check(&object, original)?;
        self.check_external(original, &object)?;
        let created = object.get("created").and_then(Value::as_str).and_then(time::parse_utc);
        if created.is_none_or(|created| created > now) {
            object.insert("created".into(), json!(time::format_utc(now)));
        }
        task::touch(&mut object, None, now);
        let known = known.cloned().unwrap_or_default();
        self.attach(groupware, tasks.viewer(), Within::Links, &mut object, &known).await?;
        let text = js::json_to_event(&object).map_err(SetError::invalid)?;
        let event = groupware.create_task(tasks.viewer(), list, &text).await.map_err(|error| match error {
            GroupwareError::UidConflict(_) => invalid("uid", "the account has a task with this uid"),
            error => error.into(),
        })?;
        let mut answer = Object::new();
        for key in ["@type", "version", "uid", "created", "updated"] {
            answer.insert(key.into(), object.remove(key).unwrap_or_default());
        }
        answer.insert("id".into(), json!(event.id.to_string()));
        answer.insert("taskListIds".into(), one(list));
        Ok(Value::Object(answer))
    }

    /// The stored task an id names, and the recurrence id if it names an instance.
    async fn named(
        &self,
        tasks: &Tasks,
        id: &str,
        whole: &HashSet<Uuid>,
    ) -> Result<(Stored, Option<String>), SetError> {
        let named = Named::parse(&self.created_or(id)).ok_or_else(SetError::not_found)?;
        let stored = self.stored(tasks, &[named.base]).await?.pop().ok_or_else(SetError::not_found)?;
        let Some(key) = &named.instance else { return Ok((stored, None)) };
        let key = stored.instance(key).ok_or_else(SetError::not_found)?;
        if whole.contains(&named.base) {
            return Err(SetError::invalid("the task itself is changed in the same call"));
        }
        Ok((stored, Some(key)))
    }

    /// Changes the version of a task or an instance read here, or fails with [`SetError::changed`]; the properties the
    /// server changed besides.
    async fn update_task(
        &self,
        groupware: &Groupware,
        tasks: &Tasks,
        id: &str,
        patch: &Object,
        whole: &HashSet<Uuid>,
    ) -> Result<Value, SetError> {
        let (stored, instance) = self.named(tasks, id, whole).await?;
        if stored.info.reduced {
            return Err(GroupwareError::Private.into());
        }
        if stored.odd {
            return Err(SetError::forbidden("this resource is not one task: only its calendar program can change it"));
        }
        let bad_patch = |error| SetError::new("invalidPatch", error);
        if let Some(key) = instance {
            if let Some(wrong) =
                patch.keys().map(|key| property(key)).find(|key| task::is_of_the_series(key) || key == "excluded")
            {
                return Err(invalid(&wrong, "it belongs to the whole task, not to an instance"));
            }
            let usual = stored.at(&key);
            let before = stored.overridden(&key).ok_or_else(|| SetError::forbidden("the instance cannot be read"))?;
            let mut after = before.clone();
            js::patch(&mut after, patch).map_err(bad_patch)?;
            after.insert("updated".into(), before.get("updated").cloned().unwrap_or_default());
            after.retain(|_, value| !value.is_null());
            if after == before {
                return Ok(Value::Null);
            }
            if tasks.owned() || !only_personal(&before, &after) {
                task::touch(&mut after, Some(&before), now());
            }
            let mut series = stored.object.clone();
            let overrides = series.entry("recurrenceOverrides").or_insert(json!({}));
            overrides[&key] = Value::Object(difference(&usual, &after));
            return self.store(groupware, tasks, &stored, series, None).await;
        }
        // As JMAP shows it, so that a patch may say what is already so; without the defaults nobody set.
        let mut after = stored.object.clone();
        after.insert("id".into(), json!(stored.info.id.to_string()));
        after.insert("taskListIds".into(), one(stored.info.calendar));
        js::patch(&mut after, patch).map_err(bad_patch)?;
        after.retain(|_, value| !value.is_null());
        if after.remove("id") != Some(json!(stored.info.id.to_string())) {
            return Err(invalid("id", "it cannot be changed"));
        }
        for key in ["baseTaskId", "recurrenceId"] {
            if after.contains_key(key) {
                return Err(invalid(key, "it cannot be set"));
            }
        }
        for key in ["uid", "@type"] {
            if after.get(key) != stored.object.get(key) {
                return Err(invalid(key, "it cannot be changed"));
            }
        }
        let lists = after.remove("taskListIds").unwrap_or_default();
        let target = match one_list(&lists)? {
            list if self.id(list) == Some(stored.info.calendar) => None,
            // Both lists are written, checked before anything is.
            list => {
                tasks.writable(Some(stored.info.calendar))?;
                Some(tasks.writable(self.id(list))?)
            }
        };
        self.store(groupware, tasks, &stored, after, target).await
    }

    /// Stores a changed task over the version read, moving it to the list `to` with that, or what only the caller has
    /// of it.
    async fn store(
        &self,
        groupware: &Groupware,
        tasks: &Tasks,
        stored: &Stored,
        mut after: Object,
        to: Option<Uuid>,
    ) -> Result<Value, SetError> {
        let (viewer, id, expect) = (tasks.viewer(), stored.info.id, Expect::Version(stored.info.modseq));
        let before = &stored.object;
        after.insert("updated".into(), before.get("updated").cloned().unwrap_or_default());
        after.retain(|_, value| !value.is_null());
        if after == *before {
            if to.is_some() {
                groupware.change_event(viewer, id, EventChange { to, expect, ..EventChange::default() }).await?;
            }
            return Ok(Value::Null);
        }
        check(&after, Some(before))?;
        js::keeps_its_times(&stored.calendar)?;
        if !tasks.owned() && to.is_none() && only_personal(before, &after) {
            self.attach(groupware, viewer, Within::Links, &mut after, &stored.known).await?;
            let text = js::json_to_event(&after).map_err(SetError::invalid)?;
            groupware.replace_personal(viewer, id, &text, expect).await?;
            return Ok(Value::Null);
        }
        tasks.writable(Some(stored.info.calendar))?;
        self.check_external(Some(before), &after)?;
        task::touch(&mut after, Some(before), now());
        self.attach(groupware, viewer, Within::Links, &mut after, &stored.known).await?;
        let text = js::json_to_event(&after).map_err(SetError::invalid)?;
        let change = EventChange { text: Some(&text), to, expect, ..EventChange::default() };
        groupware.change_event(viewer, id, change).await?;
        Ok(json!({ "updated": after.get("updated") }))
    }

    async fn destroy_task(
        &self,
        groupware: &Groupware,
        tasks: &Tasks,
        id: &str,
        whole: &HashSet<Uuid>,
    ) -> Result<(), SetError> {
        let (stored, instance) = self.named(tasks, id, whole).await?;
        tasks.writable(Some(stored.info.calendar))?;
        let Some(key) = instance else {
            let read = Expect::Version(stored.info.modseq);
            groupware.destroy_event(tasks.viewer(), stored.info.id, read).await?;
            return Ok(());
        };
        if stored.info.reduced {
            return Err(GroupwareError::Private.into());
        }
        let mut series = stored.object.clone();
        series.entry("recurrenceOverrides").or_insert(json!({}))[&key] = json!({ "excluded": true });
        self.store(groupware, tasks, &stored, series, None).await.map(drop)
    }

    /// `Task/copy` between two accounts (RFC 8620, 5.4). Both are of one tenant, as grants are: what programs keep about
    /// the task goes with it (KPR 0004, 20).
    pub async fn task_copy(&mut self, args: Object) -> MethodResult {
        let tasks = self.task_access(&args).await?;
        let from = args
            .get("fromAccountId")
            .and_then(Value::as_str)
            .ok_or_else(|| MethodError::invalid("fromAccountId is required"))?;
        let not_found = || MethodError::new("fromAccountNotFound", "no such account to copy from");
        let from = Uuid::parse_str(from).map_err(|_| not_found())?;
        if from == tasks.owner {
            return Err(MethodError::invalid("fromAccountId and accountId differ: Task/set moves within an account"));
        }
        let source = self.task_access_of(from).await.map_err(|error| match error.kind {
            "accountNotFound" => not_found(),
            "accountNotSupportedByMethod" => MethodError { kind: "fromAccountNotSupportedByMethod", ..error },
            _ => error,
        })?;
        let groupware = self.groupware()?.clone();
        let from_state = groupware.state(from).await?.to_string();
        let wanted_from = args.get("ifFromInState").and_then(Value::as_str);
        if wanted_from.is_some_and(|expected| expected != from_state) {
            return Err(state_mismatch());
        }
        if !args.get("create").is_some_and(Value::is_object) {
            return Err(MethodError::invalid("create is required"));
        }
        // A copy is a set that only creates.
        let mut creates = args.clone();
        creates.retain(|key, _| matches!(key.as_str(), "create" | "ifInState"));
        let (mut set, groupware) = Set::of_groupware(&creates, tasks.owner, &groupware).await?;
        // Every original is read before the first copy is made, so that `ifFromInState` holds for all of them.
        let mut read = Vec::new();
        for (creation, object) in set.creates() {
            read.push((creation, self.original(&source, object).await));
        }
        if wanted_from.is_some() && groupware.state(from).await?.to_string() != from_state {
            return Err(state_mismatch());
        }
        let mut originals = Vec::new();
        for (creation, original) in read {
            let result = match original {
                Ok((stored, object)) => {
                    let copy = self.copy_task(&groupware, &tasks, &stored, object).await;
                    if copy.is_ok() {
                        originals.push(stored.info.id.to_string());
                    }
                    copy
                }
                Err(error) => Err(error),
            };
            set.created(&mut self.created, creation, result);
        }
        let mut responses = set.finish("Task/copy", groupware.state(tasks.owner).await?)?;
        if let Some(response) = responses[0].1.as_object_mut() {
            response.retain(|key, _| !matches!(key.as_str(), "updated" | "notUpdated" | "destroyed" | "notDestroyed"));
            response.insert("fromAccountId".into(), json!(from.to_string()));
        }
        if args.get("onSuccessDestroyOriginal").and_then(Value::as_bool).unwrap_or(false) {
            let mut destroy = Object::from_iter([
                ("accountId".to_owned(), json!(from.to_string())),
                ("destroy".to_owned(), json!(originals)),
            ]);
            if let Some(state) = args.get("destroyFromIfInState") {
                destroy.insert("ifInState".into(), state.clone());
            }
            match self.task_set(destroy).await {
                Ok(more) => responses.extend(more),
                Err(error) => responses.push(("error".into(), error.value())),
            }
        }
        Ok(responses)
    }

    /// The task a copy is made of, and what the copy has instead.
    async fn original(&self, source: &Tasks, mut object: Object) -> Result<(Stored, Object), SetError> {
        let id = object.remove("id").and_then(|id| id.as_str().map(str::to_owned));
        let id = id.ok_or_else(|| invalid("id", "the task to copy"))?;
        let (stored, instance) = self.named(source, &id, &HashSet::new()).await?;
        if instance.is_some() {
            return Err(invalid("id", "an instance is copied with its task"));
        }
        if stored.info.reduced {
            return Err(GroupwareError::Private.into());
        }
        if stored.odd {
            return Err(SetError::forbidden("this resource is not one task"));
        }
        Ok((stored, object))
    }

    async fn copy_task(
        &self,
        groupware: &Groupware,
        tasks: &Tasks,
        stored: &Stored,
        object: Object,
    ) -> Result<Value, SetError> {
        let mut copy = stored.object.clone();
        copy.extend(object);
        let uid = copy.get("uid").and_then(Value::as_str).unwrap_or_default();
        if let Some(known) = groupware.events_by_uid(tasks.viewer(), uid).await?.first() {
            return Err(SetError::new("alreadyExists", "the account has a task with this uid")
                .with("existingId", json!(known.id.to_string())));
        }
        let reader = Viewer::of(self.caller.account, stored.info.account);
        let known = self.taken(groupware, reader, tasks.viewer(), &stored.known).await?;
        self.create_task(groupware, tasks, copy, Some((&stored.object, &known))).await
    }
}
