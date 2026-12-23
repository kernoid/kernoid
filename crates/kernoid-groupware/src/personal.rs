// SPDX-License-Identifier: AGPL-3.0-or-later
//! What people keep for themselves about a task shared with them (KPR 0004, 14): `keywords`, `color`, `alerts` and
//! `useDefaultAlerts`. The owner's are in the task itself. A guest's are kept apart, as an iCalendar object of only these
//! lines – one component for the series, one for each instance that has its own –, and put in their place when the guest
//! reads the task: here, for every protocol, as `privacy` hides what is not theirs to see.

use std::collections::{HashMap, HashSet};

use jiff::{Timestamp, ToSpan, tz::TimeZone};
use kernoid_mail::StoreChange;
use kernoid_pim::{Component, Property, expand, ical, jscalendar, time};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::{Groupware, GroupwareError, Result, Viewer};

/// The largest set of such lines taken for one task.
const MAX_PERSONAL: usize = 64 * 1024;

/// The first parts of `JSPTR` whose `JSPROP` lines are personal.
const PERSONAL: [&str; 4] = ["keywords", "color", "alerts", "useDefaultAlerts"];

/// A guest's lines of a task as stored: the modification sequence they were last changed at, and the text.
pub(crate) type Stored = (i64, String);

fn is_personal(property: &Property) -> bool {
    property.is("CATEGORIES")
        || property.is("COLOR")
        || property.is("JSPROP")
            && property
                .param("JSPTR")
                .and_then(|pointer| pointer.split('/').next())
                .is_some_and(|first| PERSONAL.contains(&first))
}

/// The instance a component is for, as a local time; `None` for the series.
fn key(component: &Component) -> Option<String> {
    component
        .property("RECURRENCE-ID")
        .map(|id| id.time_value().map_or_else(|| id.value.trim().to_owned(), |time| time::format_local(time.civil())))
}

/// Takes the personal lines out of a component.
fn take(component: &mut Component) -> Component {
    let mut own = Component::new(&component.name);
    own.properties = component.properties.iter().filter(|property| is_personal(property)).cloned().collect();
    own.components = component.components("VALARM").cloned().collect();
    component.properties.retain(|property| !is_personal(property));
    component.components.retain(|inner| !inner.is("VALARM"));
    own
}

fn same_lines(one: &Component, other: &Component) -> bool {
    one.properties == other.properties && one.components == other.components
}

/// Divides what a guest sent into the task everyone has and the guest's own lines; no lines at all are `None`.
pub(crate) fn split(object: &mut Component) -> Option<Component> {
    let mut series = Component::new("VTODO");
    let mut instances = Vec::new();
    for component in object.schedulable_mut() {
        let id = component.property("RECURRENCE-ID").cloned();
        let mut own = take(component);
        match id {
            None => series = own,
            Some(id) => {
                own.properties.insert(0, id);
                instances.push(own);
            }
        }
    }
    // An instance that has what the series has says nothing of its own; one that has less does.
    instances.retain(|instance| {
        let mut lines = instance.clone();
        lines.remove("RECURRENCE-ID");
        !same_lines(&lines, &series)
    });
    if instances.is_empty() && series.properties.is_empty() && series.components.is_empty() {
        return None;
    }
    let mut out = Component::calendar(crate::PROD_ID);
    out.components.push(series);
    out.components.extend(instances);
    Some(out)
}

/// The task as the guest has it: without the owner's personal lines and with their own.
pub(crate) fn join(object: &mut Component, own: Option<&Component>) {
    split(object);
    let Some(own) = own else { return };
    let mut by_key: HashMap<Option<String>, Component> = own
        .schedulable()
        .map(|component| {
            let mut lines = component.clone();
            lines.remove("RECURRENCE-ID");
            (key(component), lines)
        })
        .collect();
    let series = by_key.remove(&None).unwrap_or_else(|| Component::new("VTODO"));
    for component in object.schedulable_mut() {
        let id = key(component);
        let lines = by_key.remove(&id).unwrap_or_else(|| series.clone());
        component.properties.extend(lines.properties);
        component.components.extend(lines.components);
    }
    // Instances that only the guest treats apart from the series, as far as they still take place.
    let mut added = Vec::new();
    for (id, lines) in by_key {
        added.extend(id.and_then(|id| instance(object, &id)).map(|mut component| {
            component.properties.retain(|property| !is_personal(property));
            component.components.retain(|inner| !inner.is("VALARM"));
            component.properties.extend(lines.properties);
            component.components.extend(lines.components);
            (id_of(&component), component)
        }));
    }
    added.sort_by(|(one, _), (other, _)| one.cmp(other));
    object.components.extend(added.into_iter().map(|(_, component)| component));
}

fn id_of(component: &Component) -> String {
    key(component).unwrap_or_default()
}

/// The component of an instance that has none, made from the series; `None` if the series has no such instance.
fn instance(object: &Component, id: &str) -> Option<Component> {
    let series = object.schedulable().find(|component| component.property("RECURRENCE-ID").is_none())?;
    let start = series.property("DTSTART")?;
    let zones = kernoid_pim::tz::Zones::of(object);
    let first = start.time_value()?;
    let at = first.with_civil(time::parse_local(id)?);
    let instant = at.resolve(&zones, &TimeZone::UTC);
    let near = (instant.checked_sub(1.second()).ok()?, instant.checked_add(1.second()).ok()?);
    let found = expand::expand(object, &TimeZone::UTC, Some(near), crate::ical::MAX_INSTANCES);
    if !found.instances.iter().any(|instance| instance.start == instant) {
        return None;
    }
    let mut out = series.clone();
    for name in ["RRULE", "RDATE", "EXDATE", "EXRULE", "DTSTART"] {
        out.remove(name);
    }
    out.set(Property::time("RECURRENCE-ID", &at));
    out.set(Property::time("DTSTART", &at));
    if let Some(due) = series.property("DUE").and_then(Property::time_value) {
        let later = due.civil().duration_since(first.civil());
        out.set(Property::time("DUE", &due.with_civil(at.civil().checked_add(later).ok()?)));
    }
    Some(out)
}

/// The task without what is personal and what every write changes, to compare: written by another program, the same task
/// looks different as text.
fn shared(object: &Component) -> Vec<serde_json::Value> {
    let mut object = object.clone();
    split(&mut object);
    jscalendar::from_icalendar(&object)
        .into_iter()
        .map(|mut task| {
            for name in ["updated", "sequence", "prodId"] {
                task.remove(name);
            }
            if let Some(kept) = task.get_mut("iCalProps").and_then(|kept| kept.as_array_mut()) {
                kept.retain(|property| {
                    let name = property.get(0).and_then(|name| name.as_str()).unwrap_or_default();
                    !["last-modified", "dtstamp"].iter().any(|own| name.eq_ignore_ascii_case(own))
                });
                if kept.is_empty() {
                    task.remove("iCalProps");
                }
            }
            serde_json::Value::Object(task)
        })
        .collect()
}

/// Whether two versions of a task say the same to everybody: they differ in personal properties only, if at all.
pub(crate) fn same_for_all(one: &str, other: &str) -> bool {
    match (ical::parse(one), ical::parse(other)) {
        (Ok(one), Ok(other)) => shared(&one) == shared(&other),
        _ => one == other,
    }
}

/// When a guest last changed their own: later than the task's own change, it is what the guest is told.
fn stamp(object: &mut Component, own: &Component) {
    let Some(changed) = own.property("LAST-MODIFIED") else { return };
    for component in object.schedulable_mut() {
        if component.property("LAST-MODIFIED").is_none_or(|known| known.value < changed.value) {
            component.set(changed.clone());
        }
    }
}

fn path(tenant: Uuid, user: Uuid, task: Uuid) -> String {
    format!("tenants/{tenant}/task-personal/{user}/{task}")
}

impl Groupware {
    /// What the viewer, a guest, keeps about these tasks.
    pub(crate) async fn personal(
        &self,
        connection: impl PgExecutor<'_>,
        viewer: Viewer,
        tenant: Uuid,
        tasks: &[Uuid],
    ) -> Result<HashMap<Uuid, Stored>> {
        if viewer.is_owner() || tasks.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query!(
            "SELECT event_id, data, modseq FROM task_personal WHERE account_id = $1 AND event_id = ANY($2)",
            viewer.user(),
            tasks,
        )
        .fetch_all(connection)
        .await?;
        let mut out = HashMap::with_capacity(rows.len());
        for row in rows {
            let text = self.open(tenant, &path(tenant, viewer.user(), row.event_id), &row.data).await?;
            out.insert(row.event_id, (row.modseq, text));
        }
        Ok(out)
    }

    /// Everything `user` keeps for themselves about tasks shared with them, by task: iCalendar of only those lines.
    pub(crate) async fn personal_tasks(&self, user: Uuid) -> Result<Vec<(Uuid, String)>> {
        let rows = sqlx::query!(
            "SELECT p.event_id, p.data, m.tenant_id
             FROM task_personal p JOIN calendar_events e ON e.id = p.event_id
                  JOIN mail_accounts m ON m.account_id = e.account_id
             WHERE p.account_id = $1 ORDER BY p.event_id",
            user,
        )
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let path = path(row.tenant_id, user, row.event_id);
            out.push((row.event_id, self.open(row.tenant_id, &path, &row.data).await?));
        }
        Ok(out)
    }

    /// A task's text as a guest sees it, with their own lines.
    pub(crate) fn with_personal(text: &str, own: Option<&Stored>) -> Result<String> {
        let mut object = ical::parse(text).map_err(|_| GroupwareError::Unreadable)?;
        let own = own.map(|(_, text)| ical::parse(text)).transpose().map_err(|_| GroupwareError::Unreadable)?;
        join(&mut object, own.as_ref());
        if let Some(own) = &own {
            stamp(&mut object, own);
        }
        Ok(object.to_string())
    }

    /// Stores a guest's lines of a task; `None` removes them. Tells whether anything changed.
    pub(crate) async fn write_personal(
        &self,
        change: &mut StoreChange,
        viewer: Viewer,
        task: Uuid,
        own: Option<Component>,
        modseq: i64,
    ) -> Result<bool> {
        let (tenant, user) = (change.tenant(), viewer.user());
        let path = path(tenant, user, task);
        let stored = sqlx::query_scalar!(
            "SELECT data FROM task_personal WHERE account_id = $1 AND event_id = $2 FOR UPDATE",
            user,
            task,
        )
        .fetch_optional(change.connection())
        .await?;
        let before = match stored {
            Some(data) => ical::parse(&self.open(tenant, &path, &data).await?).ok(),
            None => None,
        };
        let same = match (&before, &own) {
            (None, None) => true,
            (Some(before), own) => {
                let none = Component::calendar(crate::PROD_ID);
                let lines = own.as_ref().unwrap_or(&none);
                // Lines that were removed leave an empty object, so that the guest learns of it.
                before.components == lines.components || own.is_none() && before.components.is_empty()
            }
            (None, Some(_)) => false,
        };
        if same {
            return Ok(false);
        }
        let mut own = own.unwrap_or_else(|| Component::calendar(crate::PROD_ID));
        own.set(Property::new("LAST-MODIFIED", Timestamp::now().strftime("%Y%m%dT%H%M%SZ").to_string()));
        let text = own.to_string();
        if text.len() > MAX_PERSONAL {
            return Err(GroupwareError::TooLarge { limit: MAX_PERSONAL as u64 });
        }
        let data = self.seal(tenant, &path, &text).await?;
        sqlx::query!(
            "INSERT INTO task_personal (account_id, event_id, data, modseq) VALUES ($1, $2, $3, $4)
             ON CONFLICT (account_id, event_id) DO UPDATE SET data = excluded.data, modseq = excluded.modseq",
            user,
            task,
            data,
            modseq,
        )
        .execute(change.connection())
        .await?;
        Ok(true)
    }
}

/// Who reads the tasks of a calendar and subscribes to it, but for `except`: the owner and guests that may read it.
pub(crate) async fn subscribers(
    connection: &mut PgConnection,
    owner: Uuid,
    calendar: Uuid,
    except: Option<Uuid>,
) -> Result<HashSet<Uuid>> {
    let rows = sqlx::query_scalar!(
        r#"SELECT a.id FROM accounts a
           WHERE a.active AND a.id IS DISTINCT FROM $3
             AND ((a.id = $1 AND EXISTS (SELECT 1 FROM calendars c WHERE c.id = $2 AND c.is_subscribed))
                  OR (EXISTS (SELECT 1 FROM tasklist_personal p
                              WHERE p.account_id = a.id AND p.calendar_id = $2 AND p.is_subscribed)
                      AND EXISTS (SELECT 1 FROM collection_access g
                                  WHERE g.owner_id = $1 AND g.collection_id = $2 AND g.level <> 'freebusy'
                                    AND (g.grantee_account = a.id
                                         OR g.grantee_group IN (SELECT group_id FROM group_members m
                                                                WHERE m.account_id = a.id)))))"#,
        owner,
        calendar,
        except,
    )
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Removes up to `limit` rows that people kept about tasks and lists no longer shared with them (KPR 0004, 14);
/// returns how many went. For the worker.
pub async fn prune_personal(pool: &kernoid_store::PgPool, limit: i64) -> Result<u64> {
    let tasks = sqlx::query!(
        "DELETE FROM task_personal WHERE (account_id, event_id) IN (
             SELECT p.account_id, p.event_id FROM task_personal p JOIN calendar_events e ON e.id = p.event_id
             WHERE NOT EXISTS (
                 SELECT 1 FROM collection_access g
                 WHERE g.owner_id = e.account_id AND g.collection_id = e.calendar_id AND g.level <> 'freebusy'
                   AND (g.grantee_account = p.account_id
                        OR g.grantee_group IN (SELECT group_id FROM group_members m WHERE m.account_id = p.account_id)))
             LIMIT $1)",
        limit,
    )
    .execute(pool)
    .await?;
    let lists = sqlx::query!(
        "DELETE FROM tasklist_personal WHERE (account_id, calendar_id) IN (
             SELECT p.account_id, p.calendar_id FROM tasklist_personal p JOIN calendars c ON c.id = p.calendar_id
             WHERE NOT EXISTS (
                 SELECT 1 FROM collection_access g
                 WHERE g.owner_id = c.account_id AND g.collection_id = c.id AND g.level <> 'freebusy'
                   AND (g.grantee_account = p.account_id
                        OR g.grantee_group IN (SELECT group_id FROM group_members m WHERE m.account_id = p.account_id)))
             LIMIT $1)",
        limit,
    )
    .execute(pool)
    .await?;
    Ok(tasks.rows_affected() + lists.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASK: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VTODO\r\nUID:a\r\n\
        DTSTAMP:20261001T080000Z\r\nLAST-MODIFIED:20261001T080000Z\r\nDTSTART:20261005T090000Z\r\n\
        DUE:20261005T100000Z\r\nRRULE:FREQ=DAILY;COUNT=5\r\nSUMMARY:Water\r\nCATEGORIES:owner\r\nCOLOR:red\r\n\
        BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";

    fn parse(text: &str) -> Component {
        ical::parse(text).unwrap()
    }

    #[test]
    fn a_guest_has_their_own_lines_in_place_of_the_owners() {
        let mut bare = parse(TASK);
        join(&mut bare, None);
        let bare = bare.to_string();
        assert!(!bare.contains("VALARM") && !bare.contains("owner") && !bare.contains("COLOR"), "{bare}");

        let theirs = bare.replace("SUMMARY:Water\r\n", "SUMMARY:Water\r\nCATEGORIES:mine\r\n");
        let mut sent = parse(&theirs);
        let own = split(&mut sent).unwrap();
        assert!(!sent.to_string().contains("mine"));
        let mut seen = parse(TASK);
        join(&mut seen, Some(&own));
        let seen = seen.to_string();
        assert!(seen.contains("CATEGORIES:mine") && !seen.contains("owner") && !seen.contains("VALARM"), "{seen}");
        assert!(same_for_all(TASK, &theirs));
        assert!(!same_for_all(TASK, &theirs.replace("Water", "Coffee")));
    }

    #[test]
    fn an_instance_may_be_apart_for_one_person() {
        let own = |id: &str| {
            parse(&format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nEND:VTODO\r\nBEGIN:VTODO\r\nRECURRENCE-ID:{id}\r\n\
                 CATEGORIES:mine\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
            ))
        };
        let mut seen = parse(TASK);
        join(&mut seen, Some(&own("20261007T090000Z")));
        let text = seen.to_string();
        assert!(text.contains("RECURRENCE-ID:20261007T090000Z") && text.contains("DUE:20261007T100000Z"), "{text}");
        // Read back, it is the same again.
        assert_eq!(split(&mut seen).unwrap().components.len(), 2);
        // An instance that does not take place is not brought back.
        let mut seen = parse(TASK);
        join(&mut seen, Some(&own("20261107T090000Z")));
        assert!(!seen.to_string().contains("RECURRENCE-ID"));
    }
}
