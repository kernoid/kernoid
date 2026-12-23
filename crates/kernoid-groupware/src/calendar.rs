// SPDX-License-Identifier: AGPL-3.0-or-later
//! Calendars and task lists (KPR 0004, 4 and 11): collections of events, tasks or both. One is the account's default
//! calendar, one its default task list. JMAP shows one that takes both as two objects with one id, so what changes it is
//! journaled for each side.

use kernoid_mail::StoreChange;
use serde::Serialize;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Groupware, GroupwareError, Result, Viewer, alerts,
    changes::{self, Change, Entry, Guests, ObjectType},
    check_collection_name,
    holder::CALENDARS,
};

/// What a collection is to JMAP: a calendar, a task list, or – taking both – each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Events,
    Tasks,
}

impl Side {
    /// The component it consists of.
    pub fn component(self) -> &'static str {
        match self {
            Self::Events => "VEVENT",
            Self::Tasks => "VTODO",
        }
    }

    fn object_type(self) -> ObjectType {
        match self {
            Self::Events => ObjectType::Calendar,
            Self::Tasks => ObjectType::TaskList,
        }
    }

    fn missing(self) -> GroupwareError {
        GroupwareError::NotFound(match self {
            Self::Events => "the calendar",
            Self::Tasks => "the task list",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CalendarInfo {
    pub id: Uuid,
    pub account: Uuid,
    /// Its name in the account's home (DAV).
    pub resource_name: String,
    pub name: String,
    pub description: Option<String>,
    pub color: Option<String>,
    pub sort_order: i64,
    pub timezone: Option<String>,
    /// `VEVENT`, `VTODO`.
    pub components: Vec<String>,
    pub is_default: bool,
    /// Where new tasks go that name no list.
    pub is_default_tasks: bool,
    pub is_subscribed: bool,
    pub is_visible: bool,
    /// The alerts it gives its tasks (KPR 0004, 14), as JSON: `withTime` and `withoutTime`.
    pub task_alerts: Option<serde_json::Value>,
    /// Properties clients set that kernoid does not know (WebDAV dead properties), as JSON.
    pub dead_properties: serde_json::Value,
    /// The modification sequence of the last change of one of its events or of itself (`getctag`).
    pub modseq: i64,
    /// Encrypted (KPR 0006, 7): the collection's public key; its entries are the members' apps' (`sealed`).
    pub collection_key: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct NewCalendar {
    /// Its name in the account's home; the id if none.
    pub resource_name: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub color: Option<String>,
    pub sort_order: i64,
    pub timezone: Option<String>,
    /// Empty: events and tasks.
    pub components: Vec<String>,
    pub is_default: bool,
    pub is_default_tasks: bool,
}

impl CalendarInfo {
    pub fn takes(&self, side: Side) -> bool {
        self.components.iter().any(|component| component == side.component())
    }
}

/// What changes; `None` keeps a value, `Some(None)` clears an optional one.
#[derive(Debug, Clone, Default)]
pub struct CalendarUpdate {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub color: Option<Option<String>>,
    pub sort_order: Option<i64>,
    pub timezone: Option<Option<String>>,
    pub is_default: Option<bool>,
    pub is_default_tasks: Option<bool>,
    pub is_subscribed: Option<bool>,
    pub is_visible: Option<bool>,
    pub task_alerts: Option<Option<serde_json::Value>>,
}

pub(crate) fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.chars().count() > 255 || name.chars().any(char::is_control) {
        return Err(GroupwareError::Invalid("a name has 1 to 255 characters, none of them control characters".into()));
    }
    Ok(())
}

pub(crate) fn check_timezone(timezone: Option<&str>) -> Result<()> {
    match timezone {
        Some(name) if kernoid_pim::tz::iana(name).is_none() => {
            Err(GroupwareError::Invalid(format!("{name} is not a known time zone")))
        }
        _ => Ok(()),
    }
}

fn check_components(components: &[String]) -> Result<Vec<String>> {
    if components.is_empty() {
        return Ok(vec!["VEVENT".into(), "VTODO".into()]);
    }
    let mut list: Vec<String> = components.iter().map(|c| c.to_ascii_uppercase()).collect();
    list.sort();
    list.dedup();
    if list.iter().any(|c| !matches!(c.as_str(), "VEVENT" | "VTODO" | "VJOURNAL")) {
        return Err(GroupwareError::Invalid("a calendar takes VEVENT, VTODO or VJOURNAL".into()));
    }
    Ok(list)
}

/// Creates the default calendar or task list.
pub(crate) async fn create_default(change: &mut StoreChange, name: &str, side: Side) -> Result<()> {
    let new = NewCalendar {
        name: name.into(),
        components: vec![side.component().into()],
        is_default: side == Side::Events,
        is_default_tasks: side == Side::Tasks,
        ..NewCalendar::default()
    };
    insert(change, Uuid::now_v7(), &new).await
}

/// Writes that a collection changed, for each side of it.
async fn record(change: &mut StoreChange, modseq: i64, id: Uuid, components: &[String], what: Change) -> Result<()> {
    let account = change.account();
    let sides: Vec<Side> = [Side::Events, Side::Tasks]
        .into_iter()
        .filter(|side| components.iter().any(|component| component == side.component()))
        .collect();
    // One of journals alone is told of like a calendar: to CalDAV (`getctag`).
    let sides = if sides.is_empty() { vec![Side::Events] } else { sides };
    for side in sides {
        changes::record(change.connection(), account, modseq, Entry::new(side.object_type(), id, what)).await?;
    }
    Ok(())
}

/// Takes the mark of the default from the collection that has it.
async fn clear_default(change: &mut StoreChange, side: Side) -> Result<()> {
    let account = change.account();
    match side {
        Side::Events => {
            sqlx::query!("UPDATE calendars SET is_default = false WHERE account_id = $1 AND is_default", account)
                .execute(change.connection())
                .await?
        }
        Side::Tasks => {
            sqlx::query!(
                "UPDATE calendars SET is_default_tasks = false WHERE account_id = $1 AND is_default_tasks",
                account
            )
            .execute(change.connection())
            .await?
        }
    };
    Ok(())
}

fn alerts_path(tenant: Uuid, account: Uuid, calendar: Uuid) -> String {
    format!("tenants/{tenant}/task-alerts/{account}/{calendar}")
}

async fn insert(change: &mut StoreChange, id: Uuid, new: &NewCalendar) -> Result<()> {
    let modseq = change.next_modseq().await?;
    let account = change.account();
    let components = check_components(&new.components)?;
    let resource_name = new.resource_name.clone().unwrap_or_else(|| id.to_string());
    if new.is_default {
        clear_default(change, Side::Events).await?;
    }
    if new.is_default_tasks {
        clear_default(change, Side::Tasks).await?;
    }
    sqlx::query!(
        "INSERT INTO calendars
             (id, account_id, resource_name, name, description, color, sort_order, timezone, components, is_default,
              is_default_tasks)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        id,
        account,
        resource_name,
        new.name,
        new.description,
        new.color,
        new.sort_order,
        new.timezone,
        &components,
        new.is_default,
        new.is_default_tasks,
    )
    .execute(change.connection())
    .await?;
    record(change, modseq, id, &components, Change::Created).await
}

impl Groupware {
    /// Everything that takes events, tasks or journals, by sort order and name.
    pub async fn calendars(&self, account: Uuid) -> Result<Vec<CalendarInfo>> {
        let mut read = self.read(account).await?;
        let tenant = read.tenant();
        let calendars = self.calendars_on(read.connection(), tenant, account).await?;
        read.finish().await?;
        Ok(calendars)
    }

    /// The same, read on a connection the caller has.
    pub(crate) async fn calendars_on(
        &self,
        connection: &mut PgConnection,
        tenant: Uuid,
        account: Uuid,
    ) -> Result<Vec<CalendarInfo>> {
        let rows = sqlx::query!(
            r#"SELECT c.id, c.resource_name, c.dead_properties, c.name, c.description, c.color, c.sort_order, c.timezone, c.components, c.is_default,
                      c.is_default_tasks, c.is_subscribed, c.is_visible, c.task_alerts, c.collection_key,
                      greatest((SELECT max(modseq) FROM groupware_changes g
                                WHERE g.object_type <> 'tasknotification' AND g.account_id = c.account_id AND (g.object_id = c.id OR g.collection_id = c.id)), 0)
                          AS "modseq!"
               FROM calendars c WHERE c.account_id = $1 ORDER BY c.sort_order, c.name, c.id"#,
            account,
        )
        .fetch_all(connection)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let task_alerts = match &row.task_alerts {
                Some(sealed) => {
                    let text = self.open(tenant, &alerts_path(tenant, account, row.id), sealed).await?;
                    Some(serde_json::from_str(&text).map_err(|_| GroupwareError::Unreadable)?)
                }
                None => None,
            };
            out.push(CalendarInfo {
                id: row.id,
                account,
                resource_name: row.resource_name,
                dead_properties: row.dead_properties,
                name: row.name,
                description: row.description,
                color: row.color,
                sort_order: row.sort_order,
                timezone: row.timezone,
                components: row.components,
                is_default: row.is_default,
                is_default_tasks: row.is_default_tasks,
                task_alerts,
                is_subscribed: row.is_subscribed,
                is_visible: row.is_visible,
                modseq: row.modseq,
                collection_key: row.collection_key,
            });
        }
        Ok(out)
    }

    pub async fn calendar(&self, account: Uuid, id: Uuid) -> Result<CalendarInfo> {
        self.calendars(account)
            .await?
            .into_iter()
            .find(|calendar| calendar.id == id)
            .ok_or(GroupwareError::NotFound("the calendar"))
    }

    /// The account's default calendar, where invitations land (KPR 0004, 7).
    pub async fn default_calendar(&self, account: Uuid) -> Result<CalendarInfo> {
        self.calendars(account)
            .await?
            .into_iter()
            .find(|calendar| calendar.is_default)
            .ok_or(GroupwareError::NotFound("the default calendar"))
    }

    /// Creates "Tasks", the default list, if the account has none: at the first use of tasks by an account made before
    /// there were lists (KPR 0004, 11).
    pub async fn ensure_task_list(&self, account: Uuid) -> Result<()> {
        // The first use of all makes both defaults.
        self.read(account).await?.finish().await?;
        let known = sqlx::query_scalar!(
            r#"SELECT 1 AS "one!" FROM calendars WHERE account_id = $1 AND is_default_tasks"#,
            account
        );
        if known.fetch_optional(self.pool()).await?.is_some() {
            return Ok(());
        }
        let mut change = self.change(account).await?;
        let made = sqlx::query_scalar!(
            r#"SELECT 1 AS "one!" FROM calendars WHERE account_id = $1 AND is_default_tasks"#,
            account
        )
        .fetch_optional(change.connection())
        .await?;
        if made.is_none() {
            create_default(&mut change, crate::DEFAULT_TASK_LIST, Side::Tasks).await?;
            change.commit().await?;
        }
        Ok(())
    }

    /// The account's default task list, where tasks land that name none.
    pub async fn default_task_list(&self, account: Uuid) -> Result<CalendarInfo> {
        self.ensure_task_list(account).await?;
        self.calendars(account)
            .await?
            .into_iter()
            .find(|calendar| calendar.is_default_tasks)
            .ok_or(GroupwareError::NotFound("the default task list"))
    }

    /// The calendar with this name in the account's home (CalDAV).
    pub async fn calendar_by_name(&self, account: Uuid, name: &str) -> Result<Option<CalendarInfo>> {
        Ok(self.calendars(account).await?.into_iter().find(|calendar| calendar.resource_name == name))
    }

    /// Creates a calendar; CalDAV's `MKCALENDAR` names it with `new.resource_name`.
    pub async fn create_calendar(&self, account: Uuid, new: NewCalendar) -> Result<Uuid> {
        check_name(&new.name)?;
        check_timezone(new.timezone.as_deref())?;
        if let Some(name) = &new.resource_name {
            check_collection_name(name)?;
        }
        let id = Uuid::now_v7();
        let mut change = self.change(account).await?;
        let taken = sqlx::query_scalar!(
            "SELECT 1 AS \"one!\" FROM calendars WHERE account_id = $1 AND resource_name = $2",
            account,
            new.resource_name.clone().unwrap_or_else(|| id.to_string()),
        )
        .fetch_optional(change.connection())
        .await?;
        if taken.is_some() {
            return Err(GroupwareError::PreconditionFailed);
        }
        insert(&mut change, id, &new).await?;
        change.commit().await?;
        Ok(id)
    }

    pub async fn update_calendar(&self, account: Uuid, id: Uuid, update: CalendarUpdate) -> Result<()> {
        if let Some(name) = &update.name {
            check_name(name)?;
        }
        if let Some(timezone) = &update.timezone {
            check_timezone(timezone.as_deref())?;
        }
        let mut change = self.change(account).await?;
        let current =
            sqlx::query!(
                "SELECT is_default, is_default_tasks, components FROM calendars WHERE id = $1 AND account_id = $2 FOR UPDATE",
                id,
                account
            )
                .fetch_optional(change.connection())
                .await?
                .ok_or(GroupwareError::NotFound("the calendar"))?;
        for (wanted, is, side) in [
            (update.is_default, current.is_default, Side::Events),
            (update.is_default_tasks, current.is_default_tasks, Side::Tasks),
        ] {
            // Another one becomes the default by being set so; this one cannot just stop being it.
            if wanted == Some(false) && is {
                return Err(GroupwareError::IsDefault);
            }
            if wanted == Some(true) && !current.components.iter().any(|component| component == side.component()) {
                return Err(side.missing());
            }
        }
        let task_alerts = match update.task_alerts.as_ref().and_then(Option::as_ref) {
            Some(alerts) => {
                let path = alerts_path(change.tenant(), account, id);
                Some(self.seal(change.tenant(), &path, &alerts.to_string()).await?)
            }
            None => None,
        };
        let touches_alerts =
            update.task_alerts.is_some() || update.timezone.is_some() || update.is_subscribed.is_some();
        let modseq = change.next_modseq().await?;
        if update.is_default == Some(true) && !current.is_default {
            clear_default(&mut change, Side::Events).await?;
        }
        if update.is_default_tasks == Some(true) && !current.is_default_tasks {
            clear_default(&mut change, Side::Tasks).await?;
        }
        sqlx::query!(
            "UPDATE calendars SET
                 name = coalesce($3, name),
                 description = CASE WHEN $4 THEN $5 ELSE description END,
                 color = CASE WHEN $6 THEN $7 ELSE color END,
                 sort_order = coalesce($8, sort_order),
                 timezone = CASE WHEN $9 THEN $10 ELSE timezone END,
                 is_default = coalesce($11, is_default),
                 is_subscribed = coalesce($12, is_subscribed),
                 is_visible = coalesce($13, is_visible),
                 is_default_tasks = coalesce($14, is_default_tasks),
                 task_alerts = CASE WHEN $15 THEN $16 ELSE task_alerts END
             WHERE id = $1 AND account_id = $2",
            id,
            account,
            update.name,
            update.description.is_some(),
            update.description.flatten(),
            update.color.is_some(),
            update.color.flatten(),
            update.sort_order,
            update.timezone.is_some(),
            update.timezone.flatten(),
            update.is_default,
            update.is_subscribed,
            update.is_visible,
            update.is_default_tasks,
            update.task_alerts.is_some(),
            task_alerts,
        )
        .execute(change.connection())
        .await?;
        record(&mut change, modseq, id, &current.components, Change::Updated).await?;
        if touches_alerts {
            alerts::touch_list(change.connection(), id).await?;
        }
        change.commit().await?;
        Ok(())
    }

    /// Replaces the properties clients set that kernoid does not know (WebDAV `PROPPATCH`).
    pub async fn set_calendar_dead_properties(
        &self,
        account: Uuid,
        id: Uuid,
        properties: serde_json::Value,
    ) -> Result<()> {
        let mut change = self.change(account).await?;
        let modseq = change.next_modseq().await?;
        let components = sqlx::query_scalar!(
            "UPDATE calendars SET dead_properties = $3 WHERE id = $1 AND account_id = $2 RETURNING components",
            id,
            account,
            properties
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the calendar"))?;
        record(&mut change, modseq, id, &components, Change::Updated).await?;
        change.commit().await?;
        Ok(())
    }

    /// Destroys a collection with everything it takes (DAV `DELETE`); with something in it only if `remove_contents`.
    /// A default calendar or task list cannot be destroyed, nor by a guest one with what is not public. Grants on it
    /// stay, without effect, until they are removed (KPR 0004, 9).
    pub async fn destroy_calendar(&self, viewer: Viewer, id: Uuid, remove_contents: bool) -> Result<()> {
        self.destroy(viewer, id, None, remove_contents).await
    }

    /// Destroys one side of a collection (JMAP `Calendar/set`, `TaskList/set`; KPR 0004, 11): its objects, and with
    /// them the component it takes; the collection itself when it takes nothing any more.
    pub async fn destroy_side(&self, viewer: Viewer, id: Uuid, side: Side, remove_contents: bool) -> Result<()> {
        self.destroy(viewer, id, Some(side), remove_contents).await
    }

    async fn destroy(&self, viewer: Viewer, id: Uuid, side: Option<Side>, remove_contents: bool) -> Result<()> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let current = sqlx::query!(
            "SELECT is_default, is_default_tasks, components FROM calendars WHERE id = $1 AND account_id = $2 FOR UPDATE",
            id,
            account
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the calendar"))?;
        if let Some(side) = side
            && !current.components.iter().any(|component| component == side.component())
        {
            return Err(side.missing());
        }
        let (keep, gone): (Vec<String>, Vec<String>) = current
            .components
            .iter()
            .cloned()
            .partition(|component| side.is_some_and(|side| component != side.component()));
        if current.is_default && side != Some(Side::Tasks) || current.is_default_tasks && side != Some(Side::Events) {
            return Err(GroupwareError::IsDefault);
        }
        let objects = sqlx::query!(
            "SELECT id, resource_name, component, size, data FROM calendar_events
             WHERE calendar_id = $1 AND account_id = $2 AND ($3 OR component = ANY($4))",
            id,
            account,
            keep.is_empty(),
            &gone,
        )
        .fetch_all(change.connection())
        .await?;
        let sealed = if keep.is_empty() { crate::sealed::items(change.connection(), id).await? } else { Vec::new() };
        if (!objects.is_empty() || !sealed.is_empty()) && !remove_contents {
            return Err(GroupwareError::NotEmpty);
        }
        let modseq = change.next_modseq().await?;
        let mut freed: i64 = sealed.iter().map(|item| item.size).sum();
        for object in &objects {
            freed += object.size;
            // A guest does not remove what it may not destroy, or does not know of.
            let shown = match self.check_stored(viewer, change.tenant(), object.id, &object.data).await {
                Err(GroupwareError::NotFound(_)) => return Err(GroupwareError::Private),
                stored => stored?.shown,
            };
            let entry = Entry {
                guests: Guests::Saw { before: shown, after: false },
                ..Entry::new(ObjectType::of_component(&object.component), object.id, Change::Destroyed)
                    .in_collection(id, Some(&object.resource_name))
            };
            changes::record(change.connection(), account, modseq, entry).await?;
        }
        let ids: Vec<Uuid> = objects.iter().map(|object| object.id).collect();
        // Refused, the transaction is given up, and everything stays.
        let held = change.held().await?;
        let entries: Vec<Uuid> = sealed.iter().map(|item| item.id).collect();
        let empty = ids.is_empty() && entries.is_empty();
        if held.one_of(&[id]) || held.one_of(&ids) || held.one_of(&entries) || !empty && held.all_of(CALENDARS) {
            return Err(GroupwareError::Held);
        }
        sqlx::query!("DELETE FROM calendar_events WHERE account_id = $1 AND id = ANY($2)", account, &ids)
            .execute(change.connection())
            .await?;
        if keep.is_empty() {
            crate::sealed::remove_collection(change.connection(), id).await?;
            sqlx::query!("DELETE FROM calendars WHERE id = $1 AND account_id = $2", id, account)
                .execute(change.connection())
                .await?;
        } else {
            sqlx::query!("UPDATE calendars SET components = $3 WHERE id = $1 AND account_id = $2", id, account, &keep)
                .execute(change.connection())
                .await?;
        }
        record(&mut change, modseq, id, &gone, Change::Destroyed).await?;
        change.charge(-freed).await?;
        crate::attachments::release_all(&mut change).await?;
        change.commit().await?;
        Ok(())
    }
}
