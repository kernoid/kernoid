// SPDX-License-Identifier: AGPL-3.0-or-later
//! The journal of calendars and contacts (KPR 0004, 2): one row per changed object and modification sequence, with
//! its collection and resource name, read by JMAP's `*/changes` and by DAV's `sync-collection`.

use std::collections::BTreeMap;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
pub(crate) use kernoid_store::journal::Change;
use kernoid_store::{
    PgPool,
    journal::{Page, Row},
};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{Changes, Groupware, GroupwareError, Result, Viewer};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectType {
    Calendar,
    Event,
    Notification,
    TaskList,
    Task,
    TaskNotification,
    AddressBook,
    Contact,
}

impl ObjectType {
    const ALL: [Self; 8] = [
        Self::Calendar,
        Self::Event,
        Self::Notification,
        Self::TaskList,
        Self::Task,
        Self::TaskNotification,
        Self::AddressBook,
        Self::Contact,
    ];

    /// What an object of a calendar is journaled as.
    pub(crate) fn of_component(component: &str) -> Self {
        if component == "VTODO" { Self::Task } else { Self::Event }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Calendar => "calendar",
            Self::Event => "event",
            Self::Notification => "notification",
            Self::TaskList => "tasklist",
            Self::Task => "task",
            Self::TaskNotification => "tasknotification",
            Self::AddressBook => "addressbook",
            Self::Contact => "contact",
        }
    }
}

/// What a change is to the account's guests (KPR 0004, 9.1), where events are not public.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Guests {
    /// The same as to the owner.
    Same,
    /// Whether they saw the event before the change, and do after it.
    Saw { before: bool, after: bool },
}

impl Guests {
    /// The `guest_change` of a row, if it is not its `change`.
    fn change(self, change: Change) -> Option<&'static str> {
        let Self::Saw { before, after } = self else { return None };
        let seen = match (before, after) {
            (false, false) => return Some("none"),
            (false, true) => Change::Created,
            (true, false) => Change::Destroyed,
            (true, true) => Change::Updated,
        };
        (seen != change).then(|| seen.as_str())
    }
}

/// A row of the journal to write.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry<'a> {
    pub object_type: ObjectType,
    pub id: Uuid,
    pub collection: Option<Uuid>,
    pub resource_name: Option<&'a str>,
    pub change: Change,
    pub guests: Guests,
    /// Only this person is told: of what is their own (KPR 0004, 14 and 16).
    pub only_for: Option<Uuid>,
}

impl<'a> Entry<'a> {
    /// An entry everybody is told of who may read the object.
    pub fn new(object_type: ObjectType, id: Uuid, change: Change) -> Self {
        let (collection, resource_name) = (None, None);
        Self { object_type, id, collection, resource_name, change, guests: Guests::Same, only_for: None }
    }

    /// The entry of a resource in a collection.
    pub fn in_collection(self, collection: Uuid, resource_name: Option<&'a str>) -> Self {
        Self { collection: Some(collection), resource_name, ..self }
    }
}

/// Writes that an object changed at `modseq`. An object changed twice in one modification sequence keeps its first
/// entry.
pub(crate) async fn record(connection: &mut PgConnection, account: Uuid, modseq: i64, entry: Entry<'_>) -> Result<()> {
    sqlx::query!(
        "INSERT INTO groupware_changes
             (account_id, modseq, object_type, object_id, collection_id, resource_name, change, guest_change,
              only_for)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (account_id, object_type, modseq, object_id) DO NOTHING",
        account,
        modseq,
        entry.object_type.as_str(),
        entry.id,
        entry.collection,
        entry.resource_name,
        entry.change.as_str(),
        entry.guests.change(entry.change),
        entry.only_for,
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// What changed in one collection since a sync token, as DAV's `sync-collection` answers (RFC 6578).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sync {
    pub token: i64,
    /// Resources created or changed: their names.
    pub changed: Vec<String>,
    /// Resources gone or moved away: their names.
    pub removed: Vec<String>,
}

/// The types of which something changed in `account` after `since`, as far as `person` is told – the account itself or a
/// guest (KPR 0004, 9.1, 14 and 16); `None` if the journal does not reach back that far.
pub async fn changed_types(pool: &PgPool, account: Uuid, person: Uuid, since: i64) -> Result<Option<Vec<ObjectType>>> {
    let kinds: Vec<String> = ObjectType::ALL.iter().map(|kind| kind.as_str().to_owned()).collect();
    let changed = sqlx::query_scalar!(
        r#"SELECT kind AS "kind!" FROM unnest($4::text[]) AS kind
           WHERE EXISTS (SELECT 1 FROM groupware_changes
                         WHERE account_id = $1 AND object_type = kind AND modseq > $2
                           AND (only_for IS NULL OR only_for = $3)
                           AND ($1 = $3 OR guest_change IS DISTINCT FROM 'none'))"#,
        account,
        since,
        person,
        &kinds,
    )
    .fetch_all(pool)
    .await?;
    // Read after the journal: had it been cut before, rows would be missing.
    let floor = sqlx::query_scalar!("SELECT changes_floor FROM mail_accounts WHERE account_id = $1", account)
        .fetch_optional(pool)
        .await?;
    let reaches = floor.is_none_or(|floor| floor <= since);
    Ok(reaches.then(|| ObjectType::ALL.into_iter().filter(|kind| changed.iter().any(|c| c == kind.as_str())).collect()))
}

impl Groupware {
    /// The objects of `object_type` that changed after `since`, at most `max` of them (RFC 8620, 5.2): a
    /// change of more objects at once is [`GroupwareError::CannotCalculateChanges`]. A guest is told of `within` only – the collections it may read, and what is in them –
    /// and of events as they show themselves to it (KPR 0004, 9.1).
    pub async fn changes(
        &self,
        viewer: Viewer,
        object_type: ObjectType,
        within: &[Uuid],
        since: i64,
        max: Option<usize>,
    ) -> Result<Changes> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let state = read.modseq();
        let floor = read.changes_floor().await?;
        let page = Page::new(since, floor, state, max).ok_or(GroupwareError::CannotCalculateChanges)?;
        let rows = sqlx::query!(
            r#"SELECT modseq, object_id, CASE WHEN $6 THEN change ELSE coalesce(guest_change, change) END AS "change!"
               FROM groupware_changes
               WHERE account_id = $1 AND object_type = $2 AND modseq > $3 AND modseq <= $4
                 AND (only_for IS NULL OR only_for = $8)
                 AND ($6 OR (guest_change IS DISTINCT FROM 'none'
                             AND (collection_id = ANY($7)
                                  OR (object_type IN ('calendar', 'tasklist', 'addressbook') AND object_id = ANY($7)))))
               ORDER BY modseq, object_id LIMIT $5"#,
            account,
            object_type.as_str(),
            since,
            state,
            page.rows(),
            viewer.is_owner(),
            within,
            viewer.user(),
        )
        .fetch_all(read.connection())
        .await?;
        // Each statement sees what was committed before it: if the journal was cut meanwhile, rows are missing.
        if read.changes_floor().await? > since {
            return Err(GroupwareError::CannotCalculateChanges);
        }
        read.finish().await?;
        let rows = rows
            .into_iter()
            .filter_map(|row| Some(Row { modseq: row.modseq, id: row.object_id, change: Change::parse(&row.change)? }))
            .collect();
        page.fold(rows).ok_or(GroupwareError::CannotCalculateChanges)
    }

    /// The resources of `collection` (a calendar or address book of the account) that changed after `since`, as the
    /// viewer sees them; `since` 0 lists everything there is. RFC 6578's token is the account's modification sequence.
    pub async fn sync(&self, viewer: Viewer, collection: Uuid, since: i64) -> Result<Sync> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let state = read.modseq();
        if since == 0 {
            let changed = sqlx::query_scalar!(
                r#"SELECT resource_name AS "resource_name!" FROM calendar_events WHERE account_id = $1 AND calendar_id = $2
                   UNION ALL
                   SELECT resource_name FROM contacts WHERE account_id = $1 AND addressbook_id = $2"#,
                account,
                collection,
            )
            .fetch_all(read.connection())
            .await?;
            read.finish().await?;
            if !viewer.is_owner() {
                let seen: Vec<String> =
                    self.events(viewer, collection).await?.into_iter().map(|event| event.resource_name).collect();
                let contacts = self.contacts(account, Some(collection)).await?;
                let changed = seen.into_iter().chain(contacts.into_iter().map(|contact| contact.resource_name));
                return Ok(Sync { token: state, changed: changed.collect(), removed: Vec::new() });
            }
            return Ok(Sync { token: state, changed, removed: Vec::new() });
        }
        let floor = read.changes_floor().await?;
        if since < floor || since > state {
            return Err(GroupwareError::CannotCalculateChanges);
        }
        let rows = sqlx::query!(
            r#"SELECT resource_name, CASE WHEN $5 THEN change ELSE coalesce(guest_change, change) END AS "change!"
               FROM groupware_changes
               WHERE account_id = $1 AND collection_id = $2 AND modseq > $3 AND modseq <= $4
                 AND object_type IN ('event', 'task', 'contact') AND ($5 OR guest_change IS DISTINCT FROM 'none')
                 AND (only_for IS NULL OR only_for = $6)
               -- What was an event and is a task went and came at once: it is there.
               ORDER BY modseq, change <> 'destroyed'"#,
            account,
            collection,
            since,
            state,
            viewer.is_owner(),
            viewer.user(),
        )
        .fetch_all(read.connection())
        .await?;
        // Each statement sees what was committed before it: if the journal was cut meanwhile, rows are missing.
        if read.changes_floor().await? > since {
            return Err(GroupwareError::CannotCalculateChanges);
        }
        read.finish().await?;
        // The last change of each name counts: created then destroyed is removed, destroyed then created is changed.
        let mut last: BTreeMap<String, String> = BTreeMap::new();
        for row in rows {
            if let Some(name) = row.resource_name {
                last.insert(name, row.change);
            }
        }
        let mut sync = Sync { token: state, ..Sync::default() };
        for (name, change) in last {
            if change == "destroyed" { sync.removed.push(name) } else { sync.changed.push(name) }
        }
        Ok(sync)
    }
}

/// Removes up to `limit` journal rows written before `before` and raises each account's floor past them;
/// returns how many went. For the worker, beside the mail journal's pruning.
pub async fn prune_changes(pool: &PgPool, before: Timestamp, limit: i64) -> Result<u64> {
    let pruned = sqlx::query_scalar!(
        r#"WITH gone AS (
               DELETE FROM groupware_changes WHERE (account_id, object_type, modseq, object_id) IN (
                   SELECT account_id, object_type, modseq, object_id FROM groupware_changes
                   WHERE changed_at < $1 ORDER BY changed_at LIMIT $2)
               RETURNING account_id, modseq),
           floors AS (
               UPDATE mail_accounts m SET changes_floor = greatest(m.changes_floor, g.modseq)
               FROM (SELECT account_id, max(modseq) AS modseq FROM gone GROUP BY account_id) g
               WHERE m.account_id = g.account_id
               RETURNING 1)
           SELECT count(*) AS "count!" FROM gone"#,
        before.to_sqlx(),
        limit,
    )
    .fetch_one(pool)
    .await?;
    Ok(pruned as u64)
}
