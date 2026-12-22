// SPDX-License-Identifier: AGPL-3.0-or-later
//! Events and tasks (KPR 0004, 4): one iCalendar object per resource, sealed, with its index.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_mail::StoreChange;
use uuid::Uuid;

use crate::{
    Expect, Groupware, GroupwareError, Result, Viewer,
    changes::{self, Change, Entry, Guests, ObjectType},
    check_resource_name, event_path,
    ical::{self, ParsedEvent},
    privacy::{self, Class, Shown},
    resource_name,
};

/// An event as listed: everything but its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventInfo {
    pub id: Uuid,
    pub account: Uuid,
    pub calendar: Uuid,
    pub resource_name: String,
    pub uid: String,
    pub component: String,
    pub organized: bool,
    pub size: i64,
    pub schedule_tag: i64,
    /// The modification sequence of its last change: its ETag, with `reduced`.
    pub modseq: i64,
    /// Someone else's private event: the content is its time only (KPR 0004, 9.1).
    pub reduced: bool,
}

/// What became of a write by resource name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub event: EventInfo,
    pub created: bool,
}

struct Row {
    id: Uuid,
    calendar_id: Uuid,
    resource_name: String,
    uid: String,
    component: String,
    organized: bool,
    size: i64,
    schedule_tag: i64,
    modseq: i64,
    /// The sealed object, where it is needed.
    data: Option<Vec<u8>>,
}

impl Row {
    fn info(self, account: Uuid) -> EventInfo {
        EventInfo {
            id: self.id,
            account,
            calendar: self.calendar_id,
            resource_name: self.resource_name,
            uid: self.uid,
            component: self.component,
            organized: self.organized,
            size: self.size,
            schedule_tag: self.schedule_tag,
            modseq: self.modseq,
            reduced: false,
        }
    }
}

/// Whether the account organizes the event: the organizer is one of its addresses, or there is none.
async fn organized(change: &mut StoreChange, organizer: Option<&str>) -> Result<bool> {
    let Some(organizer) = organizer else { return Ok(false) };
    let own = sqlx::query_scalar!(
        r#"SELECT 1 AS "one!" FROM addresses WHERE account_id = $1 AND lower(address) = $2"#,
        change.account(),
        organizer,
    )
    .fetch_optional(change.connection())
    .await?;
    Ok(own.is_some())
}

impl Groupware {
    /// Rows as the viewer sees them: a guest not at all what is confidential, and private events reduced – for which
    /// the rows carry their content.
    async fn seen(&self, viewer: Viewer, tenant: Uuid, rows: impl IntoIterator<Item = Row>) -> Result<Vec<EventInfo>> {
        let mut out = Vec::new();
        for row in rows {
            if viewer.is_owner() {
                out.push(row.info(viewer.account()));
            } else if let Some((info, _)) = self.open_event(viewer, tenant, row).await? {
                out.push(info);
            }
        }
        Ok(out)
    }

    /// An event and its content as the viewer sees them, if it does.
    async fn open_event(&self, viewer: Viewer, tenant: Uuid, mut row: Row) -> Result<Option<(EventInfo, String)>> {
        let account = viewer.account();
        let data = row.data.take().ok_or(GroupwareError::Unreadable)?;
        let text = self.open(tenant, &event_path(tenant, account, row.id), &data).await?;
        let mut info = row.info(account);
        if viewer.is_owner() {
            return Ok(Some((info, text)));
        }
        Ok(match privacy::shown(&text) {
            Shown::Whole => Some((info, text)),
            Shown::Reduced(text) => {
                // Neither the size nor whether it is a meeting is told.
                info.size = text.len() as i64;
                info.organized = false;
                info.schedule_tag = info.modseq;
                info.reduced = true;
                Some((info, text))
            }
            Shown::Nothing => None,
        })
    }

    /// Refuses a guest's change of a stored event that is not wholly public: what it writes would replace what it
    /// was not shown. A confidential one does not exist for it. Tells whether guests see the event.
    pub(crate) async fn check_stored(&self, viewer: Viewer, tenant: Uuid, id: Uuid, data: &[u8]) -> Result<bool> {
        let text = self.open(tenant, &event_path(tenant, viewer.account(), id), data).await;
        // The owner may replace or remove what cannot be read any more; it is as good as confidential.
        let text = if viewer.is_owner() { text.unwrap_or_default() } else { text? };
        match privacy::shown(&text) {
            Shown::Whole => Ok(true),
            Shown::Reduced(_) if viewer.is_owner() => Ok(true),
            Shown::Nothing if viewer.is_owner() => Ok(false),
            Shown::Reduced(_) => Err(GroupwareError::Private),
            Shown::Nothing => Err(GroupwareError::NotFound("the event")),
        }
    }

    /// Whether the viewer may change or destroy an event at all, for callers that do something else first; the
    /// functions that write check it themselves.
    pub async fn check_writable(&self, viewer: Viewer, id: Uuid) -> Result<()> {
        if viewer.is_owner() || !self.event(viewer, id).await?.reduced { Ok(()) } else { Err(GroupwareError::Private) }
    }

    /// The events of a calendar.
    pub async fn events(&self, viewer: Viewer, calendar: Uuid) -> Result<Vec<EventInfo>> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let rows = sqlx::query_as!(
            Row,
            "SELECT id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                    CASE WHEN $3 THEN data END AS data
             FROM calendar_events WHERE account_id = $1 AND calendar_id = $2 ORDER BY resource_name",
            account,
            calendar,
            !viewer.is_owner(),
        )
        .fetch_all(read.connection())
        .await?;
        let tenant = read.tenant();
        read.finish().await?;
        self.seen(viewer, tenant, rows).await
    }

    /// The events of the account, or of one calendar, whose span meets `[start, end)` – candidates for a time
    /// range: recurring ones still have to be expanded.
    pub async fn events_between(
        &self,
        viewer: Viewer,
        calendar: Option<Uuid>,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<Vec<EventInfo>> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let rows = sqlx::query_as!(
            Row,
            "SELECT id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                    CASE WHEN $5 THEN data END AS data
             FROM calendar_events
             WHERE account_id = $1 AND ($2::uuid IS NULL OR calendar_id = $2) AND span && tstzrange($3, $4, '[)')
             ORDER BY lower(span), id",
            account,
            calendar,
            start.map(|t| t.to_sqlx()),
            end.map(|t| t.to_sqlx()),
            !viewer.is_owner(),
        )
        .fetch_all(read.connection())
        .await?;
        let tenant = read.tenant();
        read.finish().await?;
        self.seen(viewer, tenant, rows).await
    }

    /// Every event of the account with this UID (one per calendar at most).
    pub async fn events_by_uid(&self, viewer: Viewer, uid: &str) -> Result<Vec<EventInfo>> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let rows = sqlx::query_as!(
            Row,
            "SELECT id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                    CASE WHEN $3 THEN data END AS data
             FROM calendar_events WHERE account_id = $1 AND uid = $2 ORDER BY id",
            account,
            uid,
            !viewer.is_owner(),
        )
        .fetch_all(read.connection())
        .await?;
        let tenant = read.tenant();
        read.finish().await?;
        self.seen(viewer, tenant, rows).await
    }

    /// One event by id.
    pub async fn event(&self, viewer: Viewer, id: Uuid) -> Result<EventInfo> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let row = sqlx::query_as!(
            Row,
            "SELECT id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                    CASE WHEN $3 THEN data END AS data
             FROM calendar_events WHERE account_id = $1 AND id = $2",
            account,
            id,
            !viewer.is_owner(),
        )
        .fetch_optional(read.connection())
        .await?;
        let tenant = read.tenant();
        read.finish().await?;
        self.seen(viewer, tenant, row).await?.pop().ok_or(GroupwareError::NotFound("the event"))
    }

    /// One event by its resource name in a calendar.
    pub async fn event_by_name(&self, viewer: Viewer, calendar: Uuid, name: &str) -> Result<Option<EventInfo>> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let row = sqlx::query_as!(
            Row,
            "SELECT id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                    CASE WHEN $4 THEN data END AS data
             FROM calendar_events WHERE account_id = $1 AND calendar_id = $2 AND resource_name = $3",
            account,
            calendar,
            name,
            !viewer.is_owner(),
        )
        .fetch_optional(read.connection())
        .await?;
        let tenant = read.tenant();
        read.finish().await?;
        Ok(self.seen(viewer, tenant, row).await?.pop())
    }

    /// The iCalendar objects of events, opened, as the viewer sees them; ids that are not the account's, or not
    /// for the viewer to know, are left out.
    pub async fn event_data(&self, viewer: Viewer, ids: &[Uuid]) -> Result<Vec<(EventInfo, String)>> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let tenant = read.tenant();
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                      data AS "data?"
               FROM calendar_events WHERE account_id = $1 AND id = ANY($2)"#,
            account,
            ids,
        )
        .fetch_all(read.connection())
        .await?;
        read.finish().await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.extend(self.open_event(viewer, tenant, row).await?);
        }
        Ok(out)
    }

    /// Stores an iCalendar object under `name` in a calendar (CalDAV `PUT`): creates the resource or replaces it.
    pub async fn put_event(
        &self,
        viewer: Viewer,
        calendar: Uuid,
        name: &str,
        text: &str,
        expect: Expect,
    ) -> Result<Written> {
        check_resource_name(name)?;
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let calendar_row = sqlx::query!(
            "SELECT timezone, components FROM calendars WHERE id = $1 AND account_id = $2",
            calendar,
            account
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the calendar"))?;
        let parsed = ical::parse_event(text, ical::time_zone(calendar_row.timezone.as_deref()))?;
        if !calendar_row.components.iter().any(|c| c == parsed.component) {
            return Err(GroupwareError::Invalid(format!("this calendar does not take {}", parsed.component)));
        }
        let existing = sqlx::query!(
            "SELECT id, modseq, size, uid, data FROM calendar_events
             WHERE calendar_id = $1 AND resource_name = $2 FOR UPDATE",
            calendar,
            name,
        )
        .fetch_optional(change.connection())
        .await?;
        // A name taken by what a guest cannot see is refused, not overwritten.
        let was_shown = match &existing {
            Some(row) => match self.check_stored(viewer, change.tenant(), row.id, &row.data).await {
                Err(GroupwareError::NotFound(_)) => return Err(GroupwareError::Private),
                shown => Some(shown?),
            },
            None => None,
        };
        match (expect, &existing) {
            (Expect::New, Some(_)) => return Err(GroupwareError::PreconditionFailed),
            (Expect::Version(version), Some(row)) if row.modseq != version => {
                return Err(GroupwareError::PreconditionFailed);
            }
            (Expect::Version(_), None) => return Err(GroupwareError::PreconditionFailed),
            _ => {}
        }
        let conflict = sqlx::query_scalar!(
            "SELECT resource_name FROM calendar_events WHERE calendar_id = $1 AND uid = $2 AND resource_name <> $3",
            calendar,
            parsed.uid,
            name,
        )
        .fetch_optional(change.connection())
        .await?;
        if let Some(other) = conflict {
            return Err(self.uid_conflict(viewer, calendar, other).await?);
        }
        if let Some(row) = &existing
            && row.uid != parsed.uid
        {
            // RFC 4791, 5.3.2.1: a resource keeps its UID.
            return Err(GroupwareError::UidConflict(name.to_owned()));
        }
        let id = existing.as_ref().map_or_else(Uuid::now_v7, |row| row.id);
        let old = existing.map(|row| row.size).zip(was_shown);
        let written = self.write(&mut change, viewer, calendar, id, name, text, &parsed, old).await?;
        change.commit().await?;
        Ok(written)
    }

    /// Creates an event from an iCalendar object (JMAP `CalendarEvent/set`, scheduling): its resource name comes from
    /// its UID.
    pub async fn create_event(&self, viewer: Viewer, calendar: Uuid, text: &str) -> Result<EventInfo> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let timezone =
            sqlx::query_scalar!("SELECT timezone FROM calendars WHERE id = $1 AND account_id = $2", calendar, account)
                .fetch_optional(change.connection())
                .await?
                .ok_or(GroupwareError::NotFound("the calendar"))?;
        let parsed = ical::parse_event(text, ical::time_zone(timezone.as_deref()))?;
        let taken = sqlx::query_scalar!(
            "SELECT resource_name FROM calendar_events WHERE calendar_id = $1 AND uid = $2",
            calendar,
            parsed.uid,
        )
        .fetch_optional(change.connection())
        .await?;
        if let Some(other) = taken {
            return Err(self.uid_conflict(viewer, calendar, other).await?);
        }
        let id = Uuid::now_v7();
        let mut name = resource_name(&parsed.uid, id, "ics");
        let name_taken = sqlx::query_scalar!(
            "SELECT 1 AS \"one!\" FROM calendar_events WHERE calendar_id = $1 AND resource_name = $2",
            calendar,
            name,
        )
        .fetch_optional(change.connection())
        .await?;
        if name_taken.is_some() {
            name = format!("{id}.ics");
        }
        let written = self.write(&mut change, viewer, calendar, id, &name, text, &parsed, None).await?;
        change.commit().await?;
        Ok(written.event)
    }

    /// Replaces the content of an event, keeping where it is (JMAP `CalendarEvent/set` update, scheduling). The UID
    /// must stay; `bump_schedule_tag` when scheduling changed it (RFC 6638, 3.2).
    pub async fn replace_event(
        &self,
        viewer: Viewer,
        id: Uuid,
        text: &str,
        bump_schedule_tag: bool,
    ) -> Result<EventInfo> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let row = sqlx::query!(
            "SELECT e.calendar_id, e.resource_name, e.uid, e.size, e.data, c.timezone
             FROM calendar_events e JOIN calendars c ON c.id = e.calendar_id
             WHERE e.id = $1 AND e.account_id = $2 FOR UPDATE OF e",
            id,
            account,
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the event"))?;
        let was_shown = self.check_stored(viewer, change.tenant(), id, &row.data).await?;
        let parsed = ical::parse_event(text, ical::time_zone(row.timezone.as_deref()))?;
        if parsed.uid != row.uid {
            return Err(GroupwareError::Invalid("an event keeps its UID".into()));
        }
        let old = Some((row.size, was_shown));
        let mut written =
            self.write(&mut change, viewer, row.calendar_id, id, &row.resource_name, text, &parsed, old).await?;
        if bump_schedule_tag {
            written.event.schedule_tag = sqlx::query_scalar!(
                "UPDATE calendar_events SET schedule_tag = schedule_tag + 1 WHERE id = $1 RETURNING schedule_tag",
                id
            )
            .fetch_one(change.connection())
            .await?;
        }
        change.commit().await?;
        Ok(written.event)
    }

    /// The refusal of a UID that another event of the calendar has, naming that one only to who sees it.
    async fn uid_conflict(&self, viewer: Viewer, calendar: Uuid, name: String) -> Result<GroupwareError> {
        let seen = viewer.is_owner() || self.event_by_name(viewer, calendar, &name).await?.is_some();
        Ok(if seen { GroupwareError::UidConflict(name) } else { GroupwareError::Private })
    }

    /// Writes an event's row and journal in a change; `old` is the size of what it replaces and whether guests saw
    /// that.
    #[allow(clippy::too_many_arguments)]
    async fn write(
        &self,
        change: &mut StoreChange,
        viewer: Viewer,
        calendar: Uuid,
        id: Uuid,
        name: &str,
        text: &str,
        parsed: &ParsedEvent,
        old: Option<(i64, bool)>,
    ) -> Result<Written> {
        // Only the owner has events others do not see whole (draft-ietf-jmap-calendars, 5.9).
        if !viewer.is_owner()
            && !kernoid_pim::ical::parse(text).is_ok_and(|ical| privacy::strictest(&ical) == Class::Public)
        {
            return Err(GroupwareError::GuestPrivacy);
        }
        let account = change.account();
        let tenant = change.tenant();
        crate::sealed::refuse_plain(change.connection(), calendar).await?;
        let size = text.len() as i64;
        change.charge(size - old.map_or(0, |(size, _)| size)).await?;
        let modseq = change.next_modseq().await?;
        let sealed = self.seal(tenant, &event_path(tenant, account, id), text).await?;
        let organized = organized(change, parsed.organizer.as_deref()).await?;
        let row = sqlx::query_as!(
            Row,
            "INSERT INTO calendar_events
                 (id, account_id, calendar_id, resource_name, uid, component, span, organized, data, size, modseq)
             VALUES ($1, $2, $3, $4, $5, $6,
                 CASE WHEN $7::timestamptz IS NULL THEN NULL ELSE tstzrange($7, $12, '[]') END,
                 $8, $9, $10, $11)
             ON CONFLICT (id) DO UPDATE SET span = excluded.span, organized = excluded.organized,
                 data = excluded.data, size = excluded.size, modseq = excluded.modseq
             RETURNING id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                 NULL::bytea AS data",
            id,
            account,
            calendar,
            name,
            parsed.uid,
            parsed.component,
            parsed.span.map(|(start, _)| start.to_sqlx()),
            organized,
            sealed,
            size,
            modseq,
            parsed.span.and_then(|(_, end)| end).map(|t| t.to_sqlx()),
        )
        .fetch_one(change.connection())
        .await?;
        let created = old.is_none();
        let shown = privacy::shown(text) != Shown::Nothing;
        let entry = Entry {
            object_type: ObjectType::Event,
            id,
            collection: Some(calendar),
            resource_name: Some(name),
            change: if created { Change::Created } else { Change::Updated },
            guests: Guests::Saw { before: old.is_some_and(|(_, shown)| shown), after: shown },
        };
        changes::record(change.connection(), account, modseq, entry).await?;
        Ok(Written { event: row.info(account), created })
    }

    /// Destroys an event (CalDAV `DELETE`, JMAP destroy).
    pub async fn destroy_event(&self, viewer: Viewer, id: Uuid, expect: Expect) -> Result<EventInfo> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let mut row = sqlx::query_as!(
            Row,
            r#"DELETE FROM calendar_events WHERE id = $1 AND account_id = $2
               RETURNING id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                         data AS "data?""#,
            id,
            account,
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the event"))?;
        // Refused, the transaction is given up, and the event stays.
        let was_shown = self.check_stored(viewer, change.tenant(), id, &row.data.take().unwrap_or_default()).await?;
        if let Expect::Version(version) = expect
            && version != row.modseq
        {
            return Err(GroupwareError::PreconditionFailed);
        }
        let modseq = change.next_modseq().await?;
        let entry = Entry {
            object_type: ObjectType::Event,
            id,
            collection: Some(row.calendar_id),
            resource_name: Some(&row.resource_name),
            change: Change::Destroyed,
            guests: Guests::Saw { before: was_shown, after: false },
        };
        changes::record(change.connection(), account, modseq, entry).await?;
        change.charge(-row.size).await?;
        change.commit().await?;
        Ok(row.info(account))
    }

    /// Moves an event to another calendar of the account, under `name` there (CalDAV `MOVE`, JMAP `calendarIds`).
    pub async fn move_event(&self, viewer: Viewer, id: Uuid, to: Uuid, name: Option<&str>) -> Result<EventInfo> {
        if let Some(name) = name {
            check_resource_name(name)?;
        }
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let row = sqlx::query!(
            "SELECT calendar_id, resource_name, uid, data FROM calendar_events
             WHERE id = $1 AND account_id = $2 FOR UPDATE",
            id,
            account
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the event"))?;
        let shown = self.check_stored(viewer, change.tenant(), id, &row.data).await?;
        let target =
            sqlx::query_scalar!("SELECT 1 AS \"one!\" FROM calendars WHERE id = $1 AND account_id = $2", to, account)
                .fetch_optional(change.connection())
                .await?;
        if target.is_none() {
            return Err(GroupwareError::NotFound("the calendar"));
        }
        let name = name.unwrap_or(&row.resource_name).to_owned();
        let clash = sqlx::query_scalar!(
            "SELECT id FROM calendar_events WHERE calendar_id = $1 AND (resource_name = $2 OR uid = $3) AND id <> $4",
            to,
            name,
            row.uid,
            id,
        )
        .fetch_optional(change.connection())
        .await?;
        if clash.is_some() {
            return Err(GroupwareError::PreconditionFailed);
        }
        // DAV sees a removal from one collection and a new resource in the other – two modification sequences, since
        // the journal has one row per object and sequence; JMAP sees an update.
        let left = change.next_modseq().await?;
        let gone = Entry {
            object_type: ObjectType::Event,
            id,
            collection: Some(row.calendar_id),
            resource_name: Some(&row.resource_name),
            change: Change::Destroyed,
            guests: Guests::Saw { before: shown, after: false },
        };
        changes::record(change.connection(), account, left, gone).await?;
        let modseq = change.next_modseq().await?;
        let moved = sqlx::query_as!(
            Row,
            "UPDATE calendar_events SET calendar_id = $3, resource_name = $4, modseq = $5 WHERE id = $1 AND account_id = $2
             RETURNING id, calendar_id, resource_name, uid, component, organized, size, schedule_tag, modseq,
                 NULL::bytea AS data",
            id,
            account,
            to,
            name,
            modseq,
        )
        .fetch_one(change.connection())
        .await?;
        let arrived = Entry {
            object_type: ObjectType::Event,
            id,
            collection: Some(to),
            resource_name: Some(&name),
            change: Change::Created,
            guests: Guests::Saw { before: false, after: shown },
        };
        changes::record(change.connection(), account, modseq, arrived).await?;
        change.commit().await?;
        Ok(moved.info(account))
    }
}
