// SPDX-License-Identifier: AGPL-3.0-or-later
//! Events and tasks (KPR 0004, 4): one iCalendar object per resource, sealed, with its index.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_mail::StoreChange;
use uuid::Uuid;

use crate::{
    Expect, Groupware, GroupwareError, Result, Viewer, alerts,
    attachments::{self, Object},
    changes::{self, Change, Entry, Guests, ObjectType},
    check_resource_name, event_path,
    holder::CALENDARS,
    ical::{self, ParsedEvent},
    keep,
    personal::{self, Stored},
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
    /// Whether something is left to do (KPR 0004, 12); true for events.
    pub open: bool,
    pub organized: bool,
    pub size: i64,
    pub schedule_tag: i64,
    /// The modification sequence of its last change, a guest's own of a task included: its ETag, with `reduced`.
    pub modseq: i64,
    /// Someone else's private event: the content is its time only (KPR 0004, 9.1).
    pub reduced: bool,
}

/// What became of a write by resource name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub event: EventInfo,
    pub created: bool,
    /// What is stored is not what was sent, so it gets no ETag (RFC 4791, 5.3.4).
    pub changed: bool,
}

/// A change to a stored event, made as one.
#[derive(Debug, Clone, Copy, Default)]
pub struct EventChange<'a> {
    /// The new object; its UID must stay.
    pub text: Option<&'a str>,
    /// The calendar of the account it moves to.
    pub to: Option<Uuid>,
    /// Scheduling made the change (RFC 6638, 3.2).
    pub scheduled: bool,
    pub expect: Expect,
}

/// What a write by resource name is besides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Put {
    Plain,
    /// A copy within the tenant: what programs keep goes with it.
    Copy,
    /// Changed by scheduling: a new schedule tag.
    Scheduled,
}

/// An event stays an event and a task a task: clients of either side know the resource as what it is, and one who may
/// see it as something else would find it twice, or not at all.
fn same_component(stored: &str, new: &str) -> Result<()> {
    if stored == new {
        return Ok(());
    }
    Err(GroupwareError::Invalid(format!("a resource with a {stored} does not become a {new}")))
}

/// What a write replaces.
#[derive(Debug, Clone)]
pub(crate) struct Old {
    pub size: i64,
    /// Whether guests saw it.
    pub shown: bool,
    /// The object, empty if it cannot be read any more.
    pub text: String,
}

struct Row {
    id: Uuid,
    calendar_id: Uuid,
    resource_name: String,
    uid: String,
    component: String,
    open: bool,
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
            open: self.open,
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

/// Counts a change that scheduling made to an event just written (RFC 6638, 3.2).
async fn bump_schedule_tag(change: &mut StoreChange, id: Uuid) -> Result<i64> {
    let tag = sqlx::query_scalar!(
        "UPDATE calendar_events SET schedule_tag = schedule_tag + 1 WHERE id = $1 RETURNING schedule_tag",
        id
    );
    Ok(tag.fetch_one(change.connection()).await?)
}

impl Groupware {
    /// Rows as the viewer sees them: a guest not at all what is confidential, and private events reduced – for which
    /// the rows carry their content.
    async fn seen(&self, viewer: Viewer, tenant: Uuid, rows: impl IntoIterator<Item = Row>) -> Result<Vec<EventInfo>> {
        if viewer.is_owner() {
            return Ok(rows.into_iter().map(|row| row.info(viewer.account())).collect());
        }
        Ok(self.open_events(viewer, tenant, rows).await?.into_iter().map(|(info, _)| info).collect())
    }

    /// Rows with their content, as the viewer sees them; a guest's own lines of tasks are in their place.
    async fn open_events(
        &self,
        viewer: Viewer,
        tenant: Uuid,
        rows: impl IntoIterator<Item = Row>,
    ) -> Result<Vec<(EventInfo, String)>> {
        let rows: Vec<Row> = rows.into_iter().collect();
        let tasks: Vec<Uuid> = rows.iter().filter(|row| row.component == "VTODO").map(|row| row.id).collect();
        let personal = self.personal(self.pool(), viewer, tenant, &tasks).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let own = personal.get(&row.id);
            out.extend(self.open_event(viewer, tenant, row, own).await?);
        }
        Ok(out)
    }

    /// An event and its content as the viewer sees them, if it does.
    async fn open_event(
        &self,
        viewer: Viewer,
        tenant: Uuid,
        mut row: Row,
        own: Option<&Stored>,
    ) -> Result<Option<(EventInfo, String)>> {
        let account = viewer.account();
        let data = row.data.take().ok_or(GroupwareError::Unreadable)?;
        let text = self.open(tenant, &event_path(tenant, account, row.id), &data).await?;
        let mut info = row.info(account);
        if viewer.is_owner() {
            return Ok(Some((info, text)));
        }
        Ok(match privacy::shown(&text) {
            Shown::Whole if info.component == "VTODO" => {
                let text = Self::with_personal(&text, own)?;
                info.size = text.len() as i64;
                info.modseq = own.map_or(info.modseq, |(modseq, _)| info.modseq.max(*modseq));
                Some((info, text))
            }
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
    /// was not shown. A confidential one does not exist for it. Gives what is stored.
    pub(crate) async fn check_stored(&self, viewer: Viewer, tenant: Uuid, id: Uuid, data: &[u8]) -> Result<Old> {
        let text = self.open(tenant, &event_path(tenant, viewer.account(), id), data).await;
        // The owner may replace or remove what cannot be read any more; it is as good as confidential.
        let text = if viewer.is_owner() { text.unwrap_or_default() } else { text? };
        let shown = match privacy::shown(&text) {
            Shown::Whole => true,
            Shown::Reduced(_) if viewer.is_owner() => true,
            Shown::Nothing if viewer.is_owner() => false,
            Shown::Reduced(_) => return Err(GroupwareError::Private),
            Shown::Nothing => return Err(GroupwareError::NotFound("the event")),
        };
        Ok(Old { size: 0, shown, text })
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
            "SELECT id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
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
            "SELECT id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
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
            "SELECT id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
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
            "SELECT id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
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
            "SELECT id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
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
            r#"SELECT id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
                      data AS "data?"
               FROM calendar_events WHERE account_id = $1 AND id = ANY($2)"#,
            account,
            ids,
        )
        .fetch_all(read.connection())
        .await?;
        read.finish().await?;
        self.open_events(viewer, tenant, rows).await
    }

    /// The tasks a query may be about, opened, as the viewer sees them (KPR 0004, 13.3): what the index tells is
    /// narrowed here, the rest is for the caller to compare.
    pub async fn tasks(&self, viewer: Viewer, query: &crate::TaskQuery) -> Result<Vec<(EventInfo, String)>> {
        let account = viewer.account();
        let mut read = self.read(account).await?;
        let tenant = read.tenant();
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
                      data AS "data?"
               FROM calendar_events
               WHERE account_id = $1 AND component = 'VTODO' AND calendar_id = ANY($2) AND (open OR NOT $3)
                 AND ($4::text IS NULL OR uid = $4)
                 AND ($5::timestamptz IS NULL OR span IS NULL OR upper_inf(span) OR upper(span) >= $5)
                 AND ($6::timestamptz IS NULL OR span IS NULL OR lower(span) <= $6)
               ORDER BY id"#,
            account,
            &query.lists,
            query.open,
            query.uid,
            query.from.map(|time| time.to_sqlx()),
            query.to.map(|time| time.to_sqlx()),
        )
        .fetch_all(read.connection())
        .await?;
        read.finish().await?;
        self.open_events(viewer, tenant, rows).await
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
        self.put(viewer, calendar, name, text, expect, Put::Plain).await
    }

    /// Stores a copy of an object of the same tenant (CalDAV `COPY`): like [`Self::put_event`], but what programs keep
    /// about a task goes with it.
    pub async fn put_copy(&self, viewer: Viewer, calendar: Uuid, name: &str, text: &str) -> Result<Written> {
        self.put(viewer, calendar, name, text, Expect::Any, Put::Copy).await
    }

    pub(crate) async fn put(
        &self,
        viewer: Viewer,
        calendar: Uuid,
        name: &str,
        text: &str,
        expect: Expect,
        kind: Put,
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
            return Err(GroupwareError::Component(parsed.component.to_string()));
        }
        let existing = sqlx::query!(
            r#"SELECT e.id, e.size, e.uid, e.component, e.data, e.schedule_tag,
                      greatest(e.modseq, (SELECT p.modseq FROM task_personal p
                                          WHERE p.event_id = e.id AND p.account_id = $3)) AS "modseq!"
               FROM calendar_events e
               WHERE e.calendar_id = $1 AND e.resource_name = $2 FOR UPDATE OF e"#,
            calendar,
            name,
            viewer.user(),
        )
        .fetch_optional(change.connection())
        .await?;
        // A name taken by what a guest cannot see is refused, not overwritten.
        let old = match &existing {
            Some(row) => match self.check_stored(viewer, change.tenant(), row.id, &row.data).await {
                Err(GroupwareError::NotFound(_)) => return Err(GroupwareError::Private),
                old => Some(Old { size: row.size, ..old? }),
            },
            None => None,
        };
        expect.check(existing.as_ref().map(|row| (row.modseq, row.schedule_tag)))?;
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
        if let Some(row) = &existing {
            same_component(&row.component, parsed.component)?;
        }
        let id = existing.as_ref().map_or_else(Uuid::now_v7, |row| row.id);
        // What programs keep about a task is not a calendar client's to change, nor to lose (KPR 0004, 20).
        let mut kept = None;
        if parsed.component == "VTODO" && kind != Put::Copy {
            kept = crate::tasks::keep_external(&parsed.ical, old.as_ref().map(|old| old.text.as_str()));
        }
        let parsed = match &kept {
            Some(kept) => ical::parse_event(kept, ical::time_zone(calendar_row.timezone.as_deref()))?,
            None => parsed,
        };
        let text = kept.as_deref().unwrap_or(text);
        let mut written = self.write(&mut change, viewer, calendar, id, name, text, &parsed, old).await?;
        written.changed |= kept.is_some();
        if kind == Put::Scheduled {
            written.event.schedule_tag = bump_schedule_tag(&mut change, id).await?;
        }
        change.commit().await?;
        Ok(written)
    }

    /// Creates an event from an iCalendar object (JMAP `CalendarEvent/set`, scheduling): its resource name comes from
    /// its UID.
    pub async fn create_event(&self, viewer: Viewer, calendar: Uuid, text: &str) -> Result<EventInfo> {
        self.create(viewer, calendar, text, false).await
    }

    /// Creates a task (JMAP `Task/set`): like an event, but its UID is new to the whole account (KPR 0004, 12).
    pub async fn create_task(&self, viewer: Viewer, list: Uuid, text: &str) -> Result<EventInfo> {
        self.create(viewer, list, text, true).await
    }

    async fn create(&self, viewer: Viewer, calendar: Uuid, text: &str, unique: bool) -> Result<EventInfo> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let row = sqlx::query!(
            "SELECT timezone, components FROM calendars WHERE id = $1 AND account_id = $2",
            calendar,
            account
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the calendar"))?;
        let parsed = ical::parse_event(text, ical::time_zone(row.timezone.as_deref()))?;
        if !row.components.iter().any(|component| component == parsed.component) {
            return Err(GroupwareError::Component(parsed.component.to_string()));
        }
        let elsewhere = sqlx::query_scalar!(
            r#"SELECT 1 AS "one!" FROM calendar_events WHERE account_id = $1 AND uid = $2 AND calendar_id <> $3 LIMIT 1"#,
            account,
            parsed.uid,
            calendar,
        );
        if unique && elsewhere.fetch_optional(change.connection()).await?.is_some() {
            return Err(GroupwareError::UidConflict(parsed.uid));
        }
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

    /// Replaces the content of an event, whatever it is now, keeping where it is (import). The UID must stay. Who works
    /// on what is stored uses [`Self::change_event`] with the version read.
    pub async fn replace_event(&self, viewer: Viewer, id: Uuid, text: &str) -> Result<EventInfo> {
        self.change_event(viewer, id, EventChange { text: Some(text), ..EventChange::default() }).await
    }

    /// Changes the content of an event, moves it, or both at once (JMAP `CalendarEvent/set` and `Task/set`,
    /// scheduling).
    pub async fn change_event(&self, viewer: Viewer, id: Uuid, wanted: EventChange<'_>) -> Result<EventInfo> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let row = sqlx::query!(
            r#"SELECT e.calendar_id, e.resource_name, e.uid, e.component, e.size, e.data, e.schedule_tag, c.timezone,
                      greatest(e.modseq, (SELECT p.modseq FROM task_personal p
                                          WHERE p.event_id = e.id AND p.account_id = $3)) AS "modseq!"
               FROM calendar_events e JOIN calendars c ON c.id = e.calendar_id
               WHERE e.id = $1 AND e.account_id = $2 FOR UPDATE OF e"#,
            id,
            account,
            viewer.user(),
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the event"))?;
        let old = Old { size: row.size, ..self.check_stored(viewer, change.tenant(), id, &row.data).await? };
        wanted.expect.check(Some((row.modseq, row.schedule_tag)))?;
        let mut event = None;
        if let Some(text) = wanted.text {
            let parsed = ical::parse_event(text, ical::time_zone(row.timezone.as_deref()))?;
            if parsed.uid != row.uid {
                return Err(GroupwareError::Invalid("an event keeps its UID".into()));
            }
            same_component(&row.component, parsed.component)?;
            let (calendar, name) = (row.calendar_id, &row.resource_name);
            event = Some(self.write(&mut change, viewer, calendar, id, name, text, &parsed, Some(old)).await?.event);
        }
        if let Some(to) = wanted.to {
            event = Some(self.relocate(&mut change, viewer, id, to, None).await?);
        }
        let mut event = event.ok_or_else(|| GroupwareError::Invalid("nothing to change".into()))?;
        if wanted.scheduled {
            event.schedule_tag = bump_schedule_tag(&mut change, id).await?;
        }
        change.commit().await?;
        Ok(event)
    }

    /// The refusal of a UID that another event of the calendar has, naming that one only to who sees it.
    async fn uid_conflict(&self, viewer: Viewer, calendar: Uuid, name: String) -> Result<GroupwareError> {
        let seen = viewer.is_owner() || self.event_by_name(viewer, calendar, &name).await?.is_some();
        Ok(if seen { GroupwareError::UidConflict(name) } else { GroupwareError::Private })
    }

    /// Changes only what a guest keeps for themselves about a task: their lines of `text` (KPR 0004, 14). Whoever may
    /// read the task may do that.
    pub async fn replace_personal(&self, viewer: Viewer, id: Uuid, text: &str, expect: Expect) -> Result<()> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        let row = sqlx::query!(
            r#"SELECT e.calendar_id, e.resource_name, e.component, e.data, e.schedule_tag,
                      greatest(e.modseq, (SELECT p.modseq FROM task_personal p
                                          WHERE p.event_id = e.id AND p.account_id = $3)) AS "modseq!"
               FROM calendar_events e WHERE e.id = $1 AND e.account_id = $2 FOR UPDATE OF e"#,
            id,
            account,
            viewer.user(),
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the event"))?;
        self.check_stored(viewer, change.tenant(), id, &row.data).await?;
        if viewer.is_owner() || row.component != "VTODO" {
            return Err(GroupwareError::Invalid("only a guest keeps something about a task".into()));
        }
        expect.check(Some((row.modseq, row.schedule_tag)))?;
        let mut object =
            kernoid_pim::ical::parse(text).map_err(|_| GroupwareError::Invalid("not an iCalendar object".into()))?;
        let own = personal::split(&mut object);
        self.keep(&mut change, viewer, row.calendar_id, id, &row.resource_name, own).await?;
        change.commit().await?;
        Ok(())
    }

    /// Stores a guest's own lines at a modification sequence of their own, which only they are told of.
    async fn keep(
        &self,
        change: &mut StoreChange,
        viewer: Viewer,
        calendar: Uuid,
        id: Uuid,
        name: &str,
        own: Option<kernoid_pim::Component>,
    ) -> Result<()> {
        let modseq = change.next_modseq().await?;
        if self.write_personal(change, viewer, id, own, modseq).await? {
            let entry = Entry {
                only_for: Some(viewer.user()),
                ..Entry::new(ObjectType::Task, id, Change::Updated).in_collection(calendar, Some(name))
            };
            changes::record(change.connection(), viewer.account(), modseq, entry).await?;
            alerts::touch(change.connection(), id).await?;
        }
        Ok(())
    }

    /// Writes an event's row and journal in a change, over `old` if it is there.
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
        old: Option<Old>,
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
        // What a guest keeps for themselves about a task is not in the task everybody has.
        let task = parsed.component == "VTODO";
        let (text, own) = if task && !viewer.is_owner() {
            let mut object = parsed.ical.clone();
            let own = personal::split(&mut object);
            if old.as_ref().is_some_and(|old| personal::same_for_all(&old.text, &object.to_string())) {
                // Nothing else changed: nobody but the guest is told, and the owner's text stays as it is.
                self.keep(change, viewer, calendar, id, name, own).await?;
                let row = sqlx::query_as!(
                    Row,
                    "SELECT id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag,
                            NULL::bytea AS data,
                            greatest(modseq, (SELECT p.modseq FROM task_personal p
                                              WHERE p.event_id = calendar_events.id AND p.account_id = $2)) AS \"modseq!\"
                     FROM calendar_events WHERE id = $1",
                    id,
                    viewer.user(),
                )
                .fetch_one(change.connection())
                .await?;
                return Ok(Written { event: row.info(account), created: false, changed: true });
            }
            // The owner's own lines, which the guest does not see, stay.
            let owners = old.as_ref().and_then(|old| kernoid_pim::ical::parse(&old.text).ok());
            if let Some(owners) = owners.and_then(|mut old| personal::split(&mut old)) {
                personal::join(&mut object, Some(&owners));
            }
            (std::borrow::Cow::Owned(object.to_string()), Some(own))
        } else {
            (std::borrow::Cow::Borrowed(text), None)
        };
        let text = text.as_ref();
        let size = text.len() as i64;
        change.charge(size - old.as_ref().map_or(0, |old| old.size)).await?;
        let modseq = change.next_modseq().await?;
        let sealed = self.seal(tenant, &event_path(tenant, account, id), text).await?;
        let organized = organized(change, parsed.organizer.as_deref()).await?;
        let row = sqlx::query_as!(
            Row,
            "INSERT INTO calendar_events
                 (id, account_id, calendar_id, resource_name, uid, component, span, organized, data, size, modseq, open)
             VALUES ($1, $2, $3, $4, $5, $6,
                 CASE WHEN $7::timestamptz IS NULL THEN NULL ELSE tstzrange($7, $12, '[]') END,
                 $8, $9, $10, $11, $13)
             ON CONFLICT (id) DO UPDATE SET span = excluded.span, open = excluded.open, organized = excluded.organized,
                 data = excluded.data, size = excluded.size, modseq = excluded.modseq
             RETURNING id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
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
            parsed.open,
        )
        .fetch_one(change.connection())
        .await?;
        let before = old.as_ref().map(|old| old.text.as_str());
        attachments::count(change, viewer, Object::Event(id), modseq, &attachments::named(text), before).await?;
        let created = old.is_none();
        let shown = privacy::shown(text) != Shown::Nothing;
        let what = if created { Change::Created } else { Change::Updated };
        let entry = Entry {
            guests: Guests::Saw { before: old.as_ref().is_some_and(|old| old.shown), after: shown },
            ..Entry::new(ObjectType::of_component(parsed.component), id, what).in_collection(calendar, Some(name))
        };
        changes::record(change.connection(), account, modseq, entry).await?;
        let changed = own.is_some();
        if let Some(own) = own {
            self.write_personal(change, viewer, id, own, modseq).await?;
        }
        if task {
            let before = old.map(|old| old.text);
            self.tell(change, viewer, modseq, calendar, id, before.as_deref(), Some(text)).await?;
            alerts::touch(change.connection(), id).await?;
        }
        Ok(Written { event: row.info(account), created, changed })
    }

    /// Destroys an event (CalDAV `DELETE`, JMAP destroy).
    pub async fn destroy_event(&self, viewer: Viewer, id: Uuid, expect: Expect) -> Result<EventInfo> {
        let account = viewer.account();
        let mut change = self.change(account).await?;
        // Their own lines go with the task, and count for the version a guest names.
        let own = sqlx::query_scalar!(
            "SELECT modseq FROM task_personal WHERE event_id = $1 AND account_id = $2",
            id,
            viewer.user(),
        )
        .fetch_optional(change.connection())
        .await?;
        let mut row = sqlx::query_as!(
            Row,
            r#"DELETE FROM calendar_events WHERE id = $1 AND account_id = $2
               RETURNING id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
                         data AS "data?""#,
            id,
            account,
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the event"))?;
        // Refused, the transaction is given up, and the event stays.
        let old = self.check_stored(viewer, change.tenant(), id, &row.data.take().unwrap_or_default()).await?;
        keep(&change.held().await?, CALENDARS, &[id, row.calendar_id])?;
        expect.check(Some((row.modseq.max(own.unwrap_or(0)), row.schedule_tag)))?;
        let modseq = change.next_modseq().await?;
        let entry = Entry {
            guests: Guests::Saw { before: old.shown, after: false },
            ..Entry::new(ObjectType::of_component(&row.component), id, Change::Destroyed)
                .in_collection(row.calendar_id, Some(&row.resource_name))
        };
        changes::record(change.connection(), account, modseq, entry).await?;
        if row.component == "VTODO" {
            self.tell(&mut change, viewer, modseq, row.calendar_id, id, Some(&old.text), None).await?;
        }
        change.charge(-row.size).await?;
        attachments::release_all(&mut change).await?;
        change.commit().await?;
        Ok(row.info(account))
    }

    /// Moves an event to another calendar of the account, under `name` there (CalDAV `MOVE`).
    pub async fn move_event(&self, viewer: Viewer, id: Uuid, to: Uuid, name: Option<&str>) -> Result<EventInfo> {
        if let Some(name) = name {
            check_resource_name(name)?;
        }
        let mut change = self.change(viewer.account()).await?;
        let moved = self.relocate(&mut change, viewer, id, to, name).await?;
        change.commit().await?;
        Ok(moved)
    }

    async fn relocate(
        &self,
        change: &mut StoreChange,
        viewer: Viewer,
        id: Uuid,
        to: Uuid,
        name: Option<&str>,
    ) -> Result<EventInfo> {
        let account = viewer.account();
        let row = sqlx::query!(
            "SELECT calendar_id, resource_name, uid, component, data FROM calendar_events
             WHERE id = $1 AND account_id = $2 FOR UPDATE",
            id,
            account
        )
        .fetch_optional(change.connection())
        .await?
        .ok_or(GroupwareError::NotFound("the event"))?;
        let Old { shown, text, .. } = self.check_stored(viewer, change.tenant(), id, &row.data).await?;
        let target =
            sqlx::query_scalar!("SELECT components FROM calendars WHERE id = $1 AND account_id = $2", to, account)
                .fetch_optional(change.connection())
                .await?
                .ok_or(GroupwareError::NotFound("the calendar"))?;
        if !target.contains(&row.component) {
            return Err(GroupwareError::Component(row.component.to_string()));
        }
        crate::sealed::refuse_plain(change.connection(), to).await?;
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
        change.left(id, row.calendar_id).await?;
        // DAV sees a removal from one collection and a new resource in the other – two modification sequences, since
        // the journal has one row per object and sequence; JMAP sees an update.
        let left = change.next_modseq().await?;
        let object_type = ObjectType::of_component(&row.component);
        let gone = Entry {
            guests: Guests::Saw { before: shown, after: false },
            ..Entry::new(object_type, id, Change::Destroyed).in_collection(row.calendar_id, Some(&row.resource_name))
        };
        changes::record(change.connection(), account, left, gone).await?;
        let modseq = change.next_modseq().await?;
        let moved = sqlx::query_as!(
            Row,
            "UPDATE calendar_events SET calendar_id = $3, resource_name = $4, modseq = $5 WHERE id = $1 AND account_id = $2
             RETURNING id, calendar_id, resource_name, uid, component, open, organized, size, schedule_tag, modseq,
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
            guests: Guests::Saw { before: false, after: shown },
            ..Entry::new(object_type, id, Change::Created).in_collection(to, Some(&name))
        };
        changes::record(change.connection(), account, modseq, arrived).await?;
        if object_type == ObjectType::Task {
            self.tell_moved(change, viewer, (left, modseq), (row.calendar_id, to), id, &text).await?;
            // Others may subscribe to this list, and its default alerts are others.
            alerts::touch(change.connection(), id).await?;
        }
        Ok(moved.info(account))
    }
}
