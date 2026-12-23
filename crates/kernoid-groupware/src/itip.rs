// SPDX-License-Identifier: AGPL-3.0-or-later
//! Scheduling on the store (KPR 0004, 7): the messages an organizer's or attendee's change sends, and what a received
//! iTIP message does to the recipient's calendars – the decisions are `scheduling`'s, the storage is here.

use std::collections::BTreeSet;

use kernoid_pim::{Component, Property, ical};
use uuid::Uuid;

use crate::{
    Attempts, EventChange, EventInfo, Expect, Groupware, GroupwareError, Result, Viewer, Written, attachments,
    event::Put,
    scheduling::{self, ItipError, Received, Sender},
};

/// What a write that may schedule did.
#[derive(Debug)]
pub struct Scheduled {
    pub written: Written,
    /// Scheduling changed the object (`SEQUENCE`, `SCHEDULE-STATUS`, …): the stored one is not what the client sent,
    /// so it gets no ETag (RFC 4791, 5.3.4).
    pub changed: bool,
    /// Messages queued.
    pub sent: usize,
}

/// A scheduling rule a write broke (RFC 6638, 3.2.2): the client is told which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleRefusal {
    OrganizerChange,
    AttendeeChange,
}

fn parse(text: &str) -> Option<Component> {
    ical::parse(text).ok()
}

/// Whether a scheduling error only means "nothing to schedule", so that the object is stored as sent.
fn nothing_to_schedule(error: &ItipError) -> bool {
    matches!(
        error,
        ItipError::NoSchedulingInfo
            | ItipError::NotOrganizer
            | ItipError::NotOrganizerNorAttendee
            | ItipError::OtherSchedulingAgent
            | ItipError::NothingToSend
    )
}

impl Groupware {
    /// Stores an iCalendar object under `name` (CalDAV `PUT`) and sends what scheduling asks for: invitations and
    /// updates when the account organizes the event, answers when it attends.
    pub async fn put_event_scheduled(
        &self,
        viewer: Viewer,
        calendar: Uuid,
        name: &str,
        text: &str,
        expect: Expect,
    ) -> Result<std::result::Result<Scheduled, ScheduleRefusal>> {
        let mut attempts = Attempts::default();
        loop {
            // Before scheduling compares what a guest sent with what it does not see.
            let old = match self.event_by_name(viewer, calendar, name).await? {
                Some(event) if event.reduced => return Err(GroupwareError::Private),
                Some(event) => self.event_data(viewer, &[event.id]).await?.pop(),
                None => None,
            };
            expect.check(old.as_ref().map(|(event, _)| (event.modseq, event.schedule_tag)))?;
            // The messages say what became of this version, so no other may be replaced.
            match self.put_over(viewer, calendar, name, text, old).await {
                Err(GroupwareError::Changed | GroupwareError::PreconditionFailed) if attempts.again().await => {}
                result => return result,
            }
        }
    }

    /// Stores an object over the version it was compared with, and sends what scheduling asks for.
    async fn put_over(
        &self,
        viewer: Viewer,
        calendar: Uuid,
        name: &str,
        text: &str,
        old: Option<(EventInfo, String)>,
    ) -> Result<std::result::Result<Scheduled, ScheduleRefusal>> {
        let account = viewer.account();
        let principal = self.principal(account).await?;
        let addresses = principal.calendar_addresses();
        let expect = old.as_ref().map_or(Expect::New, |(event, _)| Expect::Version(event.modseq));
        let Some(mut ical) = parse(text) else {
            return Err(GroupwareError::Invalid("not an iCalendar object".into()));
        };
        let messages = match old.and_then(|(_, old)| parse(&old)) {
            Some(old) => scheduling::update(&mut ical, &old, addresses),
            None => scheduling::create(&mut ical, addresses),
        };
        let messages = match messages {
            Ok(messages) => messages,
            Err(error) if nothing_to_schedule(&error) => {
                let written = self.put_event(viewer, calendar, name, text, expect).await?;
                return Ok(Ok(Scheduled { changed: written.changed, written, sent: 0 }));
            }
            Err(ItipError::OrganizerMismatch) => {
                return Ok(Err(ScheduleRefusal::OrganizerChange));
            }
            Err(ItipError::CannotModifyProperty(_) | ItipError::CannotModifyInstance) => {
                return Ok(Err(ScheduleRefusal::AttendeeChange));
            }
            Err(error) => return Err(GroupwareError::Invalid(format!("scheduling: {error:?}"))),
        };
        self.check_sent(&messages).await?;
        let changed_text = ical.to_string();
        let written = self.put(viewer, calendar, name, &changed_text, expect, Put::Scheduled).await?;
        let sent = self.send_itip(account, messages).await?;
        Ok(Ok(Scheduled { written, changed: true, sent }))
    }

    /// Destroys an event (CalDAV `DELETE`) and sends what scheduling asks for: a cancellation to the attendees when
    /// the account organizes it, a decline to the organizer when it attends.
    pub async fn destroy_event_scheduled(&self, viewer: Viewer, id: Uuid, expect: Expect) -> Result<usize> {
        let account = viewer.account();
        let principal = self.principal(account).await?;
        let mut attempts = Attempts::default();
        let old = loop {
            let found = self.event_data(viewer, &[id]).await?.pop();
            let (event, old) = found.ok_or(GroupwareError::NotFound("the event"))?;
            expect.check(Some((event.modseq, event.schedule_tag)))?;
            // Who is told of it stands in this version.
            match self.destroy_event(viewer, id, Expect::Version(event.modseq)).await {
                Ok(_) => break old,
                Err(GroupwareError::Changed) if attempts.again().await => {}
                Err(error) => return Err(error),
            }
        };
        let Some(old) = parse(&old) else { return Ok(0) };
        match scheduling::cancel(&old, principal.calendar_addresses()) {
            Ok(message) => self.send_itip(account, vec![message]).await,
            Err(_) => Ok(0),
        }
    }

    /// Refuses a change that asks for messages the account cannot send, having no mail (KPR 0004, 7): one that names other
    /// participants than `old` did, or – `new` or `old` – the account itself by one of its addresses. Any other change
    /// asks for no message.
    pub async fn refuse_unsent(&self, account: Uuid, old: Option<&str>, new: Option<&str>) -> Result<()> {
        let principal = self.principal(account).await?;
        if principal.mail {
            return Ok(());
        }
        let named = |text: Option<&str>| -> BTreeSet<String> {
            let Some(object) = text.and_then(parse) else { return BTreeSet::new() };
            object
                .schedulable()
                .flat_map(|component| component.properties("ATTENDEE").chain(component.properties("ORGANIZER")))
                .filter_map(|property| property.address().map(|address| address.to_lowercase()))
                .collect()
        };
        let (old, new) = (named(old), new.map(|new| named(Some(new))));
        let itself = |named: &BTreeSet<String>| principal.addresses.iter().any(|address| named.contains(address));
        let others = new.as_ref().is_some_and(|new| *new != old);
        if others || itself(&old) || new.as_ref().is_some_and(itself) { Err(GroupwareError::NoMail) } else { Ok(()) }
    }

    /// Whether the account has the service `calendars`.
    async fn has_calendars(&self, account: Uuid) -> Result<bool> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM account_services
                              WHERE account_id = $1 AND service = 'calendars' AND state = 'on') AS "has!""#,
            account,
        )
        .fetch_one(self.pool())
        .await?)
    }

    /// Applies an iTIP message the account received by mail from `sender` – whose address the caller verified – to
    /// its calendars (KPR 0004, 7); returns the messages to send in turn (such as an answer to a refresh).
    /// An account without calendars only has the email.
    pub async fn receive_itip(&self, account: Uuid, sender: &str, text: &str) -> Result<usize> {
        // What names contents of an account here did not come by mail.
        let named = attachments::without(text);
        let text = named.as_deref().unwrap_or(text);
        // Before what is attached is kept.
        if !self.has_calendars(account).await? || !self.concerns(account, text).await? {
            return Ok(0);
        }
        // Files in an invitation may be more than an event's text takes.
        let received = self.received(Viewer::owner(account), None, text, |_| None).await?;
        self.receive_own_itip(account, sender, received.as_deref().unwrap_or(text)).await
    }

    /// [`Self::receive_itip`] of a message this installation made, which may name contents of the account.
    pub(crate) async fn receive_own_itip(&self, account: Uuid, sender: &str, text: &str) -> Result<usize> {
        if !self.has_calendars(account).await? {
            return Ok(0);
        }
        let mut attempts = Attempts::default();
        let mut conflict = false;
        loop {
            match self.apply_itip(account, sender, text).await {
                // Another answer to the same meeting, or its invitation once more, was stored in the meantime.
                Err(GroupwareError::Changed) if attempts.again().await => {}
                Err(GroupwareError::UidConflict(_)) if !std::mem::replace(&mut conflict, true) => {}
                result => return result,
            }
        }
    }

    /// Whether a message is for the account's calendars: about an event it has, or an invitation that names it. Any other –
    /// forwarded, from a mailing list elsewhere, sent to many – is an email, whose event the reader may add.
    pub(crate) async fn concerns(&self, account: Uuid, text: &str) -> Result<bool> {
        let Some(itip) = parse(text) else { return Ok(true) };
        let Some(uid) = scheduling::uid(&itip) else { return Ok(true) };
        let task = itip.schedulable().any(|component| component.is("VTODO"));
        let known = self.events_by_uid(Viewer::owner(account), &uid).await?;
        Ok(known.iter().any(|event| (event.component == "VTODO") == task)
            || self.is_named(account, &scheduling::invited(&itip)).await?)
    }

    async fn apply_itip(&self, account: Uuid, sender: &str, text: &str) -> Result<usize> {
        let viewer = Viewer::owner(account);
        let principal = self.principal(account).await?;
        let addresses = principal.addresses;
        let sender = sender.to_lowercase();
        let Some(mut itip) = parse(text).filter(|ical| ical.schedulable().next().is_some()) else {
            return Err(GroupwareError::Invalid("not an iTIP message".into()));
        };
        // Microsoft Exchange leaves the organizer out of replies: it is the recipient (checked against the event).
        if matches!(itip.method().as_deref(), Some("REPLY" | "REQUEST"))
            && let Some(own) = addresses.first()
        {
            for component in itip.schedulable_mut() {
                if component.property("ATTENDEE").is_some() && component.property("ORGANIZER").is_none() {
                    component.properties.push(Property::new("ORGANIZER", format!("mailto:{own}")));
                }
            }
        }
        let uid =
            scheduling::uid(&itip).ok_or_else(|| GroupwareError::Invalid("an iTIP message without UID".into()))?;
        let task = itip.schedulable().any(|component| component.is("VTODO"));
        let known = self.events_by_uid(viewer, &uid).await?;
        let (existing, stored) = match known.into_iter().find(|event| (event.component == "VTODO") == task) {
            Some(event) => {
                let found = self.event_data(viewer, &[event.id]).await?.pop();
                let (event, stored) = found.ok_or(GroupwareError::NotFound("the event"))?;
                (Some(event), Some(parse(&stored).ok_or(GroupwareError::Unreadable)?))
            }
            None => (None, None),
        };
        if existing.is_none() && itip.method().as_deref() != Some("REQUEST") {
            return Err(GroupwareError::NotFound("the event"));
        }
        // Whom a message is about, the account's addresses and groups say, not the message.
        if existing.is_none() && !self.is_named(account, &scheduling::invited(&itip)).await? {
            tracing::debug!(%account, "an invitation that does not name the account stays an email");
            return Ok(0);
        }
        let from = Sender::new(&sender).with_aliases(self.addresses_beside(&sender).await?);
        match scheduling::receive(stored.as_ref(), &itip, &addresses, &from).map_err(scheduling)? {
            Received::Store(object) => {
                let text = object.to_string();
                let change = EventChange {
                    text: Some(&text),
                    scheduled: true,
                    expect: existing.as_ref().map_or(Expect::New, |event| Expect::Version(event.modseq)),
                    ..EventChange::default()
                };
                match existing {
                    Some(event) if task => {
                        let before = stored.map(|object| object.to_string());
                        self.change_event(viewer, event.id, change).await?;
                        let list = event.calendar;
                        self.tell_of_mail(account, event.id, list, &sender, before.as_deref(), &text).await?;
                    }
                    None if task => {
                        let list = self.default_task_list(account).await?.id;
                        let event = self.create_event(viewer, list, &text).await?;
                        self.tell_of_mail(account, event.id, list, &sender, None, &text).await?;
                    }
                    Some(event) => {
                        self.change_event(viewer, event.id, change).await?;
                        self.notify(account, Some(event.id), "updated", &sender, &itip).await?;
                    }
                    None => {
                        let calendar = self.default_calendar(account).await?.id;
                        let event = self.create_event(viewer, calendar, &text).await?;
                        self.notify(account, Some(event.id), "created", &sender, &itip).await?;
                    }
                }
                Ok(0)
            }
            Received::Send(message) => self.send_itip(account, vec![message]).await,
            Received::Nothing => Ok(0),
        }
    }
}

fn scheduling(error: ItipError) -> GroupwareError {
    GroupwareError::Invalid(format!("scheduling: {error:?}"))
}
