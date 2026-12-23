// SPDX-License-Identifier: AGPL-3.0-or-later
//! Whole calendars and address books in and out (KPR 0004, 9): one iCalendar file (`.ics`) with every event of a
//! calendar, one vCard file (`.vcf`) with every contact of an address book. An import splits the file by UID into
//! objects and stores each as a client would; one that is there already is replaced.

use std::collections::{BTreeMap, HashMap};

use kernoid_mail::MailError;
use kernoid_pim::{Component, Property, ical, vcard};
use uuid::Uuid;

use crate::{
    Expect, Groupware, GroupwareError, Result, Viewer,
    attachments::{self, Contents},
};

/// What an import did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    pub stored: usize,
    /// Objects that could not be stored, with why.
    pub refused: Vec<(String, String)>,
}

impl Groupware {
    /// Every event of a calendar that the viewer sees in one iCalendar object; time zones once each.
    pub async fn export_calendar(&self, viewer: Viewer, calendar: Uuid, contents: Contents) -> Result<String> {
        let text = self.calendar_text(viewer, calendar).await?;
        self.exported(viewer.account(), text, contents).await
    }

    /// The same as it is stored: attachments by their names.
    pub(crate) async fn calendar_text(&self, viewer: Viewer, calendar: Uuid) -> Result<String> {
        let account = viewer.account();
        self.calendar(account, calendar).await?;
        let ids: Vec<Uuid> = self.events(viewer, calendar).await?.into_iter().map(|event| event.id).collect();
        let mut out = Component::calendar(crate::PROD_ID);
        let mut zones: BTreeMap<String, Component> = BTreeMap::new();
        let mut components = Vec::new();
        for (_, text) in self.event_data(viewer, &ids).await? {
            let Ok(calendar) = ical::parse(&text) else { continue };
            for component in calendar.components {
                if component.is("VTIMEZONE") {
                    let tzid = component.text("TZID").unwrap_or_default();
                    zones.entry(tzid).or_insert(component);
                } else {
                    components.push(component);
                }
            }
        }
        out.components.extend(zones.into_values());
        out.components.extend(components);
        Ok(out.to_string())
    }

    /// Stores the events of an iCalendar file in a calendar, one object per UID with the time zones it may need.
    pub async fn import_calendar(&self, viewer: Viewer, calendar: Uuid, text: impl Into<String>) -> Result<Imported> {
        let account = viewer.account();
        self.calendar(account, calendar).await?;
        // What names contents of an account here did not come from outside.
        let text = text.into();
        let text = attachments::without(&text).unwrap_or(text);
        let calendars = ical::parse_all(&text).map_err(|_| GroupwareError::Invalid("not an iCalendar file".into()))?;
        // A file may be large: it is not kept in more than one form.
        drop(text);
        let mut zones: Vec<Component> = Vec::new();
        let mut by_uid: BTreeMap<String, Vec<Component>> = BTreeMap::new();
        let mut imported = Imported::default();
        for calendar_block in calendars {
            for component in calendar_block.components {
                if component.is("VTIMEZONE") {
                    zones.push(component);
                } else if component.is_schedulable() {
                    match component.uid() {
                        Some(uid) => by_uid.entry(uid).or_default().push(component),
                        None => imported.refused.push((component.name.clone(), "no UID".into())),
                    }
                }
            }
        }
        if by_uid.is_empty() && imported.refused.is_empty() {
            return Err(GroupwareError::Invalid("no events in the file".into()));
        }
        for (uid, components) in by_uid {
            let object = {
                let mut object = Component::calendar(crate::PROD_ID);
                object.components.extend(zones.iter().cloned());
                object.components.extend(components);
                object.to_string()
            };
            let existing = self.events_by_uid(viewer, &uid).await?.into_iter().find(|event| event.calendar == calendar);
            let object = self.imported(viewer, existing.as_ref().map(|event| event.id), object).await;
            let result = match (existing, object) {
                (_, Err(error)) => Err(error),
                (Some(event), Ok(object)) => self.replace_event(viewer, event.id, &object).await.map(|_| ()),
                (None, Ok(object)) => self.create_event(viewer, calendar, &object).await.map(|_| ()),
            };
            match result {
                Ok(()) => imported.stored += 1,
                Err(
                    error @ (GroupwareError::Invalid(_)
                    | GroupwareError::TooLarge { .. }
                    | GroupwareError::Mail(MailError::Refused(_))
                    | GroupwareError::Private
                    | GroupwareError::GuestPrivacy),
                ) => {
                    imported.refused.push((uid, error.to_string()));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(imported)
    }

    /// Every contact of an address book in one vCard file.
    pub async fn export_addressbook(&self, account: Uuid, addressbook: Uuid, contents: Contents) -> Result<String> {
        let text = self.addressbook_text(account, addressbook).await?;
        self.exported(account, text, contents).await
    }

    /// The same as it is stored: pictures by their names.
    pub(crate) async fn addressbook_text(&self, account: Uuid, addressbook: Uuid) -> Result<String> {
        self.addressbook(account, addressbook).await?;
        let ids: Vec<Uuid> =
            self.contacts(account, Some(addressbook)).await?.into_iter().map(|contact| contact.id).collect();
        let mut out = String::new();
        for (_, text) in self.contact_data(account, &ids).await? {
            for card in vcard::parse_all(&text).unwrap_or_default() {
                out.push_str(&card.to_string());
            }
        }
        Ok(out)
    }

    /// Stores the vCards of a file in an address book; one without a UID gets one.
    pub async fn import_addressbook(
        &self,
        account: Uuid,
        addressbook: Uuid,
        text: impl Into<String>,
    ) -> Result<Imported> {
        self.addressbook(account, addressbook).await?;
        let mut imported = Imported::default();
        let text = text.into();
        let text = attachments::without(&text).unwrap_or(text);
        let cards = vcard::parse_all(&text).map_err(|_| GroupwareError::Invalid("not a vCard file".into()))?;
        drop(text);
        if cards.is_empty() {
            return Err(GroupwareError::Invalid("no contacts in the file".into()));
        }
        let mut there: HashMap<String, Uuid> = self
            .contacts(account, Some(addressbook))
            .await?
            .into_iter()
            .map(|contact| (contact.uid, contact.id))
            .collect();
        let viewer = Viewer::owner(account);
        for mut card in cards {
            let uid = match card.uid() {
                Some(uid) => uid,
                None => {
                    let uid = format!("urn:uuid:{}", Uuid::now_v7());
                    card.properties.insert(0, Property::text("UID", &uid));
                    uid
                }
            };
            let object = card.to_string();
            drop(card);
            let name = crate::resource_name(&uid, Uuid::now_v7(), "vcf");
            let existing = there.get(&uid).copied();
            let card = self.imported(viewer, existing, object).await;
            let result = match (existing, card) {
                (_, Err(error)) => Err(error),
                (Some(id), Ok(card)) => self.replace_contact(viewer, id, &card).await.map(|_| id),
                (None, Ok(card)) => {
                    self.put_contact(viewer, addressbook, &name, &card, Expect::New).await.map(|(new, _)| new.id)
                }
            };
            match result {
                Ok(id) => {
                    imported.stored += 1;
                    there.insert(uid, id);
                }
                Err(
                    error @ (GroupwareError::Invalid(_)
                    | GroupwareError::TooLarge { .. }
                    | GroupwareError::Mail(MailError::Refused(_))
                    | GroupwareError::PreconditionFailed),
                ) => {
                    imported.refused.push((uid, error.to_string()));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(imported)
    }

    /// An object of a file with what is too large for a text, or there already, as an attachment.
    async fn imported(&self, viewer: Viewer, existing: Option<Uuid>, object: String) -> Result<String> {
        let before = match existing {
            Some(id) => self.object_text(viewer, id).await?,
            None => None,
        };
        let received = self.received_within(viewer, before.as_deref(), &object, |_| None, usize::MAX).await?;
        Ok(received.unwrap_or(object))
    }

    /// The text of an event, a task or a contact the viewer reads.
    pub async fn object_text(&self, viewer: Viewer, id: Uuid) -> Result<Option<String>> {
        if let Some((_, text)) = self.event_data(viewer, &[id]).await?.pop() {
            return Ok(Some(text));
        }
        Ok(self.contact_data(viewer.account(), &[id]).await?.pop().map(|(_, text)| text))
    }
}
