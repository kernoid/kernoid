// SPDX-License-Identifier: AGPL-3.0-or-later
//! Invitations by mail (iMIP, RFC 6047; KPR 0004, 7): each iTIP message as an email from the account, through the
//! queue of outgoing mail, which signs it with DKIM on the way out: a text part, the iTIP object as
//! `text/calendar; method=…`, and the same as an attachment.

use kernoid_mail::Recipient;
use kernoid_mime::{MessageBuilder, Part};
use kernoid_pim::Component;
use uuid::Uuid;

use crate::{
    Groupware, GroupwareError, Result, Viewer, attachments,
    scheduling::{ItipMessage, ItipSummary},
};

/// The summary of the first event in an iTIP object, for the subject.
fn title(ical: &Component, language: &str) -> String {
    ical.schedulable().find_map(|component| component.text("SUMMARY")).map_or_else(
        || {
            match language {
                "de" => "(ohne Titel)",
                "pl" => "(bez tytułu)",
                _ => "(no title)",
            }
            .to_owned()
        },
        |text| text.chars().take(200).collect(),
    )
}

/// The subject and text of the email, in the sender's language (`de`, `pl`, else English).
fn wording(summary: &ItipSummary, title: &str, from: &str, language: &str) -> (String, String) {
    if language == "de" {
        return match summary {
            ItipSummary::Invite => (format!("Einladung: {title}"), format!("{from} lädt Sie zu „{title}“ ein.")),
            ItipSummary::Update => (format!("Geändert: {title}"), format!("{from} hat „{title}“ geändert.")),
            ItipSummary::Cancel => (format!("Abgesagt: {title}"), format!("{from} hat „{title}“ abgesagt.")),
            ItipSummary::Rsvp { part_stat } => {
                let (subject, answer) = match part_stat.as_str() {
                    "ACCEPTED" => ("Zugesagt", "zugesagt"),
                    "DECLINED" => ("Abgelehnt", "abgelehnt"),
                    "TENTATIVE" => ("Vorläufig zugesagt", "vorläufig zugesagt"),
                    "DELEGATED" => ("Weitergegeben", "weitergegeben"),
                    _ => ("Beantwortet", "beantwortet"),
                };
                (format!("{subject}: {title}"), format!("{from} hat „{title}“ {answer}."))
            }
        };
    }
    if language == "pl" {
        return match summary {
            ItipSummary::Invite => (format!("Zaproszenie: {title}"), format!("{from} zaprasza na „{title}”.")),
            ItipSummary::Update => (format!("Zmieniono: {title}"), format!("{from} zmienia „{title}”.")),
            ItipSummary::Cancel => (format!("Odwołano: {title}"), format!("{from} odwołuje „{title}”.")),
            ItipSummary::Rsvp { part_stat } => {
                let (subject, answer) = match part_stat.as_str() {
                    "ACCEPTED" => ("Zaakceptowano", "akceptuje"),
                    "DECLINED" => ("Odrzucono", "odrzuca"),
                    "TENTATIVE" => ("Wstępnie zaakceptowano", "wstępnie akceptuje"),
                    "DELEGATED" => ("Przekazano", "przekazuje"),
                    _ => ("Odpowiedziano", "odpowiada na"),
                };
                (format!("{subject}: {title}"), format!("{from} {answer} „{title}”."))
            }
        };
    }
    match summary {
        ItipSummary::Invite => (format!("Invitation: {title}"), format!("{from} invites you to \"{title}\".")),
        ItipSummary::Update => (format!("Updated: {title}"), format!("{from} changed \"{title}\".")),
        ItipSummary::Cancel => (format!("Cancelled: {title}"), format!("{from} cancelled \"{title}\".")),
        ItipSummary::Rsvp { part_stat } => {
            let answer = match part_stat.as_str() {
                "ACCEPTED" => "accepted",
                "DECLINED" => "declined",
                "TENTATIVE" => "tentatively accepted",
                "DELEGATED" => "delegated",
                _ => "answered",
            };
            (format!("{answer}: {title}"), format!("{from} {answer} \"{title}\"."))
        }
    }
}

impl Groupware {
    /// Queues each message as an email from the account; returns how many were queued.
    pub(crate) async fn send_itip(&self, account: Uuid, messages: Vec<ItipMessage>) -> Result<usize> {
        let principal = self.principal(account).await?;
        let mut queued = 0;
        for message in messages {
            if message.to.is_empty() {
                continue;
            }
            // The change of the calendar is made: an invitation that may not go out does not undo it.
            if let Err(error) = self.mail().count_sent(account, message.to.len()).await {
                tracing::warn!(%error, %account, "an invitation was not sent");
                continue;
            }
            // Accounts here get contents of their own (`deliver_itip`); a message has them in it.
            let named = message.message.to_string();
            let ics = self.with_contents(account, &named).await?;
            let title = title(&message.message, &principal.language);
            let (subject, text) = wording(&message.summary, &title, &principal.display_name, &principal.language);
            let method = message.summary.method().to_owned();
            let mut parts = vec![Part::multipart(
                "alternative",
                vec![
                    Part::text("text/plain", text),
                    Part::text("text/calendar", ics.clone())
                        .parameter("method", method.clone())
                        .parameter("charset", "utf-8"),
                ],
            )];
            // With files in it once, not twice: the message has to fit elsewhere.
            if ics.len() <= crate::ical::MAX_OBJECT_SIZE {
                parts.push(Part::text("application/ics", ics.clone()).attachment("invite.ics"));
            }
            let raw = MessageBuilder::new()
                .from((principal.display_name.as_str(), message.from.as_str()))
                .to(message.to.iter().map(String::as_str))
                .header("Auto-Submitted", "auto-generated")
                .subject(subject)
                .body(Part::multipart("mixed", parts))
                .write();
            // Accounts of this installation get it at once – delivered and applied; the others through the queue.
            let mut remote = Vec::new();
            for to in message.to.iter().map(|to| to.to_lowercase()) {
                match self.mail().resolve_recipient(&to).await? {
                    Recipient::Account { account: recipient, .. } => {
                        self.deliver_itip(account, recipient, &message.from, &to, &raw, &named).await;
                    }
                    Recipient::Group { members, .. } => {
                        for member in members {
                            self.deliver_itip(account, member, &message.from, &to, &raw, &named).await;
                        }
                    }
                    Recipient::NotLocal => remote.push(to),
                    // An SRS address takes bounces only.
                    Recipient::Disabled | Recipient::Unknown | Recipient::Forwarded { .. } => {}
                }
            }
            if !remote.is_empty() {
                self.mail()
                    .enqueue(kernoid_mail::Outgoing {
                        tenant: principal.tenant,
                        account: Some(account),
                        from: &message.from,
                        recipients: &remote,
                        failed: &[],
                        raw: raw.into(),
                        lifetime: self.mail().queue_lifetime(),
                    })
                    .await?;
            }
            queued += 1;
        }
        Ok(queued)
    }

    /// Delivers an invitation email to an account of this installation and applies it to its calendars; the sender
    /// is the account that made it. Failures are logged: the change that caused it is done.
    async fn deliver_itip(&self, sender: Uuid, recipient: Uuid, from: &str, to: &str, raw: &[u8], ics: &str) {
        let delivery = kernoid_mail::Delivery { from, to, junk: false };
        if let Err(error) = self.mail().deliver(recipient, raw.to_vec().into(), delivery).await {
            tracing::warn!(%error, %recipient, "delivering an invitation");
        }
        if let Err(error) = Box::pin(self.apply_own_itip(sender, recipient, from, ics)).await {
            tracing::info!(%error, %recipient, "an invitation was not applied");
        }
    }

    async fn apply_own_itip(&self, sender: Uuid, recipient: Uuid, from: &str, ics: &str) -> Result<usize> {
        if !self.concerns(recipient, ics).await? {
            return Ok(0);
        }
        let (reader, writer) = (Viewer::owner(sender), Viewer::owner(recipient));
        let text = self.with_attachments_taken(reader, writer, ics.to_owned()).await?;
        match (self.receive_own_itip(recipient, from, &text).await, attachments::without(&text)) {
            // Without room for what is attached, the meeting is there all the same.
            (Err(GroupwareError::OverQuota), Some(text)) => self.receive_own_itip(recipient, from, &text).await,
            (result, _) => result,
        }
    }

    /// Applies the iTIP parts of a delivered email (`text/calendar` with a method) to the account's calendars, if
    /// the caller verified that the `From` address is the sender's (DMARC passed, or the sender is logged in).
    pub async fn receive_imip(&self, account: Uuid, raw: &[u8], from_verified: bool) {
        if !from_verified {
            return;
        }
        let Some(message) = kernoid_mime::Message::parse(raw) else { return };
        let Some(from) =
            message.from().and_then(|from| from.first().and_then(|from| from.address().map(str::to_lowercase)))
        else {
            return;
        };
        for part in message.root().parts() {
            let Some(content_type) = part.content_type() else { continue };
            let is_itip = content_type.ctype().eq_ignore_ascii_case("text")
                && content_type.subtype().is_some_and(|subtype| subtype.eq_ignore_ascii_case("calendar"))
                && content_type.attribute("method").is_some();
            if !is_itip {
                continue;
            }
            let Some(text) = part.text() else { continue };
            if let Err(error) = self.receive_itip(account, &from, &text).await {
                tracing::info!(%error, %account, "an invitation was not applied");
            }
            // One iTIP object per message (RFC 6047, 2.4).
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wording_follows_the_senders_language() {
        let invite = ItipSummary::Invite;
        assert_eq!(
            wording(&invite, "Planning", "Alice", "en"),
            ("Invitation: Planning".to_owned(), "Alice invites you to \"Planning\".".to_owned())
        );
        assert_eq!(
            wording(&invite, "Planung", "Alice", "de"),
            ("Einladung: Planung".to_owned(), "Alice lädt Sie zu „Planung“ ein.".to_owned())
        );
        let declined = ItipSummary::Rsvp { part_stat: "DECLINED".into() };
        assert_eq!(wording(&declined, "Planung", "Bob", "de").0, "Abgelehnt: Planung");
        assert_eq!(
            wording(&invite, "Planowanie", "Alicja", "pl"),
            ("Zaproszenie: Planowanie".to_owned(), "Alicja zaprasza na „Planowanie”.".to_owned())
        );
        assert_eq!(wording(&declined, "Planowanie", "Bob", "pl").0, "Odrzucono: Planowanie");
    }
}
