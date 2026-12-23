// SPDX-License-Identifier: AGPL-3.0-or-later
//! `Thread/get`, `Identity/get`, `EmailSubmission/set` and `/get`, `SearchSnippet/get` (RFC 8621, 3, 6, 7 and 5).

use std::collections::{BTreeSet, HashMap, HashSet};

use bytes::Bytes;
use jiff_sqlx::ToSqlx;
use kernoid_mail::{Access, HELD_SUBMISSION, MailError, SendError};
use kernoid_mime::Message;
use kernoid_platform::jobs::{Queue, kernoid_jobs::NewJob};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    method::{Found, Object, Set, SetError, filter_texts},
    request::{Context, MethodError, MethodResult},
};

/// An identity's id: derived from its address, which JMAP ids cannot hold as it is.
fn identity_id(address: &str) -> String {
    Sha256::digest(address.as_bytes())[..12].iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The message without its `Bcc` header, as it is sent (RFC 8621, 7.5).
fn without_bcc(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    let mut dropping = false;
    while !rest.is_empty() {
        let end = rest.iter().position(|&b| b == b'\n').map_or(rest.len(), |i| i + 1);
        let (line, tail) = rest.split_at(end);
        if line == b"\r\n" || line == b"\n" {
            out.extend_from_slice(rest);
            return out;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            dropping = line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"bcc:");
        }
        if !dropping {
            out.extend_from_slice(line);
        }
        rest = tail;
    }
    out
}

impl Context<'_> {
    pub async fn thread_get(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let mail = self.jmap.mail();
        let wanted = self.get(&args)?.ids.ok_or_else(|| MethodError::new("requestTooLarge", "name the threads"))?;
        let mut found = Found::default();
        for id in wanted {
            let mut emails = match self.id(&id) {
                Some(thread) => match mail.thread(account, thread).await {
                    Err(MailError::NotFound(_)) => Vec::new(),
                    emails => emails?,
                },
                None => Vec::new(),
            };
            if !access.owned && !emails.is_empty() {
                let mut readable = mail.emails(account, &emails).await?;
                readable.retain(|email| crate::blob::readable(email, &access));
                emails.retain(|id| readable.iter().any(|email| email.id == *id));
            }
            if emails.is_empty() {
                found.not_found.push(id);
            } else {
                found.list.push(json!({ "id": id, "emailIds": emails }));
            }
        }
        found.answer("Thread/get", account, mail.state(account).await?)
    }

    /// One identity per address of the account, with its display name; read-only for now. Others have them only
    /// with send as (KPR 0002, 12.2). In one's own store also the addresses of groups one may send as (10.1), with
    /// the group's name.
    async fn identities(&self, access: &Access) -> Result<Vec<(String, String, String)>, MethodError> {
        if !access.send_as {
            return Ok(Vec::new());
        }
        let mail = self.jmap.mail();
        let (name, addresses) = mail.account_addresses(access.owner).await?;
        let mut identities: Vec<_> =
            addresses.into_iter().map(|address| (identity_id(&address), name.clone(), address)).collect();
        if access.owned {
            for (group, address) in mail.group_sender_addresses(access.owner).await? {
                identities.push((identity_id(&address), group, address));
            }
        }
        Ok(identities)
    }

    pub async fn identity_get(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let identities = self.identities(&access).await?;
        let object = |(id, name, email): &(String, String, String)| {
            json!({
                "id": id, "name": name, "email": email, "replyTo": null, "bcc": null,
                "textSignature": "", "htmlSignature": "", "mayDelete": false,
            })
        };
        self.get(&args)?.choose(&identities, |identity| identity.0.clone(), |identity| object(identity)).answer(
            "Identity/get",
            access.owner,
            "0",
        )
    }

    pub async fn submission_set(&mut self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let mail = self.jmap.mail().clone();
        // Sending changes nothing in the store, so its state is looked at once.
        let mut set = Set::new(&args, account, mail.state(account).await?)?;
        let identities = self.identities(&access).await?;
        let mut sent: Vec<(String, Uuid)> = Vec::new();
        for (creation, object) in set.creates() {
            let result = self.submit(&access, &object, &identities).await.map(|(id, email, send_at, undo_status)| {
                sent.push((creation.clone(), email));
                json!({ "id": id.to_string(), "undoStatus": undo_status, "sendAt": send_at })
            });
            set.created(&mut self.created, creation, result);
        }
        let mut canceled: Vec<Uuid> = Vec::new();
        // Taking back what is held (undoStatus "canceled"); nothing else of a submission changes.
        for (id, patch) in set.updates() {
            // Who may not send as the account does not hear of what it sent either.
            if !access.send_as {
                set.updated(id, Err(SetError::not_found()));
                continue;
            }
            let cancels = patch.len() == 1 && patch.get("undoStatus").and_then(Value::as_str) == Some("canceled");
            let result = if !cancels {
                Err(SetError::invalid("only undoStatus may change, to canceled"))
            } else if let Some(submission) = self.id(&id)
                && mail.cancel_held(account, submission).await?
            {
                canceled.push(submission);
                Ok(())
            } else {
                Err(SetError::new("cannotUnsend", "it was sent already, or never held"))
            };
            set.updated(id, result);
        }
        set.refuse_destroys(&SetError::forbidden("submissions are kept"));
        let mut responses = set.finish("EmailSubmission/set", mail.state(account).await?)?;

        // What follows on success (RFC 8621, 7.5): an implicit Email/set. It names submissions – by creation id, or by
        // the id of one that was there –, and only what became of one here and now brings its email along.
        let emails: HashMap<Uuid, Uuid> = match canceled.is_empty() {
            true => HashMap::new(),
            false => sqlx::query!(
                "SELECT id, email_id FROM email_submissions WHERE account_id = $1 AND id = ANY($2)",
                account,
                &canceled
            )
            .fetch_all(mail.pool())
            .await
            .map_err(MethodError::server_fail)?
            .into_iter()
            .map(|row| (row.id, row.email_id))
            .collect(),
        };
        let email_of = |reference: &str| {
            let created = reference.strip_prefix('#');
            let created = created.and_then(|creation| sent.iter().find(|(sent, _)| sent == creation));
            match created {
                Some((_, email)) => Some(*email),
                None => emails.get(&self.id(reference)?).copied(),
            }
        };
        let mut update = Object::new();
        for (reference, patch) in args.get("onSuccessUpdateEmail").and_then(Value::as_object).into_iter().flatten() {
            if let Some(email) = email_of(reference) {
                update.insert(email.to_string(), patch.clone());
            }
        }
        let destroy: Vec<Uuid> = args
            .get("onSuccessDestroyEmail")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(email_of)
            .collect();
        if !update.is_empty() || !destroy.is_empty() {
            let mut follows = Object::new();
            follows.insert("accountId".into(), json!(account));
            follows.insert("update".into(), Value::Object(update));
            follows.insert("destroy".into(), json!(destroy));
            responses.extend(self.email_set(follows).await?);
        }
        Ok(responses)
    }

    /// Sends a stored email: from one of the account's identities, to the envelope's recipients or else to everyone
    /// in `To`, `Cc` and `Bcc`.
    async fn submit(
        &self,
        access: &Access,
        object: &Object,
        identities: &[(String, String, String)],
    ) -> Result<(Uuid, Uuid, jiff::Timestamp, &'static str), SetError> {
        let account = access.owner;
        let mail = self.jmap.mail();
        let identity = object
            .get("identityId")
            .and_then(Value::as_str)
            .ok_or_else(|| SetError::invalid("identityId is required"))?;
        let (_, _, address) = identities
            .iter()
            .find(|candidate| candidate.0 == identity)
            .ok_or_else(|| SetError::new("forbiddenFrom", "no such identity"))?;
        let email = object
            .get("emailId")
            .and_then(Value::as_str)
            .and_then(|id| self.id(id))
            .ok_or_else(|| SetError::new("invalidEmail", "no such email"))?;
        if !self.jmap.may_read(access, email).await.unwrap_or(false) {
            return Err(SetError::new("invalidEmail", "no such email"));
        }
        let raw = mail.raw_email(account, email).await.map_err(|_| SetError::of("invalidEmail"))?;
        let message = Message::parse(&raw[..]).ok_or_else(|| SetError::of("invalidEmail"))?;
        // Every sender address must be the account's own (KPR 0002, 10.1).
        let own: BTreeSet<&str> = identities.iter().map(|identity| identity.2.as_str()).collect();
        let senders: Vec<String> = message
            .from()
            .map(|from| from.mailboxes().filter_map(|addr| addr.address()).map(str::to_lowercase).collect())
            .unwrap_or_default();
        if senders.is_empty() || senders.iter().any(|sender| !own.contains(sender.as_str())) {
            return Err(SetError::new("forbiddenFrom", "send as the account's own addresses"));
        }
        let envelope = object.get("envelope");
        let mail_from = envelope
            .and_then(|envelope| envelope.get("mailFrom"))
            .and_then(|from| from.get("email"))
            .and_then(Value::as_str)
            .map_or_else(|| address.clone(), str::to_lowercase);
        if !own.contains(mail_from.as_str()) {
            return Err(SetError::new("forbiddenMailFrom", "send as the account's own addresses"));
        }
        let mut recipients: Vec<String> =
            match envelope.and_then(|envelope| envelope.get("rcptTo")).and_then(Value::as_array) {
                Some(list) => list
                    .iter()
                    .filter_map(|rcpt| rcpt.get("email").and_then(Value::as_str))
                    .map(str::to_lowercase)
                    .collect(),
                None => [message.to(), message.cc(), message.bcc()]
                    .into_iter()
                    .flatten()
                    .flat_map(|list| {
                        list.mailboxes().filter_map(|addr| addr.address()).map(str::to_lowercase).collect::<Vec<_>>()
                    })
                    .collect(),
            };
        recipients.sort();
        recipients.dedup();
        if recipients.is_empty() {
            return Err(SetError::of("noRecipients"));
        }
        drop(message);
        let sending = Bytes::from(without_bcc(&raw));
        let send_error = |error: SendError| match error {
            SendError::InvalidRecipient(recipient) => {
                SetError::of("invalidRecipients").with("invalidRecipients", json!([recipient]))
            }
            SendError::Mail(error) => error.into(),
        };
        // Held for later (RFC 8621, 7; FUTURERELEASE, RFC 4865): what is held is checked now and sent by the worker.
        let hold = hold_for(envelope).map_err(SetError::invalid)?;
        let id = Uuid::now_v7();
        if let Err(error) = mail.check_recipients(&recipients).await {
            if matches!(error, SendError::InvalidRecipient(_)) {
                mail.count_refused(account, 1).await;
            }
            return Err(send_error(error));
        }
        // Held for later or not: counted once, when it is submitted.
        mail.count_sent(account, recipients.len()).await?;
        match hold {
            Some(_) => mail.hold(account, id, sending).await?,
            None => mail
                .send_now(account, &mail_from, &recipients, sending, self.jmap.queue_lifetime)
                .await
                .map_err(send_error)?,
        }
        let send_at = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(hold.unwrap_or(0));
        let undo_status = if hold.is_some() { "pending" } else { "final" };
        let mut tx = mail.pool().begin().await?;
        // A held message counts as left behind until the submission that needs it is recorded (KPR 0002, 7).
        if hold.is_some() && !mail.keep_held(&mut tx, account, id).await? {
            return Err(SetError::invalid("holding the email took too long"));
        }
        sqlx::query!(
            "INSERT INTO email_submissions (id, account_id, email_id, identity_id, envelope_from, recipients, send_at,
                                            undo_status)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            id,
            account,
            email,
            identity,
            mail_from,
            &recipients,
            send_at.to_sqlx(),
            undo_status,
        )
        .execute(&mut *tx)
        .await?;
        if hold.is_some() {
            // Sent at its time; those of one account one after the other, in order.
            let job = NewJob::new(HELD_SUBMISSION, json!({ "submission": id }))
                .at(send_at)
                .exclusive(format!("{HELD_SUBMISSION}:{account}"));
            Queue::new(mail.pool().clone()).add(&mut tx, job).await.map_err(|error| {
                tracing::error!(%error, "adding the job of a held submission");
                SetError::of("serverFail")
            })?;
        }
        tx.commit().await?;
        Ok((id, email, send_at, undo_status))
    }

    pub async fn submission_get(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        if !access.send_as {
            return Err(MethodError::new("forbidden", "only who may send as the account sees what it sent"));
        }
        let account = access.owner;
        let rows = sqlx::query!(
            "SELECT id, email_id, identity_id, envelope_from, recipients, send_at, undo_status FROM email_submissions
             WHERE account_id = $1 ORDER BY send_at DESC LIMIT 500",
            account,
        )
        .fetch_all(self.jmap.mail().pool())
        .await
        .map_err(MethodError::server_fail)?;
        let found = self.get(&args)?.choose(
            &rows,
            |row| row.id.to_string(),
            |row| {
                let address = |email: &String| json!({ "email": email, "parameters": null });
                json!({
                    "id": row.id.to_string(),
                    "identityId": row.identity_id,
                    "emailId": row.email_id.to_string(),
                    "threadId": null,
                    "envelope": {
                        "mailFrom": address(&row.envelope_from),
                        "rcptTo": row.recipients.iter().map(address).collect::<Vec<_>>(),
                    },
                    "sendAt": row.send_at,
                    "undoStatus": row.undo_status,
                    "deliveryStatus": null,
                    "dsnBlobIds": [],
                    "mdnBlobIds": [],
                })
            },
        );
        found.answer("EmailSubmission/get", account, self.jmap.mail().state(account).await?)
    }

    /// `SearchSnippet/get` (RFC 8621, 5.1): subject and preview with the words of the filter's `text`, `body` and
    /// `subject` conditions marked; null where none is found.
    pub async fn snippet_get(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let wanted = crate::method::ids(&args, "emailIds")?;
        let words = args.get("filter").map(filter_words).unwrap_or_default();
        let ids: Vec<Uuid> = wanted.iter().filter_map(|id| self.id(id)).collect();
        let emails = self.jmap.mail().emails(account, &ids).await?;
        let mut found = Found::default();
        for id in wanted {
            match self.id(&id).and_then(|id| emails.iter().find(|email| email.id == id)) {
                Some(email) if crate::blob::readable(email, &access) => found.list.push(json!({
                    "emailId": id,
                    "subject": highlight(email.subject.as_deref().unwrap_or_default(), &words),
                    "preview": highlight(&email.preview, &words),
                })),
                _ => found.not_found.push(id),
            }
        }
        found.stateless("SearchSnippet/get", account)
    }
}

/// The words a filter searches for, lower case.
fn filter_words(filter: &Value) -> HashSet<String> {
    let mut texts = Vec::new();
    filter_texts(filter, &["text", "body", "subject"], &mut texts);
    let words = texts.iter().flat_map(|text| text.split(|c: char| !c.is_alphanumeric()));
    words.filter(|word| !word.is_empty()).map(str::to_lowercase).collect()
}

/// `text` as HTML with the words that begin with one of `words` in `<mark>`; `None` if there is none.
fn highlight(text: &str, words: &HashSet<String>) -> Option<String> {
    let begins = |word: &str| {
        let word = word.to_lowercase();
        word.char_indices().any(|(at, c)| words.contains(&word[..at + c.len_utf8()]))
    };
    let escape = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let mut out = String::with_capacity(text.len() + 32);
    let mut marked = false;
    let mut rest = text;
    while !rest.is_empty() {
        let start = rest.find(char::is_alphanumeric).unwrap_or(rest.len());
        out.push_str(&escape(&rest[..start]));
        rest = &rest[start..];
        let end = rest.find(|c: char| !c.is_alphanumeric()).unwrap_or(rest.len());
        let word = &rest[..end];
        if begins(word) {
            out.push_str("<mark>");
            out.push_str(&escape(word));
            out.push_str("</mark>");
            marked = true;
        } else {
            out.push_str(&escape(word));
        }
        rest = &rest[end..];
    }
    marked.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcc_is_removed_before_sending() {
        let raw = b"From: a@x.example\r\nBcc: secret@y.example,\r\n other@y.example\r\nSubject: Hi\r\n\r\nBcc: stays in the body\r\n";
        assert_eq!(
            String::from_utf8(without_bcc(raw)).unwrap(),
            "From: a@x.example\r\nSubject: Hi\r\n\r\nBcc: stays in the body\r\n"
        );
        assert_eq!(identity_id("alice@firma.example").len(), 24);
        let words = HashSet::from(["lun".to_owned()]);
        assert_eq!(
            highlight("Lunch <today> & lunacy", &words).as_deref(),
            Some("<mark>Lunch</mark> &lt;today&gt; &amp; <mark>lunacy</mark>")
        );
        assert_eq!(highlight("nothing", &words), None);
    }
}

/// The longest a submission may be held (`maxDelayedSend` in the session).
pub(crate) const MAX_DELAYED_SEND: i64 = 60;

/// How long a submission is held: `HOLDFOR` (seconds) or `HOLDUNTIL` (a time) among the parameters of the envelope's
/// `mailFrom` (RFC 8621, 7; RFC 4865), up to [`MAX_DELAYED_SEND`]; none sends at once.
fn hold_for(envelope: Option<&Value>) -> Result<Option<i64>, String> {
    let parameters = envelope.and_then(|envelope| envelope.get("mailFrom")).and_then(|from| from.get("parameters"));
    let Some(parameters) = parameters.and_then(Value::as_object) else {
        return Ok(None);
    };
    let seconds = if let Some(value) = parameters.get("HOLDFOR") {
        value
            .as_str()
            .and_then(|text| text.parse::<i64>().ok())
            .or_else(|| value.as_i64())
            .ok_or("HOLDFOR is a number of seconds")?
    } else if let Some(value) = parameters.get("HOLDUNTIL") {
        let until =
            value.as_str().and_then(|text| text.parse::<jiff::Timestamp>().ok()).ok_or("HOLDUNTIL is a date-time")?;
        (until - jiff::Timestamp::now()).as_secs().max(0)
    } else {
        return Ok(None);
    };
    if !(0..=MAX_DELAYED_SEND).contains(&seconds) {
        return Err(format!("a submission is held for up to {MAX_DELAYED_SEND} seconds"));
    }
    Ok((seconds > 0).then_some(seconds))
}

#[cfg(test)]
mod hold_tests {
    use serde_json::json;

    use super::hold_for;

    #[test]
    fn submissions_are_held_for_seconds_or_until_a_time() {
        let with = |parameters| json!({ "mailFrom": { "email": "a@b", "parameters": parameters } });
        assert_eq!(hold_for(None), Ok(None));
        assert_eq!(hold_for(Some(&with(json!(null)))), Ok(None));
        assert_eq!(hold_for(Some(&with(json!({ "HOLDFOR": "10" })))), Ok(Some(10)));
        assert_eq!(hold_for(Some(&with(json!({ "HOLDFOR": "0" })))), Ok(None));
        assert!(hold_for(Some(&with(json!({ "HOLDFOR": "100000" })))).is_err());
        assert!(hold_for(Some(&with(json!({ "HOLDFOR": "soon" })))).is_err());
        let soon = (jiff::Timestamp::now() + jiff::SignedDuration::from_secs(30)).to_string();
        assert!(matches!(hold_for(Some(&with(json!({ "HOLDUNTIL": soon })))), Ok(Some(29..=30))));
    }
}
