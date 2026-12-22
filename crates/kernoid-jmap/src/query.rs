// SPDX-License-Identifier: AGPL-3.0-or-later
//! `Email/query` (RFC 8621, 4.4): filters and sorts over what PostgreSQL holds of the account's emails, in kernoid;
//! `body` and `text` use the full-text index (KPR 0002, 13.1). `header` is in the raw message only: the emails whose
//! answer depends on it are opened, up to [`MAX_OPENED`].

use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

use futures_util::{StreamExt, TryStreamExt, stream};
use jiff::Timestamp;
use kernoid_mail::{AddressInfo, EmailInfo};
use kernoid_mime::Message;
use serde_json::Value;
use uuid::Uuid;

use crate::{
    method::{Comparator, Object, Page, comparators, decide, filter, filter_texts, unsupported_filter},
    request::{Context, MethodError, MethodResult},
};

/// How many messages one query opens to look at their headers; a filter that needs more is refused (RFC 8620, 5.5:
/// `unsupportedFilter` asks for a simpler one), as each is read from the object storage.
pub(crate) const MAX_OPENED: usize = 2000;

/// What `Email/query` filters by (RFC 8621, 4.4.1).
const CONDITIONS: [&str; 20] = [
    "inMailbox",
    "inMailboxOtherThan",
    "before",
    "after",
    "minSize",
    "maxSize",
    "allInThreadHaveKeyword",
    "someInThreadHaveKeyword",
    "noneInThreadHaveKeyword",
    "hasKeyword",
    "notKeyword",
    "hasAttachment",
    "text",
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "body",
    "header",
];

pub(crate) const SORT_PROPERTIES: [&str; 9] = [
    "receivedAt",
    "sentAt",
    "size",
    "from",
    "to",
    "subject",
    "hasKeyword",
    "allInThreadHaveKeyword",
    "someInThreadHaveKeyword",
];

/// The keywords of each thread's emails, for the thread conditions.
type Threads = HashMap<Uuid, Vec<Vec<String>>>;

/// The emails whose text has the words of each `body` and `text` condition, looked up before the filter runs.
type Found = HashMap<String, HashSet<Uuid>>;

/// The header fields of the messages that were opened: names and values as text, lower case.
type Headers = HashMap<Uuid, Vec<(String, String)>>;

/// A `header` condition: the field's name and, if given, a text in its value – lower case.
fn header_condition(value: &Value) -> Result<(String, Option<String>), MethodError> {
    let words: Option<Vec<String>> =
        value.as_array().and_then(|list| list.iter().map(|word| word.as_str().map(str::to_lowercase)).collect());
    match words.as_deref() {
        Some([name]) if !name.is_empty() => Ok((name.clone(), None)),
        Some([name, text]) if !name.is_empty() => Ok((name.clone(), Some(text.clone()))),
        _ => Err(MethodError::invalid("header is a name, or a name and a text")),
    }
}

fn date(value: &Value) -> Result<Timestamp, MethodError> {
    value
        .as_str()
        .and_then(|date| date.parse::<jiff::Timestamp>().ok())
        .ok_or_else(|| MethodError::invalid("a date is UTCDate"))
}

fn contains(list: &[AddressInfo], needle: &str) -> bool {
    list.iter().any(|address| {
        address.email.to_lowercase().contains(needle)
            || address.name.as_deref().is_some_and(|name| name.to_lowercase().contains(needle))
    })
}

fn keyword(value: &Value) -> Result<String, MethodError> {
    value.as_str().map(str::to_lowercase).ok_or_else(|| MethodError::invalid("a keyword is a string"))
}

impl Context<'_> {
    /// Whether an email matches; `None` if that depends on headers that were not opened yet.
    fn matches(
        &self,
        email: &EmailInfo,
        filter: &Value,
        threads: &Threads,
        found: &Found,
        headers: &Headers,
    ) -> Result<Option<bool>, MethodError> {
        let thread = threads.get(&email.thread_id).map(Vec::as_slice).unwrap_or_default();
        decide(filter, &mut |key, value| {
            let text = || value.as_str().map(str::to_lowercase).unwrap_or_default();
            let in_body =
                || value.as_str().and_then(|value| found.get(value)).is_some_and(|ids| ids.contains(&email.id));
            Ok(Some(match key {
                "inMailbox" => {
                    let mailbox = value.as_str().and_then(|id| self.id(id));
                    email.mailboxes.iter().any(|(id, _)| Some(*id) == mailbox)
                }
                "inMailboxOtherThan" => {
                    let excluded: Vec<Uuid> = value
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|id| id.as_str().and_then(|id| self.id(id)))
                        .collect();
                    email.mailboxes.iter().any(|(id, _)| !excluded.contains(id))
                }
                "before" => email.received_at < date(value)?,
                "after" => email.received_at >= date(value)?,
                "minSize" => email.size >= value.as_u64().unwrap_or(0),
                "maxSize" => email.size < value.as_u64().unwrap_or(u64::MAX),
                "hasKeyword" => email.keywords.contains(&keyword(value)?),
                "notKeyword" => !email.keywords.contains(&keyword(value)?),
                "allInThreadHaveKeyword" => {
                    let keyword = keyword(value)?;
                    thread.iter().all(|keywords| keywords.contains(&keyword))
                }
                "someInThreadHaveKeyword" => {
                    let keyword = keyword(value)?;
                    thread.iter().any(|keywords| keywords.contains(&keyword))
                }
                "noneInThreadHaveKeyword" => {
                    let keyword = keyword(value)?;
                    !thread.iter().any(|keywords| keywords.contains(&keyword))
                }
                "hasAttachment" => email.has_attachment == value.as_bool().unwrap_or(true),
                "from" => contains(&email.from, &text()),
                "to" => contains(&email.to, &text()),
                "cc" => contains(&email.cc, &text()),
                "bcc" => contains(&email.bcc, &text()),
                "subject" => email.subject.as_deref().unwrap_or_default().to_lowercase().contains(&text()),
                "text" => {
                    let needle = text();
                    [&email.from, &email.to, &email.cc, &email.bcc].iter().any(|list| contains(list, &needle))
                        || email.subject.as_deref().unwrap_or_default().to_lowercase().contains(&needle)
                        || in_body()
                }
                "body" => in_body(),
                "header" => {
                    let (name, text) = header_condition(value)?;
                    let Some(fields) = headers.get(&email.id) else { return Ok(None) };
                    fields.iter().any(|(field, value)| {
                        *field == name && text.as_ref().is_none_or(|text| value.contains(text.as_str()))
                    })
                }
                other => return Err(unsupported_filter(other)),
            }))
        })
    }

    /// The headers of emails, from their messages.
    async fn open_headers(&self, account: Uuid, emails: &[Uuid]) -> Result<Headers, MethodError> {
        if emails.len() > MAX_OPENED {
            return Err(MethodError::new(
                "unsupportedFilter",
                format!("more than {MAX_OPENED} emails would have to be opened for their headers: narrow the filter"),
            ));
        }
        let mail = self.jmap.mail();
        stream::iter(emails.iter().copied())
            .map(|email| async move {
                let raw = mail.raw_email(account, email).await?;
                let fields = Message::parse(&raw[..]).map_or_else(Vec::new, |message| {
                    let fields = message.root().headers().iter();
                    fields.map(|field| (field.name().to_lowercase(), field.text().to_lowercase())).collect()
                });
                Ok((email, fields))
            })
            .buffer_unordered(8)
            .try_collect()
            .await
    }

    pub async fn email_query(&self, args: Object) -> MethodResult {
        let access = self.access(&args).await?;
        let account = access.owner;
        let mail = self.jmap.mail();
        let filter = filter(&args, &CONDITIONS)?;
        let mut comparators = comparators(&args, &SORT_PROPERTIES)?;
        if args.get("sort").is_none_or(Value::is_null) {
            comparators.push(Comparator { property: "receivedAt".into(), ascending: false, keyword: None });
        }
        let mut all = mail.emails(account, &mail.email_ids(account).await?).await?;
        if !access.owned {
            all.retain(|email| crate::blob::readable(email, &access));
        }
        let mut threads: Threads = HashMap::new();
        for email in &all {
            threads.entry(email.thread_id).or_default().push(email.keywords.clone());
        }
        let mut found = Found::new();
        let mut texts = Vec::new();
        filter_texts(&filter, &["body", "text"], &mut texts);
        for text in texts {
            if let std::collections::hash_map::Entry::Vacant(slot) = found.entry(text) {
                let ids = mail.search_text(account, slot.key()).await?;
                slot.insert(ids);
            }
        }
        // First by what the database holds; what is left open depends on headers.
        let mut headers = Headers::new();
        let mut closed = Vec::new();
        for email in &all {
            if self.matches(email, &filter, &threads, &found, &headers)?.is_none() {
                closed.push(email.id);
            }
        }
        if !closed.is_empty() {
            headers = self.open_headers(account, &closed).await?;
        }
        let mut emails = Vec::with_capacity(all.len());
        for email in &all {
            if self.matches(email, &filter, &threads, &found, &headers)? == Some(true) {
                emails.push(email);
            }
        }

        let first = |list: &[AddressInfo]| {
            list.first().map(|address| address.name.clone().unwrap_or_else(|| address.email.clone()).to_lowercase())
        };
        emails.sort_by(|a, b| {
            for Comparator { property, ascending, keyword } in &comparators {
                let has = |email: &EmailInfo, scope: &str| {
                    let keyword = keyword.clone().unwrap_or_default();
                    let thread = threads.get(&email.thread_id).map(Vec::as_slice).unwrap_or_default();
                    match scope {
                        "all" => thread.iter().all(|keywords| keywords.contains(&keyword)),
                        "some" => thread.iter().any(|keywords| keywords.contains(&keyword)),
                        _ => email.keywords.contains(&keyword),
                    }
                };
                let order = match property.as_str() {
                    "receivedAt" => a.received_at.cmp(&b.received_at),
                    "sentAt" => a.sent_at.cmp(&b.sent_at),
                    "size" => a.size.cmp(&b.size),
                    "from" => first(&a.from).cmp(&first(&b.from)),
                    "to" => first(&a.to).cmp(&first(&b.to)),
                    "subject" => {
                        a.subject.as_deref().map(str::to_lowercase).cmp(&b.subject.as_deref().map(str::to_lowercase))
                    }
                    "hasKeyword" => has(a, "one").cmp(&has(b, "one")),
                    "allInThreadHaveKeyword" => has(a, "all").cmp(&has(b, "all")),
                    "someInThreadHaveKeyword" => has(a, "some").cmp(&has(b, "some")),
                    _ => Ordering::Equal,
                };
                let order = if *ascending { order } else { order.reverse() };
                if order != Ordering::Equal {
                    return order;
                }
            }
            b.id.cmp(&a.id)
        });
        if args.get("collapseThreads").and_then(Value::as_bool).unwrap_or(false) {
            let mut seen = std::collections::HashSet::new();
            emails.retain(|email| seen.insert(email.thread_id));
        }

        let ids: Vec<String> = emails.iter().map(|email| email.id.to_string()).collect();
        let mut page = Page::new(&args)?;
        page.anchor = page.anchor.map(|anchor| self.created_or(&anchor));
        page.answer("Email/query", account, mail.state(account).await?, &ids)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_header_condition_is_a_name_and_perhaps_a_text() {
        assert_eq!(header_condition(&json!(["List-Id"])), Ok(("list-id".into(), None)));
        assert_eq!(header_condition(&json!(["X-A", "Foo"])), Ok(("x-a".into(), Some("foo".into()))));
        for wrong in [json!([]), json!(["a", "b", "c"]), json!("List-Id"), json!([1]), json!([""])] {
            assert_eq!(header_condition(&wrong).unwrap_err().kind, "invalidArguments");
        }
    }
}
