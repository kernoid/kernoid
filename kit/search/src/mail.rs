// SPDX-License-Identifier: MIT
//! Mail as documents (KPR 0017, 3.1): what the device has decrypted of end-to-end encrypted mail, read with
//! kernoid-mime. The server searches plain mail itself; this is for what only the device can read.
//!
//! [`MailSource`] takes the device's own list of decrypted messages ([`Decrypted`]) – the apps keep it as they open
//! messages through the SDK (`kernoid_client::e2e`) – and is the source and the indexer in one. Each message is a
//! document of its id, in the scope of its account. Fields: `subject` (high), `from`, `to`, `cc` (names and
//! addresses, normal), `attachments` (their names, normal), `body` (the text bodies, HTML as text, low). Facets:
//! `from`, `to` (addresses), `mailbox` and `keyword` (as the program gives them), `attachment` (`yes`, `no`). Its date
//! is the message's `Date`.

use kernoid_mime::{AddressList, Message};

use crate::source::{Change, Changes, Document, Field, Indexer, Source, SourceError, Weight};
use crate::{IndexError, Language};

/// A decrypted message as the device keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Decrypted {
    /// The message's raw bytes, decrypted (RFC 5322).
    pub raw: Vec<u8>,
    pub mailboxes: Vec<String>,
    pub keywords: Vec<String>,
}

/// What the device has decrypted of an account's mail.
pub trait DecryptedMail {
    /// The account: the scope of its messages.
    fn account(&self) -> &str;
    /// Every message decrypted on the device, by id, with a stamp that changes when it changes (its state, its
    /// mailboxes and keywords).
    fn messages(&self) -> Result<Vec<(String, String)>, SourceError>;
    /// A message decrypted; `None` when it is gone.
    fn message(&self, id: &str) -> Result<Option<Decrypted>, SourceError>;
}

/// The decrypted mail of an account, to be indexed.
#[derive(Debug)]
pub struct MailSource<M> {
    mail: M,
    language: Option<Language>,
}

impl<M: DecryptedMail> MailSource<M> {
    pub fn new(mail: M, language: Option<Language>) -> Self {
        MailSource { mail, language }
    }
}

impl<M: DecryptedMail> Source for MailSource<M> {
    type Cursor = ();

    fn changes(&self, _cursor: Option<&()>, _limit: usize) -> Result<Changes<()>, SourceError> {
        let changes = self.mail.messages()?.into_iter().map(|(id, stamp)| Change { id, stamp: Some(stamp) }).collect();
        Ok(Changes { changes, cursor: (), more: false, complete: vec![self.mail.account().to_owned()] })
    }
}

impl<M: DecryptedMail> Indexer for MailSource<M> {
    fn document(&self, id: &str) -> Result<Option<Document>, IndexError> {
        let Some(decrypted) = self.mail.message(id).map_err(IndexError::Source)? else { return Ok(None) };
        Ok(Some(document(self.mail.account(), id, &decrypted, self.language)))
    }
}

fn people(list: Option<AddressList>) -> (String, Vec<String>) {
    let mut text = Vec::new();
    let mut addresses = Vec::new();
    for mailbox in list.iter().flat_map(|l| l.mailboxes()) {
        if let Some(name) = mailbox.name() {
            text.push(name.to_owned());
        }
        if let Some(address) = mailbox.address() {
            text.push(address.to_owned());
            addresses.push(address.to_owned());
        }
    }
    (text.join(", "), addresses)
}

/// The document of a decrypted message.
pub fn document(account: &str, id: &str, decrypted: &Decrypted, language: Option<Language>) -> Document {
    let mut document = Document { id: id.to_owned(), scope: account.to_owned(), ..Document::default() };
    for mailbox in &decrypted.mailboxes {
        document.facets.push(("mailbox".into(), mailbox.clone()));
    }
    for keyword in &decrypted.keywords {
        document.facets.push(("keyword".into(), keyword.clone()));
    }
    let Some(message) = Message::parse(&decrypted.raw) else { return document };
    let root = message.root();
    if let Some(subject) = root.subject() {
        document.fields.push(Field::new("subject", subject, Weight::High, language));
    }
    for (name, list) in [("from", root.from()), ("to", root.to()), ("cc", root.cc())] {
        let (text, addresses) = people(list);
        if !text.is_empty() {
            document.fields.push(Field::new(name, text, Weight::Normal, None));
        }
        if name != "cc" {
            document.facets.extend(addresses.into_iter().map(|a| (name.to_owned(), a)));
        }
    }
    let attachments: Vec<String> =
        root.attachments().iter().filter_map(|p| p.attachment_name().map(str::to_owned)).collect();
    document.facets.push(("attachment".into(), if root.has_attachments() { "yes" } else { "no" }.into()));
    if !attachments.is_empty() {
        document.fields.push(Field::new("attachments", attachments.join(", "), Weight::Normal, language));
    }
    let body: Vec<String> = (0..root.text_body().len()).filter_map(|i| root.body_text(i)).collect();
    if !body.is_empty() {
        document.fields.push(Field::new("body", body.join("\n\n"), Weight::Low, language));
    }
    document.date = root.date().map(|d| d.to_timestamp());
    document
}
