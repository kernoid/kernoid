// SPDX-License-Identifier: MIT
//! Decrypted mail indexed: subject, people, body, attachments, facets and date; gone from the device, gone from the
//! index.

use std::cell::RefCell;
use std::collections::BTreeMap;

use kernoid_search::mail::{Decrypted, DecryptedMail, MailSource};
use kernoid_search::{Index, Language, Query, SearchOptions, SourceError};
use rusqlite::Connection;

struct Device(RefCell<BTreeMap<String, Decrypted>>);

impl DecryptedMail for &Device {
    fn account(&self) -> &str {
        "alice@example.org"
    }
    fn messages(&self) -> Result<Vec<(String, String)>, SourceError> {
        Ok(self
            .0
            .borrow()
            .iter()
            .map(|(id, m)| (id.clone(), format!("{}:{}", m.raw.len(), m.keywords.join(","))))
            .collect())
    }
    fn message(&self, id: &str) -> Result<Option<Decrypted>, SourceError> {
        Ok(self.0.borrow().get(id).cloned())
    }
}

const PLAIN: &str = "From: Bob Beispiel <bob@example.org>\r\nTo: Alice <alice@example.org>\r\nSubject: Angebot für den Garten\r\nDate: Thu, 19 Mar 2026 10:00:00 +0100\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHallo Alice, anbei die Preise für die Gärten.\r\n";

const MIXED: &str = "From: Carol <carol@example.org>\r\nTo: alice@example.org\r\nSubject: Meeting notes\r\nDate: Fri, 20 Mar 2026 09:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>We were <b>running</b> late.</p>\r\n--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"protokoll.pdf\"\r\n\r\nJVBERi0=\r\n--b--\r\n";

fn ids(index: &Index<'_>, query: &str) -> Vec<String> {
    let results = index.search(&Query::parse(query).unwrap(), &SearchOptions::default()).unwrap();
    results.hits.into_iter().map(|h| h.id).collect()
}

#[test]
fn decrypted_mail() {
    let device = Device(RefCell::new(BTreeMap::new()));
    device
        .0
        .borrow_mut()
        .insert("m1".into(), Decrypted { raw: PLAIN.into(), mailboxes: vec!["inbox".into()], keywords: vec![] });
    device.0.borrow_mut().insert(
        "m2".into(),
        Decrypted { raw: MIXED.into(), mailboxes: vec!["archive".into()], keywords: vec!["$seen".into()] },
    );
    let db = Connection::open_in_memory().unwrap();
    let index = Index::open(&db, "mail", 1, &[Language::German, Language::English]).unwrap();
    let source = MailSource::new(&device, None);
    assert_eq!(index.update(&source, &source, 10).unwrap().indexed, 2);

    assert_eq!(ids(&index, "garten"), ["m1"]);
    assert_eq!(ids(&index, "subject:angebot"), ["m1"]);
    assert_eq!(ids(&index, "beispiel"), ["m1"]);
    assert_eq!(ids(&index, "from:bob@example.org"), ["m1"]);
    assert_eq!(ids(&index, "runs"), ["m2"]);
    assert_eq!(ids(&index, "protokoll"), ["m2"]);
    assert_eq!(ids(&index, "attachment:yes"), ["m2"]);
    assert_eq!(ids(&index, "mailbox:archive keyword:$seen"), ["m2"]);
    assert_eq!(ids(&index, "date:2026-03-19"), ["m1"]);
    let hit = &index.search(&Query::parse("gärten").unwrap(), &SearchOptions::default()).unwrap().hits[0];
    assert!(hit.snippets.iter().any(|s| s.field == "subject"));

    device.0.borrow_mut().remove("m2");
    assert_eq!(index.update(&source, &source, 10).unwrap().removed, 1);
    assert!(ids(&index, "protokoll").is_empty());
}
