// SPDX-License-Identifier: AGPL-3.0-or-later
//! Attachments of events, tasks and contacts (KPR 0004, 20) against PostgreSQL: what a text names is stored, counted
//! and removed, and who may read it.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use bytes::Bytes;
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup, role::Principal};
use kernoid_groupware::{
    Contents, Expect, Groupware, GroupwareError, NewAddressBook, NewCalendar, Viewer,
    attachments::{AttachedTo, MAX_ATTACHMENTS, named, reference},
    holder::GroupwareHolder,
};
use kernoid_mail::{Limits, Mail};
use kernoid_privacy::holder::{ArchiveWriter, Holder, Scope, Subject};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key, garbage};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "operator";
const DATA: &[u8] = b"the minutes of the meeting";

#[derive(Default)]
struct FakeDns(Mutex<HashMap<String, Vec<String>>>);

impl TxtLookup for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lock().unwrap().get(name).cloned().ok_or_else(|| format!("{name}: no records"))
    }
}

struct Setup {
    pool: PgPool,
    identity: Identity,
    groupware: Groupware,
    tenant: Uuid,
}

impl Setup {
    async fn new(pool: PgPool) -> Self {
        let identity = Identity::new(EventStore::new(pool.clone()));
        let instance =
            identity.add_instance("Instance", &DomainName::parse("login.firma.example").unwrap(), WHO).await.unwrap();
        let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
        let domain = DomainName::parse("firma.example").unwrap();
        let token = identity.add_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
        let dns = FakeDns::default();
        dns.0
            .lock()
            .unwrap()
            .insert(format!("{CHALLENGE_LABEL}.firma.example"), vec![format!("kernoid-verification={token}")]);
        identity.verify_tenant_domain(instance, tenant, &domain, &dns, WHO).await.unwrap();
        let main = MainKeys::new(Key::random().unwrap(), Vec::new());
        let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main));
        let mail = Mail::new(pool.clone(), BlobStore::in_memory(keys.clone()), Limits::default());
        Self { groupware: Groupware::new(mail, keys), pool, identity, tenant }
    }

    async fn account(&self, local: &str) -> Uuid {
        let address = Address::parse(&format!("{local}@firma.example")).unwrap();
        self.identity.add_account(self.tenant, &address, local, WHO).await.unwrap()
    }

    async fn store(&self, user: Uuid, account: Uuid, content: &'static [u8]) -> Uuid {
        let content = futures_util::stream::iter([Ok::<_, std::convert::Infallible>(Bytes::from_static(content))]);
        self.groupware.store_attachment(user, account, "text/plain", content, 1000).await.unwrap().id
    }

    async fn used(&self, account: Uuid) -> i64 {
        self.groupware.mail().quota(account).await.unwrap().0 as i64
    }

    /// The contents kept, and the parts of attachments in object storage after everything due was removed.
    async fn kept(&self) -> (i64, i64) {
        garbage::collect(&self.pool, self.groupware.mail().blobs(), 1000).await.unwrap();
        let rows = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM groupware_blobs WHERE staged_by IS NULL"#)
            .fetch_one(&self.pool)
            .await
            .unwrap();
        let waiting = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM blob_garbage"#);
        (rows, waiting.fetch_one(&self.pool).await.unwrap())
    }

    async fn reads(&self, user: Uuid, account: Uuid, id: Uuid) -> bool {
        match self.groupware.attachment(user, account, id, AttachedTo::ANY).await {
            Ok(attachment) => {
                assert_eq!(self.groupware.attachment_bytes(&attachment).await.unwrap(), DATA);
                true
            }
            Err(GroupwareError::NoAttachment) => false,
            Err(error) => panic!("{error}"),
        }
    }
}

fn object(component: &str, uid: &str, lines: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:{component}\r\nUID:{uid}\r\nDTSTAMP:20261001T080000Z\r\n\
         DTSTART:20261110T100000Z\r\n{lines}SUMMARY:x\r\nEND:{component}\r\nEND:VCALENDAR\r\n"
    )
}

fn attach(id: Uuid) -> String {
    format!("ATTACH;FMTTYPE=text/plain:{}\r\n", reference(id))
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_content_lives_as_long_as_something_names_it(pool: PgPool) {
    let setup = Setup::new(pool).await;
    let groupware = &setup.groupware;
    let alice = setup.account("alice").await;
    let me = Viewer::owner(alice);
    let calendar = groupware.default_calendar(alice).await.unwrap().id;

    // Stored, but named by nothing: nobody's yet, and nothing counts.
    let id = setup.store(alice, alice, DATA).await;
    assert_eq!(setup.used(alice).await, 0);
    assert!(!setup.reads(alice, alice, id).await);
    assert_eq!(setup.kept().await, (0, 1));

    let one = object("VEVENT", "one", &attach(id));
    let event = groupware.create_event(me, calendar, &one).await.unwrap();
    assert_eq!(setup.used(alice).await, (one.len() + DATA.len()) as i64);
    assert!(setup.reads(alice, alice, id).await);
    assert_eq!(setup.kept().await, (1, 0));

    // A second event names the same content: it counts once, and outlives the first.
    let two = object("VEVENT", "two", &attach(id));
    let second = groupware.create_event(me, calendar, &two).await.unwrap();
    assert_eq!(setup.used(alice).await, (one.len() + two.len() + DATA.len()) as i64);
    groupware.destroy_event(me, event.id, Expect::Any).await.unwrap();
    assert_eq!(setup.kept().await, (1, 0));
    assert!(setup.reads(alice, alice, id).await);

    // Another one in its place; then none.
    let other = setup.store(alice, alice, b"other").await;
    groupware.replace_event(me, second.id, &object("VEVENT", "two", &attach(other))).await.unwrap();
    assert!(!setup.reads(alice, alice, id).await);
    assert_eq!(setup.kept().await, (1, 0));
    // What is gone cannot be named again, nor what never was.
    for gone in [id, Uuid::now_v7()] {
        let text = object("VEVENT", "two", &attach(gone));
        assert!(matches!(groupware.replace_event(me, second.id, &text).await, Err(GroupwareError::NoAttachment)));
    }
    let plain = object("VEVENT", "two", "");
    groupware.replace_event(me, second.id, &plain).await.unwrap();
    assert_eq!(setup.used(alice).await, plain.len() as i64);
    assert_eq!(setup.kept().await, (0, 0));

    // A contact's picture, and one of a whole address book and a whole calendar.
    let photo = setup.store(alice, alice, DATA).await;
    let card = format!("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c\r\nFN:C\r\nPHOTO:{}\r\nEND:VCARD\r\n", reference(photo));
    let book = groupware
        .create_addressbook(alice, NewAddressBook { name: "Work".into(), ..Default::default() })
        .await
        .unwrap();
    groupware.create_contact(me, book, &card).await.unwrap();
    let work =
        groupware.create_calendar(alice, NewCalendar { name: "Work".into(), ..NewCalendar::default() }).await.unwrap();
    let file = setup.store(alice, alice, DATA).await;
    let moved = groupware.create_event(me, calendar, &object("VEVENT", "three", &attach(file))).await.unwrap();
    groupware.move_event(me, moved.id, work, None).await.unwrap();
    assert_eq!(setup.kept().await, (2, 0));
    assert!(setup.reads(alice, alice, photo).await && setup.reads(alice, alice, file).await);
    groupware.destroy_addressbook(alice, book, true).await.unwrap();
    groupware.destroy_calendar(me, work, true).await.unwrap();
    assert_eq!(setup.kept().await, (0, 0));
    assert_eq!(setup.used(alice).await, plain.len() as i64);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn too_many_and_too_much_are_refused(pool: PgPool) {
    let setup = Setup::new(pool).await;
    let groupware = &setup.groupware;
    let alice = setup.account("alice").await;
    let me = Viewer::owner(alice);
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let content = futures_util::stream::iter([Ok::<_, std::convert::Infallible>(Bytes::from_static(DATA))]);
    let refused = groupware.store_attachment(alice, alice, "text/plain", content, 10).await;
    assert!(matches!(refused, Err(GroupwareError::TooLarge { limit: 10 })), "{refused:?}");

    let mut lines = String::new();
    for _ in 0..=MAX_ATTACHMENTS {
        lines.push_str(&attach(setup.store(alice, alice, DATA).await));
    }
    let refused = groupware.create_event(me, calendar, &object("VEVENT", "many", &lines)).await;
    assert!(matches!(refused, Err(GroupwareError::Invalid(_))), "{refused:?}");
    let first = lines.split_inclusive("\r\n").next().unwrap();
    setup.identity.set_mail_quota(alice, Some(DATA.len() as u64), WHO).await.unwrap();
    let refused = groupware.create_event(me, calendar, &object("VEVENT", "much", first)).await;
    assert!(matches!(refused, Err(GroupwareError::OverQuota)), "{refused:?}");
    assert_eq!(setup.used(alice).await, 0);

    // Nobody named them for an hour.
    sqlx::query!("UPDATE groupware_blobs SET created_at = created_at - interval '61 minutes'")
        .execute(&setup.pool)
        .await
        .unwrap();
    setup.identity.set_mail_quota(alice, None, WHO).await.unwrap();
    let late = groupware.create_event(me, calendar, &object("VEVENT", "late", first)).await;
    assert!(matches!(late, Err(GroupwareError::NoAttachment)), "{late:?}");
    assert!(groupware.tidy_attachments(1000).await.unwrap() > MAX_ATTACHMENTS as u64);
    assert_eq!(groupware.tidy_attachments(1000).await.unwrap(), 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_attachment_is_as_closed_as_what_it_is_attached_to(pool: PgPool) {
    let setup = Setup::new(pool).await;
    let groupware = &setup.groupware;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let (me, guest) = (Viewer::owner(alice), Viewer::of(bob, alice));
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let mut ids = Vec::new();
    for (uid, class) in [("open", "PUBLIC"), ("private", "PRIVATE"), ("secret", "CONFIDENTIAL")] {
        let id = setup.store(alice, alice, DATA).await;
        let lines = format!("CLASS:{class}\r\n{}", attach(id));
        groupware.create_event(me, calendar, &object("VEVENT", uid, &lines)).await.unwrap();
        ids.push(id);
    }
    let list = groupware.default_task_list(alice).await.unwrap().id;
    let task = setup.store(alice, alice, DATA).await;
    groupware.create_task(me, list, &object("VTODO", "task", &attach(task))).await.unwrap();

    assert!(!setup.reads(bob, alice, ids[0]).await, "nothing is shared yet");
    let share = async |level: &str| {
        setup.identity.share_collection(alice, alice, calendar, Principal::Account(bob), level).await.unwrap();
    };
    share("freebusy").await;
    assert!(!setup.reads(bob, alice, ids[0]).await, "when somebody is busy, no more");
    share("write").await;
    assert!(setup.reads(bob, alice, ids[0]).await);
    assert!(!setup.reads(bob, alice, ids[1]).await && !setup.reads(bob, alice, ids[2]).await);
    assert!(!setup.reads(bob, alice, task).await, "of a list that is not shared");
    // Of the kinds asked for.
    let only = groupware.attachment(alice, alice, ids[0], AttachedTo::TASKS).await;
    assert!(matches!(only, Err(GroupwareError::NoAttachment)));
    assert!(groupware.attachment(alice, alice, task, AttachedTo::TASKS).await.is_ok());
    // Under its own account only.
    assert!(!setup.reads(alice, bob, ids[0]).await);

    // A guest who knows the id of what they may not read does not get it by naming it.
    let stolen = groupware.create_event(guest, calendar, &object("VEVENT", "stolen", &attach(ids[1]))).await;
    assert!(matches!(stolen, Err(GroupwareError::NoAttachment)), "{stolen:?}");
    // Nor what somebody else stored and did not name yet.
    let waiting = setup.store(alice, alice, DATA).await;
    let stolen = groupware.create_event(guest, calendar, &object("VEVENT", "stolen", &attach(waiting))).await;
    assert!(matches!(stolen, Err(GroupwareError::NoAttachment)), "{stolen:?}");
    // What they stored for the calendar's owner is the owner's.
    let given = setup.store(bob, alice, DATA).await;
    groupware.create_event(guest, calendar, &object("VEVENT", "given", &attach(given))).await.unwrap();
    assert!(setup.reads(alice, alice, given).await && setup.reads(bob, alice, given).await);
    assert_eq!(setup.used(bob).await, 0);
    // And they may change an event that has an attachment, which stays.
    let open = groupware.events_by_uid(guest, "open").await.unwrap().remove(0);
    let changed = object("VEVENT", "open", &attach(ids[0])).replace("SUMMARY:x", "SUMMARY:y");
    groupware.replace_event(guest, open.id, &changed).await.unwrap();
    assert!(setup.reads(alice, alice, ids[0]).await);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn accounts_share_parts_but_not_the_content(pool: PgPool) {
    let setup = Setup::new(pool).await;
    let groupware = &setup.groupware;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let id = setup.store(alice, alice, DATA).await;
    let text = object("VEVENT", "one", &attach(id));
    let event = groupware.create_event(Viewer::owner(alice), calendar, &text).await.unwrap();

    let guest = Viewer::of(bob, alice);
    // Not shared: the copy goes without it.
    let bobs = groupware.default_calendar(bob).await.unwrap().id;
    let without = groupware.with_attachments_taken(guest, Viewer::owner(bob), text.clone()).await.unwrap();
    assert!(named(&without).is_empty() && !without.contains("ATTACH"), "{without}");
    setup.identity.share_collection(alice, alice, calendar, Principal::Account(bob), "read").await.unwrap();
    let copy = groupware.with_attachments_taken(guest, Viewer::owner(bob), text).await.unwrap();
    let taken = *named(&copy).first().unwrap();
    assert_ne!(taken, id);
    groupware.create_event(Viewer::owner(bob), bobs, &copy).await.unwrap();
    assert_eq!(setup.used(bob).await, (copy.len() + DATA.len()) as i64);
    // Taken again, it is the one that is there.
    let again = groupware.attachment(bob, alice, id, AttachedTo::ANY).await.unwrap();
    assert_eq!(groupware.take_attachment(Viewer::owner(bob), &again).await.unwrap(), taken);

    // The first goes; the parts stay for the other, and go with it.
    let late = groupware.take_attachment(Viewer::owner(alice), &again).await.unwrap();
    assert_eq!(late, id);
    groupware.destroy_event(Viewer::owner(alice), event.id, Expect::Any).await.unwrap();
    assert_eq!(setup.kept().await, (1, 0));
    assert!(setup.reads(bob, bob, taken).await);
    let copied = groupware.events_by_uid(Viewer::owner(bob), "one").await.unwrap().remove(0);
    groupware.destroy_event(Viewer::owner(bob), copied.id, Expect::Any).await.unwrap();
    assert_eq!(setup.kept().await, (0, 0));
}

/// A process of 0.9 beside this one writes and destroys without counting.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_an_earlier_version_changed_is_counted_again(pool: PgPool) {
    let setup = Setup::new(pool).await;
    let groupware = &setup.groupware;
    let alice = setup.account("alice").await;
    let me = Viewer::owner(alice);
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let (one, two) = (setup.store(alice, alice, DATA).await, setup.store(alice, alice, DATA).await);
    let first = groupware.create_event(me, calendar, &object("VEVENT", "one", &attach(one))).await.unwrap();
    let second = groupware.create_event(me, calendar, &object("VEVENT", "two", &attach(two))).await.unwrap();
    // Changed, still naming it.
    sqlx::query!("UPDATE calendar_events SET modseq = modseq + 100 WHERE id = $1", first.id)
        .execute(&setup.pool)
        .await
        .unwrap();
    sqlx::query!("DELETE FROM calendar_events WHERE id = $1", second.id).execute(&setup.pool).await.unwrap();
    assert_eq!(groupware.tidy_attachments(100).await.unwrap(), 2);
    assert!(setup.reads(alice, alice, one).await);
    assert_eq!(setup.kept().await, (1, 0));
    assert_eq!(groupware.tidy_attachments(100).await.unwrap(), 0);
}

/// The role that serves may do all of it (a table of its own in the list of rights).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods)] // a role of a name of its own
async fn the_runtime_role_may_keep_attachments(pool: PgPool) {
    let mut tx = pool.begin().await.unwrap();
    let role = format!("probe_{}", Uuid::now_v7().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {role}; SELECT kernoid_grant_runtime('{role}'); GRANT USAGE ON SCHEMA public TO {role}; SET LOCAL ROLE {role};"
    )))
    .execute(&mut *tx)
    .await
    .unwrap();
    for table in ["groupware_blobs", "groupware_blob_uses"] {
        for right in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
            let may = sqlx::query_scalar!(r#"SELECT has_table_privilege($1, $2) AS "may!""#, table, right);
            assert!(may.fetch_one(&mut *tx).await.unwrap(), "{right} on {table}");
        }
    }
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn files_go_out_with_contents_and_come_in(pool: PgPool) {
    let setup = Setup::new(pool).await;
    let groupware = &setup.groupware;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let (me, him) = (Viewer::owner(alice), Viewer::owner(bob));
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let file = setup.store(alice, alice, DATA).await;
    let text =
        object("VEVENT", "one", &format!("ATTACH;FMTTYPE=text/plain;FILENAME=minutes.txt:{}\r\n", reference(file)));
    groupware.create_event(me, calendar, &text).await.unwrap();
    let photo = setup.store(alice, alice, DATA).await;
    let book = groupware.addressbooks(alice).await.unwrap()[0].id;
    for (uid, version) in [("three", "3.0"), ("four", "4.0")] {
        let photo = reference(photo);
        let card = format!("BEGIN:VCARD\r\nVERSION:{version}\r\nUID:{uid}\r\nFN:C\r\nPHOTO:{photo}\r\nEND:VCARD\r\n");
        groupware.create_contact(me, book, &card).await.unwrap();
    }

    // With everything in it, without, and refused – never with a name nobody else can read.
    let most = Contents::Within(2 * DATA.len() as u64);
    let events = groupware.export_calendar(me, calendar, most).await.unwrap();
    let cards = groupware.export_addressbook(alice, book, most).await.unwrap();
    let base64 = "dGhlIG1pbnV0ZXMgb2YgdGhlIG1lZXRpbmc=";
    let unfolded = |text: &str| text.replace("\r\n ", "");
    assert!(unfolded(&events).contains(&format!("BINARY:{base64}")), "{events}");
    assert!(unfolded(&events).contains("FILENAME=minutes.txt"), "{events}");
    assert!(unfolded(&cards).contains(&format!("PHOTO:data:text/plain;base64,{base64}")), "{cards}");
    assert!(unfolded(&cards).contains(&format!("PHOTO;ENCODING=b;TYPE=PLAIN:{base64}")), "{cards}");
    for (text, without) in [
        (&events, groupware.export_calendar(me, calendar, Contents::LeftOut).await.unwrap()),
        (&cards, groupware.export_addressbook(alice, book, Contents::LeftOut).await.unwrap()),
    ] {
        assert!(!text.contains("kernoid-blob"), "{text}");
        assert!(!without.contains("kernoid-blob") && !without.contains("PHOTO") && !without.contains("ATTACH"));
    }
    let less = Contents::Within(DATA.len() as u64 - 1);
    let refused = groupware.export_calendar(me, calendar, less).await;
    assert!(matches!(refused, Err(GroupwareError::ExportTooLarge { .. })), "{refused:?}");

    // Into another account, as it is; a name in a file from outside is none.
    let his = groupware.default_calendar(bob).await.unwrap().id;
    assert_eq!(groupware.import_calendar(him, his, &events).await.unwrap().stored, 1);
    let stored = groupware.export_calendar(him, his, Contents::LeftOut).await.unwrap();
    assert!(unfolded(&stored).contains(base64), "{stored}");
    assert_eq!(groupware.import_calendar(him, his, &text).await.unwrap().stored, 1);
    let stored = groupware.export_calendar(him, his, Contents::LeftOut).await.unwrap();
    assert!(!stored.contains("ATTACH"), "{stored}");

    // Back to where it came from: what is there already stays as it is.
    assert_eq!(groupware.import_calendar(me, calendar, &events).await.unwrap().stored, 1);
    assert_eq!(groupware.import_addressbook(alice, book, &cards).await.unwrap().stored, 2);
    assert_eq!(setup.kept().await, (2, 0));
    assert!(setup.reads(alice, alice, file).await && setup.reads(alice, alice, photo).await);

    // What is too large for a text is stored beside it.
    let large = vec![7_u8; 1_500_000];
    let line = format!("ATTACH;ENCODING=BASE64;VALUE=BINARY:{}\r\n", base64_of(&large));
    let imported = groupware.import_calendar(him, his, &object("VEVENT", "large", &line)).await.unwrap();
    assert_eq!((imported.stored, imported.refused), (1, vec![]));
    assert_eq!(setup.kept().await, (3, 0));
    let words = object("VEVENT", "words", &format!("DESCRIPTION:{}\r\n", "x".repeat(1_500_000)));
    assert_eq!(groupware.import_calendar(him, his, &words).await.unwrap().refused.len(), 1);
}

fn base64_of(content: &[u8]) -> String {
    kernoid_codec::base64::STANDARD.encode(content)
}

/// An archive in memory: its entries.
#[derive(Default)]
struct Archive(Vec<(String, Vec<u8>)>);

impl ArchiveWriter for Archive {
    fn entry(&mut self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        self.0.push((path.to_owned(), bytes.to_vec()));
        Ok(())
    }

    fn entry_from(&mut self, path: &str, reader: &mut dyn std::io::Read) -> std::io::Result<()> {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        self.entry(path, &bytes)
    }

    fn start(&mut self, path: &str) -> std::io::Result<()> {
        self.entry(path, &[])
    }

    fn push(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.last_mut().unwrap().1.extend_from_slice(bytes);
        Ok(())
    }

    fn end(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_persons_archive_has_files_and_an_erasure_leaves_none(pool: PgPool) {
    let setup = Setup::new(pool).await;
    let groupware = &setup.groupware;
    let alice = setup.account("alice").await;
    let me = Viewer::owner(alice);
    let calendar =
        groupware.create_calendar(alice, NewCalendar { name: "Work".into(), ..NewCalendar::default() }).await.unwrap();
    let file = setup.store(alice, alice, DATA).await;
    let line = format!("ATTACH;FMTTYPE=text/plain;FILENAME=The minutes.txt:{}\r\n", reference(file));
    let event = groupware.create_event(me, calendar, &object("VEVENT", "one", &line)).await.unwrap();
    let photo = setup.store(alice, alice, DATA).await;
    let book = NewAddressBook { name: "Work".into(), ..NewAddressBook::default() };
    let book = groupware.create_addressbook(alice, book).await.unwrap();
    let card = format!("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c\r\nFN:C\r\nPHOTO:{}\r\nEND:VCARD\r\n", reference(photo));
    groupware.create_contact(me, book, &card).await.unwrap();

    let holder = GroupwareHolder::new(groupware.clone());
    let subject = Subject { owner: setup.tenant.to_string(), id: alice.to_string() };
    let mut archive = Archive::default();
    holder.export(&subject, &mut archive).await.unwrap();
    let entry = |path: &str| {
        let found = archive.0.iter().find(|(known, _)| known == path);
        &found.unwrap_or_else(|| panic!("{path}: {:?}", archive.0.iter().map(|(path, _)| path).collect::<Vec<_>>())).1
    };
    assert_eq!(entry("attachments/The minutes.txt"), DATA);
    let text = |path: &str| String::from_utf8(entry(path).clone()).unwrap().replace("\r\n ", "");
    let (events, cards) = (text("calendars/Work.ics"), text("contacts/Work.vcf"));
    assert!(events.contains(":../attachments/The%20minutes.txt"), "{events}");
    assert!(cards.contains("PHOTO:data:text/plain;base64,"), "{cards}");
    assert!(archive.0.iter().all(|(_, bytes)| !String::from_utf8_lossy(bytes).contains("kernoid-blob")));
    let listed: serde_json::Value = serde_json::from_slice(entry("collections.json")).unwrap();
    let listed = listed.as_array().unwrap().iter().find(|entry| entry["type"] == "attachment").unwrap().clone();
    assert_eq!((&listed["path"], &listed["error"]), (&"attachments/The minutes.txt".into(), &serde_json::Value::Null));

    // A hold keeps the event, and the event what is attached to it.
    hold(&setup.pool, alice, event.id).await;
    let refused = groupware.destroy_event(me, event.id, Expect::Any).await;
    assert!(matches!(refused, Err(GroupwareError::Held)), "{refused:?}");
    assert!(matches!(groupware.destroy_calendar(me, calendar, true).await, Err(GroupwareError::Held)));
    assert_eq!(setup.kept().await, (2, 0));
    assert!(setup.reads(alice, alice, file).await);
    sqlx::query!("UPDATE privacy_holds SET lifted_at = now()").execute(&setup.pool).await.unwrap();

    holder.erase(&subject, &Scope::default()).await.unwrap();
    assert_eq!(setup.kept().await, (0, 0));
}

/// A hold on an object of `account`, as an administrator sets it (KPR 0020, 5.3).
async fn hold(pool: &PgPool, account: Uuid, object: Uuid) {
    let set = sqlx::query!(
        "INSERT INTO privacy_holds (id, instance_id, owner, covers_type, covers_id, reason, set_by, set_at)
         SELECT gen_random_uuid(), t.instance_id, t.id, 'object', $2, 'a dispute', 'test', now()
         FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1",
        account,
        object.to_string(),
    );
    assert_eq!(set.execute(pool).await.unwrap().rows_affected(), 1);
}
