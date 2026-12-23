// SPDX-License-Identifier: AGPL-3.0-or-later
//! Calendars and contacts against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup};
use kernoid_groupware::{
    CalendarUpdate, Contents, Expect, Groupware, GroupwareError, NewAddressBook, NewCalendar, ObjectType, Viewer,
};
use kernoid_mail::{Limits, Mail};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "operator";

#[derive(Default)]
struct FakeDns(Mutex<HashMap<String, Vec<String>>>);

impl TxtLookup for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lock().unwrap().get(name).cloned().ok_or_else(|| format!("{name}: no records"))
    }
}

struct Setup {
    identity: Identity,
    groupware: Groupware,
    tenant: Uuid,
}

async fn setup(pool: PgPool) -> Setup {
    setup_with(pool, None).await
}

/// With limits of sending.
async fn setup_with(pool: PgPool, sending: Option<kernoid_mail::sending::Sending>) -> Setup {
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
    Setup { identity, groupware: groupware_with(pool, sending), tenant }
}

fn groupware_with(pool: PgPool, sending: Option<kernoid_mail::sending::Sending>) -> Groupware {
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_memory(keys.clone());
    let mut mail = Mail::new(pool, blobs, Limits::default());
    if let Some(sending) = sending {
        mail = mail.with_sending(sending);
    }
    Groupware::new(mail, keys)
}

/// A tenant with two people in the schema of an earlier release, written as rows: today's identity needs today's schema.
#[allow(clippy::disallowed_methods)] // the state before a migration, which the checked macros do not know
async fn people_before(pool: &PgPool) -> [Uuid; 3] {
    let [instance, tenant, alice, bob] = std::array::from_fn(|_| Uuid::now_v7());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO instances (id, name) VALUES ('{instance}', 'Instance');
         INSERT INTO tenants (id, instance_id, name) VALUES ('{tenant}', '{instance}', 'Firma');
         INSERT INTO accounts (id, tenant_id, display_name, primary_address) VALUES
             ('{alice}', '{tenant}', 'alice', 'alice@firma.example'), ('{bob}', '{tenant}', 'bob', 'bob@firma.example');"
    )))
    .execute(pool)
    .await
    .unwrap();
    [tenant, alice, bob]
}

impl Setup {
    async fn account(&self, local: &str) -> Uuid {
        let address = Address::parse(&format!("{local}@firma.example")).unwrap();
        self.identity.add_account(self.tenant, &address, local, WHO).await.unwrap()
    }
}

fn event(uid: &str, start: &str, rule: &str, summary: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261001T080000Z\r\n\
         DTSTART:{start}\r\nDURATION:PT1H\r\n{rule}SUMMARY:{summary}\r\nORGANIZER:mailto:alice@firma.example\r\n\
         END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn card(uid: &str, name: &str, email: &str) -> String {
    format!("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:{uid}\r\nFN:{name}\r\nEMAIL:{email}\r\nEND:VCARD\r\n")
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_first_use_creates_a_default_calendar_task_list_and_address_book(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let groupware = &setup.groupware;

    let calendars = groupware.calendars(alice).await.unwrap();
    assert_eq!(calendars.len(), 2);
    assert_eq!(calendars[0].name, "Calendar");
    assert!(calendars[0].is_default && !calendars[0].is_default_tasks);
    assert_eq!(calendars[0].components, ["VEVENT"]);
    assert_eq!(calendars[1].name, "Tasks");
    assert!(calendars[1].is_default_tasks && !calendars[1].is_default);
    assert_eq!(calendars[1].components, ["VTODO"]);
    assert_eq!(groupware.default_task_list(alice).await.unwrap().id, calendars[1].id);
    let books = groupware.addressbooks(alice).await.unwrap();
    assert_eq!(books.len(), 1);
    assert!(books[0].is_default);

    // A default cannot go; another can be made the default instead.
    let default = calendars[0].id;
    for id in [default, calendars[1].id] {
        assert!(matches!(
            groupware.destroy_calendar(Viewer::owner(alice), id, true).await,
            Err(GroupwareError::IsDefault)
        ));
    }
    let tasks = CalendarUpdate { is_default_tasks: Some(true), ..CalendarUpdate::default() };
    assert!(matches!(groupware.update_calendar(alice, default, tasks).await, Err(GroupwareError::NotFound(_))));
    let work = groupware
        .create_calendar(
            alice,
            NewCalendar { name: "Work".into(), timezone: Some("Europe/Berlin".into()), ..NewCalendar::default() },
        )
        .await
        .unwrap();
    groupware
        .update_calendar(alice, work, CalendarUpdate { is_default: Some(true), ..CalendarUpdate::default() })
        .await
        .unwrap();
    assert_eq!(groupware.default_calendar(alice).await.unwrap().id, work);
    groupware.destroy_calendar(Viewer::owner(alice), default, false).await.unwrap();
    assert!(
        groupware
            .create_calendar(
                alice,
                NewCalendar { timezone: Some("Mars/Base".into()), name: "X".into(), ..NewCalendar::default() }
            )
            .await
            .is_err()
    );
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn events_are_stored_sealed_found_by_time_and_synced(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.account("alice").await;
    let groupware = &setup.groupware;
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let start_state = groupware.state(alice).await.unwrap();

    let weekly = event("weekly@firma", "20261005T090000Z", "RRULE:FREQ=WEEKLY\r\n", "Weekly");
    let written =
        groupware.put_event(Viewer::owner(alice), calendar, "weekly.ics", &weekly, Expect::New).await.unwrap();
    assert!(written.created);
    assert!(written.event.organized);
    let once = event("once@firma", "20261102T140000Z", "", "Once");
    let once = groupware.put_event(Viewer::owner(alice), calendar, "once.ics", &once, Expect::Any).await.unwrap().event;

    // The content is sealed in the database, and comes back as written.
    let sealed = sqlx::query_scalar!("SELECT data FROM calendar_events WHERE id = $1", written.event.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("Weekly"));
    let data = groupware.event_data(Viewer::owner(alice), &[written.event.id]).await.unwrap();
    assert_eq!(data[0].1, weekly);

    // Time ranges: an endless recurrence meets every later window; a single event only its own.
    let window = |from: (i8, i8), to: (i8, i8)| {
        (
            Some(jiff::tz::Offset::UTC.to_timestamp(jiff::civil::datetime(2026, from.0, from.1, 0, 0, 0, 0)).unwrap()),
            Some(jiff::tz::Offset::UTC.to_timestamp(jiff::civil::datetime(2026, to.0, to.1, 0, 0, 0, 0)).unwrap()),
        )
    };
    let (from, to) = window((12, 1), (12, 31));
    let found = groupware.events_between(Viewer::owner(alice), Some(calendar), from, to).await.unwrap();
    assert_eq!(found.iter().map(|e| e.uid.as_str()).collect::<Vec<_>>(), ["weekly@firma"]);
    let (from, to) = window((11, 2), (11, 3));
    assert_eq!(groupware.events_between(Viewer::owner(alice), None, from, to).await.unwrap().len(), 2);
    let (from, to) = window((9, 1), (9, 30));
    assert!(groupware.events_between(Viewer::owner(alice), None, from, to).await.unwrap().is_empty());

    // Preconditions and UIDs.
    let again = event("weekly@firma", "20261005T090000Z", "", "Weekly");
    assert!(matches!(
        groupware.put_event(Viewer::owner(alice), calendar, "weekly.ics", &again, Expect::New).await,
        Err(GroupwareError::PreconditionFailed)
    ));
    assert!(matches!(
        groupware.put_event(Viewer::owner(alice), calendar, "copy.ics", &again, Expect::Any).await,
        Err(GroupwareError::UidConflict(name)) if name == "weekly.ics"
    ));
    assert!(matches!(
        groupware
            .put_event(Viewer::owner(alice), calendar, "weekly.ics", &again, Expect::Version(written.event.modseq - 1))
            .await,
        Err(GroupwareError::Changed)
    ));
    let replaced = groupware
        .put_event(Viewer::owner(alice), calendar, "weekly.ics", &again, Expect::Version(written.event.modseq))
        .await
        .unwrap();
    assert!(!replaced.created);
    assert!(replaced.event.modseq > written.event.modseq);

    // Sync: from the start everything, then only what changed – a move leaves one collection for another.
    let all = groupware.sync(Viewer::owner(alice), calendar, 0).await.unwrap();
    assert_eq!(all.changed.len(), 2);
    let other =
        groupware.create_calendar(alice, NewCalendar { name: "Other".into(), ..NewCalendar::default() }).await.unwrap();
    groupware.move_event(Viewer::owner(alice), once.id, other, Some("moved.ics")).await.unwrap();
    let since = groupware.sync(Viewer::owner(alice), calendar, all.token).await.unwrap();
    assert_eq!(since.removed, ["once.ics"]);
    assert!(since.changed.is_empty());
    assert_eq!(groupware.sync(Viewer::owner(alice), other, all.token).await.unwrap().changed, ["moved.ics"]);

    // JMAP's changes: the moved event is an update, the new calendar a creation.
    let changes = groupware.changes(Viewer::owner(alice), ObjectType::Event, &[], start_state, None).await.unwrap();
    assert_eq!(changes.created.len(), 2);
    let changes = groupware.changes(Viewer::owner(alice), ObjectType::Event, &[], all.token, None).await.unwrap();
    assert_eq!(changes.updated, [once.id]);
    assert_eq!(
        groupware.changes(Viewer::owner(alice), ObjectType::Calendar, &[], all.token, None).await.unwrap().created,
        [other]
    );

    // Quota: what is stored counts, and destroying frees it.
    let used = || async { setup.groupware.mail().quota(alice).await.unwrap().0 };
    let before = used().await;
    groupware.destroy_event(Viewer::owner(alice), once.id, Expect::Any).await.unwrap();
    assert!(used().await < before);
    assert!(matches!(
        groupware.destroy_event(Viewer::owner(alice), once.id, Expect::Any).await,
        Err(GroupwareError::NotFound(_))
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_larger_than_asked_for_is_not_cut(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let groupware = &setup.groupware;
    let owner = Viewer::owner(alice);
    let calendar =
        groupware.create_calendar(alice, NewCalendar { name: "Busy".into(), ..NewCalendar::default() }).await.unwrap();
    for number in 0..3 {
        let text = event(&format!("e{number}@firma"), "20261005T090000Z", "", "Busy");
        groupware.put_event(owner, calendar, &format!("e{number}.ics"), &text, Expect::New).await.unwrap();
    }
    let start = groupware.state(alice).await.unwrap();
    groupware.destroy_calendar(owner, calendar, true).await.unwrap();
    let changes = |max| groupware.changes(owner, ObjectType::Event, &[], start, Some(max));
    assert!(matches!(changes(2).await, Err(GroupwareError::CannotCalculateChanges)));
    assert_eq!(changes(3).await.unwrap().destroyed.len(), 3);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn contacts_are_found_by_address(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let groupware = &setup.groupware;
    let book = groupware.addressbooks(alice).await.unwrap()[0].id;

    let (bob, created) = groupware
        .put_contact(Viewer::owner(alice), book, "bob.vcf", &card("bob", "Bob", "Bob@Example.org"), Expect::New)
        .await
        .unwrap();
    assert!(created);
    assert_eq!(bob.emails, ["bob@example.org"]);
    let carol = groupware
        .create_contact(Viewer::owner(alice), book, &card("carol-1", "Carol", "carol@example.org"))
        .await
        .unwrap();
    assert_eq!(carol.resource_name, "carol-1.vcf");
    assert!(matches!(
        groupware.create_contact(Viewer::owner(alice), book, &card("bob", "Bob 2", "b@example.org")).await,
        Err(GroupwareError::UidConflict(_))
    ));
    assert_eq!(groupware.contacts_by_email(alice, "BOB@example.org").await.unwrap()[0].id, bob.id);

    let private = groupware
        .create_addressbook(alice, NewAddressBook { name: "Private".into(), ..NewAddressBook::default() })
        .await
        .unwrap();
    groupware.move_contact(alice, carol.id, private, None).await.unwrap();
    assert_eq!(groupware.contacts(alice, Some(private)).await.unwrap().len(), 1);
    assert!(matches!(groupware.destroy_addressbook(alice, private, false).await, Err(GroupwareError::NotEmpty)));
    groupware.destroy_addressbook(alice, private, true).await.unwrap();
    assert_eq!(groupware.contacts(alice, None).await.unwrap().len(), 1);
    let data = groupware.contact_data(alice, &[bob.id]).await.unwrap();
    assert!(data[0].1.contains("FN:Bob"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn calendars_are_shared_by_level(pool: PgPool) {
    use kernoid_accounts::role::Principal;
    use kernoid_groupware::{CollectionType, Level};
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let carol = setup.account("carol").await;
    let groupware = &setup.groupware;
    let identity = &setup.identity;
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let book = groupware.addressbooks(alice).await.unwrap()[0].id;

    assert!(!groupware.access(bob, alice).await.unwrap().any());
    identity.share_collection(alice, alice, calendar, Principal::Account(bob), "rsvp").await.unwrap();
    let access = groupware.access(bob, alice).await.unwrap();
    assert_eq!(access.level(calendar), Some(Level::Rsvp));
    assert!(!access.allows(calendar, Level::Write));
    assert!(access.level(book).is_none());

    // Bob may not pass it on; with admin he may.
    assert!(identity.share_collection(bob, alice, calendar, Principal::Account(carol), "read").await.is_err());
    identity.share_collection(alice, alice, calendar, Principal::Account(bob), "admin").await.unwrap();
    identity.share_collection(bob, alice, calendar, Principal::Account(carol), "read").await.unwrap();
    assert_eq!(groupware.access(carol, alice).await.unwrap().level(calendar), Some(Level::Read));

    // Address books know no free/busy; unknown collections are refused.
    assert!(identity.share_collection(alice, alice, book, Principal::Account(bob), "freebusy").await.is_err());
    assert!(identity.share_collection(alice, alice, Uuid::now_v7(), Principal::Account(bob), "read").await.is_err());

    let shared = groupware.shared_with(carol).await.unwrap();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].collection_type, CollectionType::Calendar);
    assert_eq!(shared[0].owner, alice);

    identity.unshare_collection(alice, alice, calendar, Principal::Account(carol)).await.unwrap();
    assert!(!groupware.access(carol, alice).await.unwrap().any());
    assert_eq!(identity.collection_access(alice, None).await.unwrap().len(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn calendars_and_address_books_go_out_and_in(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let groupware = &setup.groupware;
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let zone = "BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\n\
                TZOFFSETTO:+0100\r\nRRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n";
    for (uid, summary) in [("one", "One"), ("two", "Two")] {
        let object =
            event(uid, "20261105T090000Z", "", summary).replace("BEGIN:VEVENT", &format!("{zone}BEGIN:VEVENT"));
        groupware.create_event(Viewer::owner(alice), calendar, &object).await.unwrap();
    }
    let exported = groupware.export_calendar(Viewer::owner(alice), calendar, Contents::LeftOut).await.unwrap();
    assert_eq!(exported.matches("BEGIN:VTIMEZONE").count(), 1);
    assert_eq!(exported.matches("BEGIN:VEVENT").count(), 2);

    let target = groupware.default_calendar(bob).await.unwrap().id;
    let imported = groupware.import_calendar(Viewer::owner(bob), target, &exported).await.unwrap();
    assert_eq!(imported.stored, 2);
    assert_eq!(groupware.events(Viewer::owner(bob), target).await.unwrap().len(), 2);
    // Again: replaced, not doubled.
    assert_eq!(groupware.import_calendar(Viewer::owner(bob), target, &exported).await.unwrap().stored, 2);
    assert_eq!(groupware.events(Viewer::owner(bob), target).await.unwrap().len(), 2);

    let book = groupware.addressbooks(alice).await.unwrap()[0].id;
    let file =
        format!("{}BEGIN:VCARD\r\nVERSION:3.0\r\nFN:No Uid\r\nEND:VCARD\r\n", card("dave", "Dave", "dave@example.org"));
    let imported = groupware.import_addressbook(alice, book, &file).await.unwrap();
    assert_eq!(imported.stored, 2);
    let exported = groupware.export_addressbook(alice, book, Contents::LeftOut).await.unwrap();
    assert_eq!(exported.matches("BEGIN:VCARD").count(), 2);
    assert!(exported.contains("UID:urn:uuid:"));
}

#[allow(clippy::disallowed_methods)] // a test's fixture
async fn age_notifications(pool: &PgPool) {
    sqlx::query("UPDATE calendar_notifications SET created_at = now() - interval '31 days'")
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn invitations_travel_and_answers_come_back(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let groupware = &setup.groupware;
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let meeting = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:meeting@firma\r\n\
        DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\n\
        ORGANIZER;CN=Alice:mailto:alice@firma.example\r\n\
        ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@firma.example\r\n\
        ATTENDEE;RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:bob@firma.example\r\n\
        ATTENDEE;RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:carol@remote.example\r\n\
        END:VEVENT\r\nEND:VCALENDAR\r\n";

    // Alice invites: Bob has it in his calendar and his inbox at once, Carol's goes into the queue.
    let scheduled = groupware
        .put_event_scheduled(Viewer::owner(alice), calendar, "meeting.ics", meeting, Expect::New)
        .await
        .unwrap()
        .unwrap();
    assert!(scheduled.changed);
    assert_eq!(scheduled.sent, 1);
    let bobs = groupware.events_by_uid(Viewer::owner(bob), "meeting@firma").await.unwrap();
    assert_eq!(bobs.len(), 1, "the invitation is in Bob's default calendar");
    let notes = groupware.notifications(bob).await.unwrap();
    assert_eq!(notes[0].changed_by, "alice@firma.example");
    // Grown old it goes, and who follows the changes is told.
    let state = groupware.state(bob).await.unwrap();
    assert_eq!(groupware.prune_notifications(10).await.unwrap(), 0);
    age_notifications(&pool).await;
    assert_eq!(groupware.prune_notifications(10).await.unwrap(), notes.len() as u64);
    let told = groupware.changes(Viewer::owner(bob), ObjectType::Notification, &[], state, None).await.unwrap();
    assert!(told.destroyed.contains(&notes[0].id));
    let queued = setup.groupware.mail().queue(10).await.unwrap();
    assert_eq!(queued.iter().map(|q| q.address.as_str()).collect::<Vec<_>>(), ["carol@remote.example"]);
    let inbox = setup.groupware.mail().mailboxes(bob).await.unwrap();
    assert_eq!(inbox[0].total_emails, 1);

    // Bob accepts on his copy: Alice's event knows.
    let (_, copy) = groupware.event_data(Viewer::owner(bob), &[bobs[0].id]).await.unwrap().pop().unwrap();
    let accepted = copy.replace(
        "RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:bob@firma.example",
        "RSVP=TRUE;PARTSTAT=ACCEPTED:mailto:bob@firma.example",
    );
    assert_ne!(accepted, copy, "{copy}");
    let bob_calendar = bobs[0].calendar;
    groupware
        .put_event_scheduled(Viewer::owner(bob), bob_calendar, &bobs[0].resource_name, &accepted, Expect::Any)
        .await
        .unwrap()
        .unwrap();
    let alices = groupware.events_by_uid(Viewer::owner(alice), "meeting@firma").await.unwrap();
    let (_, organizer) = groupware.event_data(Viewer::owner(alice), &[alices[0].id]).await.unwrap().pop().unwrap();
    let unfolded = organizer.replace("\r\n ", "");
    assert!(unfolded.contains("PARTSTAT=ACCEPTED") && unfolded.contains("mailto:bob@firma.example"), "{unfolded}");
    let bob_line = unfolded.lines().find(|line| line.contains("mailto:bob@firma.example")).unwrap();
    assert!(bob_line.contains("ACCEPTED"), "{bob_line}");

    // Alice cancels: Bob's copy is cancelled.
    groupware.destroy_event_scheduled(Viewer::owner(alice), alices[0].id, Expect::Any).await.unwrap();
    let (_, cancelled) = groupware.event_data(Viewer::owner(bob), &[bobs[0].id]).await.unwrap().pop().unwrap();
    assert!(cancelled.contains("STATUS:CANCELLED"), "{cancelled}");
}

/// KPR 0004, 7: only its organizer changes or calls off a meeting, by mail as among accounts of one installation.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn others_neither_replace_nor_cancel_a_meeting(pool: PgPool) {
    let setup = setup(pool).await;
    let groupware = &setup.groupware;
    let [alice, bob, mallory] = [setup.account("alice").await, setup.account("bob").await, setup.account("m").await];
    let meeting = |method: &str, organizer: &str, more: &str| {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\n{method}BEGIN:VEVENT\r\nUID:meeting@firma\r\n\
             DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\n{more}\
             ORGANIZER:mailto:{organizer}\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@firma.example\r\n\
             ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@firma.example\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    };
    let put = async |account: Uuid, text: &str| {
        let calendar = groupware.default_calendar(account).await.unwrap().id;
        let viewer = Viewer::owner(account);
        groupware.put_event_scheduled(viewer, calendar, "m.ics", text, Expect::Any).await.unwrap().unwrap();
    };
    let copies = async || {
        let mut out = Vec::new();
        for account in [alice, bob] {
            let viewer = Viewer::owner(account);
            let event = groupware.events_by_uid(viewer, "meeting@firma").await.unwrap().remove(0);
            out.push(groupware.event_data(viewer, &[event.id]).await.unwrap().remove(0).1);
        }
        out
    };
    put(alice, &meeting("", "alice@firma.example", "SUMMARY:Planning\r\n")).await;
    let before = copies().await;

    // An account of the installation organizes a meeting of its own under the same UID, and calls it off.
    put(mallory, &meeting("", "m@firma.example", "SUMMARY:Mine now\r\n")).await;
    let event = groupware.events_by_uid(Viewer::owner(mallory), "meeting@firma").await.unwrap().remove(0);
    groupware.destroy_event_scheduled(Viewer::owner(mallory), event.id, Expect::Any).await.unwrap();
    assert_eq!(copies().await, before);

    // Mail from outside, whose sender is who it says.
    for method in ["REQUEST", "ADD", "CANCEL"] {
        let ics = meeting(&format!("METHOD:{method}\r\n"), "eve@elsewhere.example", "SEQUENCE:9\r\nSUMMARY:Hers\r\n");
        let raw = format!(
            "From: Eve <eve@elsewhere.example>\r\nTo: bob@firma.example\r\nMIME-Version: 1.0\r\n\
             Content-Type: text/calendar; method={method}; charset=utf-8\r\n\r\n{ics}"
        );
        for account in [alice, bob] {
            groupware.receive_imip(account, raw.as_bytes(), true).await;
        }
        assert_eq!(copies().await, before, "{method}");
    }

    // Bob answers from another address of his own.
    let alias = Address::parse("robert@firma.example").unwrap();
    setup.identity.add_alias(bob, &alias, WHO).await.unwrap();
    let answer = meeting("METHOD:REPLY\r\n", "alice@firma.example", "")
        .replace("ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@firma.example\r\n", "")
        .replace("NEEDS-ACTION:mailto:bob@", "ACCEPTED:mailto:robert@");
    groupware.receive_itip(alice, "robert@firma.example", &answer).await.unwrap();
    let alices = copies().await.remove(0).replace("\r\n ", "");
    let line = alices.lines().find(|line| line.contains("mailto:bob@")).unwrap();
    assert!(line.contains("PARTSTAT=ACCEPTED") && !alices.contains("robert"), "{alices}");
}

/// A meeting of somebody elsewhere, as a message of `method`.
fn message(method: &str, uid: &str, invited: &[&str], more: &str) -> String {
    let attendees: String =
        invited.iter().map(|to| format!("ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:{to}\r\n")).collect();
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nMETHOD:{method}\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
         DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\n{more}\
         ORGANIZER:mailto:eve@elsewhere.example\r\n{attendees}END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn mail_with(ics: &str) -> Vec<u8> {
    format!(
        "From: Eve <eve@elsewhere.example>\r\nTo: list@elsewhere.example\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/calendar; method=REQUEST; charset=utf-8\r\n\r\n{ics}"
    )
    .into_bytes()
}

/// KPR 0004, 7: an invitation enters the calendars of whom it names – by an address of theirs or of a group they are in –
/// and of nobody else, however it reached them.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn only_whom_an_invitation_names_has_it_in_the_calendar(pool: PgPool) {
    let setup = setup(pool).await;
    let (identity, groupware, tenant) = (&setup.identity, &setup.groupware, setup.tenant);
    let [alice, bob] = [setup.account("alice").await, setup.account("bob").await];
    let address = |local: &str| Address::parse(&format!("{local}@firma.example")).unwrap();
    identity.add_alias(bob, &address("robert"), WHO).await.unwrap();
    let info = identity.add_shared_mailbox(tenant, &address("info"), "Info", WHO).await.unwrap();
    identity.grant_service(info, kernoid_accounts::services::Service::Calendars, WHO).await.unwrap();
    let team = identity.add_group(tenant, "Team", WHO).await.unwrap();
    identity.add_group_address(tenant, team, &address("team"), WHO).await.unwrap();
    identity.add_group_member(tenant, team, bob, WHO).await.unwrap();
    let has = async |account: Uuid, uid: &str| {
        let events = groupware.events_by_uid(Viewer::owner(account), uid).await.unwrap().len();
        let told = groupware.notifications(account).await.unwrap();
        let ids: Vec<_> = groupware.events_by_uid(Viewer::owner(account), uid).await.unwrap();
        assert_eq!(told.iter().filter(|note| ids.iter().any(|event| note.event == Some(event.id))).count(), events);
        events == 1
    };
    let cases = [
        ("own", bob, &["carol@elsewhere.example", "Bob@Firma.example"][..], true),
        ("alias", bob, &["robert@firma.example"], true),
        ("detail", bob, &["bob+work@firma.example"], true),
        ("shared", info, &["info@firma.example"], true),
        ("group", bob, &["team@firma.example"], true),
        ("not-in-the-group", alice, &["team@firma.example"], false),
        ("forwarded", alice, &["bob@firma.example"], false),
        ("list", bob, &["list@elsewhere.example"], false),
        ("nobody", bob, &[], false),
    ];
    for (uid, account, invited, taken) in cases {
        let before = groupware.notifications(account).await.unwrap().len();
        groupware.receive_imip(account, &mail_with(&message("REQUEST", uid, invited, "")), true).await;
        assert_eq!(has(account, uid).await, taken, "{uid}");
        let told = groupware.notifications(account).await.unwrap().len() - before;
        assert_eq!(told, usize::from(taken), "{uid}");
    }
    // Tasks alike.
    let task = message("REQUEST", "task", &["list@elsewhere.example"], "").replace("VEVENT", "VTODO");
    groupware.receive_imip(bob, &mail_with(&task), true).await;
    assert!(!has(bob, "task").await);
    // Who left the group is not named by it any more.
    identity.remove_group_member(tenant, team, bob, WHO).await.unwrap();
    groupware.receive_imip(bob, &mail_with(&message("REQUEST", "left", &["team@firma.example"], "")), true).await;
    assert!(!has(bob, "left").await);

    // What an account here sends is told by the same rule: Alice to the group, which Bob is not in and Info is.
    identity.add_group_member(tenant, team, info, WHO).await.unwrap();
    let meeting = event("local", "20261110T100000Z", "", "Planning")
        .replace("END:VEVENT", "ATTENDEE:mailto:team@firma.example\r\nEND:VEVENT");
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let own = Viewer::owner(alice);
    groupware.put_event_scheduled(own, calendar, "l.ics", &meeting, Expect::New).await.unwrap().unwrap();
    assert!(has(info, "local").await && !has(bob, "local").await);
    // Handed on to Bob as it is, from the account that organizes it.
    let handed = meeting.replace("VERSION:2.0", "VERSION:2.0\r\nMETHOD:REQUEST");
    assert_eq!(groupware.receive_itip(bob, "alice@firma.example", &handed).await.unwrap(), 0);
    assert!(!has(bob, "local").await);
}

/// KPR 0004, 7: a meeting somebody added without being invited follows its organizer, and nothing they do with it is told
/// anybody.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_meeting_added_by_hand_is_updated_and_tells_nobody(pool: PgPool) {
    let setup = setup(pool).await;
    let groupware = &setup.groupware;
    let [alice, bob] = [setup.account("alice").await, setup.account("bob").await];
    let viewer = Viewer::owner(alice);
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let request = |more: &str| message("REQUEST", "added", &["bob@firma.example", "carol@elsewhere.example"], more);
    let copy = request("SUMMARY:Planning\r\n").replace("METHOD:REQUEST\r\n", "");
    let stored = async || {
        let event = groupware.events_by_uid(viewer, "added").await.unwrap().remove(0);
        groupware.event_data(viewer, &[event.id]).await.unwrap().remove(0)
    };
    let put = async |text: &str, expect: Expect| {
        groupware.put_event_scheduled(viewer, calendar, "added.ics", text, expect).await.unwrap()
    };
    assert_eq!(put(&copy, Expect::New).await.unwrap().sent, 0);

    // Its organizer's update and nobody else's.
    let later = request("SEQUENCE:1\r\nSUMMARY:Later\r\n");
    groupware.receive_itip(alice, "mallory@elsewhere.example", &later).await.unwrap_err();
    assert!(stored().await.1.contains("SUMMARY:Planning"));
    groupware.receive_imip(alice, &mail_with(&later), true).await;
    assert!(stored().await.1.contains("SUMMARY:Later"));

    // An alarm, another title, moved.
    let text = stored().await.1;
    let alarm = "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nDESCRIPTION:x\r\nEND:VALARM\r\nEND:VEVENT";
    for changed in [
        text.replace("END:VEVENT", alarm),
        text.replace("SUMMARY:Later", "SUMMARY:Mine"),
        text.replace("20261110T100000Z", "20261111T100000Z"),
    ] {
        assert_ne!(changed, text);
        assert_eq!(put(&changed, Expect::Any).await.unwrap().sent, 0);
    }
    // It does not become the account's own meeting, whose guests it could write to.
    let taken = text.replace("ORGANIZER:mailto:eve@elsewhere.example", "ORGANIZER:mailto:alice@firma.example");
    assert_ne!(taken, text);
    assert!(matches!(put(&taken, Expect::Any).await, Err(kernoid_groupware::ScheduleRefusal::OrganizerChange)));

    groupware.receive_imip(alice, &mail_with(&message("CANCEL", "added", &[], "SEQUENCE:2\r\n")), true).await;
    let (event, text) = stored().await;
    assert!(text.contains("STATUS:CANCELLED"), "{text}");
    assert_eq!(groupware.destroy_event_scheduled(viewer, event.id, Expect::Any).await.unwrap(), 0);

    // Removed while it still stands: nobody declines.
    assert_eq!(put(&copy, Expect::New).await.unwrap().sent, 0);
    assert_eq!(groupware.destroy_event_scheduled(viewer, stored().await.0.id, Expect::Any).await.unwrap(), 0);
    assert!(groupware.mail().queue(10).await.unwrap().is_empty());
    assert_eq!(groupware.mail().mailboxes(bob).await.unwrap()[0].total_emails, 0);
}

/// KPR 0004, 7: whom the organizer adds to an event is invited as the others were, and answers – here, by mail, and to a
/// series alike.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn whom_the_organizer_adds_later_is_invited(pool: PgPool) {
    let setup = setup(pool).await;
    let [alice, bob, carol] = [setup.account("alice").await, setup.account("bob").await, setup.account("carol").await];
    let groupware = &setup.groupware;
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let stored = async |account: Uuid, uid: &str| {
        let event = groupware.events_by_uid(Viewer::owner(account), uid).await.unwrap().pop()?;
        let (_, text) = groupware.event_data(Viewer::owner(account), &[event.id]).await.unwrap().remove(0);
        Some((event, text.replace("\r\n ", "")))
    };
    let line = |text: &str, who: &str| {
        text.lines().find(|line| line.starts_with("ATTENDEE") && line.contains(who)).map(str::to_owned)
    };
    for (uid, rule) in [("one", ""), ("series", "RRULE:FREQ=WEEKLY;COUNT=3\r\n")] {
        let meeting = |invited: &[&str]| {
            let guests: String =
                invited.iter().map(|to| format!("ATTENDEE;RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:{to}\r\n")).collect();
            format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
                 DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\n{rule}SUMMARY:Planning\r\n\
                 ORGANIZER:mailto:alice@firma.example\r\n{guests}END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        let resource = format!("{uid}.ics");
        let put = async |text: &str| {
            let viewer = Viewer::owner(alice);
            groupware.put_event_scheduled(viewer, calendar, &resource, text, Expect::Any).await.unwrap().unwrap()
        };
        put(&meeting(&["bob@firma.example"])).await;
        assert!(stored(bob, uid).await.is_some());
        assert!(stored(carol, uid).await.is_none(), "{uid}");
        let mails = groupware.mail().mailboxes(carol).await.unwrap()[0].total_emails;
        let waiting = groupware.mail().queue(10).await.unwrap().len();

        // Alice brings in Carol, and Dave, who is elsewhere.
        put(&meeting(&["bob@firma.example", "carol@firma.example", "dave@remote.example"])).await;
        let (event, copy) = stored(carol, uid).await.expect("the invitation is in Carol's calendar");
        let own = line(&copy, "carol@firma.example").unwrap();
        assert!(own.contains("PARTSTAT=NEEDS-ACTION"), "{copy}");
        assert_eq!(copy.contains("RRULE"), !rule.is_empty(), "{copy}");
        assert_eq!(groupware.mail().mailboxes(carol).await.unwrap()[0].total_emails, mails + 1);
        let queue = groupware.mail().queue(10).await.unwrap();
        assert_eq!(queue.len(), waiting + 1);
        assert!(queue.iter().all(|entry| entry.address == "dave@remote.example"));

        // Both answer: Carol on her copy, Dave by mail.
        let accepted = copy.replace(&own, &own.replace("NEEDS-ACTION", "ACCEPTED"));
        let answered = groupware
            .put_event_scheduled(Viewer::owner(carol), event.calendar, &event.resource_name, &accepted, Expect::Any)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answered.sent, 1);
        let reply = meeting(&["dave@remote.example"])
            .replace("PRODID:test\r\n", "PRODID:test\r\nMETHOD:REPLY\r\n")
            .replace("NEEDS-ACTION", "DECLINED");
        let raw = mail_with(&reply);
        let raw = String::from_utf8(raw).unwrap().replace("eve@elsewhere.example", "dave@remote.example");
        groupware.receive_imip(alice, raw.as_bytes(), true).await;
        let (_, organizers) = stored(alice, uid).await.unwrap();
        for (who, state) in [("bob@", "NEEDS-ACTION"), ("carol@", "ACCEPTED"), ("dave@", "DECLINED")] {
            let answer = line(&organizers, who).unwrap();
            assert!(answer.contains(&format!("PARTSTAT={state}")), "{uid}: {organizers}");
        }
    }
}

/// Answers that arrive at the same moment (KPR 0004, 8.2): the organizer has all of them.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn answers_at_the_same_moment_are_all_kept(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account("alice").await;
    let (groupware, viewer) = (&setup.groupware, Viewer::owner(alice));
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    let guests = ["a", "b", "c", "d"].map(|name| format!("{name}@remote.example"));
    let object = |method: &str, attendees: &str| {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\n{method}BEGIN:VEVENT\r\nUID:meeting@firma\r\n\
             DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\n\
             ORGANIZER:mailto:alice@firma.example\r\n{attendees}END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    };
    let line = |state: &str, guest: &str| format!("ATTENDEE;PARTSTAT={state}:mailto:{guest}\r\n");
    let invited: String = guests.iter().map(|guest| line("NEEDS-ACTION", guest)).collect();
    groupware.put_event(viewer, calendar, "meeting.ics", &object("", &invited), Expect::New).await.unwrap();
    let replies = guests.each_ref().map(|guest| object("METHOD:REPLY\r\n", &line("ACCEPTED", guest)));
    let (a, b, c, d) = tokio::join!(
        groupware.receive_itip(alice, &guests[0], &replies[0]),
        groupware.receive_itip(alice, &guests[1], &replies[1]),
        groupware.receive_itip(alice, &guests[2], &replies[2]),
        groupware.receive_itip(alice, &guests[3], &replies[3]),
    );
    for received in [a, b, c, d] {
        received.unwrap();
    }
    let event = groupware.events_by_uid(viewer, "meeting@firma").await.unwrap().remove(0);
    let (_, text) = groupware.event_data(viewer, &[event.id]).await.unwrap().remove(0);
    assert_eq!(text.matches("PARTSTAT=ACCEPTED").count(), 4, "{text}");
}

/// KPR 0004, 9.1: guests that were given an event whole before kernoid hid it read the calendar anew.
#[sqlx::test(migrations = false)]
#[allow(clippy::disallowed_methods)] // the state before a migration, which the checked macros do not know
async fn guests_read_a_calendar_anew_after_the_upgrade(pool: PgPool) {
    kernoid_store::MIGRATOR.run_to(112, &pool).await.unwrap();
    let [tenant, alice, bob] = people_before(&pool).await;
    let (event, calendar) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO mail_accounts (account_id, tenant_id, modseq) VALUES ('{alice}', '{tenant}', 7), ('{bob}', '{tenant}', 3);
         INSERT INTO groupware_accounts (account_id) VALUES ('{alice}'), ('{bob}');
         INSERT INTO calendars (id, account_id, resource_name, name, components, is_default)
             VALUES ('{calendar}', '{alice}', 'c', 'Calendar', '{{VEVENT}}', true);
         INSERT INTO groupware_changes (account_id, modseq, object_type, object_id, collection_id, resource_name, change)
             VALUES ('{alice}', 7, 'event', '{event}', '{calendar}', 'a.ics', 'created');
         INSERT INTO collection_access (owner_id, collection_type, collection_id, grantee_account, level, granted_at)
             VALUES ('{alice}', 'calendar', '{calendar}', '{bob}', 'read', now());"
    )))
    .execute(&pool)
    .await
    .unwrap();
    kernoid_store::MIGRATOR.run(&pool).await.unwrap();
    let groupware = groupware_with(pool, None);
    let state = groupware.state(alice).await.unwrap();
    assert_eq!((state, groupware.state(bob).await.unwrap()), (8, 3));
    // A guest that was up to date is sent to read everything again, once; the owner is not.
    let guest = Viewer::of(bob, alice);
    for since in [6, 7] {
        assert!(matches!(groupware.sync(guest, calendar, since).await, Err(GroupwareError::CannotCalculateChanges)));
        let changes = groupware.changes(guest, ObjectType::Event, &[calendar], since, None).await;
        assert!(matches!(changes, Err(GroupwareError::CannotCalculateChanges)));
    }
    assert_eq!(groupware.sync(guest, calendar, state).await.unwrap().changed, Vec::<String>::new());
    assert_eq!(groupware.sync(Viewer::owner(alice), calendar, 6).await.unwrap().changed, ["a.ics"]);
}

/// Past the limit of sending (KPR 0021) no invitation goes out, but the calendar keeps the event.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn invitations_past_the_limit_stay_unsent(pool: PgPool) {
    use kernoid_mail::sending::{Sending, limits};
    limits::migrate(&pool.clone().into()).await.unwrap();
    let sending =
        Sending { limits: limits::Limits::new(pool.clone()), per_account: Some(1), per_tenant: None, refused: None };
    let setup = setup_with(pool, Some(sending)).await;
    let alice = setup.account("alice").await;
    let calendar = setup.groupware.default_calendar(alice).await.unwrap().id;
    for (uid, sent) in [("one", 1), ("two", 0)] {
        let meeting = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
             DTSTAMP:20261001T080000Z\r\nDTSTART:20261110T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\n\
             ORGANIZER:mailto:alice@firma.example\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@firma.example\r\n\
             ATTENDEE;RSVP=TRUE;PARTSTAT=NEEDS-ACTION:mailto:carol@remote.example\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let viewer = Viewer::owner(alice);
        let name = format!("{uid}.ics");
        let put = setup.groupware.put_event_scheduled(viewer, calendar, &name, &meeting, Expect::New).await;
        assert_eq!(put.unwrap().unwrap().sent, sent, "{uid}");
        assert_eq!(setup.groupware.events_by_uid(viewer, uid).await.unwrap().len(), 1);
    }
    assert_eq!(setup.groupware.mail().queue(10).await.unwrap().len(), 1);
}

/// People without an address here are found by what JMAP shows of them: the username, else the contact address.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn people_from_elsewhere_are_found_by_their_contact_address(pool: PgPool) {
    use kernoid_accounts::{services::Service, tenant::LoginPolicy};
    let setup = setup(pool).await;
    let (identity, groupware, tenant) = (&setup.identity, &setup.groupware, setup.tenant);
    let names = LoginPolicy { usernames: true, email_login: true, password_reset: false };
    identity.set_login_policy(tenant, names, WHO).await.unwrap();
    let external = async |name: &str, email: &str, verified: bool| {
        let account = identity.add_external_account(tenant, name, Some((email, verified)), WHO).await.unwrap();
        identity.grant_service(account, Service::Calendars, WHO).await.unwrap();
        account
    };
    let erika = external("Erika", "erika@elsewhere.example", true).await;
    let max = external("Max", "max@elsewhere.example", false).await;
    let nora = external("Nora", "nora@elsewhere.example", true).await;
    identity.set_username(nora, Some("nono"), WHO).await.unwrap();
    let alice = setup.account("alice").await;
    identity.set_contact_email(alice, Some("alice@elsewhere.example"), true, WHO).await.unwrap();
    let search = async |text: &str| -> Vec<Uuid> {
        groupware.search_principals(tenant, text, 50).await.unwrap().into_iter().map(|found| found.id).collect()
    };
    assert_eq!(search("ERIKA@else").await, [erika]);
    assert_eq!(search("elsewhere.example").await, [erika, max], "not whose contact address JMAP does not show");
    assert_eq!(search("nono").await, [nora]);
    assert_eq!(search("alice@firma").await, [alice]);

    let by = async |address: &str| groupware.account_by_address(tenant, address).await.unwrap();
    assert_eq!(by("Erika@elsewhere.example").await, Some(erika));
    assert_eq!(by("alice@firma.example").await, Some(alice));
    for unknown in ["max@elsewhere.example", "nora@elsewhere.example", "alice@elsewhere.example", "nono"] {
        assert_eq!(by(unknown).await, None, "{unknown}");
    }
    // Neither without the service.
    identity.revoke_service(erika, Service::Calendars, WHO).await.unwrap();
    assert_eq!((search("erika").await, by("erika@elsewhere.example").await), (vec![], None));
}

/// An installation with calendars but without mail (KPR 0008, 4): the service `mail` its accounts were given does
/// nothing – no mailboxes, nothing queued, the refusals of an account without it – until the installation runs mail.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_installation_without_mail_has_calendars_alone(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let mail = Mail::new(pool, BlobStore::in_memory(keys.clone()), Limits::default());
    let served = Groupware::new(mail.clone(), keys.clone());
    let groupware = Groupware::new(mail.without_mail(), keys);
    let calendar = groupware.default_calendar(alice).await.unwrap().id;
    groupware.default_calendar(bob).await.unwrap();
    assert!(groupware.mail().mailboxes(alice).await.unwrap().is_empty());
    let me = groupware.principal(alice).await.unwrap();
    assert!(!me.mail && me.calendar_addresses().is_empty());
    let meeting = |uid: &str| {
        event(uid, "20261110T100000Z", "", "Planning")
            .replace("END:VEVENT", "ATTENDEE:mailto:bob@firma.example\r\nEND:VEVENT")
    };
    let refused = groupware.refuse_unsent(alice, None, Some(&meeting("a"))).await;
    assert!(matches!(refused, Err(GroupwareError::NoMail)), "{refused:?}");
    let own = Viewer::owner(alice);
    let kept = groupware.put_event_scheduled(own, calendar, "a.ics", &meeting("a"), Expect::New).await.unwrap();
    assert_eq!(kept.unwrap().sent, 0);
    assert!(groupware.mail().queue(10).await.unwrap().is_empty());
    assert!(groupware.events_by_uid(Viewer::owner(bob), "a").await.unwrap().is_empty());

    // Mail switched on later: mailboxes with the first use, invitations from then on, the calendars as they were.
    assert!(!served.mail().mailboxes(alice).await.unwrap().is_empty());
    assert_eq!(served.events_by_uid(own, "a").await.unwrap().len(), 1);
    served.refuse_unsent(alice, None, Some(&meeting("c"))).await.unwrap();
    let sent = served.put_event_scheduled(own, calendar, "c.ics", &meeting("c"), Expect::New).await.unwrap();
    assert_eq!(sent.unwrap().sent, 1);
    // And off again: what is there stays, nothing is added.
    assert!(!groupware.mail().mailboxes(alice).await.unwrap().is_empty());
    assert!(!groupware.principal(alice).await.unwrap().mail);
}

/// An account with calendars alone (KPR 0004, 2): calendars and address books, no mailboxes, no invitations either way;
/// mail that comes later brings its mailboxes.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn calendars_need_no_mail(pool: PgPool) {
    use kernoid_accounts::services::Service;
    let setup = setup(pool.clone()).await;
    let groupware = &setup.groupware;
    let bob = setup.account("bob").await;
    let guest = Some(("erika@elsewhere.example", true));
    let erika = setup.identity.add_external_account(setup.tenant, "Erika", guest, WHO).await.unwrap();
    setup.identity.grant_service(erika, Service::Calendars, WHO).await.unwrap();

    let calendar = groupware.default_calendar(erika).await.unwrap().id;
    assert!(groupware.mail().mailboxes(erika).await.unwrap().is_empty());
    let me = groupware.principal(erika).await.unwrap();
    assert!(!me.mail && me.calendar_addresses().is_empty());
    let shared =
        event("own@erika", "20261110T100000Z", "", "Dentist").replace("ORGANIZER:mailto:alice@firma.example\r\n", "");
    let own = Viewer::owner(erika);
    groupware.refuse_unsent(erika, None, Some(&shared)).await.unwrap();
    groupware.put_event_scheduled(own, calendar, "own.ics", &shared, Expect::New).await.unwrap().unwrap();

    // Naming others asks for messages: refused where they are asked for, kept as written where a client only stores.
    let meeting = shared.replace("own@erika", "meeting@erika").replace(
        "SUMMARY:",
        "ORGANIZER:mailto:erika@elsewhere.example\r\nATTENDEE:mailto:bob@firma.example\r\nSUMMARY:",
    );
    let refused = groupware.refuse_unsent(erika, None, Some(&meeting)).await;
    assert!(matches!(refused, Err(GroupwareError::NoMail)), "{refused:?}");
    let refused = groupware.refuse_unsent(erika, Some(&meeting), Some(&shared)).await;
    assert!(matches!(refused, Err(GroupwareError::NoMail)), "{refused:?}");
    groupware.refuse_unsent(bob, None, Some(&meeting)).await.unwrap();
    let kept = groupware.put_event_scheduled(own, calendar, "m.ics", &meeting, Expect::New).await.unwrap().unwrap();
    assert_eq!(kept.sent, 0);
    assert!(groupware.events_by_uid(Viewer::owner(bob), "meeting@erika").await.unwrap().is_empty());
    assert!(groupware.mail().queue(10).await.unwrap().is_empty());

    // Mail later: the mailboxes come with it, the calendars stay. Mail without calendars takes no invitation in.
    let alice = setup.account("alice").await;
    setup.identity.revoke_service(alice, Service::Mail, WHO).await.unwrap();
    setup.identity.grant_service(alice, Service::Calendars, WHO).await.unwrap();
    groupware.default_calendar(alice).await.unwrap();
    assert!(groupware.mail().mailboxes(alice).await.unwrap().is_empty());
    setup.identity.grant_service(alice, Service::Mail, WHO).await.unwrap();
    assert!(!groupware.mail().mailboxes(alice).await.unwrap().is_empty());
    assert_eq!(groupware.calendars(alice).await.unwrap().len(), 2);
    setup.identity.revoke_service(alice, Service::Calendars, WHO).await.unwrap();
    let request = meeting.replace("bob@", "alice@").replace("VERSION:2.0", "VERSION:2.0\r\nMETHOD:REQUEST");
    assert_eq!(groupware.receive_itip(alice, "erika@elsewhere.example", &request).await.unwrap(), 0);
    assert!(groupware.events_by_uid(Viewer::owner(alice), "meeting@erika").await.unwrap().is_empty());
}
