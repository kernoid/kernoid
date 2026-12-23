// SPDX-License-Identifier: AGPL-3.0-or-later
//! Task lists and tasks (KPR 0004, 11, 12, 14, 16 and 20) against PostgreSQL; set `DATABASE_URL` as for the other
//! crates' tests.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup};
use kernoid_groupware::{
    CalendarUpdate, Expect, Groupware, GroupwareError, ListPersonal, NewCalendar, ObjectType, Side, TaskQuery, Viewer,
    prune_personal,
};
use kernoid_mail::{Limits, Mail};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use sqlx::{PgPool, postgres::PgPoolOptions};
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
    pool: PgPool,
}

async fn setup(pool: PgPool) -> Setup {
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
    Setup { identity, groupware: groupware(pool.clone()), tenant, pool }
}

fn groupware(pool: PgPool) -> Groupware {
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_memory(keys.clone());
    Groupware::new(Mail::new(pool, blobs, Limits::default()), keys)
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

    /// Shares a list, as the read model of the grants says it.
    #[allow(clippy::disallowed_methods)] // a test's fixture
    async fn share(&self, owner: Uuid, list: Uuid, with: Uuid, level: &str) {
        sqlx::query(
            "INSERT INTO collection_access (owner_id, collection_type, collection_id, grantee_account, level, granted_at)
             VALUES ($1, 'calendar', $2, $3, $4, now())",
        )
        .bind(owner)
        .bind(list)
        .bind(with)
        .bind(level)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    #[allow(clippy::disallowed_methods)]
    async fn sql(&self, text: String) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(text)).execute(&self.pool).await.unwrap();
    }
}

fn task(uid: &str, lines: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VTODO\r\nUID:{uid}\r\nDTSTAMP:20261001T080000Z\r\n\
         SUMMARY:{uid}\r\n{lines}END:VTODO\r\nEND:VCALENDAR\r\n"
    )
}

fn event(uid: &str) -> String {
    task(uid, "DTSTART:20261005T090000Z\r\n").replace("VTODO", "VEVENT")
}

const ALARM: &str = "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n";

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_collection_of_both_is_a_calendar_and_a_list(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, groupware) = (setup.account("alice").await, &setup.groupware);
    let viewer = Viewer::owner(alice);
    let new = NewCalendar { name: "Both".into(), ..NewCalendar::default() };
    let both = groupware.create_calendar(alice, new).await.unwrap();
    let made = groupware.state(alice).await.unwrap();
    let event = groupware.put_event(viewer, both, "e.ics", &event("e"), Expect::New).await.unwrap().event;
    let todo = groupware.put_event(viewer, both, "t.ics", &task("t", ""), Expect::New).await.unwrap().event;

    let changes = async |kind, since| groupware.changes(viewer, kind, &[], since, None).await.unwrap();
    assert_eq!(changes(ObjectType::Event, made).await.created, [event.id]);
    assert_eq!(changes(ObjectType::Task, made).await.created, [todo.id]);
    // CalDAV sees one collection.
    let sync = groupware.sync(viewer, both, made).await.unwrap();
    assert_eq!(sync.changed, ["e.ics", "t.ics"]);

    let before = groupware.state(alice).await.unwrap();
    let refused = groupware.destroy_side(viewer, both, Side::Tasks, false).await;
    assert!(matches!(refused, Err(GroupwareError::NotEmpty)));
    groupware.destroy_side(viewer, both, Side::Tasks, true).await.unwrap();
    let left = groupware.calendar(alice, both).await.unwrap();
    assert_eq!(left.components, ["VEVENT"]);
    assert_eq!(groupware.events(viewer, both).await.unwrap().len(), 1);
    assert_eq!(changes(ObjectType::TaskList, before).await.destroyed, [both]);
    assert_eq!(changes(ObjectType::Task, before).await.destroyed, [todo.id]);
    assert!(changes(ObjectType::Calendar, before).await.destroyed.is_empty());
    // It takes no tasks any more, however they come.
    let put = groupware.put_event(viewer, both, "t.ics", &task("t", ""), Expect::Any).await;
    assert!(matches!(put, Err(GroupwareError::Component(_))));
    assert!(matches!(groupware.create_event(viewer, both, &task("t", "")).await, Err(GroupwareError::Component(_))));
    let list = groupware.default_task_list(alice).await.unwrap().id;
    let other = groupware.create_event(viewer, list, &task("other", "")).await.unwrap();
    let moved = groupware.move_event(viewer, other.id, both, None).await;
    assert!(matches!(moved, Err(GroupwareError::Component(_))));
    // What is left goes with the other side.
    groupware.destroy_side(viewer, both, Side::Events, true).await.unwrap();
    assert!(matches!(groupware.calendar(alice, both).await, Err(GroupwareError::NotFound(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_index_tells_what_is_open(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, groupware) = (setup.account("alice").await, &setup.groupware);
    let viewer = Viewer::owner(alice);
    let list = groupware.default_task_list(alice).await.unwrap().id;
    let bare = groupware.create_task(viewer, list, &task("bare", "")).await.unwrap();
    let done = "STATUS:COMPLETED\r\nDUE:20261005T090000Z\r\n";
    let done = groupware.create_task(viewer, list, &task("done", done)).await.unwrap();
    let series = "STATUS:COMPLETED\r\nDTSTART:20261001T090000Z\r\nRRULE:FREQ=DAILY\r\n";
    let series = groupware.create_task(viewer, list, &task("series", series)).await.unwrap();
    assert!(bare.open && !done.open && series.open);

    let found = async |query: TaskQuery| -> Vec<Uuid> {
        let query = TaskQuery { lists: vec![list], ..query };
        groupware.tasks(viewer, &query).await.unwrap().into_iter().map(|(task, _)| task.id).collect()
    };
    assert_eq!(found(TaskQuery::default()).await, [bare.id, done.id, series.id]);
    assert_eq!(found(TaskQuery { open: true, ..TaskQuery::default() }).await, [bare.id, series.id]);
    assert_eq!(found(TaskQuery { uid: Some("done".into()), ..TaskQuery::default() }).await, [done.id]);
    let from = Some("2026-10-06T00:00:00Z".parse().unwrap());
    assert_eq!(found(TaskQuery { from, ..TaskQuery::default() }).await, [bare.id, series.id]);
    let to = Some("2026-09-06T00:00:00Z".parse().unwrap());
    assert_eq!(found(TaskQuery { to, ..TaskQuery::default() }).await, [bare.id]);

    // Reopened, it is found again.
    groupware.replace_event(viewer, done.id, &task("done", "")).await.unwrap();
    assert_eq!(found(TaskQuery { open: true, ..TaskQuery::default() }).await, [bare.id, done.id, series.id]);

    // A uid is new to the account, not only to the list.
    let new = NewCalendar { name: "Other".into(), components: vec!["VTODO".into()], ..NewCalendar::default() };
    let other = groupware.create_calendar(alice, new).await.unwrap();
    let again = groupware.create_task(viewer, other, &task("done", "")).await;
    assert!(matches!(again, Err(GroupwareError::UidConflict(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn guests_keep_keywords_and_alarms_for_themselves(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let (alice, bob, carol) = (setup.account("alice").await, setup.account("bob").await, setup.account("carol").await);
    let groupware = &setup.groupware;
    let owner = Viewer::owner(alice);
    let list = groupware.default_task_list(alice).await.unwrap().id;
    setup.share(alice, list, bob, "write").await;
    setup.share(alice, list, carol, "read").await;
    let (bob, carol_, own) = (Viewer::of(bob, alice), Viewer::of(carol, alice), bob);
    let text = task("a", &format!("CATEGORIES:hers\r\nCOLOR:red\r\n{ALARM}"));
    let id = groupware.create_task(owner, list, &text).await.unwrap().id;

    let read = async |viewer| groupware.event_data(viewer, &[id]).await.unwrap().pop().unwrap();
    let (seen, bobs) = read(bob).await;
    assert!(!bobs.contains("hers") && !bobs.contains("VALARM") && !bobs.contains("COLOR"), "{bobs}");

    // Only his own changed: nobody else is told, and what is stored for all stays.
    let state = groupware.state(alice).await.unwrap();
    let mine = bobs.replace("END:VTODO", &format!("CATEGORIES:his\r\n{ALARM}END:VTODO"));
    let name = &seen.resource_name;
    let written = groupware.put_event(bob, list, name, &mine, Expect::Version(seen.modseq)).await.unwrap();
    assert!(written.changed && written.event.modseq > seen.modseq);
    let (now, text_now) = read(bob).await;
    assert_eq!(now.modseq, written.event.modseq);
    assert!(text_now.contains("CATEGORIES:his") && text_now.contains("VALARM"), "{text_now}");
    assert_eq!(read(owner).await.1, text);
    assert!(!read(carol_).await.1.contains("his"));
    let told =
        async |viewer: Viewer| groupware.changes(viewer, ObjectType::Task, &[list], state, None).await.unwrap().updated;
    assert_eq!((told(bob).await, told(owner).await, told(carol_).await), (vec![id], vec![], vec![]));
    assert_eq!(groupware.sync(bob, list, state).await.unwrap().changed, [name.as_str()]);
    assert!(groupware.sync(owner, list, state).await.unwrap().changed.is_empty());
    // The version counts what is his.
    let stale = groupware.put_event(bob, list, name, &mine, Expect::Version(seen.modseq)).await;
    assert!(matches!(stale, Err(GroupwareError::Changed)));

    // What he changes for all does not bring his lines to others.
    let title = text_now.replace("SUMMARY:a", "SUMMARY:b");
    groupware.replace_event(bob, id, &title).await.unwrap();
    let hers = read(owner).await.1;
    assert!(hers.contains("SUMMARY:b") && !hers.contains("his"), "{hers}");
    assert!(read(bob).await.1.contains("CATEGORIES:his"));

    // Reading is enough to keep something for oneself.
    let carols = read(carol_).await.1.replace("SUMMARY:b", "SUMMARY:c\r\nCOLOR:green");
    groupware.replace_personal(carol_, id, &carols, Expect::Any).await.unwrap();
    let carols = read(carol_).await.1;
    assert!(carols.contains("COLOR:green") && carols.contains("SUMMARY:b"), "{carols}");

    // It goes with the grant.
    assert_eq!(prune_personal(&pool, 100).await.unwrap(), 0);
    setup.sql(format!("DELETE FROM collection_access WHERE grantee_account = '{own}'")).await;
    assert_eq!(prune_personal(&pool, 100).await.unwrap(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_shared_list_looks_as_each_person_wants(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let groupware = &setup.groupware;
    let list = groupware.default_task_list(alice).await.unwrap().id;
    setup.share(alice, list, bob, "read").await;
    let guest = Viewer::of(bob, alice);
    let seen = async |viewer| groupware.task_lists(viewer).await.unwrap().remove(0);
    let first = seen(guest).await;
    assert_eq!((first.name.as_str(), first.is_subscribed, first.is_visible), ("Tasks", false, true));
    let state = groupware.state(alice).await.unwrap();
    let own = ListPersonal {
        name: Some("Alice".into()),
        color: Some("blue".into()),
        is_subscribed: Some(true),
        ..ListPersonal::default()
    };
    groupware.update_list_personal(guest, list, own).await.unwrap();
    let mine = seen(guest).await;
    assert_eq!((mine.name.as_str(), mine.color.as_deref(), mine.is_subscribed), ("Alice", Some("blue"), true));
    assert_eq!(seen(Viewer::owner(alice)).await.name, "Tasks");
    let told =
        async |viewer| groupware.changes(viewer, ObjectType::TaskList, &[list], state, None).await.unwrap().updated;
    assert_eq!((told(guest).await, told(Viewer::owner(alice)).await), (vec![list], vec![]));
    // The owner's again.
    let own = ListPersonal { name: Some(String::new()), ..ListPersonal::default() };
    groupware.update_list_personal(guest, list, own).await.unwrap();
    let mine = seen(guest).await;
    assert_eq!((mine.name.as_str(), mine.is_subscribed), ("Tasks", true));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_event_does_not_become_a_task(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, groupware) = (setup.account("alice").await, &setup.groupware);
    let viewer = Viewer::owner(alice);
    let new = NewCalendar { name: "Both".into(), ..NewCalendar::default() };
    let both = groupware.create_calendar(alice, new).await.unwrap();
    let id = groupware.put_event(viewer, both, "e.ics", &event("e"), Expect::New).await.unwrap().event.id;
    let put = groupware.put_event(viewer, both, "e.ics", &task("e", ""), Expect::Any).await;
    assert!(matches!(put, Err(GroupwareError::Invalid(_))), "{put:?}");
    let replaced = groupware.replace_event(viewer, id, &task("e", "")).await;
    assert!(matches!(replaced, Err(GroupwareError::Invalid(_))), "{replaced:?}");
    assert!(groupware.event_data(viewer, &[id]).await.unwrap()[0].1.contains("BEGIN:VEVENT"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn subscribers_are_told_what_others_did(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let (alice, bob, carol) = (setup.account("alice").await, setup.account("bob").await, setup.account("carol").await);
    let groupware = &setup.groupware;
    let list = groupware.default_task_list(alice).await.unwrap().id;
    let new = NewCalendar { name: "Hers".into(), components: vec!["VTODO".into()], ..NewCalendar::default() };
    let hers = groupware.create_calendar(alice, new).await.unwrap();
    setup.share(alice, list, bob, "write").await;
    setup.share(alice, list, carol, "read").await;
    let (owner, bob, carol) = (Viewer::owner(alice), Viewer::of(bob, alice), Viewer::of(carol, alice));
    let subscribe = ListPersonal { is_subscribed: Some(true), ..ListPersonal::default() };
    groupware.update_list_personal(bob, list, subscribe).await.unwrap();

    let state = groupware.state(alice).await.unwrap();
    let id = groupware.create_task(bob, list, &task("a", &format!("CATEGORIES:his\r\n{ALARM}"))).await.unwrap().id;
    let notes = async |viewer| groupware.task_notifications(viewer).await.unwrap();
    // Nobody is told of what they did themselves, nor who does not subscribe.
    assert!(notes(bob).await.is_empty() && notes(carol).await.is_empty());
    let note = notes(owner).await.remove(0);
    assert_eq!((note.kind.as_str(), note.task, note.list), ("created", id, list));
    assert_eq!(note.changed_by["principalId"], bob.user().to_string());
    let after = note.after.unwrap();
    assert!(after.contains("SUMMARY:a") && !after.contains("his") && !after.contains("VALARM"), "{after}");
    let told = async |viewer| {
        groupware.changes(viewer, ObjectType::TaskNotification, &[list], state, None).await.unwrap().created
    };
    assert_eq!((told(owner).await, told(bob).await), (vec![note.id], vec![]));

    // The owner's own keywords are nobody's business; a new title is.
    let text = groupware.event_data(owner, &[id]).await.unwrap().remove(0).1;
    let own = text.replace("SUMMARY:a", "SUMMARY:a\r\nCATEGORIES:hers");
    groupware.replace_event(owner, id, &own).await.unwrap();
    assert!(notes(bob).await.is_empty());
    groupware.replace_event(owner, id, &own.replace("SUMMARY:a", "SUMMARY:b")).await.unwrap();
    let note = notes(bob).await.remove(0);
    assert_eq!(note.kind, "updated");
    assert!(note.before.unwrap().contains("SUMMARY:a") && note.after.unwrap().contains("SUMMARY:b"));
    // What becomes private, or moves out of the list, is told no more than that.
    groupware.replace_event(owner, id, &task("a", "CLASS:PRIVATE\r\nSUMMARY:secret\r\n")).await.unwrap();
    assert_eq!(notes(bob).await.len(), 1);
    groupware.replace_event(owner, id, &task("a", "")).await.unwrap();
    let state_private = notes(bob).await.len();
    groupware.move_event(owner, id, hers, None).await.unwrap();
    let gone = notes(bob).await;
    assert_eq!((gone.len(), gone[0].kind.as_str()), (state_private + 1, "destroyed"));

    // Each destroys their own only.
    let refused = groupware.destroy_task_notification(owner, gone[0].id).await;
    assert!(matches!(refused, Err(GroupwareError::NotFound(_))));
    groupware.destroy_task_notification(bob, gone[0].id).await.unwrap();
    assert_eq!(notes(bob).await.len(), state_private);
    // Those that grew old are destroyed for whose they were, and for nobody else.
    let old: Vec<Uuid> = notes(bob).await.iter().map(|note| note.id).collect();
    let state = groupware.state(alice).await.unwrap();
    setup.sql("UPDATE task_notifications SET created_at = now() - interval '31 days'".into()).await;
    assert!(groupware.prune_task_notifications(100).await.unwrap() > 0);
    assert!(notes(bob).await.is_empty() && notes(owner).await.is_empty());
    let within = [list, hers];
    let told = groupware.changes(bob, ObjectType::TaskNotification, &within, state, None).await.unwrap();
    assert_eq!(HashSet::<Uuid>::from_iter(told.destroyed), HashSet::from_iter(old));
    let told = groupware.changes(carol, ObjectType::TaskNotification, &within, state, None).await.unwrap();
    assert!(told.destroyed.is_empty());
    assert_eq!(groupware.prune_task_notifications(100).await.unwrap(), 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn calendar_programs_neither_change_nor_lose_what_programs_keep(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, groupware) = (setup.account("alice").await, &setup.groupware);
    let viewer = Viewer::owner(alice);
    let list = groupware.default_task_list(alice).await.unwrap().id;
    let kept = "X-KERNOID-EXTERNAL;X-PROGRAM=p1:{\"id\":\"1\"}\r\n";
    let task_ = groupware.create_task(viewer, list, &task("a", kept)).await.unwrap();
    let put = async |text: &str| {
        let written = groupware.put_event(viewer, list, &task_.resource_name, text, Expect::Any).await.unwrap();
        (written.changed, groupware.event_data(viewer, &[task_.id]).await.unwrap().remove(0).1)
    };
    let (changed, text) = put(&task("a", "PRIORITY:1\r\n")).await;
    assert!(changed && text.contains("PRIORITY:1") && text.contains(kept), "{text}");
    let (changed, text) = put(&task("a", &kept.replace('1', "2"))).await;
    assert!(changed && text.contains(kept) && !text.contains("p2"), "{text}");
    assert!(!put(&task("a", kept)).await.0);
    // Nor does one make them up, but a copy has them.
    let new = groupware.put_event(viewer, list, "b.ics", &task("b", kept), Expect::New).await.unwrap();
    assert!(new.changed);
    let data = async |id| groupware.event_data(viewer, &[id]).await.unwrap().remove(0).1;
    assert!(!data(new.event.id).await.contains("X-KERNOID"));
    let copy = groupware.put_copy(viewer, list, "c.ics", &task("c", kept)).await.unwrap();
    assert!(data(copy.event.id).await.contains(kept));
}

/// KPR 0004, 12: what was an event to JMAP is a task after the upgrade; CalDAV fetches nothing again.
#[sqlx::test(migrations = false)]
#[allow(clippy::disallowed_methods)] // the state before a migration, which the checked macros do not know
async fn tasks_become_tasks_with_the_upgrade(pool: PgPool) {
    kernoid_store::MIGRATOR.run_to(119, &pool).await.unwrap();
    let [tenant, alice, bob] = people_before(&pool).await;
    let [todo, event, calendar, only, bobs] = std::array::from_fn(|_| Uuid::now_v7());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "INSERT INTO mail_accounts (account_id, tenant_id, modseq) VALUES ('{alice}', '{tenant}', 7), ('{bob}', '{tenant}', 3);
             INSERT INTO groupware_accounts (account_id) VALUES ('{alice}'), ('{bob}');
             INSERT INTO calendars (id, account_id, resource_name, name, components, is_default) VALUES
                 ('{calendar}', '{alice}', 'c', 'Calendar', '{{VEVENT,VTODO}}', true),
                 ('{only}', '{alice}', 'o', 'Only', '{{VTODO}}', false),
                 ('{bobs}', '{bob}', 'c', 'Calendar', '{{VEVENT}}', true);
             INSERT INTO calendar_events (id, account_id, calendar_id, resource_name, uid, component, organized, data, size, modseq)
             VALUES ('{todo}', '{alice}', '{calendar}', 't.ics', 't', 'VTODO', false, '', 0, 6),
                    ('{event}', '{alice}', '{calendar}', 'e.ics', 'e', 'VEVENT', false, '', 0, 7);
             INSERT INTO groupware_changes (account_id, modseq, object_type, object_id, collection_id, resource_name, change)
             VALUES ('{alice}', 6, 'event', '{todo}', '{calendar}', 't.ics', 'created'),
                    ('{alice}', 7, 'event', '{event}', '{calendar}', 'e.ics', 'created');"
    )))
    .execute(&pool)
    .await
    .unwrap();
    kernoid_store::MIGRATOR.run(&pool).await.unwrap();
    let (groupware, owner) = (&groupware(pool.clone()), Viewer::owner(alice));
    assert_eq!((groupware.state(alice).await.unwrap(), groupware.state(bob).await.unwrap()), (8, 3));
    let changes = async |kind| groupware.changes(owner, kind, &[], 7, None).await.unwrap();
    assert_eq!(changes(ObjectType::Event).await.destroyed, [todo]);
    assert_eq!(changes(ObjectType::Task).await.created, [todo]);
    assert_eq!(changes(ObjectType::Calendar).await.destroyed, [only]);
    let mut lists = changes(ObjectType::TaskList).await.created;
    lists.sort_unstable();
    assert_eq!(lists, [calendar, only]);
    let sync = groupware.sync(owner, calendar, 7).await.unwrap();
    assert_eq!((sync.changed, sync.removed), (vec!["t.ics".to_owned()], vec![]));
    let row = groupware.event(owner, todo).await.unwrap();
    assert_eq!((row.modseq, row.open), (6, true));
    // The calendar that holds a task is the default list; who has none gets one when asked for it.
    assert_eq!(groupware.default_task_list(alice).await.unwrap().id, calendar);
    assert_eq!(groupware.calendars(bob).await.unwrap().len(), 1);
    assert_eq!(groupware.default_task_list(bob).await.unwrap().name, "Tasks");
    assert_eq!(groupware.calendars(bob).await.unwrap().len(), 2);
}

/// The alerts due at `now`: whose, which, and of which instance.
async fn due(groupware: &Groupware, now: Timestamp) -> Vec<(Uuid, String, Option<String>)> {
    let mut due = groupware.due_alerts(now, 100).await.unwrap();
    let mut alerts: Vec<_> = std::mem::take(&mut due.alerts)
        .into_iter()
        .map(|alert| (alert.person, alert.uid, alert.recurrence_id))
        .collect();
    due.commit().await.unwrap();
    alerts.sort();
    alerts
}

fn stamp(at: Timestamp) -> String {
    at.strftime("%Y%m%dT%H%M%SZ").to_string()
}

fn minutes(minutes: i64) -> SignedDuration {
    SignedDuration::from_mins(minutes)
}

/// The worker holds a transaction while it looks for alerts: it must get on without another connection.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn alerts_are_found_on_one_connection(pool: PgPool) {
    let options = PgPoolOptions::new().max_connections(2).acquire_timeout(Duration::from_secs(5));
    let small = options.connect_with((*pool.connect_options()).clone()).await.unwrap();
    let setup = setup(small.clone()).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let groupware = &setup.groupware;
    let list = groupware.default_task_list(alice).await.unwrap().id;
    setup.share(alice, list, bob, "write").await;
    let guest = Viewer::of(bob, alice);
    let subscribe = ListPersonal { is_subscribed: Some(true), ..ListPersonal::default() };
    groupware.update_list_personal(guest, list, subscribe).await.unwrap();
    let start = Timestamp::now() + minutes(60);
    let text = task("t", &format!("DTSTART:{}\r\n{ALARM}", stamp(start)));
    groupware.create_task(guest, list, &text).await.unwrap();
    let _taken = small.acquire().await.unwrap();
    assert_eq!(due(groupware, start - minutes(15)).await, vec![(bob, "t".to_owned(), None)]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn alerts_are_due_once_and_follow_every_change(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, groupware) = (setup.account("alice").await, &setup.groupware);
    let viewer = Viewer::owner(alice);
    let list = groupware.default_task_list(alice).await.unwrap().id;
    let start = Timestamp::now() + minutes(60 * 24);
    let with =
        |uid: &str, start: Timestamp, more: &str| task(uid, &format!("DTSTART:{}\r\n{more}{ALARM}", stamp(start)));
    let put = async |uid: &str, text: String| {
        groupware.put_event(viewer, list, &format!("{uid}.ics"), &text, Expect::Any).await.unwrap().event
    };
    let one = |uid: &str| vec![(alice, uid.to_owned(), None)];
    put("t", with("t", start, "")).await;
    assert!(due(groupware, start - minutes(16)).await.is_empty());
    // Taken, but given up: still due.
    let taken = groupware.due_alerts(start - minutes(15), 100).await.unwrap();
    assert_eq!(taken.alerts.len(), 1);
    drop(taken);
    assert_eq!(due(groupware, start - minutes(15)).await, one("t"));
    assert!(due(groupware, start - minutes(15)).await.is_empty());
    assert!(due(groupware, start + minutes(1)).await.is_empty());
    // Put off to another day; and so far back that it would have been before.
    let later = start + minutes(60 * 24);
    put("t", with("t", later, "")).await;
    assert!(due(groupware, start).await.is_empty());
    assert_eq!(due(groupware, later).await, one("t"));
    put("t", with("t", Timestamp::now() - minutes(60), "")).await;
    assert!(due(groupware, later).await.is_empty());
    // Done, it is quiet, and so is one that is gone.
    let (a, b) = (put("a", with("a", start, "")).await, put("b", with("b", start, "")).await);
    put("a", with("a", start, "STATUS:COMPLETED\r\n")).await;
    groupware.destroy_event(viewer, b.id, Expect::Any).await.unwrap();
    assert!(due(groupware, start).await.is_empty());
    assert_eq!(groupware.events(viewer, list).await.unwrap().iter().filter(|event| event.id == a.id).count(), 1);
    // Every instance of a series; of what was missed for more than a day nothing is told.
    let series = put("s", with("s", start, "RRULE:FREQ=DAILY\r\n")).await;
    let key = |day: i64| {
        let at = start + minutes(60 * 24 * day);
        vec![(alice, "s".to_owned(), Some(at.strftime("%Y-%m-%dT%H:%M:%S").to_string()))]
    };
    assert_eq!(due(groupware, start).await, key(0));
    assert_eq!(due(groupware, start + minutes(60 * 24)).await, key(1));
    assert_eq!(due(groupware, start + minutes(60 * 24 * 9)).await, key(9));
    groupware.destroy_event(viewer, series.id, Expect::Any).await.unwrap();
    // Not subscribed to, a list is quiet; again so, its alerts are due from then on.
    let subscribed = |is| CalendarUpdate { is_subscribed: Some(is), ..CalendarUpdate::default() };
    put("u", with("u", start, "")).await;
    groupware.update_calendar(alice, list, subscribed(false)).await.unwrap();
    assert!(due(groupware, start - minutes(20)).await.is_empty());
    groupware.update_calendar(alice, list, subscribed(true)).await.unwrap();
    assert_eq!(due(groupware, start - minutes(10)).await, one("u"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn everybody_has_their_own_alerts(pool: PgPool) {
    let setup = setup(pool).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let groupware = &setup.groupware;
    let list = groupware.default_task_list(alice).await.unwrap().id;
    setup.share(alice, list, bob, "write").await;
    let (owner, guest) = (Viewer::owner(alice), Viewer::of(bob, alice));
    let start = Timestamp::now() + minutes(60 * 24);
    let text = |alarm: &str| task("t", &format!("DTSTART:{}\r\n{alarm}", stamp(start)));
    let put = async |viewer, name: &str, text: &str| {
        groupware.put_event(viewer, list, name, text, Expect::Any).await.unwrap();
    };
    put(owner, "t.ics", &text(ALARM)).await;
    let of = |who: Uuid| vec![(who, "t".to_owned(), None)];
    // Bob has an alarm half an hour before, but does not subscribe yet; Alice's is not Bob's.
    put(guest, "t.ics", &text(&ALARM.replace("15M", "30M"))).await;
    assert!(due(groupware, start - minutes(31)).await.is_empty());
    let personal = |personal| groupware.update_list_personal(guest, list, personal);
    personal(ListPersonal { is_subscribed: Some(true), ..ListPersonal::default() }).await.unwrap();
    assert_eq!(due(groupware, start - minutes(28)).await, of(bob));
    assert_eq!(due(groupware, start - minutes(15)).await, of(alice));
    // The list's default alerts are each person's, too.
    let start = start + minutes(60 * 24);
    let uses = "JSPROP;JSPTR=useDefaultAlerts:true\r\n";
    let text = task("t", &format!("DTSTART:{}\r\n{uses}", stamp(start)));
    put(owner, "t.ics", &text).await;
    put(guest, "t.ics", &text).await;
    let alert = |offset: &str| {
        serde_json::json!({ "withTime": { "d": { "@type": "Alert", "action": "email",
            "trigger": { "@type": "OffsetTrigger", "offset": offset } } } })
    };
    let update = CalendarUpdate { task_alerts: Some(Some(alert("-PT10M"))), ..CalendarUpdate::default() };
    groupware.update_calendar(alice, list, update).await.unwrap();
    personal(ListPersonal { alerts: Some(alert("-PT5M")), ..ListPersonal::default() }).await.unwrap();
    let mut found = groupware.due_alerts(start - minutes(10), 100).await.unwrap();
    let alert = found.alerts.remove(0);
    assert!(found.alerts.is_empty());
    assert_eq!((alert.person, alert.alert.as_str()), (alice, "d"));
    let mail = alert.email.unwrap();
    assert_eq!((mail.title.as_str(), mail.when.unwrap().1.as_str()), ("t", "UTC"));
    found.commit().await.unwrap();
    assert_eq!(due(groupware, start - minutes(5)).await, of(bob));
    // Private now, it reminds Bob of nothing; nor does one no longer shared.
    let start = start + minutes(60 * 24);
    let text = |class: &str| task("t", &format!("DTSTART:{}\r\n{class}{uses}", stamp(start)));
    put(owner, "t.ics", &text("CLASS:PRIVATE\r\n")).await;
    assert_eq!(due(groupware, start - minutes(5)).await, of(alice));
    let start = start + minutes(60 * 24);
    put(owner, "t.ics", &task("t", &format!("DTSTART:{}\r\n{uses}", stamp(start)))).await;
    setup.sql("DELETE FROM collection_access".into()).await;
    assert_eq!(due(groupware, start).await, of(alice));
}
