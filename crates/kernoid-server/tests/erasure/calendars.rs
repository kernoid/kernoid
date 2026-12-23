// SPDX-License-Identifier: AGPL-3.0-or-later
//! The same for a person with calendars alone (KPR 0003, 4): a login from elsewhere, no address here and no mailbox – and
//! nothing that makes one on the way.

use kernoid_server::removal;

use super::*;

/// In everything the person wrote; `world` has made an account of each of the other names.
const GUEST: &str = "zyxguest";

/// The person, with calendars, tasks – one list shared with Bob, one of Bob's shared with them –, contacts and a notice.
async fn guest(world: &World) -> Uuid {
    let identity = world.stores.identity();
    let email = format!("{GUEST}@elsewhere.example");
    let guest = identity.add_external_account(world.tenant, GUEST, Some((&email, true)), WHO).await.unwrap();
    assert!(!identity.has_service(guest, Service::Mail).await.unwrap());
    identity.grant_service(guest, Service::Calendars, WHO).await.unwrap();
    world.calendars(guest, GUEST).await;
    world.tasks(guest, world.bob).await;
    world.tasks(world.bob, guest).await;
    world.notice(guest, GUEST).await;
    guest
}

async fn mailboxes(pool: &PgPool, account: Uuid) -> i64 {
    sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM mailboxes WHERE account_id = $1"#, account)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// What `account` has in the tables of the services. That it changed a task of somebody else's, their notice of it says
/// for its 30 days, by the id alone.
async fn rows_of(pool: &PgPool, account: Uuid) -> Vec<String> {
    let found = containing(&tables(pool).await, &account.to_string());
    let services = ["mail_accounts", "calendar", "contact", "addressbook", "task", "groupware", "notify", "push"];
    let theirs = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM task_notifications WHERE $1 IN (account_id, recipient)"#,
        account
    );
    assert_eq!(theirs.fetch_one(pool).await.unwrap(), 0);
    let of_services = |table: &String| services.iter().any(|part| table.starts_with(part));
    found.into_iter().filter(|table| of_services(table) && table != "task_notifications").collect()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_account_with_calendars_alone_is_exported_and_erased(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    world.fill(world.bob, KEPT).await;
    let guest = guest(&world).await;
    let request = world.ask(guest, Kind::Export).await;
    assert_eq!(world.run(request).await, State::Done);
    let bytes = world.privacy.export_archive(request, Timestamp::now()).await.unwrap();
    let texts: BTreeMap<String, String> = kernoid_privacy::zip::read::entries(&bytes)
        .unwrap()
        .into_iter()
        .map(|entry| (entry.name, String::from_utf8_lossy(&entry.content).into_owned()))
        .collect();
    let paths: Vec<&str> = texts.keys().map(String::as_str).collect();
    let find = |end: &str| {
        texts.iter().find(|(path, _)| path.ends_with(end)).unwrap_or_else(|| panic!("{end} not in {paths:?}")).1
    };
    assert!(find("calendars/Calendar.ics").contains(&format!("SUMMARY:Dinner with {GUEST}")));
    assert!(find("contacts/Contacts.vcf").contains(&format!("FN:{GUEST} Friend")));
    assert!(texts.values().any(|text| text.contains("BEGIN:VTODO") && text.contains("SUMMARY:owners")), "{paths:?}");
    assert!(find("notifications.jsonl").contains(&format!("New for {GUEST}")));
    assert!(texts.values().any(|text| text.contains(&format!("{GUEST}@elsewhere.example"))), "{paths:?}");
    assert!(!paths.iter().any(|path| path.ends_with(".mbox") || path.ends_with(".sieve")), "{paths:?}");
    assert!(!texts.values().any(|text| text.contains(KEPT)), "something of somebody else's");
    assert_eq!(mailboxes(&pool, guest).await, 0, "the export made a mailbox");

    let request = world.ask(guest, Kind::Erase).await;
    assert_eq!(world.run(request).await, State::Done);
    world.collect(&pool).await;
    assert_eq!(containing(&objects(&world.stores, &pool).await, GUEST), Vec::<String>::new());
    assert_eq!(containing(&tables(&pool).await, GUEST), Vec::<String>::new());
    assert_eq!(rows_of(&pool, guest).await, Vec::<String>::new());
    // Bob's: the mail, the event, the task of his own list and the one the guest made in it.
    assert_eq!(world.stores.mail().email_ids(world.bob).await.unwrap().len(), 3);
    let groupware = world.stores.groupware();
    let own = Viewer::owner(world.bob);
    assert_eq!(groupware.events_by_uid(own, &format!("{KEPT}-event")).await.unwrap().len(), 1);
    for uid in ["owners", "guests"] {
        assert_eq!(groupware.events_by_uid(own, uid).await.unwrap().len(), 1, "{uid}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_account_with_calendars_alone_is_deleted_for_good(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    let identity = world.stores.identity();
    let guest = guest(&world).await;
    identity.set_account_active(guest, false, WHO).await.unwrap();
    removal::remove_account(&identity, &world.privacy, guest, WHO).await.unwrap();
    // The address is free at once, and what the next one has with it stays.
    let email = format!("{GUEST}@elsewhere.example");
    let next = identity.add_external_account(world.tenant, "Next", Some((&email, true)), WHO).await.unwrap();
    identity.grant_service(next, Service::Calendars, WHO).await.unwrap();
    world.calendars(next, KEPT).await;
    for _ in 0..5 {
        removal::run(&world.stores, &world.privacy).await.unwrap();
    }
    world.collect(&pool).await;
    let requests = world.privacy.requests(world.instance, world.tenant).await.unwrap();
    assert_eq!(requests.iter().map(|request| request.state).collect::<Vec<_>>(), [State::Done]);
    assert_eq!(rows_of(&pool, guest).await, Vec::<String>::new());
    assert_eq!(containing(&objects(&world.stores, &pool).await, GUEST), Vec::<String>::new());
    let left = containing(&tables(&pool).await, GUEST);
    let theirs = ["accounts", "account_emails"];
    assert!(left.iter().all(|table| theirs.contains(&table.as_str())), "{left:?}");
    let groupware = world.stores.groupware();
    let kept = groupware.events_by_uid(Viewer::owner(next), &format!("{KEPT}-event")).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(groupware.account_by_address(world.tenant, &email).await.unwrap(), Some(next));
}
