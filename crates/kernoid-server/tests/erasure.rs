// SPDX-License-Identifier: AGPL-3.0-or-later
//! Erasing a person (KPR 0020) through every store of kernoid at once, as its worker does it and with the rights of
//! its runtime role: nothing of the person is left in any table or object, everything of everybody else is. Set
//! `DATABASE_URL` as for the other tests.

use std::{collections::BTreeMap, sync::Arc};

use bytes::Bytes;
use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{
    Address, DomainName,
    file_link::LinkRights,
    role::{Principal, Role},
    services::Service,
    session::ClientMeta,
    webhooks::{WebhookOwner, WebhookProjection, WebhookSettings},
};
use kernoid_files::{Content, Copying, FileAccess, NewNode, NodeUpdate, SetOptions};
use kernoid_groupware::{Expect, ListPersonal, Viewer};
use kernoid_mail::{Delivery, NewMailbox, Outgoing, VacationResponse};
use kernoid_platform::{
    notify::{KERNOID, NewContent, NewNotice, Texts},
    privacy::Privacy,
};
use kernoid_privacy::{
    Hold,
    request::{Kind, Periods, State},
    retention::Covers,
};
use kernoid_server::stores::Stores;
use kernoid_store::{
    BlobStore, TenantKeys,
    events::{
        EventStore,
        projection::{CatchUp, Runner},
    },
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

#[path = "erasure/calendars.rs"]
mod calendars;
#[path = "erasure/deleted.rs"]
mod deleted;

const WHO: &str = "test";
/// In everything that is the person's.
const GONE: &str = "zyxalice";
/// In everything that is somebody else's, though the person wrote it or is spoken of.
const KEPT: &str = "keptbyothers";

/// An installation with every service on `pool`, its objects in the database.
fn stores(pool: &PgPool) -> Stores {
    let toml = format!(
        "[database]\nurl = \"postgres://kernoid_test_runtime@unused\"\n[blob]\nkind = \"memory\"\n[encryption]\nmain_key = \"{}\"\n",
        "11".repeat(32)
    );
    let config = Arc::new(kernoid_config::Config::from_sources(&toml, []).unwrap());
    let main_keys = kernoid_server::stores::main_keys(&config).unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main_keys.clone()));
    let blobs = BlobStore::in_database(pool.clone(), keys.clone());
    let events =
        EventStore::new(pool.clone()).with_erasure(kernoid_platform::privacy::erasure(pool.clone(), main_keys.clone()));
    Stores { config, db: pool.clone(), main_keys, keys, blobs, events }
}

/// The same database as the server's runtime role sees it.
async fn as_runtime(pool: &PgPool) -> PgPool {
    let _ = sqlx::query!("CREATE ROLE kernoid_test_runtime NOLOGIN").execute(pool).await;
    sqlx::query!(r#"SELECT 1 AS "granted!" FROM kernoid_grant_runtime('kernoid_test_runtime')"#)
        .fetch_one(pool)
        .await
        .unwrap();
    // And what the building blocks keep beside the migrations in SQL.
    kernoid_server::stores::migrate_parts(pool, &stores(pool).config, true).await.unwrap();
    PgPoolOptions::new()
        .max_connections(5)
        .after_connect(|connection, _| {
            Box::pin(async move { sqlx::query!("SET ROLE kernoid_test_runtime").execute(connection).await.map(drop) })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap()
}

/// Has the webhooks hear of every event there is.
async fn tell_webhooks(identity: &kernoid_accounts::Identity, runtime: &PgPool, owner: &PgPool) {
    let runner = Runner::new(runtime.clone(), WebhookProjection::new(identity.webhooks().unwrap()));
    // Events wait until no older transaction of the whole PostgreSQL server is open – other tests', here.
    for _ in 0..600 {
        while runner.catch_up().await.unwrap() != CatchUp::Applied(0) {}
        let left = sqlx::query_scalar!(
            r#"SELECT count(*) AS "left!" FROM events e WHERE NOT EXISTS (
                   SELECT FROM projection_cursors c
                   WHERE (e.transaction_id, e.position) <= (c.transaction_id::text::xid8, c.position))"#
        );
        if left.fetch_one(owner).await.unwrap() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Every table with its rows as text, lower case.
async fn tables(pool: &PgPool) -> BTreeMap<String, String> {
    let rows = sqlx::query!(
        r#"SELECT table_name::text AS "name!",
                  lower(query_to_xml(format('SELECT * FROM %I', table_name), true, false, '')::text) AS "rows!"
           FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"#
    )
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter().map(|row| (row.name, row.rows)).collect()
}

/// Every object, opened: path and content, lower case.
async fn objects(stores: &Stores, pool: &PgPool) -> BTreeMap<String, String> {
    let paths = sqlx::query_scalar!("SELECT path FROM blob_objects WHERE path LIKE 'tenants/%'").fetch_all(pool).await;
    let mut found = BTreeMap::new();
    for path in paths.unwrap() {
        let mut parts = path.splitn(3, '/').skip(1);
        let tenant = Uuid::parse_str(parts.next().unwrap()).unwrap();
        let key = parts.next().unwrap();
        // The list of erased subjects is sealed otherwise, and holds hashes.
        if key == kernoid_platform::privacy::ERASED_LIST {
            continue;
        }
        let content = stores.blobs.get(tenant, key).await.unwrap();
        found.insert(key.to_owned(), String::from_utf8_lossy(&content).to_lowercase());
    }
    found
}

fn containing(found: &BTreeMap<String, String>, marker: &str) -> Vec<String> {
    found.iter().filter(|(name, text)| name.contains(marker) || text.contains(marker)).map(|(n, _)| n.clone()).collect()
}

struct World {
    stores: Stores,
    privacy: Privacy,
    instance: Uuid,
    tenant: Uuid,
    alice: Uuid,
    bob: Uuid,
    drive: Uuid,
    shared: Uuid,
}

async fn world(pool: &PgPool) -> World {
    let stores = stores(pool);
    let identity = stores.identity();
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain("login.firma.de"), WHO).await.unwrap();
    company(stores, instance, "Firma", "firma.de").await
}

/// A tenant with two people, a drive and a shared mailbox.
async fn company(stores: Stores, instance: Uuid, name: &str, at: &str) -> World {
    let identity = stores.identity();
    let domain = DomainName::parse(at).unwrap();
    let tenant = identity.add_tenant(instance, name, WHO).await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
    let mut accounts = Vec::new();
    for name in [GONE, "bob"] {
        let address = Address::parse(&format!("{name}@{at}")).unwrap();
        let account = identity.add_account(tenant, &address, name, WHO).await.unwrap();
        identity.set_password(account, "correct horse battery staple", WHO).await.unwrap();
        identity.grant_service(account, Service::Files, WHO).await.unwrap();
        accounts.push(account);
    }
    identity
        .grant_role(tenant, Principal::Account(accounts[1]), &Role::parse("tenant_admin").unwrap(), WHO)
        .await
        .unwrap();
    let drive = identity.add_drive(tenant, "Team", WHO).await.unwrap();
    let info = Address::parse(&format!("info@{at}")).unwrap();
    let shared = identity.add_shared_mailbox(tenant, &info, "Info", WHO).await.unwrap();
    stores.notify().await.unwrap();
    let privacy = stores.privacy().unwrap();
    let periods = Periods { grace_days: 0, ..Periods::default() };
    privacy.set_periods(instance, tenant, &periods, WHO).await.unwrap();
    World { stores, privacy, instance, tenant, alice: accounts[0], bob: accounts[1], drive, shared }
}

fn mail(from: &str, text: &str) -> Bytes {
    format!(
        "From: {from}\r\nTo: someone@firma.de\r\nSubject: {text}\r\nMessage-ID: <{}@test>\r\nDate: Tue, 1 Dec 2026 \
         10:00:00 +0000\r\n\r\nHello, {text}\r\n",
        Uuid::now_v7()
    )
    .into()
}

fn event(uid: &str, summary: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261001T080000Z\r\n\
         DTSTART:20261005T090000Z\r\nDTEND:20261005T100000Z\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn task(uid: &str, summary: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VTODO\r\nUID:{uid}\r\nDTSTAMP:20261001T080000Z\r\n\
         SUMMARY:{summary}\r\nCATEGORIES:own\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
    )
}

fn card(uid: &str, name: &str) -> String {
    format!("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:{uid}\r\nFN:{name}\r\nEND:VCARD\r\n")
}

impl World {
    async fn deliver(&self, account: Uuid, text: &str) {
        let delivery = Delivery { from: "friend@elsewhere.example", to: "someone@firma.de", junk: false };
        self.stores.mail().deliver(account, mail("friend@elsewhere.example", text), delivery).await.unwrap();
    }

    async fn file(&self, by: Uuid, owner: Uuid, name: &str, text: &str) -> Uuid {
        let files = self.stores.files();
        let access = FileAccess::own(owner);
        let content = files.store_bytes(by, Bytes::from(text.to_owned())).await.unwrap();
        files
            .create(&access, NewNode::file(None, name, content, Some("text/plain".into())), &SetOptions::default())
            .await
            .unwrap()
            .node
            .id
    }

    async fn calendars(&self, account: Uuid, marker: &str) -> Uuid {
        let groupware = self.stores.groupware();
        let calendar = groupware.default_calendar(account).await.unwrap().id;
        let book = groupware.addressbooks(account).await.unwrap()[0].id;
        let text = event(&format!("{marker}-event"), &format!("Dinner with {marker}"));
        groupware
            .put_event(Viewer::owner(account), calendar, &format!("{marker}.ics"), &text, Expect::New)
            .await
            .unwrap();
        let text = card(&format!("{marker}-card"), &format!("{marker} Friend"));
        groupware
            .put_contact(Viewer::owner(account), book, &format!("{marker}.vcf"), &text, Expect::New)
            .await
            .unwrap();
        calendar
    }

    /// `account` and `guest` share the first one's task list: each has a task in it, keeps something for themselves about
    /// it and about the task of the other, and was told what the other did. Returns the list.
    async fn tasks(&self, account: Uuid, guest: Uuid) -> Uuid {
        let groupware = self.stores.groupware();
        let list = groupware.default_task_list(account).await.unwrap().id;
        self.stores
            .identity()
            .set_collection_access(account, list, Principal::Account(guest), "write", WHO)
            .await
            .unwrap();
        let (owner, visitor) = (Viewer::owner(account), Viewer::of(guest, account));
        let own = ListPersonal {
            is_subscribed: Some(true),
            name: Some("Under another name".into()),
            ..ListPersonal::default()
        };
        groupware.update_list_personal(visitor, list, own).await.unwrap();
        for (viewer, uid) in [(owner, "owners"), (visitor, "guests")] {
            groupware.create_task(viewer, list, &task(uid, uid)).await.unwrap();
        }
        assert_eq!(groupware.task_notifications(owner).await.unwrap().len(), 1);
        assert_eq!(groupware.task_notifications(visitor).await.unwrap().len(), 1);
        list
    }

    async fn notice(&self, recipient: Uuid, marker: &str) {
        let notify = self.stores.notify().await.unwrap();
        let texts = Texts {
            title: format!("New for {marker}"),
            text: format!("Something about {marker}"),
            actions: Vec::new(),
        };
        let notice = NewNotice {
            recipient: recipient.to_string(),
            program: KERNOID.into(),
            kind: kernoid_server::notify::LINK_ARRIVALS.into(),
            subject: format!("file:{marker}"),
            urgency: None,
            content: NewContent::Texts { texts: [("en".to_owned(), texts)].into(), link: None },
            expires: None,
        };
        notify.send_now(notice).await.unwrap();
    }

    /// Fills every store of `account` with `marker`.
    async fn fill(&self, account: Uuid, marker: &str) {
        let (identity, mail_store, files) = (self.stores.identity(), self.stores.mail(), self.stores.files());
        for number in 0..3 {
            self.deliver(account, &format!("{marker} {number}")).await;
        }
        let folder = NewMailbox { name: format!("{marker} folder"), ..NewMailbox::default() };
        mail_store.create_mailbox(account, folder).await.unwrap();
        let script = format!("# {marker}\r\nkeep;\r\n");
        mail_store.put_sieve_script(account, &format!("{marker} rules"), &script, true).await.unwrap();
        let away = VacationResponse {
            subject: Some(format!("{marker} is away")),
            text_body: Some("Back soon".into()),
            ..VacationResponse::default()
        };
        mail_store.set_vacation_response(account, &away).await.unwrap();
        let sent = Outgoing {
            tenant: self.tenant,
            account: Some(account),
            from: &format!("{marker}@firma.de"),
            recipients: &[format!("friend-of-{marker}@elsewhere.example")],
            failed: &[],
            raw: mail(&format!("{marker}@firma.de"), marker),
            lifetime: SignedDuration::from_hours(24),
        };
        mail_store.enqueue(sent).await.unwrap();
        let upload = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(format!("{marker} upload")))]);
        mail_store.put_upload(account, account, "text/plain", upload, 1000).await.unwrap();
        // An upload under way (KPR 0005, 5.1).
        let kind = format!("text/{marker}");
        let session = mail_store.open_upload_session(account, account, &kind, 100, 1000).await.unwrap().id;
        let part = Bytes::from(format!("{marker:<100}"));
        mail_store.put_upload_session_part(account, account, session, 0, part).await.unwrap();
        self.calendars(account, marker).await;
        self.notice(account, marker).await;
        let file = self.file(account, account, &format!("{marker}.txt"), &format!("Diary of {marker}")).await;
        let second = files.store_bytes(account, Bytes::from(format!("Second diary of {marker}"))).await.unwrap();
        let update = NodeUpdate { content: Some(second), ..NodeUpdate::default() };
        files.update(&FileAccess::own(account), file, update, &SetOptions::default()).await.unwrap();
        identity.add_file_link(account, file, LinkRights::default(), None, None, WHO).await.unwrap();
        identity.add_app_password(account, &format!("Phone of {marker}"), WHO).await.unwrap();
        sqlx::query!(
            "INSERT INTO push_subscriptions (id, account_id, device_client_id, url, verification_code, expires)
             VALUES ($1, $2, $3, $4, 'code', now() + interval '1 day')",
            Uuid::now_v7(),
            account,
            format!("device of {marker}"),
            format!("https://push.example/{marker}"),
        )
        .execute(&self.stores.db)
        .await
        .unwrap();
    }

    async fn ask(&self, account: Uuid, kind: Kind) -> Uuid {
        let now = Timestamp::now();
        self.privacy.request(self.instance, self.tenant, &account.to_string(), kind, WHO, now).await.unwrap()
    }

    async fn run(&self, id: Uuid) -> State {
        for _ in 0..6 {
            self.privacy.run_due(Timestamp::now()).await.unwrap();
        }
        let view = self.privacy.request_view(id).await.unwrap();
        assert_eq!(view.last_error, None, "{view:?}");
        view.state
    }

    /// What the worker removes in the next quarter of an hour.
    async fn collect(&self, owner: &PgPool) {
        sqlx::query!(
            "UPDATE blob_garbage SET due_at = now() - interval '1 minute' WHERE due_at < now() + interval '15 minutes'"
        )
        .execute(owner)
        .await
        .unwrap();
        while kernoid_store::garbage::collect(&self.stores.db, &self.stores.blobs, 100).await.unwrap() > 0 {}
    }

    async fn read_file(&self, owner: Uuid, node: Uuid) -> String {
        let files = self.stores.files();
        let access = FileAccess::own(owner);
        let node = files.get(owner, &[node]).await.unwrap().remove(0);
        let readable = files.readable(&access, node.content.unwrap()).await.unwrap();
        let mut out = Vec::new();
        let mut parts = std::pin::pin!(files.read(&readable.content, 0, readable.content.stored.size));
        while let Some(part) = futures_util::StreamExt::next(&mut parts).await {
            out.extend_from_slice(&part.unwrap());
        }
        String::from_utf8(out).unwrap()
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn nothing_of_the_person_is_left_and_everything_of_the_others(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    let (alice, bob, drive, shared) = (world.alice, world.bob, world.drive, world.shared);
    let identity = world.stores.identity();
    let files = world.stores.files();
    world.fill(alice, GONE).await;
    world.fill(bob, KEPT).await;

    // Alice's traces in what belongs to others: a file she put on the drive, mail in the shared mailbox, one sent in
    // its name, an event she wrote into Bob's calendar, membership, grants both ways, a lock, a session, a failed login.
    let on_drive = world.file(alice, drive, "minutes.txt", &format!("Minutes {KEPT} on the drive")).await;
    world.deliver(shared, &format!("{KEPT} to info")).await;
    let as_info = Outgoing {
        tenant: world.tenant,
        account: Some(alice),
        from: "info@firma.de",
        recipients: &["customer@elsewhere.example".to_owned()],
        failed: &[],
        raw: mail("info@firma.de", &format!("{KEPT} from info")),
        lifetime: SignedDuration::from_hours(24),
    };
    let from_info = world.stores.mail().enqueue(as_info).await.unwrap();
    let bobs = world.stores.groupware().default_calendar(bob).await.unwrap().id;
    let hers = event("guest-event", &format!("{KEPT} written by a guest"));
    world.stores.groupware().put_event(Viewer::of(alice, bob), bobs, "guest.ics", &hers, Expect::New).await.unwrap();
    // Task lists shared both ways, and a webhook that hears of everything.
    let bobs_tasks = world.tasks(bob, alice).await;
    world.tasks(alice, bob).await;
    let settings = WebhookSettings {
        name: "Payroll".into(),
        url: "https://hooks.example.org/in".into(),
        events: vec!["*".into()],
    };
    let owner = WebhookOwner::Tenant(world.tenant);
    let (webhook, _) = identity.add_webhook(owner, settings, true, WHO).await.unwrap();
    let hear = async || {
        tell_webhooks(&identity, &runtime, &pool).await;
        let page = kernoid_accounts::page::Page::new(Some(500), None).unwrap();
        identity.webhook_deliveries(owner, webhook, None, &page).await.unwrap().items
    };
    let team = identity.add_group(world.tenant, "Team", WHO).await.unwrap();
    for account in [alice, bob] {
        identity.add_group_member(world.tenant, team, account, WHO).await.unwrap();
        identity.set_file_access(drive, None, Principal::Account(account), "rw", WHO).await.unwrap();
    }
    identity.set_file_access(alice, None, Principal::Account(bob), "r", WHO).await.unwrap();
    identity.set_mail_access(shared, Principal::Account(alice), None, "lr", true, WHO).await.unwrap();
    // Bob copied a file out of Alice's store: the two share its bytes. And a file of hers came from an upload.
    // What a device of Bob's was told of Alice's store.
    sqlx::query!(
        "UPDATE push_subscriptions SET sent = jsonb_build_object($2::text, 'x', $1::text, 'y') WHERE account_id = $1::uuid",
        bob,
        alice.to_string(),
    )
    .execute(&pool)
    .await
    .unwrap();
    let own = files.nodes(alice).await.unwrap().into_iter().find(|node| node.name.contains(GONE)).unwrap();
    let shared_bytes = files.store_bytes(alice, Bytes::from(format!("{KEPT} copied out of a store"))).await.unwrap();
    let update = NodeUpdate { content: Some(shared_bytes), ..NodeUpdate::default() };
    files.update(&FileAccess::own(alice), own.id, update, &SetOptions::default()).await.unwrap();
    let copy = files
        .copy(Copying {
            from: &FileAccess::own(alice),
            node: own.id,
            to: &FileAccess::own(bob),
            parent: None,
            name: "copy.txt".into(),
            options: SetOptions::default(),
            alone: false,
        })
        .await
        .unwrap()
        .node;
    // An upload of Alice's that became a file on the drive: its bytes lie under her uploads.
    let content = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(format!("{KEPT} uploaded")))]);
    let (upload, _) = world.stores.mail().put_upload(alice, alice, "text/plain", content, 1000).await.unwrap();
    let kernoid_mail::Upload { prefix, stored, .. } =
        world.stores.mail().upload_info(alice, alice, upload).await.unwrap();
    let taken = files
        .create(
            &FileAccess::own(drive),
            NewNode::file(None, "taken.txt", Content { tenant: world.tenant, prefix, stored }, None),
            &SetOptions::default(),
        )
        .await
        .unwrap()
        .node
        .id;
    // What she uploaded to the drive and nothing took, and an upload to it under way.
    let content = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(format!("{GONE} for the drive")))]);
    let kind = format!("text/{GONE}");
    world.stores.mail().put_upload(drive, alice, &kind, content, 1000).await.unwrap();
    let session = world.stores.mail().open_upload_session(drive, alice, &kind, 100, 1000).await.unwrap().id;
    let part = Bytes::from(format!("{GONE:<100}"));
    world.stores.mail().put_upload_session_part(drive, alice, session, 0, part).await.unwrap();
    let client = ClientMeta { address: Some([192, 0, 2, 77].into()), user_agent: Some(format!("Browser of {GONE}")) };
    let login = format!("{GONE}@firma.de");
    identity.create_session(world.instance, &login, "correct horse battery staple", None, &client).await.unwrap();
    identity.create_session(world.instance, &login, "wrong", None, &client).await.unwrap_err();

    // The search finds what is there: else it would prove nothing below.
    let before = tables(&pool).await;
    let found = containing(&before, GONE);
    for table in [
        "emails",
        "mailboxes",
        "sieve_scripts",
        "file_nodes",
        "push_subscriptions",
        "addresses",
        "sessions",
        "jmap_uploads",
        "upload_sessions",
    ] {
        assert!(found.iter().any(|name| name == table), "{table} not in {found:?}");
    }
    let objects_before = objects(&world.stores, &pool).await;
    assert!(containing(&objects_before, GONE).len() >= 6, "{:?}", containing(&objects_before, GONE));
    let kept_before = containing(&objects_before, KEPT);
    let others_before: BTreeMap<&str, usize> =
        before.iter().map(|(name, rows)| (name.as_str(), rows.matches(&bob.to_string()).count())).collect();

    let request = world.ask(alice, Kind::Erase).await;
    assert_eq!(world.run(request).await, State::Done);
    world.collect(&pool).await;
    // The services outside hear that she was erased, by her id.
    let told = hear().await;
    let erased = told.iter().find(|delivery| delivery.event == "account.erased").unwrap();
    assert!(erased.body.contains(&alice.to_string()), "{}", erased.body);

    // No table and no object has a trace of her words, names, addresses.
    let after = tables(&pool).await;
    for (table, rows) in &after {
        if let Some(at) = rows.find(GONE) {
            panic!("{table}: …{}…", &rows[at.saturating_sub(200)..(at + 60).min(rows.len())]);
        }
        // Failed logins are counted by client address, whoever it was, for a quarter of an hour.
        assert!(table == "login_failures" || !rows.contains("192.0.2.77"), "{table} has an address she came from");
    }
    let objects_after = objects(&world.stores, &pool).await;
    assert_eq!(containing(&objects_after, GONE), Vec::<String>::new());
    // Her id alone – random, and nobody's name any more – is left: where it says that something happened (`accounts`,
    // `events`, `privacy_requests`, `sessions`), in jobs that will find nothing, on the mail sent for the shared
    // mailbox, in the names of the objects that files of others share with hers, in what a webhook tells, and in what
    // Bob was told of the task she wrote into his list.
    assert_eq!(
        containing(&after, &alice.to_string()),
        [
            "accounts",
            "blob_objects",
            "events",
            "file_contents",
            "outbound_messages",
            "privacy_requests",
            "queue_jobs",
            "sessions",
            "task_notifications",
            "webhook_deliveries"
        ],
        "tables that still name the account"
    );

    // Everything of the others is there, object for object and row for row.
    for path in &kept_before {
        assert!(objects_after.contains_key(path) || path.contains(&format!("files/{alice}/")), "{path} is gone");
    }
    for (table, rows) in &after {
        let (then, now) = (others_before[table.as_str()], rows.matches(&bob.to_string()).count());
        // Grants of Alice's store and task list to Bob go with them, and what he kept and was told about that list; what
        // he keeps in his own stays.
        let expected = match table.as_str() {
            "file_access" => then - 1,
            "collection_access" | "tasklist_personal" | "task_personal" | "task_notifications"
            | "groupware_changes" => 0,
            _ => then,
        };
        assert!(now >= expected, "{table}: {then} → {now}");
    }
    assert_eq!(world.read_file(bob, copy.id).await, format!("{KEPT} copied out of a store"));
    assert_eq!(world.read_file(drive, on_drive).await, format!("Minutes {KEPT} on the drive"));
    assert_eq!(world.read_file(drive, taken).await, format!("{KEPT} uploaded"));
    assert_eq!(world.stores.mail().email_ids(shared).await.unwrap().len(), 1);
    assert_eq!(world.stores.mail().email_ids(bob).await.unwrap().len(), 3);
    assert_eq!(world.stores.groupware().events(Viewer::owner(bob), bobs).await.unwrap().len(), 2);
    let tasks = world.stores.groupware().events(Viewer::owner(bob), bobs_tasks).await.unwrap();
    assert_eq!(tasks.len(), 2, "his own, and the one she wrote into his list");
    assert_eq!(world.stores.groupware().task_notifications(Viewer::owner(bob)).await.unwrap().len(), 1);
    let queued = sqlx::query_scalar!("SELECT id FROM outbound_messages ORDER BY id").fetch_all(&pool).await.unwrap();
    assert_eq!(queued.len(), 2, "Bob's mail and the one of the shared mailbox");
    assert!(queued.contains(&from_info));
    assert_eq!(identity.group(world.tenant, team).await.unwrap().members, [bob]);

    // Nothing comes to the erased account any more.
    let delivery = Delivery { from: "friend@elsewhere.example", to: "someone@firma.de", junk: false };
    world.stores.mail().deliver(alice, mail("friend@elsewhere.example", "late"), delivery).await.unwrap_err();
    let late = NewNode::directory(None, "Late");
    world.stores.files().create(&FileAccess::own(alice), late, &SetOptions::default()).await.unwrap_err();
    // Doing it again changes nothing.
    assert_eq!(world.privacy.apply_erased_list(Timestamp::now()).await.unwrap(), 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_keeps_one_store_and_ends_with_it(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    world.fill(world.alice, GONE).await;
    let hold = Hold { covers: Covers::Kind("mail".into()), reason: "a dispute".into(), end: None };
    let held = world.privacy.set_hold(world.instance, world.tenant, &hold, WHO).await.unwrap();
    let request = world.ask(world.alice, Kind::Erase).await;
    for _ in 0..6 {
        world.privacy.run_due(Timestamp::now()).await.unwrap();
    }
    assert_eq!(world.privacy.request_view(request).await.unwrap().state, State::Restricted);
    world.collect(&pool).await;
    // The mailbox is all there; the other stores are gone.
    assert_eq!(world.stores.mail().email_ids(world.alice).await.unwrap().len(), 3);
    let kept = containing(&objects(&world.stores, &pool).await, GONE);
    assert!(kept.iter().all(|key| ["mail/", "outbound/", "upload/"].iter().any(|p| key.starts_with(p))), "{kept:?}");
    assert!(kept.iter().filter(|key| key.starts_with("mail/")).count() == 3, "{kept:?}");
    let rows = tables(&pool).await;
    for table in ["calendar_events", "contacts", "file_nodes", "file_contents", "addresses", "notify_notices"] {
        assert!(!rows[table].contains(&world.alice.to_string()) && !rows[table].contains(GONE), "{table}");
    }

    world.privacy.lift_hold(world.instance, world.tenant, held, WHO).await.unwrap();
    assert_eq!(world.run(request).await, State::Done);
    world.collect(&pool).await;
    assert_eq!(containing(&objects(&world.stores, &pool).await, GONE), Vec::<String>::new());
    let left = containing(&tables(&pool).await, GONE);
    assert_eq!(left, Vec::<String>::new());
}

/// The database comes back from a backup taken before the erasure: every store is erased again, not identity alone.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_restore_is_erased_again_in_every_store(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    world.fill(world.alice, GONE).await;
    world.fill(world.bob, KEPT).await;
    let subject = world.alice.to_string();
    let keys = sqlx::query!(
        "SELECT instance_id, subject, number, owner, tenant_key, sealed FROM privacy_subject_keys WHERE subject = $1",
        subject
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    // Erased, as far as the list in object storage says – while every store still has everything, as after a restore.
    let list_only = Privacy::new(world.stores.events.clone(), world.stores.main_keys.clone())
        .with_blobs(world.stores.blobs.clone());
    let now = Timestamp::now();
    list_only.request(world.instance, world.tenant, &subject, Kind::Erase, WHO, now).await.unwrap();
    for _ in 0..6 {
        list_only.run_due(now).await.unwrap();
    }
    assert_eq!(list_only.records(world.instance, world.tenant).await.unwrap().len(), 1);
    sqlx::query!("DELETE FROM privacy_erased").execute(&pool).await.unwrap();
    for key in keys {
        sqlx::query!(
            "INSERT INTO privacy_subject_keys (instance_id, subject, number, owner, tenant_key, sealed)
             VALUES ($1, $2, $3, $4, $5, $6)",
            key.instance_id,
            key.subject,
            key.number,
            key.owner,
            key.tenant_key,
            key.sealed,
        )
        .execute(&pool)
        .await
        .unwrap();
    }
    assert_eq!(world.stores.mail().email_ids(world.alice).await.unwrap().len(), 3);

    assert_eq!(world.privacy.apply_erased_list(Timestamp::now()).await.unwrap(), 1);
    world.collect(&pool).await;
    assert_eq!(containing(&tables(&pool).await, GONE), Vec::<String>::new());
    assert_eq!(containing(&objects(&world.stores, &pool).await, GONE), Vec::<String>::new());
    assert_eq!(world.stores.mail().email_ids(world.bob).await.unwrap().len(), 3);
    assert_eq!(world.privacy.apply_erased_list(Timestamp::now()).await.unwrap(), 0);
}

/// Whom the stores refuse to erase: an account of another tenant, a drive, a shared mailbox – even asked directly,
/// past the request that would have been refused before.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn no_store_erases_what_is_not_the_persons(pool: PgPool) {
    use kernoid_privacy::holder::{Holder, Scope, Subject};
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    world.fill(world.bob, KEPT).await;
    world.file(world.bob, world.drive, "plan.txt", &format!("{KEPT} plan")).await;
    world.deliver(world.shared, &format!("{KEPT} to info")).await;
    let other = world.stores.identity().add_tenant(world.instance, "Other", WHO).await.unwrap();
    let holders: Vec<Arc<dyn Holder>> = vec![
        Arc::new(kernoid_accounts::erasable::AccountHolder::new(world.stores.identity())),
        Arc::new(kernoid_groupware::holder::GroupwareHolder::new(world.stores.groupware())),
        Arc::new(kernoid_mail::holder::MailHolder::new(world.stores.mail())),
        Arc::new(kernoid_files::holder::FilesHolder::new(world.stores.files())),
        Arc::new(kernoid_relay::holder::RelayHolder::new(world.stores.relay().unwrap())),
        Arc::new(kernoid_platform::notify::holder::NotifyHolder::new(world.stores.notify().await.unwrap())),
    ];
    // The key of the hashes of erased subjects is made with the first question for one.
    world.privacy.keys().secret(world.instance).await.unwrap();
    let before = tables(&pool).await;
    let whom = [(other, world.bob), (world.tenant, world.drive), (world.tenant, world.shared)];
    for (tenant, account) in whom {
        let subject = Subject { owner: tenant.to_string(), id: account.to_string() };
        for holder in &holders {
            // The notices of a drive or shared mailbox: there are none.
            if holder.name() == "notifications" && tenant == world.tenant {
                continue;
            }
            let done = holder.erase(&subject, &Scope::default()).await;
            assert!(done.is_err(), "{} erased {account} of {tenant}: {done:?}", holder.name());
        }
        let now = Timestamp::now();
        let refused = world.privacy.request(world.instance, tenant, &subject.id, Kind::Erase, WHO, now).await;
        assert!(refused.is_err(), "{refused:?}");
    }
    let after = tables(&pool).await;
    let changed: Vec<&String> = after.iter().filter(|(name, rows)| before[*name] != **rows).map(|(n, _)| n).collect();
    assert_eq!(changed, Vec::<&String>::new());
}

/// The export: a mailbox, calendars, contacts, files, notices – in formats other programs read –, and nothing of others.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_export_has_every_store_in_open_formats(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    world.fill(world.alice, GONE).await;
    world.fill(world.bob, KEPT).await;
    world.tasks(world.bob, world.alice).await;
    let request = world.ask(world.alice, Kind::Export).await;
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
    assert_eq!(find("mailboxes/Inbox.mbox").matches("\nSubject: ").count(), 3);
    assert!(find("calendars/Calendar.ics").contains(&format!("SUMMARY:Dinner with {GONE}")));
    assert!(find("contacts/Contacts.vcf").contains(&format!("FN:{GONE} Friend")));
    assert!(find(".sieve").contains("keep;"));
    assert_eq!(find(&format!("store/{GONE}.txt")), &format!("Second diary of {GONE}"));
    assert!(texts.values().any(|text| *text == format!("Diary of {GONE}")), "the version before: {paths:?}");
    assert!(find("notifications.jsonl").contains(&format!("New for {GONE}")));
    // What she keeps for herself about Bob's tasks, not the tasks.
    assert!(find("shared_task_lists.json").contains("Under another name"));
    assert!(texts.iter().any(|(path, text)| path.contains("shared_tasks/") && text.contains("CATEGORIES:own")));
    assert!(!texts.values().any(|text| text.contains("SUMMARY:owners")));
    assert!(!texts.values().any(|text| text.contains(KEPT)), "something of somebody else's");
}
