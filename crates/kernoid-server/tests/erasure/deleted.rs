// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deleting accounts and tenants for good (KPR 0024, 4) through every store, as the server and its worker do it.

use std::time::Duration;

use kernoid_accounts::{IdentityError, limits::LimitScope, role::Permission};
use kernoid_passport::provisioning::{
    Provisioning, default_mapping,
    settings::{Removal, TargetLogin, TargetSettings},
};
use kernoid_server::removal;

use super::*;

/// The deleted tenant's own names: in the audit log for good, nowhere else.
const FIRM: &str = "zyxfirm";

/// Two connected services (KPR 0023, 9): one that may have accounts of the tenant, and a draft.
async fn connect_services(world: &World, pool: &PgPool, marker: &str) {
    for host in ["scim.example.org".to_owned(), format!("{marker}.example.org")] {
        let tried = !host.contains(marker);
        let settings = TargetSettings {
            name: format!("{marker} service"),
            base_url: format!("https://{host}/v2"),
            login: TargetLogin::Bearer,
            everyone: true,
            removal: Removal::Deactivate,
            adopt: false,
            mapping: default_mapping(),
            removal_limit: 10,
        };
        let target = world.stores.oidc().add_scim_target(world.tenant, &settings, "secret", WHO).await.unwrap();
        let named = Principal::Account(world.alice);
        world.stores.oidc().assign_scim_target(world.tenant, target, named, false, WHO).await.unwrap();
        if tried {
            sqlx::query!("UPDATE scim_targets SET state = 'on' WHERE id = $1", target).execute(pool).await.unwrap();
            sqlx::query!(
                "INSERT INTO scim_target_objects (target_id, kind, object_id, remote_id, present, tried_at)
                 VALUES ($1, 'user', $2, 'r1', true, now())",
                target,
                world.alice,
            )
            .execute(pool)
            .await
            .unwrap();
        }
    }
}

/// Waiting jobs of the worker's look at the privacy requests.
async fn waiting(pool: &PgPool) -> i64 {
    let kind = "kernoid.privacy.requests";
    sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM queue_jobs WHERE kind = $1"#, kind)
        .fetch_one(pool)
        .await
        .unwrap()
}

const REMOVED_SPACE: &str = "5f0c1a52-7d3e-4c66-9a41-2b8f6e0d9c17";

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_deleted_account_is_erased_and_its_names_are_free(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    let (identity, privacy) = (world.stores.identity(), &world.privacy);
    world.fill(world.alice, GONE).await;
    world.fill(world.bob, KEPT).await;
    let remove = async |account| removal::remove_account(&identity, privacy, account, WHO).await;

    // Only what is deactivated; a drive has its own way; the last administrator stays.
    let refused = |result: Result<(), IdentityError>| assert!(matches!(result, Err(IdentityError::Refused(_))));
    refused(remove(world.alice).await);
    refused(remove(world.drive).await);
    identity.set_account_active(world.alice, false, WHO).await.unwrap();
    // A restriction alone is somebody else's and ends: it is no deactivation. A hold refuses.
    let subject = world.alice.to_string();
    let hold = Hold { covers: Covers::Subject(subject.clone()), reason: "a dispute".into(), end: None };
    let held = privacy.set_hold(world.instance, world.tenant, &hold, WHO).await.unwrap();
    refused(remove(world.alice).await);
    assert!(!identity.account(world.alice).await.unwrap().removed);
    assert_eq!(waiting(&pool).await, 0);
    privacy.lift_hold(world.instance, world.tenant, held, WHO).await.unwrap();

    remove(world.alice).await.unwrap();
    assert!(matches!(remove(world.alice).await, Err(IdentityError::NotFound(_))), "once only");
    assert_eq!(waiting(&pool).await, 1, "the worker need not wait for its schedule");
    // The address is somebody else's before anything of the first was erased, and stays theirs.
    let address = Address::parse(&format!("{GONE}@firma.de")).unwrap();
    let next = identity.add_account(world.tenant, &address, "Next", WHO).await.unwrap();
    assert_ne!(next, world.alice);
    identity.set_password(next, "correct horse battery staple", WHO).await.unwrap();
    identity.grant_service(next, Service::Files, WHO).await.unwrap();
    world.deliver(next, &format!("{KEPT} for the next")).await;
    let sent = Outgoing {
        tenant: world.tenant,
        account: Some(next),
        from: address.as_str(),
        recipients: &["customer@elsewhere.example".to_owned()],
        failed: &[],
        raw: mail("next@firma.de", &format!("{KEPT} from the next")),
        lifetime: SignedDuration::from_hours(24),
    };
    let sent = world.stores.mail().enqueue(sent).await.unwrap();

    removal::run(&world.stores, privacy).await.unwrap();
    for _ in 0..4 {
        removal::run(&world.stores, privacy).await.unwrap();
    }
    world.collect(&pool).await;
    let requests = privacy.requests(world.instance, world.tenant).await.unwrap();
    assert_eq!(requests.iter().map(|request| request.state).collect::<Vec<_>>(), [State::Done]);
    assert_eq!(containing(&objects(&world.stores, &pool).await, &subject), Vec::<String>::new());
    let left = containing(&tables(&pool).await, GONE);
    // The next one's address, in what is the next one's.
    let theirs = ["accounts", "addresses", "account_usernames", "outbound_messages"];
    assert!(left.iter().all(|table| theirs.contains(&table.as_str())), "{left:?}");
    assert_eq!(world.stores.mail().email_ids(next).await.unwrap().len(), 1);
    assert_eq!(world.stores.mail().email_ids(world.bob).await.unwrap().len(), 3);
    world.stores.mail().outbound_message(world.tenant, sent).await.unwrap();
    let client = ClientMeta::default();
    identity
        .create_session(world.instance, address.as_str(), "correct horse battery staple", None, &client)
        .await
        .unwrap();
}

/// A service account and a shared mailbox go the same way.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_shared_mailbox_and_a_service_account_are_deleted_too(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    let identity = world.stores.identity();
    world.deliver(world.shared, &format!("{GONE} to info")).await;
    let service = identity.add_service(world.tenant, "Backup", WHO).await.unwrap();
    for account in [world.shared, service] {
        identity.set_account_active(account, false, WHO).await.unwrap();
        removal::remove_account(&identity, &world.privacy, account, WHO).await.unwrap();
    }
    for _ in 0..5 {
        removal::run(&world.stores, &world.privacy).await.unwrap();
    }
    world.collect(&pool).await;
    let requests = world.privacy.requests(world.instance, world.tenant).await.unwrap();
    assert!(requests.len() == 2 && requests.iter().all(|request| request.state == State::Done), "{requests:?}");
    assert_eq!(containing(&objects(&world.stores, &pool).await, GONE), Vec::<String>::new());
    assert_eq!(identity.service_accounts(world.tenant).await.unwrap().len(), 0);
    let info = Address::parse("info@firma.de").unwrap();
    identity.add_shared_mailbox(world.tenant, &info, "Info", WHO).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_deleted_tenant_leaves_nothing_and_its_neighbour_is_whole(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let neighbour = world(&runtime).await;
    let instance = neighbour.instance;
    let gone = company(neighbour.stores.clone(), instance, FIRM, &format!("{FIRM}.de")).await;
    let identity = gone.stores.identity();
    for world in [&neighbour, &gone] {
        let marker = if world.tenant == gone.tenant { GONE } else { KEPT };
        world.fill(world.alice, marker).await;
        world.fill(world.bob, marker).await;
        world.tasks(world.alice, world.bob).await;
        world.file(world.bob, world.drive, "minutes.txt", &format!("Minutes {marker}")).await;
        world.deliver(world.shared, &format!("{marker} to info")).await;
        let team = identity.add_group(world.tenant, &format!("{marker} team"), WHO).await.unwrap();
        identity.add_group_member(world.tenant, team, world.alice, WHO).await.unwrap();
        let role = Role::parse("helpers").unwrap();
        identity.define_role(world.tenant, &role, &[Permission::DirectoryRead].into(), WHO).await.unwrap();
        identity.grant_role(world.tenant, Principal::Group(team), &role, WHO).await.unwrap();
        let settings = WebhookSettings {
            name: format!("{marker} hook"),
            url: format!("https://{marker}.example.org/in"),
            events: vec!["*".into()],
        };
        identity.add_webhook(WebhookOwner::Tenant(world.tenant), settings, true, WHO).await.unwrap();
        connect_services(world, &pool, marker).await;
        let project = identity.add_project(world.tenant, &format!("{marker} project"), WHO).await.unwrap();
        let defaults = world.stores.limits().defaults;
        let meter = kernoid_accounts::limits::MAIL_SENT;
        identity
            .set_limit(world.tenant, (meter, LimitScope::Tenant), Some(Some(7)), defaults, true, WHO)
            .await
            .unwrap();
        assert!(!project.is_nil());
        sqlx::query!(
            "INSERT INTO saml_keys (id, instance_id, tenant_id, state, private_sealed, certificate)
             VALUES (gen_random_uuid(), $1, $2, 'active', '\\x00', '\\x00')",
            instance,
            world.tenant,
        )
        .execute(&pool)
        .await
        .unwrap();
        // Its identity is a random UUID, and names nobody.
        let space = if world.tenant == gone.tenant { REMOVED_SPACE.to_owned() } else { format!("space of {marker}") };
        sqlx::query!(
            "INSERT INTO relay_spaces (space, domain, tenant_id, account_id) VALUES ($1, 'kernoid', $2, $3)",
            space,
            world.tenant,
            world.alice,
        )
        .execute(&pool)
        .await
        .unwrap();
    }
    let settings = WebhookSettings {
        name: "Operator".into(),
        url: "https://operator.example.org/in".into(),
        events: vec!["*".into()],
    };
    let operator = WebhookOwner::Instance(instance);
    let (hook, _) = identity.add_webhook(operator, settings, true, WHO).await.unwrap();
    let before = tables(&pool).await;
    let kept_before = containing(&objects(&gone.stores, &pool).await, KEPT);
    assert!(containing(&before, FIRM).len() >= 4, "{:?}", containing(&before, FIRM));

    let remove = async |with_content| {
        removal::remove_tenant(&identity, &gone.privacy, None, gone.tenant, with_content, WHO).await
    };
    let refused = |result: Result<(), IdentityError>| assert!(matches!(result, Err(IdentityError::Refused(_))));
    refused(remove(true).await);
    identity.set_tenant_active(instance, gone.tenant, false, WHO).await.unwrap();
    refused(remove(false).await);
    let hold = Hold { covers: Covers::Kind("mail".into()), reason: "a dispute".into(), end: None };
    let held = gone.privacy.set_hold(instance, gone.tenant, &hold, WHO).await.unwrap();
    refused(remove(true).await);
    gone.privacy.lift_hold(instance, gone.tenant, held, WHO).await.unwrap();
    remove(true).await.unwrap();
    assert!(matches!(remove(true).await, Err(IdentityError::NotFound(_))));
    // What it signed with as an identity provider goes at once; the neighbour's stays.
    let keys = sqlx::query_scalar!(r#"SELECT tenant_id AS "tenant!" FROM saml_keys WHERE tenant_id IS NOT NULL"#);
    assert_eq!(keys.fetch_all(&pool).await.unwrap(), [neighbour.tenant]);
    assert!(matches!(identity.tenant_instance(gone.tenant).await, Err(IdentityError::NotFound(_))));

    // The same again at once, under the same names, while the first is still there to be erased.
    let again = company(gone.stores.clone(), instance, FIRM, &format!("{FIRM}.de")).await;
    assert_ne!(again.tenant, gone.tenant);
    again.fill(again.bob, KEPT).await;

    // The worker is stopped midway, again and again, wherever it happens to be.
    let mut stopped = 0;
    for patience in [3, 10, 25, 50, 100, 200, 400] {
        let run = removal::run(&gone.stores, &gone.privacy);
        stopped += u32::from(tokio::time::timeout(Duration::from_millis(patience), run).await.is_err());
    }
    assert!(stopped > 0);
    let cleared = async || {
        sqlx::query_scalar!(r#"SELECT cleared_at IS NOT NULL AS "cleared!" FROM tenants WHERE id = $1"#, gone.tenant)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    for _ in 0..10 {
        removal::run(&gone.stores, &gone.privacy).await.unwrap();
    }
    assert!(cleared().await, "{:?}", gone.privacy.requests(instance, gone.tenant).await.unwrap());
    gone.collect(&pool).await;

    // A service that has accounts of the tenant's is known until they are deleted there, a week at most; of the draft
    // nothing is left at once.
    let left = tables(&pool).await;
    let services = |text: &str| containing(&left, text).into_iter().filter(|table| table.starts_with("scim_")).count();
    assert_eq!((services(&gone.tenant.to_string()), services(GONE)), (1, 0));
    sqlx::query!("UPDATE tenants SET removed_at = now() - interval '8 days' WHERE id = $1", gone.tenant)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(Provisioning::new(gone.stores.oidc()).clean_up().await.unwrap(), 1);

    let after = tables(&pool).await;
    // The names of the new tenant are those of the old: what is left of the old goes by its id and its words.
    assert_eq!(containing(&after, GONE).iter().filter(|table| *table != "events").count(), {
        let named = containing(&tables(&pool).await, &format!("{GONE}@{FIRM}.de"));
        named.iter().filter(|table| *table != "events").count()
    });
    assert_eq!(containing(&objects(&gone.stores, &pool).await, GONE), Vec::<String>::new());
    // Only that there was such a space, for its devices (KPR 0012, 14).
    assert_eq!(containing(&after, REMOVED_SPACE), ["relay_removed_spaces"]);
    assert_eq!(
        containing(&after, &gone.tenant.to_string()),
        ["accounts", "events", "privacy_holds", "privacy_records", "privacy_requests", "tenants"],
        "tables that still name the tenant"
    );
    for account in [gone.alice, gone.bob, gone.drive, gone.shared] {
        let left = containing(&after, &account.to_string());
        let known = ["accounts", "events", "privacy_requests", "queue_jobs", "sessions", "webhook_deliveries"];
        assert!(left.iter().all(|table| known.contains(&table.as_str())), "{account}: {left:?}");
    }

    // The neighbour has every row and every object.
    for own in [neighbour.tenant, neighbour.alice, neighbour.bob, neighbour.drive, neighbour.shared] {
        for (table, rows) in &before {
            let (then, now) = (rows.matches(&own.to_string()).count(), after[table].matches(&own.to_string()).count());
            assert!(now >= then, "{table}: {then} → {now}");
        }
    }
    let objects_after = objects(&gone.stores, &pool).await;
    assert!(kept_before.iter().all(|path| objects_after.contains_key(path)));
    assert_eq!(gone.stores.mail().email_ids(neighbour.bob).await.unwrap().len(), 3);
    assert_eq!(gone.stores.mail().email_ids(again.bob).await.unwrap().len(), 3);
    let login = format!("bob@{FIRM}.de");
    let client = ClientMeta::default();
    identity.create_session(instance, &login, "correct horse battery staple", None, &client).await.unwrap();

    // The operator's program hears of it, by the id.
    tell_webhooks(&identity, &runtime, &pool).await;
    let page = kernoid_accounts::page::Page::new(Some(500), None).unwrap();
    let told = identity.webhook_deliveries(operator, hook, None, &page).await.unwrap().items;
    let removed = told.iter().find(|delivery| delivery.event == "tenant.removed").unwrap();
    assert!(removed.body.contains(&gone.tenant.to_string()) && !removed.body.contains(FIRM), "{}", removed.body);
}

/// What the instance registers people with cannot go, nor a tenant twice; an empty one needs no word about its content.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_empty_tenant_is_deleted_without_more(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    let identity = world.stores.identity();
    let empty = identity.add_tenant(world.instance, "Empty", WHO).await.unwrap();
    identity.set_registration_tenant(world.instance, Some(empty), WHO).await.unwrap();
    identity.set_tenant_active(world.instance, empty, false, WHO).await.unwrap();
    let open = async |open_for| removal::remove_tenant(&identity, &world.privacy, open_for, empty, false, WHO).await;
    let remove = async || open(None).await;
    assert!(matches!(remove().await, Err(IdentityError::Refused(_))));
    identity.set_registration_tenant(world.instance, None, WHO).await.unwrap();
    // The relay keeps the spaces anyone founds for it: not before the configuration names another.
    let refused = open(Some(empty)).await.unwrap_err().to_string();
    assert!(refused.contains("relay.open_for_tenant"), "{refused}");
    let mut config = (*world.stores.config).clone();
    config.relay.open_for_tenant = Some(empty.to_string());
    let stores = Stores { config: Arc::new(config), ..world.stores.clone() };
    assert_eq!(stores.serving_relay().await.unwrap().open_for(), Some(empty));
    remove().await.unwrap();
    // Named all the same, by a configuration of later: the relay runs, open for no one.
    assert_eq!(stores.serving_relay().await.unwrap().open_for(), None);
    removal::run(&world.stores, &world.privacy).await.unwrap();
    let cleared = sqlx::query_scalar!(r#"SELECT cleared_at IS NOT NULL AS "c!" FROM tenants WHERE id = $1"#, empty);
    assert!(cleared.fetch_one(&pool).await.unwrap());
    assert_eq!(identity.tenants(world.instance).await.unwrap().len(), 1);
}

/// A backup from before the tenant was deleted is restored: the list in object storage knows, and it goes again.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_deleted_tenant_a_restore_brings_back_is_deleted_again(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let neighbour = world(&runtime).await;
    let instance = neighbour.instance;
    let back = company(neighbour.stores.clone(), instance, FIRM, &format!("{FIRM}.de")).await;
    let (identity, privacy) = (back.stores.identity(), &back.privacy);
    neighbour.fill(neighbour.bob, KEPT).await;
    back.fill(back.alice, GONE).await;
    // As the deletion leaves it in object storage …
    let mut tx = runtime.begin().await.unwrap();
    privacy.note_deleted_tenant(&mut tx, instance, back.tenant).await.unwrap();
    tx.commit().await.unwrap();
    privacy.store_erased_list(instance).await.unwrap();
    // … and the backup, which knows nothing of it: people even register with the tenant.
    sqlx::query!("DELETE FROM privacy_erased").execute(&pool).await.unwrap();
    sqlx::query!("DELETE FROM privacy_secrets").execute(&pool).await.unwrap();
    identity.set_registration_tenant(instance, Some(back.tenant), WHO).await.unwrap();

    // A hold that came back is respected, and the tenant stays as it is – also if the worker runs before anyone looked
    // at the list.
    let hold = Hold { covers: Covers::Kind("mail".into()), reason: "a dispute".into(), end: None };
    let held = privacy.set_hold(instance, back.tenant, &hold, WHO).await.unwrap();
    removal::run(&back.stores, privacy).await.unwrap();
    assert!(!identity.tenant_removed(back.tenant).await.unwrap());
    assert_eq!(identity.instance_registration_tenant(instance).await.unwrap(), Some(back.tenant));
    assert_eq!(removal::after_restore(&back.stores, privacy).await.unwrap(), 0);
    privacy.lift_hold(instance, back.tenant, held, WHO).await.unwrap();
    for _ in 0..8 {
        removal::run(&back.stores, privacy).await.unwrap();
    }
    assert!(identity.tenant_removed(back.tenant).await.unwrap());
    let cleared =
        sqlx::query_scalar!(r#"SELECT cleared_at IS NOT NULL AS "c!" FROM tenants WHERE id = $1"#, back.tenant);
    assert!(cleared.fetch_one(&pool).await.unwrap());
    back.collect(&pool).await;
    assert_eq!(containing(&objects(&back.stores, &pool).await, GONE), Vec::<String>::new());
    assert!(!identity.tenant_removed(neighbour.tenant).await.unwrap());
    assert_eq!(neighbour.stores.mail().email_ids(neighbour.bob).await.unwrap().len(), 3);
}

/// A deletion is on the list in object storage before the tenant is cleared.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_deleted_tenant_is_on_the_list(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    let identity = world.stores.identity();
    let empty = identity.add_tenant(world.instance, "Empty", WHO).await.unwrap();
    identity.set_tenant_active(world.instance, empty, false, WHO).await.unwrap();
    removal::remove_tenant(&identity, &world.privacy, None, empty, false, WHO).await.unwrap();
    removal::run(&world.stores, &world.privacy).await.unwrap();
    sqlx::query!("DELETE FROM privacy_erased").execute(&pool).await.unwrap();
    sqlx::query!("DELETE FROM privacy_secrets").execute(&pool).await.unwrap();
    world.privacy.adopt_erased_list(world.instance).await.unwrap();
    let known = world.privacy.deleted_tenants(world.instance, &[world.tenant, empty]).await.unwrap();
    assert_eq!(known, [empty]);
}

/// A hold on one object – as programs set them – keeps the kind it is of, whichever store knows it, from an erasure and
/// from what trashes are emptied of.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_on_an_object_keeps_it(pool: PgPool) {
    let runtime = as_runtime(&pool).await;
    let world = world(&runtime).await;
    let (identity, privacy, alice) = (world.stores.identity(), &world.privacy, world.alice);
    world.fill(alice, GONE).await;
    let calendar = world.stores.groupware().default_calendar(alice).await.unwrap().id;
    let mail = world.stores.mail().email_ids(alice).await.unwrap()[0];
    let hold = async |id: Uuid| {
        let hold = Hold { covers: Covers::Object(id.to_string()), reason: "a dispute".into(), end: None };
        privacy.set_hold(world.instance, world.tenant, &hold, WHO).await.unwrap()
    };
    let holds = [hold(mail).await, hold(calendar).await];
    // Of nobody's here: it holds nothing back.
    hold(Uuid::now_v7()).await;

    // Files of Bob's in the trash, one of them held in a folder of its own.
    let files = world.stores.files();
    let access = FileAccess::own(world.bob);
    let folder =
        files.create(&access, NewNode::directory(None, "folder"), &SetOptions::default()).await.unwrap().node.id;
    let (held, other) = (
        world.file(world.bob, world.bob, "held.txt", KEPT).await,
        world.file(world.bob, world.bob, "other.txt", KEPT).await,
    );
    let trash = sqlx::query_scalar!("SELECT id FROM file_nodes WHERE account_id = $1 AND role = 'trash'", world.bob)
        .fetch_one(&pool)
        .await
        .unwrap();
    for (node, parent) in [(held, folder), (folder, trash), (other, trash)] {
        sqlx::query!("UPDATE file_nodes SET parent_id = $2 WHERE id = $1", node, parent).execute(&pool).await.unwrap();
    }
    sqlx::query!("UPDATE file_nodes SET changed = now() - interval '40 days' WHERE account_id = $1", world.bob)
        .execute(&pool)
        .await
        .unwrap();
    identity.set_files_retention(world.tenant, Some(30), WHO).await.unwrap();
    let on_file = hold(held).await;
    assert_eq!(files.apply_trash_retention(100).await.unwrap(), 1);
    assert_eq!(files.get(world.bob, &[held, folder, other]).await.unwrap().len(), 2);
    privacy.lift_hold(world.instance, world.tenant, on_file, WHO).await.unwrap();
    assert_eq!(files.apply_trash_retention(100).await.unwrap(), 1);

    let request = world.ask(alice, Kind::Erase).await;
    for _ in 0..6 {
        privacy.run_due(Timestamp::now()).await.unwrap();
    }
    assert_eq!(privacy.request_view(request).await.unwrap().state, State::Restricted);
    let kept = async || {
        let counted = sqlx::query!(
            r#"SELECT (SELECT count(*) FROM emails WHERE account_id = $1) AS "mail!",
                      (SELECT count(*) FROM calendar_events WHERE account_id = $1) AS "events!",
                      (SELECT count(*) FROM contacts WHERE account_id = $1) AS "contacts!",
                      (SELECT count(*) FROM file_nodes WHERE account_id = $1) AS "files!""#,
            alice,
        );
        let counted = counted.fetch_one(&pool).await.unwrap();
        (counted.mail, counted.events, counted.contacts, counted.files)
    };
    assert_eq!(kept().await, (3, 1, 0, 0));
    for held in holds {
        privacy.lift_hold(world.instance, world.tenant, held, WHO).await.unwrap();
    }
    assert_eq!(world.run(request).await, State::Done);
    assert_eq!(kept().await, (0, 0, 0, 0));
}
