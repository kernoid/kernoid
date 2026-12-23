// SPDX-License-Identifier: AGPL-3.0-or-later
//! Webhooks (KPR 0024, 3) against PostgreSQL: who may set them, that every public event is queued exactly once, and that
//! nothing else is. Set `DATABASE_URL` as for the other crates' tests.

mod common;

use std::time::Duration;

use common::{WHO, tenant_with};
use kernoid_accounts::{
    Address, Identity, IdentityError,
    guard::Versions,
    page::Page,
    role::{Admin, Permission, Principal, Role},
    session::ClientMeta,
    version::Versioned,
    webhooks::{WebhookOwner, WebhookProjection, WebhookSettings, WebhookUpdate, chosen_secret},
};
use kernoid_platform::webhooks::{Delivery, State};
use kernoid_store::{
    MainKeys,
    crypto::Key,
    events::{
        EventStore,
        projection::{CatchUp, Runner},
    },
};
use sqlx::PgPool;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

async fn identity(pool: &PgPool) -> Identity {
    kernoid_platform::jobs::migrate(&pool.clone().into()).await.unwrap();
    kernoid_platform::webhooks::migrate(&pool.clone().into()).await.unwrap();
    Identity::with_secrets(EventStore::new(pool.clone()), MainKeys::new(Key::from_bytes([7; 32]), Vec::new()))
}

fn wants(events: &[&str]) -> WebhookSettings {
    WebhookSettings {
        name: "Payroll".into(),
        url: "https://hooks.example.org/in/secret".into(),
        events: events.iter().map(|event| (*event).to_owned()).collect(),
    }
}

async fn account(identity: &Identity, tenant: Uuid, address: &str) -> Uuid {
    let account = identity.add_account(tenant, &Address::parse(address).unwrap(), address, WHO).await.unwrap();
    identity.set_password(account, PASSWORD, WHO).await.unwrap();
    account
}

async fn admin(identity: &Identity, instance: Uuid, tenant: Uuid, address: &str, role: Option<&str>) -> Admin {
    let account = account(identity, tenant, address).await;
    if let Some(role) = role {
        let role = Role::parse(role).unwrap();
        identity.grant_role(tenant, Principal::Account(account), &role, WHO).await.unwrap();
    }
    let session = identity.create_session(instance, address, PASSWORD, None, &ClientMeta::default()).await.unwrap();
    identity.admin(instance, &session.token, None).await.unwrap()
}

/// Reads all events; every one takes effect once.
async fn project(identity: &Identity, pool: &PgPool) {
    let runner = Runner::new(pool.clone(), WebhookProjection::new(identity.webhooks().unwrap())).batch(3);
    // Events wait until no older transaction of the whole PostgreSQL server is open – other tests', here.
    for _ in 0..600 {
        while runner.catch_up().await.unwrap() != CatchUp::Applied(0) {}
        let left = sqlx::query_scalar!(
            r#"SELECT count(*) AS "left!" FROM events e WHERE NOT EXISTS (
                   SELECT FROM projection_cursors c
                   WHERE (e.transaction_id, e.position) <= (c.transaction_id::text::xid8, c.position))"#
        );
        if left.fetch_one(pool).await.unwrap() == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("events are still waiting for an older transaction");
}

async fn log(identity: &Identity, owner: WebhookOwner, id: Uuid) -> Vec<Delivery> {
    let page = Page::new(Some(100), None).unwrap();
    let mut log = identity.webhook_deliveries(owner, id, None, &page).await.unwrap().items;
    log.reverse();
    log
}

fn types(log: &[Delivery]) -> Vec<&str> {
    log.iter().map(|delivery| delivery.event.as_str()).collect()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn public_events_are_queued_for_who_wants_them(pool: PgPool) {
    let identity = identity(&pool).await;
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let other = identity.add_tenant(instance, "Other", WHO).await.unwrap();
    account(&identity, tenant, "before@firma.de").await;
    let (mine, theirs, all) =
        (WebhookOwner::Tenant(tenant), WebhookOwner::Tenant(other), WebhookOwner::Instance(instance));
    let (people, secret) =
        identity.add_webhook(mine, wants(&["account.added", "account.changed"]), true, WHO).await.unwrap();
    assert!(secret.starts_with("whsec_"));
    let (foreign, _) = identity.add_webhook(theirs, wants(&["*"]), true, WHO).await.unwrap();
    let (every, _) = identity.add_webhook(all, wants(&["*"]), true, WHO).await.unwrap();
    let (off, _) = identity.add_webhook(mine, wants(&["*"]), false, WHO).await.unwrap();
    let alice = account(&identity, tenant, "alice@firma.de").await;
    let group = identity.add_group(tenant, "Everyone", WHO).await.unwrap();
    identity.add_group_member(tenant, group, alice, WHO).await.unwrap();
    identity.rename_tenant(instance, other, "Renamed", WHO).await.unwrap();
    project(&identity, &pool).await;
    // The password set for Alice is nobody's business.
    assert_eq!(types(&log(&identity, mine, people).await), ["account.added"]);
    assert_eq!(types(&log(&identity, theirs, foreign).await), ["tenant.changed"]);
    let seen = log(&identity, all, every).await;
    assert_eq!(
        types(&seen),
        // First the webhook set off beside it: a change of the tenant.
        ["tenant.changed", "account.added", "group.added", "group.member_added", "tenant.changed"]
    );
    assert_eq!(types(&log(&identity, mine, off).await), [""; 0]);
    for delivery in &seen {
        for private in ["alice@", "firma", "Everyone", "Renamed", "hooks.example"] {
            assert!(!delivery.body.contains(private), "{}", delivery.body);
        }
    }
    // Read again from the start, nothing is queued twice.
    sqlx::query!("UPDATE projection_cursors SET transaction_id = 0, position = 0").execute(&pool).await.unwrap();
    project(&identity, &pool).await;
    assert_eq!(log(&identity, all, every).await.len(), seen.len());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_may_not_manage_webhooks_does_not_see_them(pool: PgPool) {
    let identity = identity(&pool).await;
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let boss = admin(&identity, instance, tenant, "boss@firma.de", Some("tenant_admin")).await;
    let auditor = admin(&identity, instance, tenant, "auditor@firma.de", Some("auditor")).await;
    let (id, _) = identity.admin_add_webhook(&boss, false, wants(&["*"]), true).await.unwrap();
    let missing = |result: Result<_, IdentityError>, permission| match result {
        Err(IdentityError::Forbidden(needed)) => assert_eq!(needed, permission),
        other => panic!("{other:?}"),
    };
    missing(identity.admin_webhook_owner(&auditor, id).await.map(drop), Permission::WebhooksManage);
    missing(
        identity.admin_add_webhook(&auditor, false, wants(&["*"]), true).await.map(drop),
        Permission::WebhooksManage,
    );
    missing(identity.admin_remove_webhook(&auditor, id).await, Permission::WebhooksManage);
    // The instance's are not the tenant's.
    missing(identity.admin_add_webhook(&boss, true, wants(&["*"]), true).await.map(drop), Permission::InstanceManage);
    let (everywhere, _) =
        identity.add_webhook(WebhookOwner::Instance(instance), wants(&["*"]), true, WHO).await.unwrap();
    // To the tenant's administrator they are as if they were not there; who may neither learns nothing.
    assert!(matches!(identity.admin_webhook_owner(&boss, everywhere).await, Err(IdentityError::NotFound(_))));
    missing(identity.admin_webhook_owner(&auditor, Uuid::now_v7()).await.map(drop), Permission::WebhooksManage);
    let other = identity.add_tenant(instance, "Other", WHO).await.unwrap();
    let (foreign, _) = identity.add_webhook(WebhookOwner::Tenant(other), wants(&["*"]), true, WHO).await.unwrap();
    for id in [foreign, Uuid::now_v7()] {
        assert!(matches!(identity.admin_remove_webhook(&boss, id).await, Err(IdentityError::NotFound(_))));
        let secret = identity.admin_change_webhook_secret(&boss, id, Duration::ZERO).await;
        assert!(matches!(secret, Err(IdentityError::NotFound(_))));
    }
    assert_eq!(identity.webhook_administrators(WebhookOwner::Tenant(tenant)).await.unwrap(), [boss.account()]);
    assert_eq!(identity.webhook_administrators(WebhookOwner::Instance(instance)).await.unwrap(), Vec::<Uuid>::new());
    // Its URL, which may hold a secret, is in no event.
    let audited: i64 =
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM events WHERE payload::text LIKE '%in/secret%'"#)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audited, 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn settings_are_checked_and_changed(pool: PgPool) {
    let identity = identity(&pool).await;
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let owner = WebhookOwner::Tenant(tenant);
    let refused = async |settings, at: Option<&str>| {
        let result = identity.add_webhook(owner, settings, true, WHO).await;
        match (result, at) {
            (Err(IdentityError::Refused(_)), None) => {}
            (Err(IdentityError::At { member, .. }), Some(at)) => assert_eq!(member, at),
            (other, _) => panic!("{other:?}"),
        }
    };
    refused(wants(&[]), Some("events")).await;
    refused(wants(&["group.added", "account.password_changed"]), Some("events/1")).await;
    refused(WebhookSettings { name: " ".into(), ..wants(&["*"]) }, Some("name")).await;
    for url in
        ["", "hooks.example.org", "ftp://hooks.example.org", "https://a:b@hooks.example.org/", "https://h.example/#x"]
    {
        refused(WebhookSettings { url: url.into(), ..wants(&["*"]) }, Some("url")).await;
    }
    let mut ids = Vec::new();
    for _ in 0..20 {
        ids.push(identity.add_webhook(owner, wants(&["*"]), true, WHO).await.unwrap().0);
    }
    // One too many: a rule, no member's fault.
    refused(wants(&["*"]), None).await;
    let id = ids[0];
    identity.set_webhook(owner, id, wants(&["group.added", "group.added"]), Some(false), WHO).await.unwrap();
    let kept = identity.webhook(owner, id).await.unwrap();
    assert_eq!((kept.events.as_slice(), kept.state), (["group.added".to_owned()].as_slice(), State::Off));
    assert!(matches!(identity.test_webhook(owner, id, None).await, Err(IdentityError::Refused(_))));
    let test = identity.test_webhook(owner, ids[1], None).await.unwrap();
    let sent = log(&identity, owner, ids[1]).await;
    assert_eq!((sent[0].id, sent[0].event.as_str()), (test, "webhook.test"));
    assert!(matches!(identity.webhook(WebhookOwner::Instance(instance), id).await, Err(IdentityError::NotFound(_))));
    identity.change_webhook_secret(owner, id, Duration::from_secs(60), WHO).await.unwrap();
    let month = Duration::from_secs(31 * 24 * 60 * 60);
    let refused = identity.change_webhook_secret(owner, id, month, WHO).await;
    assert!(matches!(refused, Err(IdentityError::At { member, .. }) if member == "overlap_hours"));
    identity.remove_webhook(owner, id, WHO).await.unwrap();
    assert!(matches!(identity.remove_webhook(owner, id, WHO).await, Err(IdentityError::NotFound(_))));
    assert_eq!(identity.webhooks_of(owner).await.unwrap().len(), 19);
    // Room for another again.
    identity.add_webhook(owner, wants(&["*"]), true, WHO).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_webhook_has_a_version_of_its_own(pool: PgPool) {
    let identity = identity(&pool).await;
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    for owner in [WebhookOwner::Tenant(tenant), WebhookOwner::Instance(instance)] {
        let (id, _) = identity.add_webhook(owner, wants(&["*"]), true, WHO).await.unwrap();
        let thing = Versioned::webhook(owner, id);
        let of_owner = match owner {
            WebhookOwner::Tenant(id) => Versioned::tenant(id),
            WebhookOwner::Instance(id) => Versioned::instance(id),
        };
        let before = identity.version(instance, &of_owner).await.unwrap();
        let first = identity.version(instance, &thing).await.unwrap();
        assert!(thing.exists(first));
        // Another webhook does not touch it.
        let (other, _) = identity.add_webhook(owner, wants(&["*"]), true, WHO).await.unwrap();
        identity.remove_webhook(owner, other, WHO).await.unwrap();
        assert_eq!(identity.version(instance, &thing).await.unwrap(), first);
        let known = |version: i64| identity.at_version(instance, thing.clone(), Versions::These(vec![version]));
        let named = WebhookUpdate { name: Some("Named".into()), ..WebhookUpdate::default() };
        known(first).update_webhook(owner, id, &named, WHO).await.unwrap();
        let off = WebhookUpdate { on: Some(false), ..WebhookUpdate::default() };
        assert!(matches!(known(first).update_webhook(owner, id, &off, WHO).await, Err(IdentityError::Changed)));
        // Two at once, neither naming a version: both changes hold.
        let events = WebhookUpdate { events: Some(vec!["group.added".into()]), ..WebhookUpdate::default() };
        let (one, two) = tokio::join!(
            identity.update_webhook(owner, id, &off, WHO),
            identity.update_webhook(owner, id, &events, WHO)
        );
        one.unwrap();
        two.unwrap();
        let kept = identity.webhook(owner, id).await.unwrap();
        assert_eq!((kept.name.as_str(), kept.events.len(), kept.state), ("Named", 1, State::Off));
        assert_eq!(kept.events[0], "group.added");
        let changed = identity.version(instance, &thing).await.unwrap();
        identity.change_webhook_secret(owner, id, Duration::ZERO, WHO).await.unwrap();
        assert!(matches!(known(changed).remove_webhook(owner, id, WHO).await, Err(IdentityError::Changed)));
        let now = identity.version(instance, &thing).await.unwrap();
        known(now).remove_webhook(owner, id, WHO).await.unwrap();
        assert!(!thing.exists(identity.version(instance, &thing).await.unwrap()));
        // The owner itself is what it was.
        assert_eq!(identity.version(instance, &of_owner).await.unwrap(), before);
    }
}

#[test]
fn a_chosen_secret_is_hard_to_guess() {
    let made = kernoid_crypt::webhook::Secret::generate().unwrap().to_text();
    assert_eq!(*chosen_secret(&made).unwrap().to_text(), *made);
    let same = kernoid_crypt::webhook::Secret::from_bytes(vec![7; 32]).unwrap().to_text();
    let short = kernoid_crypt::webhook::Secret::from_bytes((0..24).collect()).unwrap().to_text();
    for bad in ["", "whsec_", "secret", &*same, &*short, &made[6..]] {
        let refused = chosen_secret(bad);
        assert!(matches!(refused, Err(IdentityError::At { member, .. }) if member == "secret"));
    }
}
