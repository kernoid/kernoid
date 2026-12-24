// SPDX-License-Identifier: AGPL-3.0-or-later
//! Setting up an installation in one step, one-time password links and service accounts with instance roles (KPR 0024,
//! 6 and 7) against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

mod common;

use common::{WHO, domain, identity, tenant_with};
use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{
    Address, Identity, IdentityError,
    bootstrap::{Bootstrap, NewService},
    password_link::LINK_PREFIX,
    role::{Principal, Role},
    service::SECRET_PREFIX,
    token::Token,
};
use sqlx::PgPool;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery";

fn wanted() -> Bootstrap {
    Bootstrap {
        host: domain("login.example.localhost"),
        instance_name: "Example".into(),
        domain: domain("firma.example"),
        tenant_name: "Firma".into(),
        administrator: Address::parse("alice@firma.example").unwrap(),
        administrator_name: "Alice".into(),
        link: None,
        service: Some(NewService { name: "tofu".into(), id: None, secret: None, expires_at: None }),
    }
}

fn role(name: &str) -> Role {
    Role::parse(name).unwrap()
}

fn days(days: i64) -> Option<Timestamp> {
    Some(Timestamp::now() + SignedDuration::from_hours(24 * days))
}

fn refused<T: std::fmt::Debug>(result: Result<T, IdentityError>) -> String {
    match result {
        Err(IdentityError::Refused(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

async fn events(pool: &PgPool) -> i64 {
    sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM events"#).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn sets_everything_up_once(pool: PgPool) {
    let identity = identity(pool.clone());
    let done = identity.bootstrap(wanted(), WHO).await.unwrap();
    assert!(done.created);
    let (alice, tofu) = (done.administrator.unwrap(), done.service.unwrap());
    let (link, secret) = (done.link.unwrap(), done.secret.unwrap());

    let instance = identity.instance_by_host("login.example.localhost").await.unwrap().unwrap();
    assert_eq!((instance.id, instance.name.as_str()), (done.instance, "Example"));
    let tenant = identity.tenant_by_domain(&domain("firma.example")).await.unwrap().unwrap();
    assert_eq!((tenant.id, tenant.instance), (done.tenant, done.instance));
    let held = identity.instance_role_assignments(done.instance).await.unwrap();
    let mut holders: Vec<Uuid> = held.iter().map(|held| held.principal.id()).collect();
    holders.sort();
    let mut both = [alice, tofu];
    both.sort();
    assert_eq!(holders, both);
    assert!(held.iter().all(|held| held.role == role("instance_admin")));
    let roles = identity.role_assignments(done.tenant).await.unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!((roles[0].principal, &roles[0].role), (Principal::Account(alice), &role("tenant_admin")));
    // As an account made one by one: with the services of a native account.
    let bob =
        identity.add_account(done.tenant, &Address::parse("bob@firma.example").unwrap(), "Bob", WHO).await.unwrap();
    assert_eq!(identity.services(alice).await.unwrap(), identity.services(bob).await.unwrap());

    // The secret authenticates and ends within a year; the link sets the password.
    let service =
        identity.authenticate_service(done.instance, &tofu.to_string(), secret.secret.expose()).await.unwrap();
    assert_eq!((service.account, service.tenant), (tofu, done.tenant));
    let listed = identity.service_secrets(tofu).await.unwrap();
    assert_eq!((listed.len(), listed[0].id), (1, secret.id));
    assert!(listed[0].expires_at.unwrap() <= days(366).unwrap());
    identity.set_password_by_link(done.instance, link.token.expose(), PASSWORD, None).await.unwrap();

    // Again: nothing changes, nothing secret comes back.
    let before = events(&pool).await;
    let again = identity.bootstrap(wanted(), WHO).await.unwrap();
    assert!(!again.created && again.link.is_none() && again.secret.is_none());
    assert_eq!((again.instance, again.tenant), (done.instance, done.tenant));
    assert_eq!((again.administrator, again.service), (Some(alice), Some(tofu)));
    let other = Bootstrap {
        administrator: Address::parse("carol@firma.example").unwrap(),
        service: Some(NewService { name: "other".into(), id: None, secret: None, expires_at: None }),
        ..wanted()
    };
    let again = identity.bootstrap(other, WHO).await.unwrap();
    assert_eq!((again.created, again.administrator, again.service), (false, None, None));
    assert_eq!(events(&pool).await, before);

    // No secret in an event.
    let payloads =
        sqlx::query_scalar!(r#"SELECT payload::text AS "payload!" FROM events"#).fetch_all(&pool).await.unwrap();
    assert!(payloads.iter().all(|payload| !payload.contains(SECRET_PREFIX) && !payload.contains(LINK_PREFIX)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn two_at_once_make_one(pool: PgPool) {
    let identity = identity(pool);
    let (one, two) = tokio::join!(identity.bootstrap(wanted(), WHO), identity.bootstrap(wanted(), WHO));
    let (one, two) = (one.unwrap(), two.unwrap());
    assert!(one.created != two.created);
    assert_eq!((one.instance, one.administrator), (two.instance, two.administrator));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn refuses_what_would_change_others(pool: PgPool) {
    let identity = identity(pool.clone());
    tenant_with(&identity, "id.other.example", &["other.example"]).await;
    let before = events(&pool).await;

    let host_taken = Bootstrap { host: domain("id.other.example"), ..wanted() };
    assert!(refused(identity.bootstrap(host_taken, WHO).await).contains("firma.example is not a verified domain"));
    let administrator = Address::parse("alice@other.example").unwrap();
    let domain_taken = Bootstrap { domain: domain("other.example"), administrator, ..wanted() };
    assert!(refused(identity.bootstrap(domain_taken.clone(), WHO).await).contains("no instance at login.example"));
    tenant_with(&identity, "login.example.localhost", &[]).await;
    assert!(refused(identity.bootstrap(domain_taken, WHO).await).contains("another instance"));

    // Nothing half done: what fails at the end takes the beginning with it.
    let before_failures = events(&pool).await;
    assert_eq!(before_failures, before + 2);
    let new = |expires_at| Bootstrap {
        host: domain("new.example"),
        service: Some(NewService { name: "tofu".into(), id: None, secret: None, expires_at }),
        ..wanted()
    };
    assert!(refused(identity.bootstrap(new(days(500)), WHO).await).contains("within a year"));
    assert!(refused(identity.bootstrap(new(days(-1)), WHO).await).contains("in the past"));
    let elsewhere = Address::parse("alice@elsewhere.example").unwrap();
    assert!(
        refused(identity.bootstrap(Bootstrap { administrator: elsewhere, ..new(None) }, WHO).await)
            .contains("not on firma.example")
    );
    assert_eq!(events(&pool).await, before_failures);
    assert!(identity.instance_by_host("new.example").await.unwrap().is_none());
    assert!(identity.bootstrap(new(None), WHO).await.unwrap().created);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn takes_secrets_made_beforehand(pool: PgPool) {
    let identity = identity(pool);
    let (link, secret) = (format!("{LINK_PREFIX}{}", "a".repeat(43)), format!("{SECRET_PREFIX}{}", "b".repeat(43)));
    let id = Uuid::now_v7();
    let prepared = |id, secret: &str| Bootstrap {
        link: Some(Token::parse(LINK_PREFIX, &link).unwrap()),
        service: Some(NewService {
            name: "tofu".into(),
            id: Some(id),
            secret: Some(Token::parse(SECRET_PREFIX, secret).unwrap()),
            expires_at: days(30),
        }),
        ..wanted()
    };
    let done = identity.bootstrap(prepared(id, &secret), WHO).await.unwrap();
    assert_eq!(done.service, Some(id));
    identity.set_password_by_link(done.instance, &link, PASSWORD, None).await.unwrap();
    identity.authenticate_service(done.instance, &id.to_string(), &secret).await.unwrap();

    // Again with the same ones: fine. With others, whoever keeps them learns that they are of no use.
    assert!(!identity.bootstrap(prepared(id, &secret), WHO).await.unwrap().created);
    let other = format!("{SECRET_PREFIX}{}", "c".repeat(43));
    refused(identity.bootstrap(prepared(id, &other), WHO).await);
    refused(identity.bootstrap(prepared(Uuid::now_v7(), &secret), WHO).await);
}

async fn with_alice(pool: &PgPool) -> (Identity, Uuid, Uuid, Uuid) {
    let identity = identity(pool.clone());
    let (instance, tenant) = tenant_with(&identity, "id.firma.example", &["firma.example"]).await;
    let address = Address::parse("alice@firma.example").unwrap();
    let alice = identity.add_account(tenant, &address, "Alice", WHO).await.unwrap();
    (identity, instance, tenant, alice)
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_password_link_works_once(pool: PgPool) {
    let (identity, instance, tenant, alice) = with_alice(&pool).await;
    let use_link = async |token: &str, password: &str| {
        identity.set_password_by_link(instance, token, password, Some("192.0.2.1".parse().unwrap())).await
    };
    let first = identity.make_password_link(alice, WHO).await.unwrap();
    let link = identity.make_password_link(alice, WHO).await.unwrap();
    assert!(matches!(use_link(first.token.expose(), PASSWORD).await, Err(IdentityError::InvalidCode)), "replaced");
    // A password the policy refuses does not use the link up.
    refused(use_link(link.token.expose(), "short").await);
    // Another instance does not know it.
    let (other, _) = tenant_with(&identity, "id.other.example", &[]).await;
    let elsewhere = identity.set_password_by_link(other, link.token.expose(), PASSWORD, None).await;
    assert!(matches!(elsewhere, Err(IdentityError::InvalidCode)));

    // However many use it at once, one sets the password.
    let (one, two) = tokio::join!(
        use_link(link.token.expose(), "the first password"),
        use_link(link.token.expose(), "the second password")
    );
    assert!(one.is_ok() != two.is_ok(), "{one:?} {two:?}");
    let password = if one.is_ok() { "the first password" } else { "the second password" };
    assert_eq!(identity.authenticate(instance, "alice@firma.example", password).await.unwrap().id, alice);
    assert!(matches!(use_link(link.token.expose(), PASSWORD).await, Err(IdentityError::InvalidCode)), "used");

    // A new password ends a waiting link, a deactivated account's does not work, an old one neither.
    let link = identity.make_password_link(alice, WHO).await.unwrap();
    identity.set_password(alice, PASSWORD, WHO).await.unwrap();
    assert!(matches!(use_link(link.token.expose(), PASSWORD).await, Err(IdentityError::InvalidCode)));
    let link = identity.make_password_link(alice, WHO).await.unwrap();
    identity.set_account_active(alice, false, WHO).await.unwrap();
    assert!(matches!(use_link(link.token.expose(), PASSWORD).await, Err(IdentityError::InvalidCode)));
    refused(identity.make_password_link(alice, WHO).await);
    // Deactivating ends the link for good; one whose time is over does not work either.
    identity.set_account_active(alice, true, WHO).await.unwrap();
    assert!(matches!(use_link(link.token.expose(), PASSWORD).await, Err(IdentityError::InvalidCode)));
    let link = identity.make_password_link(alice, WHO).await.unwrap();
    sqlx::query!("UPDATE password_links SET expires_at = now()").execute(&pool).await.unwrap();
    assert!(matches!(use_link(link.token.expose(), PASSWORD).await, Err(IdentityError::InvalidCode)));
    assert_eq!(identity.prune_password_links().await.unwrap(), 1);

    // Not for accounts nobody logs in as; and guessing is slowed down.
    let service = identity.add_service(tenant, "tofu", WHO).await.unwrap();
    refused(identity.make_password_link(service, WHO).await);
    let mut last = use_link("kpl1.wrong", PASSWORD).await;
    for _ in 0..10 {
        last = use_link("kpl1.wrong", PASSWORD).await;
    }
    assert!(matches!(last, Err(IdentityError::TooManyAttempts { .. })), "{last:?}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_service_account_with_an_instance_role_has_secrets_that_end(pool: PgPool) {
    let (identity, instance, tenant, alice) = with_alice(&pool).await;
    let service = identity.add_service(tenant, "tofu", WHO).await.unwrap();
    let admin = role("instance_admin");
    let grant = async |principal| identity.grant_instance_role(instance, principal, &admin, WHO).await;

    // While it has a secret without an end, or one of more than a year, it gets no instance role – not by a group either.
    for expires_at in [None, days(400)] {
        let (id, _) = identity.add_service_secret(service, expires_at, WHO).await.unwrap();
        assert!(refused(grant(Principal::Account(service)).await).contains("within a year"));
        let group = identity.add_group(tenant, "Automation", WHO).await.unwrap();
        identity.add_group_member(tenant, group, service, WHO).await.unwrap();
        refused(grant(Principal::Group(group)).await);
        identity.remove_group_member(tenant, group, service, WHO).await.unwrap();
        grant(Principal::Group(group)).await.unwrap();
        refused(identity.add_group_member(tenant, group, service, WHO).await);
        identity.remove_service_secret(service, id, WHO).await.unwrap();
        grant(Principal::Account(alice)).await.unwrap();
        identity.revoke_instance_role(instance, Principal::Group(group), &admin, WHO).await.unwrap();
    }

    // Holding one, it gets no such secret.
    identity.add_service_secret(service, days(365), WHO).await.unwrap();
    grant(Principal::Account(service)).await.unwrap();
    refused(identity.add_service_secret(service, None, WHO).await);
    refused(identity.add_service_secret(service, days(400), WHO).await);
    assert_eq!(identity.service_secrets(service).await.unwrap().len(), 1);
    identity.add_service_secret(service, days(30), WHO).await.unwrap();

    // It does not count as the last administrator: Alice stays.
    assert!(
        refused(identity.revoke_instance_role(instance, Principal::Account(alice), &admin, WHO).await)
            .contains("without an active instance_admin")
    );
    refused(identity.set_account_active(alice, false, WHO).await);
    identity.revoke_instance_role(instance, Principal::Account(service), &admin, WHO).await.unwrap();
    identity.add_service_secret(service, None, WHO).await.unwrap();
}

/// With two database roles the runtime one is enough – also for a link in place of an earlier one.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "a role of the test and its grants")]
async fn the_runtime_role_is_enough(pool: PgPool) {
    let _ = sqlx::query("CREATE ROLE kernoid_test_bootstrap NOLOGIN").execute(&pool).await;
    sqlx::query("SELECT kernoid_grant_runtime('kernoid_test_bootstrap')").execute(&pool).await.unwrap();
    let as_role = sqlx::postgres::PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move { sqlx::query("SET ROLE kernoid_test_bootstrap").execute(conn).await.map(drop) })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let identity = identity(as_role.clone());
    let done = identity.bootstrap(wanted(), WHO).await.unwrap();
    let account = done.administrator.unwrap();
    let first = identity.make_password_link(account, WHO).await.unwrap();
    let second = identity.make_password_link(account, WHO).await.unwrap();
    let set = async |token: &Token| identity.set_password_by_link(done.instance, token.expose(), PASSWORD, None).await;
    assert!(matches!(set(&first.token).await, Err(IdentityError::InvalidCode)));
    assert_eq!(set(&second.token).await.unwrap().id, account);
    as_role.close().await;
}
