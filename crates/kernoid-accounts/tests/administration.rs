// SPDX-License-Identifier: AGPL-3.0-or-later
//! Lists by the page, changes at once, drives that are removed (KPR 0024, 4; KPR 0005, 12) and a new password through
//! the contact address (KPR 0003, 14), against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

mod common;

use common::{WHO, identity, tenant_with};
use kernoid_accounts::{
    Address, Identity, IdentityError,
    account::AccountUpdate,
    guard::Versions,
    page::Page,
    password_link::LinkToSend,
    role::{Principal, Role},
    session::ClientMeta,
    shared::DriveUpdate,
    tenant::LoginPolicy,
    token::Token,
    version::Versioned,
};
use sqlx::PgPool;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const NEW: &str = "an entirely different password";

async fn person(identity: &Identity, tenant: Uuid, address: &str) -> Uuid {
    let address = Address::parse(address).unwrap();
    identity.add_account_with(tenant, &address, "Someone", Some(PASSWORD), WHO).await.unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn lists_go_by_the_page(pool: PgPool) {
    let identity = identity(pool);
    let (_, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let mut ids = Vec::new();
    for n in 0..5 {
        ids.push(identity.add_group(tenant, &format!("Group {}", 9 - n), WHO).await.unwrap());
    }
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = Page::new(Some(2), cursor.as_deref()).unwrap();
        let part = identity.groups_page(tenant, &page).await.unwrap();
        assert!(part.items.len() <= 2);
        seen.extend(part.items.into_iter().map(|group| group.id));
        // One added meanwhile comes at the end and moves nothing.
        if seen.len() == 2 {
            ids.push(identity.add_group(tenant, "A first name", WHO).await.unwrap());
        }
        match part.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(seen, ids);
    for (limit, cursor) in [(Some(0), None), (Some(501), None), (None, Some("?"))] {
        assert!(matches!(Page::new(limit, cursor).map_err(IdentityError::into_cause), Err(IdentityError::Refused(_))));
    }
    // A cursor of another list – not an id – is refused, not ignored.
    let foreign = Page::new(Some(1), None).unwrap().slice(vec!["a", "b"], |name| (*name).to_owned()).next.unwrap();
    let page = Page::new(None, Some(&foreign)).unwrap();
    assert!(matches!(
        identity.groups_page(tenant, &page).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_account_comes_with_its_password_or_not_at_all(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = Address::parse("alice@firma.de").unwrap();
    assert!(identity.add_account_with(tenant, &alice, "Alice", Some("short"), WHO).await.is_err());
    assert!(identity.accounts(tenant).await.unwrap().is_empty(), "a refused password leaves nothing");
    let id = person(&identity, tenant, "alice@firma.de").await;
    assert_eq!(identity.authenticate(instance, "alice@firma.de", PASSWORD).await.unwrap().id, id);
}

/// No file store listens here.
fn tell(_: &mut sqlx::PgConnection) -> kernoid_store::events::InlineFuture<'_> {
    Box::pin(async { Ok(()) })
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_drive_is_changed_and_removed(pool: PgPool) {
    let identity = identity(pool.clone());
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = person(&identity, tenant, "alice@firma.de").await;
    let admin = Role::parse("tenant_admin").unwrap();
    identity.grant_role(tenant, Principal::Account(alice), &admin, WHO).await.unwrap();
    let client = ClientMeta::default();
    let session = identity.create_session(instance, "alice@firma.de", PASSWORD, None, &client).await.unwrap();
    let admin = identity.admin(instance, &session.token, None).await.unwrap();

    let drive = identity.admin_add_drive(&admin, "Team").await.unwrap();
    identity.admin_set_file_access(&admin, drive, None, Principal::Account(alice), "wr", tell).await.unwrap();
    assert_eq!(identity.admin_file_access(&admin, drive).await.unwrap()[0].rights, "rw", "in their order");
    let change = DriveUpdate { name: Some("Projects".into()), quota: Some(Some(1000)), active: None };
    let version = identity.version(instance, &Versioned::account(drive)).await.unwrap();
    let known = identity.at_version(instance, Versioned::account(drive), Versions::These(vec![version]));
    known.admin_update_drive(&admin, drive, &change).await.unwrap();
    // The version moved on with that change, so the same condition no longer holds.
    assert!(matches!(
        known.admin_update_drive(&admin, drive, &change).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Changed)
    ));
    let info = identity.admin_drive(&admin, drive).await.unwrap();
    assert_eq!((info.name.as_str(), info.quota, info.active), ("Projects", Some(1000), true));
    // What is no drive is none.
    assert!(matches!(
        identity.admin_drive(&admin, alice).await.map_err(IdentityError::into_cause),
        Err(IdentityError::NotFound(_))
    ));
    assert!(matches!(
        identity.admin_remove_drive(&admin, alice, true).await.map_err(IdentityError::into_cause),
        Err(IdentityError::NotFound(_))
    ));

    // With a file in it, it goes only on demand.
    sqlx::query!("INSERT INTO file_accounts (account_id, tenant_id) VALUES ($1, $2)", drive, tenant)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query!(
        "INSERT INTO file_nodes (id, account_id, node_type, name, created, modified, accessed)
         VALUES ($1, $2, 'directory', 'Plans', now(), now(), now())",
        Uuid::now_v7(),
        drive,
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(matches!(
        identity.admin_remove_drive(&admin, drive, false).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
    identity.admin_remove_drive(&admin, drive, true).await.unwrap();
    assert!(identity.drives(tenant).await.unwrap().is_empty());
    assert!(matches!(
        identity.admin_account(&admin, drive).await.map_err(IdentityError::into_cause),
        Err(IdentityError::NotFound(_))
    ));
    let left = sqlx::query_scalar!(r#"SELECT count(*) AS "left!" FROM file_access"#).fetch_one(&pool).await.unwrap();
    assert_eq!(left, 0, "no grant is left on it");
    let again = identity.set_file_access(drive, None, Principal::Account(alice), "r", WHO).await;
    assert!(matches!(again, Err(IdentityError::NotFound(_))));
}

struct Resets {
    identity: Identity,
    instance: Uuid,
    tenant: Uuid,
    alice: Uuid,
}

async fn resets(pool: PgPool) -> Resets {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = person(&identity, tenant, "alice@firma.de").await;
    identity.set_contact_email(alice, Some("alice@home.example"), true, WHO).await.unwrap();
    let policy = LoginPolicy { password_reset: true, ..LoginPolicy::default() };
    identity.set_login_policy(tenant, policy, WHO).await.unwrap();
    Resets { identity, instance, tenant, alice }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_new_password_through_the_contact_address(pool: PgPool) {
    let Resets { identity, instance, alice, .. } = resets(pool.clone()).await;
    let meta = ClientMeta::default();
    let session = identity.create_session(instance, "alice@firma.de", PASSWORD, None, &meta).await.unwrap();
    let reset = identity.request_password_link(instance, "alice@firma.de").await.unwrap().unwrap();
    assert_eq!((reset.account, reset.email.as_str()), (alice, "alice@home.example"));
    let stored = sqlx::query_scalar!("SELECT token_hash FROM password_links").fetch_one(&pool).await.unwrap();
    assert!(
        !stored.windows(8).any(|w| reset.link.token.expose().as_bytes().windows(8).any(|t| t == w)),
        "only its hash"
    );
    // A refused password leaves the link good; a wrong token opens nothing.
    assert!(matches!(
        identity
            .set_password_by_link(instance, reset.link.token.expose(), "short", None)
            .await
            .map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
    assert!(matches!(
        identity.set_password_by_link(instance, "kpl1.x", NEW, None).await,
        Err(IdentityError::InvalidCode)
    ));
    // Of two at once, one.
    let (one, other) = tokio::join!(
        identity.set_password_by_link(instance, reset.link.token.expose(), NEW, None),
        identity.set_password_by_link(instance, reset.link.token.expose(), NEW, None),
    );
    assert_eq!([&one, &other].iter().filter(|r| r.is_ok()).count(), 1, "{one:?} {other:?}");
    assert!(matches!(
        identity.set_password_by_link(instance, reset.link.token.expose(), NEW, None).await,
        Err(IdentityError::InvalidCode)
    ));
    assert!(identity.session(instance, &session.token).await.is_err(), "earlier sessions ended");
    assert!(identity.authenticate(instance, "alice@firma.de", PASSWORD).await.is_err());
    identity.authenticate(instance, "alice@firma.de", NEW).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_gets_no_link(pool: PgPool) {
    let Resets { identity, instance, tenant, alice } = resets(pool.clone()).await;
    let none = async |login: &str| {
        assert!(identity.request_password_link(instance, login).await.unwrap().is_none(), "{login}")
    };
    none("nobody@firma.de").await;
    // Without a confirmed contact address, without a password, not a person.
    person(&identity, tenant, "bob@firma.de").await;
    none("bob@firma.de").await;
    let bob = identity.account_by_address(&Address::parse("bob@firma.de").unwrap()).await.unwrap().unwrap().id;
    identity.set_contact_email(bob, Some("bob@home.example"), false, WHO).await.unwrap();
    none("bob@firma.de").await;
    let carol = Address::parse("carol@firma.de").unwrap();
    let carol = identity.add_account(tenant, &carol, "Carol", WHO).await.unwrap();
    identity.set_contact_email(carol, Some("carol@home.example"), true, WHO).await.unwrap();
    none("carol@firma.de").await;

    // Links end with the password, the contact address, the account, the tenant's rule.
    let link = async || identity.request_password_link(instance, "alice@firma.de").await.unwrap().unwrap().link.token;
    let refused = async |token: &Token| {
        let result = identity.set_password_by_link(instance, token.expose(), NEW, None).await;
        assert!(matches!(result, Err(IdentityError::InvalidCode)), "{result:?}");
    };
    let token = link().await;
    identity.set_password(alice, PASSWORD, WHO).await.unwrap();
    refused(&token).await;
    let token = link().await;
    identity.set_contact_email(alice, Some("alice@new.example"), true, WHO).await.unwrap();
    refused(&token).await;
    let token = link().await;
    identity.set_login_policy(tenant, LoginPolicy::default(), WHO).await.unwrap();
    refused(&token).await;
    let policy = LoginPolicy { password_reset: true, ..LoginPolicy::default() };
    identity.set_login_policy(tenant, policy, WHO).await.unwrap();
    // The fourth within the window is not sent, whichever name is used.
    none("alice@new.example").await;
    let off = AccountUpdate { active: Some(false), ..AccountUpdate::default() };
    sqlx::query!("DELETE FROM login_failures").execute(&pool).await.unwrap();
    let token = link().await;
    identity.update_account(alice, &off, WHO).await.unwrap();
    refused(&token).await;
    none("alice@firma.de").await;
    // Another instance's link is none here.
    let (other, _) = tenant_with(&identity, "login.other.de", &["other.de"]).await;
    assert!(identity.request_password_link(other, "alice@firma.de").await.unwrap().is_none());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn asking_and_guessing_are_throttled(pool: PgPool) {
    let Resets { identity, instance, .. } = resets(pool).await;
    let client = Some("192.0.2.7".parse().unwrap());
    for _ in 0..10 {
        identity.count_password_link_request(instance, client).await.unwrap();
        assert!(matches!(
            identity.set_password_by_link(instance, "kpl1.x", NEW, client).await,
            Err(IdentityError::InvalidCode)
        ));
    }
    let asked = identity.count_password_link_request(instance, client).await;
    assert!(matches!(asked, Err(IdentityError::TooManyAttempts { .. })));
    let guessed = identity.set_password_by_link(instance, "kpl1.x", NEW, client).await;
    assert!(matches!(guessed, Err(IdentityError::TooManyAttempts { .. })));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_administrator_has_a_link_sent_which_asking_does_not_end(pool: PgPool) {
    let Resets { identity, instance, tenant, alice } = resets(pool.clone()).await;
    let meta = ClientMeta::default();
    let bob = person(&identity, tenant, "bob@firma.de").await;
    let role = Role::parse("user_manager").unwrap();
    identity.grant_role(tenant, Principal::Account(bob), &role, WHO).await.unwrap();
    let session = identity.create_session(instance, "bob@firma.de", PASSWORD, None, &meta).await.unwrap();
    let admin = identity.admin(instance, &session.token, None).await.unwrap();

    let issued = identity.admin_password_link(&admin, alice).await.unwrap();
    assert_eq!(issued.email, "alice@home.example");
    let asked = identity.request_password_link(instance, "alice@firma.de").await.unwrap().unwrap();
    // Asking again ends the link asked for before, not the one issued.
    let again = identity.request_password_link(instance, "alice@firma.de").await.unwrap().unwrap();
    let used =
        async |link: &LinkToSend| identity.set_password_by_link(instance, link.link.token.expose(), NEW, None).await;
    assert!(matches!(used(&asked).await, Err(IdentityError::InvalidCode)));
    // An issued one works whether or not the tenant lets people ask.
    identity.set_login_policy(tenant, LoginPolicy::default(), WHO).await.unwrap();
    assert!(matches!(used(&again).await, Err(IdentityError::InvalidCode)));
    assert_eq!(used(&issued).await.unwrap().id, alice);
    let left = sqlx::query_scalar!(r#"SELECT count(*) AS "left!" FROM password_links"#).fetch_one(&pool).await.unwrap();
    assert_eq!(left, 0, "a new password ends them all");

    // Nobody has one sent to an account that may do more, or to one without a confirmed contact address.
    let role = Role::parse("tenant_admin").unwrap();
    identity.grant_role(tenant, Principal::Account(alice), &role, WHO).await.unwrap();
    assert!(matches!(identity.admin_password_link(&admin, alice).await, Err(IdentityError::Forbidden(_))));
    let carol = person(&identity, tenant, "carol@firma.de").await;
    assert!(matches!(
        identity.admin_password_link(&admin, carol).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
}

/// A request that took so long that another took over its key does not replace the other's answer, or its key.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_late_answer_does_not_replace_the_one_given(pool: PgPool) {
    use kernoid_accounts::idempotency::{Begun, KeptAnswer, RequestKey};
    let identity = identity(pool.clone());
    let (instance, _) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let key = RequestKey { instance, scope: "someone", key: "k1" };
    let answer = |body: &str| KeptAnswer { status: 201, etag: None, body: body.into() };
    let begin = async || match identity.begin_request(key, b"asked").await.unwrap() {
        Begun::New(turn) => turn,
        other => panic!("{other:?}"),
    };
    let slow = begin().await;
    let abandon = "UPDATE idempotent_requests SET created_at = now() - interval '2 minutes'";
    #[allow(clippy::disallowed_methods, reason = "a fixed statement of the test")]
    sqlx::query(abandon).execute(&pool).await.unwrap();
    let fast = begin().await;
    // The first fails late: the key still belongs to the second.
    identity.drop_request(key, slow).await.unwrap();
    identity.finish_request(key, slow, &answer("late")).await.unwrap();
    identity.finish_request(key, fast, &answer("given")).await.unwrap();
    identity.finish_request(key, slow, &answer("later still")).await.unwrap();
    assert_eq!(identity.begin_request(key, b"asked").await.unwrap(), Begun::Repeated(answer("given")));
}
