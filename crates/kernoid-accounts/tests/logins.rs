// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts, logins and services (KPR 0003) against PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

mod common;

use common::{WHO, identity, tenant_with};
use kernoid_accounts::tenant::LoginPolicy;
use kernoid_accounts::{
    Address, IdentityError,
    services::{Assign, Service, ServicePolicy, ServiceState},
};
use sqlx::PgPool;

const PASSWORD: &str = "correct horse battery staple";

fn address(value: &str) -> Address {
    Address::parse(value).unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn services_follow_the_tenants_rules(pool: PgPool) {
    let identity = identity(pool);
    let (_, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    // By default: mail and with it calendars for native accounts, nothing for external ones.
    let alice = identity.add_account(tenant, &address("alice@firma.de"), "Alice", WHO).await.unwrap();
    let both = [(Service::Calendars, ServiceState::On), (Service::Mail, ServiceState::On)];
    assert_eq!(identity.services(alice).await.unwrap(), both);
    let guest = identity.add_external_account(tenant, "Guest", Some(("guest@gmail.com", true)), WHO).await.unwrap();
    assert!(identity.services(guest).await.unwrap().is_empty());
    assert!(!identity.account(guest).await.unwrap().native);
    assert!(matches!(
        identity.grant_service(guest, Service::Mail, WHO).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
    identity.grant_service(guest, Service::Files, WHO).await.unwrap();
    assert!(identity.has_service(guest, Service::Files).await.unwrap());

    // Mail only after approval; files for everyone.
    identity
        .set_service_policy(tenant, Service::Mail, ServicePolicy { assign: Assign::Native, approval: true }, WHO)
        .await
        .unwrap();
    identity
        .set_service_policy(tenant, Service::Files, ServicePolicy { assign: Assign::All, approval: false }, WHO)
        .await
        .unwrap();
    let bob = identity.add_account(tenant, &address("bob@firma.de"), "Bob", WHO).await.unwrap();
    assert_eq!(
        identity.services(bob).await.unwrap(),
        [
            (Service::Calendars, ServiceState::Requested),
            (Service::Files, ServiceState::On),
            (Service::Mail, ServiceState::Requested)
        ]
    );
    assert!(!identity.has_service(bob, Service::Mail).await.unwrap());
    identity.grant_service(bob, Service::Mail, WHO).await.unwrap();
    assert!(identity.has_service(bob, Service::Mail).await.unwrap());
    identity.revoke_service(bob, Service::Mail, WHO).await.unwrap();
    assert!(!identity.has_service(bob, Service::Mail).await.unwrap());

    // A shared mailbox always has mail.
    let info = identity.add_shared_mailbox(tenant, &address("info@firma.de"), "Info", WHO).await.unwrap();
    assert!(identity.has_service(info, Service::Mail).await.unwrap());
    assert!(matches!(
        identity.revoke_service(info, Service::Mail, WHO).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_tenant_can_be_without_a_service(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = identity.add_account(tenant, &address("alice@firma.de"), "Alice", WHO).await.unwrap();
    identity.set_password(alice, PASSWORD, WHO).await.unwrap();
    let (_, secret) = identity.add_app_password(alice, "Thunderbird", WHO).await.unwrap();
    assert!(identity.has_service(alice, Service::Mail).await.unwrap());
    assert!(identity.tenant_services_off(tenant).await.unwrap().is_empty());

    // Off for the tenant: the account keeps its service, but neither has it nor logs in with it.
    identity.switch_tenant_service(tenant, "mail", false, WHO).await.unwrap();
    identity.switch_tenant_service(tenant, "mail", false, WHO).await.unwrap();
    assert_eq!(identity.tenant_services_off(tenant).await.unwrap(), ["mail"]);
    assert_eq!(identity.account_services_off(alice).await.unwrap(), ["mail"]);
    let both = [(Service::Calendars, ServiceState::On), (Service::Mail, ServiceState::On)];
    assert_eq!(identity.services(alice).await.unwrap(), both);
    assert!(!identity.has_service(alice, Service::Mail).await.unwrap());
    assert!(matches!(
        identity.mail_login("alice@firma.de", &secret, None).await,
        Err(IdentityError::InvalidCredentials)
    ));
    // The account itself still logs in.
    assert_eq!(identity.authenticate(instance, "alice@firma.de", PASSWORD).await.unwrap().id, alice);

    // On again: everything is back.
    identity.switch_tenant_service(tenant, "mail", true, WHO).await.unwrap();
    assert!(identity.has_service(alice, Service::Mail).await.unwrap());
    assert_eq!(identity.mail_login("alice@firma.de", &secret, None).await.unwrap().id, alice);
    assert!(matches!(
        identity.switch_tenant_service(tenant, "fax", false, WHO).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn logins_by_address_username_and_contact_address(pool: PgPool) {
    let identity = identity(pool);
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let other = identity.add_tenant(instance, "Other", WHO).await.unwrap();
    let max = identity.add_account(tenant, &address("max.mustermann@firma.de"), "Max", WHO).await.unwrap();
    identity.set_password(max, PASSWORD, WHO).await.unwrap();

    // Usernames only where the tenant allows them; unique in the instance.
    assert!(matches!(
        identity.set_username(max, Some("maxm"), WHO).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
    identity
        .set_login_policy(tenant, LoginPolicy { usernames: true, email_login: true, password_reset: false }, WHO)
        .await
        .unwrap();
    identity.set_username(max, Some("MaxM"), WHO).await.unwrap();
    identity
        .set_login_policy(other, LoginPolicy { usernames: true, email_login: true, password_reset: false }, WHO)
        .await
        .unwrap();
    let elsewhere = identity.add_external_account(other, "Other Max", None, WHO).await.unwrap();
    assert!(matches!(
        identity.set_username(elsewhere, Some("maxm"), WHO).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Exists(_))
    ));
    assert_eq!(identity.authenticate(instance, "maxm", PASSWORD).await.unwrap().id, max);
    assert_eq!(identity.authenticate(instance, "max.mustermann@firma.de", PASSWORD).await.unwrap().id, max);
    // Programs over HTTP know the instance, and so the username; IMAP and SMTP do not – there, only an address.
    identity.grant_service(max, Service::Files, WHO).await.unwrap();
    let (_, secret) = identity.add_app_password(max, "Finder", WHO).await.unwrap();
    let found = identity.program_login("MaxM", &secret, None, &[Service::Files], Some(instance)).await.unwrap();
    assert_eq!(found.id, max);
    assert!(matches!(
        identity.program_login("maxm", &secret, None, &[Service::Files], None).await,
        Err(IdentityError::InvalidCredentials)
    ));
    assert_eq!(
        identity.program_login("max.mustermann@firma.de", &secret, None, &[Service::Files], None).await.unwrap().id,
        max
    );

    // A separate account of the same person, external, logging in with a verified contact address.
    let external = identity
        .add_external_account(tenant, "Max (Microsoft)", Some(("maxmuster67@outlook.com", true)), WHO)
        .await
        .unwrap();
    identity.set_password(external, PASSWORD, WHO).await.unwrap();
    let found = identity.authenticate(instance, "MaxMuster67@outlook.com", PASSWORD).await.unwrap();
    assert_eq!((found.id, found.address.as_str(), found.native), (external, "maxmuster67@outlook.com", false));
    // A verified contact address belongs to one account of the instance.
    assert!(matches!(
        identity
            .add_external_account(other, "Copy", Some(("maxmuster67@outlook.com", true)), WHO)
            .await
            .map_err(IdentityError::into_cause),
        Err(IdentityError::Exists(_))
    ));
    assert!(matches!(
        identity
            .set_contact_email(external, Some("max.mustermann@firma.de"), true, WHO)
            .await
            .map_err(IdentityError::into_cause),
        Err(IdentityError::Exists(_))
    ));
    assert!(identity.login_taken(instance, "maxm").await.unwrap());
    assert!(identity.login_taken(instance, "max.mustermann@firma.de").await.unwrap());
    // Without email logins, the contact address finds nobody.
    identity
        .set_login_policy(tenant, LoginPolicy { usernames: true, email_login: false, password_reset: false }, WHO)
        .await
        .unwrap();
    assert!(matches!(
        identity.authenticate(instance, "maxmuster67@outlook.com", PASSWORD).await,
        Err(IdentityError::InvalidCredentials)
    ));
    // An external account becomes native with an address of the tenant, and may then have mail.
    identity.add_alias(external, &address("max.privat@firma.de"), WHO).await.unwrap();
    identity.set_primary_address(external, &address("max.privat@firma.de"), WHO).await.unwrap();
    assert!(identity.account(external).await.unwrap().native);
    identity.grant_service(external, Service::Mail, WHO).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn registration_waits_for_the_code(pool: PgPool) {
    use kernoid_accounts::registration::NewRegistration;
    let identity = identity(pool.clone());
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let new = |email, native| NewRegistration {
        email,
        password: PASSWORD,
        display_name: "Max",
        native_address: native,
        username: None,
    };
    // Closed until the tenant opens it.
    assert!(matches!(
        identity
            .start_registration(instance, new("max@gmail.com", None), None)
            .await
            .map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
    identity.set_registration(tenant, true, &[common::domain("firma.de")], WHO).await.unwrap();
    identity.set_registration_tenant(instance, Some(tenant), WHO).await.unwrap();
    let options = identity.registration_options(instance).await.unwrap();
    assert!(options.open && options.domains == ["firma.de"]);

    // A native account: nothing written before the code.
    let started = identity
        .start_registration(instance, new("max@gmail.com", Some("max.mustermann@firma.de")), None)
        .await
        .unwrap();
    assert_eq!(started.code.len(), 8);
    let events: i64 = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM events"#).fetch_one(&pool).await.unwrap();
    assert!(matches!(
        identity.finish_registration(instance, started.id, "00000000").await,
        Err(IdentityError::InvalidCode)
    ));
    let after: i64 = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM events"#).fetch_one(&pool).await.unwrap();
    assert_eq!(events, after, "no events from unverified registrations");
    let account = identity.finish_registration(instance, started.id, &started.code).await.unwrap();
    assert!(
        matches!(
            identity.finish_registration(instance, started.id, &started.code).await,
            Err(IdentityError::InvalidCode)
        ),
        "once only"
    );
    let info = identity.account(account).await.unwrap();
    assert!(info.native && info.address == "max.mustermann@firma.de");
    assert!(identity.has_service(account, Service::Mail).await.unwrap());
    assert_eq!(identity.authenticate(instance, "max@gmail.com", PASSWORD).await.unwrap().id, account);

    // Duplicates are refused before anything is sent.
    assert!(matches!(
        identity
            .start_registration(instance, new("max@gmail.com", None), None)
            .await
            .map_err(IdentityError::into_cause),
        Err(IdentityError::Exists(_))
    ));
    assert!(matches!(
        identity
            .start_registration(instance, new("other@gmail.com", Some("max.mustermann@firma.de")), None)
            .await
            .map_err(IdentityError::into_cause),
        Err(IdentityError::AddressTaken(_))
    ));
    // Without an own address: an external account in the registration tenant, without mail.
    let started = identity.start_registration(instance, new("erika@outlook.com", None), None).await.unwrap();
    let erika = identity.finish_registration(instance, started.id, &started.code).await.unwrap();
    assert!(!identity.account(erika).await.unwrap().native);
    assert!(identity.services(erika).await.unwrap().is_empty());
}

/// The names of the services an account has on.
async fn on(identity: &kernoid_accounts::Identity, account: uuid::Uuid) -> Vec<&'static str> {
    let services = identity.services(account).await.unwrap();
    services.into_iter().filter(|(_, state)| *state == ServiceState::On).map(|(service, _)| service.as_str()).collect()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn calendars_go_with_mail_until_the_tenant_says_otherwise(pool: PgPool) {
    let identity = identity(pool);
    let (_, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice = identity.add_account(tenant, &address("alice@firma.de"), "Alice", WHO).await.unwrap();
    let guest = identity.add_external_account(tenant, "Guest", Some(("guest@gmail.com", true)), WHO).await.unwrap();
    let info = identity.add_shared_mailbox(tenant, &address("info@firma.de"), "Info", WHO).await.unwrap();
    assert_eq!(on(&identity, info).await, ["calendars", "mail"]);

    // Together: granting and revoking mail does both; calendars alone can go and come for anybody.
    identity.revoke_service(alice, Service::Mail, WHO).await.unwrap();
    assert!(on(&identity, alice).await.is_empty());
    identity.grant_service(alice, Service::Mail, WHO).await.unwrap();
    assert_eq!(on(&identity, alice).await, ["calendars", "mail"]);
    identity.revoke_service(alice, Service::Calendars, WHO).await.unwrap();
    assert_eq!(on(&identity, alice).await, ["mail"]);
    identity.grant_service(guest, Service::Calendars, WHO).await.unwrap();
    assert_eq!(on(&identity, guest).await, ["calendars"]);

    // A rule of their own: from now on each goes for itself, and people from anywhere have them.
    let rule = |assign, approval| ServicePolicy { assign, approval };
    let set = async |service, rule| identity.set_service_policy(tenant, service, rule, WHO).await;
    set(Service::Calendars, rule(Assign::All, false)).await.unwrap();
    let erika = identity.add_external_account(tenant, "Erika", Some(("erika@gmail.com", true)), WHO).await.unwrap();
    assert_eq!(on(&identity, erika).await, ["calendars"]);
    let bob = identity.add_account(tenant, &address("bob@firma.de"), "Bob", WHO).await.unwrap();
    assert_eq!(on(&identity, bob).await, ["calendars", "mail"]);
    identity.revoke_service(bob, Service::Mail, WHO).await.unwrap();
    assert_eq!(on(&identity, bob).await, ["calendars"]);
    identity.revoke_service(bob, Service::Calendars, WHO).await.unwrap();
    identity.grant_service(bob, Service::Mail, WHO).await.unwrap();
    assert_eq!(on(&identity, bob).await, ["mail"]);
    set(Service::Calendars, rule(Assign::All, true)).await.unwrap();
    let carol = identity.add_external_account(tenant, "Carol", Some(("carol@gmail.com", true)), WHO).await.unwrap();
    assert_eq!(identity.services(carol).await.unwrap(), [(Service::Calendars, ServiceState::Requested)]);
    set(Service::Calendars, rule(Assign::None, false)).await.unwrap();
    let dave = identity.add_account(tenant, &address("dave@firma.de"), "Dave", WHO).await.unwrap();
    assert_eq!(on(&identity, dave).await, ["mail"]);

    // Together again; only calendars go with mail, and are approved with it.
    set(Service::Calendars, rule(Assign::WithMail, false)).await.unwrap();
    identity.revoke_service(dave, Service::Mail, WHO).await.unwrap();
    identity.grant_service(dave, Service::Mail, WHO).await.unwrap();
    assert_eq!(on(&identity, dave).await, ["calendars", "mail"]);
    for (service, rule) in
        [(Service::Files, rule(Assign::WithMail, false)), (Service::Calendars, rule(Assign::WithMail, true))]
    {
        let refused = set(service, rule).await.map_err(IdentityError::into_cause);
        assert!(matches!(refused, Err(IdentityError::Refused(_))));
    }
    for (account, service) in [(info, Service::Calendars), (info, Service::Mail)] {
        let refused = identity.revoke_service(account, service, WHO).await.map_err(IdentityError::into_cause);
        assert!(matches!(refused, Err(IdentityError::Refused(_))));
    }
}

/// Who had mail before `calendars` was a service, or waited for it, has calendars or waits for them.
#[sqlx::test(migrations = false)]
#[allow(clippy::disallowed_methods)] // the state before a migration, which the checked macros do not know
async fn the_upgrade_gives_calendars_to_who_has_mail(pool: PgPool) {
    kernoid_store::MIGRATOR.run_to(151, &pool).await.unwrap();
    let [instance, tenant, alice, bob, carol] = std::array::from_fn(|_| uuid::Uuid::now_v7());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO instances (id, name) VALUES ('{instance}', 'Instance');
         INSERT INTO tenants (id, instance_id, name) VALUES ('{tenant}', '{instance}', 'Firma');
         INSERT INTO accounts (id, tenant_id, display_name) VALUES
             ('{alice}', '{tenant}', 'alice'), ('{bob}', '{tenant}', 'bob'), ('{carol}', '{tenant}', 'carol');
         INSERT INTO account_services (account_id, service, state) VALUES
             ('{alice}', 'mail', 'on'), ('{bob}', 'mail', 'requested'), ('{carol}', 'files', 'on');"
    )))
    .execute(&pool)
    .await
    .unwrap();
    kernoid_store::MIGRATOR.run(&pool).await.unwrap();
    let identity = identity(pool);
    let both = |state| [(Service::Calendars, state), (Service::Mail, state)];
    assert_eq!(identity.services(alice).await.unwrap(), both(ServiceState::On));
    assert_eq!(identity.services(bob).await.unwrap(), both(ServiceState::Requested));
    assert_eq!(identity.services(carol).await.unwrap(), [(Service::Files, ServiceState::On)]);
}

/// While an upgrade runs, a process of 0.9 writes `mail` alone and means calendars too.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods)] // what another version writes
async fn a_process_of_the_version_before_brings_calendars_with_mail(pool: PgPool) {
    let identity = identity(pool.clone());
    let (_, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let guest = identity.add_external_account(tenant, "Guest", Some(("guest@gmail.com", true)), WHO).await.unwrap();
    let before = async |sql: &'static str| sqlx::query(sql).bind(guest).execute(&pool).await.unwrap();
    before("INSERT INTO account_services (account_id, service, state) VALUES ($1, 'mail', 'requested')").await;
    let waiting = [(Service::Calendars, ServiceState::Requested), (Service::Mail, ServiceState::Requested)];
    assert_eq!(identity.services(guest).await.unwrap(), waiting);
    before("UPDATE account_services SET state = 'on' WHERE account_id = $1 AND service = 'mail'").await;
    assert_eq!(on(&identity, guest).await, ["calendars", "mail"]);
    before("DELETE FROM account_services WHERE account_id = $1 AND service = 'mail'").await;
    assert!(on(&identity, guest).await.is_empty());
    before("INSERT INTO account_services (account_id, service, state) VALUES ($1, 'files', 'on')").await;
    assert_eq!(on(&identity, guest).await, ["files"]);
}

/// Two at once who want the same username or contact address: one gets it, the other is told that it is taken.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_name_taken_at_the_same_moment_is_a_conflict(pool: PgPool) {
    let identity = identity(pool);
    let (_, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let policy = LoginPolicy { usernames: true, email_login: true, ..LoginPolicy::default() };
    identity.set_login_policy(tenant, policy, WHO).await.unwrap();
    let first = identity.add_external_account(tenant, "First", None, WHO).await.unwrap();
    let second = identity.add_external_account(tenant, "Second", None, WHO).await.unwrap();
    for round in 0..10 {
        let (name, email) = (format!("name{round}"), format!("mail{round}@home.example"));
        let names = tokio::join!(
            identity.set_username(first, Some(&name), WHO),
            identity.set_username(second, Some(&name), WHO)
        );
        let emails = tokio::join!(
            identity.set_contact_email(first, Some(&email), true, WHO),
            identity.set_contact_email(second, Some(&email), true, WHO)
        );
        for (one, other) in [names, emails] {
            let results = [one, other].map(|result| result.map_err(IdentityError::into_cause));
            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1, "{results:?}");
            assert!(results.iter().any(|result| matches!(result, Err(IdentityError::Exists(_)))), "{results:?}");
        }
    }
}

/// Codes go to whoever asked for an account – but nobody has someone else's mailbox flooded with them, or ends the
/// registration someone else began.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn registrations_beside_each_other(pool: PgPool) {
    use kernoid_accounts::registration::NewRegistration;
    let identity = identity(pool.clone());
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    identity.set_registration(tenant, true, &[common::domain("firma.de")], WHO).await.unwrap();
    identity.set_registration_tenant(instance, Some(tenant), WHO).await.unwrap();
    let new = |email, native| NewRegistration {
        email,
        password: PASSWORD,
        display_name: "Max",
        native_address: native,
        username: None,
    };
    let from = |n: u8| Some(std::net::IpAddr::from([192, 0, 2, n]));
    let mine = identity.start_registration(instance, new("max@gmail.com", None), from(1)).await.unwrap();
    let mut refused = 0;
    for n in 2..12 {
        match identity.start_registration(instance, new("max@gmail.com", None), from(n)).await {
            Ok(_) => {}
            Err(IdentityError::TooManyAttempts { .. }) => refused += 1,
            Err(other) => panic!("{other:?}"),
        }
    }
    assert!(refused >= 5, "from many addresses, still only a few codes to one mailbox: {refused}");
    identity.finish_registration(instance, mine.id, &mine.code).await.unwrap();

    // What the tenant allows counts when the account comes to be, not when it was asked for.
    let erika = new("erika@gmail.com", Some("erika@firma.de"));
    let started = identity.start_registration(instance, erika, from(20)).await.unwrap();
    let fritz = identity.start_registration(instance, new("fritz@gmail.com", None), from(21)).await.unwrap();
    identity.set_registration(tenant, true, &[], WHO).await.unwrap();
    assert!(identity.finish_registration(instance, started.id, &started.code).await.is_err());
    identity.set_registration(tenant, false, &[], WHO).await.unwrap();
    assert!(identity.finish_registration(instance, fritz.id, &fritz.code).await.is_err());
    let accounts = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM accounts"#).fetch_one(&pool).await.unwrap();
    assert_eq!(accounts, 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_code_confirms_the_contact_address_it_was_sent_to(pool: PgPool) {
    let identity = identity(pool.clone());
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let meta = kernoid_accounts::session::ClientMeta::default();
    let max = identity.add_account(tenant, &address("max@firma.de"), "Max", WHO).await.unwrap();
    identity.set_password(max, PASSWORD, WHO).await.unwrap();
    let session = identity.create_session(instance, "max@firma.de", PASSWORD, None, &meta).await.unwrap().token;
    let set = async |email: &str| identity.set_contact_email(max, Some(email), false, WHO).await.unwrap();
    let start = async || identity.start_own_contact(instance, &session).await;
    let confirm = async |code: &str| identity.confirm_own_contact(instance, &session, code).await;
    let verified = async || identity.contact_email(max).await.unwrap();

    assert!(matches!(start().await, Err(IdentityError::Refused(_))), "nothing to confirm");
    set("max@old.example").await;
    let old = start().await.unwrap();
    assert_eq!(old.email, "max@old.example");
    // A code is for the address it went to, and the last one alone is good.
    set("max@home.example").await;
    assert!(matches!(confirm(&old.code).await, Err(IdentityError::InvalidCode)));
    let first = start().await.unwrap();
    let second = start().await.unwrap();
    assert!(first.code == second.code || confirm(&first.code).await.is_err());
    assert_eq!(verified().await, None);

    // Five tries, however many come at once; a right one after them is too late.
    for _ in 0..5 {
        let _ = confirm("wrong").await;
    }
    assert!(matches!(confirm(&second.code).await, Err(IdentityError::InvalidCode)));
    // It runs out, and is removed.
    let late = start().await.unwrap();
    sqlx::query!("UPDATE contact_codes SET expires_at = now()").execute(&pool).await.unwrap();
    assert!(matches!(confirm(&late.code).await, Err(IdentityError::InvalidCode)));
    assert_eq!(identity.prune_contact_codes().await.unwrap(), 1);

    // Whose account it already is, who showed that the address is theirs gets to know.
    let erika = identity.add_account(tenant, &address("erika@firma.de"), "Erika", WHO).await.unwrap();
    identity.set_contact_email(erika, Some("max@home.example"), true, WHO).await.unwrap();
    let taken = start().await.unwrap();
    assert!(matches!(confirm(&taken.code).await.map_err(IdentityError::into_cause), Err(IdentityError::Exists(_))));
    assert_eq!(verified().await, None);
    identity.set_contact_email(erika, None, false, WHO).await.unwrap();
    confirm(&taken.code).await.unwrap();
    assert_eq!(verified().await.as_deref(), Some("max@home.example"));
    identity.create_session(instance, "max@home.example", PASSWORD, None, &meta).await.unwrap();

    // No more than five codes in a while, for an account and to an address.
    set("max@home.example").await;
    assert!(matches!(start().await, Err(IdentityError::TooManyAttempts { .. })));
}
