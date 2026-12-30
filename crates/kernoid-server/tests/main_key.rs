// SPDX-License-Identifier: AGPL-3.0-or-later
//! Changing the main key (KPR 0001, 6): everything kernoid has sealed with it is found, sealed again, and opens with the
//! new key alone. Set `DATABASE_URL` as for the other tests.
#![cfg(all(feature = "data", feature = "saml", feature = "eudi"))]

use std::{collections::BTreeMap, str::FromStr, sync::Arc, time::Duration};

use kernoid_accounts::{
    Address, DomainName,
    session::ClientMeta,
    webhooks::{WebhookOwner, WebhookSettings},
};
use kernoid_config::Config;
use kernoid_passport::{
    credentials::keys::KeyPurpose,
    federation::{IdpSettings, SamlSettings},
    provisioning::settings::{Removal, TargetLogin, TargetSettings},
};
use kernoid_platform::privacy::{Periods, kernoid_privacy::request::Kind};
use kernoid_server::{rewrap, stores::Stores};
use kernoid_store::{BlobStore, OwnerError, Purpose, TenantKeys, events::EventStore, rewrap::Tally};
use sqlx::PgPool;
use uuid::Uuid;

const WHO: &str = "test";
const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

/// kernoid with the main key `current` and those before it, on the same database and object storage.
fn stores(pool: &PgPool, current: &str, previous: &[&str]) -> Stores {
    let previous: Vec<String> = previous.iter().map(|key| format!("\"{}\"", key.repeat(32))).collect();
    let toml = format!(
        "[database]\nurl = \"postgres://unused\"\n[blob]\nkind = \"memory\"\n[encryption]\nmain_key = \"{}\"\n\
         previous_main_keys = [{}]\n",
        current.repeat(32),
        previous.join(", ")
    );
    let config = Arc::new(Config::from_sources(&toml, []).unwrap());
    let main_keys = kernoid_server::stores::main_keys(&config).unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main_keys.clone()));
    let blobs = BlobStore::in_database(pool.clone(), keys.clone());
    let events =
        EventStore::new(pool.clone()).with_erasure(kernoid_platform::privacy::erasure(pool.clone(), main_keys.clone()));
    Stores { config, db: pool.clone(), main_keys, keys, blobs, events }
}

/// Seals something for every purpose, the way kernoid does it where that takes no other server.
async fn seed(it: &Stores) -> (Uuid, Uuid) {
    let (identity, oidc, main) = (it.identity(), it.oidc(), &it.main_keys);
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), WHO).await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), WHO).await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), WHO).await.unwrap();
    let mut accounts = Vec::new();
    for address in ["alice@firma.de", "bob@firma.de"] {
        let account = identity.add_account(tenant, &Address::parse(address).unwrap(), address, WHO).await.unwrap();
        identity.set_password(account, PASSWORD, WHO).await.unwrap();
        accounts.push(account);
    }
    let info = identity.instance_by_host(HOST).await.unwrap().unwrap();

    // The tenant's key.
    it.blobs.put(tenant, "a", bytes::Bytes::from_static(b"content")).await.unwrap();
    let settings =
        WebhookSettings { name: "hook".into(), url: "https://hooks.firma.de/".into(), events: vec!["*".into()] };
    let owner = WebhookOwner::Tenant(tenant);
    let (webhook, _) = identity.add_webhook(owner, settings, true, WHO).await.unwrap();
    // The secret before the last one is kept for a while.
    identity.change_webhook_secret(owner, webhook, Duration::from_secs(3600), WHO).await.unwrap();
    let session =
        identity.create_session(instance, "alice@firma.de", PASSWORD, None, &ClientMeta::default()).await.unwrap();
    identity.start_totp(instance, &session.token, "Firma").await.unwrap();
    oidc.add_signing_key(instance, WHO).await.unwrap();
    oidc.saml_sp_key(&info).await.unwrap();
    let provider = IdpSettings {
        name: "SSO".into(),
        issuer: "https://sso.firma.de".into(),
        client_id: "kernoid".into(),
        scopes: vec!["email".into()],
        domains: Vec::new(),
        auto_create: false,
        auto_link: false,
        sync_profile: false,
        register: false,
        saml: None::<SamlSettings>,
    };
    oidc.add_identity_provider(tenant, &provider, Some("s3cret"), WHO).await.unwrap();
    let service = TargetSettings {
        name: "Tickets".into(),
        base_url: "https://scim.firma.de/v2".into(),
        login: TargetLogin::Bearer,
        everyone: false,
        removal: Removal::Deactivate,
        adopt: false,
        mapping: Vec::new(),
        removal_limit: 10,
    };
    oidc.add_scim_target(tenant, &service, "s3cret", WHO).await.unwrap();
    oidc.active_credential_key(&info, KeyPurpose::Access).await.unwrap();
    assert!(kernoid_smtp::dkim::ensure_keys(&it.db, main).await.unwrap() > 0);

    // A presentation under way with its result.
    let (purpose, transaction) = (Uuid::now_v7(), Uuid::now_v7());
    let seal = |purpose, context: String| main.seal_secret(purpose, context.as_bytes(), b"secret").unwrap();
    sqlx::query!(
        "INSERT INTO credential_purposes (id, instance_id, tenant_id, name, use, query, trust)
         VALUES ($1, $2, $3, 'age', 'check', '{}', '{}')",
        purpose,
        instance,
        tenant,
    )
    .execute(&it.db)
    .await
    .unwrap();
    let context = |what| format!("kernoid/credential-transaction/v1/{transaction}/{what}");
    sqlx::query!(
        "INSERT INTO credential_transactions (id, instance_id, purpose_id, nonce, browser_hash, response_key,
             same_device, redirect, expires_at, result)
         VALUES ($1, $2, $3, 'n', '', $4, false, '', now() + interval '5 minutes', $5)",
        transaction,
        instance,
        purpose,
        seal(Purpose::CredentialTransaction, context("key")),
        seal(Purpose::CredentialTransaction, context("result")),
    )
    .execute(&it.db)
    .await
    .unwrap();

    // What a certificate authority and a push service give.
    sqlx::query!(
        "INSERT INTO tls_certificates (domain, chain_pem, key_sealed, not_after, next_key_sealed, next_public_key,
             next_key_since)
         VALUES ($1, '', $2, now(), $3, '', now())",
        HOST,
        seal(Purpose::TlsKey, format!("kernoid/tls-key/v1/{HOST}")),
        seal(Purpose::TlsKey, format!("kernoid/tls-key/v1/next/{HOST}")),
    )
    .execute(&it.db)
    .await
    .unwrap();
    let directory = "https://ca.firma.de/directory";
    sqlx::query!(
        "INSERT INTO acme_accounts (directory, credentials_sealed) VALUES ($1, $2)",
        directory,
        seal(Purpose::AcmeAccount, format!("kernoid/acme-account/v1/{directory}")),
    )
    .execute(&it.db)
    .await
    .unwrap();
    sqlx::query!(
        "INSERT INTO web_push_keys (instance_id, private_sealed, public_key) VALUES ($1, $2, $3)",
        instance,
        seal(Purpose::WebPushKey, format!("kernoid web push key {instance}")),
        &[4; 65][..],
    )
    .execute(&it.db)
    .await
    .unwrap();
    // To somebody without a tenant; the same with one, and one its sender sealed, are not under the main key.
    sqlx::query!("INSERT INTO notify_recipients (recipient) VALUES ('somebody')").execute(&it.db).await.unwrap();
    sqlx::query!("INSERT INTO notify_kinds (program, kind, program_name, spec) VALUES ('p', 'k', 'P', '{}')")
        .execute(&it.db)
        .await
        .unwrap();
    for (tenant, form) in [(None, None), (Some(tenant), None), (None, Some("openpgp"))] {
        let id = Uuid::now_v7();
        sqlx::query!(
            "INSERT INTO notify_notices (id, recipient, tenant_id, program, kind, subject, urgency, content, sealed,
                 language, created, created_modseq, modseq)
             VALUES ($1, 'somebody', $2, 'p', 'k', 's', 'normal', $3, $4, 'en', now(), 1, 1)",
            id,
            tenant,
            seal(Purpose::Notice, format!("notify/{id}")),
            form,
        )
        .execute(&it.db)
        .await
        .unwrap();
    }

    // The secret of the hashes, and the list of who was erased.
    let privacy = it.privacy().unwrap();
    let now = jiff::Timestamp::now();
    let periods = Periods { grace_days: 0, ..Periods::default() };
    privacy.set_periods(instance, tenant, &periods, WHO).await.unwrap();
    privacy.request(instance, tenant, &accounts[1].to_string(), Kind::Erase, WHO, now).await.unwrap();
    while privacy.run_due(now).await.unwrap().moved > 0 {}
    privacy.store_erased_list(instance).await.unwrap();
    (instance, tenant)
}

fn by_purpose(tallies: Vec<(Purpose, Tally)>) -> BTreeMap<&'static str, Tally> {
    tallies.into_iter().map(|(purpose, tally)| (purpose.name(), tally)).collect()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn everything_opens_with_the_new_main_key_alone(pool: PgPool) {
    let old = stores(&pool, "11", &[]);
    kernoid_server::stores::migrate_parts(&pool, &old.config, false).await.unwrap();
    let (instance, tenant) = seed(&old).await;

    let both = stores(&pool, "22", &["11"]);
    let privacy = both.privacy().unwrap();
    let before = by_purpose(rewrap::count(&pool, &both.main_keys, &privacy).await.unwrap());
    // Every purpose is there and was seeded; the two that are left out exist only in programs without kernoid.
    for purpose in Purpose::ALL {
        if matches!(purpose, Purpose::SubjectKey | Purpose::PrivacyObject) {
            assert!(!before.contains_key(purpose.name()));
            continue;
        }
        let tally = before[purpose.name()];
        assert!(tally.previous > 0 && tally.current == 0 && tally.unknown == 0, "{purpose:?}: {tally:?}");
    }
    assert_eq!(before[Purpose::Webhook.name()].previous, 2, "the older secret too");
    assert_eq!(before[Purpose::CredentialTransaction.name()].previous, 2, "key and result");
    assert_eq!(before[Purpose::Notice.name()].previous, 1, "only what the main key sealed");
    assert_eq!(before[Purpose::TlsKey.name()].previous, 2, "the key in use and the next");

    let done = by_purpose(rewrap::seal_again(&pool, &both.main_keys, &privacy).await.unwrap());
    for (name, tally) in &done {
        let all = before[name].previous;
        assert_eq!(*tally, Tally { current: all, again: all, ..Tally::default() }, "{name}");
    }
    // Nothing is left to do.
    for (name, tally) in by_purpose(rewrap::seal_again(&pool, &both.main_keys, &privacy).await.unwrap()) {
        assert_eq!((tally.again, tally.previous), (0, 0), "{name}");
    }

    let new = stores(&pool, "22", &[]);
    let after = by_purpose(rewrap::count(&pool, &new.main_keys, &new.privacy().unwrap()).await.unwrap());
    for (name, tally) in after {
        assert_eq!(tally, Tally { current: before[name].previous, ..Tally::default() }, "{name}");
    }
    // And kernoid itself reads it.
    assert_eq!(&new.blobs.get(tenant, "a").await.unwrap()[..], b"content");
    let info = new.identity().instance_by_host(HOST).await.unwrap().unwrap();
    new.oidc().saml_sp_key(&info).await.unwrap();
    new.oidc().active_credential_key(&info, KeyPurpose::Access).await.unwrap();
    new.privacy().unwrap().adopt_erased_list(instance).await.unwrap();
    assert!(
        !kernoid_smtp::dkim::sign(&pool, &new.main_keys, "firma.de", b"From: a@firma.de\r\n\r\nx")
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_no_main_key_opens_is_counted_and_the_rest_goes_on(pool: PgPool) {
    let old = stores(&pool, "11", &[]);
    kernoid_server::stores::migrate_parts(&pool, &old.config, false).await.unwrap();
    seed(&old).await;
    sqlx::query!("UPDATE account_totp SET secret_sealed = 'damaged'").execute(&pool).await.unwrap();

    let both = stores(&pool, "22", &["11"]);
    let done = rewrap::seal_again(&pool, &both.main_keys, &both.privacy().unwrap()).await.unwrap();
    for (name, tally) in by_purpose(done) {
        let unknown = u64::from(name == Purpose::Totp.name());
        assert_eq!((tally.unknown, tally.previous), (unknown, 0), "{name}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_runtime_role_counts_but_is_not_taken_for_the_owner(pool: PgPool) {
    let it = stores(&pool, "11", &[]);
    kernoid_server::stores::migrate_parts(&pool, &it.config, false).await.unwrap();
    seed(&it).await;
    let _ = sqlx::query!("CREATE ROLE kernoid_test_runtime NOLOGIN").execute(&pool).await;
    sqlx::query!(r#"SELECT 1 AS "granted!" FROM kernoid_grant_runtime('kernoid_test_runtime')"#)
        .fetch_one(&pool)
        .await
        .unwrap();
    kernoid_platform::jobs::kernoid_db::postgres::PostgresDb::new(pool.clone())
        .grant(kernoid_platform::webhooks::part(), "kernoid_test_runtime")
        .await
        .unwrap();
    // The same database twice: as the owner, and as the runtime role.
    let base = url::Url::from_str(&std::env::var("DATABASE_URL").unwrap()).unwrap();
    let database = pool.connect_options().get_database().unwrap().to_owned();
    let with = |role: Option<&str>| {
        let mut url = base.clone();
        url.set_path(&database);
        if let Some(role) = role {
            url.query_pairs_mut().append_pair("options", &format!("-c role={role}"));
        }
        let toml = format!(
            "[database]\nurl = \"{url}\"\n[blob]\nkind = \"memory\"\n[encryption]\nmain_key = \"{}\"\n",
            "11".repeat(32)
        );
        Config::from_sources(&toml, []).unwrap().database
    };
    kernoid_store::connect_owner(&with(None)).await.unwrap().close().await;
    let runtime = with(Some("kernoid_test_runtime"));
    let refused = kernoid_store::connect_owner(&runtime).await.unwrap_err();
    assert!(matches!(&refused, OwnerError::NotTheOwner { role } if role == "kernoid_test_runtime"), "{refused}");
    assert!(refused.to_string().contains("migrate_url"));

    let runtime = kernoid_store::connect(&runtime).await.unwrap();
    let tallies = rewrap::count(&runtime, &it.main_keys, &it.privacy().unwrap()).await.unwrap();
    assert!(tallies.iter().all(|(_, tally)| tally.current > 0 && tally.previous + tally.unknown == 0));
    runtime.close().await;
}
