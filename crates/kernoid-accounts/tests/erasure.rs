// SPDX-License-Identifier: AGPL-3.0-or-later
//! Personal data in account events (KPR 0020) against PostgreSQL; set `DATABASE_URL` as for the other tests. What
//! account events say of a person is sealed under the account's key; erasing destroys the key while the events stay
//! as they were written; holds restrict instead; an erasure can be withdrawn in its grace period; exports check
//! against their manifest; a restore is erased again from the list in object storage; and events written before are
//! rewritten sealed by the migration.

mod common;

use std::sync::Arc;

use common::{WHO, tenant_with};
use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{
    Address, Identity,
    account::{Account, AccountEvent, ERASED_ADDRESS},
    erasable::{AccountHolder, migrate},
};
use kernoid_platform::privacy::Privacy;
use kernoid_privacy::{
    Hold,
    request::{Kind, Periods, State},
    retention::Covers,
};
use kernoid_store::events::{AggregateId, EventStore, aggregate::DomainEvent};
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use sqlx::PgPool;
use uuid::Uuid;

struct Setup {
    identity: Identity,
    privacy: Privacy,
    instance: Uuid,
    tenant: Uuid,
    alice: Uuid,
}

async fn setup(pool: &PgPool, grace_days: u32) -> Setup {
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let identity = Identity::with_secrets(EventStore::new(pool.clone()), main.clone());
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let alice =
        identity.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice Liddell", WHO).await.unwrap();
    identity.add_alias(alice, &Address::parse("a.liddell@firma.de").unwrap(), WHO).await.unwrap();
    identity.rename_account(alice, "Alice Pleasance Liddell", WHO).await.unwrap();
    let blobs = BlobStore::in_memory(Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone())));
    let privacy = Privacy::new(identity.events().clone(), main)
        .with_blobs(blobs)
        .with_holder(Arc::new(AccountHolder::new(identity.clone())));
    let periods = Periods { grace_days, ..Periods::default() };
    privacy.set_periods(instance, tenant, &periods, WHO).await.unwrap();
    Setup { identity, privacy, instance, tenant, alice }
}

/// The account events as stored, oldest first.
async fn stored(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar!(
        r#"SELECT payload::text AS "p!" FROM events WHERE aggregate_type = 'account' ORDER BY position"#
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn run(privacy: &Privacy, at: Timestamp) {
    for _ in 0..6 {
        privacy.run_due(at).await.unwrap();
    }
}

fn personal(text: &str) -> bool {
    text.contains("alice@firma.de") || text.contains("a.liddell") || text.contains("Liddell")
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_erased_account_reads_as_erased_and_its_events_stay(pool: PgPool) {
    let setup = setup(&pool, 0).await;
    let before = stored(&pool).await;
    assert!(!before.is_empty());
    assert!(before.iter().all(|payload| !personal(payload)), "personal data in the clear: {before:?}");
    // Readers see it as written.
    assert_eq!(setup.identity.account(setup.alice).await.unwrap().display_name, "Alice Pleasance Liddell");
    let loaded = setup.identity.events().load::<Account>(setup.instance, &setup.alice.to_string()).await.unwrap();
    assert_eq!(loaded.state.aliases.len(), 1);

    let now = Timestamp::now();
    let id = setup
        .privacy
        .request(setup.instance, setup.tenant, &setup.alice.to_string(), Kind::Erase, WHO, now)
        .await
        .unwrap();
    run(&setup.privacy, now).await;
    assert_eq!(setup.privacy.request_view(id).await.unwrap().state, State::Done);

    // The events written before are unchanged, byte for byte; new ones say only that it happened.
    let after = stored(&pool).await;
    assert_eq!(after[..before.len()], before[..]);
    assert!(after.iter().all(|payload| !personal(payload)));
    // Their sealed members are gone with the key: they read as erased, and the account still loads.
    let aggregate = AggregateId::new(setup.instance, "account", setup.alice.to_string());
    let events = setup.identity.events().events(&aggregate).await.unwrap();
    assert_eq!(events[0].payload["address"], serde_json::json!({ "erased": true }));
    let added = AccountEvent::decode(&events[0].event_type, events[0].revision, events[0].payload.clone()).unwrap();
    assert!(matches!(added, AccountEvent::Added { address, .. } if address.as_str() == ERASED_ADDRESS));
    let loaded = setup.identity.events().load::<Account>(setup.instance, &setup.alice.to_string()).await.unwrap();
    assert!(loaded.state.exists && !loaded.state.active && loaded.state.display_name.is_empty());
    // The read models hold nothing of the person.
    let account = setup.identity.account(setup.alice).await.unwrap();
    assert!(!account.active && account.display_name.is_empty() && !personal(&account.address));
    let addresses = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM addresses WHERE account_id = $1"#, setup.alice)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(addresses, 0);
    let payloads = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM privacy_payloads WHERE subject = $1"#,
        setup.alice.to_string()
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payloads, 0);
    // The record names the subject only by its keyed hash.
    let records = setup.privacy.records(setup.instance, setup.tenant).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].erased, ["account"]);
    assert!(!records[0].subject_hash.contains(&setup.alice.simple().to_string()));
    // The address is free again for someone else.
    let bob =
        setup.identity.add_account(setup.tenant, &Address::parse("alice@firma.de").unwrap(), "Bob", WHO).await.unwrap();
    assert_eq!(setup.identity.account(bob).await.unwrap().address, "alice@firma.de");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_restricts_until_it_is_lifted(pool: PgPool) {
    let setup = setup(&pool, 0).await;
    let hold = Hold { covers: Covers::Subject(setup.alice.to_string()), reason: "a dispute".into(), end: None };
    let hold = setup.privacy.set_hold(setup.instance, setup.tenant, &hold, WHO).await.unwrap();
    let now = Timestamp::now();
    let id = setup
        .privacy
        .request(setup.instance, setup.tenant, &setup.alice.to_string(), Kind::Erase, WHO, now)
        .await
        .unwrap();
    run(&setup.privacy, now).await;
    assert_eq!(setup.privacy.request_view(id).await.unwrap().state, State::Restricted);
    // Restricted: the account cannot log in, but nothing is erased.
    let account = setup.identity.account(setup.alice).await.unwrap();
    assert!(!account.active);
    assert_eq!(account.display_name, "Alice Pleasance Liddell");

    setup.privacy.lift_hold(setup.instance, setup.tenant, hold, WHO).await.unwrap();
    run(&setup.privacy, now).await;
    assert_eq!(setup.privacy.request_view(id).await.unwrap().state, State::Done);
    assert!(setup.identity.account(setup.alice).await.unwrap().display_name.is_empty());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_erasure_is_withdrawn_in_its_grace_period(pool: PgPool) {
    let setup = setup(&pool, 14).await;
    let now = Timestamp::now();
    let id = setup
        .privacy
        .request(setup.instance, setup.tenant, &setup.alice.to_string(), Kind::Erase, WHO, now)
        .await
        .unwrap();
    run(&setup.privacy, now).await;
    let waiting = setup.privacy.request_view(id).await.unwrap();
    assert_eq!(waiting.state, State::Waiting);
    assert!(waiting.grace_ends.unwrap() > now + SignedDuration::from_hours(13 * 24));
    assert!(!setup.identity.account(setup.alice).await.unwrap().active);

    setup.privacy.withdraw(setup.instance, setup.tenant, id, WHO).await.unwrap();
    assert_eq!(setup.privacy.request_view(id).await.unwrap().state, State::Withdrawn);
    let account = setup.identity.account(setup.alice).await.unwrap();
    assert!(account.active);
    assert_eq!(account.display_name, "Alice Pleasance Liddell");
    // Once erasing has begun, it cannot be withdrawn.
    let id = setup
        .privacy
        .request(setup.instance, setup.tenant, &setup.alice.to_string(), Kind::Erase, WHO, now)
        .await
        .unwrap();
    run(&setup.privacy, now).await;
    run(&setup.privacy, now + SignedDuration::from_hours(15 * 24)).await;
    assert_eq!(setup.privacy.request_view(id).await.unwrap().state, State::Done);
    assert!(setup.privacy.withdraw(setup.instance, setup.tenant, id, WHO).await.is_err());
}

/// Deactivated by an administrator and restricted by a request are two things: ending one leaves the other.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_restriction_and_a_deactivation_end_on_their_own(pool: PgPool) {
    let setup = setup(&pool, 14).await;
    let (identity, alice) = (&setup.identity, setup.alice);
    let active = async || {
        let loaded = identity.events().load::<Account>(setup.instance, &alice.to_string()).await.unwrap();
        let shown = identity.account(alice).await.unwrap().active;
        assert_eq!(shown, loaded.state.active, "the read model says what the events say");
        shown
    };
    let request = async |kind| {
        let now = Timestamp::now();
        setup.privacy.request(setup.instance, setup.tenant, &alice.to_string(), kind, WHO, now).await.unwrap();
        run(&setup.privacy, now).await;
    };

    // Deactivated before the restriction: lifting it does not let the account in again.
    identity.set_account_active(alice, false, WHO).await.unwrap();
    request(Kind::Restrict).await;
    request(Kind::Release).await;
    assert!(!active().await, "an administrator deactivated it");
    identity.set_account_active(alice, true, WHO).await.unwrap();
    assert!(active().await);

    // Deactivated while restricted: the same.
    request(Kind::Restrict).await;
    assert!(!active().await);
    identity.set_account_active(alice, false, WHO).await.unwrap();
    request(Kind::Release).await;
    assert!(!active().await, "an administrator deactivated it meanwhile");

    // Reactivated while restricted: it stays restricted, and is active once that ends.
    request(Kind::Restrict).await;
    identity.set_account_active(alice, true, WHO).await.unwrap();
    assert!(!active().await, "an administrator does not lift a restriction");
    request(Kind::Release).await;
    assert!(active().await);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_export_checks_against_its_manifest(pool: PgPool) {
    let setup = setup(&pool, 0).await;
    let now = Timestamp::now();
    let id = setup
        .privacy
        .request(setup.instance, setup.tenant, &setup.alice.to_string(), Kind::Export, WHO, now)
        .await
        .unwrap();
    run(&setup.privacy, now).await;
    let request = setup.privacy.request_view(id).await.unwrap();
    assert_eq!(request.state, State::Done);
    let archive = setup.privacy.export_archive(id, now).await.unwrap();
    let manifest = kernoid_privacy::archive::verify(&archive).unwrap();
    // The request names the manifest by its hash.
    assert_eq!(
        request.export_manifest.as_deref(),
        Some(kernoid_privacy::erasable::hash_hex(&manifest.to_canonical()).as_str())
    );
    let paths: Vec<&str> = manifest.entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(paths, ["identity/account.json", "identity/events.json"]);
    let entries = kernoid_privacy::zip::read::entries(&archive).unwrap();
    let account: serde_json::Value = serde_json::from_slice(&entries[0].content).unwrap();
    assert_eq!(account["primary_address"], "alice@firma.de");
    assert_eq!(account["addresses"], serde_json::json!(["a.liddell@firma.de", "alice@firma.de"]));
    // The events as they read, opened.
    let events = String::from_utf8(entries[1].content.clone()).unwrap();
    assert!(events.contains("Alice Pleasance Liddell"));
    // The link expires.
    assert!(setup.privacy.export_archive(id, now + SignedDuration::from_hours(8 * 24)).await.is_err());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_restore_is_erased_again(pool: PgPool) {
    let setup = setup(&pool, 0).await;
    let subject = setup.alice.to_string();
    // What a backup taken now would bring back.
    let keys = sqlx::query!(
        "SELECT instance_id, subject, number, owner, tenant_key, sealed FROM privacy_subject_keys WHERE subject = $1",
        subject
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let payloads =
        sqlx::query!("SELECT instance_id, hash, subject, sealed FROM privacy_payloads WHERE subject = $1", subject)
            .fetch_all(&pool)
            .await
            .unwrap();
    let now = Timestamp::now();
    setup.privacy.request(setup.instance, setup.tenant, &subject, Kind::Erase, WHO, now).await.unwrap();
    run(&setup.privacy, now).await;

    // The restore: the keys and payloads are back, and nothing says the subject was erased.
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
    for payload in payloads {
        sqlx::query!(
            "INSERT INTO privacy_payloads (instance_id, hash, subject, sealed) VALUES ($1, $2, $3, $4)",
            payload.instance_id,
            payload.hash,
            payload.subject,
            payload.sealed,
        )
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query!("DELETE FROM privacy_erased").execute(&pool).await.unwrap();
    let aggregate = AggregateId::new(setup.instance, "account", subject.clone());
    let events = setup.identity.events().events(&aggregate).await.unwrap();
    assert_eq!(events[0].payload["address"], "alice@firma.de", "the restore brought it back");

    // The list in object storage erases it again, and a request carries it through every holder.
    assert_eq!(setup.privacy.apply_erased_list(now).await.unwrap(), 1);
    let events = setup.identity.events().events(&aggregate).await.unwrap();
    assert_eq!(events[0].payload["address"], serde_json::json!({ "erased": true }));
    run(&setup.privacy, now).await;
    let requests = setup.privacy.requests(setup.instance, setup.tenant).await.unwrap();
    assert!(requests.iter().all(|request| request.state == State::Done));
    assert_eq!(setup.privacy.apply_erased_list(now).await.unwrap(), 0);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn events_written_before_are_sealed_by_the_migration(pool: PgPool) {
    // A store without erasure writes as kernoid did before: in the clear.
    let plain = Identity::new(EventStore::new(pool.clone()));
    let (instance, tenant) = tenant_with(&plain, "login.firma.de", &["firma.de"]).await;
    let alice =
        plain.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice Liddell", WHO).await.unwrap();
    plain.rename_account(alice, "Alice Pleasance Liddell", WHO).await.unwrap();
    // And an event of the first revision of `account.added`, from before services (KPR 0003): inserted as written then.
    let bob = Uuid::now_v7();
    sqlx::query!(
        "INSERT INTO events (instance_id, owner, aggregate_type, aggregate_id, sequence, event_type, revision, payload,
                             creator)
         VALUES ($1, $2, 'account', $3, 1, 'account.added', 1, $4, 'operator')",
        instance,
        tenant,
        bob.to_string(),
        serde_json::json!({ "address": "bob@firma.de", "display_name": "Bob Liddell" }),
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(stored(&pool).await.iter().any(|payload| personal(payload)));

    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let erasure = kernoid_platform::privacy::erasure(pool.clone(), main.clone());
    let done = migrate(&pool, erasure.as_ref()).await.unwrap();
    assert_eq!(done.rewritten, 3);
    let after = stored(&pool).await;
    assert!(after.iter().all(|payload| !personal(payload)), "{after:?}");
    let revisions = sqlx::query_scalar!(
        "SELECT revision FROM events WHERE aggregate_type = 'account' AND event_type = 'account.added' ORDER BY position"
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(revisions, [3, 3]);

    // Readers with the keys see what was written, upcast.
    let identity = Identity::with_secrets(EventStore::new(pool.clone()), main);
    assert_eq!(identity.account(alice).await.unwrap().display_name, "Alice Pleasance Liddell");
    let bob = identity.events().load::<Account>(instance, &bob.to_string()).await.unwrap().state;
    assert_eq!(bob.display_name, "Bob Liddell");
    assert_eq!(bob.primary.unwrap().as_str(), "bob@firma.de");
    assert_eq!(bob.services.len(), 2, "revision 1 gets the service mail, and with it calendars");

    // The append-only trigger is back, and a second run changes nothing.
    assert!(sqlx::query!("UPDATE events SET creator = 'x'").execute(&pool).await.is_err());
    assert_eq!(migrate(&pool, erasure.as_ref()).await.unwrap().rewritten, 0);
    assert_eq!(stored(&pool).await, after);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn who_consented_for_someone_goes_with_their_erasure(pool: PgPool) {
    let setup = setup(&pool, 0).await;
    let texts = [("de".to_owned(), "Wir zeigen dein Foto im Verzeichnis.".to_owned())].into();
    let version = setup
        .privacy
        .publish_consent_text(setup.instance, setup.tenant, "photo", texts, vec!["account".into()], WHO)
        .await
        .unwrap();
    assert_eq!(version, 1);
    let subject = setup.alice.to_string();
    let privacy = &setup.privacy;
    privacy
        .decide_consent(setup.instance, setup.tenant, &subject, "photo", 1, true, Some("Lorina Liddell"), WHO)
        .await
        .unwrap();
    // A version that does not exist is refused.
    assert!(privacy.decide_consent(setup.instance, setup.tenant, &subject, "photo", 2, true, None, WHO).await.is_err());
    let decisions = privacy.consents(setup.instance, &subject).await.unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].by.as_deref(), Some("Lorina Liddell"));
    assert!(kernoid_privacy::consent::agreed(&decisions, &subject, "photo", 1, Timestamp::now()));
    let raw: Vec<String> =
        sqlx::query_scalar!(r#"SELECT payload::text AS "p!" FROM events WHERE aggregate_type = 'privacy_consent'"#)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(raw.iter().all(|payload| !payload.contains("Lorina")));

    let now = Timestamp::now();
    privacy.request(setup.instance, setup.tenant, &subject, Kind::Erase, WHO, now).await.unwrap();
    run(privacy, now).await;
    // The decision stays as a fact; who gave it for her is gone.
    let decisions = privacy.consents(setup.instance, &subject).await.unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].by, None);
}

/// Two things keep an account out of use: taking one back leaves the other (KPR 0020, 5.3).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn restrictions_are_counted(pool: PgPool) {
    let setup = setup(&pool, 30).await;
    let (privacy, subject) = (&setup.privacy, setup.alice.to_string());
    let now = Timestamp::now();
    let ask = async |kind| {
        let id = privacy.request(setup.instance, setup.tenant, &subject, kind, WHO, now).await.unwrap();
        run(privacy, now).await;
        id
    };
    let active = async || setup.identity.account(setup.alice).await.unwrap().active;
    let restricted = async || privacy.restricted(setup.instance, setup.tenant, &subject).await.unwrap();

    // Restricted, then to be erased, then not after all: still restricted.
    ask(Kind::Restrict).await;
    assert!(restricted().await && !active().await);
    let erasure = ask(Kind::Erase).await;
    assert_eq!(privacy.request_view(erasure).await.unwrap().state, State::Waiting);
    privacy.withdraw(setup.instance, setup.tenant, erasure, WHO).await.unwrap();
    assert!(restricted().await && !active().await, "withdrawing the erasure lifted the restriction");
    ask(Kind::Release).await;
    assert!(!restricted().await && active().await);

    // The other way round: the restriction is lifted while an erasure waits.
    let erasure = ask(Kind::Erase).await;
    ask(Kind::Restrict).await;
    ask(Kind::Release).await;
    assert!(restricted().await && !active().await, "lifting the restriction lifted the erasure's");
    privacy.withdraw(setup.instance, setup.tenant, erasure, WHO).await.unwrap();
    assert!(!restricted().await && active().await);
}

/// Who cannot be asked for: what is no person, whoever is in another tenant, the last who can administer – and it is
/// asked again when the time has come, for much may change in a period of grace.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_erasure_is_refused_where_it_would_hit_others(pool: PgPool) {
    use kernoid_accounts::role::{Principal, Role};
    let setup = setup(&pool, 30).await;
    let (identity, privacy) = (&setup.identity, &setup.privacy);
    let now = Timestamp::now();
    let ask = async |tenant, account: Uuid| {
        privacy.request(setup.instance, tenant, &account.to_string(), Kind::Erase, WHO, now).await
    };
    let info = Address::parse("info@firma.de").unwrap();
    let shared = identity.add_shared_mailbox(setup.tenant, &info, "Info", WHO).await.unwrap();
    let drive = identity.add_drive(setup.tenant, "Team", WHO).await.unwrap();
    let service = identity.add_service(setup.tenant, "Backup", WHO).await.unwrap();
    for account in [shared, drive, service, Uuid::now_v7()] {
        assert!(ask(setup.tenant, account).await.is_err());
    }
    let other = identity.add_tenant(setup.instance, "Other", WHO).await.unwrap();
    assert!(ask(other, setup.alice).await.is_err());

    // Alice becomes the only administrator after she asked: her erasure waits, with the reason, and nothing is gone.
    let request = ask(setup.tenant, setup.alice).await.unwrap();
    run(privacy, now).await;
    let admin = Role::parse("tenant_admin").unwrap();
    // A restricted account is no administrator who counts; the role itself may be given.
    identity.grant_role(setup.tenant, Principal::Account(setup.alice), &admin, WHO).await.unwrap();
    let bob = identity.add_account(setup.tenant, &Address::parse("bob@firma.de").unwrap(), "Bob", WHO).await.unwrap();
    identity.grant_role(setup.tenant, Principal::Account(bob), &admin, WHO).await.unwrap();
    // Bob is the last active one now: his is refused, hers is not.
    assert!(ask(setup.tenant, bob).await.is_err());
    run(privacy, now + SignedDuration::from_hours(31 * 24)).await;
    assert_eq!(privacy.request_view(request).await.unwrap().state, State::Done);
    assert!(identity.account(bob).await.unwrap().active);

    // Nobody is erased twice, and an erased account joins nothing.
    assert!(ask(setup.tenant, setup.alice).await.is_err());
    let group = identity.add_group(setup.tenant, "Team", WHO).await.unwrap();
    assert!(identity.add_group_member(setup.tenant, group, setup.alice, WHO).await.is_err());
}
