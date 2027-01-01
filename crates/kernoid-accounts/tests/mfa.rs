// SPDX-License-Identifier: AGPL-3.0-or-later
//! TOTP and passkeys against PostgreSQL; set `DATABASE_URL` as for the other crates' tests. Passkeys are made by
//! kernoid's software passkey (`passkey::soft`).

mod common;

/// The software passkey, compiled from its source here: the crate's feature `soft-passkey` would need a
/// dev-dependency of the crate on itself, which links it twice. `super::webauthn` in `soft.rs` is the crate's
/// (imported below).
#[path = "../src/passkey/soft.rs"]
#[allow(dead_code, reason = "the crate's own tests use the rest")]
mod soft;

use aws_lc_rs::hmac;
use common::{WHO, tenant_with};
use kernoid_accounts::passkey::webauthn;
use kernoid_accounts::{
    Address, Identity, IdentityError,
    passkey::{
        RelyingParty,
        webauthn::{EDDSA, ES256},
    },
    policies::PolicyScope,
    role::{Principal, Role},
    session::{ClientMeta, FAILURES_PER_NAME},
};
use kernoid_store::events::EventStore;
use kernoid_store::{MainKeys, crypto::Key};
use serde_json::Value;
use soft::SoftPasskey;
use sqlx::PgPool;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

struct Setup {
    identity: Identity,
    instance: Uuid,
    account: Uuid,
    token: String,
}

async fn setup(pool: &PgPool) -> Setup {
    let identity =
        Identity::with_secrets(EventStore::new(pool.clone()), MainKeys::new(Key::random().unwrap(), Vec::new()));
    let (instance, tenant) = tenant_with(&identity, "login.firma.de", &["firma.de"]).await;
    let account = identity.add_account(tenant, &Address::parse("alice@firma.de").unwrap(), "Alice", WHO).await.unwrap();
    identity.set_password(account, PASSWORD, WHO).await.unwrap();
    let token = identity
        .create_session(instance, "alice@firma.de", PASSWORD, None, &ClientMeta::default())
        .await
        .unwrap()
        .token;
    Setup { identity, instance, account, token }
}

/// The code an app would show, `offset` steps from now.
fn totp(secret: &str, offset: i64) -> String {
    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buffer, mut bits, mut key) = (0u32, 0, Vec::new());
    for c in secret.chars() {
        buffer = (buffer << 5) | ALPHABET.find(c).unwrap() as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((buffer >> bits) as u8);
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 30;
    let step = (now as i64 + offset) as u64;
    let mac = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key), &step.to_be_bytes());
    let mac = mac.as_ref();
    let at = usize::from(mac[19] & 0x0f);
    let value = u32::from_be_bytes([mac[at] & 0x7f, mac[at + 1], mac[at + 2], mac[at + 3]]) % 1_000_000;
    format!("{value:06}")
}

async fn make_old(pool: &PgPool) {
    sqlx::query!("UPDATE sessions SET created_at = now() - interval '20 minutes'").execute(pool).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn totp_from_setup_to_check(pool: PgPool) {
    let s = setup(&pool).await;
    let proposal = s.identity.start_totp(s.instance, &s.token, "kernoid").await.unwrap();
    assert_eq!(proposal.secret.len(), 32);
    assert!(proposal.uri.starts_with("otpauth://totp/kernoid%3Aalice%40firma.de?secret="), "{}", proposal.uri);
    // The QR code is an SVG image the login UI shows as it is.
    let svg = proposal.qr_code.strip_prefix("data:image/svg+xml;base64,").expect("a data URL");
    let svg = kernoid_codec::base64::STANDARD.decode(svg).unwrap();
    let svg = String::from_utf8(svg).unwrap();
    assert!(svg.contains("<svg") && svg.contains("<path") && !svg.contains("<script"), "{svg}");

    assert!(matches!(s.identity.confirm_totp(s.instance, &s.token, "000000").await, Err(IdentityError::InvalidCode)));
    s.identity.confirm_totp(s.instance, &s.token, &totp(&proposal.secret, 0)).await.unwrap();
    assert!(s.identity.session(s.instance, &s.token).await.unwrap().checks.contains(&"totp".to_owned()));
    assert!(matches!(
        s.identity.start_totp(s.instance, &s.token, "kernoid").await.map_err(IdentityError::into_cause),
        Err(IdentityError::Exists(_))
    ));

    // Every code works once; the next step's code works, an earlier one no longer.
    let current = totp(&proposal.secret, 0);
    assert!(matches!(s.identity.check_totp(s.instance, &s.token, &current).await, Err(IdentityError::InvalidCode)));
    s.identity.check_totp(s.instance, &s.token, &totp(&proposal.secret, 1)).await.unwrap();
    assert!(matches!(
        s.identity.check_totp(s.instance, &s.token, &totp(&proposal.secret, -1)).await,
        Err(IdentityError::InvalidCode)
    ));

    // The secret is sealed: neither in the table in clear nor in any event.
    let stored: Vec<u8> = sqlx::query_scalar!("SELECT secret_sealed FROM account_totp").fetch_one(&pool).await.unwrap();
    let decoded = {
        let mut out = Vec::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for c in proposal.secret.chars() {
            buffer = (buffer << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".find(c).unwrap() as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((buffer >> bits) as u8);
            }
        }
        out
    };
    assert!(!stored.windows(decoded.len()).any(|window| window == decoded.as_slice()));
    let payloads: Vec<String> =
        sqlx::query_scalar!(r#"SELECT payload::text AS "p!" FROM events"#).fetch_all(&pool).await.unwrap();
    assert!(payloads.iter().all(|payload| !payload.contains(&proposal.secret)));
    let types: Vec<String> =
        sqlx::query_scalar!("SELECT event_type FROM events WHERE aggregate_type = 'session' ORDER BY position")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(types, ["session.created", "session.checked"], "checking totp again records nothing new");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn totp_needs_a_recent_login_and_limits_guesses(pool: PgPool) {
    let s = setup(&pool).await;
    let proposal = s.identity.start_totp(s.instance, &s.token, "kernoid").await.unwrap();
    s.identity.confirm_totp(s.instance, &s.token, &totp(&proposal.secret, 0)).await.unwrap();

    for _ in 0..FAILURES_PER_NAME {
        let _ = s.identity.check_totp(s.instance, &s.token, "123456").await;
    }
    assert!(matches!(
        s.identity.check_totp(s.instance, &s.token, &totp(&proposal.secret, 1)).await,
        Err(IdentityError::TooManyAttempts { .. })
    ));

    make_old(&pool).await;
    assert!(matches!(s.identity.remove_totp(s.instance, &s.token).await, Err(IdentityError::RecentLoginRequired)));
    assert!(matches!(
        s.identity.start_passkey_registration(&rp(), s.instance, &s.token).await,
        Err(IdentityError::RecentLoginRequired)
    ));

    let fresh =
        s.identity.create_session(s.instance, "alice@firma.de", PASSWORD, None, &ClientMeta::default()).await.unwrap();
    assert!(matches!(s.identity.remove_totp(s.instance, &fresh.token).await, Err(IdentityError::MfaRequired)));
    sqlx::query!("DELETE FROM login_failures").execute(&pool).await.unwrap();
    s.identity.check_totp(s.instance, &fresh.token, &totp(&proposal.secret, 1)).await.unwrap();
    s.identity.remove_totp(s.instance, &fresh.token).await.unwrap();
    assert!(matches!(s.identity.check_totp(s.instance, &fresh.token, "123456").await, Err(IdentityError::Refused(_))));
}

fn rp() -> RelyingParty {
    RelyingParty {
        id: "login.firma.de".into(),
        origins: vec!["https://login.firma.de".parse().unwrap()],
        name: "Firma".into(),
    }
}

const ORIGIN: &str = "https://login.firma.de";

/// Registers a passkey with the software passkey.
async fn register(s: &Setup, authenticator: &mut SoftPasskey) {
    let challenge = s.identity.start_passkey_registration(&rp(), s.instance, &s.token).await.unwrap();
    let answer = authenticator.register(ORIGIN, &challenge.options);
    s.identity
        .finish_passkey_registration(&rp(), s.instance, &s.token, &challenge.id, "Laptop", &answer)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn passkeys_register_and_check(pool: PgPool) {
    let s = setup(&pool).await;
    let mut authenticator = SoftPasskey::new(ES256);
    register(&s, &mut authenticator).await;
    let listed = s.identity.passkeys(s.instance, &s.token).await.unwrap();
    assert_eq!((listed.len(), listed[0].name.as_str()), (1, "Laptop"));

    let challenge = s.identity.start_passkey_check(&rp(), s.instance, &s.token).await.unwrap();
    let answer = authenticator.authenticate(ORIGIN, &challenge.options);
    let session = s.identity.finish_passkey_check(&rp(), s.instance, &s.token, &challenge.id, &answer).await.unwrap();
    assert_eq!(session.checks, ["password", "passkey"]);
    // A challenge is used once.
    assert!(matches!(
        s.identity.finish_passkey_check(&rp(), s.instance, &s.token, &challenge.id, &answer).await,
        Err(IdentityError::PasskeyRejected)
    ));
    // Another origin – a phishing page – does not pass.
    let challenge = s.identity.start_passkey_check(&rp(), s.instance, &s.token).await.unwrap();
    let answer = authenticator.authenticate("https://login.firma.de.evil.example", &challenge.options);
    assert!(matches!(
        s.identity.finish_passkey_check(&rp(), s.instance, &s.token, &challenge.id, &answer).await,
        Err(IdentityError::PasskeyRejected)
    ));
    // Another account's passkey – a user handle that is not this account – does not pass either.
    let challenge = s.identity.start_passkey_check(&rp(), s.instance, &s.token).await.unwrap();
    authenticator.set_user_handle(Some(Uuid::now_v7().as_bytes().to_vec()));
    let answer = authenticator.authenticate(ORIGIN, &challenge.options);
    assert!(matches!(
        s.identity.finish_passkey_check(&rp(), s.instance, &s.token, &challenge.id, &answer).await,
        Err(IdentityError::PasskeyRejected)
    ));
    authenticator.set_user_handle(Some(s.account.as_bytes().to_vec()));

    let id = listed[0].id;
    s.identity.remove_passkey(s.instance, &s.token, id).await.unwrap();
    assert!(s.identity.passkeys(s.instance, &s.token).await.unwrap().is_empty());
    assert!(matches!(
        s.identity.start_passkey_check(&rp(), s.instance, &s.token).await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
}

/// Where only passkeys are allowed, the last administrator with one keeps it (KPR 0027, 5.3).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_last_allowed_way_of_an_administrator_stays(pool: PgPool) {
    let s = setup(&pool).await;
    let tenant = s.identity.account(s.account).await.unwrap().tenant;
    s.identity.grant_role(tenant, Principal::Account(s.account), &Role::tenant_admin(), WHO).await.unwrap();
    let mut authenticator = SoftPasskey::new(ES256);
    register(&s, &mut authenticator).await;
    let id = s.identity.passkeys(s.instance, &s.token).await.unwrap()[0].id;
    let only = Value::from(vec!["passkey"]);
    let scope = PolicyScope::Tenant(tenant, None);
    s.identity.set_policy(scope, "login.methods", Some(&only), WHO).await.unwrap();
    assert!(s.identity.remove_passkey(s.instance, &s.token, id).await.is_err());
    assert_eq!(s.identity.passkeys(s.instance, &s.token).await.unwrap().len(), 1);
    s.identity.set_policy(scope, "login.methods", None, WHO).await.unwrap();
    s.identity.remove_passkey(s.instance, &s.token, id).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn passkey_login_without_password_or_address(pool: PgPool) {
    let s = setup(&pool).await;
    let mut authenticator = SoftPasskey::new(EDDSA);
    register(&s, &mut authenticator).await;

    let login = |authenticator: &mut SoftPasskey, options: Value, user: Uuid| {
        // A discoverable passkey: the device knows its credential and sends the user handle it was registered with.
        assert_eq!(
            options["publicKey"]["allowCredentials"],
            serde_json::json!([]),
            "nothing tells which accounts exist"
        );
        authenticator.set_user_handle(Some(user.as_bytes().to_vec()));
        authenticator.authenticate(ORIGIN, &options)
    };

    let challenge = s.identity.start_passkey_login(&rp(), s.instance, &ClientMeta::default()).await.unwrap();
    let answer = login(&mut authenticator, challenge.options, s.account);
    let created = s
        .identity
        .finish_passkey_login(&rp(), s.instance, &challenge.id, &answer, None, &ClientMeta::default())
        .await
        .unwrap();
    assert_eq!(created.account.id, s.account);
    let session = s.identity.session(s.instance, &created.token).await.unwrap();
    assert_eq!(session.checks, ["passkey"]);

    // A handle that does not belong to the credential: refused.
    let challenge = s.identity.start_passkey_login(&rp(), s.instance, &ClientMeta::default()).await.unwrap();
    let answer = login(&mut authenticator, challenge.options, Uuid::now_v7());
    assert!(matches!(
        s.identity.finish_passkey_login(&rp(), s.instance, &challenge.id, &answer, None, &ClientMeta::default()).await,
        Err(IdentityError::PasskeyRejected)
    ));

    // An operator resets the second factors of someone who lost their device.
    s.identity.reset_second_factors(s.account, "operator").await.unwrap();
    assert!(matches!(s.identity.session(s.instance, &created.token).await, Err(IdentityError::InvalidSession)));
    assert!(s.identity.passkeys(s.instance, &password_session(&s).await).await.unwrap().is_empty());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn recovery_codes_work_once(pool: PgPool) {
    let s = setup(&pool).await;
    let codes = s.identity.generate_recovery_codes(s.instance, &s.token).await.unwrap();
    assert_eq!(codes.len(), 10);
    assert_eq!(s.identity.second_factors(s.instance, &s.token).await.unwrap().recovery_codes_left, 10);

    // As typed from paper: upper case, spaces instead of dashes.
    let typed = codes[0].to_uppercase().replace('-', " ");
    let session = s.identity.check_recovery_code(s.instance, &s.token, &typed).await.unwrap();
    assert_eq!(session.checks, ["password", "recovery"]);
    assert!(matches!(
        s.identity.check_recovery_code(s.instance, &s.token, &codes[0]).await,
        Err(IdentityError::InvalidCode)
    ));
    assert_eq!(s.identity.second_factors(s.instance, &s.token).await.unwrap().recovery_codes_left, 9);

    // New codes replace all earlier ones.
    let fresh = s.identity.generate_recovery_codes(s.instance, &s.token).await.unwrap();
    assert!(matches!(
        s.identity.check_recovery_code(s.instance, &s.token, &codes[1]).await,
        Err(IdentityError::InvalidCode)
    ));
    s.identity.check_recovery_code(s.instance, &s.token, &fresh[1]).await.unwrap();

    // Only hashes are stored, and no code is in an event.
    let payloads: Vec<String> =
        sqlx::query_scalar!(r#"SELECT payload::text AS "p!" FROM events"#).fetch_all(&pool).await.unwrap();
    assert!(fresh.iter().all(|code| payloads.iter().all(|payload| !payload.contains(code.as_str()))));
    let stored: Vec<Vec<u8>> =
        sqlx::query_scalar!("SELECT code_hash FROM account_recovery_codes").fetch_all(&pool).await.unwrap();
    assert!(stored.iter().all(|hash| hash.len() == 32));

    // Guessing is limited, and an operator's reset removes the codes.
    for _ in 0..FAILURES_PER_NAME {
        let _ = s.identity.check_recovery_code(s.instance, &s.token, "aaaa-bbbb-cccc-dddd").await;
    }
    assert!(matches!(
        s.identity.check_recovery_code(s.instance, &s.token, &fresh[2]).await,
        Err(IdentityError::TooManyAttempts { .. })
    ));
    s.identity.reset_second_factors(s.account, "operator").await.unwrap();
    let token = password_session(&s).await;
    assert_eq!(s.identity.second_factors(s.instance, &token).await.unwrap().recovery_codes_left, 0);

    make_old(&pool).await;
    assert!(matches!(
        s.identity.generate_recovery_codes(s.instance, &token).await,
        Err(IdentityError::RecentLoginRequired)
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn tenants_can_require_a_second_factor(pool: PgPool) {
    let s = setup(&pool).await;
    let tenant = s.identity.account(s.account).await.unwrap().tenant;
    assert!(!s.identity.tenant_requires_mfa(tenant).await.unwrap());
    s.identity.set_tenant_mfa_required(s.instance, tenant, true, WHO).await.unwrap();
    s.identity.set_tenant_mfa_required(s.instance, tenant, true, WHO).await.unwrap();
    assert!(s.identity.tenant_requires_mfa(tenant).await.unwrap());
    let events: i64 =
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM events WHERE event_type = 'tenant.mfa_requirement_set'"#)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(events, 1, "setting the same value again records nothing");
    assert!(kernoid_accounts::session::is_multi_factor(&["password".into(), "totp".into()]));
    assert!(kernoid_accounts::session::is_multi_factor(&["passkey".into()]));
    assert!(!kernoid_accounts::session::is_multi_factor(&["password".into()]));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_grace_period_gives_time_to_set_up_a_second_factor(pool: PgPool) {
    let s = setup(&pool).await;
    let tenant = s.identity.account(s.account).await.unwrap().tenant;
    s.identity.set_tenant_mfa_required(s.instance, tenant, true, WHO).await.unwrap();
    assert!(asked(&s).await);
    assert!(matches!(s.identity.admin(s.instance, &s.token, None).await, Err(IdentityError::MfaRequired)));

    assert!(s.identity.set_tenant_mfa_grace(s.instance, tenant, 366, WHO).await.is_err());
    s.identity.set_tenant_mfa_grace(s.instance, tenant, 14, WHO).await.unwrap();
    let status = s.identity.mfa_status(s.account).await.unwrap();
    let left = status.grace_until.expect("in the grace period") - jiff::Timestamp::now();
    assert!(
        status.required
            && left > jiff::SignedDuration::from_hours(24 * 13)
            && left <= jiff::SignedDuration::from_hours(24 * 14),
        "{left}"
    );
    assert!(!asked(&s).await);
    s.identity.admin(s.instance, &s.token, None).await.unwrap();
    let factors = s.identity.second_factors(s.instance, &s.token).await.unwrap();
    assert_eq!((factors.required, factors.setup_due), (true, status.grace_until));

    // Once the account has a second factor, it uses it: the grace period is over for it.
    let setup = s.identity.start_totp(s.instance, &s.token, "Firma").await.unwrap();
    s.identity.confirm_totp(s.instance, &s.token, &totp(&setup.secret, 0)).await.unwrap();
    assert_eq!(s.identity.mfa_status(s.account).await.unwrap().grace_until, None);
    assert!(asked(&s).await);

    // And it ends: requirement older than the grace period.
    s.identity.reset_second_factors(s.account, WHO).await.unwrap();
    sqlx::query!("UPDATE tenants SET mfa_required_since = now() - interval '15 days'").execute(&pool).await.unwrap();
    sqlx::query!("UPDATE accounts SET created_at = now() - interval '15 days'").execute(&pool).await.unwrap();
    assert!(asked(&s).await);
}

/// Whether a login with the password alone is asked for a second factor.
async fn asked(s: &Setup) -> bool {
    s.identity.asks_factor(s.account, &["password".into()], false).await.unwrap()
}

/// A session with the password alone.
async fn password_session(s: &Setup) -> String {
    let client = ClientMeta::default();
    s.identity.create_session(s.instance, "alice@firma.de", PASSWORD, None, &client).await.unwrap().token
}

/// Whoever knows only the password of an account with a second factor changes nothing about how it logs in – and so
/// cannot make a factor of their own.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_password_alone_changes_no_factors_of_an_account_that_has_one(pool: PgPool) {
    fn refused<T: std::fmt::Debug>(what: &str, answer: Result<T, IdentityError>) {
        assert!(matches!(answer, Err(IdentityError::MfaRequired)), "{what}: {answer:?}");
    }
    let s = setup(&pool).await;
    let (identity, instance) = (&s.identity, s.instance);
    // The first factor, and all that follows it in the same session, with the password alone.
    let proposal = identity.start_totp(instance, &s.token, "kernoid").await.unwrap();
    let mut authenticator = SoftPasskey::new(ES256);
    identity.confirm_totp(instance, &s.token, &totp(&proposal.secret, 0)).await.unwrap();
    let codes = identity.generate_recovery_codes(instance, &s.token).await.unwrap();
    register(&s, &mut authenticator).await;
    let passkey = identity.passkeys(instance, &s.token).await.unwrap()[0].id;
    let idp = Uuid::now_v7();

    let thief = password_session(&s).await;
    let token = thief.as_str();
    refused("recovery codes", identity.generate_recovery_codes(instance, token).await);
    refused("start TOTP", identity.start_totp(instance, token, "kernoid").await);
    refused("confirm TOTP", identity.confirm_totp(instance, token, "123456").await);
    refused("remove TOTP", identity.remove_totp(instance, token).await);
    refused("start a passkey", identity.start_passkey_registration(&rp(), instance, token).await);
    let nothing = serde_json::json!({});
    refused(
        "finish a passkey",
        identity.finish_passkey_registration(&rp(), instance, token, "wac1.x", "Mine", &nothing).await,
    );
    refused("remove a passkey", identity.remove_passkey(instance, token, passkey).await);
    refused("unlink", identity.unlink_own(instance, token, idp, "alice").await);
    refused("app password", identity.add_own_app_password(instance, token, "Mail").await);
    refused(
        "password",
        identity
            .change_own_password(
                instance,
                token,
                PASSWORD,
                "another long password",
                kernoid_accounts::account::Keep::default(),
            )
            .await,
    );

    // Nothing was replaced: the codes from before still pass, and then all of it is open.
    let checked = identity.check_recovery_code(instance, token, &codes[0]).await.unwrap();
    assert_eq!(checked.checks, ["password", "recovery"]);
    identity.generate_recovery_codes(instance, token).await.unwrap();
    identity.add_own_app_password(instance, token, "Mail").await.unwrap();
    identity.remove_totp(instance, token).await.unwrap();

    // A passkey alone counts as a factor the account has, too.
    let another = password_session(&s).await;
    refused("start TOTP beside a passkey", identity.start_totp(instance, &another, "kernoid").await);
    // Who lost everything is let in again by a reset, and starts over with the password.
    identity.reset_second_factors(s.account, WHO).await.unwrap();
    identity.start_totp(instance, &password_session(&s).await, "kernoid").await.unwrap();
}

/// An account that has a second factor is asked for it, also where nobody requires one: the password alone reaches
/// neither its data nor the account itself. What asks for the factor stays open, and what needs none: app passwords.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn whoever_has_a_second_factor_is_asked_for_it(pool: PgPool) {
    let s = setup(&pool).await;
    let (identity, instance) = (&s.identity, s.instance);
    let before = password_session(&s).await;
    identity.data_session(instance, &before).await.unwrap();
    identity.own_session(instance, &before).await.unwrap();
    let (_, app_password) = identity.add_own_app_password(instance, &before, "Mail").await.unwrap();

    let proposal = identity.start_totp(instance, &s.token, "kernoid").await.unwrap();
    identity.confirm_totp(instance, &s.token, &totp(&proposal.secret, 0)).await.unwrap();
    let password = vec!["password".to_owned()];
    let status = identity.mfa_status(s.account).await.unwrap();
    assert_eq!((status.required, status.has_factor, status.asks(&password, false)), (false, true, true));
    // The login it was set up in passed it; one from before did not.
    identity.data_session(instance, &s.token).await.unwrap();
    let weak = before.as_str();
    fn refused<T: std::fmt::Debug>(what: &str, answer: Result<T, IdentityError>) {
        assert!(matches!(answer, Err(IdentityError::MfaRequired)), "{what}: {answer:?}");
    }
    refused("data", identity.data_session(instance, weak).await);
    refused("administration", identity.admin(instance, weak, None).await);
    refused("settings", identity.settings_account(instance, weak, false).await);
    refused("sessions", identity.own_sessions(instance, weak).await);
    refused("passkeys", identity.passkeys(instance, weak).await);
    refused("app passwords", identity.own_app_passwords(instance, weak).await);

    identity.program_login("alice@firma.de", &app_password, None, &[], None).await.unwrap();
    let programs = identity.program_login("alice@firma.de", PASSWORD, None, &[], None).await;
    assert!(matches!(programs, Err(IdentityError::InvalidCredentials)), "{programs:?}");
    assert!(identity.second_factors(instance, weak).await.unwrap().totp);
    identity.check_totp(instance, weak, &totp(&proposal.secret, 1)).await.unwrap();
    identity.data_session(instance, weak).await.unwrap();

    // Without the factor, the password does again.
    identity.remove_totp(instance, weak).await.unwrap();
    identity.data_session(instance, &password_session(&s).await).await.unwrap();
}

/// A login at an identity provider is not asked for the account's own factor – unless somebody requires one, or it is to
/// change how the account logs in.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_provider_login_is_asked_only_where_a_factor_is_required(pool: PgPool) {
    let s = setup(&pool).await;
    let (identity, instance) = (&s.identity, s.instance);
    let proposal = identity.start_totp(instance, &s.token, "kernoid").await.unwrap();
    identity.confirm_totp(instance, &s.token, &totp(&proposal.secret, 0)).await.unwrap();
    let provider = async |multi_factor| {
        let client = ClientMeta::default();
        identity.create_external_session(instance, s.account, multi_factor, None, None, &client).await.unwrap().token
    };
    let (alone, strong) = (provider(false).await, provider(true).await);
    let told = async |token: &str| {
        let factors = identity.second_factors(instance, token).await.unwrap();
        (factors.needed, factors.can_add)
    };
    fn refused<T: std::fmt::Debug>(what: &str, answer: Result<T, IdentityError>) {
        assert!(matches!(answer, Err(IdentityError::MfaRequired)), "{what}: {answer:?}");
    }

    for token in [&alone, &strong] {
        identity.data_session(instance, token).await.unwrap();
        identity.own_session(instance, token).await.unwrap();
        // What lets somebody in changes only with the account's own factor, whatever the provider asked for.
        assert_eq!(told(token).await, (false, true));
        refused("TOTP", identity.remove_totp(instance, token).await);
        refused("a passkey", identity.start_passkey_registration(&rp(), instance, token).await);
        refused("recovery codes", identity.generate_recovery_codes(instance, token).await);
        refused("app password", identity.add_own_app_password(instance, token, "Mail").await);
        refused(
            "password",
            identity
                .change_own_password(
                    instance,
                    token,
                    PASSWORD,
                    "another long password",
                    kernoid_accounts::account::Keep::default(),
                )
                .await,
        );
    }

    let tenant = identity.account(s.account).await.unwrap().tenant;
    identity.set_tenant_mfa_required(instance, tenant, true, WHO).await.unwrap();
    refused("data", identity.data_session(instance, &alone).await);
    refused("settings", identity.own_session(instance, &alone).await);
    assert_eq!(told(&alone).await, (true, true));
    identity.data_session(instance, &strong).await.unwrap();

    identity.check_totp(instance, &alone, &totp(&proposal.secret, 1)).await.unwrap();
    assert_eq!(told(&alone).await, (false, false));
    identity.data_session(instance, &alone).await.unwrap();
    identity.add_own_app_password(instance, &alone, "Mail").await.unwrap();
    identity.remove_totp(instance, &alone).await.unwrap();
}

/// Administrators of their own account get no further with the password alone than anybody else.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_password_alone_administers_no_logins_of_its_own_account(pool: PgPool) {
    let s = setup(&pool).await;
    let (identity, instance) = (&s.identity, s.instance);
    let tenant = identity.account(s.account).await.unwrap().tenant;
    identity
        .grant_role(
            tenant,
            kernoid_accounts::role::Principal::Account(s.account),
            &"tenant_admin".parse().unwrap(),
            WHO,
        )
        .await
        .unwrap();
    let admin = identity.admin(instance, &s.token, None).await.unwrap();
    // Without a factor: as before.
    identity.admin_reset_second_factors(&admin, s.account).await.unwrap();
    // Let in just before the account got one: every change looks for itself.
    let password = password_session(&s).await;
    let thief = identity.admin(instance, &password, None).await.unwrap();
    let proposal = identity.start_totp(instance, &s.token, "kernoid").await.unwrap();
    identity.confirm_totp(instance, &s.token, &totp(&proposal.secret, 0)).await.unwrap();

    let again = identity.admin(instance, &password, None).await;
    assert!(matches!(again, Err(IdentityError::MfaRequired)));
    let reset = identity.admin_reset_second_factors(&thief, s.account).await;
    assert!(matches!(reset, Err(IdentityError::MfaRequired)), "{reset:?}");
    let change = kernoid_accounts::account::AccountUpdate {
        password: Some("another long password".into()),
        ..Default::default()
    };
    let password = identity.admin_update_account(&thief, s.account, &change).await;
    assert!(matches!(password, Err(IdentityError::MfaRequired)), "{password:?}");
    // The session that passed the factor may.
    identity.admin_reset_second_factors(&admin, s.account).await.unwrap();
}

/// A tenant that requires a second factor leaves the password session what it needs to set up the first.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_first_factor_is_set_up_with_the_password_where_one_is_required(pool: PgPool) {
    let s = setup(&pool).await;
    let tenant = s.identity.account(s.account).await.unwrap().tenant;
    s.identity.set_tenant_mfa_required(s.instance, tenant, true, WHO).await.unwrap();
    let mut authenticator = SoftPasskey::new(ES256);
    register(&s, &mut authenticator).await;
    // Made with user verification, the new passkey confirms the login it was made in; then come the recovery codes.
    assert_eq!(s.identity.session(s.instance, &s.token).await.unwrap().checks, ["password", "passkey"]);
    s.identity.generate_recovery_codes(s.instance, &s.token).await.unwrap();
    s.identity.data_session(s.instance, &s.token).await.unwrap();
}

/// Challenges cost a row each: a client gets only so many.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn passkey_logins_begun_are_counted_per_client(pool: PgPool) {
    let s = setup(&pool).await;
    let from = |address: &str| ClientMeta { address: Some(address.parse().unwrap()), user_agent: None };
    let mut begun = 0;
    while s.identity.start_passkey_login(&rp(), s.instance, &from("192.0.2.7")).await.is_ok() {
        begun += 1;
        assert!(begun < 1000, "no end");
    }
    assert!(begun >= 100, "an office behind one address logs in: {begun}");
    s.identity.start_passkey_login(&rp(), s.instance, &from("192.0.2.8")).await.unwrap();
}
