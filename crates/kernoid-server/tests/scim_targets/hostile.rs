// SPDX-License-Identifier: AGPL-3.0-or-later
//! Services that mean harm, and addresses that are none of kernoid's business.

use axum::http::Method;

use super::*;

/// Ids that would lead elsewhere if they were put into a path as they are.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_id_stays_one_segment_of_the_path(pool: PgPool) {
    let w = world(pool).await;
    for (id, usable) in [
        ("../Groups/1", true),
        ("a/../../admin?x=1#y", true),
        ("%2e%2e/x", true),
        ("..", false),
        (".", false),
        ("", false),
        ("a\r\nx-evil: 1", false),
    ] {
        let service = Service::start().await;
        let name = format!("ada{}", Uuid::now_v7().simple());
        let account = w.person(&name).await;
        service.now().always_id = Some(id.to_owned());
        let settings = TargetSettings { everyone: false, removal: Removal::Delete, ..World::settings(&service) };
        let target = w.draft(&settings).await;
        w.oidc.assign_scim_target(w.tenant, target, Principal::Account(account), false, WHO).await.unwrap();
        w.switch_on(target).await;
        w.settle(target).await;
        service.now().seen.clear();
        // Whatever it is asked about this one now, below its own address and nowhere else.
        w.identity.set_account_active(account, false, WHO).await.unwrap();
        w.later(target).await;
        let seen = service.now().seen.clone();
        for one in &seen {
            let path = one.path.split('?').next().unwrap();
            assert!(path == "/Users" || path.starts_with("/Users/") && path.matches('/').count() == 2, "{path}");
            assert!(!path.ends_with("/..") && !path.ends_with("/."), "{path}");
        }
        let deleted = seen.iter().any(|one| one.method == Method::DELETE);
        assert!(deleted, "{id:?} {seen:?}");
        let noted = sqlx::query_scalar!("SELECT remote_id FROM scim_target_objects WHERE object_id = $1", account);
        assert_eq!(noted.fetch_optional(&w.owner).await.unwrap(), None, "{id:?}, {usable}");
        w.oidc.remove_scim_target(w.tenant, target, WHO).await.unwrap();
    }
}

/// One id for everybody: kernoid would change one person in place of another.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_id_that_is_somebody_elses_is_not_taken(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    w.people(0..3).await;
    service.now().always_id = Some("same".into());
    let target = w.connected(&World::settings(&service)).await;
    let info = w.settle(target).await;
    assert_eq!((info.counts.synced, info.counts.conflict), (1, 2), "{info:?}");
    // Asked for one, it answers with another.
    let service = Service::start().await;
    let target = w.connected(&World::settings(&service)).await;
    w.settle(target).await;
    service.changes();
    service.says(|seen| {
        let one = seen.method == Method::GET && seen.path.starts_with("/Users/");
        one.then(|| answer(200, &json!({ "id": "someone-else", "userName": "root" })))
    });
    let one = w.identity.accounts(w.tenant).await.unwrap()[0].id;
    w.identity.rename_account(one, "Renamed", WHO).await.unwrap();
    let info = w.settle(target).await;
    assert_eq!(info.last_error.as_deref(), Some("answer"));
    assert!(service.changes().is_empty());
}

/// Pages without end, the same one again and again, totals out of the air, answers without end: every look ends, and
/// nothing it said makes kernoid remove anybody.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_look_at_a_service_ends(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    w.people(0..3).await;
    let target = w.connected(&World::settings(&service)).await;
    w.settle(target).await;
    let list = |seen: &service::Seen| seen.method == Method::GET && seen.path.starts_with("/Users?startIndex");
    let look = async |what: &str| {
        service.changes();
        assert!(w.provisioning.ask_reconciliation(target).await.unwrap());
        let run = w.provisioning.run(target, &GOING);
        tokio::time::timeout(Duration::from_secs(25), run).await.expect(what).unwrap();
        assert_eq!(service.active().len(), 3, "{what}");
        w.info(target).await
    };

    // The same page whatever is asked for, and the total of a liar.
    service.says(move |seen| {
        let page =
            json!({ "totalResults": 4_000_000_000_u64, "Resources": [{ "id": "x", "userName": "x" }, { "id": "x" }] });
        list(seen).then(|| answer(200, &page))
    });
    let info = look("the same page").await;
    assert_eq!(info.foreign_accounts, Some(1), "twice the same is one");
    assert!(service.changes().iter().all(|seen| seen.method == Method::POST), "made anew at most");

    // A body without an end, and one that is no SCIM.
    service.says(move |seen| list(seen).then(service::never_ends));
    let info = look("a body without an end").await;
    assert_eq!(info.last_error.as_deref(), Some("too_large"));
    for nonsense in [json!("<html>"), json!({ "Resources": 7 }), json!([1, 2])] {
        service.says(move |seen| list(seen).then(|| answer(200, &nonsense)));
        assert_eq!(look("nonsense").await.last_error.as_deref(), Some("answer"));
    }
    // Resources that are nothing.
    service.says(move |seen| {
        let page = json!({ "totalResults": -1, "Resources": [null, 1, {}, { "id": 5 }, { "id": ".." }] });
        list(seen).then(|| answer(200, &page))
    });
    look("resources that are nothing").await;
    service.behaves();
    let info = look("well again").await;
    assert_eq!((info.counts.synced, info.failing_since), (3, None), "{info:?}");
}

/// New accounts on every page, for ever: a limit ends that.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn endless_accounts_end(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    w.person("ada").await;
    let target = w.connected(&World::settings(&service)).await;
    w.settle(target).await;
    let made = std::sync::atomic::AtomicU64::new(0);
    service.says(move |seen| {
        if !seen.path.starts_with("/Users?startIndex") {
            return None;
        }
        let from = made.fetch_add(5000, std::sync::atomic::Ordering::Relaxed);
        let page: Vec<_> = (from..from + 5000).map(|n| json!({ "id": format!("n{n}"), "userName": "x" })).collect();
        Some(answer(200, &json!({ "totalResults": u64::MAX, "Resources": page })))
    });
    let run = w.reconcile(target);
    let info = tokio::time::timeout(Duration::from_secs(120), run).await.expect("it ends");
    assert_eq!((info.state, info.counts.synced), (TargetState::On, 1), "what is known goes on: {info:?}");
    assert_eq!(service.active(), ["ada@firma.de"]);
}

/// Nothing follows a redirect – neither the secret nor a person.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn redirects_are_not_followed(pool: PgPool) {
    let w = world(pool).await;
    let (service, elsewhere) = (Service::start().await, Service::start().await);
    w.person("ada").await;
    let target = w.connected(&World::settings(&service)).await;
    let to = elsewhere.url.clone();
    service.says(move |seen| {
        let there = Response::builder().status(307).header("location", format!("{to}{}", seen.path));
        Some(there.body(Body::empty()).unwrap())
    });
    let info = w.settle(target).await;
    assert_eq!(info.last_error.as_deref(), Some("redirect"));
    assert!(elsewhere.now().seen.is_empty());
}

/// Addresses inside are refused when they are given, and when a name turns out to lead there.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn requests_go_outside_only(pool: PgPool) {
    let w = world_with(pool, false).await;
    w.person("ada").await;
    let service = Service::start().await;
    let fine = "https://scim.example/v2";
    let inside = [
        "https://127.0.0.1/scim",
        "https://localhost/scim",
        "https://[::1]/scim",
        "https://[::ffff:10.0.0.1]/scim",
        "https://169.254.169.254/latest",
        "https://192.168.0.1/",
        "http://scim.example/v2",
        "file:///etc/passwd",
        "gopher://scim.example/",
        "https://user:pass@scim.example/v2",
        "https://scim.example/v2?x=1",
        "https://scim.example/v2#x",
        "",
    ];
    let good = TargetSettings { base_url: fine.into(), ..World::settings(&service) };
    let oauth =
        |token_url: &str| TargetLogin::OAuth { client_id: "k".into(), token_url: token_url.into(), scope: None };
    let target = w.draft(&good).await;
    for url in inside {
        let base = TargetSettings { base_url: url.into(), ..good.clone() };
        let token = TargetSettings { login: oauth(url), ..good.clone() };
        for settings in [base, token] {
            let error = w.oidc.add_scim_target(w.tenant, &settings, SECRET, WHO).await.expect_err(url);
            assert!(!format!("{error} {error:?}").contains(SECRET));
        }
        let change = TargetUpdate {
            base_url: Some(url.into()),
            secret: Some(SECRET.to_owned().into()),
            ..TargetUpdate::default()
        };
        assert!(w.oidc.change_scim_target(w.tenant, target, &change, WHO).await.is_err(), "{url}");
    }

    // A name that leads inside: found out when connecting, for both addresses.
    let port = url::Url::parse(&service.url).unwrap().port().unwrap();
    let lying = format!("https://rebinding.example:{port}/scim");
    let token = TargetSettings { login: oauth(&lying), ..good.clone() };
    let base = TargetSettings { base_url: lying.clone(), ..good };
    for address in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "fd00::1"] {
        let address: IpAddr = address.parse().unwrap();
        let client = kernoid_http::Client::builder()
            .public_only(true)
            .timeout(Duration::from_secs(5))
            .resolve("rebinding.example", address)
            .resolve("scim.example", address)
            .build()
            .unwrap();
        let provisioning = Provisioning::with_client(w.oidc.clone(), client);
        for settings in [&base, &token] {
            let target = w.draft(settings).await;
            provisioning.ask_preview(target).await.unwrap();
            provisioning.run(target, &GOING).await.unwrap();
            let preview = w.oidc.scim_target_preview(target).await.unwrap().unwrap();
            assert_eq!((preview.state.as_str(), preview.error.as_deref()), ("failed", Some("refused")), "{address}");
            assert!(w.oidc.switch_scim_target(w.tenant, target, true, WHO).await.is_err());
            w.oidc.remove_scim_target(w.tenant, target, WHO).await.unwrap();
        }
    }
    assert!(service.now().seen.is_empty());
}

/// Neither the secret nor what a service answers stands in events, rows, jobs or errors.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_is_secret_stays_so(pool: PgPool) {
    let w = world(pool).await;
    let service = Service::start().await;
    let ada = w.person("ada").await;
    let login = TargetLogin::Basic { user: "login-name-xq".into() };
    let settings = TargetSettings { login, ..World::settings(&service) };
    let target = w.connected(&settings).await;
    service.says(|seen| {
        let said = json!({ "scimType": "whispered-xq", "detail": "whispered-xq", "id": "whispered-xq" });
        (seen.method != Method::GET).then(|| answer(400, &said))
    });
    w.settle(target).await;
    assert_eq!(w.object(target, ada).await, ("failed".into(), Some("status".into())));
    let written = w.written().await;
    assert!(!written.contains(SECRET) && !written.contains("whispered-xq"), "{written}");
    let events = sqlx::query_scalar!(
        r#"SELECT string_agg(payload::text, ' ') AS "text!" FROM events WHERE event_type LIKE 'scim_target.%'"#
    );
    let events = events.fetch_one(&w.owner).await.unwrap();
    // The login's name is a person's perhaps, the path of the address a secret perhaps.
    assert!(!events.contains("login-name-xq") && !events.contains("/scim"), "{events}");
    let sealed = sqlx::query_scalar!("SELECT sealed FROM scim_target_secrets").fetch_one(&w.owner).await.unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains(SECRET));

    // The secret does not follow to another address.
    let other = Service::start().await;
    for change in [
        TargetUpdate { base_url: Some(other.url.clone()), ..TargetUpdate::default() },
        TargetUpdate {
            login: Some(TargetLogin::OAuth { client_id: "k".into(), token_url: other.url.clone(), scope: None }),
            ..TargetUpdate::default()
        },
    ] {
        let error = w.oidc.change_scim_target(w.tenant, target, &change, WHO).await.unwrap_err();
        assert!(error.to_string().contains("secret"), "{error}");
    }
    assert!(other.now().seen.is_empty());
}
