// SPDX-License-Identifier: AGPL-3.0-or-later
//! Service accounts and the client credentials grant (KPR 0023, 5) against PostgreSQL; set `DATABASE_URL` as for the
//! other crates' tests.

use kernoid_accounts::{
    DomainName, Identity, IdentityError, InstanceInfo,
    role::{Principal, Role},
};
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kernoid_passport::{
    Oidc, OidcError, ROLES_CLAIM, TENANT_CLAIM, TokenRequest,
    admin_scope::{ADMIN_PERMISSION_SCOPE, ADMIN_SCOPE, ADMIN_TENANT_SCOPE},
    application::Kind,
    service::{PROJECT_CLAIM, PROJECT_SCOPE},
};
use kernoid_store::events::EventStore;
use kernoid_store::{MainKeys, crypto::Key};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

struct Setup {
    oidc: Oidc,
    identity: Identity,
    instance: InstanceInfo,
    tenant: Uuid,
    project: Uuid,
    app: Uuid,
    app_secret: String,
    robot: Uuid,
    secret: String,
}

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).unwrap()
}

async fn setup(pool: &PgPool) -> Setup {
    let events = EventStore::new(pool.clone());
    let identity = Identity::new(events.clone());
    let oidc = Oidc::new(events, MainKeys::new(Key::random().unwrap(), Vec::new()), "https");
    let id = identity.add_instance("Firma", &domain("login.firma.de"), "test").await.unwrap();
    let tenant = identity.add_tenant(id, "Firma", "test").await.unwrap();
    let project = identity.add_project(tenant, "Program", "test").await.unwrap();
    identity.set_project_role(tenant, project, "notify", "Sends notices", None, "test").await.unwrap();
    let (app, app_secret) = oidc
        .add_application(
            tenant,
            project,
            "App",
            Kind::Confidential,
            &["https://app.firma.de/cb".to_owned()],
            &[],
            "test",
        )
        .await
        .unwrap();
    let robot = identity.add_service(tenant, "Robot", "test").await.unwrap();
    let (_, secret) = identity.add_service_secret(robot, None, "test").await.unwrap();
    let instance = identity.instance_by_host("login.firma.de").await.unwrap().unwrap();
    Setup { oidc, identity, instance, tenant, project, app, app_secret: app_secret.unwrap(), robot, secret }
}

fn request(client: Uuid, secret: &str, project: Uuid) -> TokenRequest {
    TokenRequest {
        grant_type: Some("client_credentials".into()),
        client_id: Some(client.to_string()),
        client_secret: Some(secret.into()),
        scope: Some(format!("{PROJECT_SCOPE}{project}")),
        ..TokenRequest::default()
    }
}

fn parts(token: &str) -> (Value, Value) {
    let parts: Vec<&str> = token.split('.').collect();
    let decode = |part: &str| serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap();
    (decode(parts[0]), decode(parts[1]))
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_service_account_gets_a_token_for_its_project(pool: PgPool) {
    let setup = setup(&pool).await;
    let grant = Principal::Account(setup.robot);
    setup.identity.grant_project_role(setup.tenant, setup.project, grant, "notify", "test").await.unwrap();

    let tokens = setup.oidc.token(&setup.instance, &request(setup.robot, &setup.secret, setup.project)).await.unwrap();
    assert_eq!(
        (tokens.token_type, tokens.id_token.as_deref(), tokens.refresh_token.as_deref()),
        ("Bearer", None, None)
    );
    let json = serde_json::to_value(&tokens).unwrap();
    assert!(json.get("id_token").is_none() && json.get("refresh_token").is_none());
    let (header, claims) = parts(&tokens.access_token);
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(claims["sub"], setup.robot.to_string());
    assert_eq!(claims["client_id"], setup.robot.to_string());
    let audience: Vec<&str> = claims["aud"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert_eq!(audience, [setup.project.to_string(), setup.app.to_string()]);
    assert_eq!(claims[TENANT_CLAIM], setup.tenant.to_string());
    assert_eq!(claims[PROJECT_CLAIM], setup.project.to_string());
    assert!(claims[ROLES_CLAIM]["notify"].is_object());

    let checked = setup.oidc.verify_service_token(&setup.instance, &tokens.access_token).await.unwrap();
    assert_eq!((checked.account, checked.tenant, checked.project), (setup.robot, setup.tenant, setup.project));
    assert!(checked.has_role("notify"));
    let sender = setup.oidc.notify_sender(&setup.instance, &tokens.access_token).await.unwrap();
    assert_eq!((sender.account, sender.project, sender.tenant), (setup.robot, setup.project, setup.tenant));

    // Roles are read again on use: taken away, the token no longer carries them.
    setup.identity.revoke_project_role(setup.tenant, setup.project, grant, "notify", "test").await.unwrap();
    let checked = setup.oidc.verify_service_token(&setup.instance, &tokens.access_token).await.unwrap();
    assert!(!checked.has_role("notify"));
    assert!(setup.oidc.notify_sender(&setup.instance, &tokens.access_token).await.is_err());

    // Deactivated, the account's tokens stop at once and it gets no new ones.
    setup.identity.set_account_active(setup.robot, false, "test").await.unwrap();
    assert!(setup.oidc.verify_service_token(&setup.instance, &tokens.access_token).await.is_err());
    assert!(matches!(
        setup.oidc.token(&setup.instance, &request(setup.robot, &setup.secret, setup.project)).await,
        Err(OidcError::InvalidClient)
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_a_service_account_is_refused(pool: PgPool) {
    let setup = setup(&pool).await;
    let token = |client: Uuid, secret: String, project: Uuid| {
        let (oidc, instance) = (&setup.oidc, &setup.instance);
        async move { oidc.token(instance, &request(client, &secret, project)).await }
    };
    // A wrong secret, an application's id with its secret, a secret of another account.
    assert!(matches!(token(setup.robot, "kss1.wrong".into(), setup.project).await, Err(OidcError::InvalidClient)));
    let other = setup.identity.add_service(setup.tenant, "Other", "test").await.unwrap();
    assert!(matches!(token(other, setup.secret.clone(), setup.project).await, Err(OidcError::InvalidClient)));

    // A project of a tenant that did not grant it, and one that checks roles the account lacks.
    let foreign_tenant = setup.identity.add_tenant(setup.instance.id, "Other", "test").await.unwrap();
    let foreign = setup.identity.add_project(foreign_tenant, "Foreign", "test").await.unwrap();
    assert!(matches!(token(setup.robot, setup.secret.clone(), foreign).await, Err(OidcError::InvalidScope)));
    setup.identity.set_project_settings(setup.tenant, setup.project, false, true, "test").await.unwrap();
    assert!(matches!(token(setup.robot, setup.secret.clone(), setup.project).await, Err(OidcError::InvalidGrant(_))));
    setup.identity.set_project_settings(setup.tenant, setup.project, false, false, "test").await.unwrap();
    assert!(token(setup.robot, setup.secret.clone(), setup.project).await.is_ok());

    // A removed secret stops; one that has expired too.
    let secrets = setup.identity.service_secrets(setup.robot).await.unwrap();
    setup.identity.remove_service_secret(setup.robot, secrets[0].id, "test").await.unwrap();
    assert!(matches!(token(setup.robot, setup.secret.clone(), setup.project).await, Err(OidcError::InvalidClient)));
    let soon = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(60);
    let (id, secret) = setup.identity.add_service_secret(setup.robot, Some(soon), "test").await.unwrap();
    assert!(token(setup.robot, secret.clone(), setup.project).await.is_ok());
    sqlx::query!("UPDATE service_secrets SET expires_at = now() - interval '1 second' WHERE id = $1", id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(token(setup.robot, secret, setup.project).await, Err(OidcError::InvalidClient)));
    let past = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(60);
    assert!(setup.identity.add_service_secret(setup.robot, Some(past), "test").await.is_err());

    // At most five secrets; no password, no app password.
    for _ in 0..4 {
        setup.identity.add_service_secret(setup.robot, None, "test").await.unwrap();
    }
    assert!(matches!(
        setup.identity.add_service_secret(setup.robot, None, "test").await.map_err(IdentityError::into_cause),
        Err(IdentityError::Refused(_))
    ));
    assert!(setup.identity.set_password(setup.robot, "correct horse battery staple", "test").await.is_err());
    assert!(setup.identity.add_app_password(setup.robot, "Mail", "test").await.is_err());
    // A person's account is not a service account.
    assert!(setup.identity.add_service_secret(setup.app, None, "test").await.is_err());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn tokens_that_are_not_a_service_accounts(pool: PgPool) {
    let setup = setup(&pool).await;
    let tokens = setup.oidc.token(&setup.instance, &request(setup.robot, &setup.secret, setup.project)).await.unwrap();
    let (header, claims) = parts(&tokens.access_token);
    let signature = tokens.access_token.rsplit('.').next().unwrap();
    let encode = |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap());
    // Any change breaks the signature.
    let mut changed = claims.clone();
    changed["sub"] = Value::String(Uuid::now_v7().to_string());
    let forged = format!("{}.{}.{signature}", encode(&header), encode(&changed));
    assert!(setup.oidc.verify_service_token(&setup.instance, &forged).await.is_err());
    assert!(setup.oidc.verify_service_token(&setup.instance, "not.a.token").await.is_err());
    // Another instance does not take it.
    setup.identity.add_instance("Other", &domain("login.other.de"), "test").await.unwrap();
    let other = setup.identity.instance_by_host("login.other.de").await.unwrap().unwrap();
    assert!(setup.oidc.verify_service_token(&other, &tokens.access_token).await.is_err());
}

fn admin_request(client: Uuid, secret: &str, scope: &str) -> TokenRequest {
    TokenRequest { scope: Some(scope.into()), ..request(client, secret, Uuid::nil()) }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_token_to_administer(pool: PgPool) {
    let s = setup(&pool).await;
    let get = |scope: String| {
        let (oidc, instance, request) = (&s.oidc, &s.instance, admin_request(s.robot, &s.secret, &scope));
        async move { oidc.token(instance, &request).await }
    };
    // Without a role there is nothing to administer.
    assert!(matches!(get(ADMIN_SCOPE.into()).await, Err(OidcError::InvalidGrant(_))));
    let robot = Principal::Account(s.robot);
    s.identity.grant_role(s.tenant, robot, &Role::parse("user_manager").unwrap(), "test").await.unwrap();
    let tokens = get(ADMIN_SCOPE.into()).await.unwrap();
    assert!(tokens.access_token.starts_with("ksa1."));
    assert!(tokens.expires_in <= 3600 && tokens.refresh_token.is_none() && tokens.id_token.is_none());
    assert_eq!(tokens.scope, ADMIN_SCOPE);
    // It stands alone, and is restricted only to what there is.
    assert!(matches!(get(format!("{ADMIN_SCOPE} {PROJECT_SCOPE}{}", s.project)).await, Err(OidcError::InvalidScope)));
    assert!(matches!(get(format!("{ADMIN_SCOPE} openid")).await, Err(OidcError::InvalidScope)));
    let foreign = s.identity.add_tenant(s.instance.id, "Other", "test").await.unwrap();
    for tenant in [foreign, Uuid::now_v7()] {
        let refused = get(format!("{ADMIN_SCOPE} {ADMIN_TENANT_SCOPE}{tenant}")).await;
        assert!(matches!(refused, Err(OidcError::InvalidGrant(_) | OidcError::InvalidScope)), "{refused:?}");
    }
    assert!(matches!(
        get(format!("{ADMIN_SCOPE} {ADMIN_PERMISSION_SCOPE}instance.manage")).await,
        Err(OidcError::InvalidGrant(_))
    ));
    // Not taken for another kind of token.
    assert!(s.oidc.userinfo(&s.instance, &tokens.access_token).await.is_err());
    assert!(s.oidc.verify_service_token(&s.instance, &tokens.access_token).await.is_err());
    assert!(s.oidc.notify_sender(&s.instance, &tokens.access_token).await.is_err());

    // The account asks about its token and ends it; nobody else does.
    let about = |client: Uuid, secret: String| {
        let (oidc, instance, token) = (&s.oidc, &s.instance, tokens.access_token.clone());
        async move { oidc.introspect(instance, &client.to_string(), Some(&secret), &token).await }
    };
    let own = about(s.robot, s.secret.clone()).await.unwrap();
    assert_eq!((&own["active"], &own["scope"]), (&Value::Bool(true), &Value::from(ADMIN_SCOPE)));
    assert_eq!(own["sub"], s.robot.to_string());
    let other = s.identity.add_service(s.tenant, "Other", "test").await.unwrap();
    let (_, others) = s.identity.add_service_secret(other, None, "test").await.unwrap();
    assert_eq!(about(other, others.clone()).await.unwrap()["active"], false);
    assert_eq!(about(s.app, s.app_secret.clone()).await.unwrap()["active"], false);
    assert!(matches!(about(s.robot, "kss1.wrong".into()).await, Err(OidcError::InvalidClient)));
    s.oidc.revoke(&s.instance, &other.to_string(), Some(&others), &tokens.access_token).await.unwrap();
    assert_eq!(about(s.robot, s.secret.clone()).await.unwrap()["active"], true);
    s.oidc.revoke(&s.instance, &s.robot.to_string(), Some(&s.secret), &tokens.access_token).await.unwrap();
    assert_eq!(about(s.robot, s.secret.clone()).await.unwrap()["active"], false);
    assert!(s.identity.admin(s.instance.id, &tokens.access_token, None).await.is_err());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn introspection_knows_the_account_as_it_is(pool: PgPool) {
    let s = setup(&pool).await;
    let robot = Principal::Account(s.robot);
    s.identity.grant_project_role(s.tenant, s.project, robot, "notify", "test").await.unwrap();
    let token = s.oidc.token(&s.instance, &request(s.robot, &s.secret, s.project)).await.unwrap().access_token;
    let ask = |client: Uuid, secret: String| {
        let (oidc, instance, token) = (&s.oidc, &s.instance, token.clone());
        async move { oidc.introspect(instance, &client.to_string(), Some(&secret), &token).await.unwrap() }
    };
    let answer = ask(s.app, s.app_secret.clone()).await;
    assert_eq!((&answer["active"], &answer["sub"]), (&Value::Bool(true), &Value::from(s.robot.to_string())));
    assert!(answer[ROLES_CLAIM]["notify"].is_object());
    assert_eq!(ask(s.robot, s.secret.clone()).await["active"], true);
    // An application of another project learns nothing.
    let elsewhere = s.identity.add_project(s.tenant, "Elsewhere", "test").await.unwrap();
    let callback = ["https://b.firma.de/cb".to_owned()];
    let (stranger, secret) =
        s.oidc.add_application(s.tenant, elsewhere, "B", Kind::Confidential, &callback, &[], "test").await.unwrap();
    assert_eq!(ask(stranger, secret.unwrap()).await, serde_json::json!({ "active": false }));
    // The role is gone at once, and so is the account.
    s.identity.revoke_project_role(s.tenant, s.project, robot, "notify", "test").await.unwrap();
    assert!(ask(s.app, s.app_secret.clone()).await[ROLES_CLAIM].get("notify").is_none());
    s.identity.set_account_active(s.robot, false, "test").await.unwrap();
    assert_eq!(ask(s.app, s.app_secret.clone()).await["active"], false);
}
