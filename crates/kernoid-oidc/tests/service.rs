// SPDX-License-Identifier: AGPL-3.0-or-later
//! Service accounts and the client credentials grant (KPR 0003, 9) against PostgreSQL; set `DATABASE_URL` as for the
//! other crates' tests.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use kernoid_accounts::{DomainName, Identity, IdentityError, InstanceInfo, role::Principal};
use kernoid_oidc::{
    Oidc, OidcError, ROLES_CLAIM, TENANT_CLAIM, TokenRequest,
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
    let (app, _) = oidc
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
    Setup { oidc, identity, instance, tenant, project, app, robot, secret }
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
        setup.identity.add_service_secret(setup.robot, None, "test").await,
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
