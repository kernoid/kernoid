// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as a SAML identity provider over HTTP (KPR 0023, 7): what browser, login UI, service and administrator see.
//! `scripts/saml-check.sh` does the same with a service of others.
#![cfg(feature = "saml")]

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use jiff::Timestamp;
use kernoid_accounts::{
    Address, DomainName, Identity,
    role::{Principal, Role},
};
use kernoid_codec::{base64::STANDARD, percent::form};
use kernoid_config::{Blob, Http};
use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
use kernoid_passport::{
    Oidc,
    saml::{
        Expected, SpKey,
        send::{self, LogoutRequestOut, Step},
        verify_response,
    },
    saml_app::Binding,
};
use kernoid_server::{AppState, router};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";
const SP: &str = "https://wiki.example/saml";
const ACS: &str = "https://wiki.example/saml/acs";

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    fn location(&self) -> String {
        assert_eq!(self.status, StatusCode::SEE_OTHER, "{}", self.text);
        self.headers[header::LOCATION].to_str().unwrap().to_owned()
    }

    /// The hidden field of the form that sends itself.
    fn field(&self, name: &str) -> String {
        let start = format!("name=\"{name}\" value=\"");
        let value = self.text.split_once(&start).unwrap_or_else(|| panic!("{name} in {}", self.text)).1;
        value.split('"').next().unwrap().to_owned()
    }
}

struct Setup {
    app: Router,
    token: String,
    tenant: Uuid,
    project: Uuid,
}

impl Setup {
    async fn send(&self, request: axum::http::request::Builder, body: Body) -> Answer {
        let response = self.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        let (parts, body) = response.into_parts();
        let text = String::from_utf8(body.collect().await.unwrap().to_bytes().to_vec()).unwrap();
        Answer { status: parts.status, headers: parts.headers, text }
    }

    async fn get(&self, url: &str, cookie: &str) -> Answer {
        let path = url.strip_prefix("https://login.firma.de").unwrap_or(url);
        self.send(Request::get(path).header("host", HOST).header("cookie", cookie), Body::empty()).await
    }

    async fn post(&self, path: &str, fields: &[(&str, &str)]) -> Answer {
        let request =
            Request::post(path).header("host", HOST).header("content-type", "application/x-www-form-urlencoded");
        self.send(request, Body::from(form::encode(fields.iter().copied()))).await
    }

    async fn admin(&self, method: &str, path: &str, body: Value) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST)
            .header("authorization", format!("Bearer {}", self.token));
        match body {
            Value::Null => self.send(request, Body::empty()).await,
            body => self.send(request.header("content-type", "application/json"), Body::from(body.to_string())).await,
        }
    }

    async fn graphql(&self, query: &str, variables: Value) -> Value {
        let answer = self.admin("POST", "/graphql", json!({ "query": query, "variables": variables })).await;
        let answer = answer.json();
        assert!(answer.get("errors").is_none(), "{answer}");
        answer["data"].clone()
    }
}

async fn setup(pool: &PgPool) -> Setup {
    let events = EventStore::new(pool.clone());
    let identity = Identity::new(events.clone());
    let main = Key::random().unwrap();
    let oidc = Oidc::new(events, MainKeys::new(main.clone(), Vec::new()), "https");
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    identity.add_instance_domain(instance, &domain("other.firma.de"), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let address = Address::parse("alice@firma.de").unwrap();
    let alice = identity.add_account(tenant, &address, "Alice", "test").await.unwrap();
    identity.set_password(alice, PASSWORD, "test").await.unwrap();
    identity
        .grant_role(tenant, Principal::Account(alice), &Role::parse("tenant_admin").unwrap(), "test")
        .await
        .unwrap();
    let project = identity.add_project(tenant, "Project", "test").await.unwrap();
    let keys = Arc::new(TenantKeys::new(pool.clone(), main));
    let state = AppState::new(pool.clone(), BlobStore::from_config(&Blob::Memory, keys).unwrap(), identity, oidc);
    let app = router(state, Router::new(), &Http::default());
    let mut setup = Setup { app, token: String::new(), tenant, project };
    let login = json!({ "address": "alice@firma.de", "password": PASSWORD });
    setup.token = setup.admin("POST", "/v1/sessions", login).await.json()["token"].as_str().unwrap().to_owned();
    setup
}

fn service() -> SpKey {
    let key = KeyPair::generate(Algorithm::Rsa2048).unwrap();
    let certificate = Params::new(["wiki.example"]).self_signed(&key).unwrap().der().to_vec();
    SpKey { private: zeroize::Zeroizing::new(key.pkcs8_der().to_vec()), certificate }
}

fn metadata(service: &SpKey) -> String {
    let certificate = STANDARD.encode(&service.certificate);
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{SP}"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://wiki.example/slo"/><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{ACS}" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>"#
    )
}

fn authn_request() -> String {
    let now = Timestamp::now().strftime("%Y-%m-%dT%H:%M:%SZ");
    format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_q1" Version="2.0" IssueInstant="{now}"><saml:Issuer>{SP}</saml:Issuer></samlp:AuthnRequest>"#
    )
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn from_registration_to_logout(pool: PgPool) {
    let s = setup(&pool).await;
    let key = service();
    // The administrator reads the service's metadata, and registers it.
    let read = s.admin("POST", "/v1/saml-idp/read-metadata", json!({ "metadata": metadata(&key) })).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text);
    let new = json!({ "project": s.project, "name": "Wiki", "kind": "saml", "saml": read.json() });
    let app = s.admin("POST", "/v1/applications", new.clone()).await;
    assert_eq!(app.status, StatusCode::CREATED, "{}", app.text);
    let app = app.json();
    assert_eq!((&app["kind"], &app["saml"]["entity_id"], &app["secret"]), (&json!("saml"), &json!(SP), &Value::Null));
    // The same entity ID again: refused, and the answer says which member.
    let twice = s.admin("POST", "/v1/applications", new).await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST, "{}", twice.text);
    assert!(twice.text.contains("saml/entity_id"), "{}", twice.text);
    let idp = s.admin("GET", "/v1/saml-idp", Value::Null).await.json();
    let entity = format!("https://login.firma.de/saml/{}", s.tenant);
    assert_eq!(idp["entity_id"], entity);

    // Its administrator fetches kernoid's.
    let public = s.get(&entity, "").await;
    assert_eq!((public.status, public.text.as_str()), (StatusCode::OK, idp["metadata"].as_str().unwrap()));
    assert_eq!(public.headers[header::CONTENT_TYPE], "application/samlmetadata+xml");
    let certificate = public.text.split_once("<ds:X509Certificate>").unwrap().1.split('<').next().unwrap();
    let certificate = STANDARD.decode(certificate).unwrap();
    // Not at another domain of the instance, nor for a tenant there is not.
    let elsewhere = Request::get(format!("/saml/{}", s.tenant)).header("host", "other.firma.de");
    assert_eq!(s.send(elsewhere, Body::empty()).await.status, StatusCode::NOT_FOUND);
    assert_eq!(s.get(&format!("/saml/{}", Uuid::now_v7()), "").await.status, StatusCode::NOT_FOUND);
    assert_eq!(s.get("/saml/nonsense", "").await.status, StatusCode::NOT_FOUND);

    // A login: posted by the service, finished at the login UI, answered to the browser with the cookie.
    let message = STANDARD.encode(authn_request());
    let path = format!("/saml/{}", s.tenant);
    let started = s.post(&format!("{path}/sso"), &[("SAMLRequest", &message), ("RelayState", "\"><b>")]).await;
    let login = started.location();
    let cookie = started.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("__Host-kernoid-saml="), "{cookie}");
    for attribute in ["; Secure", "; HttpOnly", "; SameSite=Lax", "; Path=/;"] {
        assert!(cookie.contains(attribute), "{cookie}");
    }
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let request = login.split_once("authRequest=").unwrap().1;
    let info = s.get(&format!("/v1/auth-requests/{request}"), "").await;
    assert_eq!(info.json()["application"], "Wiki", "{}", info.text);
    let finished = s.admin("POST", &format!("/v1/auth-requests/{request}"), Value::Null).await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.text);
    let back = finished.json()["callback_url"].as_str().unwrap().to_owned();
    assert_eq!(s.get(&back, "").await.status, StatusCode::BAD_REQUEST, "without the cookie");
    let page = s.get(&back, &cookie).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let policy = page.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(policy.contains("script-src 'sha256-") && policy.contains("frame-ancestors 'none'"), "{policy}");
    assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
    assert!(page.text.contains(&format!("action=\"{ACS}\"")) && !page.text.contains("<b>"), "{}", page.text);
    let expected = Expected {
        idp_entity_id: &entity,
        certificates: std::slice::from_ref(&certificate),
        sp_entity_id: SP,
        acs_url: ACS,
        request_id: "_q1",
        now: Timestamp::now(),
        decryption_keys: &[],
    };
    let person = verify_response(&page.field("SAMLResponse"), expected).unwrap();
    assert_eq!(person.attributes["urn:oid:0.9.2342.19200300.100.1.3"], ["alice@firma.de"]);

    // The service logs out: the session ends, and the browser brings kernoid's answer back.
    let slo = format!("{entity}/slo");
    let logout = send::logout_request(&LogoutRequestOut {
        destination: &slo,
        request_id: "_lo",
        issuer: SP,
        name_id: &person.subject,
        name_id_format: None,
        session_index: person.session_index.as_deref(),
        by_person: true,
        now: Timestamp::now(),
    });
    let Step::Post(form) = logout.step(&slo, Binding::Post, Some("r"), Some(&key)).unwrap() else { panic!() };
    let answer = s.post(&format!("{path}/slo"), &[("SAMLRequest", &form.message), ("RelayState", "r")]).await;
    let page = s.get(&answer.location(), "").await;
    assert_eq!((page.status, page.field("RelayState").as_str()), (StatusCode::OK, "r"), "{}", page.text);
    let answer = String::from_utf8(STANDARD.decode(page.field("SAMLResponse")).unwrap()).unwrap();
    assert!(answer.contains(r#"InResponseTo="_lo""#) && answer.contains("status:Success"), "{answer}");
    assert_eq!(s.admin("GET", "/v1/saml-idp", Value::Null).await.status, StatusCode::UNAUTHORIZED, "logged out");
}

/// The same operations in GraphQL; and who may do them.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn administration(pool: PgPool) {
    let s = setup(&pool).await;
    let read = "query($metadata: String!) { readSamlMetadata(metadata: $metadata) { entityId acsUrls { url index } } }";
    let read = s.graphql(read, json!({ "metadata": metadata(&service()) })).await;
    assert_eq!(read["readSamlMetadata"]["acsUrls"], json!([{ "url": ACS, "index": 0 }]));
    let saml = json!({ "entityId": SP, "acsUrls": [{ "url": ACS }] });
    let add = "mutation($project: String!, $saml: SamlApplicationInput) {
        addApplication(project: $project, name: \"Wiki\", kind: \"saml\", saml: $saml) {
            id kind secret saml { entityId nameId sloBinding attributes { name source } } } }";
    let added = s.graphql(add, json!({ "project": s.project, "saml": saml })).await["addApplication"].clone();
    assert_eq!((&added["saml"]["nameId"], &added["secret"]), (&json!("persistent"), &Value::Null));
    assert_eq!(added["saml"]["attributes"].as_array().unwrap().len(), 4, "the usual ones");
    let id = added["id"].as_str().unwrap();
    let change = "mutation($id: String!, $saml: SamlApplicationInput) {
        updateApplication(id: $id, saml: $saml) { saml { attributes { name source fixed } } } }";
    let attributes = json!([{ "name": "org", "source": "fixed", "fixed": "Firma" }]);
    let saml = json!({ "entityId": SP, "acsUrls": [{ "url": ACS }], "attributes": attributes });
    s.graphql(change, json!({ "id": id, "saml": saml })).await;
    let shown = s.admin("GET", &format!("/v1/applications/{id}"), Value::Null).await.json();
    assert_eq!(shown["saml"]["attributes"][0]["fixed"], "Firma");
    for (member, value) in [
        ("name_id", json!("made-up")),
        ("slo_binding", json!("fax")),
        ("attributes", json!([{ "name": "a", "source": "password" }])),
    ] {
        let mut saml = json!({ "entity_id": SP, "acs_urls": [{ "url": ACS }] });
        saml[member] = value;
        let refused = s.admin("PATCH", &format!("/v1/applications/{id}"), json!({ "saml": saml })).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
        assert!(refused.text.contains(&format!("saml/{member}")), "{}", refused.text);
    }

    // The key, changed with an overlap.
    let next = s.graphql("mutation { addSamlIdpKey { id state } }", Value::Null).await["addSamlIdpKey"].clone();
    assert_eq!(next["state"], "next");
    let keys = s.admin("GET", "/v1/saml-idp/keys", Value::Null).await;
    assert!(!keys.text.contains("private"), "{}", keys.text);
    let path = format!("/v1/saml-idp/keys/{}/activate", next["id"].as_str().unwrap());
    assert_eq!(s.admin("POST", &path, Value::Null).await.status, StatusCode::NO_CONTENT);
    let idp = s.graphql("{ samlIdp { entityId } samlIdpKeys { items { state } } }", Value::Null).await;
    assert_eq!(idp["samlIdpKeys"]["items"], json!([{ "state": "retired" }, { "state": "active" }]));

    // Without the right: nothing.
    let nobody = Setup { token: "kss1.nothing".into(), app: s.app.clone(), ..s };
    for (method, path) in [("GET", "/v1/saml-idp"), ("GET", "/v1/saml-idp/keys"), ("POST", "/v1/saml-idp/keys")] {
        assert_eq!(nobody.admin(method, path, Value::Null).await.status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
}
