// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid as a SAML identity provider (KPR 0023, 7 and 8): logins, logouts, and what services, browsers and other
//! tenants try. The service's side is played with kernoid's own service provider code, which `tests/saml_xml.rs` holds
//! against the Responses of others.

use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{Address, DomainName, Identity, InstanceInfo, attributes::Source, session::ClientMeta};
use kernoid_codec::base64::STANDARD;
use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
use kernoid_passport::{
    Answer, AuthorizeRequest, Oidc,
    application::{AppOptions, ApplicationUpdate, Kind, NewApplication},
    saml::{
        Expected, SamlLogin, SloMessage, SpKey, read_post, read_redirect,
        send::{self, LogoutRequestOut, PostForm, Step},
        verify_response,
    },
    saml_app::{Acs, Attribute, Binding, NameFormat, NameIdFormat, SamlApp, default_attributes},
    saml_idp::{LogoutPage, SamlSso, SamlStart},
};
use kernoid_store::events::EventStore;
use kernoid_store::{MainKeys, crypto::Key};
use sqlx::PgPool;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const SP: &str = "https://wiki.example/saml";
const ACS: &str = "https://wiki.example/saml/acs";
const SLO: &str = "https://wiki.example/saml/slo";

struct Setup {
    oidc: Oidc,
    identity: Identity,
    instance: InstanceInfo,
    tenant: Uuid,
    project: Uuid,
    alice: Uuid,
    app: Uuid,
    service: SpKey,
    pool: PgPool,
}

fn domain(name: &str) -> DomainName {
    DomainName::parse(name).unwrap()
}

/// A key of a service with its certificate.
fn sp_key(algorithm: Algorithm) -> SpKey {
    let key = KeyPair::generate(algorithm).unwrap();
    let certificate = Params::new(["wiki.example"]).self_signed(&key).unwrap().der().to_vec();
    SpKey { private: zeroize::Zeroizing::new(key.pkcs8_der().to_vec()), certificate }
}

fn wiki(service: &SpKey) -> SamlApp {
    SamlApp {
        entity_id: SP.into(),
        acs_urls: vec![Acs { url: ACS.into(), index: 0 }, Acs { url: format!("{ACS}/two"), index: 7 }],
        slo_url: Some(SLO.into()),
        certificates: vec![STANDARD.encode(&service.certificate)],
        attributes: default_attributes(),
        ..SamlApp::default()
    }
}

async fn setup(pool: &PgPool) -> Setup {
    let events = EventStore::new(pool.clone());
    let identity = Identity::new(events.clone());
    let oidc =
        Oidc::new(events, MainKeys::new(Key::random().unwrap(), Vec::new()), "https").allow_private_networks(true);
    let id = identity.add_instance("Firma", &domain("login.firma.de"), "test").await.unwrap();
    let tenant = identity.add_tenant(id, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    let address = Address::parse("alice@firma.de").unwrap();
    let alice = identity.add_account(tenant, &address, "Alice van Beispiel", "test").await.unwrap();
    identity.set_password(alice, PASSWORD, "test").await.unwrap();
    let project = identity.add_project(tenant, "Project", "test").await.unwrap();
    let instance = identity.instance_by_host("login.firma.de").await.unwrap().unwrap();
    let service = sp_key(Algorithm::Rsa2048);
    let setup = Setup { oidc, identity, instance, tenant, project, alice, app: id, service, pool: pool.clone() };
    let app = register(&setup, tenant, project, wiki(&setup.service)).await.unwrap();
    Setup { app, ..setup }
}

async fn register(
    setup: &Setup,
    tenant: Uuid,
    project: Uuid,
    saml: SamlApp,
) -> Result<Uuid, kernoid_passport::OidcError> {
    let new = NewApplication {
        project,
        name: "Wiki".into(),
        kind: Kind::Saml,
        redirect_uris: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        secret: None,
        saml: Some(saml),
    };
    setup.oidc.register_application(tenant, &new, "test").await.map(|(id, secret)| {
        assert_eq!(secret, None);
        id
    })
}

async fn change(setup: &Setup, edit: impl FnOnce(&mut SamlApp)) {
    let mut saml = setup.oidc.application(setup.app).await.unwrap().saml.unwrap();
    edit(&mut saml);
    let update = ApplicationUpdate { saml: Some(saml), ..ApplicationUpdate::default() };
    setup.oidc.update_application(setup.app, &update, "test").await.unwrap();
}

async fn session(setup: &Setup) -> String {
    let meta = ClientMeta::default();
    setup.identity.create_session(setup.instance.id, "alice@firma.de", PASSWORD, None, &meta).await.unwrap().token
}

/// An AuthnRequest of the service, `_q1`, with more attributes and children.
fn authn_request(attributes: &str, children: &str) -> String {
    request_from(SP, Timestamp::now(), attributes, children)
}

fn request_from(issuer: &str, issued: Timestamp, attributes: &str, children: &str) -> String {
    format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_q1" Version="2.0" IssueInstant="{}" {attributes}><saml:Issuer>{issuer}</saml:Issuer>{children}</samlp:AuthnRequest>"#,
        issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    )
}

/// As it arrives in the HTTP-POST binding, unsigned.
fn arrives(xml: &str) -> SloMessage {
    read_post(Some(&STANDARD.encode(xml)), None, Some("back-to-page")).unwrap()
}

/// As a message of `key` arrives in one binding or the other.
fn travels(message: &send::Message, binding: Binding, key: Option<&SpKey>) -> SloMessage {
    match message.step("https://login.firma.de/x", binding, Some("state"), key).unwrap() {
        Step::Redirect(url) => read_redirect(url.split_once('?').unwrap().1).unwrap(),
        Step::Post(form) => read_form(&form),
    }
}

fn read_form(form: &PostForm) -> SloMessage {
    let (request, response) = match form.field.as_str() {
        "SAMLRequest" => (Some(form.message.as_str()), None),
        _ => (None, Some(form.message.as_str())),
    };
    read_post(request, response, form.relay_state.as_deref()).unwrap()
}

impl Setup {
    async fn sso(&self, xml: &str) -> Result<SamlSso, String> {
        let done = self.oidc.saml_sso(&self.instance, self.tenant, arrives(xml), None).await;
        done.map_err(|error| error.to_string())
    }

    async fn begin(&self, xml: &str) -> SamlStart {
        match self.sso(xml).await.unwrap() {
            SamlSso::Login(start) => start,
            SamlSso::Answer(step) => panic!("{step:?}"),
        }
    }

    /// The login UI finishes; returns the code.
    async fn finish(&self, start: &SamlStart, session: &str) -> String {
        let id = query(&start.url, "authRequest");
        let next = self.oidc.finish(&self.instance, &id, session, Answer::default()).await.unwrap();
        assert!(next.starts_with(&format!("https://login.firma.de/saml/{}/respond?code=", self.tenant)), "{next}");
        query(&next, "code")
    }

    async fn respond(&self, code: &str, browser: Option<&str>) -> Result<PostForm, String> {
        match self.oidc.saml_respond(&self.instance, self.tenant, code, browser).await {
            Ok(Step::Post(form)) => Ok(form),
            Ok(other) => panic!("{other:?}"),
            Err(error) => Err(error.to_string()),
        }
    }

    /// A whole login of alice's with a session of hers.
    async fn log_in(&self, session: &str) -> SamlLogin {
        let start = self.begin(&authn_request("", "")).await;
        let code = self.finish(&start, session).await;
        let form = self.respond(&code, Some(&start.secret)).await.unwrap();
        self.read(&form, "_q1", &[]).await.unwrap()
    }

    fn entity(&self) -> String {
        self.oidc.saml_idp(&self.instance, self.tenant).entity_id
    }

    async fn certificate(&self) -> Vec<u8> {
        let metadata = self.oidc.saml_idp_metadata(&self.instance, self.tenant).await.unwrap();
        STANDARD.decode(between(&metadata, "<ds:X509Certificate>", "<")).unwrap()
    }

    /// Reads a Response as the service does.
    async fn read(&self, form: &PostForm, request: &str, keys: &[SpKey]) -> Result<SamlLogin, String> {
        assert_eq!(form.field, "SAMLResponse");
        let expected = Expected {
            idp_entity_id: &self.entity(),
            certificates: &[self.certificate().await],
            sp_entity_id: SP,
            acs_url: &form.target,
            request_id: request,
            now: Timestamp::now(),
            decryption_keys: keys,
        };
        verify_response(&form.message, expected).map_err(|error| error.to_string())
    }

    /// The service's LogoutRequest.
    fn logout_request(&self, login: &SamlLogin, now: Timestamp) -> send::Message {
        send::logout_request(&LogoutRequestOut {
            destination: &self.oidc.saml_idp(&self.instance, self.tenant).slo_url,
            request_id: "_lo1",
            issuer: SP,
            name_id: &login.subject,
            name_id_format: login.name_id_format.as_deref(),
            session_index: login.session_index.as_deref(),
            by_person: true,
            now,
        })
    }

    async fn lives(&self, session: &str) -> bool {
        self.identity.session(self.instance.id, session).await.is_ok()
    }

    async fn slo(&self, message: SloMessage) -> Result<Option<String>, String> {
        self.oidc.saml_idp_slo(&self.instance, self.tenant, message).await.map_err(|error| error.to_string())
    }
}

fn query(url: &str, name: &str) -> String {
    let url = url::Url::parse(url).unwrap();
    url.query_pairs().find(|(key, _)| key == name).unwrap_or_else(|| panic!("{name} in {url}")).1.into_owned()
}

fn between(text: &str, start: &str, end: &str) -> String {
    text.split_once(start).unwrap_or_else(|| panic!("{start} in {text}")).1.split(end).next().unwrap().to_owned()
}

fn xml_of(form: &PostForm) -> String {
    String::from_utf8(STANDARD.decode(&form.message).unwrap()).unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_login_from_request_to_response(pool: PgPool) {
    let s = setup(&pool).await;
    let start = s.begin(&authn_request("", "")).await;
    assert!(start.url.starts_with("https://login.firma.de/login?authRequest=ar1."), "{}", start.url);
    let alice = session(&s).await;
    let code = s.finish(&start, &alice).await;
    let form = s.respond(&code, Some(&start.secret)).await.unwrap();
    assert_eq!((form.target.as_str(), form.relay_state.as_deref()), (ACS, Some("back-to-page")));
    let login = s.read(&form, "_q1", &[]).await.unwrap();
    assert_eq!(login.name_id_format.as_deref(), Some(NameIdFormat::Persistent.uri()));
    assert!(!login.subject.contains("alice") && !login.subject.contains(&s.alice.to_string()));
    assert_eq!(login.attributes["urn:oid:0.9.2342.19200300.100.1.3"], ["alice@firma.de"]);
    assert_eq!(login.attributes["urn:oid:2.5.4.42"], ["Alice van"]);
    assert_eq!(login.attributes["urn:oid:2.5.4.4"], ["Beispiel"]);
    assert!(login.session_index.is_some() && login.session_ends.is_some() && !login.multi_factor);
    // Both the Response and the Assertion are signed.
    assert_eq!(xml_of(&form).matches("<ds:Signature ").count(), 2);
    // Used up: neither the code nor another one of the same login.
    assert!(s.respond(&code, Some(&start.secret)).await.is_err());

    // The same identifier at the next login, another at another application.
    assert_eq!(s.log_in(&alice).await.subject, login.subject);
    let mut other = wiki(&s.service);
    other.entity_id = "https://other.example".into();
    let app = register(&s, s.tenant, s.project, other).await.unwrap();
    let start = s.begin(&request_from("https://other.example", Timestamp::now(), "", "")).await;
    let code = s.finish(&start, &alice).await;
    s.respond(&code, Some(&start.secret)).await.unwrap();
    let elsewhere = sqlx::query_scalar!("SELECT name_id FROM saml_name_ids WHERE application_id = $1", app)
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_ne!(elsewhere, login.subject);
}

/// Only the browser that began a login gets its Response, at the tenant it is for.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_response_opens_in_one_browser_only(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = session(&s).await;
    let start = s.begin(&authn_request("", "")).await;
    let code = s.finish(&start, &alice).await;
    assert!(s.respond(&code, None).await.is_err());
    assert!(s.respond(&code, Some(&"x".repeat(43))).await.is_err());
    let other = s.identity.add_tenant(s.instance.id, "Other", "test").await.unwrap();
    assert!(s.oidc.saml_respond(&s.instance, other, &code, Some(&start.secret)).await.is_err());
    // It is no code of OpenID Connect's either.
    let token = kernoid_passport::TokenRequest {
        grant_type: Some("authorization_code".into()),
        code: Some(code.clone()),
        redirect_uri: Some(ACS.into()),
        client_id: Some(s.app.to_string()),
        code_verifier: Some("a".repeat(43)),
        ..Default::default()
    };
    assert!(s.oidc.token(&s.instance, &token).await.is_err());
    s.respond(&code, Some(&start.secret)).await.unwrap();

    // A browser with a cookie keeps it; what is no secret is replaced.
    let known = s.oidc.saml_sso(&s.instance, s.tenant, arrives(&authn_request("", "")), Some(&start.secret)).await;
    let SamlSso::Login(again) = known.unwrap() else { panic!() };
    assert_eq!(again.secret, start.secret);
    let chosen = s.oidc.saml_sso(&s.instance, s.tenant, arrives(&authn_request("", "")), Some("chosen")).await;
    let SamlSso::Login(again) = chosen.unwrap() else { panic!() };
    assert_ne!(again.secret, "chosen");

    // A session that ended meanwhile: no assertion.
    let start = s.begin(&authn_request("", "")).await;
    let code = s.finish(&start, &alice).await;
    s.identity.terminate_session(s.instance.id, &alice).await.unwrap();
    let form = s.respond(&code, Some(&start.secret)).await;
    assert!(form.is_err() || !xml_of(&form.unwrap()).contains("<saml:Assertion"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn requests_that_are_refused(pool: PgPool) {
    let s = setup(&pool).await;
    let sso_url = s.oidc.saml_idp(&s.instance, s.tenant).sso_url;
    let refused = async |xml: String| s.sso(&xml).await.unwrap_err();
    // An address that is not registered: open redirection, or theft of the assertion.
    for url in ["https://evil.example/acs", "https://wiki.example/saml/acs/", "https://wiki.example/saml/acs?x=1"] {
        refused(authn_request(&format!(r#"AssertionConsumerServiceURL="{url}""#), "")).await;
    }
    refused(authn_request(r#"AssertionConsumerServiceIndex="3""#, "")).await;
    refused(authn_request(r#"AssertionConsumerServiceIndex="-1""#, "")).await;
    refused(authn_request(&format!(r#"AssertionConsumerServiceIndex="0" AssertionConsumerServiceURL="{ACS}""#), ""))
        .await;
    // Registered ones, by address and by index.
    s.begin(&authn_request(&format!(r#"AssertionConsumerServiceURL="{ACS}/two""#), "")).await;
    s.begin(&authn_request(r#"AssertionConsumerServiceIndex="7""#, "")).await;
    // For somebody else, of somebody unknown, or old.
    refused(authn_request(r#"Destination="https://other.example/sso""#, "")).await;
    s.begin(&authn_request(&format!(r#"Destination="{sso_url}""#), "")).await;
    refused(request_from("https://unknown.example", Timestamp::now(), "", "")).await;
    refused(request_from(SP, Timestamp::now() - SignedDuration::from_mins(20), "", "")).await;
    refused(request_from(SP, Timestamp::now() + SignedDuration::from_mins(20), "", "")).await;
    // Entities, whatever they would become.
    let bomb = r#"<!DOCTYPE r [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>"#;
    refused(format!("{bomb}{}", authn_request("", ""))).await;
    refused(format!(
        r#"<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>{}"#,
        authn_request("", "").replace(SP, "&x;")
    ))
    .await;
    // A bomb of the compression.
    let bomb = STANDARD.encode(kernoid_codec::deflate::deflate(&vec![b' '; 20 << 20]));
    assert!(read_redirect(&format!("SAMLRequest={}", kernoid_codec::percent::form::encode_component(&bomb))).is_err());
    // Another tenant's address: the service is not known there, and its settings cannot be used.
    let other = s.identity.add_tenant(s.instance.id, "Other", "test").await.unwrap();
    assert!(s.oidc.saml_sso(&s.instance, other, arrives(&authn_request("", "")), None).await.is_err());
    assert!(s.oidc.saml_sso(&s.instance, Uuid::now_v7(), arrives(&authn_request("", "")), None).await.is_err());
    // A RelayState nobody needs.
    let long = read_post(Some(&STANDARD.encode(authn_request("", ""))), None, Some(&"r".repeat(5000)));
    assert!(match long {
        Ok(long) => s.oidc.saml_sso(&s.instance, s.tenant, long, None).await.is_err(),
        Err(_) => true,
    });
    // OAuth 2.0 does not know the application.
    let request = AuthorizeRequest {
        response_type: Some("code".into()),
        client_id: Some(s.app.to_string()),
        redirect_uri: Some(ACS.into()),
        scope: Some("openid".into()),
        ..AuthorizeRequest::default()
    };
    assert!(s.oidc.authorize(&s.instance, &request).await.is_err());
    // Switched off.
    let off = ApplicationUpdate { active: Some(false), ..ApplicationUpdate::default() };
    s.oidc.update_application(s.app, &off, "test").await.unwrap();
    refused(authn_request("", "")).await;
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn signatures_of_requests(pool: PgPool) {
    let s = setup(&pool).await;
    let sso_url = s.oidc.saml_idp(&s.instance, s.tenant).sso_url;
    let message = |xml: String| send::Message { id: "_q1".into(), xml, request: true };
    let addressed = message(authn_request(&format!(r#"Destination="{sso_url}""#), ""));
    let sso = async |message: SloMessage| s.oidc.saml_sso(&s.instance, s.tenant, message, None).await;
    let foreign = sp_key(Algorithm::Rsa2048);
    for binding in [Binding::Redirect, Binding::Post] {
        assert!(sso(travels(&addressed, binding, Some(&s.service))).await.is_ok(), "{binding:?}");
        // A signature that does not verify is worse than none.
        assert!(sso(travels(&addressed, binding, Some(&foreign))).await.is_err(), "{binding:?}");
        assert!(sso(travels(&addressed, binding, None)).await.is_ok(), "{binding:?}");
    }
    // Signed, it must say for whom.
    assert!(sso(travels(&message(authn_request("", "")), Binding::Post, Some(&s.service))).await.is_err());
    change(&s, |saml| saml.require_signed_requests = true).await;
    for binding in [Binding::Redirect, Binding::Post] {
        assert!(sso(travels(&addressed, binding, Some(&s.service))).await.is_ok(), "{binding:?}");
        assert!(sso(travels(&addressed, binding, None)).await.is_err(), "{binding:?}");
    }
    // Signature wrapping: the signed request inside another one.
    let Step::Post(form) = addressed.step(&sso_url, Binding::Post, None, Some(&s.service)).unwrap() else { panic!() };
    let signed = xml_of(&form);
    let evil = authn_request(
        &format!(r#"Destination="{sso_url}" AssertionConsumerServiceURL="{ACS}/two""#),
        &format!("<samlp:Extensions>{signed}</samlp:Extensions>"),
    );
    assert!(sso(arrives(&evil)).await.is_err(), "the same ID twice");
    assert!(sso(arrives(&evil.replacen("\"_q1\"", "\"_q2\"", 1))).await.is_err(), "a signature of another element");
    let signature = format!("<ds:Signature{}</ds:Signature>", between(&signed, "<ds:Signature", "</ds:Signature>"));
    let moved = signed.replace(&signature, "");
    let wrapped = evil.replacen("\"_q1\"", "\"_q2\"", 1).replacen(
        "<samlp:Extensions>",
        &format!("{signature}<samlp:Extensions>"),
        1,
    );
    let wrapped = wrapped.replace(&signed, &moved);
    assert!(sso(arrives(&wrapped)).await.is_err(), "wrapped");
}

/// What a service asks for beyond a login, and what it hears if that cannot be.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn requests_with_conditions(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = session(&s).await;
    let status = async |xml: String| match s.sso(&xml).await.unwrap() {
        SamlSso::Answer(Step::Post(form)) => {
            assert_eq!(form.target, ACS);
            let xml = xml_of(&form);
            assert!(!xml.contains("<saml:Assertion") && s.read(&form, "_q1", &[]).await.is_err());
            xml
        }
        other => panic!("{other:?}"),
    };
    let email = format!(r#"<samlp:NameIDPolicy Format="{}"/>"#, NameIdFormat::Email.uri());
    assert!(status(authn_request("", &email)).await.contains("status:InvalidNameIDPolicy"));
    assert!(status(authn_request(r#"IsPassive="true" ForceAuthn="true""#, "")).await.contains("status:NoPassive"));

    // Only with a second factor: a login by password does not do.
    let context = |class: &str| {
        format!(
            r#"<samlp:RequestedAuthnContext><saml:AuthnContextClassRef>{class}</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>"#
        )
    };
    let start = s.begin(&authn_request("", &context("https://refeds.org/profile/mfa"))).await;
    let id = query(&start.url, "authRequest");
    assert!(s.oidc.finish(&s.instance, &id, &alice, Answer::default()).await.is_err());
    let start = s.begin(&authn_request("", &context("urn:oasis:names:tc:SAML:2.0:ac:classes:Password"))).await;
    let code = s.finish(&start, &alice).await;
    let form = s.respond(&code, Some(&start.secret)).await.unwrap();
    assert!(xml_of(&form).contains("ac:classes:Password<"));

    // Somebody else than who logs in.
    let subject = "<saml:Subject><saml:NameID>somebody</saml:NameID></saml:Subject>";
    let start = s.begin(&authn_request("", subject)).await;
    let code = s.finish(&start, &alice).await;
    let xml = xml_of(&s.respond(&code, Some(&start.secret)).await.unwrap());
    assert!(xml.contains("status:UnknownPrincipal") && !xml.contains("<saml:Assertion"), "{xml}");

    // Declined at the login UI; only in the browser of the login, and once.
    let start = s.begin(&authn_request("", "")).await;
    let id = query(&start.url, "authRequest");
    let declined = async |error: &str, browser: &str| {
        s.oidc.saml_respond_declined(&s.instance, s.tenant, &id, error, Some(browser)).await
    };
    assert!(declined("access_denied", &"x".repeat(43)).await.is_err());
    assert!(declined("made_up", &start.secret).await.is_err());
    let Step::Post(form) = declined("access_denied", &start.secret).await.unwrap() else { panic!() };
    assert!(xml_of(&form).contains("status:RequestDenied"));
    assert!(declined("access_denied", &start.secret).await.is_err());
    assert!(s.oidc.finish(&s.instance, &id, &alice, Answer::default()).await.is_err(), "over");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn identifiers_attributes_and_encryption(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = session(&s).await;
    let group = s.identity.add_group(s.tenant, "Editors <&> friends", "test").await.unwrap();
    s.identity.add_group_member(s.tenant, group, s.alice, "test").await.unwrap();
    let attribute = |name: &str, source| Attribute {
        name: name.into(),
        name_format: NameFormat::Basic,
        friendly_name: None,
        source,
    };
    change(&s, |saml| {
        saml.name_id = NameIdFormat::Email;
        saml.attributes = vec![
            attribute("groups", Source::Groups),
            attribute("roles", Source::Roles),
            attribute("org", Source::Fixed("Firma \"&\" Co".into())),
            attribute("external", Source::ExternalId),
        ];
    })
    .await;
    let login = s.log_in(&alice).await;
    assert_eq!(login.subject, "alice@firma.de");
    assert_eq!(login.attributes["groups"], ["Editors <&> friends"]);
    assert_eq!(login.attributes["org"], ["Firma \"&\" Co"]);
    assert!(!login.attributes.contains_key("external") && !login.attributes.contains_key("roles"), "nothing to say");
    // Random at each login.
    change(&s, |saml| saml.name_id = NameIdFormat::Transient).await;
    assert_ne!(s.log_in(&alice).await.subject, s.log_in(&alice).await.subject);
    // No identifier: no login.
    change(&s, |saml| {
        (saml.name_id, saml.name_id_source) = (NameIdFormat::Unspecified, Some(Source::ExternalId));
    })
    .await;
    let start = s.begin(&authn_request("", "")).await;
    let code = s.finish(&start, &alice).await;
    let xml = xml_of(&s.respond(&code, Some(&start.secret)).await.unwrap());
    assert!(!xml.contains("<saml:Assertion") && xml.contains("InvalidNameIDPolicy"));

    // Encrypted for the service: nothing of the person is readable, and nobody else opens it.
    let key = sp_key(Algorithm::Rsa2048);
    change(&s, |saml| {
        (saml.name_id, saml.name_id_source) = (NameIdFormat::Email, None);
        saml.encryption_certificate = Some(STANDARD.encode(&key.certificate));
    })
    .await;
    let start = s.begin(&authn_request("", "")).await;
    let code = s.finish(&start, &alice).await;
    let form = s.respond(&code, Some(&start.secret)).await.unwrap();
    let xml = xml_of(&form);
    assert!(xml.contains("<saml:EncryptedAssertion") && !xml.contains("alice") && !xml.contains("Firma"));
    assert!(s.read(&form, "_q1", &[]).await.is_err());
    assert!(s.read(&form, "_q1", &[sp_key(Algorithm::Rsa2048)]).await.is_err());
    assert_eq!(s.read(&form, "_q1", &[key]).await.unwrap().subject, "alice@firma.de");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn logins_that_begin_at_kernoid(pool: PgPool) {
    let s = setup(&pool).await;
    let begin = async |tenant| s.oidc.saml_start(&s.instance, tenant, s.app, None).await;
    assert!(begin(s.tenant).await.is_err(), "off unless allowed");
    change(&s, |saml| {
        (saml.idp_initiated, saml.default_relay_state) = (true, Some("https://wiki.example/home".into()));
    })
    .await;
    let other = s.identity.add_tenant(s.instance.id, "Other", "test").await.unwrap();
    assert!(begin(other).await.is_err(), "another tenant's address");
    let start = begin(s.tenant).await.unwrap();
    let code = s.finish(&start, &session(&s).await).await;
    let form = s.respond(&code, Some(&start.secret)).await.unwrap();
    assert_eq!((form.target.as_str(), form.relay_state.as_deref()), (ACS, Some("https://wiki.example/home")));
    assert!(!xml_of(&form).contains("InResponseTo"));
}

/// Access rules and the second factor hold as for every application.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_rules_of_applications_hold(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = session(&s).await;
    let start = s.begin(&authn_request("", "")).await;
    let update = ApplicationUpdate { mfa_required: Some(true), ..ApplicationUpdate::default() };
    s.oidc.update_application(s.app, &update, "test").await.unwrap();
    let id = query(&start.url, "authRequest");
    assert!(s.oidc.finish(&s.instance, &id, &alice, Answer::default()).await.is_err());
    // Of the options, consent is the one there is.
    let options = |options: AppOptions| ApplicationUpdate {
        mfa_required: Some(false),
        options: Some(options),
        ..ApplicationUpdate::default()
    };
    let offline = options(AppOptions { offline_access: true, ..AppOptions::default() });
    assert!(s.oidc.update_application(s.app, &offline, "test").await.is_err());
    let consent = options(AppOptions { consent_required: true, ..AppOptions::default() });
    s.oidc.update_application(s.app, &consent, "test").await.unwrap();
    assert!(s.oidc.finish(&s.instance, &id, &alice, Answer::default()).await.is_err(), "asked first");
    let agreed = Answer { consent: true, confirmed: false };
    s.oidc.finish(&s.instance, &id, &alice, agreed).await.unwrap();
    // Neither a secret, nor a second application with the entity ID; another tenant may have it.
    assert!(s.oidc.new_client_secret(s.app, None, "test").await.is_err());
    let error = register(&s, s.tenant, s.project, wiki(&s.service)).await.unwrap_err();
    assert!(error.to_string().contains("entity ID"), "{error}");
    let other = s.identity.add_tenant(s.instance.id, "Other", "test").await.unwrap();
    let project = s.identity.add_project(other, "Project", "test").await.unwrap();
    register(&s, other, project, wiki(&s.service)).await.unwrap();
    // Settings that would not work, or would harm.
    let bad: [fn(&mut SamlApp); 8] = [
        |saml| saml.acs_urls.clear(),
        |saml| saml.acs_urls[0].url = "http://wiki.example/acs".into(),
        |saml| saml.acs_urls[0].url = "javascript:alert(1)".into(),
        |saml| saml.acs_urls[1].index = 0,
        |saml| saml.certificates = vec!["AAAA".into()],
        |saml| (saml.require_signed_requests, saml.certificates) = (true, Vec::new()),
        |saml| saml.name_id = NameIdFormat::Unspecified,
        |saml| saml.entity_id = " ".into(),
    ];
    for (position, edit) in bad.into_iter().enumerate() {
        let mut saml = wiki(&s.service);
        saml.entity_id = "https://new.example".into();
        edit(&mut saml);
        assert!(register(&s, s.tenant, s.project, saml).await.is_err(), "{position}");
    }
    // The address kernoid itself calls: not a private one, unless allowed.
    let strict = Oidc::new(EventStore::new(pool), MainKeys::new(Key::random().unwrap(), Vec::new()), "https");
    for url in ["https://127.0.0.1/slo", "https://10.0.0.8/slo", "https://[::1]/slo", "http://wiki.example/slo"] {
        let mut saml = wiki(&s.service);
        saml.slo_soap_url = Some(url.into());
        let update = ApplicationUpdate { saml: Some(saml), ..ApplicationUpdate::default() };
        assert!(strict.update_application(s.app, &update, "test").await.is_err(), "{url}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn keys_change_with_an_overlap(pool: PgPool) {
    let s = setup(&pool).await;
    let old = s.certificate().await;
    let other = s.identity.add_tenant(s.instance.id, "Other", "test").await.unwrap();
    let theirs = s.oidc.saml_idp_metadata(&s.instance, other).await.unwrap();
    assert!(!theirs.contains(&STANDARD.encode(&old)), "each tenant has its own");
    let next = s.oidc.add_saml_idp_key(&s.instance, s.tenant).await.unwrap();
    assert_eq!(s.oidc.add_saml_idp_key(&s.instance, s.tenant).await.unwrap(), next);
    let metadata = s.oidc.saml_idp_metadata(&s.instance, s.tenant).await.unwrap();
    assert_eq!(metadata.matches("<ds:X509Certificate>").count(), 2);
    let alice = session(&s).await;
    s.log_in(&alice).await;
    assert_eq!(s.certificate().await, old, "still signing");
    // Another tenant cannot switch it.
    assert!(s.oidc.activate_saml_idp_key(s.instance.id, other, next).await.is_err());
    s.oidc.activate_saml_idp_key(s.instance.id, s.tenant, next).await.unwrap();
    assert_ne!(s.certificate().await, old);
    s.log_in(&alice).await;
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_service_logs_out(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = session(&s).await;
    let login = s.log_in(&alice).await;
    let request = s.logout_request(&login, Timestamp::now());
    // Unsigned, signed by another, changed, old, or for another tenant: nothing happens.
    let foreign = sp_key(Algorithm::Rsa2048);
    for binding in [Binding::Redirect, Binding::Post] {
        assert!(s.slo(travels(&request, binding, None)).await.is_err());
        assert!(s.slo(travels(&request, binding, Some(&foreign))).await.is_err());
        let old = s.logout_request(&login, Timestamp::now() - SignedDuration::from_mins(30));
        assert!(s.slo(travels(&old, binding, Some(&s.service))).await.is_err());
        let other = s.identity.add_tenant(s.instance.id, "Other", "test").await.unwrap();
        let message = travels(&request, binding, Some(&s.service));
        assert!(s.oidc.saml_idp_slo(&s.instance, other, message).await.is_err());
    }
    let mut changed = travels(&request, Binding::Post, Some(&s.service));
    changed.xml = changed.xml.replace(&login.subject, "somebody");
    assert!(s.slo(changed).await.is_err());
    assert!(s.lives(&alice).await);

    let next = s.slo(travels(&request, Binding::Redirect, Some(&s.service))).await.unwrap().unwrap();
    assert!(!s.lives(&alice).await, "ended");
    let logout = next.strip_prefix("https://login.firma.de/saml/logout/").unwrap();
    // It was the only one: straight to the answer, signed, with its RelayState.
    let LogoutPage::Step(Step::Redirect(answer)) = s.oidc.saml_logout_page(&s.instance, logout).await.unwrap() else {
        panic!("an answer")
    };
    assert!(answer.starts_with(SLO), "{answer}");
    let answer = read_redirect(answer.split_once('?').unwrap().1).unwrap();
    answer.verify(&[s.certificate().await]).unwrap();
    assert_eq!(answer.relay_state.as_deref(), Some("state"));
    assert!(answer.xml.contains(r#"InResponseTo="_lo1""#) && answer.xml.contains("status:Success"));
    assert!(!answer.xml.contains("PartialLogout"), "{}", answer.xml);
    assert!(s.oidc.saml_logout_page(&s.instance, logout).await.is_err(), "once");

    // The same message again ends no session begun later.
    let later = session(&s).await;
    s.log_in(&later).await;
    sqlx::query!("UPDATE saml_app_sessions SET created_at = now() + interval '10 minutes'")
        .execute(&s.pool)
        .await
        .unwrap();
    s.slo(travels(&request, Binding::Redirect, Some(&s.service))).await.unwrap();
    assert!(s.lives(&later).await);
}

/// The other services of the session are told in frames, and what they confirm is what the first one hears.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_other_services_hear_of_a_logout(pool: PgPool) {
    let s = setup(&pool).await;
    let blog = sp_key(Algorithm::Rsa2048);
    let mut other = wiki(&blog);
    (other.entity_id, other.slo_url) = ("https://blog.example".into(), Some("https://blog.example/slo".into()));
    other.slo_binding = Binding::Post;
    register(&s, s.tenant, s.project, other).await.unwrap();
    for confirms in [true, false] {
        let alice = session(&s).await;
        let login = s.log_in(&alice).await;
        let start = s.begin(&request_from("https://blog.example", Timestamp::now(), "", "")).await;
        let code = s.finish(&start, &alice).await;
        s.respond(&code, Some(&start.secret)).await.unwrap();

        let request = s.logout_request(&login, Timestamp::now());
        let page = s.slo(travels(&request, Binding::Post, Some(&s.service))).await.unwrap().unwrap();
        assert!(!s.lives(&alice).await);
        let logout = page.strip_prefix("https://login.firma.de/saml/logout/").unwrap();
        let LogoutPage::Frames { frames, next } = s.oidc.saml_logout_page(&s.instance, logout).await.unwrap() else {
            panic!("frames")
        };
        assert_eq!((frames.len(), next), (1, format!("{page}/next")));
        let frame = frames[0].strip_prefix(&format!("{page}/")).unwrap();
        let Step::Post(form) = s.oidc.saml_logout_frame(&s.instance, logout, frame).await.unwrap() else { panic!() };
        assert_eq!(form.target, "https://blog.example/slo");
        let told = read_form(&form);
        told.verify(&[s.certificate().await]).unwrap();
        let answer = |key: &SpKey, issuer: &str, request: &str| {
            let slo_url = s.oidc.saml_idp(&s.instance, s.tenant).slo_url;
            let answer = send::logout_response(&slo_url, "_a", request, issuer, false, Timestamp::now());
            travels(&answer, Binding::Post, Some(key))
        };
        // Another service cannot confirm for it.
        assert!(s.slo(answer(&s.service, SP, frame)).await.is_err());
        assert!(s.slo(answer(&s.service, "https://blog.example", frame)).await.is_err());
        assert!(s.slo(answer(&blog, "https://blog.example", "_unknown")).await.is_err());
        if confirms {
            assert_eq!(s.slo(answer(&blog, "https://blog.example", frame)).await.unwrap(), None);
        }
        let Step::Redirect(answer) = s.oidc.saml_logout_next(&s.instance, logout).await.unwrap() else { panic!() };
        let answer = read_redirect(answer.split_once('?').unwrap().1).unwrap();
        assert_eq!(answer.xml.contains("status:PartialLogout"), !confirms, "{}", answer.xml);
    }
    // Logging out at kernoid itself: the services in frames, then the login UI.
    let alice = session(&s).await;
    s.log_in(&alice).await;
    let page = s.oidc.logout(&s.instance, &alice).await.unwrap().expect("a page");
    assert!(!s.lives(&alice).await);
    let logout = page.strip_prefix("https://login.firma.de/saml/logout/").unwrap();
    let LogoutPage::Frames { frames, .. } = s.oidc.saml_logout_page(&s.instance, logout).await.unwrap() else {
        panic!("frames")
    };
    assert_eq!(frames.len(), 1);
    let end = s.oidc.saml_logout_next(&s.instance, logout).await.unwrap();
    assert_eq!(end, Step::Redirect("https://login.firma.de/login/logged-out".into()));
}

/// What a service answers to a SOAP message, and what it was sent.
struct Soap {
    address: String,
    received: Arc<Mutex<Vec<String>>>,
    answer: Arc<Mutex<String>>,
}

async fn soap() -> Soap {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/soap", listener.local_addr().unwrap());
    let (received, answer) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(String::new())));
    let (keep, say) = (received.clone(), answer.clone());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            loop {
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                request.extend_from_slice(&buffer[..read]);
                if read == 0 || request.ends_with(b"</soap:Envelope>") {
                    break;
                }
            }
            let request = String::from_utf8(request).unwrap();
            let id = between(&request, " ID=\"", "\"");
            keep.lock().unwrap().push(request);
            let body = say.lock().unwrap().replace("{id}", &id);
            let answer = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/xml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    Soap { address, received, answer }
}

fn soap_answer(request: &str, issuer: &str) -> String {
    let answer = send::logout_response("https://login.firma.de", "_sa", request, issuer, false, Timestamp::now()).xml;
    format!(r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>{answer}</s:Body></s:Envelope>"#)
}

/// A session that ends without a browser: kernoid tells the service itself, and again until it confirms.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn sessions_that_end_without_a_browser(pool: PgPool) {
    let s = setup(&pool).await;
    let soap = soap().await;
    let address = soap.address.clone();
    change(&s, |saml| saml.slo_soap_url = Some(address)).await;
    let alice = session(&s).await;
    let login = s.log_in(&alice).await;
    assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().queued, 0, "it lives");
    let id = s.identity.session(s.instance.id, &alice).await.unwrap().id;
    s.identity.terminate_session_by_id(s.instance.id, id, "admin").await.unwrap();
    // Answers that confirm nothing: another issuer, another request, too much, entities, no XML at all.
    let bad = [
        soap_answer("{id}", "https://evil.example"),
        soap_answer("_other", SP),
        format!("<!DOCTYPE a [<!ENTITY x \"y\">]>{}", soap_answer("{id}", SP)),
        soap_answer("{id}", SP).replace("status:Success", "status:Responder"),
        " ".repeat(send::MAX_SOAP + 1),
        "OK".into(),
    ];
    for answer in bad {
        soap.answer.lock().unwrap().clone_from(&answer);
        let done = s.oidc.deliver_saml_logouts(None).await.unwrap();
        assert_eq!((done.delivered, done.failed), (0, 1), "{:.200}", answer);
        assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().failed, 0, "not at once again");
        sqlx::query!("UPDATE saml_logout_notices SET next_attempt_at = now()").execute(&s.pool).await.unwrap();
    }
    *soap.answer.lock().unwrap() = soap_answer("{id}", SP);
    assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().delivered, 1);
    assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().delivered, 0, "done");
    let sent = soap.received.lock().unwrap().last().unwrap().clone();
    assert!(sent.contains(&login.subject) && sent.contains(login.session_index.as_deref().unwrap()));
    assert!(sent.to_ascii_lowercase().contains("soapaction: \"http://www.oasis-open.org/committees/security\""));
    assert!(sent.contains("<ds:Signature "));

    // A service that hears by SOAP needs no frame, also when the person logs out.
    let alice = session(&s).await;
    s.log_in(&alice).await;
    assert_eq!(s.oidc.logout(&s.instance, &alice).await.unwrap(), None);
    assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().delivered, 1);
}

/// Nothing of a login is left of an erased account, and events name neither keys nor people.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_is_kept(pool: PgPool) {
    let s = setup(&pool).await;
    let alice = session(&s).await;
    let login = s.log_in(&alice).await;
    let events =
        sqlx::query_scalar!(r#"SELECT payload::text AS "payload!" FROM events"#).fetch_all(&pool).await.unwrap();
    let private = STANDARD.encode(&s.service.private[..]);
    assert!(events.iter().all(|event| !event.contains(&login.subject) && !event.contains(&private)));
    s.identity.set_account_active(s.alice, false, "test").await.unwrap();
    s.identity.remove_account(s.alice, "test", |_| Box::pin(async { Ok(()) })).await.unwrap();
    for (table, left) in [
        ("saml_name_ids", sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM saml_name_ids"#).fetch_one(&pool).await),
        (
            "saml_app_sessions",
            sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM saml_app_sessions"#).fetch_one(&pool).await,
        ),
    ] {
        assert_eq!(left.unwrap(), 0, "{table}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn metadata_becomes_settings(pool: PgPool) {
    let s = setup(&pool).await;
    let certificate = STANDARD.encode(&s.service.certificate);
    let metadata = format!(
        r#"<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://new.example"><md:SPSSODescriptor AuthnRequestsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{certificate}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://new.example/slo"/><md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://new.example/a" index="1"/><md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://new.example/b" index="2" isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>"#
    );
    let saml = s.oidc.read_saml_metadata(metadata.clone()).await.unwrap();
    assert_eq!(saml.entity_id, "https://new.example");
    assert_eq!(saml.acs_urls[0], Acs { url: "https://new.example/b".into(), index: 2 });
    assert_eq!(saml.slo_url.as_deref(), Some("https://new.example/slo"));
    assert!(saml.require_signed_requests && saml.name_id == NameIdFormat::Email && saml.certificates == [certificate]);
    register(&s, s.tenant, s.project, saml).await.unwrap();
    // kernoid's own metadata is of a provider, not of a service.
    let own = s.oidc.saml_idp_metadata(&s.instance, s.tenant).await.unwrap();
    for text in [own.as_str(), "", "<a/>", &metadata.replace("https://new.example/b", "http://10.0.0.1/b")] {
        assert!(s.oidc.read_saml_metadata(text.into()).await.is_err());
    }
}
