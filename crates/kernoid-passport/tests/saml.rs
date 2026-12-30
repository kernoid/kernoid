// SPDX-License-Identifier: AGPL-3.0-or-later
//! Verifying SAML Responses: genuine ones pass; tampered, foreign, wrapped and expired ones do not. Responses are
//! signed with a key and certificate made for the test (`kernoid_accounts::certificate`) by kernoid's own XML signatures (`saml::xmldsig`).

#[path = "support/soap.rs"]
mod soap;

use std::collections::HashMap;

use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{DomainName, Identity, session::ClientMeta};
use kernoid_codec::base64::STANDARD;
use kernoid_passport::{
    Oidc,
    federation::{Browser, IdpSettings, SamlSettings},
    saml::{
        Expected,
        keys::{PublicKey, SigningKey},
        send::Step,
        verify_response,
        xmldsig::{self, Style},
    },
};
use kernoid_store::events::EventStore;
use kernoid_store::{MainKeys, crypto::Key};
use sqlx::PgPool;

const IDP: &str = "https://idp.example/saml";
const SP: &str = "https://login.firma.de/idp/saml";
const ACS: &str = "https://login.firma.de/idp/saml/acs";
const REQUEST: &str = "_req-1";

struct Signer {
    certificate: Vec<u8>,
    key: SigningKey,
}

fn new_signer() -> Signer {
    use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
    let made = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let certificate = Params::new(["idp.example"]).self_signed(&made).unwrap();
    Signer { certificate: certificate.der().to_vec(), key: SigningKey::from_pkcs8(made.pkcs8_der()).unwrap() }
}

/// A Response with an Assertion `_a1` to sign; `name_id` and `audience` can be varied.
fn template(name_id: &str, audience: &str, in_response_to: &str, ends: jiff::Timestamp) -> String {
    let now = Timestamp::now().strftime("%Y-%m-%dT%H:%M:%SZ");
    let ends = ends.strftime("%Y-%m-%dT%H:%M:%SZ");
    format!(
        r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" IssueInstant="{now}" Destination="{ACS}" InResponseTo="{in_response_to}"><saml:Issuer>{IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a1" Version="2.0" IssueInstant="{now}"><saml:Issuer>{IDP}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{in_response_to}" NotOnOrAfter="{ends}" Recipient="{ACS}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{now}" NotOnOrAfter="{ends}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{now}" SessionIndex="_s1"><saml:AuthnContext><saml:AuthnContextClassRef>http://schemas.microsoft.com/claims/multipleauthn</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><saml:AttributeValue>bob@firma.de</saml:AttributeValue></saml:Attribute><saml:Attribute Name="displayName"><saml:AttributeValue>Bob</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"##
    )
}

/// Signs the Assertion `_a1` of a Response.
fn sign(signer: &Signer, xml: &str) -> String {
    sign_id(signer, xml, "_a1")
}

fn sign_id(signer: &Signer, xml: &str, id: &str) -> String {
    xmldsig::sign(xml, id, &signer.key, &Style::default()).unwrap()
}

fn encode(xml: &str) -> String {
    STANDARD.encode(xml)
}

fn expected<'a>(certificates: &'a [Vec<u8>]) -> Expected<'a> {
    Expected {
        idp_entity_id: IDP,
        certificates,
        sp_entity_id: SP,
        acs_url: ACS,
        request_id: REQUEST,
        now: Timestamp::now(),
        decryption_keys: &[],
    }
}

fn valid(signer: &Signer) -> String {
    sign(signer, &template("u-123", SP, REQUEST, Timestamp::now() + SignedDuration::from_mins(5)))
}

#[test]
fn a_genuine_response_passes() {
    let signer = new_signer();
    let certificates = [signer.certificate.clone()];
    let login = verify_response(&encode(&valid(&signer)), expected(&certificates)).unwrap();
    assert_eq!(login.subject, "u-123");
    assert_eq!(login.email(None), Some("bob@firma.de"));
    assert_eq!(login.name(None), Some("Bob"));
    assert!(login.multi_factor);
}

#[test]
fn tampered_and_foreign_responses_fail() {
    let signer = new_signer();
    let certificates = [signer.certificate.clone()];
    let signed = valid(&signer);
    // Changed after signing.
    let tampered = signed.replace(">u-123<", ">admin<");
    assert!(verify_response(&encode(&tampered), expected(&certificates)).is_err());
    // Signed by another key than the configured one.
    let other = new_signer();
    assert!(verify_response(&encode(&signed), expected(&[other.certificate])).is_err());
    // Unsigned.
    let unsigned = template("u-123", SP, REQUEST, Timestamp::now() + SignedDuration::from_mins(5));
    assert!(verify_response(&encode(&unsigned), expected(&certificates)).is_err());
}

#[test]
fn wrapped_signatures_fail() {
    let signer = new_signer();
    let certificates = [signer.certificate.clone()];
    let signed = valid(&signer);
    let start = signed.find("<saml:Assertion").unwrap();
    let end = signed.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let genuine = &signed[start..end];
    let evil = genuine.replace("ID=\"_a1\"", "ID=\"_evil\"").replace(">u-123<", ">admin<");
    // The signed Assertion hidden in Extensions, a forged one where kernoid reads.
    let hidden = format!("{}<samlp:Extensions>{genuine}</samlp:Extensions>{evil}{}", &signed[..start], &signed[end..]);
    let error = verify_response(&encode(&hidden), expected(&certificates)).unwrap_err();
    assert!(error.to_string().contains("not signed"), "{error}");
    // Two Assertions side by side.
    let twice = format!("{}{genuine}{evil}{}", &signed[..start], &signed[end..]);
    assert!(verify_response(&encode(&twice), expected(&certificates)).is_err());
    // A copy with the same ID.
    let duplicate =
        format!("{}{genuine}<samlp:Extensions>{genuine}</samlp:Extensions>{}", &signed[..start], &signed[end..]);
    assert!(verify_response(&encode(&duplicate), expected(&certificates)).is_err());
}

#[test]
fn responses_for_others_or_out_of_time_fail() {
    let signer = new_signer();
    let certificates = [signer.certificate.clone()];
    let in_five = Timestamp::now() + SignedDuration::from_mins(5);
    for (xml, why) in [
        (sign(&signer, &template("u-123", "https://other.example/sp", REQUEST, in_five)), "audience"),
        (sign(&signer, &template("u-123", SP, "_another", in_five)), "request"),
        (sign(&signer, &template("u-123", SP, REQUEST, Timestamp::now() - SignedDuration::from_mins(10))), "expired"),
    ] {
        assert!(verify_response(&encode(&xml), expected(&certificates)).is_err(), "{why}");
    }
    let doctype = format!("<!DOCTYPE x [<!ENTITY e \"u-123\">]>{}", valid(&signer));
    assert!(verify_response(&encode(&doctype), expected(&certificates)).unwrap_err().to_string().contains("DTD"));
}

/// SAML Core 2.5.1 and Profiles 4.1.4: every condition holds, or the assertion is not used.
#[test]
fn conditions_kernoid_cannot_say_yes_to_fail() {
    let signer = new_signer();
    let certificates = [signer.certificate.clone()];
    let template = template("u-123", SP, REQUEST, Timestamp::now() + SignedDuration::from_mins(5));
    let check = |from: &str, to: &str| {
        let changed = template.replace(from, to);
        assert_ne!(changed, template);
        verify_response(&encode(&sign(&signer, &changed)), expected(&certificates))
    };
    let end = "</saml:Conditions>";
    let restriction = |audience: &str| {
        format!("<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>{end}")
    };
    // Another restriction kernoid is in, a list kernoid is one of, and conditions that are met by using it once here.
    check(end, &restriction(SP)).unwrap();
    check("<saml:Audience>", "<saml:Audience>https://other.example/sp</saml:Audience><saml:Audience>").unwrap();
    check(end, &format!("<saml:OneTimeUse/><saml:ProxyRestriction Count=\"0\"/>{end}")).unwrap();
    let later = (Timestamp::now() + SignedDuration::from_hours(8)).strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    check("SessionIndex=", &format!("SessionNotOnOrAfter=\"{later}\" SessionIndex=")).unwrap();

    let in_response = format!("<saml:SubjectConfirmationData InResponseTo=\"{REQUEST}\"");
    let past = (Timestamp::now() - SignedDuration::from_mins(10)).strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    let just = (Timestamp::now() - SignedDuration::from_secs(5)).strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    for (from, to, why) in [
        (end, restriction("https://other.example/sp"), "a restriction kernoid is not in"),
        (end, format!("<x:Condition xmlns:x=\"urn:x\"/>{end}"), "an unknown condition"),
        (end, format!("<saml:Condition/>{end}"), "a condition of an unknown type"),
        (in_response.as_str(), "<saml:SubjectConfirmationData".into(), "no request in the confirmation"),
        (
            in_response.as_str(),
            format!("<saml:SubjectConfirmationData NotBefore=\"{later}\" InResponseTo=\"{REQUEST}\""),
            "not confirmed yet",
        ),
        ("SessionIndex=", format!("SessionNotOnOrAfter=\"{past}\" SessionIndex="), "a session that is over"),
        ("SessionIndex=", format!("SessionNotOnOrAfter=\"{just}\" SessionIndex="), "a session that is just over"),
    ] {
        assert!(check(from, &to).is_err(), "{why}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_saml_login_creates_the_account_once(pool: PgPool) {
    let events = EventStore::new(pool.clone());
    let identity = Identity::new(events.clone());
    let oidc = Oidc::new(events, MainKeys::new(Key::random().unwrap(), Vec::new()), "https");
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let id = identity.add_instance("Firma", &domain("login.firma.de"), "test").await.unwrap();
    let tenant = identity.add_tenant(id, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    let instance = identity.instance_by_host("login.firma.de").await.unwrap().unwrap();
    assert_eq!(oidc.saml_entity_id(&instance.primary_domain), SP);
    assert_eq!(oidc.saml_acs_url(&instance.primary_domain), ACS);

    let signer = new_signer();
    let settings = IdpSettings {
        name: "ADFS".into(),
        issuer: IDP.into(),
        client_id: String::new(),
        scopes: Vec::new(),
        domains: vec!["firma.de".into()],
        auto_create: true,
        auto_link: false,
        sync_profile: false,
        register: false,
        saml: Some(SamlSettings {
            sso_url: "https://idp.example/saml/sso".into(),
            certificates: vec![STANDARD.encode(&signer.certificate)],
            email_attribute: None,
            name_attribute: None,
            sign_requests: false,
            slo_url: None,
            ..SamlSettings::default()
        }),
    };
    let idp = oidc.add_identity_provider(tenant, &settings, None, "test").await.unwrap();
    assert_eq!(oidc.identity_provider(idp).await.unwrap().settings.kind(), "saml");

    // The AuthnRequest kernoid sends: deflated, base64, with the RelayState kernoid gets back.
    let start = open(&oidc, &instance, &oidc.start_idp_login(&instance, idp, None, None).await.unwrap()).await;
    assert!(start.as_str().starts_with("https://idp.example/saml/sso?"));
    let query: HashMap<String, String> = start.query_pairs().into_owned().collect();
    let request = kernoid_codec::deflate::inflate(&STANDARD.decode(&query["SAMLRequest"]).unwrap()).unwrap();
    let request = String::from_utf8(request).unwrap();
    assert!(request.contains(&format!("AssertionConsumerServiceURL=\"{ACS}\"")), "{request}");
    let request_id = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();

    // The provider posts a signed Response for it.
    let response =
        sign(&signer, &template("ext-bob", SP, &request_id, Timestamp::now() + SignedDuration::from_mins(5)));
    let back =
        oidc.saml_acs(&instance, Some(&query["RelayState"]), Some(&encode(&response)), Some(&"b".repeat(43))).await;
    let fragment: HashMap<String, String> =
        kernoid_codec::percent::form::parse(back.split_once('#').unwrap().1).collect();
    let login = fragment.get("login").unwrap_or_else(|| panic!("{fragment:?}"));
    let result = oidc.exchange_idp_login(instance.id, login, &browser(), None, &ClientMeta::default()).await.unwrap();
    assert_eq!(result.session.account.address, "bob@firma.de");
    assert_eq!(result.session.account.display_name, "Bob");
    let checks = identity.session(instance.id, &result.session.token).await.unwrap().checks;
    assert_eq!(checks, ["idp", "idp_mfa"]);

    // The Response posted in a browser that did not start the login.
    let start = open(&oidc, &instance, &oidc.start_idp_login(&instance, idp, None, None).await.unwrap()).await;
    let state = start.query_pairs().find(|(name, _)| name == "RelayState").unwrap().1.into_owned();
    for other in [None, Some("o".repeat(43))] {
        let back = oidc.saml_acs(&instance, Some(&state), Some(&encode(&response)), other.as_deref()).await;
        assert!(back.contains("not+started") || back.contains("not%20started"), "{back}");
    }

    // The same Response again is refused: its login is used up.
    let again =
        oidc.saml_acs(&instance, Some(&query["RelayState"]), Some(&encode(&response)), Some(&"b".repeat(43))).await;
    assert!(again.contains("error="), "{again}");
    // A Response for another request is refused too.
    let start = open(&oidc, &instance, &oidc.start_idp_login(&instance, idp, None, None).await.unwrap()).await;
    let query: HashMap<String, String> = start.query_pairs().into_owned().collect();
    let replayed =
        oidc.saml_acs(&instance, Some(&query["RelayState"]), Some(&encode(&response)), Some(&"b".repeat(43))).await;
    assert!(replayed.contains("error="), "{replayed}");
    let metadata = oidc.saml_metadata(&instance).await.unwrap();
    assert!(metadata.contains(&format!("entityID=\"{SP}\"")) && metadata.contains(ACS));
    let key = oidc.saml_sp_key(&instance).await.unwrap();
    assert!(metadata.contains(&STANDARD.encode(&key.certificate)), "the metadata carries kernoid's certificate");
    assert!(metadata.contains("https://login.firma.de/idp/saml/slo"));
}

/// Encrypts the Assertion of a signed Response for kernoid's certificate, the way providers do: AES-256-GCM for the
/// Assertion, RSA-OAEP for the key – done here with aws-lc-rs, independently of kernoid's decryption.
fn encrypt_assertion(response: &str, certificate: &[u8]) -> String {
    use aws_lc_rs::{aead, rand, rsa};
    let start = response.find("<saml:Assertion").unwrap();
    let end = response.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    rand::fill(&mut key).unwrap();
    rand::fill(&mut iv).unwrap();
    let sealing = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap());
    let mut data = response.as_bytes()[start..end].to_vec();
    sealing.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(iv), aead::Aad::empty(), &mut data).unwrap();
    let cipher = [iv.as_slice(), &data].concat();
    let spki = PublicKey::from_certificate(certificate).unwrap().spki().to_vec();
    let public = rsa::OaepPublicEncryptingKey::new(rsa::PublicEncryptingKey::from_der(&spki).unwrap()).unwrap();
    let mut wrapped = vec![0; public.ciphertext_size()];
    let wrapped = public.encrypt(&rsa::OAEP_SHA1_MGF1SHA1, &key, &mut wrapped, None).unwrap().to_vec();
    let encrypted = format!(
        concat!(
            r#"<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" "#,
            r#"Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod "#,
            r#"Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p">"#,
            r#"<ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/></xenc:EncryptionMethod>"#,
            r#"<xenc:CipherData><xenc:CipherValue>{key}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>"#,
            r#"</ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{data}</xenc:CipherValue></xenc:CipherData>"#,
            r#"</xenc:EncryptedData></saml:EncryptedAssertion>"#
        ),
        key = STANDARD.encode(wrapped),
        data = STANDARD.encode(cipher),
    );
    format!("{}{encrypted}{}", &response[..start], &response[end..])
}

/// A redirect-binding message as a provider sends it: deflated, base64, URL-encoded – signed with `signer` if given.
/// The address of a step in the redirect binding.
fn address(step: Step) -> String {
    match step {
        Step::Redirect(url) => url,
        Step::Post(form) => panic!("{form:?}"),
    }
}

fn redirect_query(parameter: &str, xml: &str, relay_state: &str, signer: Option<&Signer>) -> String {
    let encode = kernoid_codec::percent::form::encode_component;
    let deflated = kernoid_codec::deflate::deflate(xml.as_bytes());
    let mut query = format!("{parameter}={}&RelayState={}", encode(&STANDARD.encode(deflated)), encode(relay_state));
    if let Some(signer) = signer {
        let algorithm = signer.key.algorithm().uri();
        query.push_str(&format!("&SigAlg={}", encode(algorithm)));
        let signature = signer.key.sign(query.as_bytes()).unwrap();
        query.push_str(&format!("&Signature={}", encode(&STANDARD.encode(signature))));
    }
    query
}

struct SamlSetup {
    oidc: Oidc,
    identity: Identity,
    instance: kernoid_accounts::InstanceInfo,
    tenant: uuid::Uuid,
    signer: Signer,
    idp: uuid::Uuid,
}

async fn saml_setup(pool: &PgPool, sign_requests: bool) -> SamlSetup {
    let events = EventStore::new(pool.clone());
    let identity = Identity::new(events.clone());
    let oidc = Oidc::new(events, MainKeys::new(Key::random().unwrap(), Vec::new()), "https");
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let id = identity.add_instance("Firma", &domain("login.firma.de"), "test").await.unwrap();
    let tenant = identity.add_tenant(id, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    let instance = identity.instance_by_host("login.firma.de").await.unwrap().unwrap();
    let signer = new_signer();
    let settings = IdpSettings {
        name: "ADFS".into(),
        issuer: IDP.into(),
        client_id: String::new(),
        scopes: Vec::new(),
        domains: vec!["firma.de".into()],
        auto_create: true,
        auto_link: false,
        sync_profile: false,
        register: false,
        saml: Some(SamlSettings {
            sso_url: "https://idp.example/saml/sso".into(),
            certificates: vec![STANDARD.encode(&signer.certificate)],
            email_attribute: None,
            name_attribute: None,
            sign_requests,
            slo_url: Some("https://idp.example/saml/slo".into()),
            ..SamlSettings::default()
        }),
    };
    let idp = oidc.add_identity_provider(tenant, &settings, None, "test").await.unwrap();
    SamlSetup { oidc, identity, instance, tenant, signer, idp }
}

/// The browser of these tests, as its cookie has it.
fn browser() -> Browser {
    Browser { secret: Some("b".repeat(43)), own_page: true }
}

/// Opens the address a login starts with in that browser; returns where kernoid sends it: to the provider.
async fn open(oidc: &Oidc, instance: &kernoid_accounts::InstanceInfo, url: &str) -> url::Url {
    let login = url.strip_prefix("https://login.firma.de/idp/start?login=").expect("an address of kernoid's");
    let start = oidc.idp_start(instance, login, browser().secret.as_deref()).await.unwrap();
    url::Url::parse(&start.url).unwrap()
}

/// A login at the provider with `make` turning the signed Response into what the provider posts; returns the session.
async fn saml_login(s: &SamlSetup, make: impl Fn(String) -> String) -> kernoid_accounts::session::NewSession {
    let signed = |xml: String| make(sign(&s.signer, &xml));
    let fragment = saml_answer(s, signed).await;
    let login = fragment.get("login").unwrap_or_else(|| panic!("{fragment:?}"));
    s.oidc.exchange_idp_login(s.instance.id, login, &browser(), None, &ClientMeta::default()).await.unwrap().session
}

/// The same with `make` turning the unsigned Response into it; returns what the login UI gets.
async fn saml_answer(s: &SamlSetup, make: impl Fn(String) -> String) -> HashMap<String, String> {
    let start =
        open(&s.oidc, &s.instance, &s.oidc.start_idp_login(&s.instance, s.idp, None, None).await.unwrap()).await;
    let query: HashMap<String, String> = start.query_pairs().into_owned().collect();
    let request = kernoid_codec::deflate::inflate(&STANDARD.decode(&query["SAMLRequest"]).unwrap()).unwrap();
    let request = String::from_utf8(request).unwrap();
    let request_id = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    let response = make(template("ext-bob", SP, &request_id, Timestamp::now() + SignedDuration::from_mins(5)));
    let back =
        s.oidc.saml_acs(&s.instance, Some(&query["RelayState"]), Some(&encode(&response)), Some(&"b".repeat(43))).await;
    kernoid_codec::percent::form::parse(back.split_once('#').unwrap().1).collect()
}

/// A transient NameID is another at each login: registering by it would make another account each time. Who is known
/// – by it, as some providers call a name that stays "transient", or by the address – still logs in.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_transient_name_registers_nobody(pool: PgPool) {
    let s = saml_setup(&pool, false).await;
    let info = s.oidc.identity_provider(s.idp).await.unwrap();
    let open = IdpSettings { auto_create: false, register: true, ..info.settings };
    s.oidc.update_identity_provider(s.tenant, s.idp, &open, "test").await.unwrap();
    s.identity.set_registration(s.tenant, true, &[], "test").await.unwrap();
    let transient = |xml: String| {
        let xml = xml.replace("bob@firma.de", "bob@elsewhere.example");
        sign(&s.signer, &xml.replace("nameid-format:persistent", "nameid-format:transient"))
    };
    let refused = saml_answer(&s, transient).await;
    assert!(refused["error"].contains("no kernoid account"), "{refused:?}");
    let persistent = |xml: String| sign(&s.signer, &xml.replace("bob@firma.de", "bob@elsewhere.example"));
    assert!(saml_answer(&s, persistent).await.contains_key("login"));
    assert!(saml_answer(&s, transient).await.contains_key("login"), "the name is known now");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn encrypted_assertions_and_signed_requests(pool: PgPool) {
    let s = saml_setup(&pool, true).await;
    let key = s.oidc.saml_sp_key(&s.instance).await.unwrap();
    // The AuthnRequest is signed with kernoid's key.
    let start =
        open(&s.oidc, &s.instance, &s.oidc.start_idp_login(&s.instance, s.idp, None, None).await.unwrap()).await;
    let message = kernoid_passport::saml::read_redirect(start.query().unwrap()).unwrap();
    assert!(message.request && message.xml.contains("AuthnRequest"));
    message.verify(std::slice::from_ref(&key.certificate)).unwrap();
    assert!(message.verify(std::slice::from_ref(&s.signer.certificate)).is_err());

    // An encrypted Assertion is decrypted with kernoid's key, then checked as usual.
    let certificate = key.certificate.clone();
    let session = saml_login(&s, |response| encrypt_assertion(&response, &certificate)).await;
    assert_eq!(session.account.address, "bob@firma.de");
    // Encrypted for another key, or tampered: refused.
    let certificates = [s.signer.certificate.clone()];
    let signed = valid(&s.signer);
    let foreign = kernoid_passport::saml::SpKey::generate("https://other.example/idp/saml").unwrap();
    let for_others = encrypt_assertion(&signed, &foreign.certificate);
    let keys = [key.clone()];
    let with_key = Expected { decryption_keys: &keys, ..expected(&certificates) };
    assert!(verify_response(&encode(&for_others), with_key).is_err());
    let mine = encrypt_assertion(&signed, &key.certificate);
    verify_response(&encode(&mine), with_key).unwrap();
    let start = mine.find("<xenc:CipherValue>").unwrap() + "<xenc:CipherValue>".len() + 10;
    let mut tampered = mine.clone();
    tampered.replace_range(start..start + 1, if &mine[start..start + 1] == "A" { "B" } else { "A" });
    assert!(verify_response(&encode(&tampered), with_key).is_err());
    // Without kernoid's key, an encrypted Assertion cannot be read.
    assert!(verify_response(&encode(&mine), expected(&certificates)).is_err());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn single_logout_both_ways(pool: PgPool) {
    let s = saml_setup(&pool, false).await;
    let key = s.oidc.saml_sp_key(&s.instance).await.unwrap();

    // Logging out at kernoid: the browser goes on to the provider with a signed LogoutRequest.
    let session = saml_login(&s, |response| response).await;
    let next = s.oidc.logout(&s.instance, &session.token).await.unwrap().expect("to the provider");
    assert!(next.starts_with("https://idp.example/saml/slo?"));
    let message = kernoid_passport::saml::read_redirect(url::Url::parse(&next).unwrap().query().unwrap()).unwrap();
    message.verify(std::slice::from_ref(&key.certificate)).unwrap();
    assert!(message.xml.contains(">ext-bob</saml:NameID>") && message.xml.contains(">_s1</samlp:SessionIndex>"));
    assert!(s.identity.session(s.instance.id, &session.token).await.is_err());
    let request_id = message.xml.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    // The provider answers; the browser goes back to the login UI.
    let response = format!(
        r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lr1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="{request_id}"><saml:Issuer>{IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>"#
    );
    // Unsigned, or signed by someone else, it says nothing.
    for signer in [None, Some(&new_signer())] {
        let query = redirect_query("SAMLResponse", &response, "logout", signer);
        assert!(s.oidc.saml_slo(&s.instance, &query).await.is_err());
    }
    let query = redirect_query("SAMLResponse", &response, "logout", Some(&s.signer));
    let back = s.oidc.saml_slo(&s.instance, &query).await.unwrap().map(address);
    assert_eq!(back.as_deref(), Some("https://login.firma.de/login/account"));
    // Once only.
    assert!(
        s.oidc
            .saml_slo(&s.instance, &redirect_query("SAMLResponse", &response, "logout", Some(&s.signer)))
            .await
            .is_err()
    );

    // Logging out at the provider: its signed LogoutRequest ends the sessions of that NameID.
    let session = saml_login(&s, |response| response).await;
    let request = format!(
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_idp-lo" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="https://login.firma.de/idp/saml/slo"><saml:Issuer>{IDP}</saml:Issuer><saml:NameID>ext-bob</saml:NameID><samlp:SessionIndex>_s1</samlp:SessionIndex></samlp:LogoutRequest>"#
    );
    // Unsigned, or signed by someone else: refused, and the session lives on.
    assert!(s.oidc.saml_slo(&s.instance, &redirect_query("SAMLRequest", &request, "r", None)).await.is_err());
    let other = new_signer();
    assert!(s.oidc.saml_slo(&s.instance, &redirect_query("SAMLRequest", &request, "r", Some(&other))).await.is_err());
    s.identity.session(s.instance.id, &session.token).await.unwrap();
    let answer =
        s.oidc.saml_slo(&s.instance, &redirect_query("SAMLRequest", &request, "r", Some(&s.signer))).await.unwrap();
    assert!(s.identity.session(s.instance.id, &session.token).await.is_err(), "the session has ended");
    let answer = address(answer.expect("a LogoutResponse to the provider"));
    let message = kernoid_passport::saml::read_redirect(url::Url::parse(&answer).unwrap().query().unwrap()).unwrap();
    message.verify(std::slice::from_ref(&key.certificate)).unwrap();
    assert!(!message.request && message.xml.contains(r#"InResponseTo="_idp-lo""#));
    assert_eq!(message.relay_state.as_deref(), Some("r"));
}

/// A LogoutRequest of the provider, to sign for the HTTP-POST binding.
/// The provider's settings, changed.
async fn change(s: &SamlSetup, edit: impl FnOnce(&mut SamlSettings)) {
    let mut settings = s.oidc.identity_provider(s.idp).await.unwrap().settings;
    edit(settings.saml.as_mut().unwrap());
    s.oidc.update_identity_provider(s.tenant, s.idp, &settings, "test").await.unwrap();
}

/// A provider that takes messages as forms: each is signed in its XML, and says nothing else than in the address.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn kernoids_messages_in_the_post_binding(pool: PgPool) {
    use kernoid_passport::saml_app::Binding;
    let s = saml_setup(&pool, true).await;
    let key = s.oidc.saml_sp_key(&s.instance).await.unwrap();
    let certificates = std::slice::from_ref(&key.certificate);
    // What logs the person in goes in the address, for the helper reads it there.
    change(&s, |saml| saml.slo_binding = Binding::Post).await;
    let session = saml_login(&s, |response| response).await;
    change(&s, |saml| saml.sso_binding = Binding::Post).await;

    let url = s.oidc.start_idp_login(&s.instance, s.idp, None, None).await.unwrap();
    let login = url.split_once("login=").unwrap().1;
    let page = s.oidc.idp_start(&s.instance, login, browser().secret.as_deref()).await.unwrap();
    let Some(Step::Post(form)) = Step::from_text(&page.url) else { panic!("{page:?}") };
    assert_eq!(form.target, "https://idp.example/saml/sso");
    let request = kernoid_passport::saml::read_post(Some(&form.message), None, form.relay_state.as_deref()).unwrap();
    request.verify(certificates).unwrap();
    assert!(request.xml.contains("<samlp:AuthnRequest ") && request.relay_state.is_some());
    let changed = STANDARD.encode(request.xml.replace(ACS, "https://evil.example/acs"));
    assert!(kernoid_passport::saml::read_post(Some(&changed), None, None).unwrap().verify(certificates).is_err());

    // The provider's request is answered with a form, too.
    let post = |xml: &str| kernoid_passport::saml::read_post(Some(&encode(xml)), None, Some("p")).unwrap();
    let signed = sign_id(&s.signer, &logout_request_template("_post-lo"), "_post-lo");
    let answer = s.oidc.saml_slo_message(&s.instance, post(&signed)).await.unwrap().expect("a LogoutResponse");
    assert!(s.identity.session(s.instance.id, &session.token).await.is_err(), "the session has ended");
    let Step::Post(form) = answer else { panic!("{answer:?}") };
    assert_eq!((form.target.as_str(), form.relay_state.as_deref()), ("https://idp.example/saml/slo", Some("p")));
    let answer = kernoid_passport::saml::read_post(None, Some(&form.message), None).unwrap();
    answer.verify(certificates).unwrap();
    assert!(answer.xml.contains(r#"InResponseTo="_post-lo""#));
}

/// A session of a provider's that ends without a browser: kernoid tells the provider itself, until it confirms.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn logout_at_the_provider_without_a_browser(pool: PgPool) {
    let mut s = saml_setup(&pool, false).await;
    s.oidc = s.oidc.allow_private_networks(true);
    let soap = soap::soap().await;
    let address = soap.address.clone();
    change(&s, |saml| saml.slo_soap_url = Some(address)).await;
    let session = saml_login(&s, |response| response).await;
    assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().queued, 0, "it lives");
    let id = s.identity.session(s.instance.id, &session.token).await.unwrap().id;
    s.identity.terminate_session_by_id(s.instance.id, id, "admin").await.unwrap();
    assert!(s.identity.session(s.instance.id, &session.token).await.is_err());

    let answer = |issuer: &str| {
        format!(
            r##"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_sr" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="{{id}}"><saml:Issuer>{issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>"##
        )
    };
    let envelope = |body: &str| {
        format!(
            r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>{body}</s:Body></s:Envelope>"#
        )
    };
    // Someone else's word, and a signature that does not hold – the request's number is not what was signed.
    for bad in [envelope(&answer("https://evil.example")), envelope(&sign_id(&s.signer, &answer(IDP), "_sr"))] {
        soap.answer.lock().unwrap().clone_from(&bad);
        let done = s.oidc.deliver_saml_logouts(None).await.unwrap();
        assert_eq!((done.delivered, done.failed), (0, 1), "{bad}");
        sqlx::query!("UPDATE saml_logout_notices SET next_attempt_at = now()").execute(&pool).await.unwrap();
    }
    *soap.answer.lock().unwrap() = envelope(&answer(IDP));
    assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().delivered, 1);
    let sent = soap.received.lock().unwrap().last().unwrap().clone();
    assert!(sent.contains(">ext-bob</saml:NameID>") && sent.contains(">_s1</samlp:SessionIndex>"), "{sent}");
    assert!(sent.contains("<ds:Signature "));

    // What went through the browser is not sent again; a provider without the address is told nothing.
    let session = saml_login(&s, |response| response).await;
    s.oidc.logout(&s.instance, &session.token).await.unwrap().expect("to the provider");
    assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().queued, 0);
    change(&s, |saml| saml.slo_soap_url = None).await;
    let session = saml_login(&s, |response| response).await;
    let id = s.identity.session(s.instance.id, &session.token).await.unwrap().id;
    s.identity.terminate_session_by_id(s.instance.id, id, "admin").await.unwrap();
    assert_eq!(s.oidc.deliver_saml_logouts(None).await.unwrap().queued, 0);
}

fn logout_request_template(id: &str) -> String {
    format!(
        r##"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="https://login.firma.de/idp/saml/slo"><saml:Issuer>{IDP}</saml:Issuer><saml:NameID>ext-bob</saml:NameID><samlp:SessionIndex>_s1</samlp:SessionIndex></samlp:LogoutRequest>"##
    )
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn single_logout_in_the_post_binding(pool: PgPool) {
    let s = saml_setup(&pool, false).await;
    let post = |xml: &str| kernoid_passport::saml::read_post(Some(&encode(xml)), None, Some("p")).unwrap();
    let session = saml_login(&s, |response| response).await;
    // Unsigned, signed by someone else, or changed after signing: refused, and the session lives on.
    let unsigned = logout_request_template("_post-lo");
    assert!(s.oidc.saml_slo_message(&s.instance, post(&unsigned)).await.is_err());
    let other = new_signer();
    assert!(s.oidc.saml_slo_message(&s.instance, post(&sign_id(&other, &unsigned, "_post-lo"))).await.is_err());
    let signed = sign_id(&s.signer, &unsigned, "_post-lo");
    let tampered = signed.replace(">ext-bob<", ">ext-alice<");
    assert!(s.oidc.saml_slo_message(&s.instance, post(&tampered)).await.is_err());
    s.identity.session(s.instance.id, &session.token).await.unwrap();
    // Signed by the provider: the session ends, and kernoid answers in the redirect binding.
    let answer = s.oidc.saml_slo_message(&s.instance, post(&signed)).await.unwrap().expect("a LogoutResponse");
    let answer = address(answer);
    assert!(s.identity.session(s.instance.id, &session.token).await.is_err(), "the session has ended");
    let message = kernoid_passport::saml::read_redirect(url::Url::parse(&answer).unwrap().query().unwrap()).unwrap();
    assert!(!message.request && message.xml.contains(r#"InResponseTo="_post-lo""#));
    assert_eq!(message.relay_state.as_deref(), Some("p"));
    // A message in neither field, or in both, is not one.
    assert!(kernoid_passport::saml::read_post(None, None, None).is_err());
    assert!(kernoid_passport::saml::read_post(Some("x"), Some("y"), None).is_err());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_saml_key_changes_with_an_overlap(pool: PgPool) {
    let s = saml_setup(&pool, true).await;
    let old = s.oidc.saml_sp_key(&s.instance).await.unwrap();
    let id = s.oidc.add_saml_key(&s.instance).await.unwrap();
    // Asking again names the waiting key again.
    assert_eq!(s.oidc.add_saml_key(&s.instance).await.unwrap(), id);
    let keys = s.oidc.saml_keys(s.instance.id).await.unwrap();
    let states: Vec<&str> = keys.iter().map(|key| key.state.as_str()).collect();
    assert_eq!(states, ["active", "next"]);
    assert_eq!(keys[0].fingerprint.len(), 64);
    // Both certificates are in the metadata; requests are still signed with the old key.
    let metadata = s.oidc.saml_metadata(&s.instance).await.unwrap();
    assert_eq!(metadata.matches("<md:KeyDescriptor use=\"signing\">").count(), 2);
    assert!(metadata.contains(&STANDARD.encode(&old.certificate)));
    let start =
        open(&s.oidc, &s.instance, &s.oidc.start_idp_login(&s.instance, s.idp, None, None).await.unwrap()).await;
    let message = kernoid_passport::saml::read_redirect(start.query().unwrap()).unwrap();
    message.verify(std::slice::from_ref(&old.certificate)).unwrap();
    // A provider that took in the new certificate already encrypts for it: decrypted.
    let new_certificate = metadata
        .split("<ds:X509Certificate>")
        .skip(1)
        .map(|rest| STANDARD.decode(rest.split('<').next().unwrap()).unwrap())
        .find(|certificate| *certificate != old.certificate)
        .unwrap();
    let session = saml_login(&s, |response| encrypt_assertion(&response, &new_certificate)).await;
    assert_eq!(session.account.address, "bob@firma.de");

    // Only the waiting key can be activated.
    assert!(s.oidc.activate_saml_key(s.instance.id, keys[0].id).await.is_err());
    s.oidc.activate_saml_key(s.instance.id, id).await.unwrap();
    let new = s.oidc.saml_sp_key(&s.instance).await.unwrap();
    assert_eq!(new.certificate, new_certificate);
    let metadata = s.oidc.saml_metadata(&s.instance).await.unwrap();
    assert_eq!(metadata.matches("<md:KeyDescriptor use=\"signing\">").count(), 1);
    assert!(!metadata.contains(&STANDARD.encode(&old.certificate)));
    let start =
        open(&s.oidc, &s.instance, &s.oidc.start_idp_login(&s.instance, s.idp, None, None).await.unwrap()).await;
    let message = kernoid_passport::saml::read_redirect(start.query().unwrap()).unwrap();
    message.verify(std::slice::from_ref(&new.certificate)).unwrap();
    // What a provider still encrypts for the retired key is read all the same.
    let old_certificate = old.certificate.clone();
    let session = saml_login(&s, |response| encrypt_assertion(&response, &old_certificate)).await;
    assert_eq!(session.account.address, "bob@firma.de");
    let states: Vec<String> = s.oidc.saml_keys(s.instance.id).await.unwrap().into_iter().map(|key| key.state).collect();
    assert_eq!(states, ["active", "retired"]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_application_logout_logs_out_at_the_provider_too(pool: PgPool) {
    use kernoid_passport::{Answer, AuthorizeRequest, Authorized, EndSessionRequest, TokenRequest, application::Kind};
    const CALLBACK: &str = "https://app.firma.de/callback";
    const LOGGED_OUT: &str = "https://app.firma.de/logged-out";
    let s = saml_setup(&pool, false).await;
    let session = saml_login(&s, |response| response).await;
    let project = s.identity.add_project(s.tenant, "Project", "test").await.unwrap();
    let (app, secret) = s
        .oidc
        .add_application(s.tenant, project, "App", Kind::Confidential, &[CALLBACK.into()], &[LOGGED_OUT.into()], "test")
        .await
        .unwrap();
    let request = AuthorizeRequest {
        response_type: Some("code".into()),
        client_id: Some(app.to_string()),
        redirect_uri: Some(CALLBACK.into()),
        scope: Some("openid".into()),
        state: Some("xyz".into()),
        nonce: Some("n".into()),
        // PKCE: the challenge of the verifier from RFC 7636, appendix B.
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
        code_challenge_method: Some("S256".into()),
        prompt: None,
        max_age: None,
    };
    let authorized = s.oidc.authorize(&s.instance, &request).await;
    let Ok(Authorized::Login { auth_request, .. }) = authorized else { panic!("expected a login: {authorized:?}") };
    let callback = s.oidc.finish(&s.instance, &auth_request, &session.token, Answer::default()).await.unwrap();
    let code = url::Url::parse(&callback).unwrap().query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned();
    let tokens = s
        .oidc
        .token(
            &s.instance,
            &TokenRequest {
                grant_type: Some("authorization_code".into()),
                code: Some(code),
                redirect_uri: Some(CALLBACK.into()),
                code_verifier: Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into()),
                client_id: Some(app.to_string()),
                client_secret: secret,
                ..TokenRequest::default()
            },
        )
        .await
        .unwrap();

    // The application logs out: the browser goes to the provider first …
    let logout = EndSessionRequest {
        id_token_hint: tokens.id_token.clone(),
        post_logout_redirect_uri: Some(LOGGED_OUT.into()),
        state: Some("bye".into()),
        ..EndSessionRequest::default()
    };
    let ended = s.oidc.end_session(&s.instance, &logout).await.unwrap();
    let next = ended.redirect.expect("to the provider");
    assert!(next.starts_with("https://idp.example/saml/slo?"), "{next}");
    assert!(s.identity.session(s.instance.id, &session.token).await.is_err(), "the session has ended");
    let message = kernoid_passport::saml::read_redirect(url::Url::parse(&next).unwrap().query().unwrap()).unwrap();
    let request_id = message.xml.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    // … and, once it answers, back to the application.
    let response = format!(
        r#"<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lr2" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="{request_id}"><saml:Issuer>{IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>"#
    );
    let back = s
        .oidc
        .saml_slo(&s.instance, &redirect_query("SAMLResponse", &response, "logout", Some(&s.signer)))
        .await
        .unwrap();
    assert_eq!(back.map(address).as_deref(), Some("https://app.firma.de/logged-out?state=bye"));
}

/// `SessionNotOnOrAfter`: kernoid's session ends when the provider's does, however it came about – and never later.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_session_ends_with_the_one_at_the_provider(pool: PgPool) {
    let events = EventStore::new(pool.clone());
    let identity = Identity::new(events.clone());
    let oidc = Oidc::new(events, MainKeys::new(Key::random().unwrap(), Vec::new()), "https");
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let id = identity.add_instance("Firma", &domain("login.firma.de"), "test").await.unwrap();
    let tenant = identity.add_tenant(id, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(id, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.set_registration(tenant, true, &[], "test").await.unwrap();
    // Has the provider's address: linking it is proposed.
    let bob = kernoid_accounts::Address::parse("bob@firma.de").unwrap();
    identity.add_account(tenant, &bob, "Bob", "test").await.unwrap();
    let instance = identity.instance_by_host("login.firma.de").await.unwrap().unwrap();
    let signer = new_signer();
    let settings = IdpSettings {
        name: "ADFS".into(),
        issuer: IDP.into(),
        client_id: String::new(),
        scopes: Vec::new(),
        domains: Vec::new(),
        auto_create: false,
        auto_link: false,
        sync_profile: false,
        register: true,
        saml: Some(SamlSettings {
            sso_url: "https://idp.example/saml/sso".into(),
            certificates: vec![STANDARD.encode(&signer.certificate)],
            email_attribute: None,
            name_attribute: None,
            sign_requests: false,
            slo_url: None,
            ..SamlSettings::default()
        }),
    };
    let idp = oidc.add_identity_provider(tenant, &settings, None, "test").await.unwrap();
    // The one-time code of a login whose provider names `ends`.
    let login = async |ends: Option<Timestamp>| -> HashMap<String, String> {
        let start = open(&oidc, &instance, &oidc.start_idp_login(&instance, idp, None, None).await.unwrap()).await;
        let query: HashMap<String, String> = start.query_pairs().into_owned().collect();
        let request = kernoid_codec::deflate::inflate(&STANDARD.decode(&query["SAMLRequest"]).unwrap()).unwrap();
        let request = String::from_utf8(request).unwrap();
        let request = request.split("ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
        let mut xml = template("ext-bob", SP, &request, Timestamp::now() + SignedDuration::from_mins(5));
        if let Some(ends) = ends {
            let ends = ends.strftime("%Y-%m-%dT%H:%M:%SZ");
            xml = xml.replace("SessionIndex=", &format!("SessionNotOnOrAfter=\"{ends}\" SessionIndex="));
        }
        let response = encode(&sign(&signer, &xml));
        let back = oidc.saml_acs(&instance, Some(&query["RelayState"]), Some(&response), Some(&"b".repeat(43))).await;
        kernoid_codec::percent::form::parse(back.split_once('#').unwrap().1).collect()
    };
    let meta = ClientMeta::default();
    // Whole seconds, as the provider writes them.
    let ends = Timestamp::from_second(Timestamp::now().as_second() + 20 * 60).unwrap();
    let near = |found: Timestamp, wanted: Timestamp| (found.duration_since(wanted)).as_secs().abs() <= 5;

    // A separate account instead of the proposed link.
    let proposed = login(Some(ends)).await;
    let link = proposed.get("link").unwrap_or_else(|| panic!("{proposed:?}"));
    let session = oidc.register_instead(instance.id, link, &browser(), None, &meta).await.unwrap().session;
    assert!(near(session.expires_at, ends), "{} {ends}", session.expires_at);

    // The linked account from then on; a longer lifetime asked for changes nothing, a shorter one holds.
    let week = Some(std::time::Duration::from_secs(7 * 24 * 3600));
    let minute = Some(std::time::Duration::from_secs(60));
    for (asked, wanted) in [(None, ends), (week, ends), (minute, Timestamp::now() + SignedDuration::from_mins(1))] {
        let found = login(Some(ends)).await;
        let session = oidc.exchange_idp_login(instance.id, &found["login"], &browser(), asked, &meta).await.unwrap();
        assert!(near(session.session.expires_at, wanted), "{asked:?}: {}", session.session.expires_at);
        let kept = identity.session(instance.id, &session.session.token).await.unwrap().expires_at;
        assert!(near(kept, wanted), "{kept}");
    }
    // A provider that says nothing: as long as any session.
    let found = login(None).await;
    let session = oidc.exchange_idp_login(instance.id, &found["login"], &browser(), None, &meta).await.unwrap();
    assert!(session.session.expires_at > Timestamp::now() + SignedDuration::from_hours(1));
    // Over before the page fetched the session: there is none.
    let found = login(Some(ends)).await;
    sqlx::query!("UPDATE idp_logins SET session_ends_at = now() WHERE used_at IS NULL").execute(&pool).await.unwrap();
    assert!(oidc.exchange_idp_login(instance.id, &found["login"], &browser(), None, &meta).await.is_err());
}
