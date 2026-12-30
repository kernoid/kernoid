// SPDX-License-Identifier: AGPL-3.0-or-later
//! What an identity provider reads and writes (KPR 0023, 7): AuthnRequests and the metadata of services, Responses with a
//! signed and, if wanted, encrypted assertion, and its own metadata. Reading is as strict as for Responses (the module
//! above): what is taken comes from the very element whose signature was checked.

use jiff::Timestamp;
use kernoid_codec::base64::STANDARD;

use super::{
    ASSERTION, BEARER, PROTOCOL, SUCCESS, SamlError, SpKey, children,
    dom::{Document, NodeId},
    element_named, escape, fail, only_child, parse_message,
    send::{Message, instant, recent, sign_xml},
    text, time, xmlenc,
};
use crate::saml_app::{Acs, Binding, NameFormat, NameIdFormat, SamlApp};

const METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const SOAP: &str = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";
const ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";
const ENCRYPTED: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted";

/// Authentication contexts kernoid knows.
pub const CONTEXT_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";
pub const CONTEXT_PASSWORD: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
/// The REFEDS profile for more than one factor.
pub const CONTEXT_MFA: &str = "https://refeds.org/profile/mfa";
const CONTEXT_MFA_MICROSOFT: &str = "http://schemas.microsoft.com/claims/multipleauthn";
/// From the weakest to the strongest, those of one strength together.
const CONTEXTS: [(u8, &str); 5] = [
    (0, CONTEXT_UNSPECIFIED),
    (1, "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"),
    (1, CONTEXT_PASSWORD),
    (2, CONTEXT_MFA),
    (2, CONTEXT_MFA_MICROSOFT),
];

/// How strong a context is; `None`: kernoid does not know it.
fn strength(context: &str) -> Option<u8> {
    CONTEXTS.iter().find(|(_, known)| *known == context).map(|(strength, _)| *strength)
}

/// Whether a service that takes these contexts takes only a login with more than one factor.
pub fn needs_second_factor(accepted: &[String]) -> bool {
    !accepted.is_empty() && accepted.iter().all(|context| strength(context) == Some(2))
}

/// The context to state for a login: the strongest the service takes and the login reached.
pub fn context_of(accepted: &[String], password: bool, multi_factor: bool) -> Option<String> {
    let reached = if multi_factor { 2 } else { 1 };
    if accepted.is_empty() {
        let context = match (multi_factor, password) {
            (true, _) => CONTEXT_MFA,
            (false, true) => CONTEXT_PASSWORD,
            (false, false) => CONTEXT_UNSPECIFIED,
        };
        return Some(context.to_owned());
    }
    // The first of the strongest: the service lists them in its order of preference.
    let mut best: Option<(u8, &String)> = None;
    for context in accepted {
        if let Some(strength) = strength(context).filter(|strength| *strength <= reached)
            && best.is_none_or(|(found, _)| strength > found)
        {
            best = Some((strength, context));
        }
    }
    best.map(|(_, context)| context.clone())
}

/// What a service answers for with a status, once it is known where (SAML Core, 3.2.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `IsPassive`, and nobody was logged in without being asked.
    NoPassive,
    NoAuthnContext,
    InvalidNameIdPolicy,
    /// The person asked for is not the one who logged in.
    UnknownPrincipal,
    RequestUnsupported,
    AuthnFailed,
    RequestDenied,
}

impl Refusal {
    /// The top-level code – whose fault it is – and the second.
    fn codes(self) -> (&'static str, &'static str) {
        const REQUESTER: &str = "urn:oasis:names:tc:SAML:2.0:status:Requester";
        const RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";
        match self {
            Self::NoPassive => (RESPONDER, "urn:oasis:names:tc:SAML:2.0:status:NoPassive"),
            Self::NoAuthnContext => (RESPONDER, "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext"),
            Self::InvalidNameIdPolicy => (REQUESTER, "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy"),
            Self::UnknownPrincipal => (RESPONDER, "urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal"),
            Self::RequestUnsupported => (REQUESTER, "urn:oasis:names:tc:SAML:2.0:status:RequestUnsupported"),
            Self::AuthnFailed => (RESPONDER, "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"),
            Self::RequestDenied => (RESPONDER, "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"),
        }
    }
}

/// A service's AuthnRequest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthnRequestIn {
    pub id: String,
    pub issuer: String,
    pub acs_url: Option<String>,
    pub acs_index: Option<u16>,
    pub destination: Option<String>,
    pub issued: Timestamp,
    /// `ForceAuthn`: log in again.
    pub force: bool,
    /// `IsPassive`: ask the person nothing.
    pub passive: bool,
    pub name_id_format: Option<String>,
    /// The NameID of the person it wants logged in.
    pub subject: Option<String>,
    /// The contexts it takes; empty: any.
    pub contexts: Vec<String>,
    /// What kernoid cannot do, told to the service once its address is checked.
    pub refused: Option<Refusal>,
}

fn boolean(value: Option<&str>) -> Result<bool, SamlError> {
    match value.map(str::trim) {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(_) => fail("a truth value in the message is not valid"),
    }
}

/// The contexts a request takes, among those kernoid knows (SAML Core, 3.3.2.2.1).
fn contexts(doc: &Document, requested: NodeId) -> Vec<String> {
    let given: Vec<String> =
        children(doc, requested, ASSERTION, "AuthnContextClassRef").map(|class| text(doc, class)).collect();
    let known = |matches: &dyn Fn(u8) -> bool| -> Vec<String> {
        CONTEXTS.iter().filter(|(strength, _)| matches(*strength)).map(|(_, context)| (*context).to_owned()).collect()
    };
    let strengths: Vec<u8> = given.iter().filter_map(|context| strength(context)).collect();
    let (weakest, strongest) = (strengths.iter().min().copied(), strengths.iter().max().copied());
    match doc.attribute(requested, "Comparison").unwrap_or("exact") {
        "exact" => given.into_iter().filter(|context| strength(context).is_some()).collect(),
        // At least as strong as one of them, those named first.
        "minimum" => {
            let stronger = known(&|strength| weakest.is_some_and(|least| strength >= least));
            let mut list: Vec<String> = given.into_iter().filter(|context| strength(context).is_some()).collect();
            list.extend(stronger);
            let mut seen = std::collections::HashSet::new();
            list.retain(|context| seen.insert(context.clone()));
            list
        }
        // Stronger than every one of them.
        "better" => known(&|strength| strongest.is_some_and(|most| strength > most)),
        "maximum" => known(&|strength| strongest.is_some_and(|most| strength <= most)),
        _ => Vec::new(),
    }
}

/// Reads an AuthnRequest. Nothing of it is checked but its form: whose it is decides with what its signature must verify,
/// and where the answer may go ([`check_authn_request`]).
pub fn read_authn_request(xml: &str) -> Result<AuthnRequestIn, SamlError> {
    let doc = parse_message(xml)?;
    let root = doc.root();
    if !element_named(&doc, root, PROTOCOL, "AuthnRequest") {
        return fail("this is not an AuthnRequest");
    }
    if doc.attribute(root, "Version") != Some("2.0") {
        return fail("the request is not of SAML 2.0");
    }
    let id = doc.attribute(root, "ID").filter(|id| !id.is_empty() && id.len() <= 256);
    let id = id.ok_or_else(|| SamlError("the request has no usable ID".into()))?.to_owned();
    let issued = time(doc.attribute(root, "IssueInstant"))?
        .ok_or_else(|| SamlError("the request does not say when it was issued".into()))?;
    let issuer = only_child(&doc, root, ASSERTION, "Issuer")?;
    if doc.attribute(issuer, "Format").is_some_and(|format| format != ENTITY) {
        return fail("the issuer is not an entity");
    }
    let issuer = text(&doc, issuer);
    let acs_index = match doc.attribute(root, "AssertionConsumerServiceIndex") {
        None => None,
        Some(index) => {
            Some(index.trim().parse().map_err(|_| SamlError("an index in the request is no number".into()))?)
        }
    };
    let acs_url = doc.attribute(root, "AssertionConsumerServiceURL").map(str::to_owned);
    if acs_index.is_some() && acs_url.is_some() {
        return fail("the request names its address twice");
    }
    let mut refused = None;
    if doc.attribute(root, "ProtocolBinding").is_some_and(|binding| binding != POST) {
        refused = Some(Refusal::RequestUnsupported);
    }
    let at_most_one = |namespace: &'static str, local: &'static str| -> Result<Option<NodeId>, SamlError> {
        let mut found = children(&doc, root, namespace, local);
        match (found.next(), found.next()) {
            (one, None) => Ok(one),
            _ => fail(format!("the request has more than one {local}")),
        }
    };
    let mut name_id_format = None;
    if let Some(policy) = at_most_one(PROTOCOL, "NameIDPolicy")? {
        name_id_format = doc
            .attribute(policy, "Format")
            .filter(|format| *format != NameIdFormat::Unspecified.uri())
            .map(str::to_owned);
        if name_id_format.as_deref() == Some(ENCRYPTED)
            || doc.attribute(policy, "SPNameQualifier").is_some_and(|qualifier| qualifier != issuer)
        {
            refused = Some(Refusal::InvalidNameIdPolicy);
        }
    }
    let mut subject = None;
    if let Some(wanted) = at_most_one(ASSERTION, "Subject")? {
        subject = children(&doc, wanted, ASSERTION, "NameID").next().map(|name| text(&doc, name));
        // An encrypted name, or conditions on how it is confirmed.
        if subject.is_none() || doc.child_elements(wanted).count() != 1 {
            refused = Some(Refusal::RequestUnsupported);
        }
    }
    // Conditions on the assertion to be made: kernoid sets its own.
    if at_most_one(ASSERTION, "Conditions")?.is_some() {
        refused = Some(Refusal::RequestUnsupported);
    }
    let mut accepted = Vec::new();
    if let Some(requested) = at_most_one(PROTOCOL, "RequestedAuthnContext")? {
        accepted = contexts(&doc, requested);
        if accepted.is_empty() {
            refused = Some(Refusal::NoAuthnContext);
        }
    }
    Ok(AuthnRequestIn {
        id,
        issuer,
        acs_url,
        acs_index,
        destination: doc.attribute(root, "Destination").filter(|value| !value.is_empty()).map(str::to_owned),
        issued,
        force: boolean(doc.attribute(root, "ForceAuthn"))?,
        passive: boolean(doc.attribute(root, "IsPassive"))?,
        name_id_format,
        subject,
        contexts: accepted,
        refused,
    })
}

/// Checks a request of the application `app` that came to `sso_url`, and says where its answer goes. Its signature, if
/// `signed`, was verified.
pub fn check_authn_request<'a>(
    request: &AuthnRequestIn,
    app: &'a SamlApp,
    sso_url: &str,
    signed: bool,
    now: Timestamp,
) -> Result<&'a str, SamlError> {
    if app.require_signed_requests && !signed {
        return fail("the request is not signed, and this application's must be");
    }
    match request.destination.as_deref() {
        Some(destination) if destination != sso_url => return fail("the request is meant for another address"),
        // SAML Bindings, 3.4.5.2 and 3.5.5.2.
        None if signed => return fail("a signed request must say which address it is meant for"),
        _ => {}
    }
    if !recent(request.issued, now) {
        return fail("the request was not issued just now, or a clock is wrong");
    }
    let acs = match (&request.acs_url, request.acs_index) {
        (Some(url), _) => app.acs_urls.iter().find(|acs| acs.url == *url),
        (None, Some(index)) => app.acs_urls.iter().find(|acs| acs.index == index),
        (None, None) => app.acs_urls.first(),
    };
    acs.map(|acs| acs.url.as_str())
        .ok_or_else(|| SamlError("the address the answer should go to is not registered for this application".into()))
}

/// A Response to a service.
#[derive(Debug, Clone, Copy)]
pub struct ResponseOut<'a> {
    pub response_id: &'a str,
    pub idp_entity_id: &'a str,
    pub acs_url: &'a str,
    /// The AuthnRequest's ID; none if the login began at kernoid.
    pub in_response_to: Option<&'a str>,
    pub now: Timestamp,
}

/// What a Response says of the person who logged in.
#[derive(Debug, Clone)]
pub struct AssertionOut<'a> {
    pub assertion_id: &'a str,
    pub sp_entity_id: &'a str,
    pub name_id: &'a str,
    pub name_id_format: NameIdFormat,
    pub session_index: &'a str,
    pub logged_in: Timestamp,
    pub session_ends: Timestamp,
    pub context: &'a str,
    pub attributes: Vec<(&'a crate::saml_app::Attribute, Vec<String>)>,
    /// Encrypt the assertion for this certificate.
    pub encrypt_for: Option<&'a [u8]>,
}

/// How long an assertion is good for, in minutes, and from how long before it was made.
const GOOD_FOR: i64 = 5;
const GOOD_BEFORE: i64 = 1;

impl ResponseOut<'_> {
    fn wrap(&self, status: &str, content: &str, key: &SpKey) -> Result<Message, SamlError> {
        let request = self.in_response_to.map(|id| format!(r#" InResponseTo="{}""#, escape(id))).unwrap_or_default();
        let xml = format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="{protocol}" xmlns:saml="{assertion}" ID="{id}" Version="2.0" "#,
                r#"IssueInstant="{instant}" Destination="{destination}"{request}><saml:Issuer>{issuer}</saml:Issuer>"#,
                r#"<samlp:Status>{status}</samlp:Status>{content}</samlp:Response>"#
            ),
            protocol = PROTOCOL,
            assertion = ASSERTION,
            id = escape(self.response_id),
            instant = instant(self.now),
            destination = escape(self.acs_url),
            request = request,
            issuer = escape(self.idp_entity_id),
            status = status,
            content = content,
        );
        // Signed here in either case, so it leaves as it is.
        let xml = sign_xml(&xml, self.response_id, key)?;
        Ok(Message { id: self.response_id.to_owned(), xml, request: false })
    }

    /// The answer that nobody is logged in, and why. Signed.
    pub fn refuse(&self, why: Refusal, key: &SpKey) -> Result<Message, SamlError> {
        let (top, second) = why.codes();
        let status =
            format!(r#"<samlp:StatusCode Value="{top}"><samlp:StatusCode Value="{second}"/></samlp:StatusCode>"#);
        self.wrap(&status, "", key)
    }

    /// The answer that names the person: the assertion signed, encrypted if wanted, and the Response around it signed.
    pub fn assert(&self, person: &AssertionOut<'_>, key: &SpKey) -> Result<Message, SamlError> {
        let minutes = jiff::SignedDuration::from_mins;
        let end = instant((self.now + minutes(GOOD_FOR)).min(person.session_ends));
        let request = self.in_response_to.map(|id| format!(r#" InResponseTo="{}""#, escape(id))).unwrap_or_default();
        let mut attributes = String::new();
        for (attribute, values) in person.attributes.iter().filter(|(_, values)| !values.is_empty()) {
            let friendly = attribute
                .friendly_name
                .as_ref()
                .map(|name| format!(r#" FriendlyName="{}""#, escape(name)))
                .unwrap_or_default();
            attributes.push_str(&format!(
                r#"<saml:Attribute Name="{}" NameFormat="{}"{friendly}>"#,
                escape(&attribute.name),
                attribute.name_format.uri(),
            ));
            for value in values {
                attributes.push_str(&format!("<saml:AttributeValue>{}</saml:AttributeValue>", escape(value)));
            }
            attributes.push_str("</saml:Attribute>");
        }
        if !attributes.is_empty() {
            attributes = format!("<saml:AttributeStatement>{attributes}</saml:AttributeStatement>");
        }
        // SAML Core, 8.3.7: whose name a persistent one is, and for whom.
        let qualifiers = match person.name_id_format {
            NameIdFormat::Persistent | NameIdFormat::Transient => format!(
                r#" NameQualifier="{}" SPNameQualifier="{}""#,
                escape(self.idp_entity_id),
                escape(person.sp_entity_id)
            ),
            NameIdFormat::Email | NameIdFormat::Unspecified => String::new(),
        };
        let xml = format!(
            concat!(
                r#"<saml:Assertion xmlns:saml="{assertion}" ID="{id}" Version="2.0" IssueInstant="{instant}">"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer><saml:Subject>"#,
                r#"<saml:NameID Format="{format}"{qualifiers}>{name_id}</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="{bearer}"><saml:SubjectConfirmationData NotOnOrAfter="{end}" "#,
                r#"Recipient="{recipient}"{request}/></saml:SubjectConfirmation></saml:Subject>"#,
                r#"<saml:Conditions NotBefore="{start}" NotOnOrAfter="{end}"><saml:AudienceRestriction>"#,
                r#"<saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#,
                r#"<saml:AuthnStatement AuthnInstant="{logged_in}" SessionIndex="{index}" "#,
                r#"SessionNotOnOrAfter="{session_ends}"><saml:AuthnContext><saml:AuthnContextClassRef>{context}"#,
                r#"</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>{attributes}</saml:Assertion>"#
            ),
            assertion = ASSERTION,
            id = escape(person.assertion_id),
            instant = instant(self.now),
            issuer = escape(self.idp_entity_id),
            format = person.name_id_format.uri(),
            qualifiers = qualifiers,
            name_id = escape(person.name_id),
            bearer = BEARER,
            end = end,
            recipient = escape(self.acs_url),
            request = request,
            start = instant(self.now - minutes(GOOD_BEFORE)),
            audience = escape(person.sp_entity_id),
            logged_in = instant(person.logged_in),
            index = escape(person.session_index),
            session_ends = instant(person.session_ends),
            context = escape(person.context),
            attributes = attributes,
        );
        let mut content = sign_xml(&xml, person.assertion_id, key)?;
        if let Some(certificate) = person.encrypt_for {
            let encrypted = xmlenc::encrypt(content.as_bytes(), certificate)?;
            content = format!("<saml:EncryptedAssertion>{encrypted}</saml:EncryptedAssertion>");
        }
        self.wrap(&format!(r#"<samlp:StatusCode Value="{SUCCESS}"/>"#), &content, key)
    }
}

fn key_descriptor(certificate: &[u8]) -> String {
    format!(
        concat!(
            r#"<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"#
        ),
        STANDARD.encode(certificate)
    )
}

/// kernoid's metadata as the identity provider of a tenant, for the administrators of services: its keys – while one
/// changes, the new one beside the old – and its addresses.
pub fn metadata(entity_id: &str, sso_url: &str, slo_url: &str, certificates: &[Vec<u8>]) -> String {
    let formats: String =
        NameIdFormat::ALL.iter().map(|format| format!("<md:NameIDFormat>{}</md:NameIDFormat>", format.uri())).collect();
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<md:EntityDescriptor xmlns:md="{md}" entityID="{entity}" cacheDuration="PT24H">"#,
            r#"<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="{protocol}">{keys}"#,
            r#"<md:SingleLogoutService Binding="{redirect}" Location="{slo}"/>"#,
            r#"<md:SingleLogoutService Binding="{post}" Location="{slo}"/>{formats}"#,
            r#"<md:SingleSignOnService Binding="{redirect}" Location="{sso}"/>"#,
            r#"<md:SingleSignOnService Binding="{post}" Location="{sso}"/>"#,
            r#"</md:IDPSSODescriptor></md:EntityDescriptor>"#
        ),
        md = METADATA,
        entity = escape(entity_id),
        protocol = PROTOCOL,
        keys = certificates.iter().map(|certificate| key_descriptor(certificate)).collect::<String>(),
        redirect = REDIRECT,
        post = POST,
        slo = escape(slo_url),
        sso = escape(sso_url),
        formats = formats,
    )
}

/// Takes a service's settings from its metadata. What metadata does not say – attributes, whether a login may begin at
/// kernoid – is as in `SamlApp::default()`. A signature on it is not checked: the administrator vouches for it.
pub fn read_metadata(xml: &str) -> Result<SamlApp, SamlError> {
    // A declaration may stand before the root, as may a byte order mark.
    let doc = parse_message(xml.trim_start_matches('\u{feff}').trim())?;
    let root = doc.root();
    let entity = match element_named(&doc, root, METADATA, "EntitiesDescriptor") {
        true => only_child(&doc, root, METADATA, "EntityDescriptor")
            .map_err(|_| SamlError("the metadata must be of one service".into()))?,
        false => root,
    };
    if !element_named(&doc, entity, METADATA, "EntityDescriptor") {
        return fail("this is not SAML metadata");
    }
    let entity_id = doc.attribute(entity, "entityID").unwrap_or_default().to_owned();
    let service = only_child(&doc, entity, METADATA, "SPSSODescriptor")
        .map_err(|_| SamlError("the metadata must describe one service provider".into()))?;
    let mut app = SamlApp { entity_id, ..SamlApp::default() };
    for key in children(&doc, service, METADATA, "KeyDescriptor") {
        let usage = doc.attribute(key, "use");
        let certificates = children(&doc, key, super::xmldsig::DSIG, "KeyInfo")
            .flat_map(|info| children(&doc, info, super::xmldsig::DSIG, "X509Data"))
            .flat_map(|data| children(&doc, data, super::xmldsig::DSIG, "X509Certificate"))
            .map(|certificate| text(&doc, certificate).split_whitespace().collect::<String>());
        for certificate in certificates {
            if usage != Some("signing") && app.encryption_certificate.is_none() {
                app.encryption_certificate = Some(certificate.clone());
            }
            if usage != Some("encryption") && !app.certificates.contains(&certificate) {
                app.certificates.push(certificate);
            }
        }
    }
    let mut acs: Vec<(bool, Acs)> = Vec::new();
    for (position, found) in children(&doc, service, METADATA, "AssertionConsumerService").enumerate() {
        if doc.attribute(found, "Binding") != Some(POST) {
            continue;
        }
        let url = doc.attribute(found, "Location").unwrap_or_default().to_owned();
        let index = match doc.attribute(found, "index") {
            Some(index) => {
                index.trim().parse().map_err(|_| SamlError("an index in the metadata is no number".into()))?
            }
            None => u16::try_from(position).unwrap_or(u16::MAX),
        };
        acs.push((boolean(doc.attribute(found, "isDefault"))?, Acs { url, index }));
    }
    // The default first; the others in their order.
    acs.sort_by_key(|(default, _)| !default);
    app.acs_urls = acs.into_iter().map(|(_, acs)| acs).collect();
    if app.acs_urls.is_empty() {
        return fail("the service takes no Responses in the HTTP-POST binding");
    }
    for (binding, name) in [(Binding::Post, POST), (Binding::Redirect, REDIRECT)] {
        let logout = children(&doc, service, METADATA, "SingleLogoutService")
            .find(|found| doc.attribute(*found, "Binding") == Some(name));
        if let Some(logout) = logout {
            app.slo_binding = binding;
            app.slo_url = doc.attribute(logout, "Location").map(str::to_owned);
            app.slo_response_url = doc.attribute(logout, "ResponseLocation").map(str::to_owned);
        }
    }
    app.slo_soap_url = children(&doc, service, METADATA, "SingleLogoutService")
        .find(|found| doc.attribute(*found, "Binding") == Some(SOAP))
        .and_then(|found| doc.attribute(found, "Location"))
        .map(str::to_owned);
    app.require_signed_requests =
        boolean(doc.attribute(service, "AuthnRequestsSigned"))? && !app.certificates.is_empty();
    // The first format the service names that says something.
    app.name_id = children(&doc, service, METADATA, "NameIDFormat")
        .find_map(|format| {
            let format = text(&doc, format);
            [NameIdFormat::Persistent, NameIdFormat::Transient, NameIdFormat::Email]
                .into_iter()
                .find(|known| known.uri() == format)
        })
        .unwrap_or_default();
    app.attributes = requested_attributes(&doc, service);
    Ok(app)
}

/// The attributes a service asks for by names kernoid knows a source for; without any, the usual ones.
fn requested_attributes(doc: &Document, service: NodeId) -> Vec<crate::saml_app::Attribute> {
    use kernoid_accounts::attributes::Source;
    const KNOWN: [(&str, Source); 16] = [
        ("urn:oid:0.9.2342.19200300.100.1.3", Source::Email),
        ("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", Source::Email),
        ("mail", Source::Email),
        ("email", Source::Email),
        ("urn:oid:2.16.840.1.113730.3.1.241", Source::DisplayName),
        ("displayName", Source::DisplayName),
        ("name", Source::DisplayName),
        ("urn:oid:2.5.4.42", Source::GivenName),
        ("givenName", Source::GivenName),
        ("firstName", Source::GivenName),
        ("urn:oid:2.5.4.4", Source::FamilyName),
        ("sn", Source::FamilyName),
        ("lastName", Source::FamilyName),
        ("groups", Source::Groups),
        ("roles", Source::Roles),
        ("urn:oid:0.9.2342.19200300.100.1.1", Source::Login),
    ];
    let mut list: Vec<crate::saml_app::Attribute> = Vec::new();
    for asked in children(doc, service, METADATA, "AttributeConsumingService")
        .flat_map(|consumer| children(doc, consumer, METADATA, "RequestedAttribute"))
    {
        let name = doc.attribute(asked, "Name").unwrap_or_default();
        let Some((_, source)) = KNOWN.iter().find(|(known, _)| *known == name) else { continue };
        if list.iter().any(|attribute| attribute.name == name) {
            continue;
        }
        let format = doc.attribute(asked, "NameFormat");
        list.push(crate::saml_app::Attribute {
            name: name.to_owned(),
            name_format: NameFormat::ALL
                .into_iter()
                .find(|known| Some(known.uri()) == format)
                .unwrap_or(NameFormat::Unspecified),
            friendly_name: doc.attribute(asked, "FriendlyName").map(str::to_owned),
            source: source.clone(),
        });
    }
    if list.is_empty() { crate::saml_app::default_attributes() } else { list }
}
