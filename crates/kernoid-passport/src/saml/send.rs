// SPDX-License-Identifier: AGPL-3.0-or-later
//! The messages kernoid sends, as a service provider and as an identity provider, and how they travel: through the
//! browser in the HTTP-Redirect or the HTTP-POST binding (SAML Bindings, 3.4 and 3.5), or from kernoid itself in a SOAP
//! envelope (3.2).

use jiff::Timestamp;
use kernoid_codec::base64::STANDARD;
use serde::{Deserialize, Serialize};

use super::{
    ASSERTION, LEEWAY, LOGOUT_USER, PROTOCOL, SUCCESS, SamlError, SpKey, children, element_named, escape, fail,
    keys::SigningKey,
    only_child, parse_message, read_status, redirect_url, text, verify_present,
    xmldsig::{self, Style},
};
use crate::saml_app::Binding;

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
/// The largest answer to a LogoutRequest kernoid sends itself.
pub const MAX_SOAP: usize = 64 * 1024;

/// Where the browser goes next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Step {
    Redirect(String),
    Post(PostForm),
}

/// A form that sends itself (HTTP-POST binding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostForm {
    pub target: String,
    /// `SAMLRequest` or `SAMLResponse`.
    pub field: String,
    /// The message, base64.
    pub message: String,
    pub relay_state: Option<String>,
}

impl Step {
    /// Kept in a column: an address as it is, a form as JSON – no address begins with a brace.
    pub fn to_text(&self) -> String {
        match self {
            Self::Redirect(url) => url.clone(),
            Self::Post(form) => serde_json::to_string(form).unwrap_or_default(),
        }
    }

    pub fn from_text(text: &str) -> Option<Self> {
        match text.starts_with('{') {
            true => serde_json::from_str(text).ok().map(Self::Post),
            false => Some(Self::Redirect(text.to_owned())),
        }
    }
}

/// A message ready to go: its XML, and the `ID` a signature would cover.
#[derive(Debug, Clone)]
pub struct Message {
    pub id: String,
    pub xml: String,
    /// `SAMLRequest`, not `SAMLResponse`.
    pub request: bool,
}

/// Signs the element `id` of a message with an enveloped signature that names kernoid's certificate.
pub(super) fn sign_xml(xml: &str, id: &str, key: &SpKey) -> Result<String, SamlError> {
    let signing = SigningKey::from_pkcs8(&key.private)
        .map_err(|e| SamlError(format!("kernoid's SAML key is not usable: {e}")))?;
    let key_info = format!(
        "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
        STANDARD.encode(&key.certificate)
    );
    xmldsig::sign(xml, id, &signing, &Style { key_info: Some(key_info), ..Style::default() })
}

impl Message {
    /// The way through the browser, signed with `key` if there is one.
    pub fn step(
        &self,
        endpoint: &str,
        binding: Binding,
        relay_state: Option<&str>,
        key: Option<&SpKey>,
    ) -> Result<Step, SamlError> {
        let field = if self.request { "SAMLRequest" } else { "SAMLResponse" };
        match binding {
            Binding::Redirect => redirect_url(endpoint, field, &self.xml, relay_state, key).map(Step::Redirect),
            Binding::Post => {
                let xml = match key {
                    Some(key) => sign_xml(&self.xml, &self.id, key)?,
                    None => self.xml.clone(),
                };
                Ok(Step::Post(PostForm {
                    target: endpoint.to_owned(),
                    field: field.to_owned(),
                    message: STANDARD.encode(xml),
                    relay_state: relay_state.map(str::to_owned),
                }))
            }
        }
    }

    /// The message signed, in a SOAP envelope.
    pub fn soap(&self, key: &SpKey) -> Result<String, SamlError> {
        let xml = sign_xml(&self.xml, &self.id, key)?;
        Ok(format!(r#"<soap:Envelope xmlns:soap="{SOAP}"><soap:Body>{xml}</soap:Body></soap:Envelope>"#))
    }
}

pub(super) fn instant(time: Timestamp) -> String {
    time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// kernoid's AuthnRequest to a provider; the Response is to be posted to `acs_url`.
pub fn authn_request(sso_url: &str, id: &str, sp_entity_id: &str, acs_url: &str, now: Timestamp) -> Message {
    let xml = format!(
        concat!(
            r#"<samlp:AuthnRequest xmlns:samlp="{protocol}" xmlns:saml="{assertion}" ID="{id}" Version="2.0" "#,
            r#"IssueInstant="{instant}" Destination="{destination}" AssertionConsumerServiceURL="{acs}" "#,
            r#"ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">"#,
            r#"<saml:Issuer>{issuer}</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>"#
        ),
        protocol = PROTOCOL,
        assertion = ASSERTION,
        id = escape(id),
        instant = instant(now),
        destination = escape(sso_url),
        acs = escape(acs_url),
        issuer = escape(sp_entity_id),
    );
    Message { id: id.to_owned(), xml, request: true }
}

/// Tells a service or a provider that someone's session has ended.
#[derive(Debug, Clone, Copy)]
pub struct LogoutRequestOut<'a> {
    pub destination: &'a str,
    pub request_id: &'a str,
    /// kernoid's entity ID towards the receiver.
    pub issuer: &'a str,
    pub name_id: &'a str,
    pub name_id_format: Option<&'a str>,
    pub session_index: Option<&'a str>,
    /// The person asked for it, in the browser.
    pub by_person: bool,
    pub now: Timestamp,
}

pub fn logout_request(request: &LogoutRequestOut<'_>) -> Message {
    let format = request.name_id_format.map(|format| format!(r#" Format="{}""#, escape(format))).unwrap_or_default();
    let index = request
        .session_index
        .map(|index| format!("<samlp:SessionIndex>{}</samlp:SessionIndex>", escape(index)))
        .unwrap_or_default();
    let xml = format!(
        concat!(
            r#"<samlp:LogoutRequest xmlns:samlp="{protocol}" xmlns:saml="{assertion}" ID="{id}" Version="2.0" "#,
            r#"IssueInstant="{instant}" NotOnOrAfter="{end}" Destination="{destination}"{reason}>"#,
            r#"<saml:Issuer>{issuer}</saml:Issuer><saml:NameID{format}>{name_id}</saml:NameID>{index}"#,
            r#"</samlp:LogoutRequest>"#
        ),
        protocol = PROTOCOL,
        assertion = ASSERTION,
        id = escape(request.request_id),
        instant = instant(request.now),
        end = instant(request.now + jiff::SignedDuration::from_mins(5)),
        destination = escape(request.destination),
        reason = if request.by_person { format!(r#" Reason="{LOGOUT_USER}""#) } else { String::new() },
        issuer = escape(request.issuer),
        format = format,
        name_id = escape(request.name_id),
        index = index,
    );
    Message { id: request.request_id.to_owned(), xml, request: true }
}

/// kernoid's answer to a LogoutRequest; `partial`: not everybody confirmed.
pub fn logout_response(
    destination: &str,
    response_id: &str,
    in_response_to: &str,
    issuer: &str,
    partial: bool,
    now: Timestamp,
) -> Message {
    let partial = match partial {
        true => r#"<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:PartialLogout"/>"#,
        false => "",
    };
    let xml = format!(
        concat!(
            r#"<samlp:LogoutResponse xmlns:samlp="{protocol}" xmlns:saml="{assertion}" ID="{id}" Version="2.0" "#,
            r#"IssueInstant="{instant}" Destination="{destination}" InResponseTo="{request}">"#,
            r#"<saml:Issuer>{issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{success}">{partial}"#,
            r#"</samlp:StatusCode></samlp:Status></samlp:LogoutResponse>"#
        ),
        protocol = PROTOCOL,
        assertion = ASSERTION,
        id = escape(response_id),
        instant = instant(now),
        destination = escape(destination),
        request = escape(in_response_to),
        issuer = escape(issuer),
        success = SUCCESS,
        partial = partial,
    );
    Message { id: response_id.to_owned(), xml, request: false }
}

/// Reads the answer to a LogoutRequest kernoid sent itself: a LogoutResponse in a SOAP envelope, to `request_id`, from
/// `issuer`, saying that the session is over there. TLS vouches for the sender; a signature, if there is one, must
/// verify.
pub fn read_soap_answer(body: &str, request_id: &str, issuer: &str, certificates: &[Vec<u8>]) -> Result<(), SamlError> {
    if body.len() > MAX_SOAP {
        return fail("the answer is too large");
    }
    let doc = parse_message(body)?;
    let root = doc.root();
    if !element_named(&doc, root, SOAP, "Envelope") {
        return fail("the answer is not a SOAP envelope");
    }
    let content = only_child(&doc, root, SOAP, "Body")?;
    if children(&doc, content, SOAP, "Fault").next().is_some() {
        return fail("the answer is a SOAP fault");
    }
    let response = only_child(&doc, content, PROTOCOL, "LogoutResponse")?;
    verify_present(&doc, response, certificates)?;
    if doc.attribute(response, "InResponseTo") != Some(request_id) {
        return fail("the answer is to another request");
    }
    if children(&doc, response, ASSERTION, "Issuer").any(|given| text(&doc, given) != issuer) {
        return fail("the answer comes from somebody else");
    }
    match read_status(&doc, response)? {
        true => Ok(()),
        false => fail("the session was not ended there"),
    }
}

/// Whether a message was issued about now: within five minutes, and the difference of two clocks.
pub(crate) fn recent(issued: Timestamp, now: Timestamp) -> bool {
    (issued.as_second() - now.as_second()).abs() <= 300 + LEEWAY
}
