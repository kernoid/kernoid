// SPDX-License-Identifier: AGPL-3.0-or-later
//! The settings of an application that speaks SAML 2.0 (KPR 0023, 7.2). What kernoid does with them needs the feature
//! `saml`; the settings themselves are part of the application's events, which every kernoid reads.

use kernoid_accounts::attributes::Source;
use serde::{Deserialize, Serialize};

/// How a message goes through the browser.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Binding {
    /// In the address (HTTP-Redirect).
    #[default]
    Redirect,
    /// In a form that sends itself (HTTP-POST).
    Post,
}

impl Binding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Redirect => "redirect",
            Self::Post => "post",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::Redirect, Self::Post].into_iter().find(|binding| binding.as_str() == value)
    }
}

/// An address Responses may be posted to, and the number the service calls it by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acs {
    pub url: String,
    pub index: u16,
}

/// Which identifier the service gets for a person.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NameIdFormat {
    /// Random, one per person and application.
    #[default]
    Persistent,
    /// Random at each login.
    Transient,
    /// The email address.
    Email,
    /// The value of a source.
    Unspecified,
}

impl NameIdFormat {
    pub const ALL: [Self; 4] = [Self::Persistent, Self::Transient, Self::Email, Self::Unspecified];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Persistent => "persistent",
            Self::Transient => "transient",
            Self::Email => "email",
            Self::Unspecified => "unspecified",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.as_str() == value)
    }

    /// SAML's name for it.
    pub fn uri(self) -> &'static str {
        match self {
            Self::Persistent => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            Self::Transient => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            Self::Email => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            Self::Unspecified => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        }
    }
}

/// What an attribute's name is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NameFormat {
    Uri,
    #[default]
    Basic,
    Unspecified,
}

impl NameFormat {
    pub const ALL: [Self; 3] = [Self::Uri, Self::Basic, Self::Unspecified];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uri => "uri",
            Self::Basic => "basic",
            Self::Unspecified => "unspecified",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.as_str() == value)
    }

    /// SAML's name for it.
    pub fn uri(self) -> &'static str {
        match self {
            Self::Uri => "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            Self::Basic => "urn:oasis:names:tc:SAML:2.0:attrname-format:basic",
            Self::Unspecified => "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
        }
    }
}

/// An attribute of the assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribute {
    pub name: String,
    #[serde(default)]
    pub name_format: NameFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    pub source: Source,
}

/// The settings of a SAML application.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlApp {
    pub entity_id: String,
    /// The first is the default.
    pub acs_urls: Vec<Acs>,
    /// The service's logout address for the browser.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slo_url: Option<String>,
    /// Where answers to its LogoutRequests go, if not to `slo_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slo_response_url: Option<String>,
    #[serde(default)]
    pub slo_binding: Binding,
    /// Its logout address for kernoid itself (SOAP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slo_soap_url: Option<String>,
    /// What it signs with, base64 DER.
    #[serde(default)]
    pub certificates: Vec<String>,
    /// If there, assertions are encrypted for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_certificate: Option<String>,
    #[serde(default)]
    pub require_signed_requests: bool,
    /// A login may begin at kernoid.
    #[serde(default)]
    pub idp_initiated: bool,
    /// The `RelayState` of such a login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_relay_state: Option<String>,
    #[serde(default)]
    pub name_id: NameIdFormat,
    /// What an `unspecified` identifier is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_id_source: Option<Source>,
    #[serde(default)]
    pub attributes: Vec<Attribute>,
}

/// The attributes an application begins with, by the names most services look for.
pub fn default_attributes() -> Vec<Attribute> {
    let uri = |name: &str, friendly: &str, source| Attribute {
        name: name.to_owned(),
        name_format: NameFormat::Uri,
        friendly_name: Some(friendly.to_owned()),
        source,
    };
    vec![
        uri("urn:oid:0.9.2342.19200300.100.1.3", "mail", Source::Email),
        uri("urn:oid:2.16.840.1.113730.3.1.241", "displayName", Source::DisplayName),
        uri("urn:oid:2.5.4.42", "givenName", Source::GivenName),
        uri("urn:oid:2.5.4.4", "sn", Source::FamilyName),
    ]
}
