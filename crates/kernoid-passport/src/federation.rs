// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logging in with an external identity provider (KPR 0023, 2): a tenant connects another OpenID provider – its
//! Entra ID, Google Workspace, Okta, Keycloak … – and its accounts log in there instead of with a password.
//!
//! - **Providers** (`identity_provider` aggregate, owned by the tenant – or by the instance, serving all its tenants):
//!   issuer, client id, scopes, the mail domains whose logins go there, whether the first login creates an account
//!   (`auto_create`) or links one with the same verified address (`auto_link`), and whether later logins update the
//!   display name (`sync_profile`). The client secret is sealed with the main key, never in an event.
//! - **SAML** providers (feature `saml`) get kernoid's SAML key of the instance (signed requests, encrypted
//!   assertions) and single logout both ways. Without the feature, SAML providers stay stored as they are but cannot
//!   be added, changed or logged in with.
//! - **The flow:** the login UI asks which provider an address belongs to (`login_options`), starts a login there
//!   (`start_idp_login`, with PKCE, `state` and `nonce`), the provider sends the browser to `/idp/callback`, kernoid
//!   exchanges the code and verifies the ID token, finds or creates the account, and sends the browser back to the
//!   login UI with a one-time code. The UI exchanges it for a session (`exchange_idp_login`) – so no session token
//!   ever appears in a URL.
//! - Requests to providers go through [`crate::outbound`]: HTTPS to public addresses only, unless the installation
//!   allows more.

mod admin;
mod link;
mod login;
mod logout;
#[cfg(feature = "saml")]
mod saml_keys;
mod settings;

use std::time::Duration;

use kernoid_accounts::IdentityError;
use uuid::Uuid;

use crate::{Oidc, OidcError};

pub use kernoid_auth::relying::Callback;
pub use link::LinkProposal;
#[cfg(feature = "saml")]
pub(crate) use login::is_secret;
pub use login::{Browser, IdpLoginResult, IdpStart};
#[cfg(feature = "saml")]
pub(crate) use saml_keys::Holder;
#[cfg(feature = "saml")]
pub use saml_keys::{SamlKeyInfo, under_main_key as saml_keys_under_main_key};
pub use settings::{
    IdentityProvider, IdpEvent, IdpSettings, IdpUpdate, SamlSettings, under_main_key as secrets_under_main_key,
};

/// How long a login at a provider may take, from start to the exchange of its result.
pub const LOGIN_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// Who owns an identity provider: a tenant, or the instance – whose provider serves the domains of all its tenants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpOwner {
    Tenant(Uuid),
    Instance(Uuid),
}

impl From<Uuid> for IdpOwner {
    fn from(tenant: Uuid) -> Self {
        Self::Tenant(tenant)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpInfo {
    pub id: Uuid,
    /// The owning tenant; `None` for a provider of the whole instance.
    pub tenant: Option<Uuid>,
    pub instance: Uuid,
    pub settings: IdpSettings,
    pub has_secret: bool,
    pub active: bool,
}

impl IdpInfo {
    pub fn owner(&self) -> IdpOwner {
        match self.tenant {
            Some(tenant) => IdpOwner::Tenant(tenant),
            None => IdpOwner::Instance(self.instance),
        }
    }
}

/// What the login UI learns about an address: whether its logins go to a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdpSummary {
    pub id: Uuid,
    pub name: String,
}

pub(crate) fn refused(message: impl Into<String>) -> OidcError {
    OidcError::Identity(IdentityError::Refused(message.into()))
}

impl Oidc {
    /// kernoid's SAML entity ID at an instance.
    pub fn saml_entity_id(&self, primary_domain: &str) -> String {
        format!("{}/idp/saml", self.issuer(primary_domain))
    }

    /// Where a SAML provider posts its Response (Assertion Consumer Service).
    pub fn saml_acs_url(&self, primary_domain: &str) -> String {
        format!("{}/idp/saml/acs", self.issuer(primary_domain))
    }

    /// kernoid's SAML single logout service.
    pub fn saml_slo_url(&self, primary_domain: &str) -> String {
        format!("{}/idp/saml/slo", self.issuer(primary_domain))
    }
}
