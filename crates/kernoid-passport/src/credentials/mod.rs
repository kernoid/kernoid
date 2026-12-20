// SPDX-License-Identifier: AGPL-3.0-or-later
//! Digital credentials (KPR 0022, feature `eudi`): kernoid as **verifier** – it asks wallets for credentials by
//! OpenID4VP and turns a verified presentation into a login or a checked attribute – and as **issuer** of the
//! credentials a tenant defines, by OpenID4VCI's pre-authorized and authorization code flows, with status lists.
//!
//! The formats and every check are `kernoid-credentials`' (the kit); this module keeps the state: keys (`keys`),
//! trust configurations, purposes and credential types as events (`config`), transactions and links (`verifier`),
//! offers, tokens, issued credentials and status lists (`issuer`), requests that wait for an administrator's approval
//! and the revocation of inactive accounts' credentials (`deferred`), the authorization code flow and wallet
//! attestation (`authorization`), trusted lists (`trusted_list`), and the administration (`admin`).

pub mod admin;
pub mod authorization;
pub mod config;
pub mod deferred;
pub mod issuer;
pub mod keys;
pub mod trusted_list;
pub mod verifier;

use kernoid_accounts::IdentityError;
use kernoid_store::events::aggregate::CommandError;

use crate::{OidcError, internal};

pub use kernoid_credentials as kit;

/// How long a presentation may take, from the request to the result.
pub const TRANSACTION_LIFETIME: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// How long an offer's pre-authorized code is valid.
pub const OFFER_LIFETIME: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
/// How long an access token of the credential endpoint and a `c_nonce` are valid.
pub const TOKEN_LIFETIME: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// Credentials a wallet may ask for at once (one per proof).
pub const BATCH_SIZE: usize = 10;

pub(crate) fn refused(message: impl Into<String>) -> OidcError {
    OidcError::Identity(IdentityError::Refused(message.into()))
}

pub(crate) fn not_found(what: &'static str) -> OidcError {
    OidcError::Identity(IdentityError::NotFound(what))
}

pub(crate) fn command_error(error: CommandError<OidcError>) -> OidcError {
    match error {
        CommandError::Refused(error) => error,
        CommandError::Store(error) => internal(error),
    }
}

/// Seconds since 1970, now.
pub(crate) fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}
