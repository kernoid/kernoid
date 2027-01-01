// SPDX-License-Identifier: AGPL-3.0-or-later
//! What went wrong, once for both APIs (KPR 0024, 4): every error of the crates below becomes a [`Failure`] with a
//! [`Code`], and one table gives the code its HTTP status, its GraphQL `code` and the `type` of its problem details
//! (KPR 0024, 10.5). Failures of kernoid itself are logged here and told as "unavailable" only.

use async_graphql::ErrorExtensions;
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use kernoid_accounts::IdentityError;
use kernoid_core::policy::Level;
use kernoid_passport::OidcError;
use kernoid_platform::limits::LimitError;

use crate::{Problem, faults, problem::Fault};

/// The kinds of failure a caller can tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Code {
    Unauthenticated,
    LoginRequired,
    MfaRequired,
    ConsentRequired,
    ConfirmationRequired,
    Forbidden,
    /// A policy of the administration does not allow it (KPR 0027).
    Policy,
    /// The right login, but to an account or tenant that is deactivated.
    Deactivated,
    NotFound,
    /// The host of the request is no instance's.
    UnknownInstance,
    Conflict,
    /// The idempotency key was that of another request.
    KeyReused,
    /// The first request with the idempotency key is still being worked on.
    InProgress,
    /// The tenant does not let its people ask for their own erasure.
    OwnErasureOff,
    /// The object is not at the version named with `If-Match`.
    Changed,
    /// The request is not acceptable: `invalid` where a member of it is at fault, `refused` where it is what the
    /// objects are like at the moment.
    BadRequest,
    /// A domain or an address could not be proven.
    Unverified,
    #[cfg_attr(not(feature = "data"), allow(dead_code))]
    TooLarge,
    TooManyAttempts,
    /// The installation does not run the service.
    ServiceOff,
    Unavailable,
}

impl Code {
    /// The table: HTTP status, GraphQL code, problem type (after `urn:kernoid:problem:`).
    fn meaning(self) -> (StatusCode, &'static str, &'static str) {
        match self {
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "UNAUTHENTICATED", "unauthenticated"),
            // The login UI recognises these by their types and logs the person in again, asks for a second factor, or
            // shows what the application asks for, or asks whether the person started the login.
            Self::LoginRequired => (StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED", "login-required"),
            Self::MfaRequired => (StatusCode::UNAUTHORIZED, "MFA_REQUIRED", "mfa-required"),
            Self::ConsentRequired => (StatusCode::FORBIDDEN, "CONSENT_REQUIRED", "consent-required"),
            Self::ConfirmationRequired => (StatusCode::FORBIDDEN, "CONFIRMATION_REQUIRED", "confirmation-required"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "FORBIDDEN", "forbidden"),
            Self::Policy => (StatusCode::FORBIDDEN, "POLICY", "policy"),
            Self::Deactivated => (StatusCode::FORBIDDEN, "FORBIDDEN", "account-deactivated"),
            Self::OwnErasureOff => (StatusCode::FORBIDDEN, "FORBIDDEN", "own-erasure-off"),
            Self::NotFound => (StatusCode::NOT_FOUND, "NOT_FOUND", "not-found"),
            Self::UnknownInstance => (StatusCode::NOT_FOUND, "NOT_FOUND", "unknown-instance"),
            Self::Conflict => (StatusCode::CONFLICT, "CONFLICT", "exists"),
            Self::KeyReused => (StatusCode::CONFLICT, "CONFLICT", "idempotency-key-reused"),
            Self::InProgress => (StatusCode::CONFLICT, "CONFLICT", "idempotency-in-progress"),
            Self::Changed => (StatusCode::PRECONDITION_FAILED, "CHANGED", "changed"),
            Self::BadRequest => (StatusCode::BAD_REQUEST, "BAD_REQUEST", "refused"),
            Self::Unverified => (StatusCode::BAD_REQUEST, "BAD_REQUEST", "verification-failed"),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE", "too-large"),
            Self::TooManyAttempts => (StatusCode::TOO_MANY_REQUESTS, "TOO_MANY_ATTEMPTS", "too-many-attempts"),
            Self::ServiceOff => (StatusCode::NOT_FOUND, "SERVICE_OFF", "service-off"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE", "unavailable"),
        }
    }
}

/// A failure as either API tells it.
#[derive(Debug)]
pub(crate) struct Failure {
    pub code: Code,
    pub detail: Option<String>,
    /// Seconds until another attempt is allowed.
    pub retry_after: Option<u64>,
    /// The bearer token was missing or not valid.
    pub bearer: bool,
    /// The member of the request at fault, as the REST API names it: `address`, `members/3`.
    pub member: Option<String>,
    /// The permission the caller lacks.
    pub permission: Option<String>,
    /// The service that is off.
    pub service: Option<&'static str>,
    /// The policy that does not allow it, and the level that says so.
    pub policy: Option<Box<(String, Option<Level>)>>,
}

impl Failure {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        Self { detail: Some(detail.into()), ..Self::silent(code) }
    }

    fn silent(code: Code) -> Self {
        Self {
            code,
            detail: None,
            retry_after: None,
            bearer: false,
            member: None,
            permission: None,
            service: None,
            policy: None,
        }
    }

    /// Says which member of the request is at fault, if nothing did yet.
    #[must_use]
    pub fn at(mut self, member: impl Into<String>) -> Self {
        self.member.get_or_insert_with(|| member.into());
        self
    }

    /// The member at fault lies in `argument`: what REST has as the body is one argument in GraphQL.
    #[must_use]
    pub fn within(mut self, argument: &str) -> Self {
        self.member = self.member.map(|member| format!("{argument}/{member}"));
        self
    }

    /// The installation does not run the service (KPR 0008, 4).
    pub fn service_off(service: &'static str) -> Self {
        Self { service: Some(service), ..Self::new(Code::ServiceOff, format!("this installation has no {service}")) }
    }

    /// The type of its problem, after `urn:kernoid:problem:`.
    fn kind(&self) -> &'static str {
        match self.code {
            Code::BadRequest if self.member.is_some() => "invalid",
            code => code.meaning().2,
        }
    }

    /// Something of kernoid's own failed: said to the log, not to the caller.
    pub fn internal(what: &'static str, error: &dyn std::fmt::Display) -> Self {
        tracing::error!(%error, "{what}");
        Self::silent(Code::Unavailable)
    }

    pub fn graphql(self) -> async_graphql::Error {
        let (_, code, _) = self.code.meaning();
        let kind = format!("urn:kernoid:problem:{}", self.kind());
        let Self { retry_after, member, permission, service, policy, detail, .. } = self;
        let detail = detail.unwrap_or_else(|| "unavailable".into());
        async_graphql::Error::new(detail.clone()).extend_with(|_, extensions| {
            extensions.set("code", code);
            extensions.set("type", kind);
            if let Some(member) = member {
                // The arguments of the field are the members of the REST API, in GraphQL's case.
                let place = if member == crate::admin::TENANT_HEADER {
                    ("header", member.into())
                } else {
                    ("pointer", format!("#/{}", camel_case(&member)).into())
                };
                let fault = [place, ("detail", detail.into())];
                let fault = fault.map(|(name, value)| (async_graphql::Name::new(name), value));
                extensions.set("errors", vec![async_graphql::Value::Object(fault.into_iter().collect())]);
            }
            if let Some(permission) = permission {
                extensions.set("permission", permission);
            }
            if let Some(service) = service {
                extensions.set("service", service);
            }
            if let Some((policy, origin)) = policy.map(|policy| *policy) {
                extensions.set("policy", policy);
                extensions.set("origin", origin.map(Level::as_str));
            }
            if let Some(seconds) = retry_after {
                extensions.set("retryAfter", seconds);
            }
        })
    }
}

/// `client_secret` as GraphQL writes it: `clientSecret`.
fn camel_case(member: &str) -> String {
    let mut upper = false;
    let letters = member.chars().filter_map(|letter| {
        if letter == '_' {
            upper = true;
            return None;
        }
        Some(if std::mem::take(&mut upper) { letter.to_ascii_uppercase() } else { letter })
    });
    letters.collect()
}

/// What an operation of either API gives: `?` turns the errors of the crates below into a [`Failure`], and GraphQL and
/// axum each make their answer of it.
pub(crate) type Answer<T> = Result<T, Failure>;

impl From<Failure> for async_graphql::Error {
    fn from(failure: Failure) -> Self {
        failure.graphql()
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, ..) = self.code.meaning();
        let mut problem = Problem::new(status).kind(self.kind());
        problem.errors = self
            .member
            .iter()
            .map(|m| faults::placed(m, self.detail.clone().unwrap_or_default()))
            .collect::<Vec<Fault>>();
        problem.detail = self.detail;
        problem.permission = self.permission;
        problem.service = self.service.map(str::to_owned);
        if let Some((policy, origin)) = self.policy.map(|policy| *policy) {
            problem = problem.policy(policy, origin);
        }
        let mut response = problem.into_response();
        if let Some(seconds) = self.retry_after {
            response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        if self.bearer {
            response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

impl From<LimitError> for Failure {
    fn from(error: LimitError) -> Self {
        match error {
            LimitError::Refused(refusal) => {
                let retry_after = refusal.retry_seconds();
                Self { retry_after, ..Self::new(Code::TooManyAttempts, "too much at once, try again later") }
            }
            other => Self::internal("limits", &other),
        }
    }
}

impl From<IdentityError> for Failure {
    fn from(error: IdentityError) -> Self {
        let error = match error {
            IdentityError::At { member, error } => return Self::from(*error).at(member),
            error => error,
        };
        let code = match &error {
            IdentityError::At { .. } => Code::BadRequest,

            IdentityError::InvalidCredentials
            | IdentityError::InvalidSession
            | IdentityError::InvalidCode
            | IdentityError::PasskeyRejected => Code::Unauthenticated,
            IdentityError::RecentLoginRequired => Code::LoginRequired,
            IdentityError::MfaRequired => Code::MfaRequired,
            IdentityError::AccountDeactivated => Code::Deactivated,
            IdentityError::Forbidden(_) | IdentityError::MissingScope(_) | IdentityError::SessionRequired => {
                Code::Forbidden
            }
            IdentityError::Policy { .. } => Code::Policy,
            IdentityError::TooManyAttempts { .. } => Code::TooManyAttempts,
            IdentityError::NotFound(_) => Code::NotFound,
            IdentityError::Exists(_) | IdentityError::DomainTaken(_) | IdentityError::AddressTaken(_) => Code::Conflict,
            IdentityError::KeyReused => Code::KeyReused,
            IdentityError::InProgress => Code::InProgress,
            IdentityError::Changed => Code::Changed,
            IdentityError::Refused(_) => Code::BadRequest,
            IdentityError::Verification(_) => Code::Unverified,
            IdentityError::Store(store) => return Self::internal("identity store", store),
        };
        let retry_after = match &error {
            IdentityError::TooManyAttempts { retry_after } => Some(retry_after.as_secs()),
            IdentityError::InProgress => Some(1),
            _ => None,
        };
        let permission = match &error {
            IdentityError::Forbidden(permission) => Some(permission.to_string()),
            _ => None,
        };
        let policy = match &error {
            IdentityError::Policy { policy, origin, .. } => Some(Box::new((policy.clone(), *origin))),
            _ => None,
        };
        let bearer = matches!(error, IdentityError::InvalidSession);
        Self { retry_after, bearer, permission, policy, ..Self::new(code, error.to_string()) }
    }
}

impl From<OidcError> for Failure {
    fn from(error: OidcError) -> Self {
        let code = match error {
            OidcError::Identity(error) => return error.into(),
            OidcError::Internal(message) => return Self::internal("oidc", &message),
            OidcError::AuthRequestNotFound => Code::NotFound,
            OidcError::AccessDenied(_) => Code::Forbidden,
            OidcError::InvalidToken => Code::Unauthenticated,
            OidcError::MfaRequired => Code::MfaRequired,
            OidcError::ConsentRequired => Code::ConsentRequired,
            OidcError::ConfirmationRequired => Code::ConfirmationRequired,
            OidcError::LoginRequired => Code::LoginRequired,
            _ => Code::BadRequest,
        };
        Self::new(code, error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_apis_tell_the_same() {
        let failure = || Failure::from(IdentityError::NotFound("the account"));
        assert_eq!(failure().into_response().status(), StatusCode::NOT_FOUND);
        let error = failure().graphql();
        assert_eq!(error.message, "the account does not exist");
        assert_eq!(error.extensions.unwrap().get("code"), Some(&async_graphql::Value::from("NOT_FOUND")));
    }

    #[test]
    fn both_apis_name_the_member() {
        let failure = || Failure::from(IdentityError::Refused("no".into()).at("client_secret"));
        let extensions = failure().graphql().extensions.unwrap();
        let said = serde_json::to_value(&extensions).unwrap();
        let expected = serde_json::json!({
            "code": "BAD_REQUEST",
            "type": "urn:kernoid:problem:invalid",
            "errors": [{ "pointer": "#/clientSecret", "detail": "no" }],
        });
        assert_eq!(said, expected);
        assert_eq!(failure().kind(), "invalid");
        assert_eq!(Failure::from(IdentityError::Refused("no".into())).kind(), "refused");
        // The member named first – deeper inside, more exactly – stays.
        let inner = IdentityError::NotFound("the account").at_item("members", 3).at("members");
        assert_eq!(Failure::from(inner).member.as_deref(), Some("members/3"));
    }

    #[test]
    fn internal_failures_say_nothing() {
        let failure = Failure::from(OidcError::Internal("password of the database".into()));
        assert_eq!(failure.detail, None);
        assert_eq!(failure.graphql().message, "unavailable");
    }

    #[test]
    fn a_missing_session_asks_for_a_bearer_token() {
        let response = Failure::from(IdentityError::InvalidSession).into_response();
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        let retry = std::time::Duration::from_secs(30);
        let response = Failure::from(IdentityError::TooManyAttempts { retry_after: retry }).into_response();
        assert_eq!(response.headers()[header::RETRY_AFTER], "30");
    }
}
