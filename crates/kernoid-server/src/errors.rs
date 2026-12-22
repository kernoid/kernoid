// SPDX-License-Identifier: AGPL-3.0-or-later
//! What went wrong, once for both APIs (KPR 0024, 4): every error of the crates below becomes a [`Failure`] with a
//! [`Code`], and one table gives the code its HTTP status, its GraphQL `code` and – where a client must react to it –
//! the `type` of its problem details. Failures of kernoid itself are logged here and told as "unavailable" only.

use async_graphql::ErrorExtensions;
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use kernoid_accounts::IdentityError;
use kernoid_passport::OidcError;
use kernoid_platform::limits::LimitError;

use crate::Problem;

/// The kinds of failure a caller can tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Code {
    Unauthenticated,
    LoginRequired,
    MfaRequired,
    ConsentRequired,
    Forbidden,
    NotFound,
    Conflict,
    /// The object is not at the version named with `If-Match`.
    Changed,
    BadRequest,
    #[cfg_attr(not(feature = "data"), allow(dead_code))]
    TooLarge,
    TooManyAttempts,
    /// The installation does not run the service.
    ServiceOff,
    Unavailable,
}

impl Code {
    /// The table: HTTP status, GraphQL code, problem type.
    fn meaning(self) -> (StatusCode, &'static str, Option<&'static str>) {
        match self {
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "UNAUTHENTICATED", None),
            // The login UI recognises these by their types and logs the person in again, asks for a second factor, or
            // shows what the application asks for.
            Self::LoginRequired => {
                (StatusCode::UNAUTHORIZED, "LOGIN_REQUIRED", Some("urn:kernoid:problem:login-required"))
            }
            Self::MfaRequired => (StatusCode::UNAUTHORIZED, "MFA_REQUIRED", Some("urn:kernoid:problem:mfa-required")),
            Self::ConsentRequired => {
                (StatusCode::FORBIDDEN, "CONSENT_REQUIRED", Some("urn:kernoid:problem:consent-required"))
            }
            Self::Forbidden => (StatusCode::FORBIDDEN, "FORBIDDEN", None),
            Self::NotFound => (StatusCode::NOT_FOUND, "NOT_FOUND", None),
            Self::Conflict => (StatusCode::CONFLICT, "CONFLICT", None),
            Self::Changed => (StatusCode::PRECONDITION_FAILED, "CHANGED", None),
            Self::BadRequest => (StatusCode::BAD_REQUEST, "BAD_REQUEST", None),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "TOO_LARGE", None),
            Self::TooManyAttempts => (StatusCode::TOO_MANY_REQUESTS, "TOO_MANY_ATTEMPTS", None),
            Self::ServiceOff => (StatusCode::NOT_FOUND, "SERVICE_OFF", None),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "UNAVAILABLE", None),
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
}

impl Failure {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        Self { code, detail: Some(detail.into()), retry_after: None, bearer: false }
    }

    /// Something of kernoid's own failed: said to the log, not to the caller.
    pub fn internal(what: &'static str, error: &dyn std::fmt::Display) -> Self {
        tracing::error!(%error, "{what}");
        Self { code: Code::Unavailable, detail: None, retry_after: None, bearer: false }
    }

    pub fn graphql(self) -> async_graphql::Error {
        let (_, code, _) = self.code.meaning();
        let retry_after = self.retry_after;
        async_graphql::Error::new(self.detail.unwrap_or_else(|| "unavailable".into())).extend_with(|_, extensions| {
            extensions.set("code", code);
            if let Some(seconds) = retry_after {
                extensions.set("retryAfter", seconds);
            }
        })
    }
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
        let (status, _, kind) = self.code.meaning();
        let mut problem = Problem::new(status);
        problem.detail = self.detail;
        if let Some(kind) = kind {
            problem.kind = kind.into();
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
        let code = match &error {
            IdentityError::InvalidCredentials
            | IdentityError::InvalidSession
            | IdentityError::InvalidCode
            | IdentityError::PasskeyRejected => Code::Unauthenticated,
            IdentityError::RecentLoginRequired => Code::LoginRequired,
            IdentityError::MfaRequired => Code::MfaRequired,
            IdentityError::AccountDeactivated | IdentityError::Forbidden(_) => Code::Forbidden,
            IdentityError::TooManyAttempts { .. } => Code::TooManyAttempts,
            IdentityError::NotFound(_) => Code::NotFound,
            IdentityError::Exists(_) | IdentityError::DomainTaken(_) | IdentityError::AddressTaken(_) => Code::Conflict,
            IdentityError::Changed => Code::Changed,
            IdentityError::Refused(_) | IdentityError::Verification(_) => Code::BadRequest,
            IdentityError::Store(store) => return Self::internal("identity store", store),
        };
        let retry_after = match &error {
            IdentityError::TooManyAttempts { retry_after } => Some(retry_after.as_secs()),
            _ => None,
        };
        let bearer = matches!(error, IdentityError::InvalidSession);
        Self { retry_after, bearer, ..Self::new(code, error.to_string()) }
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
