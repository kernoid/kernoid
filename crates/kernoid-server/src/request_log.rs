// SPDX-License-Identifier: AGPL-3.0-or-later
//! What the log and the traces say of a request: the span it runs in, and an answer that failed.
//!
//! A path may be a key itself – who has the address of a public link has what it opens. The log names the place of such
//! a part instead ([`logged_path`]). Queries, which carry codes and states of logins, are not logged at all.

use std::{borrow::Cow, time::Duration};

use axum::http::{Request, StatusCode};
use tower_http::classify::ServerErrorsFailureClass;
use tracing::Span;

/// The paths whose next part lets in whoever knows it, and what is logged in its place.
const SECRET: [(&str, &str); 3] = [
    // Public links to files (KPR 0005): the token opens them.
    ("/v1/links/", "{token}"),
    // Unsubscribing from mail (RFC 8058).
    ("/notify/unsubscribe/", "{token}"),
    // Logins on their way: who knows one answers it.
    ("/v1/auth-requests/", "{id}"),
];

/// A request's path as it is logged.
pub(crate) fn logged_path(path: &str) -> Cow<'_, str> {
    for (prefix, name) in SECRET {
        if let Some(rest) = path.strip_prefix(prefix) {
            let after = rest.find('/').map_or("", |end| &rest[end..]);
            return format!("{prefix}{name}{after}").into();
        }
    }
    path.into()
}

pub(crate) fn span<B>(request: &Request<B>) -> Span {
    let id = request.headers().get("x-request-id").and_then(|v| v.to_str().ok()).unwrap_or("");
    let path = logged_path(request.uri().path());
    tracing::info_span!("request", method = %request.method(), path = %path, request_id = id)
}

/// An answer of 5xx, or one that broke off. An error is what kernoid did wrong: a full quota (507) and what is not
/// offered (501) are answers like others, and with 502 to 504 something else is away or there is too much to do.
pub(crate) fn failed(class: ServerErrorsFailureClass, latency: Duration, _span: &Span) {
    let latency = format_args!("{} ms", latency.as_millis());
    match class {
        ServerErrorsFailureClass::StatusCode(StatusCode::INSUFFICIENT_STORAGE | StatusCode::NOT_IMPLEMENTED) => {}
        ServerErrorsFailureClass::StatusCode(
            status @ (StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT),
        ) => tracing::warn!(%status, %latency, "response failed"),
        class => tracing::error!(classification = %class, %latency, "response failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_that_is_a_key_is_not_logged() {
        assert_eq!(logged_path("/v1/links/kl1.abc/files"), "/v1/links/{token}/files");
        assert_eq!(logged_path("/v1/links/kl1.abc"), "/v1/links/{token}");
        assert_eq!(logged_path("/v1/links/kl1.abc/no/such/route"), "/v1/links/{token}/no/such/route");
        assert_eq!(logged_path("/notify/unsubscribe/abc"), "/notify/unsubscribe/{token}");
        assert_eq!(logged_path("/v1/auth-requests/ar1.x/decline"), "/v1/auth-requests/{id}/decline");
        assert_eq!(logged_path("/v1/accounts/1/links"), "/v1/accounts/1/links");
    }

    /// A route with a new secret in its path has to be named above.
    #[test]
    fn every_token_in_a_path_is_known() {
        for path in crate::openapi().paths.paths.keys().filter(|path| path.contains("{token}")) {
            assert_ne!(logged_path(&path.replace("{token}", "abc")), path.replace("{token}", "abc"), "{path}");
        }
    }

    #[test]
    fn only_kernoids_own_failures_are_errors() {
        use kernoid_config::log::{Filter, LogFormat, Logger};
        #[derive(Clone, Default)]
        struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Lines {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for (status, level) in [(500, Some("ERROR")), (502, Some(" WARN")), (503, Some(" WARN")), (507, None)] {
            let lines = Lines::default();
            let logger = Logger::new(Filter::parse("info").unwrap(), LogFormat::Text, lines.clone());
            tracing::subscriber::with_default(logger, || {
                let status = StatusCode::from_u16(status).unwrap();
                failed(ServerErrorsFailureClass::StatusCode(status), Duration::from_millis(3), &Span::none());
            });
            let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
            match level {
                Some(level) => assert!(text.contains(level), "{status}: {text}"),
                None => assert_eq!(text, "", "{status}"),
            }
        }
    }
}
