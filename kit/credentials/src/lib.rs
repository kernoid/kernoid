// SPDX-License-Identifier: MIT
//! Digital credentials (kernoid's KPR 0022): the formats and checks a verifier, an issuer and a holder share, as pure
//! functions without I/O.
//!
//! - JSON Web Keys, Signatures and Encryption, which the formats and protocols below need, are [`kernoid_crypt::jose`];
//! - [`sdjwt`]: SD-JWT (RFC 9901) – issuing, reading with every refusal, key binding, presenting a subset;
//! - [`vc`]: SD-JWT VC – the format `dc+sd-jwt`, issuer keys from `x5c` or issuer metadata;
//! - [`status`]: token status lists;
//! - [`dcql`]: DCQL queries – matching credentials, checking responses, keeping only what was asked for;
//! - [`holder`]: what an app holds, which credentials answer a request, the response with only what was asked for;
//! - [`openid4vci`]: OpenID4VCI – offers, issuer metadata, proofs, credential requests and responses, deferred
//!   issuance, DPoP;
//! - [`openid4vp`]: OpenID4VP – the verifier's request and its checks of a response, the wallet's checks of a request
//!   and its encrypted response;
//! - [`attestation`]: wallet attestation – OAuth 2.0 Attestation-Based Client Authentication, with its challenge;
//! - [`registration`]: registration certificates of relying parties and their `verifier_info`;
//! - [`trust`]: chains to trust anchors and the client identifiers that name certificates;
//! - [`testing`] (feature `testing`): a certification authority for tests.

pub mod attestation;
pub mod dcql;
pub mod holder;
#[cfg(feature = "mdoc")]
pub mod mdoc;
pub mod openid4vci;
pub mod openid4vp;
pub mod registration;
pub mod sdjwt;
pub mod status;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod trust;
pub mod vc;

/// Whether a URL may carry credentials, requests or keys: HTTPS, or plain HTTP to this machine (`localhost`,
/// `*.localhost`, `127.0.0.1`, `[::1]`) for development and tests (KPR 0022, Security considerations). Never one that
/// hides where it leads: with a userinfo before the host, a backslash, white space or control characters.
pub fn secure_url(url: &str) -> bool {
    if url.chars().any(|c| c == '\\' || c.is_whitespace() || c.is_control()) {
        return false;
    }
    let (secure, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return false,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if secure {
        return true;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next().map(|h| format!("{h}]")).unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_ascii_lowercase()
    };
    host == "localhost" || host.ends_with(".localhost") || host == "127.0.0.1" || host == "[::1]"
}

/// The URL of a well-known document of `url` (RFC 8615, inserted between host and path as RFC 8414, 3 does):
/// `https://a.example/t1` and `jwt-vc-issuer` give `https://a.example/.well-known/jwt-vc-issuer/t1`.
pub fn well_known(url: &str, name: &str) -> Option<String> {
    if !secure_url(url) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    if host.is_empty() || host.contains(['?', '#']) || path.contains(['?', '#']) {
        return None;
    }
    let path = path.trim_end_matches('/');
    Some(if path.is_empty() {
        format!("{scheme}://{host}/.well-known/{name}")
    } else {
        format!("{scheme}://{host}/.well-known/{name}/{path}")
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn well_known_documents() {
        assert_eq!(
            super::well_known("https://a.example/t1/", "jwt-vc-issuer").as_deref(),
            Some("https://a.example/.well-known/jwt-vc-issuer/t1")
        );
        assert_eq!(
            super::well_known("http://localhost:8080", "oauth-authorization-server").as_deref(),
            Some("http://localhost:8080/.well-known/oauth-authorization-server")
        );
        assert_eq!(super::well_known("https://a.example/?x", "x"), None);
        assert_eq!(super::well_known("http://a.example/", "x"), None);
    }

    #[test]
    fn secure_urls() {
        for ok in [
            "https://a.example/x",
            "http://localhost:8080/r",
            "http://127.0.0.1:1/r",
            "http://[::1]:9/",
            "http://w.localhost/",
        ] {
            assert!(super::secure_url(ok), "{ok}");
        }
        for bad in [
            "http://a.example/",
            "https://",
            "ftp://localhost/",
            "http://localhost.example/",
            "http://u@localhost/",
            "http://127.0.0.2/",
            "http://127.0.0.1:80@evil.example/",
            "http://[::1]@evil.example/",
            "http://localhost\\@evil.example/",
            "https://bank.example@evil.example/",
            "https://bank.example:443@evil.example/",
            "https:///evil.example/",
            "https://a.example\\.evil.example/",
            "https://a.example/x\ny",
            "https://a.example /",
        ] {
            assert!(!super::secure_url(bad), "{bad}");
        }
    }
}
