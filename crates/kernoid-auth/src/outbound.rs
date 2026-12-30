// SPDX-License-Identifier: AGPL-3.0-or-later
//! Requests to identity providers – kernoid's to those of its tenants, a program's to its kernoid. Their addresses come
//! from administrators, so unless the installation allows more ([`Reach`]) only HTTPS to public
//! addresses goes out – checked for the URL, for every address DNS gives (so that a name cannot point inside), for the
//! connection made and for every redirect ([`kernoid_http::ClientBuilder::public_only`], the one rule). Without this, an
//! administrator could make kernoid read services inside the installation's network (server-side request forgery,
//! see the OWASP SSRF Prevention Cheat Sheet).

use std::time::Duration;

use jiff::{Timestamp, fmt::rfc2822};
use kernoid_http::{Client, Kind};
use url::Url;

pub use kernoid_http::is_public;

/// How long one request to an identity provider may take.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Largest answer read from an identity provider.
pub const MAX_BODY: usize = 512 * 1024;
/// Redirects followed.
const REDIRECTS: usize = 3;

/// How far requests may go; by default ([`Reach::default`]) over HTTPS to public addresses, never through a proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reach {
    /// Every address, plain HTTP too, through the proxies the environment names
    /// (`outbound.allow_private_networks`).
    pub allow_private: bool,
    /// Through the proxy the environment names, trusting it to refuse names that lead to addresses which are not
    /// public (`outbound.trust_proxy`). Still HTTPS only, and no URL that itself names such an address or
    /// `localhost`; hosts of `NO_PROXY` are checked in full.
    pub trust_proxy: bool,
}

/// Refuses a URL kernoid may not request.
pub fn check_url(url: &Url, allow_private: bool) -> Result<(), String> {
    match url.scheme() {
        "https" | "http" if allow_private => Ok(()),
        scheme if allow_private => Err(format!("{scheme} is not HTTP")),
        _ => kernoid_http::check_public_url(url),
    }
}

/// The client for identity providers. It goes through a proxy of the environment only if `reach` says so: the address
/// behind one cannot be checked here.
pub fn client(reach: Reach) -> Client {
    build(reach, REDIRECTS, TIMEOUT)
}

/// The same, but it follows no redirect – for what must not be redirected, such as MTA-STS policies (RFC 8461, 3.3).
pub fn client_without_redirects(reach: Reach) -> Client {
    build(reach, 0, TIMEOUT)
}

/// The client for webhooks (KPR 0024, 3): no redirect either, and `timeout` for a whole request.
pub fn client_for_webhooks(reach: Reach, timeout: Duration) -> Client {
    build(reach, 0, timeout)
}

/// `Retry-After` (RFC 9110, 10.2.3): seconds, or a date.
pub fn retry_after(value: &str, now: Timestamp) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse() {
        return Some(Duration::from_secs(seconds));
    }
    let date = rfc2822::DateTimeParser::new().parse_timestamp(value).ok()?;
    Duration::try_from(date.duration_since(now)).ok()
}

/// One word for why a request failed, to be kept and shown: the error itself may say more than others are to know.
pub fn word(kind: Kind) -> &'static str {
    match kind {
        Kind::Request => "request",
        Kind::Refused => "refused",
        Kind::Connect => "connect",
        Kind::Tls => "tls",
        Kind::Timeout => "timeout",
        Kind::Redirect => "redirect",
        Kind::Protocol => "protocol",
        _ => "io",
    }
}

fn build(reach: Reach, redirects: usize, timeout: Duration) -> Client {
    Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(5))
        .redirects(redirects)
        .user_agent(concat!("kernoid/", env!("CARGO_PKG_VERSION")))
        .public_only(!reach.allow_private)
        .trust_proxy(reach.trust_proxy)
        .build()
        .expect("the client's settings are valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_count() {
        for private in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn retry_after_is_seconds_or_a_date() {
        let now = "2026-12-22T12:00:00Z".parse().unwrap();
        assert_eq!(retry_after(" 120 ", now), Some(Duration::from_secs(120)));
        assert_eq!(retry_after("Tue, 22 Dec 2026 12:01:00 GMT", now), Some(Duration::from_secs(60)));
        for nothing in ["Tue, 22 Dec 2026 11:59:00 GMT", "soon", "-1", ""] {
            assert_eq!(retry_after(nothing, now), None, "{nothing}");
        }
    }

    #[test]
    fn urls_must_be_https_and_public() {
        let check = |url: &str, allow| check_url(&Url::parse(url).unwrap(), allow);
        assert!(check("https://login.example.org/x", false).is_ok());
        assert!(check("http://login.example.org/x", false).is_err());
        assert!(check("https://127.0.0.1/", false).is_err());
        assert!(check("https://[::1]/", false).is_err());
        assert!(check("https://169.254.169.254/latest/meta-data", false).is_err());
        assert!(check("https://keycloak.localhost/", false).is_err());
        assert!(check("http://keycloak.internal:8080/", true).is_ok());
        assert!(check("file:///etc/passwd", true).is_err());
    }

    /// What a trusted proxy changes is tested where it is built, in kernoid-http; here, that it lifts nothing else.
    #[tokio::test]
    async fn trusting_a_proxy_lifts_neither_https_nor_public_addresses() {
        for reach in [Reach::default(), Reach { allow_private: false, trust_proxy: true }] {
            for client in [client(reach), client_without_redirects(reach), client_for_webhooks(reach, TIMEOUT)] {
                for url in ["https://127.0.0.1:1/", "https://localhost:1/", "https://10.0.0.1/", "http://a.example/"] {
                    let error = client.get(url).send().await.unwrap_err();
                    assert_eq!(error.kind(), kernoid_http::Kind::Refused, "{url}: {error}");
                }
            }
        }
    }
}
