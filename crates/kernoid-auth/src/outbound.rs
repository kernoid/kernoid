// SPDX-License-Identifier: AGPL-3.0-or-later
//! Requests to identity providers – kernoid's to those of its tenants, a program's to its kernoid. Their addresses come
//! from administrators, so unless the installation allows it (`outbound.allow_private_networks`) only HTTPS to public
//! addresses goes out – checked for the URL, for every address DNS gives (so that a name cannot point inside), for the
//! connection made and for every redirect ([`kernoid_http::ClientBuilder::public_only`], the one rule). Without this, an
//! administrator could make kernoid read services inside the installation's network (server-side request forgery,
//! see the OWASP SSRF Prevention Cheat Sheet).

use std::time::Duration;

use kernoid_http::Client;
use url::Url;

pub use kernoid_http::is_public;

/// How long one request to an identity provider may take.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Largest answer read from an identity provider.
pub const MAX_BODY: usize = 512 * 1024;
/// Redirects followed.
const REDIRECTS: usize = 3;

/// Refuses a URL kernoid may not request.
pub fn check_url(url: &Url, allow_private: bool) -> Result<(), String> {
    match url.scheme() {
        "https" | "http" if allow_private => Ok(()),
        scheme if allow_private => Err(format!("{scheme} is not HTTP")),
        _ => kernoid_http::check_public_url(url),
    }
}

/// The client for identity providers. With `allow_private` it reaches every address, and goes through the proxies the
/// environment names; without, never through one – the address behind it could not be checked.
pub fn client(allow_private: bool) -> Client {
    build(allow_private, REDIRECTS)
}

/// The same, but it follows no redirect – for what must not be redirected, such as MTA-STS policies (RFC 8461, 3.3).
pub fn client_without_redirects(allow_private: bool) -> Client {
    build(allow_private, 0)
}

fn build(allow_private: bool, redirects: usize) -> Client {
    Client::builder()
        .timeout(TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .redirects(redirects)
        .user_agent(concat!("kernoid/", env!("CARGO_PKG_VERSION")))
        .public_only(!allow_private)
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
}
