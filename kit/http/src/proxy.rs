// SPDX-License-Identifier: MIT
//! Proxies as the environment names them, the way curl and most programs read it: `HTTPS_PROXY`, `HTTP_PROXY`,
//! `ALL_PROXY` and `NO_PROXY`, in upper or lower case. HTTP proxies only (`http://` or `https://`, a user and password
//! sent as Basic); a SOCKS proxy is an error, not a silent direct connection.

use std::net::IpAddr;

use kernoid_codec::{base64, percent};
use url::{Host, Url};

use crate::address::is_localhost;

/// An HTTP proxy.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Proxy {
    /// The proxy is spoken to over TLS itself.
    pub tls: bool,
    pub host: Host,
    pub port: u16,
    /// `Proxy-Authorization`.
    pub authorization: Option<String>,
}

/// Without the credentials.
impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl Proxy {
    fn parse(variable: &str, value: &str) -> Result<Proxy, String> {
        // The value may have a password: the error names only the variable.
        let wrong = || format!("{variable} does not name an HTTP proxy");
        let url = if value.contains("://") { value.to_owned() } else { format!("http://{value}") };
        let url = Url::parse(&url).map_err(|_| wrong())?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(wrong());
        }
        let decode = |text: &str| String::from_utf8_lossy(&percent::decode(text)).into_owned();
        let authorization = (!url.username().is_empty() || url.password().is_some()).then(|| {
            let credentials = format!("{}:{}", decode(url.username()), decode(url.password().unwrap_or_default()));
            format!("Basic {}", base64::STANDARD.encode(credentials))
        });
        Ok(Proxy {
            tls: url.scheme() == "https",
            host: url.host().ok_or_else(wrong)?.to_owned(),
            port: url.port_or_known_default().ok_or_else(wrong)?,
            authorization,
        })
    }
}

/// Which proxy a request goes through.
#[derive(Debug, Clone, Default)]
pub(crate) struct Proxies {
    http: Option<Result<Proxy, String>>,
    https: Option<Result<Proxy, String>>,
    /// `NO_PROXY`'s entries.
    direct: Vec<Direct>,
}

#[derive(Debug, Clone)]
enum Direct {
    All,
    /// Addresses with these leading bits.
    Network(IpAddr, u32),
    /// A domain and everything below it, in lower case.
    Domain(String),
}

impl Proxies {
    pub fn from_env() -> Self {
        Self::read(|name| std::env::var(name).ok())
    }

    /// `proxy` for everything.
    #[cfg(test)]
    pub fn for_tests(proxy: &str) -> Self {
        Self::for_tests_but(proxy, "")
    }

    /// `proxy` for everything but what `NO_PROXY` lists.
    #[cfg(test)]
    pub fn for_tests_but(proxy: &str, direct: &str) -> Self {
        Self::read(|name| match name {
            "ALL_PROXY" => Some(proxy.to_owned()),
            "NO_PROXY" => Some(direct.to_owned()),
            _ => None,
        })
    }

    fn read(variable: impl Fn(&str) -> Option<String>) -> Self {
        let find = |name: &'static str| {
            [name.to_owned(), name.to_ascii_lowercase()]
                .into_iter()
                .find_map(|name| variable(&name).map(|value| value.trim().to_owned()).filter(|value| !value.is_empty()))
                .map(|value| (name, value))
        };
        let all = find("ALL_PROXY");
        let parse = |found: Option<(&'static str, String)>| {
            found.or_else(|| all.clone()).map(|(name, value)| Proxy::parse(name, &value))
        };
        // In a CGI program HTTP_PROXY is the request's header `Proxy` (CVE-2016-5385).
        let cgi = variable("REQUEST_METHOD").is_some();
        let direct = find("NO_PROXY").map(|(_, value)| value).unwrap_or_default();
        Proxies {
            http: parse(find("HTTP_PROXY").filter(|_| !cgi)),
            https: parse(find("HTTPS_PROXY")),
            direct: direct
                .split([',', ' '])
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(|entry| {
                    let (address, length) = entry.split_once('/').map_or((entry, None), |(a, l)| (a, Some(l)));
                    match (entry, address.trim_matches(['[', ']']).parse::<IpAddr>()) {
                        ("*", _) => Direct::All,
                        (_, Ok(address)) => {
                            let whole = if address.is_ipv4() { 32 } else { 128 };
                            let length = length.and_then(|length| length.parse().ok()).unwrap_or(whole);
                            Direct::Network(address, length.min(whole))
                        }
                        _ => Direct::Domain(entry.trim_start_matches("*.").trim_matches('.').to_ascii_lowercase()),
                    }
                })
                .collect(),
        }
    }

    /// The proxy for `url`, if it goes through one: this machine never does.
    pub fn of(&self, url: &Url) -> Result<Option<&Proxy>, String> {
        let proxy = if url.scheme() == "https" { &self.https } else { &self.http };
        let Some(proxy) = proxy else { return Ok(None) };
        let direct = match url.host() {
            None => true,
            Some(Host::Domain(name)) => is_localhost(name) || self.lists_domain(name),
            Some(Host::Ipv4(address)) => address.is_loopback() || self.lists_address(address.into()),
            Some(Host::Ipv6(address)) => address.is_loopback() || self.lists_address(address.into()),
        };
        if direct { Ok(None) } else { proxy.as_ref().map(Some).map_err(Clone::clone) }
    }

    fn lists_domain(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.');
        self.direct.iter().any(|entry| match entry {
            Direct::All => true,
            Direct::Network(..) => false,
            Direct::Domain(domain) => {
                name.strip_suffix(domain.as_str()).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            }
        })
    }

    fn lists_address(&self, address: IpAddr) -> bool {
        self.direct.iter().any(|entry| match (entry, address) {
            (Direct::All, _) => true,
            (Direct::Network(IpAddr::V4(network), length), IpAddr::V4(address)) => {
                (u32::from(*network) ^ u32::from(address)).checked_shr(32 - length).unwrap_or(0) == 0
            }
            (Direct::Network(IpAddr::V6(network), length), IpAddr::V6(address)) => {
                (u128::from(*network) ^ u128::from(address)).checked_shr(128 - length).unwrap_or(0) == 0
            }
            _ => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxies(variables: &[(&str, &str)]) -> Proxies {
        Proxies::read(|name| variables.iter().find(|(key, _)| *key == name).map(|(_, value)| (*value).to_owned()))
    }

    fn of(proxies: &Proxies, url: &str) -> Option<String> {
        proxies.of(&Url::parse(url).unwrap()).unwrap().map(|proxy| format!("{proxy:?}"))
    }

    #[test]
    fn from_the_environment() {
        assert_eq!(of(&proxies(&[]), "https://a.example/"), None);
        let both = proxies(&[("https_proxy", "proxy.example:3128"), ("HTTP_PROXY", "http://10.0.0.1")]);
        assert_eq!(of(&both, "https://a.example/").as_deref(), Some("proxy.example:3128"));
        assert_eq!(of(&both, "http://a.example/").as_deref(), Some("10.0.0.1:80"));
        let all = proxies(&[("ALL_PROXY", "https://proxy.example"), ("HTTP_PROXY", "")]);
        assert_eq!(of(&all, "http://a.example/").as_deref(), Some("proxy.example:443"));
        // This machine is reached directly.
        for local in ["http://localhost:1/", "http://a.localhost/", "http://127.0.0.2/", "http://[::1]/"] {
            assert_eq!(of(&all, local), None);
        }
        // A CGI program's HTTP_PROXY comes from the network.
        assert_eq!(of(&proxies(&[("HTTP_PROXY", "evil"), ("REQUEST_METHOD", "GET")]), "http://a.example/"), None);
    }

    #[test]
    fn credentials_and_mistakes() {
        let url = Url::parse("https://a.example/").unwrap();
        let named = proxies(&[("HTTPS_PROXY", "http://Aladdin:open%20sesame@proxy:1")]);
        let proxy = named.of(&url).unwrap().unwrap();
        assert_eq!(proxy.authorization.as_deref(), Some("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="));
        assert_eq!(format!("{proxy:?}"), "proxy:1");
        for wrong in ["socks5://proxy:1080", "http://", "http://user:secret@:x"] {
            let error = proxies(&[("ALL_PROXY", wrong)]).of(&url).unwrap_err();
            assert_eq!(error, "ALL_PROXY does not name an HTTP proxy");
        }
    }

    #[test]
    fn exceptions() {
        let listed = proxies(&[
            ("ALL_PROXY", "proxy"),
            ("NO_PROXY", "a.example, .b.example,*.c.example 10.0.0.0/8,192.0.2.7,2001:db8::/32,[fd00::1]"),
        ]);
        for direct in [
            "https://a.example/",
            "https://x.A.example/",
            "https://b.example/",
            "https://x.b.example/",
            "https://x.c.example/",
            "https://10.9.8.7/",
            "https://192.0.2.7/",
            "https://[2001:db8:1::1]/",
            "https://[fd00::1]/",
        ] {
            assert_eq!(of(&listed, direct), None, "{direct}");
        }
        for through in ["https://xa.example/", "https://example/", "https://11.0.0.1/", "https://192.0.2.8/"] {
            assert!(of(&listed, through).is_some(), "{through}");
        }
        assert_eq!(of(&proxies(&[("ALL_PROXY", "proxy"), ("NO_PROXY", "*")]), "https://a.example/"), None);
    }
}
