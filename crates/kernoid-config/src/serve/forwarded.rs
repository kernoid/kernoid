// SPDX-License-Identifier: AGPL-3.0-or-later
//! Who is asking: the client's address, the host it asked for and whether it came over HTTPS.
//!
//! Behind a reverse proxy, these come from `X-Forwarded-For/-Host/-Proto` or – if the configuration says that the proxy
//! sets it – `Forwarded` (RFC 7239), and only if the connection comes from a configured trusted proxy. Anyone else could
//! send such headers to pick the host kernoid serves (and thereby the tenant) or the address it logs; ZITADEL had several
//! vulnerabilities of that kind. The other family is never read: a proxy passes on what it does not know, so that its
//! content is the client's.

use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, Ordering},
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Uri, header},
    middleware::Next,
    response::Response,
};
use ipnet::IpNet;

pub use crate::ForwardedHeaders;

/// Added to every request as an extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub address: IpAddr,
    /// The host asked for, without port; None if the request named none.
    pub host: Option<String>,
    pub https: bool,
}

/// How this listener is reached.
#[derive(Debug, Clone)]
pub struct Listener {
    pub trusted_proxies: Vec<IpNet>,
    /// What those proxies set; nothing else is read.
    pub headers: ForwardedHeaders,
    pub tls: bool,
}

pub async fn layer(State(listener): State<Listener>, mut request: Request, next: Next) -> Response {
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|info| info.0.ip());
    let client = resolve(peer, request.uri(), request.headers(), &listener);
    tell_of_other_headers(peer, request.headers(), &listener);
    request.extensions_mut().insert(client);
    next.run(request).await
}

/// Says once that a trusted proxy sends only the headers kernoid is not told to read: all its clients then have its
/// address.
fn tell_of_other_headers(peer: Option<IpAddr>, headers: &HeaderMap, listener: &Listener) {
    static TOLD: AtomicBool = AtomicBool::new(false);
    let Some(proxy) = peer.filter(|peer| trusted(*peer, &listener.trusted_proxies)) else { return };
    let (own, other) = match listener.headers {
        ForwardedHeaders::XForwarded => ("x-forwarded-for", "forwarded"),
        ForwardedHeaders::Forwarded => ("forwarded", "x-forwarded-for"),
    };
    if !headers.contains_key(own) && headers.contains_key(other) && !TOLD.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            %proxy,
            "a trusted proxy sent {other} without {own}, which is what http.forwarded_headers says it sets: its clients \
             count as one"
        );
    }
}

fn trusted(address: IpAddr, proxies: &[IpNet]) -> bool {
    proxies.iter().any(|net| net.contains(&address))
}

/// The host a request names, without port: `Host`, or the request's target – HTTP/2 has it in `:authority` and mostly
/// sends no `Host` (RFC 9113, 8.3.1). None if several are named that differ: what reads one and what reads the other
/// would take the request for another's.
pub fn requested_host(uri: &Uri, headers: &HeaderMap) -> Option<String> {
    let target = uri.authority().map(|authority| Some(strip_port(authority.as_str())));
    let named = headers.get_all(header::HOST).iter().map(|value| value.to_str().ok().map(strip_port));
    let mut hosts = target.into_iter().chain(named);
    let host = hosts.next()?;
    hosts.all(|other| other == host).then_some(host)?
}

/// Without a known peer (in tests) nothing is trusted.
pub fn resolve(peer: Option<IpAddr>, uri: &Uri, headers: &HeaderMap, listener: &Listener) -> Client {
    let own_host = requested_host(uri, headers);
    let direct = Client { address: peer.unwrap_or(IpAddr::from([0, 0, 0, 0])), host: own_host, https: listener.tls };
    let Some(peer) = peer.filter(|peer| trusted(*peer, &listener.trusted_proxies)) else {
        return direct;
    };
    let hops = match listener.headers {
        ForwardedHeaders::XForwarded => x_forwarded_hops(headers),
        ForwardedHeaders::Forwarded => forwarded_hops(headers),
    };
    // The chain is client, proxy 1, …; read from the end, skip our own proxies, the first other one is the client. What
    // is before a hop that cannot be read (`unknown`, `_hidden`) nobody we trust vouches for: the last known one stays.
    let mut address = peer;
    for hop in hops.iter().rev() {
        let Some(known) = hop.address else { break };
        address = known;
        if !trusted(known, &listener.trusted_proxies) {
            break;
        }
    }
    // Host and scheme as the proxy next to us saw them.
    let Some(last) = hops.last() else { return Client { address, ..direct } };
    Client {
        address,
        host: last.host.clone().map(|host| strip_port(&host)).or(direct.host),
        https: last.https.unwrap_or(direct.https),
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Hop {
    address: Option<IpAddr>,
    host: Option<String>,
    https: Option<bool>,
}

/// The values of a header. A client may have put bytes that are no text before what the proxy added: only they are lost.
fn values(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers.get_all(name).iter().map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()).collect()
}

/// The hops of `Forwarded`.
fn forwarded_hops(headers: &HeaderMap) -> Vec<Hop> {
    values(headers, "forwarded")
        .iter()
        .flat_map(|value| value.split(','))
        .map(|element| {
            let mut hop = Hop::default();
            for pair in element.split(';') {
                let Some((key, value)) = pair.trim().split_once('=') else { continue };
                let value = value.trim().trim_matches('"');
                match key.trim().to_ascii_lowercase().as_str() {
                    "for" => hop.address = parse_address(value),
                    "host" => hop.host = Some(value.to_owned()),
                    "proto" => hop.https = Some(value.eq_ignore_ascii_case("https")),
                    _ => {}
                }
            }
            hop
        })
        .collect()
}

/// The hops of `X-Forwarded-*`; host and scheme belong to the last one.
fn x_forwarded_hops(headers: &HeaderMap) -> Vec<Hop> {
    let mut hops: Vec<Hop> = values(headers, "x-forwarded-for")
        .iter()
        .flat_map(|value| value.split(','))
        .map(|address| Hop { address: parse_address(address.trim()), ..Hop::default() })
        .collect();
    let last_value =
        |name: &str| values(headers, name).last().and_then(|v| v.rsplit(',').next().map(|v| v.trim().to_owned()));
    let host = last_value("x-forwarded-host");
    let https = last_value("x-forwarded-proto").map(|proto| proto.eq_ignore_ascii_case("https"));
    if hops.is_empty() && (host.is_some() || https.is_some()) {
        hops.push(Hop::default());
    }
    if let Some(last) = hops.last_mut() {
        last.host = host;
        last.https = https;
    }
    hops
}

/// `192.0.2.1`, `192.0.2.1:4711`, `[2001:db8::1]`, `[2001:db8::1]:4711`; obfuscated identifiers yield None.
fn parse_address(value: &str) -> Option<IpAddr> {
    value
        .parse::<IpAddr>()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|socket| socket.ip()))
        .or_else(|| value.strip_prefix('[').and_then(|v| v.strip_suffix(']')).and_then(|v| v.parse().ok()))
}

fn strip_port(host: &str) -> String {
    let host = host.trim().to_ascii_lowercase();
    match host.rsplit_once(':') {
        // An IPv6 literal keeps its colons; a port follows the closing bracket.
        Some((name, port)) if !name.contains(':') || name.ends_with(']') => {
            if port.chars().all(|c| c.is_ascii_digit()) { name.to_owned() } else { host }
        }
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    /// As over HTTP/1.1: the host is in the headers alone.
    fn resolve(peer: Option<IpAddr>, headers: &HeaderMap, listener: &Listener) -> Client {
        super::resolve(peer, &Uri::from_static("/"), headers, listener)
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    fn listener(trusted: &[&str]) -> Listener {
        Listener {
            trusted_proxies: trusted.iter().map(|net| net.parse().unwrap()).collect(),
            headers: ForwardedHeaders::default(),
            tls: false,
        }
    }

    fn rfc_7239(trusted: &[&str]) -> Listener {
        Listener { headers: ForwardedHeaders::Forwarded, ..listener(trusted) }
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn headers_of_untrusted_peers_are_ignored() {
        let forged = headers(&[
            ("host", "mail.example.org:8080"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-forwarded-host", "victim.example"),
            ("x-forwarded-proto", "https"),
            ("forwarded", "for=203.0.113.9;host=victim.example;proto=https"),
        ]);
        let client = resolve(Some(ip("198.51.100.7")), &forged, &listener(&["10.0.0.0/8"]));
        assert_eq!(client, Client { address: ip("198.51.100.7"), host: Some("mail.example.org".into()), https: false });
        // Without a known peer nothing is trusted either.
        assert_eq!(resolve(None, &forged, &listener(&["0.0.0.0/0"])).host.as_deref(), Some("mail.example.org"));
    }

    #[test]
    fn trusted_proxies_are_believed() {
        let via_proxy = headers(&[
            ("host", "kernoid:8080"),
            ("x-forwarded-for", "203.0.113.9, 10.0.0.2"),
            ("x-forwarded-host", "Mail.Example.org"),
            ("x-forwarded-proto", "https"),
        ]);
        let client = resolve(Some(ip("10.0.0.1")), &via_proxy, &listener(&["10.0.0.0/8"]));
        assert_eq!(client, Client { address: ip("203.0.113.9"), host: Some("mail.example.org".into()), https: true });
    }

    #[test]
    fn a_client_cannot_hide_behind_a_forged_first_hop() {
        // The client sent "X-Forwarded-For: 192.0.2.66" itself; the proxy appended the real address.
        let chain = headers(&[("x-forwarded-for", "192.0.2.66, 203.0.113.9")]);
        let client = resolve(Some(ip("10.0.0.1")), &chain, &listener(&["10.0.0.0/8"]));
        assert_eq!(client.address, ip("203.0.113.9"));
    }

    #[test]
    fn forwarded_is_read_where_the_proxy_sets_it() {
        let both = headers(&[
            ("forwarded", "for=192.0.2.66, for=\"[2001:db8::7]:4711\";proto=https;host=mail.example.org"),
            ("x-forwarded-for", "192.0.2.66"),
            ("x-forwarded-host", "victim.example"),
            ("x-forwarded-proto", "http"),
        ]);
        let client = resolve(Some(ip("::1")), &both, &rfc_7239(&["::1/128"]));
        assert_eq!(client, Client { address: ip("2001:db8::7"), host: Some("mail.example.org".into()), https: true });
        // Without it, what the client says in the other family counts for nothing.
        let other = headers(&[("host", "mail.example.org"), ("x-forwarded-for", "192.0.2.66")]);
        let client = resolve(Some(ip("::1")), &other, &rfc_7239(&["::1/128"]));
        assert_eq!(client, Client { address: ip("::1"), host: Some("mail.example.org".into()), https: false });
    }

    /// The proxy sets `X-Forwarded-*` and passes on what else the client sent.
    #[test]
    fn a_trusted_proxy_passes_on_a_forged_header_of_the_other_family() {
        let forged = headers(&[
            ("host", "kernoid:8080"),
            ("forwarded", "for=192.0.2.66;host=victim.example;proto=https"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-forwarded-host", "mail.example.org"),
            ("x-forwarded-proto", "http"),
        ]);
        let client = resolve(Some(ip("10.0.0.1")), &forged, &listener(&["10.0.0.0/8"]));
        assert_eq!(client, Client { address: ip("203.0.113.9"), host: Some("mail.example.org".into()), https: false });
    }

    #[test]
    fn nothing_before_a_hop_that_cannot_be_read_counts() {
        for hidden in ["unknown", "_hidden", "", "\u{e9}"] {
            let chain = headers(&[("x-forwarded-for", &format!("192.0.2.66, {hidden}, 10.0.0.2"))]);
            let client = resolve(Some(ip("10.0.0.1")), &chain, &listener(&["10.0.0.0/8"]));
            assert_eq!(client.address, ip("10.0.0.2"), "{hidden:?}: the last proxy that is known");
            let chain = headers(&[("forwarded", &format!("for=192.0.2.66, for={hidden}"))]);
            let client = resolve(Some(ip("10.0.0.1")), &chain, &rfc_7239(&["10.0.0.0/8"]));
            assert_eq!(client.address, ip("10.0.0.1"), "{hidden:?}: the proxy itself");
        }
        // Bytes that are no text do not take the proxy's own word with them.
        let mut chain = HeaderMap::new();
        chain.append("x-forwarded-for", HeaderValue::from_bytes(b"\xff\xfe, 203.0.113.9").unwrap());
        assert_eq!(resolve(Some(ip("10.0.0.1")), &chain, &listener(&["10.0.0.0/8"])).address, ip("203.0.113.9"));
    }

    #[test]
    fn the_host_is_in_the_target_or_in_host() {
        let host = |uri: &str, named: &[&str]| {
            let named: Vec<_> = named.iter().map(|host| ("host", *host)).collect();
            requested_host(&uri.parse().unwrap(), &headers(&named))
        };
        let own = Some("mail.example.org".to_owned());
        assert_eq!(host("/", &["mail.example.org"]), own);
        assert_eq!(host("https://Mail.example.org:8443/x", &[]), own, "HTTP/2");
        assert_eq!(host("https://mail.example.org/", &["MAIL.example.org:443"]), own, "the same twice");
        assert_eq!(host("/", &[]), None);
        assert_eq!(host("https://mail.example.org/", &["victim.example"]), None);
        assert_eq!(host("/", &["mail.example.org", "victim.example"]), None);
        let mut unreadable = HeaderMap::new();
        unreadable.append("host", HeaderValue::from_bytes(b"\xff").unwrap());
        assert_eq!(requested_host(&"https://mail.example.org/".parse().unwrap(), &unreadable), None);
    }

    #[test]
    fn hosts_lose_their_port() {
        assert_eq!(strip_port("Mail.Example.org:443"), "mail.example.org");
        assert_eq!(strip_port("[2001:db8::1]:443"), "[2001:db8::1]");
        assert_eq!(strip_port("2001:db8::1"), "2001:db8::1");
    }
}
