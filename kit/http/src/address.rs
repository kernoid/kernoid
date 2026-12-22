// SPDX-License-Identifier: MIT
//! Which addresses are public: the one rule for requests whose target someone else chose (server-side request forgery,
//! CWE-918). A client built with [`public_only`](crate::ClientBuilder::public_only) applies it to the URL, to every
//! address the name resolves to, to the address a connection really has, and again to every redirect – so a name
//! cannot point inside, nor change its answer between the check and the connection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// IPv4 blocks that are not globally reachable unicast (IANA's IPv4 Special-Purpose Address Registry, RFC 6890;
/// multicast, RFC 5771): the block and its prefix length.
const SPECIAL_V4: &[(Ipv4Addr, u32)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),       // this network
    (Ipv4Addr::new(10, 0, 0, 0), 8),      // private use
    (Ipv4Addr::new(100, 64, 0, 0), 10),   // shared address space
    (Ipv4Addr::new(127, 0, 0, 0), 8),     // loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16),  // link-local
    (Ipv4Addr::new(172, 16, 0, 0), 12),   // private use
    (Ipv4Addr::new(192, 0, 0, 0), 24),    // IETF protocol assignments
    (Ipv4Addr::new(192, 0, 2, 0), 24),    // documentation
    (Ipv4Addr::new(192, 88, 99, 0), 24),  // 6to4 relays, deprecated
    (Ipv4Addr::new(192, 168, 0, 0), 16),  // private use
    (Ipv4Addr::new(198, 18, 0, 0), 15),   // benchmarking
    (Ipv4Addr::new(198, 51, 100, 0), 24), // documentation
    (Ipv4Addr::new(203, 0, 113, 0), 24),  // documentation
    (Ipv4Addr::new(224, 0, 0, 0), 4),     // multicast
    (Ipv4Addr::new(240, 0, 0, 0), 4),     // reserved, broadcast
];

/// Blocks inside IPv6's global unicast space 2000::/3 that are not, or that carry another address inside (IANA's IPv6
/// Special-Purpose Address Registry).
const SPECIAL_V6: &[(Ipv6Addr, u32)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23), // IETF protocol assignments, Teredo among them
    (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32), // documentation
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16), // 6to4: an IPv4 address inside
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20), // documentation
];

/// Whether an address is globally reachable unicast – not private, loopback, link-local, shared, reserved,
/// documentation or multicast, and none that hides an IPv4 address behind a translation.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public_v4(v4),
            // Everything outside 2000::/3 is special or unassigned (NAT64's 64:ff9b::/96 too).
            None => {
                v6.segments()[0] >> 13 == 1
                    && !SPECIAL_V6
                        .iter()
                        .any(|(block, length)| (u128::from(v6) ^ u128::from(*block)) >> (128 - length) == 0)
            }
        },
    }
}

fn public_v4(address: Ipv4Addr) -> bool {
    !SPECIAL_V4.iter().any(|(block, length)| (u32::from(address) ^ u32::from(*block)) >> (32 - length) == 0)
}

/// Whether a host name stands for this machine: `localhost` and the names below it (RFC 6761, 6.3).
pub(crate) fn is_localhost(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let last = name.rsplit('.').next().unwrap_or(name);
    last.eq_ignore_ascii_case("localhost")
}

/// Why a URL may not be requested by a client for public addresses only: it must be HTTPS, and its host neither
/// this machine nor an address that is not public. What a name resolves to is checked when connecting.
pub fn check_public_url(url: &Url) -> Result<(), String> {
    // The host only: the rest of a URL may be a secret.
    let Some(host) = url.host() else { return Err("a URL without a host".into()) };
    if url.scheme() != "https" {
        return Err(format!("{}://{host} is not HTTPS", url.scheme()));
    }
    let public = match host {
        Host::Ipv4(v4) => is_public(v4.into()),
        Host::Ipv6(v6) => is_public(v6.into()),
        Host::Domain(name) => !is_localhost(name),
    };
    if public { Ok(()) } else { Err(format!("{host} is not a public address")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        for special in [
            "0.0.0.0",
            "0.1.2.3",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.9",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.7",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::7f00:1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:20::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff::1",
            "4000::1",
            "5f00::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!is_public(special.parse().unwrap()), "{special}");
        }
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "198.17.0.1",
            "198.20.0.1",
            "223.255.255.255",
            "::ffff:8.8.8.8",
            "2001:200::1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2a00:1450::1",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn urls() {
        let check = |url: &str| check_public_url(&Url::parse(url).unwrap());
        assert!(check("https://login.example.org/x").is_ok());
        assert!(check("https://8.8.8.8/").is_ok());
        for refused in [
            "http://login.example.org/x",
            "https://127.0.0.1/",
            // The URL Standard's other ways to write 127.0.0.1.
            "https://127.1/",
            "https://0x7f000001/",
            "https://2130706433/",
            "https://0177.0.0.1/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/",
            "https://LOCALHOST./",
            "https://keycloak.localhost/",
            "file:///etc/passwd",
        ] {
            assert!(check(refused).is_err(), "{refused}");
        }
    }
}
