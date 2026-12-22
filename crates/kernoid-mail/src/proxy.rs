// SPDX-License-Identifier: AGPL-3.0-or-later
//! The PROXY protocol, versions 1 and 2, on the mail ports (KPR 0002, 9.1): a load balancer that passes TCP on says in
//! front of a connection whose it is, so that SPF, iprev, limits and logs see the client's address and not the balancer's.
//!
//! Only the proxies the operator names are believed, and from them the header is **required**: a connection without one
//! is closed rather than taken for the proxy's own, and what anyone else sends is read as the mail protocol. After
//! <https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt>.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

pub use ipnet::IpNet;
use tokio::io::{AsyncRead, AsyncReadExt};

/// How long a proxy has to send its header; it sends it at once.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Version 2 begins with these.
const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// The longest line of version 1, with its `CRLF`.
const MAX_LINE: usize = 107;
/// The most version 2 may hold behind its first 16 bytes: addresses, and additions kernoid does not read.
const MAX_REST: usize = 4096;

/// Why a connection of a trusted proxy is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Closed before it said anything, as the check of a load balancer does.
    #[error("the proxy closed the connection without a PROXY header")]
    Closed,
    #[error("no PROXY header from a trusted proxy")]
    Missing,
    #[error("no whole PROXY header from a trusted proxy in time")]
    Timeout,
    #[error("the PROXY header is malformed: {0}")]
    Malformed(&'static str),
}

impl Refused {
    /// A proxy that is set up wrong loses every connection: the operator has to see it.
    pub fn log(self, proxy: IpAddr) {
        match self {
            Self::Closed => tracing::debug!(%proxy, "{self}"),
            _ => tracing::warn!(%proxy, "{self}"),
        }
    }
}

/// The proxies whose headers count.
#[derive(Debug, Clone, Default)]
pub struct Proxies(Vec<IpNet>);

impl Proxies {
    pub fn new(trusted: Vec<IpNet>) -> Self {
        Self(trusted)
    }

    /// The address of the client behind a connection `peer` opened. Reads exactly the header, and only if `peer` is a
    /// trusted proxy; a proxy that speaks for itself (its own checks) is its own client.
    pub async fn client(&self, stream: &mut (impl AsyncRead + Unpin), peer: IpAddr) -> Result<IpAddr, Refused> {
        let peer = peer.to_canonical();
        if !self.0.iter().any(|net| net.contains(&peer)) {
            return Ok(peer);
        }
        let named = tokio::time::timeout(TIMEOUT, header(stream)).await.map_err(|_| Refused::Timeout)??;
        Ok(named.map_or(peer, |address| address.to_canonical()))
    }
}

/// Reads a header: the client's address, or `None` if the proxy names none.
async fn header(stream: &mut (impl AsyncRead + Unpin)) -> Result<Option<IpAddr>, Refused> {
    // Both versions are longer than this, so nothing behind the header is read.
    let mut start = [0; SIGNATURE.len()];
    if stream.read(&mut start[..1]).await.map_err(|_| Refused::Closed)? == 0 {
        return Err(Refused::Closed);
    }
    if start[0] != b'P' && start[0] != SIGNATURE[0] {
        return Err(Refused::Missing);
    }
    fill(stream, &mut start[1..]).await?;
    if start == SIGNATURE {
        return binary(stream).await;
    }
    if !start.starts_with(b"PROXY ") {
        return Err(Refused::Missing);
    }
    let mut line = start.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() == MAX_LINE {
            return Err(Refused::Malformed("the line is too long"));
        }
        let mut byte = [0];
        fill(stream, &mut byte).await?;
        line.push(byte[0]);
    }
    text(&line[..line.len() - 2])
}

async fn fill(stream: &mut (impl AsyncRead + Unpin), buffer: &mut [u8]) -> Result<(), Refused> {
    stream.read_exact(buffer).await.map(|_| ()).map_err(|_| Refused::Malformed("it ends early"))
}

/// Version 1: `PROXY TCP4 192.0.2.7 198.51.100.1 56324 25`, without its `CRLF`.
fn text(line: &[u8]) -> Result<Option<IpAddr>, Refused> {
    let line = std::str::from_utf8(line).map_err(|_| Refused::Malformed("it is not ASCII"))?;
    let fields: Vec<&str> = line.split(' ').collect();
    // What follows UNKNOWN does not count.
    if fields.get(1) == Some(&"UNKNOWN") {
        return Ok(None);
    }
    let [_, family, source, destination, source_port, destination_port] = fields[..] else {
        return Err(Refused::Malformed("it has not six fields"));
    };
    let address = |text: &str| -> Result<IpAddr, Refused> {
        let address = match family {
            "TCP4" => text.parse::<Ipv4Addr>().map(IpAddr::V4),
            "TCP6" => text.parse::<Ipv6Addr>().map(IpAddr::V6),
            _ => return Err(Refused::Malformed("it is neither TCP4 nor TCP6")),
        };
        address.map_err(|_| Refused::Malformed("an address is not one of its family"))
    };
    let client = address(source)?;
    address(destination)?;
    for port in [source_port, destination_port] {
        let plain = port.bytes().all(|byte| byte.is_ascii_digit()) && (port == "0" || !port.starts_with('0'));
        if !plain || port.parse::<u16>().is_err() {
            return Err(Refused::Malformed("a port is not a number up to 65535"));
        }
    }
    Ok(Some(client))
}

/// Version 2, behind its signature.
async fn binary(stream: &mut (impl AsyncRead + Unpin)) -> Result<Option<IpAddr>, Refused> {
    let mut fixed = [0; 4];
    fill(stream, &mut fixed).await?;
    let [command, family, high, low] = fixed;
    let length = usize::from(u16::from_be_bytes([high, low]));
    if length > MAX_REST {
        return Err(Refused::Malformed("it is too long"));
    }
    let mut rest = vec![0; length];
    fill(stream, &mut rest).await?;
    match command {
        // LOCAL: the proxy itself, e.g. checking whether kernoid is there.
        0x20 => return Ok(None),
        0x21 => {}
        _ => return Err(Refused::Malformed("its version or command is unknown")),
    }
    // Source address, destination address, and a port of each.
    let too_short = Refused::Malformed("it is too short for its addresses");
    match family {
        0x00 => Ok(None),
        0x11 if rest.len() >= 12 => {
            let source: [u8; 4] = rest[..4].try_into().map_err(|_| too_short)?;
            Ok(Some(source.into()))
        }
        0x21 if rest.len() >= 36 => {
            let source: [u8; 16] = rest[..16].try_into().map_err(|_| too_short)?;
            Ok(Some(source.into()))
        }
        0x11 | 0x21 => Err(too_short),
        _ => Err(Refused::Malformed("it is not about TCP over IPv4 or IPv6")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: &str = "10.0.0.7";

    /// What `peer` is taken for after sending `bytes`, and what is left for the mail protocol.
    async fn from(peer: &str, bytes: &[u8]) -> (Result<IpAddr, Refused>, Vec<u8>) {
        let proxies = Proxies::new(vec!["10.0.0.0/8".parse().unwrap(), "fd00::/8".parse().unwrap()]);
        let mut stream = bytes;
        let client = proxies.client(&mut stream, peer.parse().unwrap()).await;
        (client, stream.to_vec())
    }

    fn version_2(command: u8, family: u8, rest: &[u8]) -> Vec<u8> {
        let length = u16::try_from(rest.len()).unwrap().to_be_bytes();
        [&SIGNATURE[..], &[command, family], &length, rest].concat()
    }

    #[tokio::test]
    async fn a_trusted_proxy_names_the_client_and_nothing_behind_is_lost() {
        let v4 = [192, 0, 2, 7, 198, 51, 100, 1, 0xdc, 4, 0, 25];
        let v6: Vec<u8> = ["2001:db8::7", "2001:db8::1"]
            .iter()
            .flat_map(|a| a.parse::<Ipv6Addr>().unwrap().octets())
            .chain([0xdc, 4, 0, 25])
            .collect();
        // An addition (PP2_TYPE_NOOP) behind the addresses.
        let with_more = [&v4[..], &[4, 0, 2, 0, 0]].concat();
        let mapped: Vec<u8> =
            "::ffff:192.0.2.7".parse::<Ipv6Addr>().unwrap().octets().into_iter().chain([0; 20]).collect();
        for (header, client) in [
            (b"PROXY TCP4 192.0.2.7 198.51.100.1 56324 25\r\n".to_vec(), "192.0.2.7"),
            (b"PROXY TCP6 2001:db8::7 2001:db8::1 56324 25\r\n".to_vec(), "2001:db8::7"),
            (b"PROXY UNKNOWN\r\n".to_vec(), PROXY),
            (b"PROXY UNKNOWN whatever is here\r\n".to_vec(), PROXY),
            (version_2(0x21, 0x11, &v4), "192.0.2.7"),
            (version_2(0x21, 0x11, &with_more), "192.0.2.7"),
            (version_2(0x21, 0x21, &v6), "2001:db8::7"),
            (version_2(0x21, 0x21, &mapped), "192.0.2.7"),
            (version_2(0x21, 0x00, &[]), PROXY),
            (version_2(0x20, 0x00, &[]), PROXY),
            (version_2(0x20, 0x11, &v4), PROXY),
        ] {
            let (found, left) = from(PROXY, &[&header[..], b"EHLO a\r\n"].concat()).await;
            assert_eq!(found, Ok(client.parse().unwrap()), "{}", header.escape_ascii());
            assert_eq!(left, b"EHLO a\r\n");
        }
        // A listener on `[::]` sees IPv4 proxies as mapped addresses.
        let (found, _) = from("::ffff:10.0.0.7", b"PROXY TCP4 192.0.2.7 198.51.100.1 1 25\r\n").await;
        assert_eq!(found, Ok("192.0.2.7".parse().unwrap()));
    }

    #[tokio::test]
    async fn nobody_else_is_believed() {
        let header = b"PROXY TCP4 192.0.2.7 198.51.100.1 56324 25\r\n";
        for peer in ["203.0.113.5", "2001:db8::5"] {
            let (found, left) = from(peer, header).await;
            assert_eq!((found, &left[..]), (Ok(peer.parse().unwrap()), &header[..]), "read as the mail protocol");
        }
        let mut stream = &header[..];
        let nobody = Proxies::default().client(&mut stream, PROXY.parse().unwrap()).await;
        assert_eq!((nobody, stream), (Ok(PROXY.parse().unwrap()), &header[..]));
    }

    #[tokio::test]
    async fn a_trusted_proxy_must_send_a_whole_and_right_header() {
        assert_eq!(from(PROXY, b"").await.0, Err(Refused::Closed));
        for missing in ["EHLO a\r\n", "PASS secret of a program\r\n", "\r\n\r\nQUIT and more\r\n", "\x16\x03\x01 hello"]
        {
            assert_eq!(from(PROXY, missing.as_bytes()).await.0, Err(Refused::Missing), "{missing:?}");
        }
        let long = format!("PROXY TCP4 {}\r\n", "1".repeat(100));
        for line in [
            "PROXY TCP4 192.0.2.7 198.51.100.1 56324 25",
            "PROXY TCP4 192.0.2.7 198.51.100.1 56324 25\nEHLO a",
            "PROXY TCP4 192.0.2.7 198.51.100.1 56324\r\n",
            "PROXY TCP4 192.0.2.7 198.51.100.1 56324 25 1\r\n",
            "PROXY TCP4  192.0.2.7 198.51.100.1 56324 25\r\n",
            "PROXY TCP4 192.0.2.07 198.51.100.1 56324 25\r\n",
            "PROXY TCP4 2001:db8::7 2001:db8::1 56324 25\r\n",
            "PROXY TCP6 192.0.2.7 198.51.100.1 56324 25\r\n",
            "PROXY TCP4 192.0.2.7 localhost 56324 25\r\n",
            "PROXY TCP4 192.0.2.7 198.51.100.1 +6324 25\r\n",
            "PROXY TCP4 192.0.2.7 198.51.100.1 056324 25\r\n",
            "PROXY TCP4 192.0.2.7 198.51.100.1 56324 65536\r\n",
            "PROXY TCP4 192.0.2.7 198.51.100.1 56324 \r\n",
            "PROXY UDP4 192.0.2.7 198.51.100.1 56324 25\r\n",
            "PROXY tcp4 192.0.2.7 198.51.100.1 56324 25\r\n",
            "PROXY TCP4 192.0.2.7\t198.51.100.1 56324 25\r\n",
            &long,
        ] {
            let found = from(PROXY, line.as_bytes()).await.0;
            assert!(matches!(found, Err(Refused::Malformed(_))), "{line:?}: {found:?}");
        }
        let v4 = [192, 0, 2, 7, 198, 51, 100, 1, 0xdc, 4, 0, 25];
        let mut cut = version_2(0x21, 0x11, &v4);
        cut.pop();
        for header in [
            cut,
            version_2(0x21, 0x11, &v4[..11]),
            version_2(0x21, 0x21, &v4),
            version_2(0x21, 0x12, &v4),
            version_2(0x21, 0x31, &[0; 216]),
            version_2(0x22, 0x11, &v4),
            version_2(0x11, 0x11, &v4),
            version_2(0x21, 0x11, &[0; MAX_REST + 1]),
        ] {
            let found = from(PROXY, &header).await.0;
            assert!(matches!(found, Err(Refused::Malformed(_))), "{}: {found:?}", header.escape_ascii());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_proxy_that_waits_is_not_waited_for() {
        let proxies = Proxies::new(vec!["10.0.0.0/8".parse().unwrap()]);
        let (mut proxy, mut stream) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut proxy, b"PROXY TCP4 192.0").await.unwrap();
        assert_eq!(proxies.client(&mut stream, PROXY.parse().unwrap()).await, Err(Refused::Timeout));
    }
}
