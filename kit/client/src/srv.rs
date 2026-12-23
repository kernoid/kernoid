// SPDX-License-Identifier: MIT
//! Finding the JMAP server of a domain through DNS (RFC 8620, 2.2): the SRV records `_jmap._tcp.<domain>`, asked of
//! the system's name servers (`/etc/resolv.conf`) over UDP – over TCP when the answer was cut. Messages are written
//! and read by hickory-proto; no own DNS parsing.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};

use crate::Options;

/// A server an SRV record names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub priority: u16,
    pub weight: u16,
}

impl Target {
    /// Where its session is: `https://host[:port]/.well-known/jmap`.
    pub fn session_url(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == 443 {
            format!("https://{host}/.well-known/jmap")
        } else {
            format!("https://{host}:{}/.well-known/jmap", self.port)
        }
    }
}

/// The name servers of `/etc/resolv.conf`'s text.
pub fn name_servers(resolv_conf: &str) -> Vec<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| rest.split_whitespace().next())
        .filter_map(|address| address.split('%').next()?.parse().ok())
        .collect()
}

/// The question for `_jmap._tcp.<domain>`.
pub fn query(domain: &str, id: u16) -> Result<Vec<u8>, String> {
    let name = Name::from_ascii(format!("_jmap._tcp.{}.", domain.trim_end_matches('.'))).map_err(|e| e.to_string())?;
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, RecordType::SRV));
    message.to_vec().map_err(|e| e.to_string())
}

/// The targets of an answer, in the order to try them: by priority, then the heavier first (RFC 2782 without the
/// random pick – there is one client). `None` if it was cut and needs TCP; `.` as target means no service.
pub fn targets(answer: &[u8], id: u16) -> Result<Option<Vec<Target>>, String> {
    let message = Message::from_vec(answer).map_err(|e| e.to_string())?;
    if message.metadata.id != id {
        return Err("an answer to another question".into());
    }
    if message.metadata.truncation {
        return Ok(None);
    }
    let mut out: Vec<Target> = message
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::SRV(srv) => Some(Target {
                // As the connection uses it: an internationalised name in its ASCII form, so that no look-alike is shown.
                host: srv.target.to_ascii().trim_end_matches('.').to_owned(),
                port: srv.port,
                priority: srv.priority,
                weight: srv.weight,
            }),
            _ => None,
        })
        // A label in DNS may hold any byte; a `/` or `@` would make another host of the URL.
        .filter(|target| {
            !target.host.is_empty()
                && target.host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .collect();
    out.sort_by_key(|target| (target.priority, std::cmp::Reverse(target.weight)));
    Ok(Some(out))
}

/// Waits at most three seconds for a step of a question.
async fn within<T>(step: impl Future<Output = std::io::Result<T>>) -> Result<T, String> {
    timeout(Duration::from_secs(3), step).await.map_err(|_| "no answer".to_owned())?.map_err(|e| e.to_string())
}

async fn ask(server: IpAddr, question: &[u8], id: u16) -> Result<Vec<Target>, String> {
    let address = SocketAddr::new(server, 53);
    let bind: SocketAddr = if server.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let socket = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    socket.send_to(question, address).await.map_err(|e| e.to_string())?;
    let mut buffer = vec![0; 4096];
    let (read, from) = within(socket.recv_from(&mut buffer)).await?;
    if from != address {
        return Err("an answer from elsewhere".into());
    }
    if let Some(targets) = targets(&buffer[..read], id)? {
        return Ok(targets);
    }
    // Cut: once more over TCP, with the length before each message (RFC 1035, 4.2.2).
    let mut stream = within(TcpStream::connect(address)).await?;
    let length = u16::try_from(question.len()).map_err(|e| e.to_string())?;
    let mut message = length.to_be_bytes().to_vec();
    message.extend_from_slice(question);
    within(stream.write_all(&message)).await?;
    let mut length = [0; 2];
    within(stream.read_exact(&mut length)).await?;
    let mut answer = vec![0; u16::from_be_bytes(length) as usize];
    within(stream.read_exact(&mut answer)).await?;
    targets(&answer, id)?.ok_or_else(|| "the answer was cut over TCP too".into())
}

/// Whether the TLS handshake with the host of `session_url` fails – asked without credentials. Such a host is there and
/// is not who it should be: whoever answers in its place may answer for DNS too, so a password must not go on to the
/// servers [`lookup`] finds. A host that is not there, or serves no JMAP, is no such sign.
pub async fn is_tls_refused(session_url: &str, options: &Options) -> crate::Result<bool> {
    let (origin, _) =
        crate::split_origin(session_url).ok_or_else(|| crate::Error::Protocol(format!("not a URL: {session_url}")))?;
    let client = crate::http(origin, &options.user_agent, Some(Duration::from_secs(20)))?;
    Ok(matches!(client.get(session_url).send().await, Err(error) if error.kind() == kernoid_http::Kind::Tls))
}

/// The JMAP servers of a domain, best first; empty if it names none. DNS can be forged: ask before a password goes to a
/// host outside the domain, and see [`is_tls_refused`].
pub async fn lookup(domain: &str) -> Result<Vec<Target>, String> {
    let resolv_conf = tokio::fs::read_to_string("/etc/resolv.conf").await.unwrap_or_default();
    let servers = name_servers(&resolv_conf);
    if servers.is_empty() {
        return Err("no name server in /etc/resolv.conf".into());
    }
    // Not to be guessed: with the port, it is all that tells the answer from one somebody else sends (RFC 5452).
    let id = u16::from_be_bytes(kernoid_crypt::secret::random().map_err(|e| e.to_string())?);
    let question = query(domain, id)?;
    let mut last = String::new();
    for server in servers {
        match ask(server, &question, id).await {
            Ok(targets) => return Ok(targets),
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::{Record, rdata::SRV};

    use super::*;

    #[test]
    fn resolv_conf() {
        let text = "# x\nnameserver 192.0.2.1\nnameserver fe80::1%en0\nsearch example\nnameserver nonsense\n";
        let servers = name_servers(text);
        assert_eq!(servers, ["192.0.2.1".parse::<IpAddr>().unwrap(), "fe80::1".parse().unwrap()]);
    }

    #[test]
    fn questions_and_answers() {
        let question = query("firma.example", 7).unwrap();
        let mut answer = Message::from_vec(&question).unwrap();
        assert_eq!(answer.queries[0].name().to_utf8(), "_jmap._tcp.firma.example.");
        answer.metadata.message_type = hickory_proto::op::MessageType::Response;
        let name = Name::from_ascii("_jmap._tcp.firma.example.").unwrap();
        for (priority, weight, host) in
            [(20, 0, "b.firma.example."), (10, 1, "a.firma.example."), (10, 5, "c.firma.example.")]
        {
            let srv = SRV::new(priority, weight, 8443, Name::from_ascii(host).unwrap());
            answer.answers.push(Record::from_rdata(name.clone(), 300, RData::SRV(srv)));
        }
        let found = targets(&answer.to_vec().unwrap(), 7).unwrap().unwrap();
        let hosts: Vec<_> = found.iter().map(|t| t.host.as_str()).collect();
        assert_eq!(hosts, ["c.firma.example", "a.firma.example", "b.firma.example"]);
        assert_eq!(found[0].session_url(), "https://c.firma.example:8443/.well-known/jmap");
        assert!(targets(&answer.to_vec().unwrap(), 8).is_err());
        answer.metadata.truncation = true;
        assert_eq!(targets(&answer.to_vec().unwrap(), 7).unwrap(), None);
    }

    #[test]
    fn a_target_is_a_host_and_shown_as_it_is_connected_to() {
        let question = query("firma.example", 7).unwrap();
        let mut answer = Message::from_vec(&question).unwrap();
        answer.metadata.message_type = hickory_proto::op::MessageType::Response;
        let name = Name::from_ascii("_jmap._tcp.firma.example.").unwrap();
        let labels: [&[&[u8]]; 6] = [
            &[b"evil.example/", b"firma", b"example"],
            &[b"evil.example?", b"firma", b"example"],
            &[b"user@evil", b"example"],
            &[b"a b", b"firma", b"example"],
            &[b"xn--frma-3nz", b"example"],
            &[b"login", b"firma", b"example"],
        ];
        for labels in labels {
            let host = Name::from_labels(labels.iter().copied()).unwrap();
            answer.answers.push(Record::from_rdata(name.clone(), 300, RData::SRV(SRV::new(1, 1, 443, host))));
        }
        let found = targets(&answer.to_vec().unwrap(), 7).unwrap().unwrap();
        let hosts: Vec<_> = found.iter().map(|t| t.host.as_str()).collect();
        assert_eq!(hosts, ["xn--frma-3nz.example", "login.firma.example"]);
    }

    /// Only a failed handshake counts: a closed port, or a server without JMAP, is what the fallback is for.
    #[tokio::test]
    async fn a_failed_handshake_is_told_from_a_host_that_is_not_there() {
        let options = Options::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://127.0.0.1:{}/.well-known/jmap", listener.local_addr().unwrap().port());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0; 1024];
            let _ = stream.read(&mut hello).await;
            // A fatal alert: handshake_failure (RFC 8446, 6).
            stream.write_all(&[0x15, 3, 3, 0, 2, 2, 40]).await.unwrap();
        });
        assert!(is_tls_refused(&url, &options).await.unwrap());
        server.await.unwrap();
        assert!(!is_tls_refused(&url, &options).await.unwrap(), "nobody listens any more");
        assert!(is_tls_refused("nonsense", &options).await.is_err());
    }

    /// Asks the real DNS: `cargo test -- --ignored srv` (needs the network).
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn live() {
        let found = lookup("fastmail.com").await.unwrap();
        assert!(!found.is_empty(), "fastmail.com publishes _jmap._tcp");
        println!("{found:?}");
    }
}
