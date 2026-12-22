// SPDX-License-Identifier: MIT
//! A connection between two peers: TCP, TLS 1.3 with a post-quantum key exchange alone, messages of a length, a JSON
//! header and bytes (KPR 0012, 20).

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::Limits;

/// How long a peer may take to accept a connection, and to take in what is sent to it.
const REACH: Duration = Duration::from_secs(10);
const SEND: Duration = Duration::from_secs(60);

fn other(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// TLS 1.3, X25519MLKEM768 and nothing else.
fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768], ..aws_lc_rs::default_provider() })
}

/// The listener's certificate says nothing, so nothing about it is checked but that its key signed this handshake: who
/// is there is proven inside, bound to the connection.
#[derive(Debug)]
struct Unnamed(Arc<CryptoProvider>);

impl ServerCertVerifier for Unnamed {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, signature, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Both sides' settings of TLS.
pub(super) struct Tls {
    dial: Arc<ClientConfig>,
    listen: Arc<ServerConfig>,
}

impl Tls {
    pub(super) fn new() -> io::Result<Self> {
        let provider = provider();
        let mut dial = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Unnamed(provider.clone())))
            .with_no_client_auth();
        dial.enable_sni = false;
        dial.resumption = rustls::client::Resumption::disabled();
        // Made anew at each start, and naming nothing.
        let key = KeyPair::generate(Algorithm::EcdsaP256).map_err(other)?;
        let certificate = Params::new(["peer.invalid"]).self_signed(&key).map_err(other)?;
        let mut listen = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(other)?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(certificate.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8_der().to_vec())),
            )
            .map_err(other)?;
        listen.send_tls13_tickets = 0;
        listen.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        Ok(Tls { dial: Arc::new(dial), listen: Arc::new(listen) })
    }
}

/// A socket whose reads end at a moment, or after being idle for a time.
struct Timed {
    socket: TcpStream,
    until: Option<Instant>,
    idle: Duration,
}

impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let wait = match self.until {
            Some(until) => until.saturating_duration_since(Instant::now()).min(self.idle),
            None => self.idle,
        };
        if wait.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.socket.set_read_timeout(Some(wait))?;
        self.socket.read(buffer)
    }
}

impl Write for Timed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

enum Secured {
    Dialled(Box<StreamOwned<ClientConnection, Timed>>),
    Reached(Box<StreamOwned<ServerConnection, Timed>>),
}

/// A connection, and its exported keying material: another one for each side of whoever stands between.
pub(super) struct Channel {
    secured: Secured,
    pub(super) exporter: [u8; 32],
    /// The most a header and the bytes of a message may be.
    most: (usize, usize),
}

const EXPORTER: &[u8] = b"EXPORTER-kernoid-peer";

impl Channel {
    /// Connects to `address` (`host:port`): every address the name has, in turn.
    pub(super) fn dial(tls: &Tls, address: &str, limits: &Limits, socket: impl FnOnce(TcpStream)) -> io::Result<Self> {
        let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{address} has no address"));
        for place in address.to_socket_addrs()? {
            match TcpStream::connect_timeout(&place, REACH) {
                Ok(found) => {
                    socket(found.try_clone()?);
                    let timed = Self::timed(found, limits)?;
                    let name = ServerName::try_from("peer.invalid").expect("a name");
                    let connection = ClientConnection::new(tls.dial.clone(), name).map_err(other)?;
                    let mut stream = StreamOwned::new(connection, timed);
                    while stream.conn.is_handshaking() {
                        stream.conn.complete_io(&mut stream.sock)?;
                    }
                    let exporter = stream.conn.export_keying_material([0; 32], EXPORTER, None).map_err(other)?;
                    let most = (limits.unproven_bytes, limits.unproven_bytes);
                    return Ok(Channel { secured: Secured::Dialled(Box::new(stream)), exporter, most });
                }
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Takes a connection someone made.
    pub(super) fn accept(tls: &Tls, socket: TcpStream, limits: &Limits) -> io::Result<Self> {
        let timed = Self::timed(socket, limits)?;
        let connection = ServerConnection::new(tls.listen.clone()).map_err(other)?;
        let mut stream = StreamOwned::new(connection, timed);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        let exporter = stream.conn.export_keying_material([0; 32], EXPORTER, None).map_err(other)?;
        let most = (limits.unproven_bytes, limits.unproven_bytes);
        Ok(Channel { secured: Secured::Reached(Box::new(stream)), exporter, most })
    }

    fn timed(socket: TcpStream, limits: &Limits) -> io::Result<Timed> {
        socket.set_nodelay(true)?;
        socket.set_write_timeout(Some(SEND))?;
        Ok(Timed { socket, until: Some(Instant::now() + limits.proof), idle: limits.idle })
    }

    fn socket(&mut self) -> &mut Timed {
        match &mut self.secured {
            Secured::Dialled(stream) => &mut stream.sock,
            Secured::Reached(stream) => &mut stream.sock,
        }
    }

    /// Both sides are known: from now on, the limits of members.
    pub(super) fn proven(&mut self, limits: &Limits) {
        self.most = (limits.header, limits.bytes);
        self.socket().until = None;
    }

    /// Allows a handed-over roster for the next messages, and the time it takes.
    pub(super) fn expect_roster(&mut self, limits: &Limits) {
        self.most = (limits.header, limits.roster);
        self.socket().until = Some(Instant::now() + limits.idle);
    }

    fn io(&mut self) -> (&mut dyn Read, bool) {
        match &mut self.secured {
            Secured::Dialled(stream) => (stream, true),
            Secured::Reached(stream) => (stream, false),
        }
    }

    pub(super) fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        match &mut self.secured {
            Secured::Dialled(stream) => {
                stream.write_all(bytes)?;
                stream.flush()
            }
            Secured::Reached(stream) => {
                stream.write_all(bytes)?;
                stream.flush()
            }
        }
    }

    pub(super) fn read_raw<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        self.io().0.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn send(&mut self, header: &impl Serialize, bytes: &[u8]) -> io::Result<()> {
        let header = serde_json::to_vec(header).map_err(other)?;
        let mut message = Vec::with_capacity(8 + header.len() + bytes.len());
        message.extend_from_slice(&(header.len() as u32).to_be_bytes());
        message.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        message.extend_from_slice(&header);
        message.extend_from_slice(bytes);
        self.write_raw(&message)
    }

    pub(super) fn receive<T: DeserializeOwned>(&mut self) -> io::Result<(T, Vec<u8>)> {
        let lengths: [u8; 8] = self.read_raw()?;
        let header = u32::from_be_bytes(lengths[..4].try_into().expect("four")) as usize;
        let bytes = u32::from_be_bytes(lengths[4..].try_into().expect("four")) as usize;
        if header > self.most.0 || bytes > self.most.1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a message longer than allowed"));
        }
        let header = self.take(header)?;
        let header = serde_json::from_slice(&header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok((header, self.take(bytes)?))
    }

    /// Reads a length someone else named: room is made only for what arrives.
    fn take(&mut self, length: usize) -> io::Result<Vec<u8>> {
        let mut found = Vec::with_capacity(length.min(64 * 1024));
        let read = self.io().0.take(length as u64).read_to_end(&mut found)?;
        if read < length {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(found)
    }

    pub(super) fn close(&mut self) {
        let _ = self.socket().socket.shutdown(Shutdown::Both);
    }
}

/// Several byte strings as one, and the lengths to part them again.
pub(super) fn join(parts: &[Vec<u8>]) -> (Vec<u32>, Vec<u8>) {
    (parts.iter().map(|part| part.len() as u32).collect(), parts.concat())
}

pub(super) fn part(lengths: &[u32], bytes: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut parts = Vec::with_capacity(lengths.len());
    let mut rest = bytes;
    for length in lengths {
        let (part, after) = rest
            .split_at_checked(*length as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "lengths that do not fit"))?;
        parts.push(part.to_vec());
        rest = after;
    }
    if !rest.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "lengths that do not fit"));
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_come_back() {
        let parts = [b"one".to_vec(), vec![], b"three".to_vec()];
        let (lengths, bytes) = join(&parts);
        assert_eq!(part(&lengths, &bytes).unwrap(), parts);
        assert!(part(&[3], &bytes).is_err() && part(&[9], &bytes).is_err());
    }
}
