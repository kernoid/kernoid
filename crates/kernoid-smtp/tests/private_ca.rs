// SPDX-License-Identifier: AGPL-3.0-or-later
//! A relay with a certificate of the operator's own CA, which the process was told to trust (`outbound.ca_roots`). In a
//! file of its own, since that holds for the whole process.

use std::{sync::Arc, time::Duration};

use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
use kernoid_smtp::client::{Relay, submit, verified_tls};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[tokio::test]
async fn the_relay_may_have_a_private_ca_and_strangers_may_not() {
    let ca_key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let ca = Params::ca("kernoid test CA").self_signed(&ca_key).unwrap();
    let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let certificate = Params { tls_server: true, ..Params::new(["localhost"]) }.signed_by(&key, &ca, &ca_key).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.der().to_vec())],
            PrivatePkcs8KeyDer::from(key.pkcs8_der().to_vec()).into(),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(tls) = acceptor.accept(tcp).await else { continue };
            let mut stream = BufReader::new(tls);
            stream.write_all(b"220 relay.test ESMTP\r\n").await.unwrap();
            let (mut line, mut data) = (String::new(), false);
            while stream.read_line(&mut line).await.unwrap_or_default() > 0 {
                let reply = match line.trim_end() {
                    "." => "250 queued\r\n",
                    _ if data => "",
                    "DATA" => "354 go on\r\n",
                    _ => "250 ok\r\n",
                };
                data = reply.starts_with("354") || (data && reply.is_empty());
                line.clear();
                stream.write_all(reply.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    });

    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("ca.pem");
    std::fs::write(&file, ca.pem()).unwrap();
    kernoid_http::tls::trust(kernoid_http::tls::roots(&file).unwrap()).unwrap();
    let relay = Relay { host: "localhost".into(), port: address.port(), implicit_tls: true, credentials: None };
    let message = b"From: a@x.test\r\nTo: b@y.test\r\n\r\nhello\r\n";
    submit(&relay, "x.test", "a@x.test", &["b@y.test".to_owned()], message, Duration::from_secs(5)).await.unwrap();

    // Other domains' servers (MTA-STS) need a certificate everyone trusts.
    let tcp = TcpStream::connect(address).await.unwrap();
    let stranger = TlsConnector::from(verified_tls().unwrap());
    assert!(stranger.connect(ServerName::try_from("localhost").unwrap(), tcp).await.is_err());
}
