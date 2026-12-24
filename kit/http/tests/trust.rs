// SPDX-License-Identifier: MIT
//! Root certificates of a private CA for the whole process. In a file of its own, since that is once per process.

use std::sync::Arc;

use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
use kernoid_http::{Client, Kind, tls};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
async fn clients_trust_a_private_ca_named_at_the_start() {
    let ca_key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let ca = Params::ca("a private CA").self_signed(&ca_key).unwrap();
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
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://localhost:{}/", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let Ok(mut stream) = acceptor.accept(stream).await else { continue };
            let _ = stream.read(&mut [0; 4096]).await;
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n").await;
            let _ = stream.shutdown().await;
        }
    });

    // Without it, no; asking the system alone does not count as the first client.
    let alone = Client::builder().tls(tls::platform().unwrap()).build().unwrap();
    assert_eq!(alone.get(&url).send().await.unwrap_err().kind(), Kind::Tls);

    let directory = std::env::temp_dir().join(format!("kernoid-http-trust-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("ca.pem");
    std::fs::write(&file, "no certificate\n").unwrap();
    assert!(tls::roots(&file).unwrap_err().to_string().contains("none in there"));
    std::fs::write(&file, ca.pem()).unwrap();
    let roots = tls::roots(&file).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();

    tls::trust(roots.clone()).unwrap();
    let client = Client::builder().build().unwrap();
    assert_eq!(client.get(&url).send().await.unwrap().status().as_u16(), 204);
    // The same again is nothing new; others come too late.
    tls::trust(roots).unwrap();
    let other = Params::ca("another").self_signed(&KeyPair::generate(Algorithm::EcdsaP256).unwrap()).unwrap();
    assert!(tls::trust(vec![CertificateDer::from(other.der().to_vec())]).is_err());
}
