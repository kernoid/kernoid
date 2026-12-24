// SPDX-License-Identifier: AGPL-3.0-or-later
//! HTTPS with the files of `http.tls`, through kernoid's own listener: HTTP/2, as every browser speaks it, reaches the
//! instance and logs in, WebSockets go beside it, and a renewed certificate is served without a restart. Against
//! PostgreSQL; set `DATABASE_URL` as for the other crates' tests.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    extract::ws::WebSocketUpgrade,
    http::{Request, StatusCode, header},
};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, client::conn::http2::SendRequest};
use hyper_util::rt::{TokioExecutor, TokioIo};
use kernoid_accounts::{Address, DomainName, Identity};
use kernoid_config::{Blob, Http, Tls};
use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
use kernoid_server::{AppState, router};
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key, events::EventStore};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

const HOST: &str = "login.firma.de";
const PASSWORD: &str = "correct horse battery staple";

/// A new certificate for HOST in the two files; what a client is to trust.
fn write_certificate(tls: &Tls) -> CertificateDer<'static> {
    let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let issued = Params::new([HOST]).self_signed(&key).unwrap();
    std::fs::write(&tls.certificate, issued.pem()).unwrap();
    std::fs::write(&tls.key, key.pkcs8_pem().as_bytes()).unwrap();
    CertificateDer::from(issued.der().to_vec())
}

fn http(directory: &Path) -> Http {
    let listen = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap();
    let tls = Tls { certificate: directory.join("cert.pem"), key: directory.join("key.pem") };
    Http { listen, tls: Some(tls), ..Http::default() }
}

/// TLS to HOST at `address`, trusting `certificate` alone and offering `protocols`.
async fn tls(
    address: SocketAddr,
    certificate: &CertificateDer<'static>,
    protocols: &[&str],
) -> Result<TlsStream<TcpStream>, std::io::Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = protocols.iter().map(|protocol| protocol.as_bytes().to_vec()).collect();
    let stream = TcpStream::connect(address).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    connector.connect(ServerName::try_from(HOST).unwrap(), stream).await
}

/// An HTTP/2 connection to HOST at `address`, trusting `certificate` alone.
async fn connect(
    address: SocketAddr,
    certificate: &CertificateDer<'static>,
) -> Result<SendRequest<Full<Bytes>>, std::io::Error> {
    let stream = tls(address, certificate, &["h2", "http/1.1"]).await?;
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection);
    Ok(sender)
}

/// As [`connect`], until the server answers with that certificate.
async fn connected(address: SocketAddr, certificate: &CertificateDer<'static>) -> SendRequest<Full<Bytes>> {
    for _ in 0..200 {
        if let Ok(sender) = connect(address, certificate).await {
            return sender;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("not served with this certificate");
}

/// Sends what a browser would: the host in `:authority`, each cookie in a header of its own (RFC 9113, 8.2.3).
async fn send(
    sender: &mut SendRequest<Full<Bytes>>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, header::HeaderMap, Value) {
    let mut request = Request::builder().method(method).uri(format!("https://{HOST}{path}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let body = body.map(|body| body.to_string()).unwrap_or_default();
    let response = sender.send_request(request.body(Full::from(body)).unwrap()).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn browsers_log_in_over_http2(pool: PgPool) {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let domain = |name: &str| DomainName::parse(name).unwrap();
    let instance = identity.add_instance("Firma", &domain(HOST), "test").await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", "test").await.unwrap();
    identity.add_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain("firma.de"), "test").await.unwrap();
    let alice = Address::parse("alice@firma.de").unwrap();
    let alice = identity.add_account(tenant, &alice, "Alice", "test").await.unwrap();
    identity.set_password(alice, PASSWORD, "test").await.unwrap();
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let oidc = kernoid_passport::Oidc::new(EventStore::new(pool.clone()), main, "https");
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let state = AppState::new(pool.clone(), BlobStore::from_config(&Blob::Memory, keys).unwrap(), identity, oidc);

    let directory = tempfile::tempdir().unwrap();
    let http = http(directory.path());
    let certificate = write_certificate(http.tls.as_ref().unwrap());
    let app = router(state, Router::new(), &http);
    let address = http.listen;
    let server = tokio::spawn(async move { kernoid_server::serve(&http, app, std::future::pending()).await });
    let mut sender = connected(address, &certificate).await;

    let (status, _, _) = send(&mut sender, "GET", "/.well-known/openid-configuration", &[], None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, problem) =
        send(&mut sender, "GET", "/.well-known/openid-configuration", &[("host", "other.firma.de")], None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "two hosts are none: {problem}");

    let login = json!({ "address": "alice@firma.de", "password": PASSWORD, "cookie": true });
    let json = ("content-type", "application/json");
    let (status, headers, body) = send(&mut sender, "POST", "/v1/sessions", &[json], Some(login)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let session = headers[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_owned();
    let cookies = [("cookie", "theme=dark"), ("cookie", session.as_str()), ("cookie", "x=1")];
    let (status, _, body) = send(&mut sender, "GET", "/v1/sessions/current", &cookies, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // A change: the header and the Origin against forgery, as over HTTP/1.1.
    let origin = format!("https://{HOST}");
    let mut change = vec![json, ("origin", origin.as_str()), ("kernoid-csrf", "1")];
    change.extend(cookies);
    let rename = json!({ "display_name": "Alice A." });
    let (status, _, body) = send(&mut sender, "PATCH", "/v1/account", &change, Some(rename)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    server.abort();
}

#[tokio::test]
async fn a_renewed_certificate_is_served_without_a_restart() {
    let directory = tempfile::tempdir().unwrap();
    let http = http(directory.path());
    let tls = http.tls.clone().unwrap();
    let first = write_certificate(&tls);
    let address = http.listen;
    let app = Router::new().route("/hello", axum::routing::get(|| async { "hello" }));
    let server = tokio::spawn(async move { kernoid_server::serve(&http, app, std::future::pending()).await });
    let mut open = connected(address, &first).await;

    let second = write_certificate(&tls);
    assert!(connect(address, &second).await.is_err(), "not looked at yet");
    // The minute until the files are looked at again.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    connected(address, &second).await;
    assert!(connect(address, &first).await.is_err());
    let (status, ..) = send(&mut open, "GET", "/hello", &[], None).await;
    assert_eq!(status, StatusCode::OK, "open connections stay");
    server.abort();
}

/// kernoid does not offer WebSockets over HTTP/2 (RFC 8441), so a browser opens one over HTTP/1.1, beside its HTTP/2
/// connection and at the same port.
#[tokio::test]
async fn websockets_go_over_http1() {
    let directory = tempfile::tempdir().unwrap();
    let http = http(directory.path());
    let certificate = write_certificate(http.tls.as_ref().unwrap());
    let address = http.listen;
    let upgrade = |socket: WebSocketUpgrade| async { socket.on_upgrade(|_| async {}) };
    let app = Router::new().route("/ws", axum::routing::get(upgrade));
    let server = tokio::spawn(async move { kernoid_server::serve(&http, app, std::future::pending()).await });
    drop(connected(address, &certificate).await);

    let stream = tls(address, &certificate, &["h2", "http/1.1"]).await.unwrap();
    let handshake = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream));
    let (mut sender, mut connection) = handshake.await.unwrap();
    {
        // The server's settings have come with its first answer.
        let asked = send(&mut sender, "GET", "/ws", &[], None);
        let (status, ..) = tokio::select! {
            answer = asked => answer,
            _ = &mut connection => panic!("the connection ended"),
        };
        assert!(status.is_client_error(), "{status}");
    }
    assert!(!connection.is_extended_connect_protocol_enabled());

    let stream = tls(address, &certificate, &["http/1.1"]).await.unwrap();
    let (_, response) = tokio_tungstenite::client_async(format!("wss://{HOST}/ws"), stream).await.unwrap();
    assert_eq!(response.status(), 101);
    server.abort();
}
