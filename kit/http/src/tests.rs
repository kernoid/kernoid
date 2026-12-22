// SPDX-License-Identifier: MIT
//! The client against servers that behave, and ones that do not: plain sockets, so that a test says every byte.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};

use crate::{Body, Client, ClientBuilder, Kind, Method, proxy::Proxies};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LIMIT: usize = 1 << 20;

/// A client without the environment's proxies; its trust store is empty, so tests need none of the system's.
fn client(change: impl FnOnce(ClientBuilder) -> ClientBuilder) -> Client {
    let builder = Client::builder().timeout(Duration::from_secs(20)).tls(trusting(None));
    change(builder).build_with(Proxies::default()).unwrap()
}

fn plain() -> Client {
    client(|builder| builder)
}

/// Runs `serve` for each connection, with its number.
async fn server<F>(serve: impl Fn(usize, TcpStream) -> F + Send + 'static) -> SocketAddr
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for number in 0..usize::MAX {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(serve(number, stream));
        }
    });
    address
}

/// The head of the next request, or `None` once the client has closed the connection.
async fn head(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.ok()?);
    }
    Some(String::from_utf8(head).unwrap())
}

/// The next request with its body, which must say its length.
async fn request(stream: &mut (impl AsyncRead + Unpin)) -> Option<(String, String)> {
    let head = head(stream).await?;
    let length = value(&head, "content-length").map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    Some((head, String::from_utf8(body).unwrap()))
}

fn value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| line.split_once(": ").filter(|(field, _)| *field == name)).map(|(_, value)| value)
}

async fn say(stream: &mut (impl AsyncWrite + Unpin), text: &str) {
    let _ = stream.write_all(text.as_bytes()).await;
    let _ = stream.flush().await;
}

fn answer(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len())
}

/// Answers each connection's first request with `text`, then closes it.
async fn says(text: impl Into<String>) -> SocketAddr {
    let text = text.into();
    server(move |_, mut stream| {
        let text = text.clone();
        async move {
            if request(&mut stream).await.is_some() {
                say(&mut stream, &text).await;
            }
        }
    })
    .await
}

/// Answers every request with the number of its connection.
async fn numbering() -> SocketAddr {
    server(|number, mut stream| async move {
        while request(&mut stream).await.is_some() {
            say(&mut stream, &answer(&number.to_string())).await;
        }
    })
    .await
}

async fn text(client: &Client, url: &str) -> crate::Result<String> {
    client.get(url).send().await?.text(LIMIT).await
}

async fn eventually(what: impl Fn() -> bool) {
    timeout(Duration::from_secs(5), async {
        while !what() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("in time");
}

// ---- Requests as they are written ----

#[tokio::test]
async fn what_is_sent() {
    let address = server(|_, mut stream| async move {
        while let Some((head, body)) = request(&mut stream).await {
            say(&mut stream, &answer(&format!("{head}{body}"))).await;
        }
    })
    .await;
    let client = client(|builder| builder.user_agent("test/1"));
    let sent = text(&client, &format!("http://{address}/a%2Fb/../c d?x=1&y=ä#part")).await.unwrap();
    assert_eq!(
        sent,
        format!("GET /c%20d?x=1&y=%C3%A4 HTTP/1.1\r\nhost: {address}\r\naccept: */*\r\nuser-agent: test/1\r\n\r\n")
    );

    let url = format!("http://us%20er:pass@{address}");
    let form = client.post(&url).form(&[("a", "b c"), ("d", "é&")]).header("Accept", "x/y").send().await.unwrap();
    let sent = form.text(LIMIT).await.unwrap();
    assert!(
        sent.starts_with(&format!("POST / HTTP/1.1\r\nhost: {address}\r\nauthorization: Basic dXMgZXI6cGFzcw==\r\n"))
    );
    assert!(sent.contains("\r\ncontent-type: application/x-www-form-urlencoded\r\n"), "{sent}");
    assert!(sent.contains("\r\naccept: x/y\r\n") && !sent.contains("*/*"), "{sent}");
    assert!(sent.ends_with("\r\n\r\na=b+c&d=%C3%A9%26"), "{sent}");

    // A length even of nothing where a body is expected, and none where it is not.
    let sent = client.post(&url).send().await.unwrap().text(LIMIT).await.unwrap();
    assert_eq!(value(&sent, "content-length"), Some("0"));
    let sent = client.request(Method::DELETE, &url).send().await.unwrap().text(LIMIT).await.unwrap();
    assert_eq!(value(&sent, "content-length"), None);
}

#[tokio::test]
async fn what_cannot_be_sent() {
    let client = plain();
    let url = "http://127.0.0.1:9/";
    for (name, value) in [
        ("x", "a\r\nevil: 1"),
        ("x", "a\nevil: 1"),
        ("x", "a\0"),
        ("x y", "a"),
        ("x:", "a"),
        ("", "a"),
        ("Host", "evil"),
        ("Content-Length", "5"),
        ("Transfer-Encoding", "chunked"),
        ("Connection", "upgrade"),
    ] {
        let error = client.get(url).header(name, value).send().await.unwrap_err();
        assert_eq!(error.kind(), Kind::Request, "{name}: {value:?}");
        assert!(!error.to_string().contains("evil"), "{error}");
    }
    for wrong in ["", "/path", "file:///etc/passwd", "ftp://a.example/", "https://"] {
        assert_eq!(client.get(wrong).send().await.unwrap_err().kind(), Kind::Request, "{wrong}");
    }
    assert!(Method::new("GET /evil HTTP/1.1\r\n").is_none() && Method::new("CONNECT").is_none());
    assert!(Client::builder().user_agent("a\r\nb").build_with(Proxies::default()).is_err());
}

#[tokio::test]
async fn errors_name_the_origin_only() {
    let address = says("nonsense\r\n\r\n").await;
    let error = text(&plain(), &format!("http://{address}/secret?token=secret")).await.unwrap_err();
    assert_eq!(error.to_string(), format!("http://{address}: the answer is not HTTP/1.1"));
    assert_eq!(error.kind(), Kind::Protocol);
}

// ---- Answers ----

#[tokio::test]
async fn answers_that_lie_about_their_end() {
    let client = plain();
    for (broken, kind) in [
        ("", Kind::Io),
        ("HTTP/1.1 200 OK\r\ncontent-le", Kind::Protocol),
        ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhell", Kind::Protocol),
        ("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n", Kind::Protocol),
        ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n", Kind::Protocol),
        ("HTTP/1.1 200 OK\r\ncontent-length: 5\r\ncontent-length: 6\r\n\r\nhello!", Kind::Protocol),
        ("HTTP/1.1 200 OK\r\nx: a\r\n b\r\ncontent-length: 0\r\n\r\n", Kind::Protocol),
        ("HTTP/1.1 200 OK\ncontent-length: 0\n\n", Kind::Protocol),
    ] {
        let address = says(broken).await;
        let error = text(&client, &format!("http://{address}/")).await.unwrap_err();
        assert_eq!(error.kind(), kind, "{broken:?}: {error}");
    }
    let endless = says(format!("HTTP/1.1 200 OK\r\n{}", "x: y\r\n".repeat(20_000))).await;
    assert_eq!(text(&client, &format!("http://{endless}/")).await.unwrap_err().kind(), Kind::Protocol);
    let hints = says("HTTP/1.1 103 Early Hints\r\n\r\n".repeat(100)).await;
    assert_eq!(text(&client, &format!("http://{hints}/")).await.unwrap_err().kind(), Kind::Protocol);
}

#[tokio::test]
async fn a_failed_answer_stays_failed() {
    let address = says("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhell").await;
    let mut response = plain().get(format!("http://{address}/")).send().await.unwrap();
    assert_eq!(response.content_length(), Some(5));
    assert_eq!(response.chunk().await.unwrap().unwrap(), "hell");
    assert!(response.chunk().await.is_err());
    assert!(response.chunk().await.is_err(), "not the end of a short body");
}

#[tokio::test]
async fn limits_of_what_is_read() {
    let client = plain();
    for text in [answer("hello"), "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".into()]
    {
        let url = format!("http://{}/", says(text).await);
        let get = async || client.get(&url).send().await.unwrap();
        assert_eq!(get().await.bytes(4).await.unwrap_err().kind(), Kind::TooLarge);
        assert_eq!(get().await.bytes(5).await.unwrap(), "hello");
        assert_eq!(get().await.error_for_status().unwrap().status(), 200);
    }
    let binary = server(|_, mut stream| async move {
        request(&mut stream).await;
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 1\r\n\r\n\xff").await;
    })
    .await;
    let url = format!("http://{binary}/");
    assert_eq!(text(&client, &url).await.unwrap_err().kind(), Kind::Decode);
    let error = client.get(&url).send().await.unwrap().error_for_status().unwrap_err();
    assert_eq!(
        (error.kind(), error.to_string()),
        (Kind::Status, format!("http://{binary}: the server answered 404 Not Found"))
    );
}

#[cfg(feature = "json")]
#[tokio::test]
async fn json_both_ways() {
    let address = server(|_, mut stream| async move {
        let (head, body) = request(&mut stream).await.unwrap();
        assert_eq!(value(&head, "content-type"), Some("application/json"));
        say(&mut stream, &answer(&body)).await;
    })
    .await;
    let sent = serde_json::json!({ "a": [1, "ä"] });
    let url = format!("http://{address}/");
    let back: serde_json::Value = plain().post(&url).json(&sent).send().await.unwrap().json(LIMIT).await.unwrap();
    assert_eq!(back, sent);
}

// ---- The pool ----

#[tokio::test]
async fn connections_are_used_again() {
    let url = format!("http://{}/", numbering().await);
    let client = plain();
    for _ in 0..5 {
        assert_eq!(text(&client, &url).await.unwrap(), "0");
    }
    // An answer dropped unread, whose few bytes are there: the connection stays too.
    drop(client.get(&url).send().await.unwrap());
    assert_eq!(text(&client.clone(), &url).await.unwrap(), "0");
    // Two at once need two.
    let (a, b) = tokio::join!(client.get(&url).send(), client.get(&url).send());
    let (a, b) = (a.unwrap().text(LIMIT).await.unwrap(), b.unwrap().text(LIMIT).await.unwrap());
    assert!(a != b, "{a} {b}");
    assert_eq!(client.idle(), 2);
}

#[tokio::test]
async fn an_unread_answer_closes_its_connection() {
    let closed = Arc::new(AtomicUsize::new(0));
    let count = closed.clone();
    let address = server(move |_, mut stream| {
        let count = count.clone();
        async move {
            request(&mut stream).await;
            say(&mut stream, "HTTP/1.1 200 OK\r\ncontent-length: 1000000\r\n\r\nbeginning").await;
            assert!(head(&mut stream).await.is_none());
            count.fetch_add(1, Ordering::SeqCst);
        }
    })
    .await;
    let client = plain();
    drop(client.get(format!("http://{address}/")).send().await.unwrap());
    eventually(|| closed.load(Ordering::SeqCst) == 1).await;
    assert_eq!(client.idle(), 0);
}

#[tokio::test]
async fn an_answer_nobody_asked_for_is_never_read() {
    // Response splitting: a second answer in the same breath, and one a little later.
    let evil = answer("evil");
    let address = server(move |number, mut stream| {
        let evil = evil.clone();
        async move {
            request(&mut stream).await;
            let good = answer(&format!("good {number}"));
            if number == 0 {
                say(&mut stream, &format!("{good}{evil}")).await;
            } else {
                say(&mut stream, &good).await;
                sleep(Duration::from_millis(50)).await;
                say(&mut stream, &evil).await;
            }
            sleep(Duration::from_secs(5)).await;
        }
    })
    .await;
    let client = plain();
    let url = format!("http://{address}/");
    for number in 0..3 {
        assert_eq!(text(&client, &url).await.unwrap(), format!("good {number}"));
        eventually(|| client.idle() == 0).await;
    }
}

#[tokio::test]
async fn a_connection_the_server_closes_leaves_the_pool() {
    let address = says(answer("once")).await;
    let client = plain();
    for _ in 0..3 {
        assert_eq!(text(&client, &format!("http://{address}/")).await.unwrap(), "once");
        eventually(|| client.idle() == 0).await;
    }
    let polite = says("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok").await;
    assert_eq!(text(&client, &format!("http://{polite}/")).await.unwrap(), "ok");
    assert_eq!(client.idle(), 0);
}

/// Connections that die just as the second request comes: with nothing said, or in the middle of the answer.
async fn dying(last_words: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let address = server(move |number, mut stream| {
        let seen = seen.clone();
        async move {
            for turn in 0.. {
                let Some((head, _)) = request(&mut stream).await else { return };
                seen.lock().unwrap().push(format!("{number} {}", head.split(' ').next().unwrap()));
                if number == 0 && turn == 1 {
                    return say(&mut stream, last_words).await;
                }
                say(&mut stream, &answer("ok")).await;
            }
        }
    })
    .await;
    (format!("http://{address}/"), requests)
}

#[tokio::test]
async fn only_harmless_requests_are_sent_again() {
    let (url, requests) = dying("").await;
    let client = plain();
    assert_eq!(text(&client, &url).await.unwrap(), "ok");
    assert_eq!(text(&client, &url).await.unwrap(), "ok");
    assert_eq!(*requests.lock().unwrap(), ["0 GET", "0 GET", "1 GET"]);

    let (url, requests) = dying("").await;
    assert_eq!(text(&client, &url).await.unwrap(), "ok");
    assert_eq!(client.post(&url).body("pay").send().await.unwrap_err().kind(), Kind::Io);
    assert_eq!(*requests.lock().unwrap(), ["0 GET", "0 POST"]);

    // A body that can be read only once.
    let (url, requests) = dying("").await;
    assert_eq!(text(&client, &url).await.unwrap(), "ok");
    assert!(client.put(&url).body(Body::reader(&b"once"[..], Some(4))).send().await.is_err());
    assert_eq!(*requests.lock().unwrap(), ["0 GET", "0 PUT"]);

    // The server had begun to answer.
    let (url, requests) = dying("HTTP/1.1 200").await;
    assert_eq!(text(&client, &url).await.unwrap(), "ok");
    assert_eq!(text(&client, &url).await.unwrap_err().kind(), Kind::Protocol);
    assert_eq!(*requests.lock().unwrap(), ["0 GET", "0 GET"]);

    // A new connection that dies is no stale one.
    let silent = says("").await;
    assert_eq!(text(&client, &format!("http://{silent}/")).await.unwrap_err().kind(), Kind::Io);
}

#[tokio::test]
async fn the_pool_has_an_end() {
    let address = server(|_, mut stream| async move {
        while request(&mut stream).await.is_some() {
            sleep(Duration::from_millis(200)).await;
            say(&mut stream, &answer("ok")).await;
        }
    })
    .await;
    let client = plain();
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let (client, url) = (client.clone(), format!("http://{address}/"));
        all.spawn(async move { text(&client, &url).await.unwrap() });
    }
    assert_eq!(all.join_all().await.len(), 40);
    assert_eq!(client.idle(), 16);
}

#[tokio::test]
async fn a_request_given_up_takes_its_connection_along() {
    let address = server(|number, mut stream| async move {
        while request(&mut stream).await.is_some() {
            if number == 0 {
                sleep(Duration::from_millis(200)).await;
            }
            say(&mut stream, &answer(&number.to_string())).await;
        }
    })
    .await;
    let client = plain();
    let url = format!("http://{address}/");
    assert!(timeout(Duration::from_millis(50), text(&client, &url)).await.is_err());
    // The late answer to the first request is not the answer to the second.
    sleep(Duration::from_millis(250)).await;
    assert_eq!(text(&client, &url).await.unwrap(), "1");
}

#[test]
fn a_client_outlives_a_runtime() {
    let runtime = || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let servers = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let url = format!("http://{}/", servers.block_on(numbering()));
    let client = plain();
    for number in 0..3 {
        assert_eq!(runtime().block_on(text(&client, &url)).unwrap(), number.to_string());
    }
}

#[test]
fn a_connection_closed_while_the_runtime_stood_still_is_not_used() {
    let servers = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let url = format!("http://{}/", servers.block_on(says(answer("ok"))));
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let client = plain();
    for _ in 0..3 {
        // A POST, which is not sent twice.
        let sent = async { client.post(&url).body("x").send().await?.text(LIMIT).await };
        assert_eq!(runtime.block_on(sent).unwrap(), "ok");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- Large bodies ----

/// Bytes that say where they are, counted as they are read.
struct Counting {
    at: u64,
    end: u64,
    read: Arc<AtomicU64>,
}

fn byte(at: u64) -> u8 {
    (at % 251) as u8
}

impl AsyncRead for Counting {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let count = (self.end - self.at).min(buf.remaining() as u64);
        let bytes: Vec<u8> = (self.at..self.at + count).map(byte).collect();
        buf.put_slice(&bytes);
        self.at += count;
        self.read.store(self.at, Ordering::SeqCst);
        std::task::Poll::Ready(Ok(()))
    }
}

const LARGE: u64 = 48 << 20;

#[tokio::test(flavor = "multi_thread")]
async fn uploads_are_read_as_the_server_takes_them() {
    let read = Arc::new(AtomicU64::new(0));
    let seen = read.clone();
    let address = server(move |_, mut stream| {
        let seen = seen.clone();
        async move {
            let head = head(&mut stream).await.unwrap();
            // The server is busy: the client waits, with no more read than the sockets' buffers take.
            sleep(Duration::from_millis(500)).await;
            let ahead = seen.load(Ordering::SeqCst);
            assert!(ahead < LARGE / 2, "{ahead} bytes read ahead");
            let (mut at, mut piece) = (0, vec![0; 1 << 16]);
            if value(&head, "transfer-encoding") == Some("chunked") {
                assert_eq!(value(&head, "content-length"), None);
                loop {
                    let mut line = Vec::new();
                    while !line.ends_with(b"\r\n") {
                        line.push(stream.read_u8().await.unwrap());
                    }
                    let size = std::str::from_utf8(&line).unwrap().trim_end();
                    let size = usize::from_str_radix(size, 16).unwrap();
                    piece.resize(size + 2, 0);
                    stream.read_exact(&mut piece).await.unwrap();
                    assert!(piece[..size].iter().zip(at..).all(|(&have, at)| have == byte(at)));
                    at += size as u64;
                    if size == 0 {
                        break;
                    }
                }
            } else {
                assert_eq!(value(&head, "content-length"), Some(LARGE.to_string().as_str()));
                while at < LARGE {
                    let count = stream.read(&mut piece).await.unwrap();
                    assert!(count > 0 && piece[..count].iter().zip(at..).all(|(&have, at)| have == byte(at)));
                    at += count as u64;
                }
            }
            say(&mut stream, &answer(&at.to_string())).await;
        }
    })
    .await;
    // The second reader has more than it says: what is beyond the length stays with it.
    for (length, end) in [(Some(LARGE), LARGE), (Some(LARGE), LARGE + 5), (None, LARGE)] {
        read.store(0, Ordering::SeqCst);
        let body = Body::reader(Counting { at: 0, end, read: read.clone() }, length);
        let response = plain().post(format!("http://{address}/")).body(body).send().await.unwrap();
        assert_eq!(response.text(LIMIT).await.unwrap(), LARGE.to_string());
    }
}

#[tokio::test]
async fn a_body_shorter_than_it_says_is_an_error() {
    let address = says(answer("never")).await;
    let sending = plain().post(format!("http://{address}/")).body(Body::reader(&b"four"[..], Some(5))).send();
    let error = sending.await.unwrap_err();
    assert_eq!(error.kind(), Kind::Request);
    assert!(error.to_string().contains("ended before its length"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn downloads_are_sent_as_the_client_takes_them() {
    let written = Arc::new(AtomicU64::new(0));
    let count = written.clone();
    let address = server(move |_, mut stream| {
        let count = count.clone();
        async move {
            let head = head(&mut stream).await.unwrap();
            let from: u64 = value(&head, "range").unwrap().strip_prefix("bytes=").unwrap().trim_end_matches('-').parse().unwrap();
            let length = LARGE - from;
            say(
                &mut stream,
                &format!("HTTP/1.1 206 Partial Content\r\ncontent-length: {length}\r\ncontent-range: bytes {from}-{}/{LARGE}\r\n\r\n", LARGE - 1),
            )
            .await;
            let mut at = from;
            while at < LARGE {
                let piece: Vec<u8> = (at..(at + 60_000).min(LARGE)).map(byte).collect();
                stream.write_all(&piece).await.unwrap();
                at += piece.len() as u64;
                count.store(at - from, Ordering::SeqCst);
            }
        }
    })
    .await;
    let from = 12_345_u64;
    let request = plain().get(format!("http://{address}/")).header("range", format!("bytes={from}-"));
    let mut response = request.send().await.unwrap();
    assert_eq!((response.status().as_u16(), response.content_length()), (206, Some(LARGE - from)));
    sleep(Duration::from_millis(300)).await;
    let ahead = written.load(Ordering::SeqCst);
    assert!(ahead < LARGE / 2, "{ahead} bytes sent ahead");
    let mut at = from;
    while let Some(piece) = response.chunk().await.unwrap() {
        assert!(piece.iter().zip(at..).all(|(&have, at)| have == byte(at)));
        at += piece.len() as u64;
    }
    assert_eq!(at, LARGE);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_may_refuse_before_it_has_everything() {
    for closes in [false, true] {
        let address = server(move |_, mut stream| async move {
            head(&mut stream).await.unwrap();
            say(&mut stream, "HTTP/1.1 413 Content Too Large\r\ncontent-length: 9\r\n\r\ntoo large").await;
            if closes {
                // Takes a little more, then closes for writing only: the answer still arrives.
                let _ = stream.shutdown().await;
            }
            sleep(Duration::from_secs(5)).await;
        })
        .await;
        let client = plain();
        let read = Arc::new(AtomicU64::new(0));
        let body = Body::reader(Counting { at: 0, end: LARGE, read: read.clone() }, Some(LARGE));
        let started = Instant::now();
        let response = client.post(format!("http://{address}/")).body(body).send().await.unwrap();
        assert_eq!(response.status(), 413);
        assert_eq!(response.text(LIMIT).await.unwrap(), "too large");
        assert!(started.elapsed() < Duration::from_secs(2) && read.load(Ordering::SeqCst) < LARGE);
        // What the server still expects of the body must not be the next request.
        assert_eq!(client.idle(), 0);
    }
}

// ---- Time ----

#[tokio::test]
async fn an_event_stream_stays_open() {
    let (next, turns) = tokio::sync::mpsc::channel::<()>(1);
    let turns = Arc::new(tokio::sync::Mutex::new(turns));
    let address = server(move |_, mut stream| {
        let turns = turns.clone();
        async move {
            request(&mut stream).await;
            say(
                &mut stream,
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
            )
            .await;
            let mut turns = turns.lock().await;
            while turns.recv().await.is_some() {
                say(&mut stream, "9\r\ndata: x\n\n\r\n").await;
            }
            say(&mut stream, "0\r\n\r\n").await;
        }
    })
    .await;
    // Each read may take 300 ms; all together take longer.
    let client = Client::builder().read_timeout(Duration::from_millis(300)).tls(trusting(None));
    let client = client.build_with(Proxies::default()).unwrap();
    let mut events = client.get(format!("http://{address}/")).send().await.unwrap();
    for _ in 0..6 {
        sleep(Duration::from_millis(80)).await;
        next.send(()).await.unwrap();
        assert_eq!(events.chunk().await.unwrap().unwrap(), "data: x\n\n");
    }
    // Waiting for an event may be given up and taken up again.
    assert!(timeout(Duration::from_millis(30), events.chunk()).await.is_err());
    next.send(()).await.unwrap();
    assert_eq!(events.chunk().await.unwrap().unwrap(), "data: x\n\n");
    drop(next);
    assert!(events.chunk().await.unwrap().is_none());
    assert_eq!(client.idle(), 1);
}

#[tokio::test]
async fn time_limits() {
    let silent = server(|_, mut stream| async move {
        let _ = head(&mut stream).await;
        sleep(Duration::from_secs(10)).await;
    })
    .await;
    let halting = server(|_, mut stream| async move {
        request(&mut stream).await;
        say(&mut stream, "HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n").await;
        for _ in 0..100 {
            say(&mut stream, "x").await;
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let short = Duration::from_millis(200);
    let started = Instant::now();
    let (silent, halting) = (format!("http://{silent}/"), format!("http://{halting}/"));
    let timed_out = |result: crate::Result<String>| assert!(result.unwrap_err().is_timeout());
    timed_out(text(&client(|builder| builder.timeout(short)), &silent).await);
    timed_out(text(&client(|builder| builder.read_timeout(short)), &silent).await);
    // The whole exchange, though a byte comes every 50 ms; which is quick enough for the other limit.
    timed_out(text(&client(|builder| builder.timeout(short)), &halting).await);
    let patient = client(|builder| builder.read_timeout(short).timeout(Duration::from_millis(500)));
    let mut response = patient.get(&halting).send().await.unwrap();
    for _ in 0..5 {
        response.chunk().await.unwrap().unwrap();
    }
    // TLS that is never answered is a connection that is never made.
    let error = text(&client(|builder| builder.connect_timeout(short)), &silent.replace("http", "https")).await;
    let error = error.unwrap_err();
    assert!(error.is_timeout() && error.to_string().contains("no connection"), "{error}");
    // An upload that moves takes as long as it takes; one that stands still does not.
    let body = Body::reader(Counting { at: 0, end: LARGE, read: Arc::default() }, Some(LARGE));
    let stuck = client(|builder| builder.read_timeout(short)).post(&silent).body(body).send().await;
    assert!(stuck.unwrap_err().is_timeout());
    assert!(started.elapsed() < Duration::from_secs(5));
}

// ---- Redirects ----

/// Redirects `/<status>/<to>` to `<to>`, or answers with what was asked.
async fn redirecting() -> SocketAddr {
    server(|_, mut stream| async move {
        while let Some((head, body)) = request(&mut stream).await {
            let target = head.split(' ').nth(1).unwrap();
            let text = match target.trim_start_matches('/').split_once("/to:") {
                Some((status, to)) => {
                    format!("HTTP/1.1 {status} Moved\r\nlocation: {to}\r\ncontent-length: 0\r\n\r\n")
                }
                None => answer(&format!("{head}{body}")),
            };
            say(&mut stream, &text).await;
        }
    })
    .await
}

#[tokio::test]
async fn redirects() {
    let (here, there) = (redirecting().await, redirecting().await);
    let follows = client(|builder| builder.redirects(3).user_agent("test"));
    let url = |to: &str| format!("http://{here}/{to}");

    // Not without being told to.
    let left = plain().get(url("302/to:/x")).send().await.unwrap();
    assert_eq!((left.status().as_u16(), left.headers().get("Location")), (302, Some("/x")));

    // On the same origin everything goes along – and the connection is used again.
    let send = |request: crate::RequestBuilder| async move {
        let request = request.header("authorization", "Bearer secret").header("dpop", "secret").header("accept", "a/b");
        request.send().await.unwrap().text(LIMIT).await.unwrap()
    };
    let sent = send(follows.get(url("301/to:/x?y"))).await;
    assert!(sent.starts_with("GET /x?y HTTP/1.1") && sent.contains("authorization: Bearer secret"), "{sent}");
    assert_eq!(follows.idle(), 1);
    let sent = send(follows.post(url("307/to:/x")).body("body")).await;
    assert!(sent.starts_with("POST /x ") && sent.ends_with("body") && sent.contains("dpop"), "{sent}");
    for status in ["301", "302", "303"] {
        let sent = send(follows.post(url(&format!("{status}/to:/x"))).form(&[("a", "b")])).await;
        assert!(sent.starts_with("GET /x ") && !sent.contains("content-") && !sent.contains("a=b"), "{sent}");
    }
    let sent = send(follows.put(url("302/to:/x")).body("body")).await;
    assert!(sent.starts_with("PUT /x ") && sent.ends_with("body"), "{sent}");

    // Elsewhere – another port is – nothing that could be a credential does.
    let sent = send(follows.get(url(&format!("302/to:http://{there}/x")))).await;
    assert!(!sent.contains("secret"), "{sent}");
    assert!(sent.contains("accept: a/b") && sent.contains("user-agent: test") && sent.contains(&there.to_string()));
    let error = follows.post(url(&format!("307/to:http://{there}/x"))).body("secret").send().await.unwrap_err();
    assert_eq!(error.kind(), Kind::Redirect);

    // A body read once cannot be sent again: the redirect is the answer.
    let once = follows.put(url("307/to:/x")).body(Body::reader(&b"once"[..], Some(4))).send().await.unwrap();
    assert_eq!(once.status(), 307);

    // Not for ever, and not to anywhere.
    assert!(text(&follows, &url("302/to:/302/to:/302/to:/x")).await.is_ok());
    let endless = text(&follows, &url("302/to:/302/to:/302/to:/302/to:/x")).await.unwrap_err();
    assert_eq!(endless.kind(), Kind::Redirect);
    for wrong in ["file:///etc/passwd", "http://", "javascript:x"] {
        let error = text(&follows, &url(&format!("302/to:{wrong}"))).await.unwrap_err();
        assert_eq!(error.kind(), Kind::Redirect, "{wrong}");
    }
}

// ---- Addresses ----

#[tokio::test]
async fn the_next_address_is_tried() {
    // `localhost` is ::1 and 127.0.0.1; the server listens on the second.
    let port = numbering().await.port();
    assert_eq!(text(&plain(), &format!("http://localhost:{port}/")).await.unwrap(), "0");
    let nowhere = text(&plain(), "http://127.0.0.1:1/").await.unwrap_err();
    assert_eq!(nowhere.kind(), Kind::Connect);
    let unknown = text(&plain(), "http://no-such-name.invalid/").await.unwrap_err();
    assert_eq!(unknown.kind(), Kind::Connect);
}

#[tokio::test]
async fn public_addresses_only() {
    let reached = Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    let address = server(move |_, _| {
        count.fetch_add(1, Ordering::SeqCst);
        async {}
    })
    .await;
    let public = |builder: ClientBuilder| builder.public_only(true).redirects(3);
    // A name that points inside – as a resolver would say, now or only the second time it is asked.
    let inside = client(|builder| public(builder).resolve("inside.example", LOCAL));
    let port = address.port();
    for url in [
        format!("https://inside.example:{port}/"),
        format!("https://127.0.0.1:{port}/"),
        format!("https://[::ffff:127.0.0.1]:{port}/"),
        format!("https://localhost:{port}/"),
        format!("https://0x7f.1:{port}/"),
        format!("http://inside.example:{port}/"),
        "https://169.254.169.254/latest/meta-data".to_owned(),
    ] {
        let error = text(&inside, &url).await.unwrap_err();
        assert_eq!(error.kind(), Kind::Refused, "{url}: {error}");
    }
    assert_eq!(reached.load(Ordering::SeqCst), 0);
    let https = client(|builder| builder.https_only(true));
    assert_eq!(text(&https, &format!("http://{address}/")).await.unwrap_err().kind(), Kind::Refused);
    // The proxy of the environment would reach what the client may not.
    let proxied = public(Client::builder().tls(trusting(None)))
        .build_with(Proxies::for_tests(&format!("http://{address}")))
        .unwrap();
    assert_eq!(text(&proxied, "https://127.0.0.1/").await.unwrap_err().kind(), Kind::Refused);
    assert_eq!(text(&proxied, "https://no-such-name.invalid/").await.unwrap_err().kind(), Kind::Connect);
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

// ---- TLS ----

struct Certified {
    certificate: CertificateDer<'static>,
    server: tokio_rustls::TlsAcceptor,
}

fn certified(name: &str) -> Certified {
    let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let der = Params::new([name]).self_signed(&key).unwrap().der().to_vec();
    let certificate = CertificateDer::from(der);
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], PrivatePkcs8KeyDer::from(key.pkcs8_der().to_vec()).into());
    let mut config = config.unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Certified { certificate, server: Arc::new(config).into() }
}

fn trusting(certificate: Option<&CertificateDer<'static>>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(certificate) = certificate {
        roots.add(certificate.clone()).unwrap();
    }
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// Answers over TLS with what the handshake agreed on; `/cut` with a body that ends where the connection does, which
/// is closed as an attacker would: without TLS saying so.
async fn secure(certified: &Certified) -> SocketAddr {
    let acceptor = certified.server.clone();
    server(move |number, stream| {
        let acceptor = acceptor.clone();
        async move {
            let Ok(mut stream) = acceptor.accept(stream).await else { return };
            let session = stream.get_ref().1;
            let group = session.negotiated_key_exchange_group().unwrap().name();
            let protocol = String::from_utf8_lossy(session.alpn_protocol().unwrap()).into_owned();
            while let Some((head, _)) = request(&mut stream).await {
                let text = match head.split(' ').nth(1).unwrap() {
                    "/cut" => "HTTP/1.1 200 OK\r\n\r\ntransfer 100".to_owned(),
                    "/inside" => {
                        "HTTP/1.1 302 Found\r\nlocation: https://10.0.0.1/\r\ncontent-length: 0\r\n\r\n".to_owned()
                    }
                    "/plain" => {
                        "HTTP/1.1 302 Found\r\nlocation: http://a.example/\r\ncontent-length: 0\r\n\r\n".to_owned()
                    }
                    _ => answer(&format!("{number} {group:?} {protocol}")),
                };
                say(&mut stream, &text).await;
                if head.contains("/cut") {
                    return;
                }
            }
        }
    })
    .await
}

#[tokio::test]
async fn tls() {
    let certified = certified("a.example");
    let port = secure(&certified).await.port();
    let url = format!("https://a.example:{port}/");
    let at = |certificate, name: &str| {
        client(|builder| builder.tls(trusting(certificate)).resolve(name, LOCAL).redirects(2))
    };
    let good = at(Some(&certified.certificate), "a.example");
    // Twice on one connection, HTTP/1.1, the post-quantum key exchange.
    for _ in 0..2 {
        assert_eq!(text(&good, &url).await.unwrap(), "0 X25519MLKEM768 http/1.1");
    }
    // A certificate nobody vouches for, and one for another name.
    let error = text(&at(None, "a.example"), &url).await.unwrap_err();
    assert_eq!(error.kind(), Kind::Tls, "{error}");
    let other = format!("https://b.example:{port}/");
    let error = text(&at(Some(&certified.certificate), "b.example"), &other).await.unwrap_err();
    assert_eq!(error.kind(), Kind::Tls, "{error}");
    // No TLS there at all.
    let plain = server(|_, mut stream| async move { say(&mut stream, &answer("hello")).await }).await;
    let error = text(&at(None, "a.example"), &format!("https://a.example:{}/", plain.port())).await.unwrap_err();
    assert_eq!(error.kind(), Kind::Tls, "{error}");
    // A body cut off is not a whole one.
    let error = text(&good, &format!("{url}cut")).await.unwrap_err();
    assert_eq!(error.kind(), Kind::Io, "{error}");
    // Never down to plain HTTP.
    let error = text(&good, &format!("{url}plain")).await.unwrap_err();
    assert_eq!(error.kind(), Kind::Redirect, "{error}");
}

// ---- Proxies ----

#[tokio::test]
async fn proxies() {
    let certified = certified("a.example");
    let behind = secure(&certified).await;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let proxy = server(move |_, mut stream| {
        let seen = seen.clone();
        async move {
            let head = head(&mut stream).await.unwrap();
            let line = head.lines().next().unwrap().to_owned();
            let authorization = value(&head, "proxy-authorization").unwrap_or("-");
            seen.lock().unwrap().push(format!("{line} {authorization}"));
            if line.contains("refused.example") {
                return say(&mut stream, "HTTP/1.1 407 Proxy Authentication Required\r\ncontent-length: 0\r\n\r\n")
                    .await;
            }
            if line.contains("eager.example") {
                return say(&mut stream, "HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\n\r\n").await;
            }
            if !line.starts_with("CONNECT") {
                return say(&mut stream, &answer("by proxy")).await;
            }
            say(&mut stream, "HTTP/1.1 200 Connection established\r\n\r\n").await;
            let mut target = TcpStream::connect(behind).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
        }
    })
    .await;
    // The name is the proxy's to resolve: nothing here knows a.example.
    let client = Client::builder()
        .tls(trusting(Some(&certified.certificate)))
        .timeout(Duration::from_secs(10))
        .build_with(Proxies::for_tests(&format!("http://user:pass@{proxy}")))
        .unwrap();
    for _ in 0..2 {
        assert_eq!(text(&client, "https://a.example/x").await.unwrap(), "0 X25519MLKEM768 http/1.1");
    }
    assert_eq!(text(&client, "http://b.example:81/x?y").await.unwrap(), "by proxy");
    let error = text(&client, "https://refused.example/").await.unwrap_err();
    assert_eq!(error.kind(), Kind::Connect);
    assert!(error.to_string().contains("it answered 407") && !error.to_string().contains("pass"), "{error}");
    assert_eq!(text(&client, "https://eager.example/").await.unwrap_err().kind(), Kind::Protocol);
    assert_eq!(
        requests.lock().unwrap()[..2],
        [
            "CONNECT a.example:443 HTTP/1.1 Basic dXNlcjpwYXNz",
            "GET http://b.example:81/x?y HTTP/1.1 Basic dXNlcjpwYXNz"
        ]
    );
    // This machine is reached directly.
    let local = numbering().await;
    assert_eq!(text(&client, &format!("http://{local}/")).await.unwrap(), "0");
}

/// A proxy trusted to keep requests out of the network: it sees names, never what the client can refuse by itself.
#[tokio::test]
async fn a_trusted_proxy_and_public_addresses_only() {
    let certified = certified("a.example");
    let behind = secure(&certified).await;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    // At a loopback address, as a company's proxy is at a private one.
    let proxy = server(move |_, mut stream| {
        let seen = seen.clone();
        async move {
            let Some(head) = head(&mut stream).await else { return };
            let line = head.lines().next().unwrap().to_owned();
            seen.lock().unwrap().push(line.clone());
            if line.contains("inside.example") {
                return say(&mut stream, "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n").await;
            }
            say(&mut stream, "HTTP/1.1 200 Connection established\r\n\r\n").await;
            let mut target = TcpStream::connect(behind).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
        }
    })
    .await;
    let trusting_it = |proxies: Proxies| {
        Client::builder()
            .tls(trusting(Some(&certified.certificate)))
            .timeout(Duration::from_secs(10))
            .redirects(3)
            .public_only(true)
            .trust_proxy(true)
            .resolve("direct.example", LOCAL)
            .build_with(proxies)
            .unwrap()
    };
    let http = format!("http://{proxy}");
    let client = trusting_it(Proxies::for_tests(&http));
    assert_eq!(text(&client, "https://a.example/").await.unwrap(), "0 X25519MLKEM768 http/1.1");
    assert_eq!(requests.lock().unwrap().drain(..).collect::<Vec<_>>(), ["CONNECT a.example:443 HTTP/1.1"]);

    // What the URL itself says is refused here, and never reaches the proxy.
    for url in [
        "http://a.example/",
        "https://localhost/",
        "https://keycloak.localhost./",
        "https://127.0.0.1/",
        "https://0x7f.1/",
        "https://10.0.0.1/",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/",
        "https://[::ffff:10.0.0.1]/",
        "https://[fd00::1]/",
    ] {
        let error = text(&client, url).await.unwrap_err();
        assert_eq!(error.kind(), Kind::Refused, "{url}: {error}");
    }
    // Nor does a redirect get past that.
    let error = text(&client, "https://a.example/inside").await.unwrap_err();
    assert_eq!(error.kind(), Kind::Refused, "{error}");
    let error = text(&client, "https://a.example/plain").await.unwrap_err();
    assert_eq!(error.kind(), Kind::Redirect, "{error}");
    assert!(requests.lock().unwrap().drain(..).all(|line| line == "CONNECT a.example:443 HTTP/1.1"));

    // A name that points inside is the proxy's to refuse.
    let error = text(&client, "https://inside.example/").await.unwrap_err();
    assert_eq!(error.kind(), Kind::Connect, "{error}");
    assert!(error.to_string().contains("it answered 403"), "{error}");
    assert_eq!(requests.lock().unwrap().drain(..).count(), 1);

    // Past the proxy – NO_PROXY, or none named – every address is checked.
    for proxies in [Proxies::for_tests_but(&http, ".example"), Proxies::default()] {
        let error = text(&trusting_it(proxies), "https://direct.example/").await.unwrap_err();
        assert_eq!(error.kind(), Kind::Refused, "{error}");
    }
    // One it cannot speak to is an error, not a direct connection.
    let socks = trusting_it(Proxies::for_tests("socks5://127.0.0.1:1"));
    assert_eq!(text(&socks, "https://direct.example/").await.unwrap_err().kind(), Kind::Connect);
    assert!(requests.lock().unwrap().is_empty());
}

/// Real servers, with the system's trust store – the kinds kernoid talks to: a CA, an identity provider, S3.
/// `cargo test -p kernoid-http -- --ignored`
#[tokio::test]
#[ignore = "needs the internet"]
async fn real_servers() {
    let client = Client::builder().public_only(true).redirects(3).timeout(Duration::from_secs(20)).build().unwrap();
    for (url, status) in [
        ("https://acme-v02.api.letsencrypt.org/directory", 200),
        ("https://accounts.google.com/.well-known/openid-configuration", 200),
        ("https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration", 200),
        ("https://s3.eu-central-1.amazonaws.com/kernoid-no-such-bucket/x", 404),
        ("https://updates.push.services.mozilla.com/", 406),
    ] {
        let response = client.get(url).send().await.unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(response.status(), status, "{url}");
        response.text(LIMIT).await.unwrap();
    }
    for refused in ["https://self-signed.badssl.com/", "https://wrong.host.badssl.com/", "https://expired.badssl.com/"]
    {
        assert_eq!(text(&client, refused).await.unwrap_err().kind(), Kind::Tls, "{refused}");
    }
}
