// SPDX-License-Identifier: AGPL-3.0-or-later
//! The program `kernoid-relay` as one runs it, with devices of kernoid-spaces: founding with a key, without, and where
//! nobody may; two devices; limits; a backup and what is made of it; a restart in the middle; kept where only its user
//! looks. `scripts/relay-check.sh` runs the suites of the spaces against it.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
};

use kernoid_core::SpaceId;
use kernoid_crypt::{
    Domain,
    pki::issue::{Algorithm, KeyPair, Params},
    stream::StreamId,
};
use kernoid_spaces::{SyncError, store::Store, streams::Streams, transport::Transport};
use serde_json::json;

const D: Domain = Domain { label: "example/crypt", scheme: "example" };

/// A directory for a relay, removed with the test.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("relay-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    fn command(&self, settings: &[(&str, &str)], arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kernoid-relay"));
        command
            .args(arguments)
            .arg("--data")
            .arg(self.data())
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG")
            .env_remove("KERNOID_RELAY_CONFIG");
        command.env("KERNOID_RELAY__DOMAINS", r#"["example"]"#).env("KERNOID_RELAY__HTTP__LISTEN", "127.0.0.1:0");
        for (key, value) in settings {
            command.env(format!("KERNOID_RELAY__{key}"), value);
        }
        command
    }

    fn run(&self, arguments: &[&str]) -> Output {
        self.command(&[], arguments).output().unwrap()
    }

    /// What a command says that went well.
    fn said(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments);
        assert!(output.status.success(), "{arguments:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap().trim_end().to_owned()
    }

    fn serve(&self, settings: &[(&str, &str)]) -> Served {
        let mut child = self.command(settings, &["serve"]).stdout(Stdio::piped()).spawn().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut log = String::new();
        let address = loop {
            let mut line = String::new();
            assert!(out.read_line(&mut line).unwrap() > 0, "the relay did not start:\n{log}");
            log.push_str(&line);
            if let Some((_, rest)) = line.split_once("address=") {
                break rest.split_whitespace().next().unwrap().to_owned();
            }
        };
        let rest = std::thread::spawn(move || {
            let mut rest = String::new();
            let _ = out.read_to_string(&mut rest);
            rest
        });
        Served { child, address, log, rest: Some(rest) }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Served {
    child: Child,
    address: String,
    log: String,
    rest: Option<std::thread::JoinHandle<String>>,
}

impl Served {
    fn url(&self) -> String {
        format!("http://{}/relay/example", self.address)
    }

    /// Asks the program to stop, as a service manager does; everything it logged.
    fn stop(mut self) -> String {
        assert!(Command::new("kill").arg(self.child.id().to_string()).status().unwrap().success());
        assert!(self.child.wait().unwrap().success(), "stops when asked to");
        let rest = self.rest.take().unwrap().join().unwrap();
        format!("{}{rest}", self.log)
    }

    /// The status and body of a request.
    fn ask(&self, request: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.address).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer);
        let status = answer.split(' ').nth(1).and_then(|status| status.parse().ok()).unwrap_or_default();
        (status, answer.split_once("\r\n\r\n").map(|(_, body)| body.to_owned()).unwrap_or_default())
    }

    fn get(&self, path: &str) -> (u16, String) {
        self.ask(&format!("GET {path} HTTP/1.1\r\nhost: relay\r\nconnection: close\r\n\r\n"))
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn device(name: &str) -> Streams {
    Streams::open(D, name.parse().unwrap(), Store::in_memory().unwrap())
}

fn write(device: &mut Streams, space: &SpaceId, stream: &StreamId, title: &str) {
    device.write(space, stream, &json!({"kind": "note", "title": title})).unwrap();
}

fn titles(device: &Streams, space: &SpaceId, stream: &StreamId) -> Vec<String> {
    let log = device.log(space, stream).unwrap().shown;
    log.ordered().iter().filter_map(|(_, e)| e.members.get("title")?.as_str().map(str::to_owned)).collect()
}

/// A second device of the person of `first`, taken in.
fn second(first: &mut Streams, space: &SpaceId) -> Streams {
    let mut second = device("second");
    second.join(&first.invite(space, false).unwrap(), Some("Second"), None).unwrap();
    assert!(second.sync(space).unwrap().waiting);
    assert_eq!(first.sync(space).unwrap().added.len(), 1);
    second.sync(space).unwrap();
    second
}

#[test]
fn founding_takes_a_key() {
    let folder = Folder::new();
    let relay = folder.serve(&[]);
    let refusal = device("first").found(&relay.url(), None, None, None).unwrap_err().to_string();
    assert!(refusal.contains("401") && refusal.contains("founding keys"), "{refusal}");

    // Made while the relay runs.
    let key = folder.said(&["keys", "add", "Ada's team"]);
    let mut first = device("first");
    let (space, _) = first.found(&relay.url(), Some(&key), None, None).unwrap();
    let list = folder.said(&["spaces", "list"]);
    assert!(list.contains(space.as_str()) && list.contains("example\tAda's team\t"), "{list}");

    let keys = folder.said(&["keys", "list"]);
    assert!(!keys.contains(key.rsplit_once('.').unwrap().1), "a key is shown once");
    let id = keys.split('\t').next().unwrap();
    folder.said(&["keys", "revoke", id]);
    assert!(folder.said(&["keys", "list"]).contains("revoked"));
    assert!(!folder.run(&["keys", "revoke", id]).status.success());
    assert!(device("other").found(&relay.url(), Some(&key), None, None).is_err(), "revoked");
    // What the key founded goes on, and takes others in.
    let stream = first.space_stream(&space).unwrap();
    write(&mut first, &space, &stream, "Still here");
    let other = second(&mut first, &space);
    assert_eq!(titles(&other, &space, &stream), ["Still here"]);

    let log = relay.stop();
    assert!(!log.contains(&key), "keys are not logged");
}

#[test]
fn anyone_or_nobody_founds_where_it_is_said() {
    let folder = Folder::new();
    let relay = folder.serve(&[("FOUNDING", "anyone")]);
    let mut first = device("first");
    let (space, _) = first.found(&relay.url(), None, None, None).unwrap();
    assert!(relay.stop().contains("WARN"), "an open relay says so");

    let relay = folder.serve(&[("FOUNDING", "nobody"), ("HTTP__LISTEN", "127.0.0.1:0")]);
    let key = folder.said(&["keys", "add", "Ada"]);
    for key in [None, Some(key.as_str())] {
        let refusal = device("other").found(&relay.url(), key, None, None).unwrap_err().to_string();
        assert!(refusal.contains("no new spaces"), "{refusal}");
    }
    let (status, _) = relay.get(&format!("/relay/example/v2/spaces/{space}/roster"));
    assert_eq!(status, 401, "the space is there, for its devices");
    folder.said(&["spaces", "remove", space.as_str()]);
    assert_eq!(folder.said(&["spaces", "list"]), "");
    assert!(!folder.run(&["spaces", "remove", space.as_str()]).status.success());
}

#[test]
fn a_restart_in_the_middle_loses_nothing() {
    let folder = Folder::new();
    let key = folder.said(&["keys", "add", "Ada"]);
    let relay = folder.serve(&[]);
    let address = relay.address.clone();
    let mut first = device("first");
    let (space, _) = first.found(&relay.url(), Some(&key), None, None).unwrap();
    let stream = first.space_stream(&space).unwrap();
    write(&mut first, &space, &stream, "Before");
    let mut other = second(&mut first, &space);
    let parts = first.put_original(&space, &stream, &vec![7; 3 * 1024 * 1024]).unwrap();
    relay.stop();
    // Written while the relay is away; sent when it is back.
    write(&mut first, &space, &stream, "Meanwhile");
    let relay = folder.serve(&[("HTTP__LISTEN", &address)]);
    first.sync(&space).unwrap();
    write(&mut other, &space, &stream, "After");
    first.sync(&space).unwrap();
    other.sync(&space).unwrap();
    for device in [&first, &other] {
        let mut titles = titles(device, &space, &stream);
        titles.sort();
        assert_eq!(titles, ["After", "Before", "Meanwhile"]);
    }
    assert_eq!(other.original(&space, &stream, &parts).unwrap().len(), 3 * 1024 * 1024);
    relay.stop();
}

/// Large originals in a folder: files only the relay's user reads, gone with their space; what was stored before stays.
#[test]
fn large_originals_go_where_the_configuration_says() {
    let folder = Folder::new();
    let relay = folder.serve(&[("FOUNDING", "anyone")]);
    let address = relay.address.clone();
    let mut first = device("first");
    let (space, _) = first.found(&relay.url(), None, None, None).unwrap();
    let stream = first.space_stream(&space).unwrap();
    let before = first.put_original(&space, &stream, &vec![7; 1024 * 1024]).unwrap();
    relay.stop();

    let originals = folder.0.join("originals");
    let place = [("BLOB__KIND", "folder"), ("BLOB__PATH", originals.to_str().unwrap()), ("HTTP__LISTEN", &address)];
    let relay = folder.serve(&place);
    let after = first.put_original(&space, &stream, &vec![8; 1024 * 1024]).unwrap();
    let other = second(&mut first, &space);
    for (parts, byte) in [(&before, 7), (&after, 8)] {
        assert_eq!(other.original(&space, &stream, parts).unwrap(), vec![byte; 1024 * 1024]);
    }
    let files = || {
        let mut found = Vec::new();
        let mut directories = vec![originals.clone()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() { directories.push(path) } else { found.push(path) }
            }
        }
        found
    };
    assert_eq!(files().len(), after.len());
    relay.stop();
    let removed = folder.command(&place, &["spaces", "remove", space.as_str()]).output().unwrap();
    assert!(removed.status.success());
    // The relay clears up when it starts, and every few minutes.
    let relay = folder.serve(&place);
    for _ in 0..100 {
        if files().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(files().is_empty());
    relay.stop();
}

#[test]
fn a_backup_is_a_relay() {
    let folder = Folder::new();
    let key = folder.said(&["keys", "add", "Ada"]);
    let relay = folder.serve(&[]);
    let address = relay.address.clone();
    let mut first = device("first");
    let (space, _) = first.found(&relay.url(), Some(&key), None, None).unwrap();
    let stream = first.space_stream(&space).unwrap();
    write(&mut first, &space, &stream, "Kept");
    let parts = first.put_original(&space, &stream, &vec![7; 1024 * 1024]).unwrap();
    let copy = folder.0.join("copy.db");
    let copy = copy.to_str().unwrap();
    folder.said(&["backup", copy]);
    assert!(!folder.run(&["backup", copy]).status.success(), "nothing is overwritten");
    relay.stop();

    // The machine is lost; the copy takes the file's place on another.
    std::fs::remove_dir_all(folder.data()).unwrap();
    std::fs::create_dir(folder.data()).unwrap();
    std::fs::copy(copy, folder.data().join("relay.db")).unwrap();
    let relay = folder.serve(&[("HTTP__LISTEN", &address)]);
    let other = second(&mut first, &space);
    assert_eq!(titles(&other, &space, &stream), ["Kept"]);
    assert_eq!(other.original(&space, &stream, &parts).unwrap().len(), 1024 * 1024);
    device("third").found(&relay.url(), Some(&key), None, None).expect("the keys are in it, too");
}

#[test]
fn devices_are_told_that_their_space_was_removed() {
    let folder = Folder::new();
    let relay = folder.serve(&[("FOUNDING", "anyone")]);
    let mut first = device("first");
    let (space, _) = first.found(&relay.url(), None, None, None).unwrap();
    let stream = first.space_stream(&space).unwrap();
    write(&mut first, &space, &stream, "Kept");
    let mut other = second(&mut first, &space);
    let mut third = device("third");
    third.join(&first.invite(&space, false).unwrap(), None, None).unwrap();
    assert_eq!((third.spaces().unwrap(), third.waiting().unwrap()), (vec![], vec![space.clone()]));
    folder.said(&["spaces", "remove", space.as_str()]);

    for _ in 0..2 {
        for device in [&mut first, &mut other, &mut third] {
            let error = device.sync(&space).unwrap_err();
            assert!(matches!(error, SyncError::SpaceRemoved), "{error}");
        }
    }
    let error = first.write(&space, &stream, &json!({ "kind": "note", "title": "Late" })).unwrap_err();
    assert!(matches!(error, SyncError::SpaceRemoved), "{error}");
    assert_eq!(first.queued(&space).unwrap(), 1);
    assert_eq!(titles(&first, &space, &stream), ["Kept", "Late"], "a device keeps what it has");
    third.forget(&space).unwrap();
    assert!(third.waiting().unwrap().is_empty());
    relay.stop();
}

#[test]
fn a_relay_older_than_its_devices_is_told_of() {
    let folder = Folder::new();
    let relay = folder.serve(&[("FOUNDING", "anyone")]);
    let address = relay.address.clone();
    let mut first = device("first");
    let (space, _) = first.found(&relay.url(), None, None, None).unwrap();
    let stream = first.space_stream(&space).unwrap();
    write(&mut first, &space, &stream, "Kept");
    let mut other = second(&mut first, &space);
    let copies = ["earlier.db", "later.db"].map(|name| folder.0.join(name));
    folder.said(&["backup", copies[1].to_str().unwrap()]);
    write(&mut first, &space, &stream, "Lost");
    other.sync(&space).unwrap();
    first.sync(&space).unwrap();
    relay.stop();
    let restore = |copy: &Path| {
        std::fs::remove_dir_all(folder.data()).unwrap();
        std::fs::create_dir(folder.data()).unwrap();
        std::fs::copy(copy, folder.data().join("relay.db")).unwrap();
        folder.serve(&[("FOUNDING", "anyone"), ("HTTP__LISTEN", &address)])
    };

    let relay = restore(&copies[1]);
    let behind =
        |result: Result<_, _>| matches!(result, Err(SyncError::RelayBehind(streams)) if streams == [stream.clone()]);
    assert!(behind(other.sync(&space)), "what it read is gone");
    assert!(behind(first.sync(&space)), "and what the other wrote itself");
    // Written at the position of what was lost: still told, and those who can read it do.
    write(&mut other, &space, &stream, "New");
    assert!(behind(other.sync(&space)));
    assert!(behind(first.sync(&space)));
    assert_eq!(titles(&other, &space, &stream).len(), 3, "a device keeps what it has");
    // Whoever had read nothing of what was lost notices nothing.
    folder.said(&["backup", copies[0].to_str().unwrap()]);
    let mut third = device("third");
    third.join(&first.invite(&space, false).unwrap(), Some("Third"), None).unwrap();
    assert!(behind(first.sync(&space)), "it takes the third in nevertheless");
    third.sync(&space).unwrap();
    assert!(titles(&third, &space, &stream).contains(&"New".to_owned()));
    let gone = third.device_id(&space).unwrap();
    first.remove_device(&space, &gone).expect("a stream that lost something is no obstacle");
    relay.stop();

    // A roster that ends before what a device knows of it.
    let relay = restore(&copies[0]);
    let roster = |result| matches!(result, Err(SyncError::RelayBehind(streams)) if streams.is_empty());
    assert!(roster(first.sync(&space).map(drop)));
    assert!(roster(first.remove_device(&space, &gone)), "no second line of the roster");
    write(&mut first, &space, &stream, "Waits");
    assert_eq!(first.queued(&space).unwrap(), 1, "the relay knows nothing of its key; it is not given up");
    relay.stop();
}

/// HTTPS that trusts one certificate alone.
struct Trusting(kernoid_http::Client, tokio::runtime::Runtime);

impl Transport for Trusting {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut request = self.0.request(kernoid_http::Method::new(method).unwrap(), url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if let Some(body) = body {
            request = request.body(body);
        }
        self.1.block_on(async {
            let answer = request.send().await.map_err(|error| error.to_string())?;
            let status = answer.status().as_u16();
            Ok((status, answer.bytes(1 << 26).await.map_err(|error| error.to_string())?.into()))
        })
    }
}

#[test]
fn https_with_a_certificate_of_its_own() {
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::CertificateDer};

    let folder = Folder::new();
    let (certificate, key) = (folder.0.join("relay.pem"), folder.0.join("relay.key"));
    let pair = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let pem = Params::new(["localhost"]).self_signed(&pair).unwrap().pem();
    std::fs::write(&certificate, &pem).unwrap();
    std::fs::write(&key, pair.pkcs8_pem()).unwrap();
    let relay = folder.serve(&[
        ("FOUNDING", "anyone"),
        ("HTTP__TLS__CERTIFICATE", certificate.to_str().unwrap()),
        ("HTTP__TLS__KEY", key.to_str().unwrap()),
    ]);
    let url = format!("https://localhost:{}/relay/example", relay.address.rsplit_once(':').unwrap().1);

    let trusting = |pem: &str| {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()).unwrap();
        let tls = ClientConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = kernoid_http::Client::builder().tls(tls).https_only(true).build().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let store = Store::in_memory().unwrap();
        Streams::with_transport(D, "first".parse().unwrap(), store, std::sync::Arc::new(Trusting(client, runtime)))
    };
    let mut first = trusting(&pem);
    let (space, _) = first.found(&url, None, None, None).unwrap();
    let stream = first.space_stream(&space).unwrap();
    write(&mut first, &space, &stream, "Over TLS");
    let parts = first.put_original(&space, &stream, &vec![7; 1024 * 1024]).unwrap();
    assert_eq!(first.original(&space, &stream, &parts).unwrap().len(), 1024 * 1024);
    assert_eq!(first.sync(&space).unwrap().queued, 0);

    let another = Params::new(["localhost"]).self_signed(&KeyPair::generate(Algorithm::EcdsaP256).unwrap()).unwrap();
    let refusal = trusting(&another.pem()).found(&url, None, None, None).unwrap_err();
    assert!(matches!(refusal, SyncError::Unreachable(_)), "{refusal}");
    assert_eq!(relay.get("/healthz").0, 0, "no plain HTTP there");
    relay.stop();
}

#[test]
fn a_mistyped_directory_is_told() {
    let folder = Folder::new();
    let copy = folder.0.join("copy.db");
    let id = uuid::Uuid::nil().to_string();
    let missing: [&[&str]; 5] = [
        &["spaces", "list"],
        &["spaces", "remove", "x"],
        &["keys", "list"],
        &["keys", "revoke", &id],
        &["backup", copy.to_str().unwrap()],
    ];
    for arguments in missing {
        let output = folder.run(arguments);
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(!output.status.success() && error.contains(folder.data().to_str().unwrap()), "{arguments:?}: {error}");
    }
    assert!(!folder.data().exists() && !copy.exists(), "nothing was made");

    let made = folder.run(&["keys", "add", "Ada"]);
    assert!(String::from_utf8(made.stderr).unwrap().contains("a new one was made"));
    assert_eq!(String::from_utf8(made.stdout).unwrap().lines().count(), 1, "the key alone");
    assert!(folder.run(&["keys", "add", "Grace"]).stderr.is_empty());
    assert!(!folder.serve(&[]).stop().contains("a new one was made"));
    std::fs::remove_dir_all(folder.data()).unwrap();
    assert!(folder.serve(&[]).stop().contains("a new one was made"));
}

#[test]
fn an_address_has_so_many_connections() {
    let folder = Folder::new();
    let relay = folder.serve(&[("LIMITS__CONNECTIONS_PER_ADDRESS", "2")]);
    let held = [(); 2].map(|()| TcpStream::connect(&relay.address).unwrap());
    std::thread::sleep(std::time::Duration::from_millis(200));
    let mut refused = TcpStream::connect(&relay.address).unwrap();
    // Closed without an answer: an end, or a reset.
    assert_eq!(refused.read(&mut [0; 16]).unwrap_or(0), 0);
    drop(held);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(relay.get("/healthz").0, 200);
    assert!(relay.stop().contains("a connection was closed at once"));
}

#[test]
fn limits_are_told() {
    let folder = Folder::new();
    let limits = [("FOUNDING", "anyone"), ("LIMITS__SPACES", "2"), ("LIMITS__SPACE_BYTES", "200000")];
    let relay = folder.serve(&limits);
    let mut first = device("first");
    let (space, _) = first.found(&relay.url(), None, None, None).unwrap();
    let stream = first.space_stream(&space).unwrap();
    first.put_original(&space, &stream, &[1; 100_000]).unwrap();
    let refusal = first.put_original(&space, &stream, &[2; 100_000]).unwrap_err().to_string();
    assert!(refusal.contains("413") && refusal.contains("the space holds as much as it may"), "{refusal}");
    // Somebody can still be taken in: the roster has a little more room.
    second(&mut first, &space);
    device("other").found(&relay.url(), None, None, None).unwrap();
    let refusal = device("third").found(&relay.url(), None, None, None).unwrap_err().to_string();
    assert!(refusal.contains("413") && refusal.contains("as many spaces as it may"), "{refusal}");
    relay.stop();

    let relay = folder.serve(&[("LIMITS__BYTES", "1")]);
    let key = folder.said(&["keys", "add", "Ada"]);
    let refusal = device("fourth").found(&relay.url(), Some(&key), None, None).unwrap_err().to_string();
    assert!(refusal.contains("413") && refusal.contains("the storage this relay has"), "{refusal}");
    relay.stop();

    let relay = folder.serve(&[("LIMITS__REQUESTS_PER_SECOND", "1"), ("LIMITS__BURST", "3")]);
    let path = format!("/relay/example/v2/spaces/{space}/roster");
    let answers: Vec<u16> = (0..5).map(|_| relay.get(&path).0).collect();
    assert_eq!(answers[..3], [401; 3]);
    assert!(answers.contains(&429), "{answers:?}");
    assert_eq!(relay.get("/healthz"), (200, "ok".into()), "health is asked for freely");
    assert_eq!(relay.get("/readyz").0, 200);
    let large = format!("POST {path} HTTP/1.1\r\nhost: relay\r\nconnection: close\r\ncontent-length: 6000000\r\n\r\n");
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert_eq!(relay.ask(&large).0, 413, "refused before it is sent");
}

#[cfg(unix)]
#[test]
fn only_the_relay_s_user_reads_its_files() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new();
    folder.said(&["keys", "add", "Ada"]);
    folder.said(&["backup", folder.0.join("copy.db").to_str().unwrap()]);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&folder.data()), 0o700);
    assert_eq!(mode(&folder.data().join("relay.db")), 0o600);
    assert_eq!(mode(&folder.0.join("copy.db")), 0o600);
}

#[test]
fn other_programs_and_wrong_settings_are_refused() {
    let folder = Folder::new();
    let relay = folder.serve(&[("FOUNDING", "anyone")]);
    let other = Domain { label: "other/crypt", scheme: "other" };
    let mut device = Streams::open(other, "first".parse().unwrap(), Store::in_memory().unwrap());
    assert!(device.found(&format!("http://{}/relay/other", relay.address), None, None, None).is_err());
    for (key, value) in [("FOUNDING", "everyone"), ("DOMAINS", "[]"), ("SPACES", "3")] {
        let output = folder.command(&[(key, value)], &["check-config"]).output().unwrap();
        assert!(!output.status.success(), "{key}={value}");
    }
}
