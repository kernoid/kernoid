// SPDX-License-Identifier: AGPL-3.0-or-later
//! IMAP and POP3 against PostgreSQL, with object storage in memory and TLS over in-memory connections; set
//! `DATABASE_URL` as for the other crates' tests.

use std::{net::IpAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use kernoid_accounts::{Address, DomainName, Identity};
use kernoid_imap::{Protocol, Server, Settings};
use kernoid_mail::{Limits, Mail, NewEmail, Role};
use kernoid_store::events::EventStore;
use kernoid_store::feed::Feed;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use uuid::Uuid;

const WHO: &str = "operator";
const HOSTNAME: &str = "mail.firma.example";
const PASSWORD: &str = "a long password of alice";

struct Setup {
    identity: Identity,
    mail: Mail,
    events: Feed,
    tenant: Uuid,
    alice: Uuid,
    app_password: String,
    server_tls: Arc<rustls::ServerConfig>,
    client_tls: Arc<rustls::ClientConfig>,
}

async fn setup(pool: PgPool) -> Setup {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let instance =
        identity.add_instance("Instance", &DomainName::parse("login.firma.example").unwrap(), WHO).await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
    let domain = DomainName::parse("firma.example").unwrap();
    identity.add_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
    identity.trust_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
    let alice =
        identity.add_account(tenant, &Address::parse("alice@firma.example").unwrap(), "Alice", WHO).await.unwrap();
    identity.set_password(alice, PASSWORD, WHO).await.unwrap();
    let (_, app_password) = identity.add_app_password(alice, "Thunderbird", WHO).await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_memory(keys);
    let mail = Mail::new(pool, blobs, Limits::default());
    let (server_tls, client_tls) = tls_pair();
    Setup { identity, mail, events: Feed::default(), tenant, alice, app_password, server_tls, client_tls }
}

impl Setup {
    fn server(&self, implicit_tls: bool) -> Server {
        let settings = Settings { max_message_size: 100_000, timeout: Duration::from_secs(5) };
        Server::new(
            settings,
            self.mail.clone(),
            self.identity.clone(),
            self.events.clone(),
            self.server_tls.clone(),
            implicit_tls,
        )
    }

    async fn deliver(&self, subject: &str, body: &str) -> Uuid {
        self.deliver_to(self.alice, subject, body).await
    }

    async fn deliver_to(&self, account: Uuid, subject: &str, body: &str) -> Uuid {
        self.mail.ensure_account(account).await.unwrap();
        let inbox = self.mail.mailbox_with_role(account, Role::Inbox).await.unwrap();
        let raw = format!(
            "From: Bob <bob@remote.example>\r\nTo: alice@firma.example\r\nSubject: {subject}\r\n\
             Date: Fri, 23 Oct 2026 10:00:00 +0000\r\nMessage-ID: <{subject}@remote.example>\r\n\r\n{body}\r\n"
        );
        let new = NewEmail { mailbox_ids: vec![inbox], ..NewEmail::default() };
        self.mail.import_email(account, Bytes::from(raw), new).await.unwrap().id
    }

    /// A client over TLS from the start, logged in as Alice.
    async fn logged_in(&self, protocol: Protocol) -> Client<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
        self.logged_in_as(protocol, "alice@firma.example", &self.app_password).await
    }

    async fn logged_in_as(
        &self,
        protocol: Protocol,
        user: &str,
        password: &str,
    ) -> Client<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
        let (client_end, served) = tokio::io::duplex(1024 * 1024);
        let server = self.server(true);
        let remote: IpAddr = "192.0.2.10".parse().unwrap();
        tokio::spawn(async move { server.session(protocol, served, remote).await });
        let connector = tokio_rustls::TlsConnector::from(self.client_tls.clone());
        let tls = connector.connect(HOSTNAME.try_into().unwrap(), client_end).await.unwrap();
        let mut client = Client { stream: BufReader::new(tls) };
        client.line().await;
        let login = match protocol {
            Protocol::Imap => client.run(&format!("l LOGIN {user} \"{password}\"")).await,
            Protocol::Pop3 => {
                client.send(&format!("USER {user}\r\n")).await;
                client.line().await;
                client.command(&format!("PASS {password}")).await
            }
        };
        assert!(login.contains("OK"), "{login}");
        client
    }
}

/// A CA, a certificate for the server signed by it, and the TLS configurations of both sides.
fn tls_pair() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
    let ca_key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let ca = Params::ca("kernoid test CA").self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let leaf_der = rustls::pki_types::PrivateKeyDer::try_from(leaf_key.pkcs8_der().to_vec()).unwrap();
    let leaf = Params::new([HOSTNAME]).signed_by(&leaf_key, &ca, &ca_key).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![rustls::pki_types::CertificateDer::from(leaf.der().to_vec())], leaf_der)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(ca.der().to_vec())).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

fn b64(value: &str) -> String {
    kernoid_codec::base64::STANDARD.encode(value)
}

/// A mail client on the other end of an in-memory connection.
struct Client<S> {
    stream: BufReader<S>,
}

/// The size of the literal a line ends with (`{n}\r\n`).
fn literal(line: &[u8]) -> Option<usize> {
    let line = line.strip_suffix(b"}\r\n")?;
    let start = line.iter().rposition(|&b| b == b'{')?;
    std::str::from_utf8(&line[start + 1..]).ok()?.parse().ok()
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    /// One line, with the literals it carries.
    async fn line(&mut self) -> String {
        let mut line = Vec::new();
        loop {
            let mut chunk = Vec::new();
            // Long, as a busy machine takes seconds to check a password in a debug build.
            let read = tokio::time::timeout(Duration::from_secs(30), self.stream.read_until(b'\n', &mut chunk)).await;
            assert!(read.expect("the server answers in time").unwrap() > 0, "the server closed the connection");
            line.extend_from_slice(&chunk);
            match literal(&chunk) {
                Some(size) => {
                    let mut data = vec![0; size];
                    self.stream.read_exact(&mut data).await.unwrap();
                    line.extend_from_slice(&data);
                }
                None => return String::from_utf8_lossy(&line).into_owned(),
            }
        }
    }

    async fn send(&mut self, data: &str) {
        self.stream.get_mut().write_all(data.as_bytes()).await.unwrap();
    }

    /// Sends a tagged IMAP command; everything up to and with its tagged response.
    async fn run(&mut self, command: &str) -> String {
        let tag = command.split(' ').next().unwrap().to_owned();
        self.send(&format!("{command}\r\n")).await;
        self.until(&tag).await
    }

    async fn until(&mut self, tag: &str) -> String {
        let mut out = String::new();
        loop {
            let line = self.line().await;
            out.push_str(&line);
            if line.starts_with(&format!("{tag} ")) {
                return out;
            }
        }
    }

    /// A POP3 command and its one-line response.
    async fn command(&mut self, line: &str) -> String {
        self.send(&format!("{line}\r\n")).await;
        self.line().await
    }

    /// A POP3 multi-line response, up to its `.`.
    async fn lines(&mut self) -> String {
        let mut out = String::new();
        loop {
            let line = self.line().await;
            if line == ".\r\n" {
                return out;
            }
            out.push_str(&line);
        }
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mail_clients_log_in_over_tls_only(pool: PgPool) {
    let setup = setup(pool).await;
    let (client_end, served) = tokio::io::duplex(64 * 1024);
    let server = setup.server(false);
    tokio::spawn(async move { server.session(Protocol::Imap, served, "192.0.2.10".parse().unwrap()).await });
    let mut client = Client { stream: BufReader::new(client_end) };
    let greeting = client.line().await;
    assert!(greeting.starts_with("* OK [CAPABILITY IMAP4rev2") && greeting.contains("STARTTLS LOGINDISABLED"));
    let refused = client.run("a LOGIN alice@firma.example x").await;
    assert!(refused.starts_with("a NO [PRIVACYREQUIRED]"), "{refused}");
    assert!(client.run("b SELECT INBOX").await.starts_with("b BAD"));
    assert!(client.run("c STARTTLS").await.starts_with("c OK"));
    let connector = tokio_rustls::TlsConnector::from(setup.client_tls.clone());
    let tls = connector.connect(HOSTNAME.try_into().unwrap(), client.stream.into_inner()).await.unwrap();
    let mut client = Client { stream: BufReader::new(tls) };
    let capabilities = client.run("d CAPABILITY").await;
    assert!(capabilities.contains("AUTH=PLAIN") && !capabilities.contains("LOGINDISABLED"), "{capabilities}");
    let wrong = client.run(&format!("e AUTHENTICATE PLAIN {}", b64("\0alice@firma.example\0wrong"))).await;
    assert!(wrong.starts_with("e NO [AUTHENTICATIONFAILED]"), "{wrong}");
    // Without a second factor, the password does; AUTHENTICATE with a continuation.
    client.send("f AUTHENTICATE PLAIN\r\n").await;
    assert_eq!(client.line().await, "+ \r\n");
    client.send(&format!("{}\r\n", b64(&format!("\0alice@firma.example\0{PASSWORD}")))).await;
    let ok = client.until("f").await;
    assert!(ok.starts_with("f OK [CAPABILITY IMAP4rev2") && ok.contains("IDLE"), "{ok}");
    assert!(client.run("g LOGOUT").await.contains("* BYE"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mailboxes_messages_and_flags(pool: PgPool) {
    let setup = setup(pool).await;
    setup.deliver("first", "Hello Alice").await;
    setup.deliver("second", "Lunch?").await;
    let mut client = setup.logged_in(Protocol::Imap).await;

    let list = client.run("a LIST \"\" \"*\"").await;
    assert!(list.contains("* LIST (\\HasNoChildren) \"/\" \"INBOX\""), "{list}");
    assert!(list.contains("* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\""), "{list}");
    assert!(client.run("b LIST \"\" \"\"").await.contains("* LIST (\\Noselect) \"/\" \"\""));
    assert!(client.run("c CREATE Work/2026").await.starts_with("c OK"));
    let list = client.run("d LIST (SPECIAL-USE) \"\" \"*\"").await;
    assert!(list.contains("\"Trash\"") && !list.contains("Work"), "{list}");
    let list = client.run("e LIST \"\" \"Work/%\" RETURN (STATUS (MESSAGES UIDNEXT))").await;
    assert!(list.contains("\"Work/2026\"") && list.contains("* STATUS \"Work/2026\" (MESSAGES 0 UIDNEXT 1)"), "{list}");

    let select = client.run("f SELECT INBOX").await;
    assert!(select.contains("* 2 EXISTS") && select.contains("[UIDVALIDITY ") && select.contains("f OK [READ-WRITE]"));
    let fetch = client.run("g FETCH 1:* (UID FLAGS RFC822.SIZE ENVELOPE)").await;
    assert!(fetch.contains("* 1 FETCH (UID 1 FLAGS () RFC822.SIZE "), "{fetch}");
    assert!(
        fetch.contains("\"first\"") && fetch.contains("\"second\"") && fetch.contains("\"bob\" \"remote.example\"")
    );
    let body = client.run("h FETCH 1 BODY[TEXT]").await;
    assert!(body.contains("Hello Alice") && body.contains("FLAGS (\\Seen)"), "reading marks it seen: {body}");
    let structure = client.run("i FETCH 2 BODYSTRUCTURE").await;
    assert!(structure.contains("(\"text\" \"plain\""), "{structure}");
    let search = client.run("j SEARCH UNSEEN").await;
    assert!(search.contains("* SEARCH 2\r\n"), "{search}");
    let search = client.run("k UID SEARCH RETURN (COUNT ALL) OR SUBJECT second BODY hello SEEN").await;
    assert!(search.contains("* ESEARCH (TAG \"k\") UID COUNT 1 ALL 1"), "{search}");
    // SORT and THREAD (RFC 5256), and the quota (RFC 9208): none set, so no root.
    let capability = client.run("k1 CAPABILITY").await;
    assert!(capability.contains(" SORT") && capability.contains("THREAD=REFERENCES") && capability.contains(" QUOTA"));
    assert!(client.run("k2 SORT (REVERSE SUBJECT) UTF-8 ALL").await.contains("* SORT 2 1\r\n"));
    assert!(client.run("k3 UID SORT (ARRIVAL) UTF-8 SUBJECT second").await.contains("* SORT 2\r\n"));
    let threads = client.run("k4 THREAD REFERENCES UTF-8 ALL").await;
    assert!(threads.contains("* THREAD (1)(2)\r\n"), "{threads}");
    let root = client.run("k5 GETQUOTAROOT INBOX").await;
    assert!(root.contains("* QUOTAROOT \"INBOX\"\r\n") && root.contains("k5 OK"), "{root}");

    // COPY and MOVE answer with UIDs.
    let copy = client.run("l COPY 1 Work/2026").await;
    assert!(copy.contains("l OK [COPYUID ") && copy.contains(" 1 1]"), "{copy}");
    let moved = client.run("m UID MOVE 2 Work/2026").await;
    assert!(moved.contains("* OK [COPYUID ") && moved.contains("* 2 EXPUNGE") && moved.starts_with("* OK"), "{moved}");
    assert!(client.run("n STATUS Work/2026 (MESSAGES UNSEEN)").await.contains("(MESSAGES 2 UNSEEN 1)"));

    // A synchronizing literal waits for the continuation.
    let message = "From: alice@firma.example\r\nSubject: draft\r\n\r\nNot yet\r\n";
    client.send(&format!("o APPEND INBOX (\\Draft $Work) {{{}}}\r\n", message.len())).await;
    assert_eq!(client.line().await, "+ Ready for literal data\r\n");
    client.send(&format!("{message}\r\n")).await;
    let appended = client.until("o").await;
    assert!(appended.contains("[APPENDUID ") && appended.contains("* 2 EXISTS"), "{appended}");
    assert!(client.run("p FETCH 2 FLAGS").await.contains("FLAGS (\\Draft $work)"));

    // \Deleted, then EXPUNGE; STORE answers with the new flags.
    let store = client.run("q STORE 1 +FLAGS (\\Deleted)").await;
    assert!(store.contains("* 1 FETCH (FLAGS (\\Deleted \\Seen))"), "{store}");
    let expunge = client.run("r EXPUNGE").await;
    assert!(expunge.contains("* 1 EXPUNGE") && expunge.starts_with("* 1 EXPUNGE"), "{expunge}");
    // The copy in Work/2026 stays.
    assert!(client.run("s STATUS Work/2026 (MESSAGES)").await.contains("(MESSAGES 2)"));
    assert!(client.run("t DELETE Work").await.starts_with("t NO [HASCHILDREN]"));
    assert!(client.run("u RENAME Work/2026 Archive/Old").await.starts_with("u OK"));
    assert!(client.run("v LIST \"\" \"Archive/*\"").await.contains("\"Archive/Old\""));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn idle_condstore_and_qresync(pool: PgPool) {
    let setup = setup(pool).await;
    let first = setup.deliver("first", "One").await;
    let mut client = setup.logged_in(Protocol::Imap).await;
    assert!(client.run("a ENABLE QRESYNC").await.contains("* ENABLED QRESYNC"));
    let select = client.run("b SELECT INBOX").await;
    let validity: u32 = select.split("[UIDVALIDITY ").nth(1).unwrap().split(']').next().unwrap().parse().unwrap();
    let modseq: u64 = select.split("[HIGHESTMODSEQ ").nth(1).unwrap().split(']').next().unwrap().parse().unwrap();

    // IDLE hears of new mail as it comes.
    client.send("c IDLE\r\n").await;
    assert_eq!(client.line().await, "+ idling\r\n");
    setup.deliver("second", "Two").await;
    setup.events.announce(setup.alice);
    assert_eq!(client.line().await, "* 2 EXISTS\r\n");
    client.send("DONE\r\n").await;
    assert!(client.until("c").await.starts_with("c OK"));
    // What came between the last command and it is told at once: it was announced to nobody.
    let between = setup.deliver("between", "Three").await;
    client.send("c2 IDLE\r\n").await;
    assert_eq!(client.line().await, "+ idling\r\n");
    assert_eq!(client.line().await, "* 3 EXISTS\r\n");
    setup.mail.destroy_email(setup.alice, between).await.unwrap();
    // Nobody knows what was missed: every account counts as changed.
    setup.events.announce(kernoid_store::feed::EVERY_ACCOUNT);
    assert_eq!(client.line().await, "* VANISHED 3\r\n");
    client.send("DONE\r\n").await;
    assert!(client.until("c2").await.starts_with("c2 OK"));

    // A flag changed elsewhere arrives with its MODSEQ; the email destroyed vanishes.
    let seen = kernoid_mail::Keyword::parse("$seen").unwrap();
    let second = setup
        .mail
        .mailbox_entries(setup.alice, setup.mail.mailbox_with_role(setup.alice, Role::Inbox).await.unwrap())
        .await
        .unwrap()[1]
        .email;
    setup.mail.update_keywords(setup.alice, second, &[seen], &[]).await.unwrap();
    setup.mail.destroy_email(setup.alice, first).await.unwrap();
    let noop = client.run("d NOOP").await;
    assert!(noop.contains("* VANISHED 1\r\n"), "{noop}");
    assert!(noop.contains("FETCH (UID 2 FLAGS (\\Seen) MODSEQ ("), "{noop}");

    // A client coming back learns the same since its last state.
    let mut again = setup.logged_in(Protocol::Imap).await;
    again.run("a ENABLE QRESYNC").await;
    let select = again.run(&format!("b SELECT INBOX (QRESYNC ({validity} {modseq}))")).await;
    assert!(select.contains("* VANISHED (EARLIER) 1,3\r\n"), "{select}");
    assert!(select.contains("* 1 FETCH (UID 2 FLAGS (\\Seen) MODSEQ ("), "{select}");
    // UNCHANGEDSINCE refuses a STORE on what changed after it.
    let store = again.run(&format!("c UID STORE 2 (UNCHANGEDSINCE {modseq}) +FLAGS (\\Flagged)")).await;
    assert!(store.contains("c OK [MODIFIED 2]"), "{store}");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn pop3_reads_and_deletes_the_inbox(pool: PgPool) {
    let setup = setup(pool).await;
    let first = setup.deliver("first", "Hello\r\n.dotted line").await;
    setup.deliver("second", "Lunch?").await;

    // Plain text first: no login before STLS.
    let (client_end, served) = tokio::io::duplex(64 * 1024);
    let server = setup.server(false);
    tokio::spawn(async move { server.session(Protocol::Pop3, served, "192.0.2.10".parse().unwrap()).await });
    let mut client = Client { stream: BufReader::new(client_end) };
    assert!(client.line().await.starts_with("+OK"));
    assert!(client.command("USER alice@firma.example").await.starts_with("-ERR [AUTH]"));
    assert!(client.command("CAPA").await.starts_with("+OK"));
    assert!(client.lines().await.contains("STLS"));
    assert!(client.command("STLS").await.starts_with("+OK"));
    let connector = tokio_rustls::TlsConnector::from(setup.client_tls.clone());
    let tls = connector.connect(HOSTNAME.try_into().unwrap(), client.stream.into_inner()).await.unwrap();
    let mut client = Client { stream: BufReader::new(tls) };
    let auth =
        client.command(&format!("AUTH PLAIN {}", b64(&format!("\0alice@firma.example\0{}", setup.app_password)))).await;
    assert_eq!(auth, "+OK 2 messages\r\n");
    assert!(client.command("STAT").await.starts_with("+OK 2 "));
    assert!(client.command("UIDL").await.starts_with("+OK"));
    assert!(client.lines().await.starts_with(&format!("1 {first}\r\n")));
    assert!(client.command("RETR 1").await.starts_with("+OK"));
    let message = client.lines().await;
    assert!(message.contains("Subject: first\r\n") && message.contains("\r\n..dotted line\r\n"), "{message}");
    assert!(client.command("TOP 2 0").await.starts_with("+OK"));
    let top = client.lines().await;
    assert!(top.contains("Subject: second") && !top.contains("Lunch?"), "{top}");
    assert!(client.command("DELE 1").await.starts_with("+OK"));
    assert!(client.command("RETR 1").await.starts_with("-ERR"));
    assert!(client.command("STAT").await.starts_with("+OK 1 "));
    assert_eq!(client.command("QUIT").await, "+OK Bye; 1 messages deleted\r\n");

    let mut client = setup.logged_in(Protocol::Pop3).await;
    assert!(client.command("STAT").await.starts_with("+OK 1 "));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn shared_mailboxes_and_acl(pool: PgPool) {
    use kernoid_accounts::role::Principal;
    let setup = setup(pool).await;
    let identity = &setup.identity;
    let info = identity
        .add_shared_mailbox(setup.tenant, &Address::parse("info@firma.example").unwrap(), "Info", WHO)
        .await
        .unwrap();
    assert!(identity.set_password(info, PASSWORD, WHO).await.is_err(), "nobody logs in as a shared mailbox");
    setup.deliver_to(info, "question", "Do you ship to Austria?").await;
    let support = identity.add_group(setup.tenant, "Support", WHO).await.unwrap();
    identity.add_group_member(setup.tenant, support, setup.alice, WHO).await.unwrap();
    identity.set_mail_access(info, Principal::Group(support), None, "lrsw", false, WHO).await.unwrap();

    let mut alice = setup.logged_in(Protocol::Imap).await;
    assert!(alice.run("a NAMESPACE").await.contains("((\"Shared/\" \"/\"))"));
    let list = alice.run("b LIST \"\" \"*\"").await;
    assert!(list.contains("* LIST (\\NoSelect \\HasChildren) \"/\" \"Shared\""), "{list}");
    assert!(
        list.contains("* LIST (\\HasNoChildren) \"/\" \"Shared/info@firma.example/Sent\""),
        "no special use: {list}"
    );
    assert!(list.contains("\"Shared/info@firma.example/INBOX\""), "{list}");
    let select = alice.run("c SELECT Shared/info@firma.example/INBOX").await;
    assert!(select.contains("* 1 EXISTS") && select.contains("c OK [READ-WRITE]"), "{select}");
    // Searching the shared mailbox searches the owner's emails.
    assert!(alice.run("ca SEARCH BODY austr").await.contains("* SEARCH 1\r\n"));
    assert!(alice.run("cb SEARCH FROM bob SUBJECT question").await.contains("* SEARCH 1\r\n"));
    assert!(
        alice
            .run("d MYRIGHTS Shared/info@firma.example/INBOX")
            .await
            .contains("* MYRIGHTS \"Shared/info@firma.example/INBOX\" lrsw")
    );
    assert!(alice.run("e FETCH 1 BODY[TEXT]").await.contains("FLAGS (\\Seen)"));
    // Without `t`, \Deleted stays off; without `e`, nothing is expunged.
    let store = alice.run("f STORE 1 +FLAGS (\\Deleted \\Flagged)").await;
    assert!(store.contains("FLAGS (\\Flagged \\Seen)") && !store.contains("Deleted"), "{store}");
    assert!(alice.run("g EXPUNGE").await.starts_with("g NO [NOPERM]"));
    assert!(alice.run("h GETACL Shared/info@firma.example/INBOX").await.starts_with("h NO [NOPERM]"));
    assert!(alice.run("i CREATE Shared/info@firma.example/Sub").await.starts_with("i NO [NOPERM]"));
    // A copy into the own store is a new email there.
    let copy = alice.run("j COPY 1 INBOX").await;
    assert!(copy.contains("j OK [COPYUID "), "{copy}");
    assert!(alice.run("k STATUS INBOX (MESSAGES)").await.contains("(MESSAGES 1)"));

    // The owner shares their own inbox, read-only, with Bob.
    let bob =
        identity.add_account(setup.tenant, &Address::parse("bob@firma.example").unwrap(), "Bob", WHO).await.unwrap();
    let (_, bob_password) = identity.add_app_password(bob, "Phone", WHO).await.unwrap();
    assert!(alice.run("l SETACL INBOX bob@firma.example lr").await.starts_with("l OK"));
    assert!(alice.run("m SETACL INBOX $Support +s").await.starts_with("m OK"));
    let acl = alice.run("n GETACL INBOX").await;
    assert!(acl.contains("\"alice@firma.example\" lrswipkxtea") && acl.contains("\"bob@firma.example\" lr"), "{acl}");
    assert!(acl.contains("\"$Support\" s"), "{acl}");
    let mut bob_client = setup.logged_in_as(Protocol::Imap, "bob@firma.example", &bob_password).await;
    assert!(bob_client.run("a LIST \"\" \"Shared/*\"").await.contains("\"Shared/alice@firma.example/INBOX\""));
    let select = bob_client.run("b SELECT Shared/alice@firma.example/INBOX").await;
    assert!(select.contains("* 1 EXISTS") && select.contains("b OK [READ-ONLY]"), "{select}");
    assert!(bob_client.run("c STORE 1 +FLAGS (\\Seen)").await.starts_with("c NO [READ-ONLY]"));
    assert!(bob_client.run("d SELECT Shared/info@firma.example/INBOX").await.starts_with("d NO [NONEXISTENT]"));
    assert!(alice.run("o DELETEACL INBOX bob@firma.example").await.starts_with("o OK"));
    assert!(!bob_client.run("e LIST \"\" \"*\"").await.contains("alice@firma.example"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn literals_names_and_sections(pool: PgPool) {
    let setup = setup(pool).await;
    let mut client = setup.logged_in(Protocol::Imap).await;
    // A non-synchronizing literal (LITERAL+) and a synchronizing one in one command.
    let user = "alice@firma.example";
    client.send("a LOGOUT\r\n").await;
    assert!(client.until("a").await.contains("* BYE"));
    let (client_end, served) = tokio::io::duplex(1024 * 1024);
    let server = setup.server(true);
    tokio::spawn(async move { server.session(Protocol::Imap, served, "192.0.2.10".parse().unwrap()).await });
    let connector = tokio_rustls::TlsConnector::from(setup.client_tls.clone());
    let tls = connector.connect(HOSTNAME.try_into().unwrap(), client_end).await.unwrap();
    let mut client = Client { stream: BufReader::new(tls) };
    client.line().await;
    client.send(&format!("b LOGIN {{{}+}}\r\n{user} {{{}}}\r\n", user.len(), setup.app_password.len())).await;
    assert_eq!(client.line().await, "+ Ready for literal data\r\n");
    client.send(&format!("{}\r\n", setup.app_password)).await;
    assert!(client.until("b").await.contains("b OK [CAPABILITY "));

    // MULTIAPPEND with a binary literal and a UTF-8 message (RFC 6855).
    let first = "Subject: one\r\n\r\nFirst\r\n";
    let second = "Subject: two\r\n\r\nSecond\r\n";
    let third = "Subject: Grüße\r\n\r\nDritte\r\n";
    client
        .send(&format!(
            "c APPEND INBOX (\\Seen) {{{}+}}\r\n{first} ~{{{}+}}\r\n{second} UTF8 (~{{{}+}}\r\n{third})\r\n",
            first.len(),
            second.len(),
            third.len()
        ))
        .await;
    let appended = client.until("c").await;
    assert!(appended.contains("c OK [APPENDUID ") && appended.contains(" 1:3]"), "{appended}");
    // A literal larger than a message may be is refused, and the session goes on.
    client.send("d APPEND INBOX {100001}\r\n").await;
    assert!(client.line().await.starts_with("d NO [TOOBIG]"));
    assert!(client.run("e NOOP").await.starts_with("e OK"));

    // Names in modified UTF-7 until UTF-8 is enabled.
    assert!(client.run("f CREATE &AMQ-sterreich").await.starts_with("f OK"));
    assert!(client.run("g LIST \"\" \"&AMQ-*\"").await.contains("\"&AMQ-sterreich\""));
    assert!(client.run("h ENABLE UTF8=ACCEPT X-UNKNOWN").await.contains("* ENABLED UTF8=ACCEPT\r\n"));
    assert!(client.run("i LIST \"\" \"Ä*\"").await.contains("\"Ästerreich\""));
    assert!(client.run("j STATUS \"Ästerreich\" (MESSAGES)").await.contains("(MESSAGES 0)"));

    // Sections, BINARY and partial fetches.
    let multipart = "Subject: parts\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\
        Content-Type: text/plain\r\n\r\nHello\r\n--b\r\nContent-Type: application/octet-stream\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nAAECAw==\r\n--b--\r\n";
    client.send(&format!("k APPEND INBOX {{{}+}}\r\n{multipart}\r\n", multipart.len())).await;
    assert!(client.until("k").await.starts_with("k OK"));
    assert!(client.run("l SELECT INBOX").await.contains("* 4 EXISTS"));
    let fetch = client
        .run("m FETCH 4 (BINARY.PEEK[2] BINARY.SIZE[2] BODY.PEEK[1]<1.3> BODY.PEEK[HEADER.FIELDS (Subject)])")
        .await;
    assert!(fetch.contains("BINARY[2] ~{4}\r\n\0\x01\x02\x03 BINARY.SIZE[2] 4 BODY[1]<1> {3}\r\nell"), "{fetch:?}");
    assert!(fetch.contains("BODY[HEADER.FIELDS (Subject)] {18}\r\nSubject: parts\r\n\r\n"), "{fetch:?}");
    let structure = client.run("n FETCH 4 BODYSTRUCTURE").await;
    assert!(structure.contains("(\"application\" \"octet-stream\" NIL NIL NIL \"base64\" 8"), "{structure}");
    let threads = client.run("o THREAD ORDEREDSUBJECT UTF-8 ALL").await;
    assert!(threads.contains("* THREAD (1)(2)(3)(4)\r\n"), "{threads}");
    assert!(client.run("p UID SEARCH RETURN (MIN MAX) ALL").await.contains("UID MIN 1 MAX 4"));

    // Bearer tokens that are not valid fail like passwords.
    let mut other = Client { stream: BufReader::new(other_session(&setup).await) };
    other.line().await;
    let token = b64("user=alice@firma.example\x01auth=Bearer nonsense\x01\x01");
    assert!(other.run(&format!("a AUTHENTICATE XOAUTH2 {token}")).await.starts_with("a NO [AUTHENTICATIONFAILED]"));
    other.send("b AUTHENTICATE PLAIN\r\n").await;
    assert_eq!(other.line().await, "+ \r\n");
    other.send("*\r\n").await;
    assert!(other.until("b").await.starts_with("b BAD"));
}

async fn other_session(setup: &Setup) -> tokio_rustls::client::TlsStream<tokio::io::DuplexStream> {
    let (client_end, served) = tokio::io::duplex(1024 * 1024);
    let server = setup.server(true);
    tokio::spawn(async move { server.session(Protocol::Imap, served, "192.0.2.10".parse().unwrap()).await });
    let connector = tokio_rustls::TlsConnector::from(setup.client_tls.clone());
    connector.connect(HOSTNAME.try_into().unwrap(), client_end).await.unwrap()
}

/// Random bytes – and commands cut and changed at random – never bring a session down with a panic.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn random_input_does_not_panic(pool: PgPool) {
    let setup = setup(pool).await;
    setup.deliver("first", "Hello").await;
    let commands = [
        "SELECT INBOX",
        "FETCH 1:* (UID FLAGS BODY.PEEK[HEADER.FIELDS (Subject)]<0.5> BODYSTRUCTURE BINARY[1])",
        "UID SEARCH RETURN (SAVE MIN) OR SEEN (NOT DELETED) HEADER Subject first",
        "STORE $ +FLAGS (\\Flagged)",
        "SORT (REVERSE DATE) UTF-8 ALL",
        "LIST (SUBSCRIBED) \"\" (\"*\" %) RETURN (STATUS (MESSAGES))",
        "APPEND INBOX {5+}\r\nhello",
        "IDLE",
        "DONE",
    ];
    let mut state = 0x853c_49e6_748f_ea9bu64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..40 {
        // Logged in over TLS, so that every state is reached.
        let (client_end, served) = tokio::io::duplex(64 * 1024);
        let server = setup.server(true);
        let session =
            tokio::spawn(async move { server.session(Protocol::Imap, served, "192.0.2.10".parse().unwrap()).await });
        let connector = tokio_rustls::TlsConnector::from(setup.client_tls.clone());
        let tls = connector.connect(HOSTNAME.try_into().unwrap(), client_end).await.unwrap();
        let mut client = Client { stream: BufReader::new(tls) };
        client.line().await;
        assert!(client.run(&format!("l LOGIN alice@firma.example \"{}\"", setup.app_password)).await.contains("l OK"));
        let client_end = client.stream.into_inner();
        let mut input = Vec::new();
        for index in 0..30 {
            let mut command = format!("t{index} {}\r\n", commands[(random() as usize) % commands.len()]).into_bytes();
            for _ in 0..(random() % 4) {
                let position = (random() as usize) % command.len();
                let bytes = b"(){}[]<>\" \\*%$:.,+-~0123456789\r\n\0\xff";
                command[position] = bytes[(random() as usize) % bytes.len()];
            }
            if round % 5 == 0 {
                command = (0..(random() % 200)).map(|_| (random() % 256) as u8).collect();
            }
            input.extend_from_slice(&command);
        }
        // The session answers as long as the client reads; drain its output meanwhile.
        let reader = tokio::spawn({
            let (mut read, mut write) = tokio::io::split(client_end);
            async move {
                let mut sink = Vec::new();
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    let _ = write.write_all(&input).await;
                    let _ = write.shutdown().await;
                    let _ = read.read_to_end(&mut sink).await;
                })
                .await;
            }
        });
        reader.await.unwrap();
        // Dropping the connection ends the session; it must not have panicked.
        if let Ok(result) = tokio::time::timeout(Duration::from_secs(5), session).await {
            assert!(result.is_ok(), "the session panicked in round {round}");
        }
    }
}

/// The header of a load balancer comes before TLS.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_load_balancer_may_stand_in_front(pool: PgPool) {
    let setup = setup(pool).await;
    let proxies = || kernoid_mail::proxy::Proxies::new(vec!["127.0.0.0/8".parse().unwrap()]);
    for (protocol, greeting) in [(Protocol::Imap, "* OK"), (Protocol::Pop3, "+OK")] {
        for (header, served) in [("PROXY TCP4 192.0.2.77 198.51.100.1 56324 993\r\n", true), ("", false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = setup.server(true).with_proxies(proxies());
            tokio::spawn(async move {
                server.serve(protocol, listener, 10, tokio_util::sync::CancellationToken::new()).await;
            });
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream.write_all(header.as_bytes()).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(setup.client_tls.clone());
            let tls = connector.connect(HOSTNAME.try_into().unwrap(), stream).await;
            assert_eq!(tls.is_ok(), served, "{protocol:?}");
            if let Ok(tls) = tls {
                let line = Client { stream: BufReader::new(tls) }.line().await;
                assert!(line.starts_with(greeting), "{line}");
            }
        }
    }
}

/// Clients hear that the server stops, in `IDLE` and between commands (RFC 9051, 3.4).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_server_that_stops_says_goodbye(pool: PgPool) {
    let setup = setup(pool).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (server, stop) = (setup.server(true), tokio_util::sync::CancellationToken::new());
    let serving = tokio::spawn({
        let stop = stop.clone();
        async move { server.serve(Protocol::Imap, listener, 10, stop).await }
    });
    let mut clients = Vec::new();
    for idle in [true, false] {
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(setup.client_tls.clone());
        let tls = connector.connect(HOSTNAME.try_into().unwrap(), stream).await.unwrap();
        let mut client = Client { stream: BufReader::new(tls) };
        client.line().await;
        assert!(client.run(&format!("l LOGIN alice@firma.example \"{}\"", setup.app_password)).await.contains("l OK"));
        if idle {
            client.stream.write_all(b"i IDLE\r\n").await.unwrap();
            assert!(client.line().await.starts_with("+ "));
        }
        clients.push(client);
    }
    stop.cancel();
    for mut client in clients {
        assert!(client.line().await.starts_with("* BYE kernoid is shutting down"));
    }
    tokio::time::timeout(Duration::from_secs(1), serving).await.expect("it waits for nobody who is gone").unwrap();
}

/// A hold in the tenant of `account`, as an administrator sets it (KPR 0020, 5.3).
async fn hold(pool: &PgPool, account: Uuid, covers: &str, id: &str) {
    let set = sqlx::query!(
        "INSERT INTO privacy_holds (id, instance_id, owner, covers_type, covers_id, reason, set_by, set_at)
         SELECT gen_random_uuid(), t.instance_id, t.id, $2, $3, 'a dispute', 'test', now()
         FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1",
        account,
        covers,
        id,
    );
    assert_eq!(set.execute(pool).await.unwrap().rows_affected(), 1);
}

async fn lift(pool: &PgPool) {
    sqlx::query!("UPDATE privacy_holds SET lifted_at = now()").execute(pool).await.unwrap();
}

/// Over IMAP and POP3 what a hold keeps stays, and the client hears no more than that (KPR 0020, 5.3).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_keeps_messages(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let first = setup.deliver("first", "Hello").await;
    setup.deliver("second", "Lunch?").await;
    hold(&pool, setup.alice, "object", &first.to_string()).await;

    let mut client = setup.logged_in(Protocol::Imap).await;
    client.run("a SELECT INBOX").await;
    client.run("b STORE 1:2 +FLAGS (\\Deleted)").await;
    let answer = client.run("c EXPUNGE").await;
    assert!(answer.contains("* 2 EXPUNGE") && !answer.contains("* 1 EXPUNGE"), "{answer}");
    assert!(answer.contains("c NO [NOPERM] A hold is in force"), "{answer}");
    assert!(!answer.contains("dispute"), "{answer}");
    assert!(client.run("d UID EXPUNGE 1").await.contains("d NO"));
    // Closing never says what it removed.
    assert!(client.run("e CLOSE").await.contains("e OK"));
    assert!(client.run("f STATUS INBOX (MESSAGES)").await.contains("MESSAGES 1"));
    // Into the trash it may go, and there it stays; so does a mailbox it is in.
    client.run("g CREATE Case").await;
    client.run("h SELECT INBOX").await;
    assert!(client.run("i MOVE 1 Case").await.contains("i OK"));
    assert!(client.run("j DELETE Case").await.contains("j NO [NOPERM]"));
    client.run("k SELECT Case").await;
    assert!(client.run("l MOVE 1 INBOX").await.contains("l OK"));

    let mut client = setup.logged_in(Protocol::Pop3).await;
    assert!(client.command("DELE 1").await.starts_with("+OK"));
    let bye = client.command("QUIT").await;
    assert!(bye.starts_with("-ERR") && bye.contains("0 messages deleted") && bye.contains("hold"), "{bye}");

    lift(&pool).await;
    let mut client = setup.logged_in(Protocol::Pop3).await;
    assert!(client.command("STAT").await.starts_with("+OK 1 "));
    client.command("DELE 1").await;
    assert!(client.command("QUIT").await.starts_with("+OK"));
}

/// `\Deleted` is a mark in one mailbox: moving by COPY, STORE and EXPUNGE, as clients without MOVE do, leaves the copy
/// alone, whoever expunges next.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_copy_is_not_deleted_with_its_original(pool: PgPool) {
    let setup = setup(pool).await;
    setup.deliver("first", "One").await;
    setup.deliver("second", "Two").await;
    let mut one = setup.logged_in(Protocol::Imap).await;
    let mut two = setup.logged_in(Protocol::Imap).await;
    assert!(one.run("a CREATE Work").await.starts_with("a OK"));
    assert!(one.run("b SELECT INBOX").await.contains("* 2 EXISTS"));
    assert!(one.run("c UID COPY 1:2 Work").await.contains("[COPYUID "));
    assert!(two.run("d ENABLE CONDSTORE").await.contains("ENABLED"));
    assert!(two.run("e SELECT Work").await.contains("* 2 EXISTS"));
    let mut three = setup.logged_in(Protocol::Imap).await;
    assert!(three.run("f SELECT INBOX").await.contains("* 2 EXISTS"));

    let store = one.run("g UID STORE 1 +FLAGS (\\Deleted)").await;
    assert!(store.contains("FLAGS (\\Deleted)"), "{store}");
    // Another session on the same mailbox hears of the mark; one on the copy's mailbox has nothing to hear.
    let noop = three.run("h NOOP").await;
    assert!(noop.contains("* 1 FETCH (UID 1 FLAGS (\\Deleted))"), "{noop}");
    assert_eq!(three.run("i UID SEARCH DELETED").await, "* SEARCH 1\r\ni OK UID SEARCH completed\r\n");
    assert_eq!(two.run("j NOOP").await, "j OK NOOP completed\r\n");
    assert!(two.run("k FETCH 1 FLAGS").await.contains("FLAGS ()"));
    assert_eq!(two.run("l UID SEARCH DELETED").await, "* SEARCH\r\nl OK UID SEARCH completed\r\n");
    assert!(two.run("m STATUS INBOX (DELETED)").await.contains("(DELETED 1)"));
    assert!(two.run("n STATUS Work (DELETED)").await.contains("(DELETED 0)"));

    // Expunging where the copy is removes nothing, before and after the original went.
    assert_eq!(two.run("o EXPUNGE").await, "o OK EXPUNGE completed\r\n");
    assert!(one.run("p EXPUNGE").await.contains("* 1 EXPUNGE"));
    let expunged = two.run("q UID EXPUNGE 1:*").await;
    assert!(expunged.contains("q OK") && !expunged.contains(" EXPUNGE\r\n"), "{expunged}");
    assert!(two.run("r CLOSE").await.starts_with("r OK"));
    assert!(two.run("s SELECT Work").await.contains("* 2 EXISTS"));
    let body = two.run("t FETCH 1:2 BODY.PEEK[TEXT]").await;
    assert!(body.contains("One") && body.contains("Two"), "{body}");

    // A copy of a marked email is not marked, and putting an email where it lies marked takes the mark off.
    assert!(two.run("u STORE 1:2 +FLAGS.SILENT (\\Deleted \\Flagged)").await.contains("u OK"));
    assert!(two.run("v COPY 1 Archive").await.contains("[COPYUID "));
    assert!(two.run("w STATUS Archive (MESSAGES DELETED)").await.contains("(MESSAGES 1 DELETED 0)"));
    assert!(one.run("x SELECT Archive").await.contains("* 1 EXISTS"));
    assert!(one.run("y FETCH 1 FLAGS").await.contains("FLAGS (\\Flagged)"));
    assert!(one.run("z MOVE 1 Work").await.contains("z OK"));
    assert!(two.run("a1 EXPUNGE").await.contains("* 2 EXPUNGE"));
    assert!(two.run("a2 STATUS Work (MESSAGES DELETED)").await.contains("(MESSAGES 1 DELETED 0)"));

    // APPEND may mark what it adds, there.
    let message = "Subject: marked\r\n\r\nx\r\n";
    one.send(&format!("a3 APPEND Drafts (\\Deleted \\Draft) {{{}+}}\r\n{message}\r\n", message.len())).await;
    assert!(one.until("a3").await.contains("[APPENDUID "));
    assert!(one.run("a4 STATUS Drafts (MESSAGES DELETED)").await.contains("(MESSAGES 1 DELETED 1)"));
}

#[sqlx::test(migrations = "../kernoid-store/migrations")]
async fn a_session_ends_when_its_account_may_no_longer_use_mail(pool: PgPool) {
    let setup = setup(pool).await;
    setup.deliver("one", "text").await;
    let mut client = setup.logged_in(Protocol::Imap).await;
    let mut pop3 = setup.logged_in(Protocol::Pop3).await;
    assert!(client.run("a SELECT INBOX").await.contains("a OK"));
    setup.identity.set_account_active(setup.alice, false, WHO).await.unwrap();
    client.send("b FETCH 1 BODY[]\r\n").await;
    assert_eq!(client.line().await, "* BYE Access has been withdrawn\r\n");
    pop3.send("RETR 1\r\n").await;
    assert_eq!(pop3.line().await, "-ERR [AUTH] Access has been withdrawn\r\n");
}

#[sqlx::test(migrations = "../kernoid-store/migrations")]
async fn a_session_loses_the_rights_its_account_loses(pool: PgPool) {
    use kernoid_accounts::role::Principal;
    let setup = setup(pool).await;
    let info = Address::parse("info@firma.example").unwrap();
    let info = setup.identity.add_shared_mailbox(setup.tenant, &info, "Info", WHO).await.unwrap();
    setup.deliver_to(info, "question", "Do you ship?").await;
    let alice = Principal::Account(setup.alice);
    setup.identity.set_mail_access(info, alice, None, "lrsw", false, WHO).await.unwrap();
    let mut client = setup.logged_in(Protocol::Imap).await;
    assert!(client.run("a SELECT Shared/info@firma.example/INBOX").await.contains("a OK [READ-WRITE]"));
    assert!(client.run("b STORE 1 +FLAGS (\\Flagged)").await.contains("b OK"));
    setup.identity.set_mail_access(info, alice, None, "lr", false, WHO).await.unwrap();
    assert!(client.run("c STORE 1 -FLAGS (\\Flagged)").await.starts_with("c NO [READ-ONLY]"));
    assert!(client.run("d FETCH 1 FLAGS").await.contains("\\Flagged"));
    setup.identity.remove_mail_access(info, alice, None, WHO).await.unwrap();
    client.send("e FETCH 1 BODY[]\r\n").await;
    assert_eq!(client.line().await, "* BYE Access has been withdrawn\r\n");
}

#[sqlx::test(migrations = "../kernoid-store/migrations")]
async fn a_flag_is_stored_only_if_unchanged_when_it_is_written(pool: PgPool) {
    let setup = setup(pool).await;
    let email = setup.deliver("one", "text").await;
    let inbox = setup.mail.mailbox_with_role(setup.alice, Role::Inbox).await.unwrap();
    let before = setup.mail.mailbox_entries(setup.alice, inbox).await.unwrap()[0].modseq;
    let flagged = [kernoid_mail::Keyword::parse("$flagged").unwrap()];
    let seen = [kernoid_mail::Keyword::parse("$seen").unwrap()];
    let mail = &setup.mail;
    assert!(mail.update_flags(setup.alice, inbox, email, &flagged, &[], Some(before)).await.unwrap());
    // Another session was quicker: nothing changes.
    assert!(!mail.update_flags(setup.alice, inbox, email, &seen, &flagged, Some(before)).await.unwrap());
    let entry = &mail.mailbox_entries(setup.alice, inbox).await.unwrap()[0];
    assert!(entry.modseq > before);
    assert!(mail.update_flags(setup.alice, inbox, email, &seen, &[], Some(entry.modseq)).await.unwrap());
}

/// An idling session ends with the login it was opened with, at once: here an app password that is removed.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn idle_ends_with_its_login(pool: PgPool) {
    let setup = setup(pool).await;
    let (id, other) = setup.identity.add_app_password(setup.alice, "Phone", WHO).await.unwrap();
    let mut stays = setup.logged_in(Protocol::Imap).await;
    let mut ends = setup.logged_in_as(Protocol::Imap, "alice@firma.example", &other).await;
    for client in [&mut stays, &mut ends] {
        client.run("a SELECT INBOX").await;
        client.send("b IDLE\r\n").await;
        assert_eq!(client.line().await, "+ idling\r\n");
    }
    setup.identity.remove_app_password(setup.alice, id, WHO).await.unwrap();
    setup.events.announce(setup.alice);
    assert_eq!(ends.line().await, "* BYE Access has been withdrawn\r\n");
    stays.send("DONE\r\n").await;
    assert!(stays.until("b").await.starts_with("b OK"));
}

/// … or that ends with a new password of the account.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn idle_ends_with_a_new_password(pool: PgPool) {
    let setup = setup(pool).await;
    let mut client = setup.logged_in(Protocol::Imap).await;
    client.run("a SELECT INBOX").await;
    client.send("b IDLE\r\n").await;
    assert_eq!(client.line().await, "+ idling\r\n");
    setup.identity.set_password(setup.alice, "another long password", WHO).await.unwrap();
    setup.events.announce(setup.alice);
    assert_eq!(client.line().await, "* BYE Access has been withdrawn\r\n");
}

/// A POP3 session ends with the login it was opened with, and what it was to delete stays.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn pop3_ends_with_a_new_password(pool: PgPool) {
    let setup = setup(pool).await;
    setup.deliver("one", "text").await;
    let mut reads = setup.logged_in(Protocol::Pop3).await;
    let mut quits = setup.logged_in(Protocol::Pop3).await;
    let mut own = setup.logged_in_as(Protocol::Pop3, "alice@firma.example", PASSWORD).await;
    for client in [&mut reads, &mut quits, &mut own] {
        assert!(client.command("DELE 1").await.starts_with("+OK"));
        assert!(client.command("RSET").await.starts_with("+OK"));
    }
    assert!(quits.command("DELE 1").await.starts_with("+OK"));
    assert!(own.command("DELE 1").await.starts_with("+OK"));
    setup.identity.set_password(setup.alice, "another long password", WHO).await.unwrap();
    let answers = [reads.command("RETR 1").await, quits.command("QUIT").await, own.command("QUIT").await];
    assert_eq!(answers, ["-ERR [AUTH] Access has been withdrawn\r\n"; 3]);
    let mut again = setup.logged_in_as(Protocol::Pop3, "alice@firma.example", "another long password").await;
    assert!(again.command("STAT").await.starts_with("+OK 1 "), "nothing was deleted");
}

/// … also when only its app password is removed; one that is still there comes back with its account.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn pop3_ends_with_its_app_password(pool: PgPool) {
    let setup = setup(pool).await;
    setup.deliver("one", "text").await;
    let (id, other) = setup.identity.add_app_password(setup.alice, "Phone", WHO).await.unwrap();
    let mut stays = setup.logged_in(Protocol::Pop3).await;
    let mut ends = setup.logged_in_as(Protocol::Pop3, "alice@firma.example", &other).await;
    setup.identity.remove_app_password(setup.alice, id, WHO).await.unwrap();
    setup.identity.set_account_active(setup.alice, false, WHO).await.unwrap();
    setup.identity.set_account_active(setup.alice, true, WHO).await.unwrap();
    assert_eq!(ends.command("STAT").await, "-ERR [AUTH] Access has been withdrawn\r\n");
    assert!(stays.command("STAT").await.starts_with("+OK 1 "));
}
