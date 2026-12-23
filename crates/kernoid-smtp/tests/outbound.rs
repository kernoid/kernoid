// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delivering the queue against a second kernoid as the remote mail server, on a local port; DNS answers are put into
//! the caches. Set `DATABASE_URL` as for the other crates' tests.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use bytes::Bytes;
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup};
use kernoid_mail::{EmailQuery, Limits, Mail, Outgoing, Role};
use kernoid_smtp::{
    Dns, Server, Settings, dkim,
    dns::{FOREVER, Mx},
    outbound::{Outbound, OutboundSettings},
};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobStore, MainKeys, TenantKeys, crypto::Key};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const WHO: &str = "operator";

#[derive(Default)]
struct FakeDns(Mutex<HashMap<String, Vec<String>>>);

impl TxtLookup for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.0.lock().unwrap().get(name).cloned().ok_or_else(|| format!("{name}: no records"))
    }
}

struct Setup {
    pool: PgPool,
    identity: Identity,
    mail: Mail,
    main: MainKeys,
    firma: Uuid,
    remote: Uuid,
}

async fn tenant(identity: &Identity, instance: Uuid, name: &str, domain: &str) -> Uuid {
    let tenant = identity.add_tenant(instance, name, WHO).await.unwrap();
    let parsed = DomainName::parse(domain).unwrap();
    let token = identity.add_tenant_domain(instance, tenant, &parsed, WHO).await.unwrap();
    let dns = FakeDns::default();
    dns.0.lock().unwrap().insert(format!("{CHALLENGE_LABEL}.{domain}"), vec![format!("kernoid-verification={token}")]);
    identity.verify_tenant_domain(instance, tenant, &parsed, &dns, WHO).await.unwrap();
    tenant
}

async fn setup(pool: PgPool) -> Setup {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let instance =
        identity.add_instance("Instance", &DomainName::parse("login.firma.example").unwrap(), WHO).await.unwrap();
    let firma = tenant(&identity, instance, "Firma", "firma.example").await;
    let remote = tenant(&identity, instance, "Remote", "remote.example").await;
    let main = MainKeys::new(Key::random().unwrap(), Vec::new());
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), main.clone()));
    let blobs = BlobStore::in_memory(keys);
    Setup { pool: pool.clone(), identity, mail: Mail::new(pool, blobs, Limits::default()), main, firma, remote }
}

impl Setup {
    async fn account(&self, tenant: Uuid, address: &str) -> Uuid {
        self.identity.add_account(tenant, &Address::parse(address).unwrap(), address, WHO).await.unwrap()
    }

    async fn inbox(&self, account: Uuid) -> Vec<String> {
        let inbox = self.mail.mailbox_with_role(account, Role::Inbox).await.unwrap();
        let query = EmailQuery { in_mailbox: Some(inbox), ..EmailQuery::default() };
        let (ids, _) = self.mail.query(account, &query, 0, 100).await.unwrap();
        let mut messages = Vec::new();
        for id in ids {
            messages.push(String::from_utf8(self.mail.raw_email(account, id).await.unwrap().to_vec()).unwrap());
        }
        messages
    }

    /// The remote mail server: a second kernoid on a free local port; its DNS knows firma.example's DKIM keys.
    async fn remote_server(&self) -> u16 {
        let dns = Dns::offline();
        for key in dkim::public_records(&self.pool, "firma.example").await.unwrap() {
            let name = format!("{}._domainkey.firma.example.", key.selector);
            dns.txt.insert(name.into(), Ok(vec![key.record]), Instant::now() + FOREVER);
        }
        let settings = Settings {
            hostname: "mx.remote.example".into(),
            max_message_size: 100_000,
            max_recipients: 10,
            max_received: 50,
            junk_score: 5.0,
            timeout: Duration::from_secs(5),
        };
        let server = Server::new(settings, self.mail.clone(), dns, None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(server.serve(listener, 10, CancellationToken::new()));
        port
    }

    /// The sending side: MX and address of remote.example in its caches.
    fn outbound(&self, port: u16) -> Outbound {
        self.outbound_with(port, self.dns())
    }

    fn dns(&self) -> Dns {
        let dns = Dns::offline();
        let mx = vec![Mx { preference: 10, exchange: "mx.remote.example.".into() }];
        dns.mx.insert("remote.example.".into(), Ok(mx), Instant::now() + FOREVER);
        dns.ipv4.insert("mx.remote.example.".into(), Ok(vec![Ipv4Addr::LOCALHOST]), Instant::now() + FOREVER);
        let null = vec![Mx { preference: 0, exchange: ".".into() }];
        dns.mx.insert("nomail.example.".into(), Ok(null), Instant::now() + FOREVER);
        dns
    }

    fn outbound_with(&self, port: u16, dns: Dns) -> Outbound {
        let settings = OutboundSettings {
            hostname: "mx.kernoid.example".into(),
            port,
            relay: None,
            timeout: Duration::from_secs(5),
            reach: kernoid_passport::outbound::Reach { allow_private: true, trust_proxy: false },
        };
        Outbound::new(settings, self.mail.clone(), dns, Some(self.main.clone()))
    }

    async fn send(&self, from: &str, to: &[&str], raw: String, lifetime: jiff::SignedDuration) {
        // Signed by the worker on the way out.
        let signed = Bytes::from(raw);
        let recipients: Vec<String> = to.iter().map(|to| (*to).to_owned()).collect();
        self.mail
            .enqueue(Outgoing {
                tenant: self.firma,
                account: None,
                from,
                recipients: &recipients,
                failed: &[],
                raw: signed,
                lifetime,
            })
            .await
            .unwrap();
    }

    async fn queued(&self) -> Vec<(String, String, i32)> {
        sqlx::query!("SELECT address, status, attempts FROM outbound_recipients ORDER BY address")
            .fetch_all(&self.pool)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.address, row.status, row.attempts))
            .collect()
    }
}

/// Puts a TXT record into the sending side's DNS cache.
fn outbound_dns_txt(outbound: &Outbound, name: &str, record: &str) {
    outbound.dns().txt.insert(name.into(), Ok(vec![record.to_owned()]), Instant::now() + FOREVER);
}

fn message(subject: &str) -> String {
    format!(
        "From: Alice <alice@firma.example>\r\nTo: bob@remote.example\r\nSubject: {subject}\r\n\
         Date: Sat, 24 Oct 2026 10:00:00 +0200\r\nMessage-ID: <{}@firma.example>\r\n\r\nHello Bob.\r\n",
        Uuid::now_v7()
    )
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mail_goes_out_signed_and_failures_bounce(pool: PgPool) {
    let setup = setup(pool).await;
    // The worker makes an RSA and an Ed25519 key for each verified domain, once.
    assert_eq!(dkim::ensure_keys(&setup.pool, &setup.main).await.unwrap(), 4);
    assert_eq!(dkim::ensure_keys(&setup.pool, &setup.main).await.unwrap(), 0);
    let alice = setup.account(setup.firma, "alice@firma.example").await;
    let bob = setup.account(setup.remote, "bob@remote.example").await;
    let port = setup.remote_server().await;
    let outbound = setup.outbound(port);

    setup
        .send(
            "alice@firma.example",
            &["bob@remote.example", "nobody@remote.example"],
            message("Hello"),
            jiff::SignedDuration::from_hours(24 * 5),
        )
        .await;
    assert_eq!(outbound.deliver_due().await.unwrap(), 2);

    // Bob has it, signed and checked by his server.
    let received = setup.inbox(bob).await;
    assert_eq!(received.len(), 1);
    assert!(received[0].contains("dkim=pass"), "{}", received[0]);
    assert!(received[0].contains("DKIM-Signature: v=1; a=rsa-sha256;"));

    // The unknown recipient bounced to Alice; the message is done and gone from the queue.
    let bounces = setup.inbox(alice).await;
    assert_eq!(bounces.len(), 1);
    assert!(bounces[0].contains("Final-Recipient: rfc822; nobody@remote.example"), "{}", bounces[0]);
    assert!(bounces[0].contains("550 5.1.1"));
    assert!(setup.queued().await.is_empty());
}

/// The TXT records of the keys DNS should show for firma.example – what a lookup finds once they are published.
async fn published(pool: &PgPool) -> HashMap<String, Vec<String>> {
    dkim::public_records(pool, "firma.example")
        .await
        .unwrap()
        .into_iter()
        .map(|key| (format!("{}._domainkey.firma.example", key.selector), vec![key.record]))
        .collect()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn new_dkim_keys_sign_once_their_records_are_published(pool: PgPool) {
    let setup = setup(pool).await;
    dkim::ensure_keys(&setup.pool, &setup.main).await.unwrap();
    let keys = dkim::public_records(&setup.pool, "firma.example").await.unwrap();
    let states: Vec<_> = keys.iter().map(|key| (key.selector.as_str(), key.state.as_str())).collect();
    assert_eq!(states, [("kernoid1", "active"), ("kernoid-ed1", "next")]);
    assert!(keys[1].record.starts_with("v=DKIM1; k=ed25519; p="));
    let raw = message("Keys").into_bytes();
    assert_eq!(dkim::sign(&setup.pool, &setup.main, "firma.example", &raw).await.unwrap().len(), 1);

    // Nothing published: the Ed25519 key waits. Published: it signs too.
    assert_eq!(dkim::activate(&setup.pool, |_| async { Vec::new() }).await.unwrap(), 0);
    let records = published(&setup.pool).await;
    let lookup = |name: String| {
        let found = records.get(&name).cloned().unwrap_or_default();
        async move { found }
    };
    assert_eq!(dkim::activate(&setup.pool, lookup).await.unwrap(), 1);
    let signatures = dkim::sign(&setup.pool, &setup.main, "firma.example", &raw).await.unwrap();
    assert_eq!(signatures.len(), 2);
    assert!(signatures.iter().any(|header| header.contains("a=ed25519-sha256")), "{signatures:?}");

    // A change of the RSA key: the new one waits under the next selector – asking again names it again – and the
    // old one signs until the new record is out.
    assert_eq!(
        dkim::rotate(&setup.pool, &setup.main, "firma.example", dkim::Algorithm::Rsa).await.unwrap(),
        "kernoid2"
    );
    assert_eq!(
        dkim::rotate(&setup.pool, &setup.main, "firma.example", dkim::Algorithm::Rsa).await.unwrap(),
        "kernoid2"
    );
    let signatures = dkim::sign(&setup.pool, &setup.main, "firma.example", &raw).await.unwrap();
    assert!(signatures.iter().any(|header| header.contains("s=kernoid1;")), "{signatures:?}");
    let records = published(&setup.pool).await;
    let lookup = |name: String| {
        let found = records.get(&name).cloned().unwrap_or_default();
        async move { found }
    };
    assert_eq!(dkim::activate(&setup.pool, lookup).await.unwrap(), 1);
    let selectors: Vec<_> = dkim::public_records(&setup.pool, "firma.example")
        .await
        .unwrap()
        .into_iter()
        .map(|key| (key.selector, key.state))
        .collect();
    assert_eq!(selectors, [("kernoid2".to_owned(), "active".to_owned()), ("kernoid-ed1".into(), "active".into())]);

    // The remote server checks both signatures.
    let bob = setup.account(setup.remote, "bob@remote.example").await;
    setup.account(setup.firma, "alice@firma.example").await;
    let port = setup.remote_server().await;
    let outbound = setup.outbound(port);
    setup
        .send("alice@firma.example", &["bob@remote.example"], message("Both"), jiff::SignedDuration::from_hours(24 * 5))
        .await;
    assert_eq!(outbound.deliver_due().await.unwrap(), 1);
    let received = setup.inbox(bob).await;
    assert_eq!(received.len(), 1);
    assert!(received[0].contains("s=kernoid2;") && received[0].contains("a=ed25519-sha256"), "{}", received[0]);
    assert!(!received[0].contains("dkim=fail"), "{}", received[0]);
    assert!(received[0].contains("dkim=pass"), "{}", received[0]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn failures_are_tried_again_until_the_message_expires(pool: PgPool) {
    let setup = setup(pool).await;
    dkim::ensure_keys(&setup.pool, &setup.main).await.unwrap();
    let alice = setup.account(setup.firma, "alice@firma.example").await;
    // Nobody listens on this port.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let outbound = setup.outbound(closed);

    setup
        .send(
            "alice@firma.example",
            &["bob@remote.example"],
            message("Later"),
            jiff::SignedDuration::from_hours(24 * 5),
        )
        .await;
    assert_eq!(outbound.deliver_due().await.unwrap(), 1);
    assert_eq!(setup.queued().await, [("bob@remote.example".to_owned(), "queued".to_owned(), 1)]);
    // Not due again yet.
    assert_eq!(outbound.deliver_due().await.unwrap(), 0);
    assert!(setup.inbox(alice).await.is_empty());

    // A message whose time is up fails at the next attempt, and bounces.
    setup.send("alice@firma.example", &["carol@remote.example"], message("Too late"), jiff::SignedDuration::ZERO).await;
    assert_eq!(outbound.deliver_due().await.unwrap(), 1);
    let bounces = setup.inbox(alice).await;
    assert_eq!(bounces.len(), 1);
    assert!(bounces[0].contains("gave up"), "{}", bounces[0]);

    // A null MX refuses for good at once; a bounce without a sender is not bounced again.
    setup
        .send(
            "alice@firma.example",
            &["x@nomail.example"],
            message("Nowhere"),
            jiff::SignedDuration::from_hours(24 * 5),
        )
        .await;
    setup.send("", &["y@nomail.example"], message("Bounce"), jiff::SignedDuration::from_hours(24 * 5)).await;
    assert_eq!(outbound.deliver_due().await.unwrap(), 2);
    let bounces = setup.inbox(alice).await;
    assert_eq!(bounces.len(), 2);
    assert!(bounces.iter().any(|bounce| bounce.contains("null MX")));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_mta_sts_policy_in_enforce_mode_requires_its_hosts_and_tls(pool: PgPool) {
    let setup = setup(pool).await;
    dkim::ensure_keys(&setup.pool, &setup.main).await.unwrap();
    setup.account(setup.firma, "alice@firma.example").await;
    let port = setup.remote_server().await;
    let outbound = setup.outbound(port);
    // remote.example publishes a policy; it is cached, so nothing is fetched.
    outbound_dns_txt(&outbound, "_mta-sts.remote.example.", "v=STSv1; id=20261024");
    sqlx::query!(
        "INSERT INTO mta_sts_policies (domain, policy_id, mode, mx, expires_at)
         VALUES ('remote.example', '20261024', 'enforce', ARRAY['mx.remote.example'], now() + interval '1 day')"
    )
    .execute(&setup.pool)
    .await
    .unwrap();

    // The named host offers no STARTTLS (the test server has no certificate): not delivered, tried again later.
    setup
        .send(
            "alice@firma.example",
            &["bob@remote.example"],
            message("Secure only"),
            jiff::SignedDuration::from_hours(24 * 5),
        )
        .await;
    assert_eq!(outbound.deliver_due().await.unwrap(), 1);
    let error = sqlx::query_scalar!("SELECT last_error FROM outbound_recipients").fetch_one(&setup.pool).await.unwrap();
    assert!(error.unwrap_or_default().contains("offers no STARTTLS"));

    // A policy that does not name the MX host: nothing goes there.
    sqlx::query!("UPDATE mta_sts_policies SET mx = ARRAY['mail.remote.example']").execute(&setup.pool).await.unwrap();
    sqlx::query!("UPDATE outbound_recipients SET next_attempt_at = now()").execute(&setup.pool).await.unwrap();
    assert_eq!(outbound.deliver_due().await.unwrap(), 1);
    let error = sqlx::query_scalar!("SELECT last_error FROM outbound_recipients").fetch_one(&setup.pool).await.unwrap();
    assert!(error.unwrap_or_default().contains("not named by the MTA-STS policy"));
}

/// Recipients another server refuses for good count against the account that sent the message – and nothing else.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn refused_recipients_stop_an_accounts_sending(pool: PgPool) {
    use kernoid_mail::sending::{LimitError, Sending, limits};
    let mut setup = setup(pool.clone()).await;
    limits::migrate(&pool.clone().into()).await.unwrap();
    setup.mail = setup.mail.clone().with_sending(Sending {
        limits: limits::Limits::new(pool),
        per_account: None,
        per_tenant: None,
        refused: Some(1),
    });
    dkim::ensure_keys(&setup.pool, &setup.main).await.unwrap();
    let alice = setup.account(setup.firma, "alice@firma.example").await;
    let bella = setup.account(setup.firma, "bella@firma.example").await;
    setup.account(setup.remote, "bob@remote.example").await;
    let outbound = setup.outbound(setup.remote_server().await);
    let enqueue = async |account: Uuid, from: &str, to: &[&str]| {
        let recipients: Vec<String> = to.iter().map(|to| (*to).to_owned()).collect();
        let (tenant, raw) = (setup.firma, Bytes::from(message("Hello")));
        let lifetime = jiff::SignedDuration::from_hours(1);
        let outgoing =
            Outgoing { tenant, account: Some(account), from, recipients: &recipients, failed: &[], raw, lifetime };
        setup.mail.enqueue(outgoing).await.unwrap();
        outbound.deliver_due().await.unwrap();
    };
    let unknown = ["bob@remote.example", "x@remote.example", "y@remote.example"];

    // What a rule of Bella's forwards is refused because of others.
    let forwarded = setup.mail.srs_forward("someone@else.example", "firma.example").await.unwrap().unwrap();
    enqueue(bella, &forwarded, &unknown).await;
    // A domain without mail is not a refusal by anyone's server.
    enqueue(bella, "bella@firma.example", &["x@nomail.example", "y@nomail.example"]).await;
    setup.mail.count_sent(bella, 1).await.unwrap();

    enqueue(alice, "alice@firma.example", &unknown[..2]).await;
    setup.mail.count_sent(alice, 1).await.unwrap();
    enqueue(alice, "alice@firma.example", &unknown[2..]).await;
    let refused = setup.mail.count_sent(alice, 1).await;
    assert!(
        matches!(&refused, Err(kernoid_mail::MailError::Sending(LimitError::Refused(refusal))) if refusal.blocked),
        "{refused:?}"
    );
    setup.mail.count_sent(bella, 1).await.unwrap();
}

/// Bounces of forwarded mail go on to whoever sent it; those of mail sent as a group to the account that did.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn bounces_find_who_sent_the_message(pool: PgPool) {
    let setup = setup(pool).await;
    let alice = setup.account(setup.firma, "alice@firma.example").await;
    let port = setup.remote_server().await;
    let outbound = setup.outbound(port);
    let days = jiff::SignedDuration::from_hours(24 * 5);

    let srs = setup.mail.srs_forward("carol@other.example", "firma.example").await.unwrap().unwrap();
    setup.send(&srs, &["nobody@remote.example"], message("Forwarded"), days).await;
    // The bounce waits for other.example, which nobody serves here.
    outbound.deliver_due().await.unwrap();
    let left = setup.queued().await;
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!((left[0].0.as_str(), left[0].1.as_str()), ("carol@other.example", "queued"));

    let team = setup.identity.add_group(setup.firma, "Team", WHO).await.unwrap();
    setup
        .identity
        .add_group_address(setup.firma, team, &Address::parse("team@firma.example").unwrap(), WHO)
        .await
        .unwrap();
    setup.identity.add_group_member(setup.firma, team, alice, WHO).await.unwrap();
    let recipients = ["nobody@remote.example".to_owned()];
    let (tenant, account, raw) = (setup.firma, Some(alice), Bytes::from(message("As the team")));
    let from = "team@firma.example";
    let outgoing = Outgoing { tenant, account, from, recipients: &recipients, failed: &[], raw, lifetime: days };
    setup.mail.enqueue(outgoing).await.unwrap();
    outbound.deliver_due().await.unwrap();
    let inbox = setup.inbox(alice).await;
    assert_eq!(inbox.len(), 1);
    assert!(inbox[0].contains("Final-Recipient: rfc822; nobody@remote.example"), "{}", inbox[0]);
}

/// A bounce that cannot be made waits, with the message it is about; made twice, it arrives once.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "the store is broken and set back under the worker")]
async fn a_bounce_is_made_until_it_arrived(pool: PgPool) {
    let setup = setup(pool.clone()).await;
    let alice = setup.account(setup.firma, "alice@firma.example").await;
    let port = setup.remote_server().await;
    let outbound = setup.outbound(port);
    let days = jiff::SignedDuration::from_hours(24 * 5);
    let to = ["nobody@remote.example", "bob@slow.example"];
    setup.send("alice@firma.example", &to, message("Hello"), days).await;
    sqlx::raw_sql("ALTER TABLE emails ADD CONSTRAINT broken CHECK (false) NOT VALID").execute(&pool).await.unwrap();
    outbound.deliver_due().await.unwrap();
    let failed = ("nobody@remote.example".to_owned(), "failed".to_owned(), 1);
    assert!(setup.queued().await.contains(&failed));
    sqlx::raw_sql("ALTER TABLE emails DROP CONSTRAINT broken").execute(&pool).await.unwrap();
    // As if the process had ended after the bounce, before it was recorded.
    for _ in 0..2 {
        sqlx::raw_sql(
            "UPDATE outbound_messages SET report_at = now(); UPDATE outbound_recipients SET reported = false",
        )
        .execute(&pool)
        .await
        .unwrap();
        outbound.deliver_due().await.unwrap();
        assert_eq!(setup.inbox(alice).await.len(), 1);
    }
    assert!(setup.queued().await.contains(&failed), "the message stays for who still waits");
}

/// A worker whose lease ran out changes nothing about a recipient that another one took.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_lease_that_ran_out_counts_no_more(pool: PgPool) {
    let setup = setup(pool).await;
    let days = jiff::SignedDuration::from_hours(24 * 5);
    setup.send("alice@firma.example", &["bob@remote.example"], message("Hello"), days).await;
    let mail = &setup.mail;
    let ten = jiff::SignedDuration::from_mins(10);
    let first = mail.lease_due(jiff::SignedDuration::ZERO, 10, &[]).await.unwrap().unwrap().recipients;
    let busy = ["remote.example".to_owned()];
    assert!(mail.lease_due(ten, 10, &busy).await.unwrap().is_none(), "a domain being delivered to is left alone");
    let second = mail.lease_due(ten, 10, &[]).await.unwrap().unwrap().recipients;
    assert!(!mail.outbound_retry(&first[0], "too late", jiff::Timestamp::now()).await.unwrap());
    // Held on to, it is not given away.
    mail.renew_lease(second[0].lease, ten).await.unwrap();
    assert!(mail.lease_due(ten, 10, &[]).await.unwrap().is_none());
    assert!(mail.outbound_delivered(&second[0]).await.unwrap());
    assert!(mail.outbound_finish(second[0].message).await.unwrap());
}

/// A server that takes a connection and says nothing holds up its own mail only.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_silent_server_holds_up_no_other_domain(pool: PgPool) {
    let setup = setup(pool).await;
    let bob = setup.account(setup.remote, "bob@remote.example").await;
    let port = setup.remote_server().await;
    let outbound = setup.outbound(port);
    let silent = tokio::net::TcpListener::bind(("::1", port)).await.unwrap();
    let dns = outbound.dns();
    let mx = vec![Mx { preference: 10, exchange: "mx.slow.example.".into() }];
    dns.mx.insert("slow.example.".into(), Ok(mx), Instant::now() + FOREVER);
    dns.ipv4.insert("mx.slow.example.".into(), Ok(Vec::new()), Instant::now() + FOREVER);
    dns.ipv6.insert("mx.slow.example.".into(), Ok(vec![std::net::Ipv6Addr::LOCALHOST]), Instant::now() + FOREVER);
    let days = jiff::SignedDuration::from_hours(24 * 5);
    setup.send("alice@firma.example", &["x@slow.example"], message("Slow"), days).await;
    setup.send("alice@firma.example", &["bob@remote.example"], message("Fast"), days).await;

    let stop = CancellationToken::new();
    let worker = tokio::spawn(outbound.run(stop.clone()));
    let (waiting, _) = tokio::time::timeout(Duration::from_secs(4), silent.accept()).await.unwrap().unwrap();
    let arrived = async {
        // Not signed: it may as well be in Junk.
        while setup.mail.email_ids(bob).await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(4), arrived).await.expect("Bob has his mail while the other server waits");
    // Asked to stop, the worker ends what it began.
    stop.cancel();
    drop(waiting);
    tokio::time::timeout(Duration::from_secs(8), worker).await.unwrap().unwrap();
}

/// Whoever disturbs DNS does not switch DANE off: if nobody can say whether a domain's MX records are signed, its mail
/// waits – unless this system never could validate anything.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mail_waits_while_nobody_knows_whether_dane_applies(pool: PgPool) {
    let setup = setup(pool).await;
    let bob = setup.account(setup.remote, "bob@remote.example").await;
    let port = setup.remote_server().await;
    let days = jiff::SignedDuration::from_hours(24 * 5);
    for (validates, status) in [(true, "queued"), (false, "delivered")] {
        let mut dns = setup.dns();
        dns.dnssec = Some(broken_resolver());
        dns.validates = validates.into();
        let subject = format!("Validates {validates}");
        setup.send("alice@firma.example", &["bob@remote.example"], message(&subject), days).await;
        setup.outbound_with(port, dns).deliver_due().await.unwrap();
        let queued = setup.queued().await;
        assert_eq!(
            (queued.len(), setup.mail.email_ids(bob).await.unwrap().len()),
            if status == "queued" { (1, 0) } else { (1, 1) }
        );
    }
}

/// A server that offers `STARTTLS` and then cannot do it gets the message in plain text (RFC 7435).
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_server_that_refuses_starttls_gets_plain_text(pool: PgPool) {
    let setup = setup(pool).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let mut plain = false;
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            stream.write_all(b"220 mx.remote.example\r\n").await.unwrap();
            let mut line = String::new();
            while stream.read_line(&mut line).await.unwrap_or(0) > 0 {
                let answer = match line.split_whitespace().next().unwrap_or_default().to_uppercase().as_str() {
                    "EHLO" => "250-mx.remote.example\r\n250 STARTTLS\r\n",
                    "STARTTLS" => "454 4.7.0 TLS not available\r\n",
                    "MAIL" => {
                        plain = true;
                        "550 5.0.0 Enough seen\r\n"
                    }
                    _ => "250 2.0.0 OK\r\n",
                };
                stream.write_all(answer.as_bytes()).await.unwrap();
                line.clear();
            }
            if plain {
                return;
            }
        }
    });
    let days = jiff::SignedDuration::from_hours(24 * 5);
    setup.send("alice@firma.example", &["bob@remote.example"], message("Plain"), days).await;
    setup.outbound(port).deliver_due().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), server).await.expect("the message was offered in plain text").unwrap();
}

/// A resolver that validates, whose name server is not there.
fn broken_resolver() -> hickory_resolver::TokioResolver {
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    // A port nobody listens on any more.
    let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut server = NameServerConfig::udp(Ipv4Addr::LOCALHOST.into());
    server.connections[0].port = free;
    let config = ResolverConfig::from_parts(None, vec![], vec![server]);
    let mut builder = hickory_resolver::TokioResolver::builder_with_config(
        config,
        hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
    );
    let options = builder.options_mut();
    options.validate = true;
    options.attempts = 0;
    options.timeout = Duration::from_millis(200);
    builder.build().unwrap()
}
