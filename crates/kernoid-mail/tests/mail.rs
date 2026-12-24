// SPDX-License-Identifier: AGPL-3.0-or-later
//! The mail store against PostgreSQL, with object storage in memory; set `DATABASE_URL` as for the other crates'
//! tests.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use bytes::Bytes;
use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup};
use kernoid_mail::{
    EmailQuery, Keyword, Limits, Mail, MailError, MailboxUpdate, NewEmail, NewMailbox, ObjectType, Role,
};
use kernoid_store::events::EventStore;
use kernoid_store::{BlobError, BlobStore, MainKeys, TenantKeys, crypto::Key, garbage};
use sqlx::PgPool;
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
    identity: Identity,
    mail: Mail,
    blobs: BlobStore,
    tenant: Uuid,
}

async fn setup(pool: PgPool, limits: Limits) -> Setup {
    let identity = Identity::new(EventStore::new(pool.clone()));
    let instance =
        identity.add_instance("Instance", &DomainName::parse("login.firma.example").unwrap(), WHO).await.unwrap();
    let tenant = identity.add_tenant(instance, "Firma", WHO).await.unwrap();
    let domain = DomainName::parse("firma.example").unwrap();
    let token = identity.add_tenant_domain(instance, tenant, &domain, WHO).await.unwrap();
    let dns = FakeDns::default();
    dns.0
        .lock()
        .unwrap()
        .insert(format!("{CHALLENGE_LABEL}.firma.example"), vec![format!("kernoid-verification={token}")]);
    identity.verify_tenant_domain(instance, tenant, &domain, &dns, WHO).await.unwrap();
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_memory(keys);
    Setup { identity, mail: Mail::new(pool, blobs.clone(), limits), blobs, tenant }
}

impl Setup {
    async fn account(&self, local: &str) -> Uuid {
        let address = Address::parse(&format!("{local}@firma.example")).unwrap();
        self.identity.add_account(self.tenant, &address, local, WHO).await.unwrap()
    }
}

fn message(subject: &str, id: &str, in_reply_to: Option<&str>, body: &str) -> Bytes {
    let reply = in_reply_to.map(|parent| format!("In-Reply-To: <{parent}>\r\n")).unwrap_or_default();
    Bytes::from(format!(
        "From: Alice <alice@firma.example>\r\nTo: bob@firma.example\r\nSubject: {subject}\r\n\
         Date: Sat, 24 Oct 2026 10:00:00 +0200\r\nMessage-ID: <{id}>\r\n{reply}\r\n{body}\r\n"
    ))
}

fn keyword(value: &str) -> Keyword {
    Keyword::parse(value).unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_new_account_has_the_default_mailboxes_and_a_tree_of_its_own(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;

    let boxes = mail.mailboxes(alice).await.unwrap();
    let roles: Vec<_> = boxes.iter().filter_map(|mailbox| mailbox.role).collect();
    assert_eq!(roles, Role::ALL);
    assert_eq!(boxes[0].name, "Inbox");
    assert!(boxes.iter().all(|mailbox| mailbox.uid_next == 1 && mailbox.uid_validity != 0));

    let projects =
        mail.create_mailbox(alice, NewMailbox { name: "Projects".into(), ..NewMailbox::default() }).await.unwrap();
    let kernoid = mail
        .create_mailbox(
            alice,
            NewMailbox { name: "kernoid".into(), parent_id: Some(projects), ..NewMailbox::default() },
        )
        .await
        .unwrap();
    // Names are unique among siblings only.
    assert!(matches!(
        mail.create_mailbox(alice, NewMailbox { name: "Projects".into(), ..NewMailbox::default() }).await,
        Err(MailError::Exists(_))
    ));
    mail.create_mailbox(alice, NewMailbox { name: "Inbox".into(), parent_id: Some(projects), ..NewMailbox::default() })
        .await
        .unwrap();
    for refused in ["", "a/b", "tab\there", &"x".repeat(256)] {
        assert!(matches!(
            mail.create_mailbox(alice, NewMailbox { name: refused.into(), ..NewMailbox::default() }).await,
            Err(MailError::Invalid(_))
        ));
    }
    assert!(matches!(
        mail.create_mailbox(
            alice,
            NewMailbox { name: "Second".into(), role: Some(Role::Trash), ..NewMailbox::default() }
        )
        .await,
        Err(MailError::Exists(_))
    ));

    // Not below itself.
    assert!(matches!(
        mail.update_mailbox(
            alice,
            projects,
            MailboxUpdate { parent_id: Some(Some(kernoid)), ..MailboxUpdate::default() }
        )
        .await,
        Err(MailError::Invalid(_))
    ));
    mail.update_mailbox(
        alice,
        kernoid,
        MailboxUpdate { name: Some("Kernoid".into()), parent_id: Some(None), ..MailboxUpdate::default() },
    )
    .await
    .unwrap();
    let renamed = mail.mailboxes(alice).await.unwrap().into_iter().find(|mailbox| mailbox.id == kernoid).unwrap();
    assert_eq!((renamed.name.as_str(), renamed.parent_id), ("Kernoid", None));

    let inbox = mail.mailbox_with_role(alice, Role::Inbox).await.unwrap();
    assert!(matches!(mail.destroy_mailbox(alice, inbox, true).await, Err(MailError::Invalid(_))));
    assert!(matches!(mail.destroy_mailbox(alice, projects, true).await, Err(MailError::MailboxHasChild)));

    // Another account's mailboxes are not reachable.
    let bob = setup.account("bob").await;
    assert!(matches!(
        mail.create_mailbox(bob, NewMailbox { name: "x".into(), parent_id: Some(projects), ..NewMailbox::default() })
            .await,
        Err(MailError::NotFound(_))
    ));
    assert!(matches!(mail.destroy_mailbox(bob, kernoid, true).await, Err(MailError::NotFound(_))));
    assert!(matches!(mail.ensure_account(Uuid::now_v7()).await, Err(MailError::NotFound(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn emails_are_stored_sealed_threaded_and_counted(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let inbox = mail.mailbox_with_role(alice, Role::Inbox).await.unwrap();
    let into_inbox = || NewEmail { mailbox_ids: vec![inbox], ..NewEmail::default() };

    let first_raw = message("Lunch", "a@firma.example", None, "Shall we meet at noon?");
    let first = mail.import_email(alice, first_raw.clone(), into_inbox()).await.unwrap();
    let reply = mail
        .import_email(alice, message("Re: Lunch", "b@firma.example", Some("a@firma.example"), "Yes"), into_inbox())
        .await
        .unwrap();
    // Same subject, no shared id; shared id, other subject: threads of their own.
    let unrelated =
        mail.import_email(alice, message("Lunch", "c@firma.example", None, "Another one"), into_inbox()).await.unwrap();
    let other_subject = mail
        .import_email(alice, message("Dinner", "d@firma.example", Some("a@firma.example"), "Later"), into_inbox())
        .await
        .unwrap();
    assert_eq!(reply.thread_id, first.thread_id);
    assert_ne!(unrelated.thread_id, first.thread_id);
    assert_ne!(other_subject.thread_id, first.thread_id);
    assert_eq!(mail.thread(alice, first.thread_id).await.unwrap(), [first.id, reply.id]);

    // Content is the message as received, and sealed in object storage under the tenant.
    assert_eq!(mail.raw_email(alice, first.id).await.unwrap(), first_raw);
    let stored = setup.blobs.get(setup.tenant, &format!("mail/{alice}/{}", first.id)).await.unwrap();
    assert_eq!(stored, first_raw);
    let info = mail.email(alice, first.id).await.unwrap();
    assert_eq!(info.subject.as_deref(), Some("Lunch"));
    assert_eq!(info.message_id.as_deref(), Some("a@firma.example"));
    assert_eq!(info.from[0].email, "alice@firma.example");
    assert_eq!(info.preview, "Shall we meet at noon?");
    assert_eq!(info.mailboxes, [(inbox, 1)]);
    assert_eq!(info.size, first_raw.len() as u64);
    // Nothing is left marked as garbage after an import.
    let marks = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM blob_garbage"#).fetch_one(&pool).await.unwrap();
    assert_eq!(marks, 0);

    let counts = |boxes: Vec<kernoid_mail::MailboxInfo>| {
        let inbox = boxes.into_iter().find(|mailbox| mailbox.role == Some(Role::Inbox)).unwrap();
        (inbox.total_emails, inbox.unread_emails, inbox.total_threads, inbox.unread_threads, inbox.uid_next)
    };
    assert_eq!(counts(mail.mailboxes(alice).await.unwrap()), (4, 4, 3, 3, 5));
    mail.update_keywords(alice, first.id, &[keyword("$Seen"), keyword("$flagged")], &[]).await.unwrap();
    assert_eq!(counts(mail.mailboxes(alice).await.unwrap()), (4, 3, 3, 3, 5));
    mail.update_keywords(alice, reply.id, &[keyword("$seen")], &[]).await.unwrap();
    assert_eq!(counts(mail.mailboxes(alice).await.unwrap()), (4, 2, 3, 2, 5));
    assert_eq!(mail.email(alice, first.id).await.unwrap().keywords, ["$flagged", "$seen"]);
    mail.set_keywords(alice, first.id, &[keyword("$seen")]).await.unwrap();
    assert_eq!(mail.email(alice, first.id).await.unwrap().keywords, ["$seen"]);
    for refused in ["", "two words", "a(b", "ü"] {
        assert!(matches!(Keyword::parse(refused), Err(MailError::Invalid(_))));
    }

    let (unseen, total) = mail
        .query(alice, &EmailQuery { not_keyword: Some(keyword("$seen")), ..EmailQuery::default() }, 0, 10)
        .await
        .unwrap();
    assert_eq!((unseen, total), (vec![other_subject.id, unrelated.id], 2));
    let (page, total) =
        mail.query(alice, &EmailQuery { in_mailbox: Some(inbox), ..EmailQuery::default() }, 1, 2).await.unwrap();
    assert_eq!((page, total), (vec![unrelated.id, reply.id], 4));
    let (beyond, total) = mail.query(alice, &EmailQuery::default(), 10, 2).await.unwrap();
    assert_eq!((beyond.len(), total), (0, 4));

    // Not a message at all; no mailbox; a mailbox of another account.
    assert!(matches!(mail.import_email(alice, Bytes::new(), into_inbox()).await, Err(MailError::Unparsable)));
    assert!(matches!(
        mail.import_email(alice, first_raw.clone(), NewEmail::default()).await,
        Err(MailError::Invalid(_))
    ));
    let bob = setup.account("bob").await;
    assert!(matches!(mail.import_email(bob, first_raw.clone(), into_inbox()).await, Err(MailError::NotFound(_))));
    assert!(matches!(mail.email(bob, first.id).await, Err(MailError::NotFound(_))));
    assert!(matches!(mail.raw_email(bob, first.id).await, Err(MailError::NotFound(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn moving_gives_new_uids_and_destroying_frees_the_space(pool: PgPool) {
    let setup = setup(pool.clone(), Limits { max_message_size: 1000, ..Limits::default() }).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let inbox = mail.mailbox_with_role(alice, Role::Inbox).await.unwrap();
    let archive = mail.mailbox_with_role(alice, Role::Archive).await.unwrap();
    let raw = message("Hello", "h@firma.example", None, "Hi");
    let email = mail
        .import_email(alice, raw.clone(), NewEmail { mailbox_ids: vec![inbox], ..NewEmail::default() })
        .await
        .unwrap();

    mail.set_mailboxes(alice, email.id, &[archive]).await.unwrap();
    assert_eq!(mail.email(alice, email.id).await.unwrap().mailboxes, [(archive, 1)]);
    mail.set_mailboxes(alice, email.id, &[inbox, archive]).await.unwrap();
    let mut boxes = mail.email(alice, email.id).await.unwrap().mailboxes;
    boxes.sort_by_key(|(mailbox, _)| *mailbox == archive);
    assert_eq!(boxes, [(inbox, 2), (archive, 1)]);
    assert!(matches!(mail.set_mailboxes(alice, email.id, &[]).await, Err(MailError::Invalid(_))));

    // Size and quota.
    let large = Bytes::from(vec![b'a'; 1001]);
    assert!(matches!(
        mail.import_email(alice, large, NewEmail { mailbox_ids: vec![inbox], ..NewEmail::default() }).await,
        Err(MailError::TooLarge { limit: 1000 })
    ));
    assert_eq!(mail.quota(alice).await.unwrap(), (raw.len() as u64, None));
    setup.identity.set_mail_quota(alice, Some(raw.len() as u64 + 10), WHO).await.unwrap();
    assert!(matches!(
        mail.import_email(alice, raw.clone(), NewEmail { mailbox_ids: vec![inbox], ..NewEmail::default() }).await,
        Err(MailError::OverQuota)
    ));
    // A refused import leaves no object behind: only the mark, which the worker would collect.
    mail.destroy_email(alice, email.id).await.unwrap();
    assert_eq!(mail.quota(alice).await.unwrap(), (0, Some(raw.len() as u64 + 10)));
    assert!(matches!(mail.email(alice, email.id).await, Err(MailError::NotFound(_))));
    assert!(matches!(mail.thread(alice, email.thread_id).await, Err(MailError::NotFound(_))));
    // Its object is collected by the worker.
    assert_eq!(garbage::collect(&pool, &setup.blobs, 100).await.unwrap(), 1);
    assert!(matches!(mail.raw_email(alice, email.id).await, Err(MailError::NotFound(_))));
    assert!(matches!(
        setup.blobs.get(setup.tenant, &format!("mail/{alice}/{}", email.id)).await,
        Err(BlobError::NotFound)
    ));
    let again =
        mail.import_email(alice, raw, NewEmail { mailbox_ids: vec![inbox], ..NewEmail::default() }).await.unwrap();
    // UIDs only grow.
    assert_eq!(mail.email(alice, again.id).await.unwrap().mailboxes, [(inbox, 3)]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn destroying_a_mailbox_takes_the_emails_only_it_holds(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let inbox = mail.mailbox_with_role(alice, Role::Inbox).await.unwrap();
    let old = mail.create_mailbox(alice, NewMailbox { name: "Old".into(), ..NewMailbox::default() }).await.unwrap();
    let only_old = mail
        .import_email(
            alice,
            message("One", "1@x", None, "1"),
            NewEmail { mailbox_ids: vec![old], ..NewEmail::default() },
        )
        .await
        .unwrap();
    let both = mail
        .import_email(
            alice,
            message("Two", "2@x", None, "2"),
            NewEmail { mailbox_ids: vec![old, inbox], ..NewEmail::default() },
        )
        .await
        .unwrap();
    assert!(matches!(mail.destroy_mailbox(alice, old, false).await, Err(MailError::MailboxHasEmail)));
    let state = mail.state(alice).await.unwrap();
    mail.destroy_mailbox(alice, old, true).await.unwrap();
    assert!(matches!(mail.email(alice, only_old.id).await, Err(MailError::NotFound(_))));
    assert_eq!(mail.email(alice, both.id).await.unwrap().mailboxes, [(inbox, 1)]);

    let boxes = mail.changes(alice, ObjectType::Mailbox, state, None).await.unwrap();
    // The inbox keeps its emails and counts: unchanged.
    assert_eq!((boxes.destroyed, boxes.updated), (vec![old], Vec::<Uuid>::new()));
    let emails = mail.changes(alice, ObjectType::Email, state, None).await.unwrap();
    assert_eq!((emails.destroyed, emails.updated), (vec![only_old.id], vec![both.id]));
    let threads = mail.changes(alice, ObjectType::Thread, state, None).await.unwrap();
    assert_eq!(threads.destroyed, [only_old.thread_id]);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn changes_are_reported_from_a_state_on(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let inbox = mail.mailbox_with_role(alice, Role::Inbox).await.unwrap();
    let into_inbox = || NewEmail { mailbox_ids: vec![inbox], ..NewEmail::default() };
    let start = mail.state(alice).await.unwrap();
    assert_eq!(start, 1, "creating the default mailboxes is the first change");

    let kept = mail.import_email(alice, message("A", "a@x", None, "a"), into_inbox()).await.unwrap();
    let gone = mail.import_email(alice, message("B", "b@x", None, "b"), into_inbox()).await.unwrap();
    let middle = mail.state(alice).await.unwrap();
    mail.update_keywords(alice, kept.id, &[keyword("$seen")], &[]).await.unwrap();
    mail.destroy_email(alice, gone.id).await.unwrap();
    let third = mail.import_email(alice, message("C", "c@x", None, "c"), into_inbox()).await.unwrap();

    // Created and destroyed in between: not reported; created and changed: created.
    let all = mail.changes(alice, ObjectType::Email, start, None).await.unwrap();
    assert_eq!((all.created.len(), all.updated.len(), all.destroyed.len()), (2, 0, 0));
    assert!(all.created.contains(&kept.id) && all.created.contains(&third.id));
    assert_eq!(all.new_state, mail.state(alice).await.unwrap());
    assert!(!all.has_more_changes);

    let later = mail.changes(alice, ObjectType::Email, middle, None).await.unwrap();
    assert_eq!((later.created, later.updated, later.destroyed), (vec![third.id], vec![kept.id], vec![gone.id]));

    // A few at a time.
    let first = mail.changes(alice, ObjectType::Email, start, Some(1)).await.unwrap();
    assert!(first.has_more_changes);
    assert_eq!(first.created, [kept.id]);
    let mut state = first.new_state;
    let mut rounds = 1;
    loop {
        let next = mail.changes(alice, ObjectType::Email, state, Some(1)).await.unwrap();
        state = next.new_state;
        rounds += 1;
        if !next.has_more_changes {
            break;
        }
    }
    assert_eq!(state, mail.state(alice).await.unwrap());
    assert!(rounds >= 3);

    // Unknown future states and pruned history cannot be brought up to date.
    assert!(matches!(mail.changes(alice, ObjectType::Email, 1000, None).await, Err(MailError::CannotCalculateChanges)));
    assert!(mail.prune_changes(Timestamp::now() + SignedDuration::from_secs(1), 1000).await.unwrap() > 0);
    assert!(matches!(
        mail.changes(alice, ObjectType::Email, start, None).await,
        Err(MailError::CannotCalculateChanges)
    ));
    let now = mail.state(alice).await.unwrap();
    assert_eq!(mail.changes(alice, ObjectType::Email, now, None).await.unwrap().created, Vec::<Uuid>::new());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_larger_than_asked_for_is_not_cut(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let old = mail.create_mailbox(alice, NewMailbox { name: "Old".into(), ..NewMailbox::default() }).await.unwrap();
    let new = || NewEmail { mailbox_ids: vec![old], ..NewEmail::default() };
    let first = mail.import_email(alice, message("One", "1@x", None, "1"), new()).await.unwrap();
    let answer = mail.import_email(alice, message("Re: One", "2@x", Some("1@x"), "2"), new()).await.unwrap();
    assert_eq!(first.thread_id, answer.thread_id);
    mail.import_email(alice, message("Two", "3@x", None, "3"), new()).await.unwrap();
    let start = mail.state(alice).await.unwrap();
    mail.destroy_mailbox(alice, old, true).await.unwrap();
    // RFC 8620, 5.2: never more than asked for.
    assert!(matches!(
        mail.changes(alice, ObjectType::Email, start, Some(2)).await,
        Err(MailError::CannotCalculateChanges)
    ));
    assert_eq!(mail.changes(alice, ObjectType::Email, start, Some(3)).await.unwrap().destroyed.len(), 3);
    // A thread whose emails all went in one change is gone, not changed.
    let threads = mail.changes(alice, ObjectType::Thread, start, None).await.unwrap();
    assert_eq!((threads.updated.len(), threads.destroyed.len()), (0, 2));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn garbage_waits_for_its_time_and_can_be_taken_back(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let tenant = setup.tenant;
    setup.blobs.put(tenant, "mail/x/kept", Bytes::from_static(b"kept")).await.unwrap();
    setup.blobs.put(tenant, "mail/x/left", Bytes::from_static(b"left")).await.unwrap();
    garbage::pending(&pool, tenant, "mail/x/kept").await.unwrap();
    garbage::pending(&pool, tenant, "mail/x/left").await.unwrap();
    let mut connection = pool.acquire().await.unwrap();
    assert!(garbage::keep(&mut connection, tenant, "mail/x/kept").await.unwrap());
    assert!(!garbage::keep(&mut connection, tenant, "mail/x/kept").await.unwrap(), "taken back once");
    // Not due yet.
    assert_eq!(garbage::collect(&pool, &setup.blobs, 10).await.unwrap(), 0);
    garbage::mark(&mut connection, tenant, "mail/x/left", Timestamp::now() - SignedDuration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(garbage::collect(&pool, &setup.blobs, 10).await.unwrap(), 1);
    assert!(setup.blobs.get(tenant, "mail/x/kept").await.is_ok());
    assert!(matches!(setup.blobs.get(tenant, "mail/x/left").await, Err(BlobError::NotFound)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn sieve_scripts_are_checked_and_one_is_active(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    assert!(matches!(mail.put_sieve_script(alice, "broken", "fileinto \"x\"", true).await, Err(MailError::Invalid(_))));
    mail.put_sieve_script(alice, "one", "keep;", true).await.unwrap();
    mail.put_sieve_script(alice, "two", "discard;", false).await.unwrap();
    let active = |scripts: Vec<kernoid_mail::SieveScript>| {
        scripts.into_iter().filter(|script| script.active).map(|script| script.name).collect::<Vec<_>>()
    };
    assert_eq!(active(mail.sieve_scripts(alice).await.unwrap()), ["one"]);
    mail.activate_sieve_script(alice, Some("two")).await.unwrap();
    assert_eq!(active(mail.sieve_scripts(alice).await.unwrap()), ["two"]);
    // Replacing a script keeps whether it is active.
    mail.put_sieve_script(alice, "two", "keep;", false).await.unwrap();
    assert_eq!(active(mail.sieve_scripts(alice).await.unwrap()), ["two"]);
    mail.activate_sieve_script(alice, None).await.unwrap();
    assert!(active(mail.sieve_scripts(alice).await.unwrap()).is_empty());
    assert!(matches!(mail.activate_sieve_script(alice, Some("three")).await, Err(MailError::NotFound(_))));
    mail.remove_sieve_script(alice, "one").await.unwrap();
    assert!(matches!(mail.remove_sieve_script(alice, "one").await, Err(MailError::NotFound(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn scripts_redirect_and_answer_through_the_queue(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let incoming = |id: &str| {
        Bytes::from(format!(
            "From: carol@other.example\r\nTo: alice@firma.example\r\nSubject: Hello\r\nMessage-ID: <{id}@other.example>\r\n\r\nHi\r\n"
        ))
    };
    let delivery = kernoid_mail::Delivery { from: "carol@other.example", to: "alice+in@firma.example", junk: false };
    let queued = || async {
        sqlx::query!(
            "SELECT r.address, m.envelope_from FROM outbound_recipients r JOIN outbound_messages m ON m.id = r.message_id
             ORDER BY m.created_at, r.address"
        )
        .fetch_all(&pool)
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.address, row.envelope_from))
        .collect::<Vec<_>>()
    };

    // A vacation reply goes once per sender within :days, from an empty envelope sender.
    mail.put_sieve_script(alice, "away", r#"require "vacation"; vacation :days 7 "Back on Monday.";"#, true)
        .await
        .unwrap();
    for id in ["v1", "v2"] {
        assert!(matches!(
            mail.deliver(alice, incoming(id), delivery).await.unwrap(),
            kernoid_mail::Delivered::Stored(_)
        ));
    }
    assert_eq!(queued().await, [("carol@other.example".to_owned(), String::new())]);

    // A redirect sends the message on and keeps no copy – with the original sender rewritten by SRS into an address
    // of the account's domain, which takes the bounce back to that sender.
    mail.put_sieve_script(alice, "forward", r#"redirect "alice@elsewhere.example";"#, true).await.unwrap();
    assert_eq!(mail.deliver(alice, incoming("r1"), delivery).await.unwrap(), kernoid_mail::Delivered::Discarded);
    let (to, srs) = queued().await[1].clone();
    assert_eq!(to, "alice@elsewhere.example");
    assert!(srs.starts_with("SRS0=") && srs.ends_with("=other.example=carol@firma.example"), "{srs}");
    match mail.resolve_recipient(&srs.to_lowercase()).await.unwrap() {
        kernoid_mail::Recipient::Forwarded { to, .. } => assert_eq!(to, "carol@other.example"),
        other => panic!("{other:?}"),
    }
    let forged = srs.replace("=other.example=", "=evil.example=").to_lowercase();
    assert!(matches!(mail.resolve_recipient(&forged).await.unwrap(), kernoid_mail::Recipient::Unknown));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn text_is_found_retention_empties_trash_and_mbox_round_trips(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    mail.ensure_account(alice).await.unwrap();
    let inbox = mail.mailbox_with_role(alice, Role::Inbox).await.unwrap();
    let trash = mail.mailbox_with_role(alice, Role::Trash).await.unwrap();
    let into =
        |mailbox| NewEmail { mailbox_ids: vec![mailbox], keywords: vec![keyword("$seen")], ..NewEmail::default() };
    let lunch =
        mail.import_email(alice, message("Plans", "a@x", None, "Lunch at the Brauhaus?"), into(inbox)).await.unwrap();
    let old = mail.import_email(alice, message("Old", "b@x", None, "Nothing to see"), into(trash)).await.unwrap();

    // Words and word beginnings, every word of the query, any case.
    assert_eq!(mail.search_text(alice, "brau").await.unwrap(), [lunch.id].into());
    assert_eq!(mail.search_text(alice, "LUNCH brauhaus").await.unwrap(), [lunch.id].into());
    assert!(mail.search_text(alice, "lunch nothing").await.unwrap().is_empty());
    assert!(mail.search_text(alice, "' | !").await.unwrap().is_empty());
    // An email stored before the index gets it from the worker.
    sqlx::query!("UPDATE emails SET body_search = NULL WHERE id = $1", lunch.id).execute(&pool).await.unwrap();
    assert!(mail.search_text(alice, "brauhaus").await.unwrap().is_empty());
    assert_eq!(mail.index_pending(100).await.unwrap(), 1);
    assert_eq!(mail.search_text(alice, "brauhaus").await.unwrap(), [lunch.id].into());

    // Retention: only what has been in the Trash longer than the tenant keeps it.
    assert_eq!(mail.apply_retention(100).await.unwrap(), 0);
    sqlx::query!("UPDATE tenants SET trash_retention_days = 30 WHERE id = $1", setup.tenant)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(mail.apply_retention(100).await.unwrap(), 0);
    sqlx::query!(
        "UPDATE email_mailboxes SET added_at = now() - interval '31 days' WHERE email_id = ANY($1)",
        &[old.id, lunch.id][..]
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(mail.apply_retention(100).await.unwrap(), 1);
    assert!(matches!(mail.email(alice, old.id).await, Err(MailError::NotFound(_))));
    assert!(mail.email(alice, lunch.id).await.is_ok(), "the inbox is kept");

    // mbox: exported with keywords, imported into another mailbox.
    let entries = mail.mailbox_entries(alice, inbox).await.unwrap();
    let mbox = mail.mbox_entry(alice, &entries[0]).await.unwrap();
    assert!(String::from_utf8_lossy(&mbox).starts_with("From alice@firma.example "));
    let archive = mail.mailbox_with_role(alice, Role::Archive).await.unwrap();
    let mut data = mbox.clone();
    data.extend_from_slice(b"From nobody Sat Oct 24 10:00:00 2026\nnot a message at all\n\n");
    let done = mail.import_mbox(alice, archive, &data).await.unwrap();
    assert_eq!(done.imported, 1);
    let imported = mail.mailbox_entries(alice, archive).await.unwrap();
    assert_eq!(imported[0].keywords, ["$seen"]);
    assert_eq!(imported[0].received_at, Timestamp::from_second(entries[0].received_at.as_second()).unwrap());
    let raw = mail.raw_email(alice, imported[0].email).await.unwrap();
    assert_eq!(raw, mail.raw_email(alice, lunch.id).await.unwrap(), "the message is as it was");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn only_accounts_with_mail_receive_it(pool: PgPool) {
    use kernoid_accounts::services::Service;
    use kernoid_mail::Recipient;
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    assert!(matches!(setup.mail.resolve_recipient("alice@firma.example").await.unwrap(), Recipient::Account { .. }));
    setup.identity.revoke_service(alice, Service::Mail, WHO).await.unwrap();
    assert!(matches!(setup.mail.resolve_recipient("alice@firma.example").await.unwrap(), Recipient::Unknown));
    setup.identity.grant_service(alice, Service::Mail, WHO).await.unwrap();
    assert!(matches!(setup.mail.resolve_recipient("alice@firma.example").await.unwrap(), Recipient::Account { .. }));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_vacation_response_answers_while_it_is_on(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let incoming = |from: &str, id: &str, extra: &str| {
        Bytes::from(format!(
            "From: {from}\r\nTo: alice@firma.example\r\nSubject: Hello\r\nMessage-ID: <{id}@other.example>\r\n{extra}\r\nHi\r\n"
        ))
    };
    let replies = || async {
        sqlx::query_scalar!("SELECT r.address FROM outbound_recipients r ORDER BY r.address")
            .fetch_all(&pool)
            .await
            .unwrap()
    };
    let deliver = |from: &'static str, id: &'static str, extra: &'static str, junk: bool| {
        let delivery = kernoid_mail::Delivery { from, to: "alice@firma.example", junk };
        mail.deliver(alice, incoming(from, id, extra), delivery)
    };
    assert_eq!(mail.vacation_response(alice).await.unwrap(), kernoid_mail::VacationResponse::default());

    // Off: no reply.
    deliver("carol@other.example", "a1", "", false).await.unwrap();
    assert!(replies().await.is_empty());

    // On, with the account's own script beside it: one reply per sender – not to junk, nor to automatic mail.
    mail.put_sieve_script(alice, "files", r#"require "fileinto"; keep;"#, true).await.unwrap();
    // Whole seconds: PostgreSQL keeps microseconds, and Linux's clock has nanoseconds.
    let now = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
    let vacation = kernoid_mail::VacationResponse {
        enabled: true,
        from_date: Some(now - jiff::SignedDuration::from_hours(1)),
        to_date: Some(now + jiff::SignedDuration::from_hours(24 * 3)),
        subject: Some("Away".into()),
        text_body: Some("Back on Monday.".into()),
        html_body: None,
    };
    mail.set_vacation_response(alice, &vacation).await.unwrap();
    assert_eq!(mail.vacation_response(alice).await.unwrap(), vacation);
    deliver("carol@other.example", "a2", "", false).await.unwrap();
    deliver("carol@other.example", "a3", "", false).await.unwrap();
    deliver("spam@other.example", "a4", "", true).await.unwrap();
    deliver("list@other.example", "a5", "Auto-Submitted: auto-generated\r\n", false).await.unwrap();
    assert_eq!(replies().await, ["carol@other.example"]);

    // Its dates hold, and they must make sense.
    let later = kernoid_mail::VacationResponse {
        from_date: Some(now + jiff::SignedDuration::from_hours(24)),
        ..vacation.clone()
    };
    mail.set_vacation_response(alice, &later).await.unwrap();
    deliver("dave@other.example", "a6", "", false).await.unwrap();
    assert_eq!(replies().await, ["carol@other.example"]);
    let backwards =
        kernoid_mail::VacationResponse { to_date: Some(now - jiff::SignedDuration::from_hours(24)), ..vacation };
    assert!(matches!(mail.set_vacation_response(alice, &backwards).await, Err(MailError::Invalid(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_account_keeps_its_trash_as_long_as_it_chooses_and_sends_from_its_address(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    mail.ensure_account(alice).await.unwrap();
    let trash = mail.mailbox_with_role(alice, Role::Trash).await.unwrap();
    let into = |mailbox| NewEmail { mailbox_ids: vec![mailbox], ..NewEmail::default() };
    let old = mail.import_email(alice, message("Old", "b@x", None, "Gone soon"), into(trash)).await.unwrap();
    sqlx::query!("UPDATE email_mailboxes SET added_at = now() - interval '10 days' WHERE email_id = $1", old.id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query!("UPDATE tenants SET trash_retention_days = 30 WHERE id = $1", setup.tenant)
        .execute(&pool)
        .await
        .unwrap();

    // The tenant's 30 days: kept.
    let settings = mail.settings(alice).await.unwrap();
    assert_eq!((settings.trash_retention_days, settings.tenant_trash_retention_days), (None, Some(30)));
    assert_eq!(mail.apply_retention(100).await.unwrap(), 0);
    // The account's own 7 days: gone.
    mail.set_settings(alice, Some(7), None, 0).await.unwrap();
    assert_eq!(mail.apply_retention(100).await.unwrap(), 1);
    assert!(matches!(mail.email(alice, old.id).await, Err(MailError::NotFound(_))));
    assert!(matches!(mail.set_settings(alice, Some(0), None, 0).await, Err(MailError::Invalid(_))));

    // Sending from: only an address the account may send from.
    let (_, own) = mail.account_addresses(alice).await.unwrap();
    let address = own[0].to_uppercase();
    mail.set_settings(alice, None, Some(&address), 10).await.unwrap();
    let settings = mail.settings(alice).await.unwrap();
    assert_eq!((settings.default_from, settings.undo_send_seconds), (Some(own[0].to_lowercase()), 10));
    assert!(matches!(mail.set_settings(alice, None, None, 31).await, Err(MailError::Invalid(_))));
    assert!(matches!(
        mail.set_settings(alice, None, Some("ceo@elsewhere.example"), 0).await,
        Err(MailError::Invalid(_))
    ));
    mail.set_settings(alice, None, None, 0).await.unwrap();
    assert_eq!(
        mail.settings(alice).await.unwrap(),
        kernoid_mail::MailSettings { tenant_trash_retention_days: Some(30), ..Default::default() }
    );

    // Names for the mailboxes one reaches – only those, for oneself.
    mail.set_mailbox_name(alice, alice, "  Privat  ").await.unwrap();
    assert_eq!(mail.settings(alice).await.unwrap().mailbox_names.get(&alice).map(String::as_str), Some("Privat"));
    assert!(matches!(mail.set_mailbox_name(alice, uuid::Uuid::now_v7(), "Fremd").await, Err(MailError::NotFound(_))));
    assert!(matches!(mail.set_mailbox_name(alice, alice, &"x".repeat(65)).await, Err(MailError::Invalid(_))));
    mail.set_mailbox_name(alice, alice, "").await.unwrap();
    assert!(mail.settings(alice).await.unwrap().mailbox_names.is_empty());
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

/// What a hold keeps goes nowhere for good (KPR 0020, 5.3), whatever way it is deleted; into the trash it may.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_keeps_emails(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let mail = &setup.mail;
    let import = async |account: Uuid, mailbox: Uuid, name: &str| {
        let new = NewEmail { mailbox_ids: vec![mailbox], ..NewEmail::default() };
        mail.import_email(account, message(name, &format!("{name}@firma.example"), None, "x"), new).await.unwrap().id
    };
    let named = async |name: &str| {
        mail.create_mailbox(alice, NewMailbox { name: name.into(), ..NewMailbox::default() }).await.unwrap()
    };
    let (case, other) = (named("Case").await, named("Other").await);
    let trash = mail.mailbox_with_role(alice, Role::Trash).await.unwrap();
    let (one, two) = (import(alice, case, "one").await, import(alice, case, "two").await);
    let free = import(alice, other, "free").await;
    let held = |result: kernoid_mail::Result<()>| assert!(matches!(result, Err(MailError::Held)), "{result:?}");

    // A mailbox: with what is in it, also after it left for the trash – and what never was in it is free.
    hold(&pool, alice, "object", &case.to_string()).await;
    held(mail.destroy_email(alice, one).await);
    held(mail.destroy_mailbox(alice, case, true).await);
    mail.set_mailboxes(alice, one, &[trash]).await.unwrap();
    held(mail.destroy_email(alice, one).await);
    held(mail.refuse_held(alice, &[free, one]).await);
    mail.move_to_mailbox(alice, &[two], case, trash).await.unwrap();
    mail.destroy_email(alice, free).await.unwrap();
    let uids = [1, 2].into();
    let removed = mail.remove_from_mailbox(alice, trash, &uids).await.unwrap();
    assert_eq!((removed.uids.len(), removed.held), (0, 2));
    // Nor does the retention of the trash take them.
    sqlx::query!("UPDATE tenants SET trash_retention_days = 1").execute(&pool).await.unwrap();
    sqlx::query!("UPDATE email_mailboxes SET added_at = now() - interval '9 days'").execute(&pool).await.unwrap();
    assert_eq!(mail.apply_retention(100).await.unwrap(), 0);
    // The hold over, they go – and nothing remembers what it had kept.
    lift(&pool).await;
    assert_eq!(kernoid_store::holds::forget_ended(&pool).await.unwrap(), 2);
    assert_eq!(mail.remove_from_mailbox(alice, trash, &uids).await.unwrap().uids.len(), 2);

    // A thread, all mail, and a person: the neighbour's goes.
    let (three, theirs) = (
        import(alice, other, "three").await,
        import(bob, mail.mailbox_with_role(bob, Role::Inbox).await.unwrap(), "four").await,
    );
    let thread =
        sqlx::query_scalar!("SELECT thread_id FROM emails WHERE id = $1", three).fetch_one(&pool).await.unwrap();
    hold(&pool, alice, "object", &thread.to_string()).await;
    held(mail.destroy_email(alice, three).await);
    lift(&pool).await;
    hold(&pool, alice, "subject", &alice.to_string()).await;
    held(mail.destroy_email(alice, three).await);
    held(mail.destroy_mailbox(alice, other, true).await);
    // One with nothing in it is no loss.
    mail.destroy_mailbox(alice, case, true).await.unwrap();
    mail.destroy_email(bob, theirs).await.unwrap();
    lift(&pool).await;
    hold(&pool, alice, "kind", "mail").await;
    held(mail.destroy_email(alice, three).await);
    lift(&pool).await;
    // Another kind, and a hold whose end has come.
    hold(&pool, alice, "kind", "files").await;
    sqlx::query!("UPDATE privacy_holds SET lifted_at = NULL, ends_at = now() WHERE covers_id = 'mail'")
        .execute(&pool)
        .await
        .unwrap();
    mail.destroy_email(alice, three).await.unwrap();
}

/// `$deleted` is a mark in a mailbox (KPR 0002, 11.2): no keyword of the email, whoever asks.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn deleted_is_no_keyword_of_the_email(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    mail.ensure_account(alice).await.unwrap();
    let inbox = mail.mailbox_with_role(alice, Role::Inbox).await.unwrap();
    let archive = mail.mailbox_with_role(alice, Role::Archive).await.unwrap();
    let new = NewEmail { mailbox_ids: vec![inbox, archive], ..NewEmail::default() };
    let email = mail.import_email(alice, message("Plans", "a@x", None, "Lunch?"), new).await.unwrap().id;
    let deleted = [keyword("$deleted")];
    for refused in [
        mail.set_keywords(alice, email, &deleted).await,
        mail.update_keywords(alice, email, &deleted, &[]).await,
        mail.update_keywords(alice, email, &[], &deleted).await,
    ] {
        assert!(matches!(refused, Err(MailError::Invalid(_))));
    }
    let state = mail.state(alice).await.unwrap();
    mail.update_flags(alice, inbox, email, &[keyword("$deleted"), keyword("$flagged")], &[], None).await.unwrap();
    assert_eq!(mail.email(alice, email).await.unwrap().keywords, ["$flagged"]);
    assert_eq!(mail.mailbox_entries(alice, inbox).await.unwrap()[0].keywords, ["$deleted", "$flagged"]);
    assert_eq!(mail.mailbox_entries(alice, archive).await.unwrap()[0].keywords, ["$flagged"]);
    // The keyword is for everybody to hear of, the mark for the sessions of its mailbox.
    let changes = mail.changes(alice, ObjectType::Email, state, None).await.unwrap();
    assert_eq!(changes.updated, [email]);
    let state = mail.state(alice).await.unwrap();
    mail.update_flags(alice, inbox, email, &[], &deleted, None).await.unwrap();
    assert!(mail.changes(alice, ObjectType::Email, state, None).await.unwrap().updated.is_empty());
    assert!(mail.mailbox_entries(alice, inbox).await.unwrap()[0].modseq > state);
    assert!(mail.mailbox_entries(alice, archive).await.unwrap()[0].modseq <= state);
    // Replacing the keywords, as JMAP does, leaves the mark.
    mail.update_flags(alice, inbox, email, &deleted, &[], None).await.unwrap();
    mail.set_keywords(alice, email, &[]).await.unwrap();
    assert_eq!(mail.mailbox_entries(alice, inbox).await.unwrap()[0].keywords, ["$deleted"]);
    let gone = mail.expunge(alice, archive, None).await.unwrap();
    assert!(gone.uids.is_empty());
    assert_eq!(mail.expunge(alice, inbox, None).await.unwrap().uids, [1]);
    assert!(mail.email(alice, email).await.is_ok(), "the copy in the archive stays");
    assert!(matches!(
        mail.update_flags(alice, inbox, email, &deleted, &[], None).await,
        Err(MailError::NotFound("the email"))
    ));
}

/// What was marked before 0.11 keeps the mark only where no other mailbox can have been meant.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "runs a migration's own statements")]
async fn old_marks_stay_only_where_they_were_certain(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    mail.ensure_account(alice).await.unwrap();
    let inbox = mail.mailbox_with_role(alice, Role::Inbox).await.unwrap();
    let archive = mail.mailbox_with_role(alice, Role::Archive).await.unwrap();
    let add = async |id: &str| {
        let new = NewEmail { mailbox_ids: vec![inbox], ..NewEmail::default() };
        mail.import_email(alice, message(id, id, None, "x"), new).await.unwrap().id
    };
    let old = add("old@x").await;
    let floor = mail.state(alice).await.unwrap();
    let (alone, both, moved, unmarked) = (add("a@x").await, add("b@x").await, add("c@x").await, add("d@x").await);
    // Read: its mailbox's counts changed, no other's.
    mail.update_keywords(alice, alone, &[keyword("$seen")], &[]).await.unwrap();
    mail.copy_to_mailbox(alice, &[both, moved], archive).await.unwrap();
    mail.update_flags(alice, inbox, moved, &[keyword("$deleted")], &[], None).await.unwrap();
    mail.expunge(alice, inbox, None).await.unwrap();

    // As the version before kept them.
    sqlx::raw_sql(
        "ALTER TABLE email_mailboxes DROP COLUMN deleted;
         ALTER TABLE emails DROP CONSTRAINT emails_deleted_is_no_keyword",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE emails SET keywords = keywords || '{$deleted}' WHERE id = ANY($1)")
        .bind(vec![old, alone, both, moved])
        .execute(&pool)
        .await
        .unwrap();
    // The journal no longer says where `old` came from.
    sqlx::query("UPDATE mail_accounts SET changes_floor = $1").bind(floor as i64).execute(&pool).await.unwrap();
    let before = mail.state(alice).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql(include_str!("../../kernoid-store/migrations/0180_deleted_per_mailbox.sql"))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let marked = async |mailbox| -> Vec<Uuid> {
        let entries = mail.mailbox_entries(alice, mailbox).await.unwrap();
        entries.into_iter().filter(|e| e.keywords.iter().any(|k| k == "$deleted")).map(|e| e.email).collect()
    };
    assert_eq!(marked(inbox).await, [alone]);
    assert!(marked(archive).await.is_empty());
    let mut changed = mail.changes(alice, ObjectType::Email, before, None).await.unwrap().updated;
    changed.sort();
    assert_eq!(changed, [old, alone, both, moved]);
    for entry in mail.mailbox_entries(alice, inbox).await.unwrap() {
        assert_eq!(entry.modseq > before, entry.email != unmarked);
    }
    mail.expunge(alice, inbox, None).await.unwrap();
    mail.expunge(alice, archive, None).await.unwrap();
    assert!(matches!(mail.email(alice, alone).await, Err(MailError::NotFound(_))));
    for kept in [old, both, moved] {
        mail.email(alice, kept).await.unwrap();
    }
}

/// How many emails lie in the inbox.
async fn in_inbox(mail: &Mail, account: Uuid) -> usize {
    let inbox = mail.mailbox_with_role(account, Role::Inbox).await.unwrap();
    let query = EmailQuery { in_mailbox: Some(inbox), ..EmailQuery::default() };
    mail.query(account, &query, 0, 100).await.unwrap().0.len()
}

/// Makes a table refuse what a check says, or everything again: a database that fails for a while.
#[allow(clippy::disallowed_methods, reason = "a table is changed under the store")]
async fn alter(pool: &PgPool, change: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("ALTER TABLE {change}"))).execute(pool).await.unwrap();
}

async fn queued(pool: &PgPool) -> Vec<(String, String)> {
    sqlx::query!("SELECT address, status FROM outbound_recipients ORDER BY address, status")
        .fetch_all(pool)
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.address, row.status))
        .collect()
}

/// A mail to oneself arrives, although its copy in Sent has the same Message-ID; what arrived before is a duplicate.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_mail_to_oneself_arrives(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let sent = mail.mailbox_with_role(alice, Role::Sent).await.unwrap();
    let raw = message("Note", "note@firma.example", None, "To myself.");
    let new = NewEmail { mailbox_ids: vec![sent], ..NewEmail::default() };
    mail.import_email(alice, raw.clone(), new).await.unwrap();
    let to = ["alice@firma.example".to_owned()];
    for _ in 0..2 {
        mail.send_now(alice, "alice@firma.example", &to, raw.clone(), SignedDuration::from_hours(1)).await.unwrap();
        assert_eq!(in_inbox(mail, alice).await, 1);
    }
}

/// What a script sends on is not lost when the queue fails, and not sent again when the delivery is tried again.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_redirect_goes_out_once_or_the_delivery_fails(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let delivery = kernoid_mail::Delivery { from: "carol@other.example", to: "alice@firma.example", junk: false };
    mail.put_sieve_script(alice, "on", r#"redirect "alice@elsewhere.example";"#, true).await.unwrap();
    let raw = message("Hello", "r1@other.example", None, "Hi");

    alter(&pool, "outbound_messages ADD CONSTRAINT broken CHECK (false) NOT VALID").await;
    let error = mail.deliver(alice, raw.clone(), delivery).await.unwrap_err();
    assert!(matches!(error, MailError::Store(_)), "{error}");
    alter(&pool, "outbound_messages DROP CONSTRAINT broken").await;
    assert_eq!(mail.deliver(alice, raw.clone(), delivery).await.unwrap(), kernoid_mail::Delivered::Discarded);
    let once = [("alice@elsewhere.example".to_owned(), "queued".to_owned())];
    assert_eq!(queued(&pool).await, once);
    assert_eq!(mail.deliver(alice, raw, delivery).await.unwrap(), kernoid_mail::Delivered::Duplicate);
    assert_eq!(queued(&pool).await, once);

    // With a copy kept: while there is no room for it, the message goes on once, not at every attempt.
    mail.put_sieve_script(alice, "both", r#"redirect "alice@elsewhere.example"; keep;"#, true).await.unwrap();
    setup.identity.set_mail_quota(alice, Some(10), WHO).await.unwrap();
    let raw = message("Again", "r2@other.example", None, "Hi");
    for _ in 0..2 {
        assert!(matches!(mail.deliver(alice, raw.clone(), delivery).await, Err(MailError::OverQuota)));
    }
    assert_eq!(queued(&pool).await.len(), 2);
    setup.identity.set_mail_quota(alice, None, WHO).await.unwrap();
    assert!(matches!(mail.deliver(alice, raw, delivery).await.unwrap(), kernoid_mail::Delivered::Stored(_)));
    assert_eq!((queued(&pool).await.len(), in_inbox(mail, alice).await), (2, 1));
}

/// A held submission of `from` that is due; without an `id` its message has none.
async fn held(mail: &Mail, pool: &PgPool, account: Uuid, from: &str, to: &[&str], id: &str) -> Uuid {
    let submission = Uuid::now_v7();
    let mut raw = message("Held", id, None, "Later.");
    if id.is_empty() {
        raw = String::from_utf8(raw.to_vec()).unwrap().replace("Message-ID: <>\r\n", "").into();
    }
    mail.hold(account, submission, raw).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    assert!(mail.keep_held(&mut tx, account, submission).await.unwrap());
    let recipients: Vec<String> = to.iter().map(|to| (*to).to_owned()).collect();
    sqlx::query!(
        "INSERT INTO email_submissions (id, account_id, email_id, identity_id, envelope_from, recipients, send_at, undo_status)
         VALUES ($1, $2, $1, 'x', $3, $4, now() - interval '1 second', 'pending')",
        submission,
        account,
        from,
        &recipients,
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    submission
}

async fn status(pool: &PgPool, submission: Uuid) -> String {
    sqlx::query_scalar!("SELECT undo_status FROM email_submissions WHERE id = $1", submission)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A held email goes to everybody who can get it; the sender is told who cannot.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_held_email_goes_to_the_recipients_that_are_left(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let full = setup.account("full").await;
    setup.identity.set_mail_quota(full, Some(10), WHO).await.unwrap();
    let mail = &setup.mail;
    let to = ["bob@firma.example", "full@firma.example", "gone@firma.example", "carol@remote.example"];
    let id = held(mail, &pool, alice, "alice@firma.example", &to, "h1@firma.example").await;
    assert!(mail.release(id).await.unwrap());
    assert_eq!(status(&pool, id).await, "final");
    assert_eq!(in_inbox(mail, bob).await, 1);
    let state = |address: &str, status: &str| (address.to_owned(), status.to_owned());
    assert_eq!(
        queued(&pool).await,
        [
            state("carol@remote.example", "queued"),
            state("full@firma.example", "failed"),
            state("gone@firma.example", "failed")
        ]
    );
}

/// Object storage that does not answer keeps a held email waiting; only one whose content is gone is given up, and the
/// sender told.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_held_email_waits_for_the_storage(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let keys = Arc::new(TenantKeys::with_main_keys(pool.clone(), MainKeys::new(Key::random().unwrap(), Vec::new())));
    let blobs = BlobStore::in_database(pool.clone(), keys);
    let mail = Mail::new(pool.clone(), blobs.clone(), Limits::default());
    let id = held(&mail, &pool, alice, "alice@firma.example", &["bob@firma.example"], "h1@firma.example").await;
    alter(&pool, "blob_objects RENAME TO away").await;
    assert!(matches!(mail.release(id).await, Err(MailError::Blob(_))));
    assert_eq!(status(&pool, id).await, "pending");
    alter(&pool, "away RENAME TO blob_objects").await;
    assert!(mail.release(id).await.unwrap());
    assert_eq!((status(&pool, id).await.as_str(), in_inbox(&mail, bob).await), ("final", 1));

    let lost = held(&mail, &pool, alice, "alice@firma.example", &["bob@firma.example"], "h2@firma.example").await;
    blobs.delete(setup.tenant, &format!("submissions/{lost}")).await.unwrap();
    assert!(mail.release(lost).await.unwrap());
    assert_eq!(status(&pool, lost).await, "final");
    assert_eq!(queued(&pool).await, [("bob@firma.example".to_owned(), "failed".to_owned())]);
}

/// Whoever sends a held email may stop at any point: what is queued and the record that it was sent come together, and
/// who has it already skips it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_held_email_tried_again_goes_out_once(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let mail = &setup.mail;
    let to = ["bob@firma.example", "carol@remote.example"];
    // Without a Message-ID, by which a delivery is known.
    let id = held(mail, &pool, alice, "alice@firma.example", &to, "").await;
    alter(&pool, "email_submissions ADD CONSTRAINT stopped CHECK (undo_status <> 'final')").await;
    assert!(mail.release(id).await.is_err());
    assert_eq!((in_inbox(mail, bob).await, queued(&pool).await.len()), (1, 0));
    alter(&pool, "email_submissions DROP CONSTRAINT stopped").await;
    assert!(mail.release(id).await.unwrap());
    assert_eq!((in_inbox(mail, bob).await, queued(&pool).await.len()), (1, 1));
    assert_eq!(status(&pool, id).await, "final");
    assert!(!mail.release(id).await.unwrap());
}

/// A held email that cannot be sent for now keeps those after it from nothing.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_held_email_that_fails_holds_up_no_other(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let bob = setup.account("bob").await;
    let carol = setup.account("carol").await;
    let mail = &setup.mail;
    alter(&pool, &format!("emails ADD CONSTRAINT broken CHECK (account_id <> '{bob}')")).await;
    let first = held(mail, &pool, alice, "alice@firma.example", &["bob@firma.example"], "h1@firma.example").await;
    let second = held(mail, &pool, alice, "alice@firma.example", &["carol@firma.example"], "h2@firma.example").await;
    assert_eq!(mail.release_held(10).await.unwrap(), 1);
    assert_eq!((status(&pool, first).await, status(&pool, second).await), ("pending".into(), "final".into()));
    assert_eq!(in_inbox(mail, carol).await, 1);
    assert!(mail.release_held(10).await.is_err());
    alter(&pool, "emails DROP CONSTRAINT broken").await;
    assert_eq!(mail.release_held(10).await.unwrap(), 1);
    assert_eq!(in_inbox(mail, bob).await, 1);
}

/// Nothing a message contains keeps it from being stored: too many words for the index, NUL, ids of any length and
/// number.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_a_message_contains_never_keeps_it_out(pool: PgPool) {
    let setup = setup(pool.clone(), Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let delivery = kernoid_mail::Delivery { from: "carol@other.example", to: "alice@firma.example", junk: false };
    let words: String =
        (0..40_000u64).map(|n| format!("{:016x}.{n:x}.example\r\n", n.wrapping_mul(0x9e37_79b9_7f4a_7c15))).collect();
    let long: String = (0..600u64).map(|n| format!("{:016x}", n.wrapping_mul(0x9e37_79b9_7f4a_7c15))).collect();
    let many: String = (0..5000).map(|n| format!(" <{n}@other.example>\r\n")).collect();
    let messages = [
        ("words", message("Report", "w1@other.example", None, &format!("firstword\r\n{words}"))),
        ("nul", message("a\0b =?utf-8?q?c=00d?=", "n1@other.example", None, "zero\0byte")),
        ("long", message("Long", &format!("{long}@other.example"), Some(&format!("{long}1@other.example")), "Hi")),
        (
            "many",
            Bytes::from(format!(
                "From: c@other.example\r\nMessage-ID: <m1@other.example>\r\nReferences:{many}\r\nHi\r\n"
            )),
        ),
    ];
    for (what, raw) in messages {
        let delivered = mail.deliver(alice, raw.clone(), delivery).await;
        let Ok(kernoid_mail::Delivered::Stored(stored)) = delivered else { panic!("{what}: {delivered:?}") };
        assert_eq!(mail.raw_email(alice, stored.id).await.unwrap(), raw, "{what}");
        assert_eq!(mail.deliver(alice, raw, delivery).await.unwrap(), kernoid_mail::Delivered::Duplicate, "{what}");
    }
    assert_eq!(in_inbox(mail, alice).await, 4);
    assert_eq!(mail.search_text(alice, "firstword").await.unwrap().len(), 1, "found by the words that had room");
    let subjects = sqlx::query_scalar!(r#"SELECT subject AS "subject!" FROM emails WHERE subject LIKE 'a%'"#);
    assert_eq!(subjects.fetch_one(&pool).await.unwrap(), "ab c d");

    // The same for what was stored before there was an index.
    sqlx::query!("UPDATE emails SET body_search = NULL").execute(&pool).await.unwrap();
    assert_eq!(mail.index_pending(100).await.unwrap(), 4);
    assert_eq!(mail.search_text(alice, "firstword").await.unwrap().len(), 1);
    assert_eq!(mail.index_pending(100).await.unwrap(), 0);

    // And for whatever else the database refuses for what it is: the message is kept, without what was read of it.
    alter(&pool, "emails ADD COLUMN odd int GENERATED ALWAYS AS (CASE WHEN subject = 'Odd' THEN length(subject) / (length(subject) - 3) END) STORED").await;
    let raw = message("Odd", "o1@other.example", None, "Hi");
    let kernoid_mail::Delivered::Stored(stored) = mail.deliver(alice, raw.clone(), delivery).await.unwrap() else {
        panic!("not stored")
    };
    assert_eq!(mail.raw_email(alice, stored.id).await.unwrap(), raw);
}

/// A name no mailbox may have, made of what the message says, is an error of the script: the message is kept.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_script_that_names_an_impossible_mailbox_keeps_the_message(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let mail = &setup.mail;
    let delivery = kernoid_mail::Delivery { from: "carol@other.example", to: "alice@firma.example", junk: false };
    let script = r#"require ["fileinto", "mailbox", "variables"];
if header :matches "Subject" "*" { fileinto :create "Lists/${1}"; }"#;
    mail.put_sieve_script(alice, "lists", script, true).await.unwrap();
    for (n, subject) in ["/x", &"y".repeat(300), "a//b"].into_iter().enumerate() {
        let raw = message(subject, &format!("s{n}@other.example"), None, "Hi");
        assert!(
            matches!(mail.deliver(alice, raw, delivery).await, Ok(kernoid_mail::Delivered::Stored(_))),
            "{subject}"
        );
        assert_eq!(in_inbox(mail, alice).await, n + 1);
    }
}

/// What a person uploads to an account takes no more room than four of the largest uploads, and a gigabyte at least; their
/// oldest go, except what a file took of them, and nobody else's.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn old_uploads_make_room_for_new_ones(pool: PgPool) {
    use kernoid_mail::UPLOAD_ROOM;
    use kernoid_store::garbage;
    let setup = setup(pool.clone(), Limits::default()).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let mail = &setup.mail;
    let upload = async |uploader, largest: u64| {
        let content = futures_util::stream::iter([Ok::<_, std::convert::Infallible>(Bytes::from(vec![b'x'; 100]))]);
        let id = mail.put_upload(alice, uploader, "text/plain", content, largest).await?.0;
        // As if it were as large as it may be.
        sqlx::query!("UPDATE jmap_uploads SET size = $2 WHERE id = $1", id, largest as i64)
            .execute(&pool)
            .await
            .unwrap();
        Ok::<_, MailError>(id)
    };
    let largest = UPLOAD_ROOM / 2;
    // What Bob uploads to Alice's account is his: she neither finds it nor makes it go.
    let other = upload(bob, largest).await.unwrap();
    let mut made = Vec::new();
    for _ in 0..4 {
        made.push(upload(alice, largest).await.unwrap());
    }
    // A file takes the second one.
    let part = |id: Uuid| format!("upload/{alice}/{id}/0");
    assert!(garbage::keep(&mut pool.acquire().await.unwrap(), setup.tenant, &part(made[1])).await.unwrap());
    for id in &made {
        mail.upload_info(alice, alice, *id).await.unwrap();
    }
    for _ in 0..2 {
        made.push(upload(alice, largest).await.unwrap());
    }
    // One that is too large takes no room.
    assert!(matches!(upload(alice, 99).await, Err(MailError::TooLarge { limit: 99 })));
    for (n, id) in made.iter().enumerate() {
        assert_eq!(mail.upload_info(alice, alice, *id).await.is_ok(), n >= 2, "{n}");
    }
    mail.upload_info(alice, bob, other).await.unwrap();
    assert!(mail.upload_info(alice, alice, other).await.is_err());
    while garbage::collect(&pool, &setup.blobs, 100).await.unwrap() > 0 {}
    assert!(setup.blobs.get(setup.tenant, &part(made[0])).await.is_err());
    for id in &made[1..] {
        setup.blobs.get(setup.tenant, &part(*id)).await.unwrap();
    }
    // Where the largest upload is small, there is room for a gigabyte.
    for _ in 0..12 {
        upload(bob, 100).await.unwrap();
    }
    mail.upload_info(alice, bob, other).await.unwrap();
}

/// Upload sessions (KPR 0005, 5.1): what is under way has its room, goes as a whole or not at all, and leaves nothing.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn upload_sessions_have_their_room(pool: PgPool) {
    use kernoid_mail::{MAX_UPLOAD_SESSIONS, SessionError, UPLOAD_ROOM};
    use kernoid_store::{garbage, parts::PART_SIZE};
    let setup = setup(pool.clone(), Limits::default()).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let mail = &setup.mail;
    // Room for four of the largest; three quarters of it for sessions.
    let largest = UPLOAD_ROOM / 4;
    let open = async |uploader, size| mail.open_upload_session(alice, uploader, "video/mp4", size, largest).await;
    let quiet = async |id: Uuid, minutes: i32| {
        sqlx::query!(
            "UPDATE upload_sessions SET expires_at = expires_at - make_interval(mins => $2) WHERE id = $1",
            id,
            minutes
        )
        .execute(&pool)
        .await
        .unwrap();
    };
    let ids = async |uploader| -> Vec<Uuid> {
        mail.upload_sessions(alice, uploader).await.unwrap().into_iter().map(|session| session.id).collect()
    };
    assert!(matches!(open(alice, largest + 1).await, Err(SessionError::TooLarge { .. })));

    // Uploads make room for a session, not the other way round: one that is large leaves the sessions alone.
    let content =
        |n: usize| futures_util::stream::iter([Ok::<_, std::convert::Infallible>(Bytes::from(vec![b'x'; n]))]);
    let old = mail.put_upload(alice, alice, "text/plain", content(100), largest).await.unwrap().0;
    sqlx::query!("UPDATE jmap_uploads SET size = $1", UPLOAD_ROOM as i64 / 2).execute(&pool).await.unwrap();
    let first = open(alice, largest).await.unwrap();
    let second = open(alice, largest).await.unwrap();
    mail.upload_info(alice, alice, old).await.unwrap();
    let third = open(alice, largest).await.unwrap();
    assert!(mail.upload_info(alice, alice, old).await.is_err(), "the upload went for the third session");
    let new = mail.put_upload(alice, alice, "text/plain", content(100), largest).await.unwrap().0;
    mail.upload_info(alice, alice, new).await.unwrap();
    assert_eq!(ids(alice).await, [third.id, second.id, first.id]);

    // A fourth waits for room; another person has their own.
    assert!(matches!(open(alice, 1).await, Err(SessionError::NoRoom)));
    let others = open(bob, largest).await.unwrap();
    assert_eq!(ids(bob).await, [others.id]);
    // One nobody touched for an hour goes, as a whole; a part keeps another alive.
    let part = Bytes::from(vec![b'a'; PART_SIZE]);
    mail.put_upload_session_part(alice, alice, first.id, 0, part.clone()).await.unwrap();
    mail.put_upload_session_part(alice, alice, second.id, 0, part.clone()).await.unwrap();
    quiet(first.id, 61).await;
    quiet(second.id, 50).await;
    let fourth = open(alice, 1).await.unwrap();
    assert_eq!(ids(alice).await, [fourth.id, third.id, second.id]);
    let late = mail.put_upload_session_part(alice, alice, first.id, 1, part.clone()).await;
    assert!(matches!(late, Err(SessionError::NotFound)));
    // What was stored of it is garbage within the hour.
    let due = async |id: Uuid, minutes: i32| {
        sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!" FROM blob_garbage
               WHERE starts_with(key, $1) AND due_at < now() + make_interval(mins => $2)"#,
            format!("upload/{alice}/{id}/"),
            minutes,
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!((due(first.id, 50).await, due(first.id, 61).await), (0, 1));
    // That of an open session waits longer than the session, however old it gets.
    let deadline = 24 * 60;
    assert_eq!(due(second.id, deadline).await, 0);
    sqlx::query!("UPDATE upload_sessions SET garbage_at = now() + interval '1 hour' WHERE id = $1", second.id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query!(
        "UPDATE blob_garbage SET due_at = now() + interval '1 hour' WHERE key LIKE $1",
        format!("%{}%", second.id)
    )
    .execute(&pool)
    .await
    .unwrap();
    mail.put_upload_session_part(alice, alice, second.id, 1, part.clone()).await.unwrap();
    assert_eq!((due(second.id, deadline).await, due(second.id, 3 * deadline).await), (0, 2));

    // Expired sessions are gone, and the worker removes them.
    quiet(second.id, 24 * 60).await;
    assert_eq!(ids(alice).await, [fourth.id, third.id]);
    assert!(matches!(mail.finish_upload_session(alice, alice, second.id, largest).await, Err(SessionError::NotFound)));
    assert_eq!(mail.prune_uploads().await.unwrap(), 1);
    assert_eq!(due(second.id, 61).await, 2);
    sqlx::query!("UPDATE blob_garbage SET due_at = now() WHERE due_at < now() + interval '61 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    while garbage::collect(&pool, &setup.blobs, 100).await.unwrap() > 0 {}
    for (id, n) in [(first.id, 0), (second.id, 0), (second.id, 1)] {
        assert!(setup.blobs.get(setup.tenant, &format!("upload/{alice}/{id}/{n}")).await.is_err());
    }

    // No more than so many at once.
    assert!(mail.close_upload_session(alice, alice, third.id).await.unwrap());
    assert!(!mail.close_upload_session(alice, alice, third.id).await.unwrap());
    assert!(!mail.close_upload_session(alice, alice, others.id).await.unwrap(), "another person's");
    for _ in 1..MAX_UPLOAD_SESSIONS {
        open(alice, 1).await.unwrap();
    }
    assert!(matches!(open(alice, 1).await, Err(SessionError::TooMany)));
}

/// Whatever is written for a part of a session is the same, and what is finished is what was sent, uncopied.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_upload_session_becomes_an_upload(pool: PgPool) {
    use kernoid_mail::SessionError;
    use kernoid_store::{garbage, parts::PART_SIZE};
    let setup = setup(pool.clone(), Limits::default()).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let mail = &setup.mail;
    let largest = 100 * PART_SIZE as u64;
    let whole: Vec<u8> = (0..PART_SIZE * 2 + 5).map(|n| (n / 1000 % 251) as u8).collect();
    let part = |n: usize| Bytes::copy_from_slice(&whole[n * PART_SIZE..whole.len().min((n + 1) * PART_SIZE)]);
    let session = mail.open_upload_session(alice, alice, "video/mp4", whole.len() as u64, largest).await.unwrap();
    let id = session.id;
    let put = async |uploader, n: u32, content| mail.put_upload_session_part(alice, uploader, id, n, content).await;
    // In any order, at once, and twice.
    let (last, first) = tokio::join!(put(alice, 2, part(2)), put(alice, 0, part(0)));
    last.unwrap();
    first.unwrap();
    put(alice, 0, part(0)).await.unwrap();
    assert!(matches!(put(alice, 0, part(1)).await, Err(SessionError::OtherContent)));
    assert!(matches!(put(alice, 2, part(1)).await, Err(SessionError::WrongSize { expected: 5, .. })));
    assert!(matches!(put(alice, 3, part(2)).await, Err(SessionError::NoPart(3))));
    assert!(matches!(put(bob, 1, part(1)).await, Err(SessionError::NotFound)));
    assert_eq!(mail.upload_sessions(alice, alice).await.unwrap()[0].received, [0, 2]);
    assert!(mail.upload_sessions(alice, bob).await.unwrap().is_empty());
    let finish = async |uploader| mail.finish_upload_session(alice, uploader, id, largest).await;
    assert!(matches!(finish(alice).await, Err(SessionError::Incomplete { missing: 1 })));
    // Named, and never stored: a request that broke off. The same content may come again, no other.
    put(alice, 1, part(1)).await.unwrap();
    sqlx::query!("UPDATE upload_session_parts SET stored = false WHERE number = 1").execute(&pool).await.unwrap();
    assert!(matches!(finish(alice).await, Err(SessionError::Incomplete { missing: 1 })));
    assert!(matches!(put(alice, 1, part(0)).await, Err(SessionError::OtherContent)));
    put(alice, 1, part(1)).await.unwrap();
    assert!(matches!(finish(bob).await, Err(SessionError::NotFound)));

    // Two at once, and once more: one upload.
    let done = (id, "video/mp4".to_owned(), whole.len() as u64);
    let (one, two) = tokio::join!(finish(alice), finish(alice));
    assert_eq!((one.unwrap(), two.unwrap()), (done.clone(), done.clone()));
    assert_eq!(finish(alice).await.unwrap(), done);
    assert!(mail.upload_sessions(alice, alice).await.unwrap().is_empty());
    assert!(matches!(put(alice, 0, part(0)).await, Err(SessionError::NotFound)));
    let upload = mail.upload_info(alice, alice, id).await.unwrap();
    let (prefix, stored) = upload.parts.unwrap();
    assert_eq!((stored.parts, stored.size), (3, whole.len() as u64));
    assert_eq!(stored.sha256, <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(&whole)));
    // A file takes the parts as they are, and nothing collects them.
    assert!(kernoid_store::parts::keep(&mut pool.acquire().await.unwrap(), setup.tenant, &prefix, 3).await.unwrap());
    sqlx::query!("UPDATE blob_garbage SET due_at = now()").execute(&pool).await.unwrap();
    while garbage::collect(&pool, &setup.blobs, 100).await.unwrap() > 0 {}
    let read = kernoid_store::parts::read_all(&setup.blobs, setup.tenant, &prefix, 3, stored.size).await.unwrap();
    assert!(read[..] == whole[..]);

    // Nothing is an upload, too.
    let empty = mail.open_upload_session(alice, alice, "text/plain", 0, largest).await.unwrap().id;
    assert_eq!(mail.finish_upload_session(alice, alice, empty, largest).await.unwrap().2, 0);
}
