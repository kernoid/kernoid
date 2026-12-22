// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications against PostgreSQL – as a program takes them in, with recipients of its own, a mailer and a pusher
//! that record what they are given; set `DATABASE_URL` as for the other crates' tests.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use futures_util::future::BoxFuture;
use jiff::{SignedDuration, Timestamp};
use kernoid_platform::notify::{
    Cadence, Channel, Content, DeliveryState, InboxQuery, KindSpec, Limits, MailFailure, Mailer, Mark, NewContent,
    NewNotice, Notify, NotifyError, Pusher, RecipientInfo, Recipients, SealedForm, Sealer, Setting, Texts, Urgency,
};
use sqlx::PgPool;
use uuid::Uuid;

const PROGRAM: &str = "approvals";

struct People;

impl Recipients for People {
    fn lookup<'a>(&'a self, recipient: &'a str) -> BoxFuture<'a, Result<Option<RecipientInfo>, String>> {
        Box::pin(async move {
            Ok(match recipient {
                "alice" | "bob" => Some(RecipientInfo {
                    tenant: Some(Uuid::nil()),
                    address: Some(format!("{recipient}@firma.example")),
                    languages: vec![if recipient == "bob" { "de".into() } else { "en".into() }],
                    origin: Some("https://login.firma.example".into()),
                    inbox: Some("https://login.firma.example/app/#/notifications".into()),
                }),
                "carol" => Some(RecipientInfo { languages: vec!["en".into()], ..RecipientInfo::default() }),
                _ => None,
            })
        })
    }
}

/// Seals by reversing and prefixing the bytes: enough to see that the table never holds the text as it came.
struct Reverse;

impl Sealer for Reverse {
    fn seal<'a>(&'a self, _: Option<Uuid>, _: Uuid, plain: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let mut out = b"sealed:".to_vec();
            out.extend(plain.iter().rev());
            Ok(out)
        })
    }
    fn open<'a>(&'a self, _: Option<Uuid>, _: Uuid, sealed: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let rest = sealed.strip_prefix(b"sealed:").ok_or("not sealed")?;
            Ok(rest.iter().rev().copied().collect())
        })
    }
}

#[derive(Default)]
struct Outbox {
    mails: Mutex<Vec<(String, String)>>,
    fail: Mutex<Option<MailFailure>>,
}

impl Mailer for Outbox {
    fn send<'a>(
        &'a self,
        _: Option<Uuid>,
        _: &'a str,
        to: &'a str,
        raw: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), MailFailure>> {
        Box::pin(async move {
            if let Some(failure) = self.fail.lock().unwrap().clone() {
                return Err(failure);
            }
            self.mails.lock().unwrap().push((to.to_owned(), String::from_utf8(raw).unwrap()));
            Ok(())
        })
    }
}

#[derive(Default)]
struct Devices(Mutex<Vec<(String, String, Urgency)>>);

impl Pusher for Devices {
    fn push<'a>(&'a self, recipient: &'a str, state: &'a str, urgency: Urgency) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0.lock().unwrap().push((recipient.to_owned(), state.to_owned(), urgency));
            Ok(())
        })
    }
}

struct Setup {
    notify: Notify,
    pool: PgPool,
    outbox: Arc<Outbox>,
    devices: Arc<Devices>,
}

fn kind(name: &str, channels: &[Channel]) -> KindSpec {
    KindSpec {
        name: name.into(),
        channels: channels.iter().copied().collect(),
        delivery: Cadence::Now,
        urgency: Urgency::Normal,
        may_be_mandatory: true,
        security: false,
        group: [("en".into(), "{n} approvals are waiting".into()), ("de".into(), "{n} Freigaben warten".into())].into(),
    }
}

async fn setup(pool: PgPool, limits: Limits) -> Setup {
    let outbox = Arc::new(Outbox::default());
    let devices = Arc::new(Devices::default());
    let notify = Notify::new(pool.clone(), Arc::new(People), Arc::new(Reverse))
        .with_mail(outbox.clone(), "notices@firma.example".into())
        .with_push(devices.clone())
        .with_limits(limits);
    notify
        .declare(
            PROGRAM,
            "Approvals",
            &[kind("approval.waiting", &[Channel::Push, Channel::Mail]), kind("report.ready", &[Channel::Mail])],
            false,
        )
        .await
        .unwrap();
    Setup { notify, pool, outbox, devices }
}

fn texts(title: &str) -> NewContent {
    let english = Texts { title: title.into(), text: format!("{title} – details"), actions: vec![] };
    let german = Texts { title: format!("{title} (de)"), text: String::new(), actions: vec![] };
    NewContent::Texts {
        texts: [("en".to_owned(), english), ("de".to_owned(), german)].into(),
        link: Some("https://approvals.firma.example/1".into()),
    }
}

fn notice(recipient: &str, kind: &str, subject: &str, title: &str) -> NewNotice {
    NewNotice {
        recipient: recipient.into(),
        program: PROGRAM.into(),
        kind: kind.into(),
        subject: subject.into(),
        urgency: None,
        content: texts(title),
        expires: None,
    }
}

impl Setup {
    async fn send(&self, notice: NewNotice) -> Result<Uuid, NotifyError> {
        let mut tx = self.pool.begin().await.unwrap();
        let id = self.notify.send(&mut tx, notice).await?;
        tx.commit().await.unwrap();
        Ok(id)
    }

    fn mails(&self) -> Vec<(String, String)> {
        self.outbox.mails.lock().unwrap().clone()
    }
}

fn later(minutes: i64) -> Timestamp {
    Timestamp::now() + SignedDuration::from_mins(minutes)
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_notice_lands_in_the_inbox_sealed_and_goes_out(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let id = s.send(notice("alice", "approval.waiting", "invoice:7", "Invoice 7 waits")).await.unwrap();
    // The table holds the content sealed.
    let stored =
        sqlx::query_scalar!("SELECT content FROM notify_notices WHERE id = $1", id).fetch_one(&s.pool).await.unwrap();
    assert!(stored.starts_with(b"sealed:"));
    assert!(!String::from_utf8_lossy(&stored).contains("Invoice 7"));
    let found = s.notify.get("alice", Some(&[id])).await.unwrap();
    assert_eq!(found.len(), 1);
    let Content::Plain { title, link, .. } = &found[0].content else { panic!("plain") };
    assert_eq!(title, "Invoice 7 waits");
    assert_eq!(link.as_deref(), Some("https://approvals.firma.example/1"));
    assert_eq!(found[0].delivery[&Channel::Mail], DeliveryState::Waiting);
    // Others do not see it.
    assert!(s.notify.get("bob", Some(&[id])).await.unwrap().is_empty());

    let round = s.notify.deliver_due(Timestamp::now()).await.unwrap();
    assert_eq!((round.pushed, round.mailed), (1, 1));
    let pushes = s.devices.0.lock().unwrap().clone();
    assert_eq!(pushes[0].0, "alice");
    let mails = s.mails();
    assert_eq!(mails[0].0, "alice@firma.example");
    assert!(mails[0].1.contains("Subject: Invoice 7 waits"));
    assert!(mails[0].1.contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click"));
    let found = s.notify.get("alice", Some(&[id])).await.unwrap();
    assert_eq!(found[0].delivery[&Channel::Mail], DeliveryState::Sent);
    // Nothing is sent twice.
    assert_eq!(s.notify.deliver_due(Timestamp::now()).await.unwrap(), Default::default());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn texts_follow_the_recipients_language(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let id = s.send(notice("bob", "approval.waiting", "invoice:7", "Rechnung")).await.unwrap();
    let found = s.notify.get("bob", Some(&[id])).await.unwrap();
    assert_eq!(found[0].language, "de");
    let Content::Plain { title, .. } = &found[0].content else { panic!("plain") };
    assert_eq!(title, "Rechnung (de)");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_is_refused(pool: PgPool) {
    let s = setup(pool, Limits { mails_per_hour: 20, notices_per_day: 2 }).await;
    assert!(matches!(s.send(notice("alice", "nothing.declared", "x:1", "x")).await, Err(NotifyError::UnknownKind(_))));
    assert!(matches!(
        s.send(notice("nobody", "approval.waiting", "x:1", "x")).await,
        Err(NotifyError::UnknownRecipient)
    ));
    let mut no_english = notice("alice", "approval.waiting", "x:1", "x");
    no_english.content = NewContent::Texts { texts: BTreeMap::new(), link: None };
    assert!(matches!(s.send(no_english).await, Err(NotifyError::Invalid(_))));
    let mut plain_http = notice("alice", "approval.waiting", "x:1", "x");
    if let NewContent::Texts { link, .. } = &mut plain_http.content {
        *link = Some("http://approvals.firma.example/1".into());
    }
    assert!(matches!(s.send(plain_http).await, Err(NotifyError::Invalid(_))));
    // A program declares no security kinds.
    let security = KindSpec { security: true, ..kind("login.new", &[]) };
    assert!(s.notify.declare(PROGRAM, "Approvals", &[security], false).await.is_err());
    // At most `notices_per_day` notices of one program to one recipient.
    s.send(notice("alice", "approval.waiting", "x:1", "x")).await.unwrap();
    s.send(notice("alice", "approval.waiting", "x:2", "x")).await.unwrap();
    assert!(matches!(s.send(notice("alice", "approval.waiting", "x:3", "x")).await, Err(NotifyError::TooMany)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_undelivered_notice_is_replaced(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let first = s.send(notice("alice", "approval.waiting", "invoice:7", "First")).await.unwrap();
    let mut urgent = notice("alice", "approval.waiting", "invoice:7", "Second");
    urgent.urgency = Some(Urgency::High);
    let second = s.send(urgent).await.unwrap();
    assert_eq!(first, second);
    let again = s.send(notice("alice", "approval.waiting", "invoice:7", "Third")).await.unwrap();
    assert_eq!(first, again);
    let found = s.notify.get("alice", None).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].urgency, Urgency::High, "the higher urgency stays");
    let Content::Plain { title, .. } = &found[0].content else { panic!("plain") };
    assert_eq!(title, "Third");
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    assert_eq!(s.mails().len(), 1);
    // Delivered, a notice of the same subject is a new one.
    let next = s.send(notice("alice", "approval.waiting", "invoice:7", "Fourth")).await.unwrap();
    assert_ne!(next, first);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn one_click_switches_that_kinds_mail_off(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    s.send(notice("alice", "approval.waiting", "invoice:1", "One")).await.unwrap();
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    let mail = s.mails()[0].1.clone();
    let start = mail.find("List-Unsubscribe: <").unwrap() + "List-Unsubscribe: <".len();
    let url = &mail[start..start + mail[start..].find('>').unwrap()];
    let token = url.strip_prefix("https://login.firma.example/notify/unsubscribe/").unwrap();
    assert!(!s.notify.unsubscribe("not-a-token").await.unwrap());
    assert!(s.notify.unsubscribe(token).await.unwrap());
    let prefs = s.notify.effective("alice", PROGRAM, "approval.waiting").await.unwrap();
    assert_eq!(prefs.channels, [Channel::Push].into());
    // Only that kind.
    let other = s.notify.effective("alice", PROGRAM, "report.ready").await.unwrap();
    assert_eq!(other.channels, [Channel::Mail].into());
    s.send(notice("alice", "approval.waiting", "invoice:2", "Two")).await.unwrap();
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    assert_eq!(s.mails().len(), 1, "no more mail of that kind");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn collections_run_once(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    s.notify
        .set_preference("alice", PROGRAM, "", Some(Setting { delivery: Some(Cadence::Hourly), ..Setting::default() }))
        .await
        .unwrap();
    s.send(notice("alice", "approval.waiting", "invoice:1", "One")).await.unwrap();
    s.send(notice("alice", "approval.waiting", "invoice:2", "Two")).await.unwrap();
    s.send(notice("alice", "report.ready", "report:1", "Report")).await.unwrap();
    // Push goes at once; mail waits for the collection.
    let round = s.notify.deliver_due(Timestamp::now()).await.unwrap();
    assert_eq!((round.pushed, round.mailed, round.collections), (2, 0, 0));
    let found = s.notify.get("alice", None).await.unwrap();
    assert!(found.iter().all(|n| n.delivery[&Channel::Mail] == DeliveryState::Collected));
    // Two workers at the next hour: one mail.
    let at = later(61);
    let (a, b) = tokio::join!(s.notify.deliver_due(at), s.notify.deliver_due(at));
    assert_eq!(a.unwrap().collections + b.unwrap().collections, 1);
    let mails = s.mails();
    assert_eq!(mails.len(), 1);
    assert!(mails[0].1.contains("Subject: 3 notifications from Approvals"), "{}", mails[0].1);
    assert!(mails[0].1.contains("2 approvals are waiting"));
    assert!(mails[0].1.contains("- One"));
    // A collection of two kinds has no one-click link: it would name one kind.
    assert!(!mails[0].1.contains("List-Unsubscribe"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn too_much_mail_waits_for_the_next_hour(pool: PgPool) {
    let s = setup(pool, Limits { mails_per_hour: 2, notices_per_day: 500 }).await;
    for n in 0..2 {
        s.send(notice("alice", "report.ready", &format!("report:{n}"), "R")).await.unwrap();
        s.notify.deliver_due(Timestamp::now()).await.unwrap();
    }
    let id = s.send(notice("alice", "report.ready", "report:9", "R")).await.unwrap();
    let found = s.notify.get("alice", Some(&[id])).await.unwrap();
    assert_eq!(found[0].delivery[&Channel::Mail], DeliveryState::Collected);
    // Urgent ones still go.
    let mut urgent = notice("alice", "report.ready", "report:10", "R");
    urgent.urgency = Some(Urgency::Urgent);
    let id = s.send(urgent).await.unwrap();
    assert_eq!(s.notify.get("alice", Some(&[id])).await.unwrap()[0].delivery[&Channel::Mail], DeliveryState::Waiting);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn security_notices_always_go_by_mail(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let security = KindSpec { security: true, ..kind("login.new", &[]) };
    s.notify.declare("kernoid", "kernoid", &[security], true).await.unwrap();
    s.notify
        .set_preference("alice", "kernoid", "", Some(Setting { channels: Some(BTreeSet::new()), ..Setting::default() }))
        .await
        .unwrap();
    let mut new_login = notice("alice", "login.new", "session:1", "A new login");
    new_login.program = "kernoid".into();
    s.send(new_login).await.unwrap();
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    let mails = s.mails();
    assert_eq!(mails.len(), 1);
    assert!(!mails[0].1.contains("List-Unsubscribe"), "security mail carries no unsubscribe");
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mandatory_kinds_keep_their_channels(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    s.notify
        .set_tenant_default(
            Uuid::nil(),
            PROGRAM,
            "report.ready",
            Some(Setting { mandatory: Some(true), ..Setting::default() }),
        )
        .await
        .unwrap();
    s.notify
        .set_preference(
            "alice",
            PROGRAM,
            "report.ready",
            Some(Setting { channels: Some([Channel::Push].into()), ..Setting::default() }),
        )
        .await
        .unwrap();
    let prefs = s.notify.effective("alice", PROGRAM, "report.ready").await.unwrap();
    assert_eq!(prefs.channels, [Channel::Push, Channel::Mail].into());
    // The recipient's own layer cannot say it.
    let mine = Setting { mandatory: Some(false), ..Setting::default() };
    assert!(s.notify.set_preference("alice", PROGRAM, "report.ready", Some(mine)).await.is_err());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_sealed_notice_the_server_cannot_read(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let secret = b"-----BEGIN PGP MESSAGE----- opaque".to_vec();
    let mut sealed = notice("alice", "approval.waiting", "document:9", "unused");
    sealed.content = NewContent::Sealed { form: SealedForm::OpenPgp, bytes: secret.clone() };
    let id = s.send(sealed).await.unwrap();
    let found = s.notify.get("alice", Some(&[id])).await.unwrap();
    assert_eq!(found[0].content, Content::Sealed { form: SealedForm::OpenPgp, bytes: secret });
    let mut stream = notice("alice", "approval.waiting", "document:10", "unused");
    stream.content = NewContent::Sealed {
        form: SealedForm::Stream { space: "space-1".into(), person: "person-1".into() },
        bytes: vec![1, 2, 3],
    };
    let id = s.send(stream).await.unwrap();
    let found = s.notify.get("alice", Some(&[id])).await.unwrap();
    assert!(
        matches!(&found[0].content, Content::Sealed { form: SealedForm::Stream { space, .. }, .. } if space == "space-1")
    );
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    // Mail says only the program and the kind's group text, with a link to the inbox.
    let mails = s.mails();
    assert_eq!(mails.len(), 2);
    assert!(mails[0].1.contains("Subject: New in Approvals: 1 approvals are waiting"), "{}", mails[0].1);
    assert!(mails[0].1.contains("https://login.firma.example/app/#/notifications"));
    assert!(!mails[0].1.contains("PGP"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_tenant_may_keep_texts_out_of_mail(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    s.notify
        .set_tenant_default(Uuid::nil(), "", "", Some(Setting { mail_text: Some(false), ..Setting::default() }))
        .await
        .unwrap();
    s.send(notice("alice", "report.ready", "report:1", "Quarterly figures")).await.unwrap();
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    let mail = &s.mails()[0].1;
    assert!(!mail.contains("Quarterly figures"));
    assert!(mail.contains("New in Approvals"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn mail_given_up_is_undelivered(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    *s.outbox.fail.lock().unwrap() = Some(MailFailure { text: "550 no such user".into(), permanent: true });
    let id = s.send(notice("alice", "report.ready", "report:1", "R")).await.unwrap();
    let round = s.notify.deliver_due(Timestamp::now()).await.unwrap();
    assert_eq!(round.failed, 1);
    let found = s.notify.get("alice", Some(&[id])).await.unwrap();
    assert_eq!(found[0].delivery[&Channel::Mail], DeliveryState::Undelivered);
    // A passing failure is tried again later.
    *s.outbox.fail.lock().unwrap() = Some(MailFailure { text: "451 later".into(), permanent: false });
    let id = s.send(notice("alice", "report.ready", "report:2", "R")).await.unwrap();
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    assert_eq!(s.notify.get("alice", Some(&[id])).await.unwrap()[0].delivery[&Channel::Mail], DeliveryState::Waiting);
    *s.outbox.fail.lock().unwrap() = None;
    s.notify.deliver_due(later(2)).await.unwrap();
    assert_eq!(s.notify.get("alice", Some(&[id])).await.unwrap()[0].delivery[&Channel::Mail], DeliveryState::Sent);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn without_an_address_there_is_no_mail(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let id = s.send(notice("carol", "report.ready", "report:1", "R")).await.unwrap();
    assert!(s.notify.get("carol", Some(&[id])).await.unwrap()[0].delivery.is_empty());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_inbox_and_its_changes(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let start = s.notify.state("alice").await.unwrap();
    let one = s.send(notice("alice", "report.ready", "report:1", "One")).await.unwrap();
    let two = s.send(notice("alice", "report.ready", "report:2", "Two")).await.unwrap();
    let page = s.notify.inbox("alice", InboxQuery::default()).await.unwrap();
    assert_eq!(page.ids, vec![two, one]);
    let changes = s.notify.changes("alice", start, Some(100)).await.unwrap();
    assert_eq!(changes.created, vec![one, two]);
    let middle = changes.new_state as i64;
    s.notify.mark("alice", &[one], Mark { read: Some(true), archived: None }).await.unwrap();
    assert_eq!(
        s.notify.mark("bob", &[two], Mark { read: Some(true), archived: None }).await.unwrap(),
        Vec::<Uuid>::new()
    );
    s.notify.destroy("alice", &[two]).await.unwrap();
    let changes = s.notify.changes("alice", middle, Some(100)).await.unwrap();
    assert_eq!((changes.created, changes.updated, changes.destroyed), (Vec::<Uuid>::new(), vec![one], vec![two]));
    let unread = s.notify.inbox("alice", InboxQuery { unread_only: true, ..InboxQuery::default() }).await.unwrap();
    assert!(unread.ids.is_empty());
    s.notify.mark("alice", &[one], Mark { read: None, archived: Some(true) }).await.unwrap();
    assert!(s.notify.inbox("alice", InboxQuery::default()).await.unwrap().ids.is_empty());
    let all = s.notify.inbox("alice", InboxQuery { with_archived: true, ..InboxQuery::default() }).await.unwrap();
    assert_eq!(all.ids, vec![one]);
    // Changes are told in pieces.
    let changes = s.notify.changes("alice", start, Some(1)).await.unwrap();
    assert!(changes.has_more_changes);
    assert!(s.notify.changes("alice", 1_000_000, Some(10)).await.is_err());
    // Archived long ago, it leaves.
    assert_eq!(s.notify.clean_up(Timestamp::now() + SignedDuration::from_hours(91 * 24)).await.unwrap(), 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn no_change_of_the_inbox_is_lost(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let start = s.notify.state("alice").await.unwrap();
    let mut ids = Vec::new();
    for number in 0..4 {
        ids.push(s.send(notice("alice", "report.ready", &format!("report:{number}"), "R")).await.unwrap());
    }
    // One change of four notices: told whole or not at all.
    let sent = s.notify.state("alice").await.unwrap();
    s.notify.mark("alice", &ids, Mark { read: Some(true), archived: None }).await.unwrap();
    assert!(s.notify.changes("alice", sent, Some(3)).await.is_err());
    assert_eq!(s.notify.changes("alice", sent, Some(4)).await.unwrap().updated.len(), 4);
    // Whoever follows from the start hears of each as created, first.
    let (mut state, mut created) = (start, Vec::new());
    loop {
        let changes = s.notify.changes("alice", state, Some(4)).await.unwrap();
        assert!(changes.updated.iter().all(|id| created.contains(id)), "changed before it was created");
        created.extend(changes.created);
        state = changes.new_state as i64;
        if !changes.has_more_changes {
            break;
        }
    }
    created.sort();
    ids.sort();
    assert_eq!(created, ids);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn expired_notices_are_not_delivered(pool: PgPool) {
    let s = setup(pool, Limits::default()).await;
    let mut soon = notice("alice", "report.ready", "report:1", "R");
    soon.expires = Some(later(1));
    s.send(soon).await.unwrap();
    let round = s.notify.deliver_due(later(2)).await.unwrap();
    assert_eq!((round.mailed, round.dropped), (0, 1));
}

/// With a queue, what makes a delivery due adds its job in the same transaction (KPR 0018).
#[cfg(feature = "jobs")]
mod jobs {
    use std::time::Duration;

    use kernoid_platform::jobs::{
        Queue,
        kernoid_jobs::Outcome,
        worker::{Handlers, JobContext, Worker, WorkerOptions},
    };
    use kernoid_platform::notify::DELIVER;
    use tokio_util::sync::CancellationToken;

    use super::*;

    async fn with_queue(pool: PgPool) -> (Setup, Queue) {
        let mut s = setup(pool.clone(), Limits::default()).await;
        let queue = Queue::new(pool);
        s.notify = s.notify.with_jobs(queue.clone());
        (s, queue)
    }

    #[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
    async fn a_notice_goes_out_by_its_job(pool: PgPool) {
        let (s, queue) = with_queue(pool).await;
        // Rolled back: neither a notice nor a job.
        let mut tx = s.pool.begin().await.unwrap();
        s.notify.send(&mut tx, notice("alice", "approval.waiting", "x:0", "Never")).await.unwrap();
        tx.rollback().await.unwrap();
        assert!(queue.list(&Default::default()).await.unwrap().is_empty());

        s.send(notice("alice", "approval.waiting", "x:1", "First")).await.unwrap();
        s.send(notice("alice", "approval.waiting", "x:2", "Second")).await.unwrap();
        let jobs = queue.list(&Default::default()).await.unwrap();
        // One job for push and mail of a notice, due together.
        assert_eq!(jobs.iter().map(|job| job.kind.as_str()).collect::<Vec<_>>(), [DELIVER, DELIVER]);

        let notify = s.notify.clone();
        let handlers = Handlers::new().on(DELIVER, move |_: JobContext, payload| {
            let notify = notify.clone();
            async move {
                notify.deliver_job(payload).await.map_or_else(|e| Outcome::error(e.to_string()), |_| Outcome::Done)
            }
        });
        let shutdown = CancellationToken::new();
        let worker = tokio::spawn(Worker::new(queue, handlers, WorkerOptions::default()).run(shutdown.clone()));
        for _ in 0..200 {
            if s.outbox.mails.lock().unwrap().len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        shutdown.cancel();
        worker.await.unwrap();
        // In the order they were sent, each once.
        let mails = s.outbox.mails.lock().unwrap().clone();
        assert_eq!(mails.len(), 2);
        assert!(mails[0].1.contains("First") && mails[1].1.contains("Second"));
        assert_eq!(s.notify.deliver_due(Timestamp::now()).await.unwrap(), Default::default());
    }

    #[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
    async fn a_failed_delivery_has_a_job_for_the_next_attempt(pool: PgPool) {
        let (s, queue) = with_queue(pool).await;
        *s.outbox.fail.lock().unwrap() = Some(MailFailure { text: "busy".into(), permanent: false });
        s.send(notice("alice", "report.ready", "x:1", "Report")).await.unwrap();
        let first = queue.list(&Default::default()).await.unwrap().remove(0);
        let payload = queue.job(first.id).await.unwrap().unwrap().payload;
        s.notify.deliver_job(payload.clone()).await.unwrap();
        let jobs = queue.list(&Default::default()).await.unwrap();
        assert_eq!(jobs.len(), 2);
        assert!(jobs.iter().any(|job| job.run_at > later(1)), "{jobs:?}");
        // The first job again (at least once): nothing is due to alice.
        assert_eq!(s.notify.deliver_job(payload).await.unwrap().mailed, 0);
        // A job of someone else's does not touch it.
        assert!(s.notify.deliver_job(serde_json::json!({ "recipient": 1 })).await.is_err());
    }
}
