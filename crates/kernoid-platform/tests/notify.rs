// SPDX-License-Identifier: AGPL-3.0-or-later
//! Notifications in PostgreSQL and in SQLite – as a program takes them in, with recipients of its own, a mailer and a
//! pusher that record what they are given; for PostgreSQL set `DATABASE_URL` as for the other crates' tests.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use futures_util::future::BoxFuture;
use jiff::{SignedDuration, Timestamp};
use kernoid_platform::notify::{
    ATTEMPTS, LEASE,
    kernoid_db::{Db, Isolation, Object, Row},
    part,
};
use kernoid_platform::notify::{
    Cadence, Channel, Content, DeliveryState, InboxQuery, KindSpec, Limits, MailFailure, Mailer, Mark, NewContent,
    NewNotice, Notify, NotifyError, Pusher, RecipientInfo, Recipients, SealedForm, Sealer, Setting, Texts, Urgency,
};
use sqlx::PgPool;
use uuid::Uuid;

mod common;
use common::on_both;

const PROGRAM: &str = "approvals";

struct People;

impl Recipients for People {
    /// A hold keeps all of Carol's.
    fn held<'a>(&'a self, recipient: &'a str, notices: &'a [Uuid]) -> BoxFuture<'a, Result<Vec<Uuid>, String>> {
        let held = if recipient == "carol" { notices.to_vec() } else { Vec::new() };
        Box::pin(std::future::ready(Ok(held)))
    }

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
    /// Whether the way out has the mail and says nothing until `answers` is told.
    hangs: AtomicBool,
    answers: tokio::sync::Notify,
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
            if self.hangs.load(Ordering::SeqCst) {
                self.answers.notified().await;
            }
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
    db: Db,
    outbox: Arc<Outbox>,
    devices: Arc<Devices>,
}

fn kind(name: &str, channels: &[Channel]) -> KindSpec {
    KindSpec {
        name: name.into(),
        title: std::collections::BTreeMap::new(),
        channels: channels.iter().copied().collect(),
        delivery: Cadence::Now,
        urgency: Urgency::Normal,
        may_be_mandatory: true,
        security: false,
        group: [("en".into(), "{n} approvals are waiting".into()), ("de".into(), "{n} Freigaben warten".into())].into(),
    }
}

async fn setup(db: Db, limits: Limits) -> Setup {
    let outbox = Arc::new(Outbox::default());
    let devices = Arc::new(Devices::default());
    let notify = Notify::new(db.clone(), Arc::new(People), Arc::new(Reverse))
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
    Setup { notify, db, outbox, devices }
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
        let mut tx = self.db.begin(Isolation::Locked).await.unwrap();
        let id = self.notify.send(&mut tx, notice).await?;
        tx.commit().await.unwrap();
        Ok(id)
    }

    async fn rows(&self, of: &str) -> Vec<Row> {
        self.db.find(part().of(of).all()).await.unwrap()
    }

    async fn mail_state(&self, recipient: &str, id: Uuid) -> DeliveryState {
        self.notify.get(recipient, Some(&[id])).await.unwrap()[0].delivery[&Channel::Mail]
    }

    /// Delivers what is due and dies as soon as a mail is out, before it is recorded.
    async fn deliver_and_die(&self, now: Timestamp) {
        let before = self.mails().len();
        self.outbox.hangs.store(true, Ordering::SeqCst);
        {
            let mut delivering = std::pin::pin!(self.notify.deliver_due(now));
            while self.mails().len() == before {
                tokio::select! {
                    round = &mut delivering => panic!("nothing was mailed: {round:?}"),
                    () = tokio::time::sleep(std::time::Duration::from_millis(5)) => {}
                }
            }
        }
        self.outbox.hangs.store(false, Ordering::SeqCst);
    }

    fn mails(&self) -> Vec<(String, String)> {
        self.outbox.mails.lock().unwrap().clone()
    }
}

fn message_id(mail: &str) -> &str {
    let start = mail.find("Message-ID: <").unwrap();
    &mail[start..start + mail[start..].find('>').unwrap()]
}

/// What a round may have taken before it leased something.
const A_MOMENT: SignedDuration = SignedDuration::from_secs(30);

fn later(minutes: i64) -> Timestamp {
    Timestamp::now() + SignedDuration::from_mins(minutes)
}

on_both!(notify: a_notice_lands_in_the_inbox_sealed_and_goes_out after kernoid_store::MIGRATOR);
async fn a_notice_lands_in_the_inbox_sealed_and_goes_out(db: Db) {
    let s = setup(db, Limits::default()).await;
    let id = s.send(notice("alice", "approval.waiting", "invoice:7", "Invoice 7 waits")).await.unwrap();
    // The table holds the content sealed.
    let stored: Vec<u8> = s.rows("notify_notices").await[0].get("content").unwrap();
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

on_both!(notify: texts_follow_the_recipients_language after kernoid_store::MIGRATOR);
async fn texts_follow_the_recipients_language(db: Db) {
    let s = setup(db, Limits::default()).await;
    let id = s.send(notice("bob", "approval.waiting", "invoice:7", "Rechnung")).await.unwrap();
    let found = s.notify.get("bob", Some(&[id])).await.unwrap();
    assert_eq!(found[0].language, "de");
    let Content::Plain { title, .. } = &found[0].content else { panic!("plain") };
    assert_eq!(title, "Rechnung (de)");
}

on_both!(notify: what_is_refused after kernoid_store::MIGRATOR);
async fn what_is_refused(db: Db) {
    let s = setup(db, Limits { mails_per_hour: 20, notices_per_day: 2 }).await;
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

on_both!(notify: a_kind_has_a_title_beside_what_0_9_reads after kernoid_store::MIGRATOR);
async fn a_kind_has_a_title_beside_what_0_9_reads(db: Db) {
    let s = setup(db, Limits::default()).await;
    let titles =
        |en: &str| BTreeMap::from([("en".to_owned(), en.to_owned()), ("de".to_owned(), "Freigaben".to_owned())]);
    let titled = KindSpec { title: titles("Approvals"), ..kind("approval.waiting", &[Channel::Push]) };
    s.notify.declare(PROGRAM, "Approvals", std::slice::from_ref(&titled), false).await.unwrap();
    let found =
        async || s.notify.kinds(Some(PROGRAM)).await.unwrap().into_iter().map(|kind| kind.spec).collect::<Vec<_>>();
    assert!(found().await.contains(&titled));
    // A process of 0.9 refuses a field it does not know in `spec`: the title is not in it.
    let kinds = kernoid_platform::notify::part().of("notify_kinds");
    let row = s.db.get(kinds.at([PROGRAM, "approval.waiting"])).await.unwrap().unwrap();
    assert!(row.get::<serde_json::Value>("spec").unwrap().get("title").is_none());
    // Declared again without one, it has none.
    let plain = KindSpec { title: BTreeMap::new(), ..titled.clone() };
    s.notify.declare(PROGRAM, "Approvals", std::slice::from_ref(&plain), false).await.unwrap();
    assert!(found().await.contains(&plain));
    // English is needed, and one line that says something.
    let german = BTreeMap::from([("de".to_owned(), "Freigaben".to_owned())]);
    for title in [german, titles(" "), titles("Two\nlines"), titles(&"x".repeat(201))] {
        let wrong = KindSpec { title, ..titled.clone() };
        assert!(matches!(s.notify.declare(PROGRAM, "Approvals", &[wrong], false).await, Err(NotifyError::Invalid(_))));
    }
}

on_both!(notify: an_undelivered_notice_is_replaced after kernoid_store::MIGRATOR);
async fn an_undelivered_notice_is_replaced(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: one_click_switches_that_kinds_mail_off after kernoid_store::MIGRATOR);
async fn one_click_switches_that_kinds_mail_off(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: collections_run_once after kernoid_store::MIGRATOR);
async fn collections_run_once(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: too_much_mail_waits_for_the_next_hour after kernoid_store::MIGRATOR);
async fn too_much_mail_waits_for_the_next_hour(db: Db) {
    let s = setup(db, Limits { mails_per_hour: 2, notices_per_day: 500 }).await;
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

on_both!(notify: security_notices_always_go_by_mail after kernoid_store::MIGRATOR);
async fn security_notices_always_go_by_mail(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: mandatory_kinds_keep_their_channels after kernoid_store::MIGRATOR);
async fn mandatory_kinds_keep_their_channels(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: mail_a_tenant_requires_has_no_unsubscribing after kernoid_store::MIGRATOR);
async fn mail_a_tenant_requires_has_no_unsubscribing(db: Db) {
    let s = setup(db, Limits::default()).await;
    let link = |mail: &str| {
        let start = mail.find("List-Unsubscribe: <")? + "List-Unsubscribe: <".len();
        let url = &mail[start..start + mail[start..].find('>')?];
        Some(url.strip_prefix("https://login.firma.example/notify/unsubscribe/")?.to_owned())
    };
    s.send(notice("alice", "report.ready", "report:1", "One")).await.unwrap();
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    let token = link(&s.mails()[0].1).expect("not mandatory yet");
    let mandatory =
        |channels: Option<BTreeSet<Channel>>| Setting { mandatory: Some(true), channels, ..Setting::default() };
    s.notify.set_tenant_default(Uuid::nil(), PROGRAM, "report.ready", Some(mandatory(None))).await.unwrap();

    // The link of an earlier mail says so instead of claiming what does not hold, and keeps nothing.
    assert!(matches!(s.notify.unsubscribe(&token).await, Err(NotifyError::Mandatory)));
    assert!(s.notify.preferences("alice").await.unwrap().is_empty());
    // New mail has none – neither one by one nor collected.
    s.send(notice("alice", "report.ready", "report:2", "Two")).await.unwrap();
    s.notify.deliver_due(Timestamp::now()).await.unwrap();
    let hourly = Setting { delivery: Some(Cadence::Hourly), ..Setting::default() };
    s.notify.set_preference("alice", PROGRAM, "", Some(hourly)).await.unwrap();
    s.send(notice("alice", "report.ready", "report:3", "Three")).await.unwrap();
    s.notify.deliver_due(later(61)).await.unwrap();
    let mails = s.mails();
    assert_eq!(mails.len(), 3);
    assert!(mails[1..].iter().all(|(_, mail)| link(mail).is_none()));

    // Mail the account added itself to what is required can be switched off.
    let push = mandatory(Some([Channel::Push].into()));
    s.notify.set_tenant_default(Uuid::nil(), PROGRAM, "report.ready", Some(push)).await.unwrap();
    let both = Setting { channels: Some([Channel::Push, Channel::Mail].into()), ..Setting::default() };
    s.notify.set_preference("alice", PROGRAM, "report.ready", Some(both)).await.unwrap();
    assert!(s.notify.unsubscribe(&token).await.unwrap());
    let prefs = s.notify.effective("alice", PROGRAM, "report.ready").await.unwrap();
    assert_eq!(prefs.channels, [Channel::Push].into());
}

on_both!(notify: a_sealed_notice_the_server_cannot_read after kernoid_store::MIGRATOR);
async fn a_sealed_notice_the_server_cannot_read(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: a_tenant_may_keep_texts_out_of_mail after kernoid_store::MIGRATOR);
async fn a_tenant_may_keep_texts_out_of_mail(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: mail_given_up_is_undelivered after kernoid_store::MIGRATOR);
async fn mail_given_up_is_undelivered(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: without_an_address_there_is_no_mail after kernoid_store::MIGRATOR);
async fn without_an_address_there_is_no_mail(db: Db) {
    let s = setup(db, Limits::default()).await;
    let id = s.send(notice("carol", "report.ready", "report:1", "R")).await.unwrap();
    assert!(s.notify.get("carol", Some(&[id])).await.unwrap()[0].delivery.is_empty());
}

on_both!(notify: the_inbox_and_its_changes after kernoid_store::MIGRATOR);
async fn the_inbox_and_its_changes(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: a_hold_keeps_notices after kernoid_store::MIGRATOR);
async fn a_hold_keeps_notices(db: Db) {
    let s = setup(db, Limits::default()).await;
    for person in ["carol", "alice"] {
        let id = s.send(notice(person, "report.ready", "report:1", "One")).await.unwrap();
        s.notify.mark(person, &[id], Mark { read: None, archived: Some(true) }).await.unwrap();
        let destroyed = s.notify.destroy(person, &[Uuid::nil()]).await;
        assert_eq!(matches!(destroyed, Err(NotifyError::Held)), person == "carol");
    }
    // Nor do hers go with age.
    let old = Timestamp::now() + SignedDuration::from_hours(91 * 24);
    assert_eq!(s.notify.clean_up(old).await.unwrap(), 1);
    assert_eq!(s.notify.get("carol", None).await.unwrap().len(), 1);
}

on_both!(notify: no_change_of_the_inbox_is_lost after kernoid_store::MIGRATOR);
async fn no_change_of_the_inbox_is_lost(db: Db) {
    let s = setup(db, Limits::default()).await;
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

on_both!(notify: expired_notices_are_not_delivered after kernoid_store::MIGRATOR);
async fn expired_notices_are_not_delivered(db: Db) {
    let s = setup(db, Limits::default()).await;
    let mut soon = notice("alice", "report.ready", "report:1", "R");
    soon.expires = Some(later(1));
    s.send(soon).await.unwrap();
    let round = s.notify.deliver_due(later(2)).await.unwrap();
    assert_eq!((round.mailed, round.dropped), (0, 1));
}

on_both!(notify: what_was_sent_and_not_recorded_goes_out_again after kernoid_store::MIGRATOR);
async fn what_was_sent_and_not_recorded_goes_out_again(db: Db) {
    let s = setup(db, Limits::default()).await;
    let id = s.send(notice("alice", "report.ready", "report:1", "R")).await.unwrap();
    let now = Timestamp::now();
    s.deliver_and_die(now).await;
    assert_eq!(s.mail_state("alice", id).await, DeliveryState::Waiting);
    // It belongs to the one that died until its lease is over.
    assert_eq!(s.notify.deliver_due(now).await.unwrap(), Default::default());
    let round = s.notify.deliver_due(now + LEASE + A_MOMENT).await.unwrap();
    assert_eq!(round.mailed, 1);
    assert_eq!(s.mail_state("alice", id).await, DeliveryState::Sent);
    // The receiver sees that both are one mail.
    let mails = s.mails();
    assert_eq!(mails.len(), 2);
    assert_eq!(message_id(&mails[0].1), message_id(&mails[1].1));
    assert!(message_id(&mails[0].1).ends_with("@firma.example"));

    // What kills every process that sends it is given up.
    let id = s.send(notice("alice", "report.ready", "report:2", "R")).await.unwrap();
    let mut now = Timestamp::now();
    for _ in 0..ATTEMPTS {
        s.deliver_and_die(now).await;
        now += LEASE + A_MOMENT;
    }
    assert_eq!(s.notify.deliver_due(now).await.unwrap().failed, 1);
    assert_eq!(s.mail_state("alice", id).await, DeliveryState::Undelivered);
    assert_eq!(s.mails().len(), 2 + ATTEMPTS as usize);
}

on_both!(notify: a_lease_counts_from_when_it_is_taken after kernoid_store::MIGRATOR);
async fn a_lease_counts_from_when_it_is_taken(db: Db) {
    let s = setup(db, Limits::default()).await;
    let first = notice("alice", "report.ready", "report:1", "R");
    s.send(first).await.unwrap();
    s.send(notice("alice", "report.ready", "report:2", "R")).await.unwrap();
    // The first mail takes its time; the second is leased after it, and its sender dies.
    s.outbox.hangs.store(true, Ordering::SeqCst);
    let now = Timestamp::now();
    let slow = std::time::Duration::from_millis(1500);
    {
        let mut delivering = std::pin::pin!(s.notify.deliver_due(now));
        assert!(tokio::time::timeout(slow, &mut delivering).await.is_err());
        s.outbox.answers.notify_one();
        while s.mails().len() < 2 {
            assert!(tokio::time::timeout(std::time::Duration::from_millis(5), &mut delivering).await.is_err());
        }
    }
    let rows = s.rows("notify_deliveries").await;
    let waiting = rows.iter().find(|row| row.get::<String>("state").unwrap() == "waiting").unwrap();
    assert!(waiting.get::<Timestamp>("due").unwrap() >= now + LEASE + SignedDuration::from_millis(1400));
}

on_both!(notify: a_collection_not_recorded_goes_out_again after kernoid_store::MIGRATOR);
async fn a_collection_not_recorded_goes_out_again(db: Db) {
    let s = setup(db, Limits::default()).await;
    let hourly = Setting { delivery: Some(Cadence::Hourly), ..Setting::default() };
    s.notify.set_preference("alice", PROGRAM, "", Some(hourly)).await.unwrap();
    for number in 0..3 {
        s.send(notice("alice", "report.ready", &format!("report:{number}"), "R")).await.unwrap();
    }
    let at = later(61);
    s.deliver_and_die(at).await;
    assert_eq!(s.notify.deliver_due(at).await.unwrap(), Default::default());
    assert_eq!(s.notify.deliver_due(at + LEASE + A_MOMENT).await.unwrap().collections, 1);
    let mails = s.mails();
    assert_eq!(mails.len(), 2);
    assert_eq!(message_id(&mails[0].1), message_id(&mails[1].1));
    for found in s.notify.get("alice", None).await.unwrap() {
        assert_eq!(found.delivery[&Channel::Mail], DeliveryState::Sent);
    }
}

on_both!(notify: a_notice_replaced_while_it_is_sent_goes_out_anew after kernoid_store::MIGRATOR);
async fn a_notice_replaced_while_it_is_sent_goes_out_anew(db: Db) {
    let s = setup(db, Limits::default()).await;
    let id = s.send(notice("alice", "report.ready", "report:1", "First")).await.unwrap();
    s.outbox.hangs.store(true, Ordering::SeqCst);
    let meanwhile = async {
        while s.mails().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // The mail server takes its time: neither the inbox nor the database waits for it.
        assert_eq!(s.send(notice("alice", "report.ready", "report:1", "Second")).await.unwrap(), id);
        s.outbox.hangs.store(false, Ordering::SeqCst);
        s.outbox.answers.notify_one();
    };
    let now = Timestamp::now();
    let (round, ()) = tokio::join!(s.notify.deliver_due(now), meanwhile);
    round.unwrap();
    // What was recorded, if anything, is the second one's: the first had lost its lease.
    s.notify.deliver_due(later(1)).await.unwrap();
    assert_eq!(s.mail_state("alice", id).await, DeliveryState::Sent);
    let mails = s.mails();
    assert_eq!(mails.len(), 2);
    assert!(mails[0].1.contains("First") && mails[1].1.contains("Second"));
    assert_ne!(message_id(&mails[0].1), message_id(&mails[1].1), "a newer content is a mail of its own");
}

#[cfg(feature = "privacy")]
on_both!(notify: who_is_erased_while_a_mail_is_sent_leaves_nothing after kernoid_store::MIGRATOR);
#[cfg(feature = "privacy")]
async fn who_is_erased_while_a_mail_is_sent_leaves_nothing(db: Db) {
    use kernoid_privacy::holder::{Holder, Scope, Subject};
    let s = setup(db, Limits::default()).await;
    s.send(notice("alice", "report.ready", "report:1", "R")).await.unwrap();
    let kept = s.send(notice("bob", "report.ready", "report:1", "R")).await.unwrap();
    let mine = Setting { delivery: Some(Cadence::Now), ..Setting::default() };
    s.notify.set_preference("alice", PROGRAM, "", Some(mine)).await.unwrap();
    s.outbox.hangs.store(true, Ordering::SeqCst);
    let meanwhile = async {
        while s.mails().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let holder = kernoid_platform::notify::holder::NotifyHolder::new(s.notify.clone());
        let alice = Subject::new(Uuid::nil().to_string(), "alice");
        holder.erase(&alice, &Scope::default()).await.unwrap();
        s.outbox.hangs.store(false, Ordering::SeqCst);
        s.outbox.answers.notify_one();
    };
    let (round, ()) = tokio::join!(s.notify.deliver_due(Timestamp::now()), meanwhile);
    round.unwrap();
    for (table, left) in [
        ("notify_recipients", 1),
        ("notify_notices", 1),
        ("notify_deliveries", 1),
        ("notify_destroyed", 0),
        ("notify_unsubscribe", 1),
        ("notify_preferences", 0),
    ] {
        assert_eq!(s.rows(table).await.len(), left, "{table}");
    }
    assert_eq!(s.mail_state("bob", kept).await, DeliveryState::Sent);
}

on_both!(notify: many_send_and_many_deliver after kernoid_store::MIGRATOR);
async fn many_send_and_many_deliver(db: Db) {
    let s = setup(db, Limits { mails_per_hour: 1000, notices_per_day: 1000 }).await;
    // The first notice makes the inbox: all want to be it.
    let send = |number: usize| {
        let notify = s.notify.clone();
        tokio::spawn(async move {
            let subject = format!("report:{number}");
            notify.send_now(notice("alice", "report.ready", &subject, &format!("Report {number}"))).await.unwrap()
        })
    };
    let sent = futures_util::future::join_all((0..24).map(send)).await;
    let mut ids: Vec<_> = sent.into_iter().map(Result::unwrap).collect();
    assert_eq!(s.notify.state("alice").await.unwrap(), 24);
    let mut created = s.notify.changes("alice", 0, None).await.unwrap().created;
    ids.sort();
    created.sort();
    assert_eq!(created, ids);
    let now = Timestamp::now();
    let work = |_| {
        let notify = s.notify.clone();
        tokio::spawn(async move { notify.deliver_due(now).await.unwrap().mailed })
    };
    let mailed = futures_util::future::join_all((0..4).map(work)).await;
    assert_eq!(mailed.into_iter().map(Result::unwrap).sum::<usize>(), 24);
    let subjects: BTreeSet<_> = s.mails().iter().map(|mail| message_id(&mail.1).to_owned()).collect();
    assert_eq!((s.mails().len(), subjects.len()), (24, 24), "each once");
    assert_eq!(s.notify.state("alice").await.unwrap(), 48);
}

on_both!(notify: a_long_inbox_page_by_page after kernoid_store::MIGRATOR);
async fn a_long_inbox_page_by_page(db: Db) {
    let s = setup(db, Limits::default()).await;
    s.send(notice("alice", "report.ready", "report:0", "The oldest")).await.unwrap();
    let start = Timestamp::now();
    kernoid_platform::notify::kernoid_db::transaction!(s.db, Isolation::Locked, |tx| {
        for number in 0..2099_i64 {
            let object = Object::new()
                .set("id", Uuid::now_v7())
                .set("recipient", "alice")
                .set("program", PROGRAM)
                .set("kind", "report.ready")
                .set("subject", "bulk")
                .set("urgency", "low")
                .set("content", &b"sealed:"[..])
                .set("language", "en")
                // Many at one moment: the id tells them apart.
                .set("created", start + SignedDuration::from_secs(number / 7))
                .set("created_modseq", 1)
                .set("modseq", 1);
            tx.insert(part().of("notify_notices"), object).await?;
        }
        Ok::<_, kernoid_platform::notify::kernoid_db::Error>(())
    })
    .unwrap();
    let mut expected: Vec<(Timestamp, Uuid)> = Vec::new();
    for row in s.rows("notify_notices").await {
        expected.push((row.get("created").unwrap(), row.get("id").unwrap()));
    }
    expected.sort_by(|a, b| b.cmp(a));
    let mut found = Vec::new();
    loop {
        let query = InboxQuery { position: found.len() as i64, limit: 333, ..InboxQuery::default() };
        let page = s.notify.inbox("alice", query).await.unwrap();
        assert_eq!((page.total, page.position), (2100, found.len() as i64));
        if page.ids.is_empty() {
            break;
        }
        found.extend(page.ids);
    }
    assert_eq!(found, expected.into_iter().map(|(_, id)| id).collect::<Vec<_>>());
}

on_both!(notify: who_waits_hears_whose_inbox_changed after kernoid_store::MIGRATOR);
async fn who_waits_hears_whose_inbox_changed(db: Db) {
    let s = setup(db, Limits::default()).await;
    let mut listener = s.notify.listen().await.unwrap();
    let send = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        s.send(notice("alice", "report.ready", "report:1", "R")).await.unwrap()
    };
    let within = std::time::Duration::from_secs(20);
    let (heard, _) = tokio::join!(listener.wait(within), send);
    assert!(heard.unwrap(), "nobody was told");
}

/// In kernoid an inbox is an account's, and JMAP's push hears of it through the feed.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn kernoids_feed_hears_whose_inbox_changed(pool: PgPool) {
    kernoid_platform::notify::migrate(&Db::from(pool.clone())).await.unwrap();
    let s = setup(Db::from(pool.clone()), Limits::default()).await;
    let feed = kernoid_store::feed::Feed::default();
    let mut changes = feed.subscribe();
    let listening = tokio::spawn(feed.listen(pool, Default::default()));
    let account = Uuid::now_v7();
    let mut heard = None;
    for _ in 0..100 {
        s.notify.mark(&account.to_string(), &[], Mark { read: Some(true), archived: None }).await.unwrap();
        // Until the connection listens nobody knows what changed: the feed says so once (`Lagged`, then no account's id).
        match tokio::time::timeout(std::time::Duration::from_millis(100), changes.recv()).await {
            Ok(Ok(change)) if change == account => {
                heard = Some(change);
                break;
            }
            _ => while changes.try_recv().is_ok_and(|change| change.is_nil()) {},
        }
    }
    listening.abort();
    assert_eq!(heard, Some(account));
}

/// Tables of kernoid 0.9 with what it left in them, and what a process of it goes on writing while it is replaced.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "the statements of 0.9")]
async fn what_0_9_wrote_is_delivered(pool: PgPool) {
    let db = Db::from(pool.clone());
    let write = async |subjects: std::ops::Range<i32>, state: &str| {
        sqlx::query(
            "INSERT INTO notify_kinds (program, kind, program_name, spec) VALUES ('approvals', 'report.ready', 'A', $1)
             ON CONFLICT DO NOTHING",
        )
        .bind(serde_json::to_value(kind("report.ready", &[Channel::Mail])).unwrap())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO notify_recipients (recipient, modseq) VALUES ('alice', 1) ON CONFLICT DO NOTHING")
            .execute(&pool)
            .await
            .unwrap();
        for number in subjects {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO notify_notices (id, recipient, tenant_id, program, kind, subject, urgency, content,
                                             language, created, created_modseq, modseq)
                 VALUES ($1, 'alice', $2, 'approvals', 'report.ready', $3, 'normal', $4, 'en', now(), 1, 1)",
            )
            .bind(id)
            .bind(Uuid::nil())
            .bind(format!("report:{number}"))
            .bind([b"sealed:".to_vec(), br#"{"title":"Old","text":""}"#.iter().rev().copied().collect()].concat())
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO notify_deliveries (notice_id, channel, state, due) VALUES ($1, 'mail', $2, now())",
            )
            .bind(id)
            .bind(state)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    // More than a step fills in one transaction.
    write(0..250, "sent").await;
    write(250..252, "waiting").await;
    kernoid_platform::notify::migrate(&db).await.unwrap();
    let whose = "SELECT count(*) FROM notify_deliveries WHERE recipient IS DISTINCT FROM 'alice'";
    assert_eq!(sqlx::query_scalar::<_, i64>(whose).fetch_one(&pool).await.unwrap(), 0);
    assert_eq!(kernoid_platform::notify::migrate(&db).await.unwrap().versions, [] as [i64; 0]);

    write(252..254, "waiting").await;
    write(254..256, "collected").await;
    assert_eq!(sqlx::query_scalar::<_, i64>(whose).fetch_one(&pool).await.unwrap(), 4);
    let s = setup(db, Limits::default()).await;
    let round = s.notify.deliver_due(later(1)).await.unwrap();
    assert_eq!((round.mailed, round.collections, round.failed), (4, 1, 0));
    assert_eq!(s.mails().len(), 5);
    assert_eq!(sqlx::query_scalar::<_, i64>(whose).fetch_one(&pool).await.unwrap(), 0);
}

/// A program's own transaction of sqlx takes a notice in, or leaves it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_notice_goes_with_the_transaction_of_its_cause(pool: PgPool) {
    kernoid_platform::notify::migrate(&Db::from(pool.clone())).await.unwrap();
    let s = setup(Db::from(pool.clone()), Limits::default()).await;
    let mut tx = pool.begin().await.unwrap();
    s.notify.send(&mut tx, notice("alice", "report.ready", "report:1", "Never")).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!((s.rows("notify_notices").await.len(), s.rows("notify_recipients").await.len()), (0, 0));
    let mut tx = pool.begin().await.unwrap();
    // Refused, it leaves the transaction as good as it was.
    let refused = s.notify.send(&mut tx, notice("alice", "nothing.declared", "x:1", "x")).await.unwrap_err();
    assert!(!refused.is_database());
    s.notify.send(&mut tx, notice("alice", "report.ready", "report:1", "Once")).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(s.rows("notify_notices").await.len(), 1);
}

/// What `kernoid_grant_runtime` gives is enough for all of it.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
#[allow(clippy::disallowed_methods, reason = "a role of the test and its grants")]
async fn the_runtime_role_is_enough(pool: PgPool) {
    const ROLE: &str = "kernoid_notify_test_runtime";
    let run = async |sql: String| sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&pool).await.map(drop);
    kernoid_platform::notify::migrate(&Db::from(pool.clone())).await.unwrap();
    run(format!("DROP ROLE IF EXISTS {ROLE}")).await.ok();
    run(format!("CREATE ROLE {ROLE}")).await.unwrap();
    run(format!("SELECT kernoid_grant_runtime('{ROLE}')")).await.unwrap();
    let as_role = sqlx::postgres::PgPoolOptions::new()
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {ROLE}"))).execute(conn).await.map(drop)
            })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let db = Db::from(as_role.clone());
    the_inbox_and_its_changes(db.clone()).await;
    one_click_switches_that_kinds_mail_off(db.clone()).await;
    #[cfg(feature = "privacy")]
    {
        use kernoid_privacy::holder::{Holder, Scope, Subject};
        let s = setup(db.clone(), Limits::default()).await;
        let holder = kernoid_platform::notify::holder::NotifyHolder::new(s.notify.clone());
        holder.erase(&Subject::new(Uuid::nil().to_string(), "alice"), &Scope::default()).await.unwrap();
        assert!(s.rows("notify_notices").await.is_empty());
    }
    as_role.close().await;
    run(format!("DROP OWNED BY {ROLE}")).await.unwrap();
    run(format!("DROP ROLE {ROLE}")).await.unwrap();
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

    async fn with_queue(db: Db) -> (Setup, Queue) {
        kernoid_platform::jobs::migrate(&db).await.unwrap();
        let mut s = setup(db.clone(), Limits::default()).await;
        let queue = Queue::new(db);
        s.notify = s.notify.with_jobs(queue.clone());
        (s, queue)
    }

    on_both!(notify: a_notice_goes_out_by_its_job after kernoid_store::MIGRATOR);
    async fn a_notice_goes_out_by_its_job(db: Db) {
        let (s, queue) = with_queue(db).await;
        // Rolled back: neither a notice nor a job.
        let mut tx = s.db.begin(Isolation::Locked).await.unwrap();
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

    on_both!(notify: a_failed_delivery_has_a_job_for_the_next_attempt after kernoid_store::MIGRATOR);
    async fn a_failed_delivery_has_a_job_for_the_next_attempt(db: Db) {
        let (s, queue) = with_queue(db).await;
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
