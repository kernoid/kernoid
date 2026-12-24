// SPDX-License-Identifier: AGPL-3.0-or-later
//! Privacy in a program without kernoid (KPR 0020), in PostgreSQL – on the tables kernoid's migrations made – and in
//! SQLite: requests, holds, rules and consents in a log of its own, holders of the program, objects in memory. For
//! PostgreSQL set `DATABASE_URL` as for the other crates' tests. In kernoid itself: `kernoid-server/tests/erasure.rs`.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use futures_util::{TryStreamExt, future::BoxFuture};
use jiff::{SignedDuration, Timestamp};
use kernoid_platform::privacy::{
    self, Privacy, PrivacyError,
    kernoid_db::{
        Changes, Db, Isolation, Object, Part, Retry,
        op::{at_most, is},
    },
    kernoid_privacy::{
        Hold, Holder, Subject, archive,
        holder::{ArchiveWriter, DataKind, Erased, HolderError, Location, Scope},
        request::{Kind, Periods, State},
        retention::{Covers, Rule},
    },
};
use kernoid_store::{
    MainKeys, MemoryObjects, ObjectError, Objects,
    crypto::Key,
    objects::{Body, Upload},
};
use uuid::Uuid;

mod common;
use common::on_both;

const INSTANCE: Uuid = Uuid::from_u128(1);
const TENANT: Uuid = Uuid::from_u128(2);
const WHO: &str = "admin";

/// Notes and pictures of people, by their ids: subject, kind.
#[derive(Default)]
struct Store {
    kept: Mutex<BTreeMap<String, (String, String)>>,
    restricted: Mutex<BTreeSet<String>>,
    /// Fails to erase while set.
    broken: AtomicBool,
    /// How large an entry an export has.
    large: AtomicUsize,
}

impl Store {
    fn add(&self, id: &str, subject: &str, kind: &str) {
        self.kept.lock().unwrap().insert(id.into(), (subject.into(), kind.into()));
    }

    fn ids(&self) -> Vec<String> {
        self.kept.lock().unwrap().keys().cloned().collect()
    }
}

struct Notes(Arc<Store>);

impl Holder for Notes {
    fn name(&self) -> &str {
        "notes"
    }

    fn inventory(&self) -> Vec<DataKind> {
        let kind = |kind: &str| DataKind {
            kind: kind.into(),
            purpose: "remembering".into(),
            basis: "the use of the program".into(),
            location: Location::Server,
            retention: "until removed".into(),
        };
        vec![kind("notes"), kind("pictures")]
    }

    fn objects<'a>(
        &'a self,
        subject: &'a Subject,
        ids: &'a [String],
    ) -> kernoid_platform::privacy::kernoid_privacy::holder::BoxFuture<'a, Result<Vec<(String, String)>, HolderError>>
    {
        let kept = self.0.kept.lock().unwrap();
        let theirs = ids.iter().filter_map(|id| {
            kept.get(id).filter(|(whose, _)| *whose == subject.id).map(|(_, kind)| (id.clone(), kind.clone()))
        });
        let theirs = theirs.collect();
        Box::pin(std::future::ready(Ok(theirs)))
    }

    fn kind_of<'a>(
        &'a self,
        _tenant: &'a str,
        id: &'a str,
    ) -> kernoid_platform::privacy::kernoid_privacy::holder::BoxFuture<'a, Result<Option<String>, HolderError>> {
        let kind = self.0.kept.lock().unwrap().get(id).map(|(_, kind)| kind.clone());
        Box::pin(std::future::ready(Ok(kind)))
    }

    fn export<'a>(
        &'a self,
        subject: &'a Subject,
        out: &'a mut dyn ArchiveWriter,
    ) -> kernoid_platform::privacy::kernoid_privacy::holder::BoxFuture<'a, Result<(), HolderError>> {
        Box::pin(async move {
            out.start("all.bin").map_err(HolderError::new)?;
            let mut state = subject.id.len() as u64;
            for _ in 0..self.0.large.load(Ordering::Relaxed) {
                // Nothing deflate makes small.
                let piece: Vec<u8> = (0..1 << 17)
                    .flat_map(|_| {
                        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                        (state >> 16).to_le_bytes()
                    })
                    .collect();
                out.push(&piece).map_err(HolderError::new)?;
                out.ready().await;
            }
            out.end().map_err(HolderError::new)
        })
    }

    fn erase<'a>(
        &'a self,
        subject: &'a Subject,
        scope: &'a Scope,
    ) -> kernoid_platform::privacy::kernoid_privacy::holder::BoxFuture<'a, Result<Erased, HolderError>> {
        Box::pin(async move {
            if self.0.broken.load(Ordering::Relaxed) {
                return Err(HolderError::new("the store is away"));
            }
            self.0.kept.lock().unwrap().retain(|_, (whose, kind)| *whose != subject.id || !scope.includes(kind));
            let erased = ["notes", "pictures"].into_iter().filter(|kind| scope.includes(kind));
            Ok(Erased { erased: erased.map(Into::into).collect(), held: Vec::new() })
        })
    }

    fn restrict<'a>(
        &'a self,
        subject: &'a Subject,
        on: bool,
    ) -> kernoid_platform::privacy::kernoid_privacy::holder::BoxFuture<'a, Result<(), HolderError>> {
        let mut restricted = self.0.restricted.lock().unwrap();
        if on {
            restricted.insert(subject.id.clone())
        } else {
            restricted.remove(&subject.id)
        };
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Objects in memory that count what is written and fail when told to.
#[derive(Debug, Clone, Default)]
struct Watched {
    inner: MemoryObjects,
    written: Arc<AtomicUsize>,
    broken: Arc<AtomicBool>,
}

impl Objects for Watched {
    fn put(&self, key: &str, bytes: Bytes) -> BoxFuture<'_, Result<(), ObjectError>> {
        if self.broken.load(Ordering::Relaxed) {
            // Any failure of the storage.
            return Box::pin(std::future::ready(Err(ObjectError::NotFound)));
        }
        self.written.fetch_add(1, Ordering::Relaxed);
        self.inner.put(key, bytes)
    }

    fn get(&self, key: &str, range: Option<Range<u64>>) -> BoxFuture<'_, Result<Body, ObjectError>> {
        self.inner.get(key, range)
    }

    fn head(&self, key: &str) -> BoxFuture<'_, Result<u64, ObjectError>> {
        self.inner.head(key)
    }

    fn delete(&self, key: &str) -> BoxFuture<'_, Result<(), ObjectError>> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> BoxFuture<'_, Result<Vec<String>, ObjectError>> {
        self.inner.list(prefix)
    }

    fn copy(&self, from: &str, to: &str) -> BoxFuture<'_, Result<(), ObjectError>> {
        self.inner.copy(from, to)
    }

    fn upload(&self, key: &str) -> BoxFuture<'_, Result<Box<dyn Upload>, ObjectError>> {
        self.inner.upload(key)
    }
}

fn key(byte: &str) -> Key {
    Key::from_hex(&byte.repeat(32)).unwrap()
}

struct Program {
    privacy: Privacy,
    store: Arc<Store>,
    objects: Watched,
    db: Db,
}

async fn program(db: Db) -> Program {
    privacy::migrate_alone(&db).await.unwrap();
    privacy::migrate_alone(&db).await.unwrap();
    let (store, objects) = (Arc::new(Store::default()), Watched::default());
    let privacy = Privacy::alone(db.clone(), MainKeys::new(key("11"), Vec::new()))
        .with_objects(Arc::new(objects.clone()))
        .with_holder(Arc::new(Notes(store.clone())));
    Program { privacy, store, objects, db }
}

impl Program {
    async fn consent(&self, subject: &str) {
        if self.privacy.consent_texts(INSTANCE, TENANT).await.unwrap().is_empty() {
            let texts = BTreeMap::from([("en".into(), "May we?".into())]);
            self.privacy.publish_consent_text(INSTANCE, TENANT, "news", texts, Vec::new(), WHO).await.unwrap();
        }
        let by = Some("a parent");
        self.privacy.decide_consent(INSTANCE, TENANT, subject, "news", 1, true, by, WHO).await.unwrap();
    }

    async fn grace(&self, days: u32) {
        let periods = Periods { grace_days: days, ..Periods::default() };
        self.privacy.set_periods(INSTANCE, TENANT, &periods, WHO).await.unwrap();
    }

    async fn ask(&self, subject: &str, kind: Kind) -> Uuid {
        self.privacy.request(INSTANCE, TENANT, subject, kind, WHO, Timestamp::now()).await.unwrap()
    }

    /// Runs the worker's job until nothing moves.
    async fn work(&self, now: Timestamp) {
        while self.privacy.run_due(now).await.unwrap().moved > 0 {}
    }

    async fn state(&self, request: Uuid) -> State {
        self.privacy.request_view(request).await.unwrap().state
    }

    async fn count(&self, part: &Part, table: &str) -> u64 {
        self.db.count(part.of(table).all(), 100_000).await.unwrap()
    }

    async fn hold(&self, covers: Covers) -> Uuid {
        let hold = Hold { covers, reason: "a dispute".into(), end: None };
        self.privacy.set_hold(INSTANCE, TENANT, &hold, WHO).await.unwrap()
    }
}

fn days(count: i64) -> Timestamp {
    Timestamp::now() + SignedDuration::from_hours(24 * count)
}

on_both!(privacy: a_person_is_erased after kernoid_store::MIGRATOR);
async fn a_person_is_erased(db: Db) {
    let it = program(db).await;
    for (id, subject) in [("a", "alice"), ("b", "bob")] {
        it.store.add(id, subject, "notes");
        it.consent(subject).await;
    }
    let consents = it.privacy.consents(INSTANCE, "alice").await.unwrap();
    assert_eq!((consents.len(), consents[0].by.as_deref()), (1, Some("a parent")));

    // Withdrawn in the grace period, nothing happened.
    it.grace(14).await;
    let request = it.ask("alice", Kind::Erase).await;
    assert!(it.privacy.request(INSTANCE, TENANT, "alice", Kind::Erase, WHO, Timestamp::now()).await.is_err());
    it.work(Timestamp::now()).await;
    assert_eq!(it.state(request).await, State::Waiting);
    assert!(it.store.restricted.lock().unwrap().contains("alice"));
    it.privacy.withdraw(INSTANCE, TENANT, request, WHO).await.unwrap();
    assert!(it.store.restricted.lock().unwrap().is_empty());

    // A store that is away is asked again.
    let request = it.ask("alice", Kind::Erase).await;
    it.work(Timestamp::now()).await;
    it.store.broken.store(true, Ordering::Relaxed);
    it.work(days(15)).await;
    let view = it.privacy.request_view(request).await.unwrap();
    assert_eq!((view.state, view.last_error.is_some()), (State::Erasing, true));
    assert!(view.attempts > 0);
    it.store.broken.store(false, Ordering::Relaxed);
    // So is a storage that does not take the list: until it has it, the erasure is not done.
    it.objects.broken.store(true, Ordering::Relaxed);
    it.work(days(15)).await;
    assert_eq!((it.state(request).await, it.store.ids()), (State::Erasing, vec!["b".to_owned()]));
    it.objects.broken.store(false, Ordering::Relaxed);
    it.work(days(15)).await;
    assert_eq!(it.state(request).await, State::Done);

    assert!(it.privacy.consents(INSTANCE, "alice").await.unwrap()[0].by.is_none(), "its key is destroyed");
    assert_eq!(it.privacy.consents(INSTANCE, "bob").await.unwrap()[0].by.as_deref(), Some("a parent"));
    let records = it.privacy.records(INSTANCE, TENANT).await.unwrap();
    assert_eq!((records.len(), records[0].erased.clone()), (1, vec!["notes".to_owned(), "pictures".to_owned()]));
    assert_eq!(it.objects.inner.list("privacy/").await.unwrap().len(), 1);
    let again = it.privacy.request(INSTANCE, TENANT, "alice", Kind::Erase, WHO, Timestamp::now()).await;
    assert!(matches!(again, Err(PrivacyError::Refused(_))), "{again:?}");
}

on_both!(privacy: what_is_held_stays after kernoid_store::MIGRATOR);
async fn what_is_held_stays(db: Db) {
    let it = program(db).await;
    it.grace(0).await;
    for (id, subject, kind) in
        [("a1", "alice", "notes"), ("a2", "alice", "pictures"), ("b1", "bob", "notes"), ("b2", "bob", "pictures")]
    {
        it.store.add(id, subject, kind);
    }
    // One picture of Alice's: her pictures stay, and nothing else does.
    let hold = it.hold(Covers::Object("a2".into())).await;
    // Its kind is kept with the hold; of an object nobody knows, and of other holds, there is none.
    let more = [Covers::Object("gone".into()), Covers::Kind("recipes".into())];
    let more = [it.hold(more[0].clone()).await, it.hold(more[1].clone()).await];
    let kinds = it.privacy.holds(INSTANCE, TENANT, Timestamp::now()).await.unwrap();
    let kind = |id: Uuid| kinds.iter().find(|held| held.id == id).unwrap().object_kind.as_deref();
    assert_eq!((kind(hold), kind(more[0]), kind(more[1])), (Some("pictures"), None, None));
    for hold in more {
        it.privacy.lift_hold(INSTANCE, TENANT, hold, WHO).await.unwrap();
    }
    let alice = it.ask("alice", Kind::Erase).await;
    let bob = it.ask("bob", Kind::Erase).await;
    it.work(Timestamp::now()).await;
    assert_eq!((it.state(alice).await, it.state(bob).await), (State::Restricted, State::Done));
    assert_eq!(it.store.ids(), ["a2"]);
    it.work(days(1)).await;
    assert_eq!(it.store.ids(), ["a2"]);
    it.privacy.lift_hold(INSTANCE, TENANT, hold, WHO).await.unwrap();
    it.work(Timestamp::now()).await;
    assert_eq!((it.state(alice).await, it.store.ids().len()), (State::Done, 0));

    // A deletion is refused by a hold on the subject or its kinds, in the program's own transaction.
    it.store.add("c", "carol", "notes");
    let hold = it.hold(Covers::Kind("notes".into())).await;
    let mut tx = it.db.begin(Isolation::Locked).await.unwrap();
    assert!(it.privacy.refuse_held(&mut tx, INSTANCE, TENANT, Some("carol")).await.is_err());
    drop(tx);
    it.privacy.lift_hold(INSTANCE, TENANT, hold, WHO).await.unwrap();
    // One that is rolled back begins nothing; it takes over an open request.
    let open = it.ask("carol", Kind::Erase).await;
    for commit in [false, true] {
        let mut tx = it.db.begin(Isolation::Locked).await.unwrap();
        it.privacy.refuse_held(&mut tx, INSTANCE, TENANT, Some("carol")).await.unwrap();
        assert_eq!(it.privacy.begin_erasure_in(&mut tx, INSTANCE, TENANT, "carol", WHO).await.unwrap(), open);
        if commit {
            tx.commit().await.unwrap()
        } else {
            tx.rollback().await.unwrap()
        }
        assert_eq!(it.state(open).await, if commit { State::Erasing } else { State::Requested });
    }
    it.work(Timestamp::now()).await;
    assert_eq!((it.state(open).await, it.store.ids().len()), (State::Done, 0));
}

on_both!(privacy: the_list_is_written_once_for_many after kernoid_store::MIGRATOR);
async fn the_list_is_written_once_for_many(db: Db) {
    let it = program(db).await;
    it.grace(0).await;
    let mut requests = Vec::new();
    for n in 0..40 {
        requests.push(it.ask(&format!("person {n}"), Kind::Erase).await);
    }
    it.work(Timestamp::now()).await;
    for request in requests {
        assert_eq!(it.state(request).await, State::Done);
    }
    assert_eq!(it.objects.written.load(Ordering::Relaxed), 1);
    // Nothing new: it is not written again.
    it.privacy.store_erased_list(INSTANCE).await.unwrap();
    assert_eq!(it.objects.written.load(Ordering::Relaxed), 1);
}

on_both!(privacy: a_restored_backup_forgets_again after kernoid_store::MIGRATOR);
async fn a_restored_backup_forgets_again(db: Db) {
    let it = program(db).await;
    it.grace(0).await;
    let (deleted, kept) = (Uuid::from_u128(7), Uuid::from_u128(8));
    it.privacy.note_deleted_tenant(it.db.begin(Isolation::Locked).await.unwrap(), INSTANCE, kept).await.unwrap();
    let mut tx = it.db.begin(Isolation::Locked).await.unwrap();
    it.privacy.note_deleted_tenant(&mut tx, INSTANCE, deleted).await.unwrap();
    tx.commit().await.unwrap();
    it.ask("alice", Kind::Erase).await;
    it.work(Timestamp::now()).await;

    // What a backup from before brings: no trace of the erasure nor of the secret of its hashes, and her keys again.
    for table in ["privacy_erased", "privacy_secrets", "privacy_requests", "privacy_records"] {
        it.db.remove_all(privacy::part().of(table).all()).await.unwrap();
    }
    // Whoever asks first, no new secret is made that would find nobody on the list.
    assert_eq!(it.privacy.deleted_tenants(INSTANCE, &[deleted, kept]).await.unwrap(), [deleted]);
    it.store.add("a", "alice", "notes");
    it.store.add("b", "bob", "notes");
    it.consent("alice").await;
    it.consent("bob").await;
    assert_eq!(it.privacy.apply_erased_list(Timestamp::now()).await.unwrap(), 1);
    assert_eq!(it.privacy.apply_erased_list(Timestamp::now()).await.unwrap(), 0);
    assert_eq!(it.store.ids(), ["b"]);
    assert!(it.privacy.consents(INSTANCE, "alice").await.unwrap()[0].by.is_none());
    let requests = it.privacy.requests(INSTANCE, TENANT).await.unwrap();
    assert_eq!((requests.len(), requests[0].state), (1, State::Done));
    assert_eq!(it.privacy.deleted_tenants(INSTANCE, &[deleted, kept]).await.unwrap(), [deleted]);
}

on_both!(privacy: a_list_that_was_kept_is_put_back after kernoid_store::MIGRATOR);
async fn a_list_that_was_kept_is_put_back(db: Db) {
    let it = program(db).await;
    it.grace(0).await;
    assert!(it.privacy.erased_list(INSTANCE).await.unwrap().is_none());
    it.ask("bob", Kind::Erase).await;
    it.work(Timestamp::now()).await;
    let older = it.privacy.erased_list(INSTANCE).await.unwrap().unwrap();
    it.ask("alice", Kind::Erase).await;
    it.work(Timestamp::now()).await;
    let kept = it.privacy.erased_list(INSTANCE).await.unwrap().unwrap();

    // The database of the backup, which knows of nobody, beside object storage whose list does not know of Alice.
    let forget = async || {
        for table in ["privacy_erased", "privacy_secrets", "privacy_requests", "privacy_records"] {
            it.db.remove_all(privacy::part().of(table).all()).await.unwrap();
        }
    };
    let list = async || {
        let list = it.privacy.erased_list(INSTANCE).await.unwrap().unwrap();
        list["erased"].as_array().unwrap().len()
    };
    forget().await;
    for key in it.objects.list("").await.unwrap() {
        it.objects.delete(&key).await.unwrap();
    }
    assert_eq!(it.privacy.put_back_erased_list(INSTANCE, &older).await.unwrap(), 1);
    assert_eq!(list().await, 1);
    forget().await;
    assert_eq!(it.privacy.put_back_erased_list(INSTANCE, &kept).await.unwrap(), 2);
    assert_eq!(list().await, 2);
    // An older one takes nobody off it.
    assert_eq!(it.privacy.put_back_erased_list(INSTANCE, &older).await.unwrap(), 1);
    assert_eq!(list().await, 2);
    it.consent("alice").await;
    assert_eq!(it.privacy.apply_erased_list(Timestamp::now()).await.unwrap(), 1);
    assert!(it.privacy.put_back_erased_list(INSTANCE, &serde_json::json!({ "erased": [] })).await.is_err());
}

on_both!(privacy: a_restore_brings_back_on_purpose after kernoid_store::MIGRATOR);
async fn a_restore_brings_back_on_purpose(db: Db) {
    let it = program(db).await;
    it.grace(0).await;
    let back = async |subject: Option<&str>| it.privacy.bring_back(INSTANCE, TENANT, subject, WHO).await;
    for subject in ["alice", "bob"] {
        it.consent(subject).await;
        it.ask(subject, Kind::Erase).await;
    }
    it.work(Timestamp::now()).await;
    let forget = async || {
        for table in ["privacy_erased", "privacy_secrets", "privacy_requests", "privacy_records"] {
            it.db.remove_all(privacy::part().of(table).all()).await.unwrap();
        }
        for subject in ["alice", "bob", "carol"] {
            it.consent(subject).await;
        }
    };
    // One of two comes back and stays; the other is erased again, and so is she if she asks.
    forget().await;
    assert!(matches!(back(Some("carol")).await, Err(PrivacyError::Refused(_))));
    assert_eq!(back(Some("alice")).await.unwrap(), 1);
    assert!(matches!(back(Some("alice")).await, Err(PrivacyError::Refused(_))));
    assert_eq!(it.privacy.apply_erased_list(Timestamp::now()).await.unwrap(), 1);
    it.privacy.store_erased_list(INSTANCE).await.unwrap();
    let by = async |subject: &str| it.privacy.consents(INSTANCE, subject).await.unwrap().last().unwrap().by.clone();
    assert_eq!((by("alice").await.is_some(), by("bob").await), (true, None));

    // A tenant, with those who were erased since it was deleted – not with whom it had erased before.
    let mut tx = it.db.begin(Isolation::Locked).await.unwrap();
    it.privacy.note_deleted_tenant(&mut tx, INSTANCE, TENANT).await.unwrap();
    tx.commit().await.unwrap();
    it.ask("alice", Kind::Erase).await;
    it.work(Timestamp::now()).await;
    forget().await;
    assert!(matches!(back(Some("alice")).await, Err(PrivacyError::Refused(_))));
    assert_eq!(back(None).await.unwrap(), 2);
    assert!(it.privacy.deleted_tenants(INSTANCE, &[TENANT]).await.unwrap().is_empty());
    assert_eq!(it.privacy.apply_erased_list(Timestamp::now()).await.unwrap(), 1);
    assert_eq!((by("alice").await.is_some(), by("bob").await), (true, None));
}

on_both!(privacy: one_request_of_a_kind_at_a_time after kernoid_store::MIGRATOR);
async fn one_request_of_a_kind_at_a_time(db: Db) {
    let it = program(db).await;
    for kind in [Kind::Erase, Kind::Export] {
        let ask = || it.privacy.request(INSTANCE, TENANT, "alice", kind, WHO, Timestamp::now());
        let asked = futures_util::future::join_all((0..8).map(|_| ask())).await;
        assert_eq!(asked.iter().filter(|made| made.is_ok()).count(), 1, "{asked:?}");
        for refused in asked.into_iter().filter_map(Result::err) {
            assert!(refused.to_string().contains("already open"), "{refused:?}");
        }
    }
    assert_eq!(it.privacy.requests(INSTANCE, TENANT).await.unwrap().len(), 2);
}

on_both!(privacy: an_export_larger_than_a_part after kernoid_store::MIGRATOR);
async fn an_export_larger_than_a_part(db: Db) {
    let it = program(db).await;
    it.store.large.store(10, Ordering::Relaxed);
    let request = it.ask("alice", Kind::Export).await;
    it.work(Timestamp::now()).await;
    let view = it.privacy.request_view(request).await.unwrap();
    assert_eq!((view.state, view.last_error), (State::Done, None));
    let file = it.privacy.export_file(request, Timestamp::now()).await.unwrap();
    assert!(file.size > 9 << 20, "{}", file.size);
    let parts: Vec<Bytes> = it.privacy.read_export(&file).unwrap().try_collect().await.unwrap();
    assert!(parts.len() > 1);
    let whole = parts.concat();
    assert_eq!(whole.len() as u64, file.size);
    archive::verify(&whole).unwrap();
    // Sealed where it lies, and gone once its link has expired.
    let stored = it.objects.inner.list("privacy/exports/").await.unwrap();
    assert_eq!(stored.len(), parts.len());
    assert_ne!(it.objects.inner.read(&stored[0]).await.unwrap()[..64], whole[..64]);
    it.work(days(3)).await;
    assert_eq!(it.objects.inner.list("privacy/exports/").await.unwrap().len(), parts.len());
    assert!(it.privacy.export_file(request, days(8)).await.is_err());
    it.work(days(8)).await;
    assert!(it.objects.inner.list("privacy/exports/").await.unwrap().is_empty());

    // An erasure takes it along at once.
    let request = it.ask("alice", Kind::Export).await;
    it.work(Timestamp::now()).await;
    it.grace(0).await;
    it.ask("alice", Kind::Erase).await;
    it.work(Timestamp::now()).await;
    assert!(it.objects.inner.list("privacy/exports/").await.unwrap().is_empty());
    assert!(it.privacy.export_file(request, Timestamp::now()).await.is_err());
}

on_both!(privacy: the_main_key_is_changed after kernoid_store::MIGRATOR);
async fn the_main_key_is_changed(db: Db) {
    let it = program(db).await;
    it.grace(0).await;
    it.consent("alice").await;
    it.ask("bob", Kind::Erase).await;
    it.work(Timestamp::now()).await;
    let with = |main| Privacy::alone(it.db.clone(), main).with_objects(Arc::new(it.objects.clone()));
    let both = with(MainKeys::new(key("22"), vec![key("11")]));
    assert_eq!(both.consents(INSTANCE, "alice").await.unwrap()[0].by.as_deref(), Some("a parent"));
    // Alice's key and the secret.
    assert_eq!(both.rewrap().await.unwrap(), 2);
    assert_eq!(both.rewrap().await.unwrap(), 0);
    let new = with(MainKeys::new(key("22"), Vec::new()));
    assert_eq!(new.consents(INSTANCE, "alice").await.unwrap()[0].by.as_deref(), Some("a parent"));
    new.adopt_erased_list(INSTANCE).await.unwrap();
    assert!(new.request(INSTANCE, TENANT, "bob", Kind::Erase, WHO, Timestamp::now()).await.is_err());
}

on_both!(privacy: many_at_once after kernoid_store::MIGRATOR);
async fn many_at_once(db: Db) {
    let it = Arc::new(program(db).await);
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..12 {
        let it = it.clone();
        tasks.spawn(async move {
            let texts = BTreeMap::from([("en".into(), format!("{n}"))]);
            it.privacy.publish_consent_text(INSTANCE, TENANT, "news", texts, Vec::new(), WHO).await.unwrap()
        });
    }
    let versions: BTreeSet<u32> = tasks.join_all().await.into_iter().collect();
    assert_eq!(versions, (1..=12).collect());
    // Decisions of one person: each is kept, and they have one key.
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..12 {
        let it = it.clone();
        tasks.spawn(async move {
            let (given, by) = (n % 2 == 0, format!("{n}"));
            let made = it.privacy.decide_consent(INSTANCE, TENANT, "alice", "news", 1, given, Some(&by), WHO);
            made.await.unwrap();
        });
    }
    tasks.join_all().await;
    let by: BTreeSet<_> =
        it.privacy.consents(INSTANCE, "alice").await.unwrap().into_iter().filter_map(|decision| decision.by).collect();
    assert_eq!(by.len(), 12);
    assert_eq!(it.count(privacy::part(), "privacy_subject_keys").await, 1);

    // A hold and a deletion: one of the two is told of the other.
    for n in 0..10 {
        let subject = format!("person {n}");
        let hold = async {
            let covers = Covers::Subject(subject.clone());
            it.privacy.set_hold(INSTANCE, TENANT, &Hold { covers, reason: "why".into(), end: None }, WHO).await.unwrap()
        };
        let deletion = async {
            loop {
                let mut tx = it.db.begin(Isolation::Locked).await.unwrap();
                match it.privacy.refuse_held(&mut tx, INSTANCE, TENANT, Some(&subject)).await {
                    Err(error) if error.is_again() => continue,
                    Err(_) => return false,
                    Ok(()) => {}
                }
                it.privacy.begin_erasure_in(&mut tx, INSTANCE, TENANT, &subject, WHO).await.unwrap();
                // No hold is in force until this is over.
                assert!(it.privacy.holds(INSTANCE, TENANT, Timestamp::now()).await.unwrap().is_empty());
                tx.commit().await.unwrap();
                return true;
            }
        };
        let (hold, begun) = tokio::join!(hold, deletion);
        let open = it.privacy.requests(INSTANCE, TENANT).await.unwrap();
        assert_eq!(begun, open.iter().any(|request| request.subject == subject));
        it.privacy.lift_hold(INSTANCE, TENANT, hold, WHO).await.unwrap();
    }
}

on_both!(privacy: no_request_is_passed_over after kernoid_store::MIGRATOR);
async fn no_request_is_passed_over(db: Db) {
    let it = program(db).await;
    // More than one page, all of the same moment; without events, every step of them fails.
    let now = Timestamp::now();
    let mut tx = it.db.begin(Isolation::Locked).await.unwrap();
    for n in 0..2300 {
        let row = Object::new()
            .set("id", Uuid::now_v7())
            .set("instance_id", INSTANCE)
            .set("owner", TENANT)
            .set("subject", format!("person {n}"))
            .set("kind", "release")
            .set("state", "requested")
            .set("state_since", now)
            .set("requested_by", WHO)
            .set("requested_at", now);
        assert!(tx.insert(privacy::part().of("privacy_requests"), row).await.unwrap());
    }
    tx.commit().await.unwrap();
    assert_eq!(it.privacy.run_due(now).await.unwrap().failed, 2300);
}

on_both!(privacy: what_a_tenant_sets after kernoid_store::MIGRATOR);
async fn what_a_tenant_sets(db: Db) {
    let it = program(db).await;
    let rule = Rule { kind: "notes".into(), minimum_days: Some(10), maximum_days: Some(100) };
    it.privacy.set_retention(INSTANCE, TENANT, &rule, WHO).await.unwrap();
    assert_eq!(it.privacy.retention(INSTANCE, TENANT).await.unwrap(), [rule]);
    let alice = Uuid::from_u128(9);
    it.privacy.set_own_erasure(INSTANCE, TENANT, false, WHO).await.unwrap();
    let refused = it.privacy.request_own(INSTANCE, TENANT, alice, Kind::Erase, Timestamp::now()).await;
    assert!(matches!(refused, Err(PrivacyError::OwnErasureOff(_))), "{refused:?}");
    it.privacy.request_own(INSTANCE, TENANT, alice, Kind::Export, Timestamp::now()).await.unwrap();
    it.privacy.set_own_erasure(INSTANCE, TENANT, true, WHO).await.unwrap();
    it.privacy.request_own(INSTANCE, TENANT, alice, Kind::Erase, Timestamp::now()).await.unwrap();
    // Another tenant sees and withdraws nothing of it.
    let other = Uuid::from_u128(3);
    let mine = it.privacy.requests(INSTANCE, TENANT).await.unwrap();
    assert!(it.privacy.requests(INSTANCE, other).await.unwrap().is_empty());
    assert!(it.privacy.withdraw(INSTANCE, other, mine[0].id, WHO).await.is_err());
    // What the tenant set goes with it.
    let mut tx = it.db.begin(Isolation::Locked).await.unwrap();
    it.privacy.forget_owner(&mut tx, INSTANCE, TENANT).await.unwrap();
    tx.commit().await.unwrap();
    assert!(it.privacy.retention(INSTANCE, TENANT).await.unwrap().is_empty());
}

/// In a database with nothing else in it, by a role that may do no more than it needs; the log only grows.
#[sqlx::test(migrations = false)]
#[allow(clippy::disallowed_methods, reason = "roles: their names cannot be bound")]
async fn alone_in_postgres(pool: sqlx::PgPool) {
    use privacy::kernoid_db::postgres::PostgresDb;
    let role = format!("privacy_{}", Uuid::now_v7().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE ROLE {role} NOLOGIN"))).execute(&pool).await.unwrap();
    let owner = PostgresDb::new(pool.clone());
    privacy::migrate_alone(&owner.clone().into()).await.unwrap();
    owner.grant(privacy::part(), &role).await.unwrap();
    owner.grant(privacy::log_part(), &role).await.unwrap();
    let set = format!("SET ROLE {role}");
    let runtime = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let set = set.clone();
            Box::pin(async move { sqlx::query(sqlx::AssertSqlSafe(set)).execute(connection).await.map(drop) })
        })
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let (store, objects) = (Arc::new(Store::default()), Watched::default());
    let db = Db::from(runtime.clone());
    let privacy = Privacy::alone(db.clone(), MainKeys::new(key("11"), Vec::new()))
        .with_objects(Arc::new(objects.clone()))
        .with_holder(Arc::new(Notes(store.clone())));
    let it = Program { privacy, store, objects, db };
    it.grace(0).await;
    it.consent("alice").await;
    let hold = it.hold(Covers::Subject("alice".into())).await;
    it.privacy.lift_hold(INSTANCE, TENANT, hold, WHO).await.unwrap();
    it.ask("alice", Kind::Export).await;
    let request = it.ask("alice", Kind::Erase).await;
    it.work(Timestamp::now()).await;
    assert_eq!(it.state(request).await, State::Done);
    it.privacy.rewrap().await.unwrap();
    let log = || privacy::log_part().of("privacy_log").all().when(is("instance_id", INSTANCE));
    assert!(it.db.change_all(log().when(at_most("sequence", 1)), Changes::new().set("creator", "x")).await.is_err());
    assert!(it.db.remove_all(log()).await.is_err());
    runtime.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP OWNED BY {role}"))).execute(&pool).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP ROLE {role}"))).execute(&pool).await.unwrap();
}

on_both!(privacy: a_request_goes_as_far_as_it_can_at_once after kernoid_store::MIGRATOR);
async fn a_request_goes_as_far_as_it_can_at_once(db: Db) {
    let it = program(db).await;
    let now = Timestamp::now();
    it.store.add("a", "alice", "notes");
    it.store.add("b", "bob", "notes");
    // With a grace period she is out of use after one run, and waits.
    let (alice, export) = (it.ask("alice", Kind::Erase).await, it.ask("bob", Kind::Export).await);
    it.privacy.run_due(now).await.unwrap();
    assert_eq!((it.state(alice).await, it.state(export).await), (State::Waiting, State::Done));
    // It is over: one run ends it.
    it.privacy.run_due(now + SignedDuration::from_hours(24 * 15)).await.unwrap();
    assert_eq!(it.state(alice).await, State::Done);
    assert_eq!(it.store.ids(), ["b"]);
    // Without one, a single run does all of it; what is held ends the run instead of turning round.
    it.grace(0).await;
    it.store.add("c", "carol", "notes");
    let held = it.hold(Covers::Subject("carol".into())).await;
    let (bob, carol) = (it.ask("bob", Kind::Erase).await, it.ask("carol", Kind::Erase).await);
    it.privacy.run_due(now).await.unwrap();
    assert_eq!((it.state(bob).await, it.state(carol).await), (State::Done, State::Restricted));
    it.privacy.lift_hold(INSTANCE, TENANT, held, WHO).await.unwrap();
    it.privacy.run_due(now).await.unwrap();
    assert_eq!((it.state(carol).await, it.store.ids().len()), (State::Done, 0));
}
