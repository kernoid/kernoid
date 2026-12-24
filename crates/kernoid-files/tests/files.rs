// SPDX-License-Identifier: AGPL-3.0-or-later
//! The file store against PostgreSQL, with object storage in memory; set `DATABASE_URL` as for the other crates'
//! tests.

use std::{collections::HashMap, sync::Arc, sync::Mutex};

use bytes::Bytes;
use futures_util::StreamExt;
use kernoid_accounts::{Address, CHALLENGE_LABEL, DomainName, Identity, TxtLookup, role::Principal, services::Service};
use kernoid_files::{
    Content, Copying, FileAccess, Files, FilesError, Limits, LockRequest, MAX_DEPTH, NewNode, NodeUpdate, OnExists,
    Rights, Role, SetOptions,
};
use kernoid_store::events::EventStore;
use kernoid_store::{
    BlobStore, MainKeys, TenantKeys,
    crypto::Key,
    scan::{Scanner, Verdict},
};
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
    files: Files,
    pool: PgPool,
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
    Setup { identity, files: Files::new(pool.clone(), blobs.clone(), limits), pool, blobs, tenant }
}

impl Setup {
    async fn account(&self, local: &str) -> Uuid {
        let address = Address::parse(&format!("{local}@firma.example")).unwrap();
        let account = self.identity.add_account(self.tenant, &address, local, WHO).await.unwrap();
        self.identity.grant_service(account, Service::Files, WHO).await.unwrap();
        account
    }

    async fn content(&self, owner: Uuid, bytes: &'static [u8]) -> Content {
        self.files.store_bytes(owner, Bytes::from_static(bytes)).await.unwrap()
    }

    async fn read(&self, content: &Content) -> Vec<u8> {
        let mut out = Vec::new();
        let mut stream = std::pin::pin!(self.files.read(content, 0, content.stored.size));
        while let Some(part) = stream.next().await {
            out.extend_from_slice(&part.unwrap());
        }
        out
    }

    async fn collect(&self) {
        while kernoid_store::garbage::collect(&self.pool, &self.blobs, 100).await.unwrap() > 0 {}
    }

    async fn garbage(&self) -> Vec<String> {
        sqlx::query_scalar!("SELECT key FROM blob_garbage WHERE due_at <= now() ORDER BY key")
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }
}

fn options() -> SetOptions {
    SetOptions::default()
}

fn own(account: Uuid) -> FileAccess {
    FileAccess::own(account)
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_new_store_has_a_trash_that_stays(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let files = &setup.files;

    let nodes = files.nodes(alice).await.unwrap();
    assert_eq!(nodes.len(), 1);
    let trash = &nodes[0];
    assert_eq!((trash.name.as_str(), trash.role, trash.parent), ("Trash", Some(Role::Trash), None));
    assert_eq!(files.state(alice).await.unwrap(), 1);

    assert!(matches!(files.destroy(&own(alice), trash.id, true).await, Err(FilesError::Forbidden(_))));
    let rename = NodeUpdate { name: Some("Bin".into()), ..NodeUpdate::default() };
    assert!(matches!(files.update(&own(alice), trash.id, rename, &options()).await, Err(FilesError::Forbidden(_))));
    let hide = NodeUpdate { is_subscribed: Some(false), ..NodeUpdate::default() };
    assert!(!files.update(&own(alice), trash.id, hide, &options()).await.unwrap().node.is_subscribed);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn files_keep_their_content_and_versions(pool: PgPool) {
    let setup = setup(pool, Limits { versions_kept: 2, ..Limits::default() }).await;
    let alice = setup.account("alice").await;
    let files = &setup.files;
    let me = own(alice);

    let docs = files.create(&me, NewNode::directory(None, "Documents"), &options()).await.unwrap().node;
    let first = setup.content(alice, b"hello").await;
    let report = NewNode::file(Some(docs.id), "report.txt", first.clone(), Some("Text/Plain".into()));
    let report = files.create(&me, report, &options()).await.unwrap().node;
    assert_eq!((report.size, report.media_type.as_deref()), (Some(5), Some("text/plain")));
    let readable = files.readable(&me, report.content.unwrap()).await.unwrap();
    assert_eq!(setup.read(&readable.content).await, b"hello");
    assert_eq!(files.quota(alice).await.unwrap(), (5, None));
    assert!(setup.garbage().await.is_empty());

    // New content: the old one becomes a version and still counts; beyond two versions the oldest goes.
    for text in [&b"second"[..], b"third!", b"fourth!"] {
        let content = files.store_bytes(alice, Bytes::copy_from_slice(text)).await.unwrap();
        files.write(&me, report.id, content, Some("text/plain")).await.unwrap();
    }
    let versions = files.versions(&me, report.id).await.unwrap();
    let sizes: Vec<(u64, bool)> = versions.iter().map(|version| (version.size, version.current)).collect();
    assert_eq!(sizes, vec![(7, true), (6, false), (6, false)]);
    assert_eq!(files.quota(alice).await.unwrap().0, 19);
    // The first went; its part is garbage.
    assert_eq!(setup.garbage().await.len(), 1);

    // Restoring a version makes it current; the content it had becomes a version.
    let third = versions[1].id;
    let restored = files.restore(&me, report.id, third).await.unwrap();
    assert_eq!((restored.content, restored.size), (Some(third), Some(6)));
    let versions = files.versions(&me, report.id).await.unwrap();
    assert_eq!(versions[0].id, third);
    assert!(versions.iter().any(|version| version.size == 7 && !version.current));

    // A copy shares the parts: destroying the original leaves them for the copy.
    let shared = files.existing(third).await.unwrap();
    let copy = files.create(&me, NewNode::file(None, "copy.txt", shared, None), &options()).await.unwrap().node;
    files.destroy(&me, docs.id, true).await.unwrap();
    let copied = files.readable(&me, copy.content.unwrap()).await.unwrap();
    assert_eq!(setup.read(&copied.content).await, b"third!");
    assert_eq!(files.quota(alice).await.unwrap().0, 6);

    // Over the quota is refused, and nothing changes.
    setup.identity.set_files_quota(alice, Some(10), WHO).await.unwrap();
    let big = setup.content(alice, b"more than ten").await;
    let refused = files.create(&me, NewNode::file(None, "big.bin", big, None), &options()).await;
    assert!(matches!(refused, Err(FilesError::OverQuota)));
    assert_eq!(files.quota(alice).await.unwrap(), (6, Some(10)));
    // Asking about an account that never used files makes no store for it.
    let bob = setup.account("bob").await;
    assert_eq!(files.usage(bob).await.unwrap(), (0, None));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn large_content_is_stored_in_parts(pool: PgPool) {
    let setup = setup(pool, Limits { max_file_size: 20 * 1024 * 1024, ..Limits::default() }).await;
    let alice = setup.account("alice").await;
    let files = &setup.files;

    // 17 MiB arriving in small pieces: three parts, never all in memory at once.
    let piece = Bytes::from(vec![7u8; 64 * 1024]);
    let pieces = futures_util::stream::iter((0..272).map(move |_| Ok::<_, std::io::Error>(piece.clone())));
    let content = files.store(alice, pieces).await.unwrap();
    assert_eq!((content.stored.parts, content.stored.size), (3, 17 * 1024 * 1024));
    let node = files.create(&own(alice), NewNode::file(None, "big.bin", content, None), &options()).await.unwrap().node;
    let readable = files.readable(&own(alice), node.content.unwrap()).await.unwrap();
    // A range across the border of two parts.
    let start = 8 * 1024 * 1024 - 3;
    let mut range = Vec::new();
    let mut stream = std::pin::pin!(files.read(&readable.content, start, start + 6));
    while let Some(part) = stream.next().await {
        range.extend_from_slice(&part.unwrap());
    }
    assert_eq!(range, vec![7u8; 6]);

    // More than allowed is refused while it streams.
    let piece = Bytes::from(vec![0u8; 1024 * 1024]);
    let pieces = futures_util::stream::iter((0..21).map(move |_| Ok::<_, std::io::Error>(piece.clone())));
    match files.store(alice, pieces).await {
        Err(FilesError::TooLarge { .. }) => {}
        other => panic!("{other:?}"),
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn names_are_unique_among_siblings(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let files = &setup.files;
    let me = own(alice);
    let x = setup.content(alice, b"x").await;
    let file = |name: &str| NewNode::file(None, name, x.clone(), None);

    let first = files.create(&me, file("a.txt"), &options()).await.unwrap().node;
    match files.create(&me, file("a.txt"), &options()).await {
        Err(FilesError::AlreadyExists(existing)) => assert_eq!(existing, first.id),
        other => panic!("{other:?}"),
    }
    files.create(&me, file("A.txt"), &options()).await.unwrap();
    let insensitive = SetOptions { case_insensitive: true, ..options() };
    assert!(matches!(files.create(&me, file("a.TXT"), &insensitive).await, Err(FilesError::AlreadyExists(_))));

    let rename = SetOptions { on_exists: OnExists::Rename, ..options() };
    assert_eq!(files.create(&me, file("a.txt"), &rename).await.unwrap().node.name, "a (2).txt");
    let replace = SetOptions { on_exists: OnExists::Replace, ..options() };
    let replaced = files.create(&me, file("a.txt"), &replace).await.unwrap();
    assert_eq!(replaced.destroyed, vec![first.id]);
    assert!(files.get(alice, &[first.id]).await.unwrap().is_empty());
    let onto_trash = NewNode::directory(None, "Trash");
    assert!(matches!(files.create(&me, onto_trash, &replace).await, Err(FilesError::Forbidden(_))));
    for bad in ["", "..", "a/b", "x:y"] {
        assert!(matches!(files.create(&me, file(bad), &options()).await, Err(FilesError::Invalid(_))), "{bad}");
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_a_replaced_file_held_is_in_the_trash(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let (files, me) = (&setup.files, own(alice));
    let replace = SetOptions { on_exists: OnExists::Replace, ..options() };
    let folder = files.create(&me, NewNode::directory(None, "Work"), &options()).await.unwrap().node;
    let file = async |name: &str, bytes: &'static [u8], options: &SetOptions| {
        let content = setup.content(alice, bytes).await;
        files.create(&me, NewNode::file(Some(folder.id), name, content, None), options).await.unwrap()
    };
    let in_trash = async || {
        let nodes = files.nodes(alice).await.unwrap();
        let trash = nodes.iter().find(|node| node.role == Some(Role::Trash)).unwrap().id;
        nodes.into_iter().filter(|node| node.parent == Some(trash)).collect::<Vec<_>>()
    };
    let first = file("a.txt", b"one", &options()).await.node;
    let content = setup.content(alice, b"two").await;
    files.write(&me, first.id, content, None).await.unwrap();
    let used = files.usage(alice).await.unwrap();
    let state = files.state(alice).await.unwrap();

    // A new file of the name: the id is gone, and what it held – with its version – is a new file in the trash.
    let second = file("a.txt", b"three", &replace).await;
    assert_eq!(second.destroyed, vec![first.id]);
    let gone = in_trash().await.pop().unwrap();
    assert!(gone.id != first.id && gone.id != second.node.id);
    assert_eq!((gone.name.as_str(), gone.trashed_from), ("a.txt", Some(folder.id)));
    let held = files.versions(&me, gone.id).await.unwrap();
    assert_eq!(held.len(), 2);
    assert_eq!(setup.read(&files.readable(&me, held[0].id).await.unwrap().content).await, b"two");
    assert_eq!(setup.read(&files.readable(&me, held[1].id).await.unwrap().content).await, b"one");
    assert_eq!(files.usage(alice).await.unwrap().0, used.0 + 5);
    let changes = files.changes(alice, state, None).await.unwrap();
    assert!(changes.destroyed.contains(&first.id) && changes.created.contains(&gone.id), "{changes:?}");

    // The same for one moved and one copied onto it; the names in the trash get a number.
    let third = file("b.txt", b"four", &options()).await.node;
    let onto = NodeUpdate { name: Some("a.txt".into()), ..NodeUpdate::default() };
    let moved = files.update(&me, third.id, onto, &replace).await.unwrap();
    assert_eq!((moved.node.id, moved.destroyed), (third.id, vec![second.node.id]));
    let source = file("c.txt", b"five", &options()).await.node;
    let copying = Copying {
        from: &me,
        node: source.id,
        to: &me,
        parent: Some(folder.id),
        name: "a.txt".into(),
        options: replace,
        alone: false,
    };
    assert_eq!(files.copy(copying).await.unwrap().destroyed, vec![third.id]);
    let mut names: Vec<_> = in_trash().await.into_iter().map(|node| node.name).collect();
    names.sort();
    assert_eq!(names, ["a (2).txt", "a (3).txt", "a.txt"]);

    // In the trash there is no other place: what is replaced there is destroyed.
    let content = setup.content(alice, b"six").await;
    let again = files.create(&me, NewNode::file(gone.parent, "a.txt", content, None), &replace).await.unwrap();
    assert_eq!(again.destroyed, vec![gone.id]);
    assert_eq!(in_trash().await.len(), 3);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_tree_has_no_cycles_and_a_limited_depth(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let files = &setup.files;
    let me = own(alice);
    let dir = |parent, name: &str| NewNode::directory(parent, name);

    let a = files.create(&me, dir(None, "a"), &options()).await.unwrap().node;
    let b = files.create(&me, dir(Some(a.id), "b"), &options()).await.unwrap().node;
    let below_itself = NodeUpdate { parent: Some(Some(b.id)), ..NodeUpdate::default() };
    assert!(matches!(files.update(&me, a.id, below_itself, &options()).await, Err(FilesError::Invalid(_))));
    let up = NodeUpdate { parent: Some(None), ..NodeUpdate::default() };
    let moved = files.update(&me, b.id, up, &options()).await.unwrap().node;
    assert_eq!((moved.parent, moved.modified), (None, b.modified));
    let empty = setup.content(alice, b"").await;
    let file = files.create(&me, NewNode::file(None, "f", empty, None), &options()).await.unwrap().node;
    assert!(matches!(files.create(&me, dir(Some(file.id), "x"), &options()).await, Err(FilesError::Invalid(_))));

    let mut parent = a.id;
    for level in 1..MAX_DEPTH {
        parent = files.create(&me, dir(Some(parent), &format!("{level}")), &options()).await.unwrap().node.id;
    }
    assert!(matches!(files.create(&me, dir(Some(parent), "deeper"), &options()).await, Err(FilesError::Invalid(_))));
    let into_deep = NodeUpdate { parent: Some(Some(parent)), ..NodeUpdate::default() };
    assert!(matches!(files.update(&me, b.id, into_deep, &options()).await, Err(FilesError::Invalid(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn shared_directories_follow_the_rights(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let (alice, bob, carol) = (setup.account("alice").await, setup.account("bob").await, setup.account("carol").await);
    let files = &setup.files;

    let project = files.create(&own(alice), NewNode::directory(None, "Project"), &options()).await.unwrap().node;
    let private = files.create(&own(alice), NewNode::directory(None, "Private"), &options()).await.unwrap().node;
    let plan = setup.content(alice, b"plan").await;
    let plan = NewNode::file(Some(project.id), "plan.txt", plan, None);
    let plan = files.create(&own(alice), plan, &options()).await.unwrap().node;

    // Bob may read in Project; Carol has nothing.
    setup.identity.set_file_access(alice, Some(project.id), Principal::Account(bob), "r", WHO).await.unwrap();
    let as_bob = files.access(bob, alice).await.unwrap();
    assert!(as_bob.any() && !as_bob.may_create_top_level());
    let view = files.view(as_bob.clone()).await.unwrap();
    assert!(view.readable(plan.id) && view.node(private.id).is_none());
    assert!(files.readable(&as_bob, plan.content.unwrap()).await.is_ok());
    let changed = setup.content(alice, b"changed").await;
    assert!(matches!(files.write(&as_bob, plan.id, changed, None).await, Err(FilesError::Forbidden(_))));
    assert!(matches!(files.destroy(&as_bob, private.id, true).await, Err(FilesError::NotFound(_))));
    assert!(!files.access(carol, alice).await.unwrap().any());
    assert_eq!(files.shared_with(bob).await.unwrap()[0].owner, alice);

    // With more rights Bob writes, adds and removes – counted against Alice's quota.
    setup.identity.set_file_access(alice, Some(project.id), Principal::Account(bob), "randw", WHO).await.unwrap();
    let as_bob = files.access(bob, alice).await.unwrap();
    let draft = setup.content(alice, b"draft").await;
    let draft = NewNode::file(Some(project.id), "draft.txt", draft, None);
    let draft = files.create(&as_bob, draft, &options()).await.unwrap().node;
    assert_eq!(files.quota(alice).await.unwrap().0, 9);
    files.destroy(&as_bob, draft.id, false).await.unwrap();
    // Not at the top, and nothing moves out into what Bob cannot reach.
    let top = NewNode::directory(None, "Mine");
    assert!(matches!(files.create(&as_bob, top, &options()).await, Err(FilesError::Forbidden(_))));
    let out = NodeUpdate { parent: Some(Some(private.id)), ..NodeUpdate::default() };
    assert!(matches!(
        files.update(&as_bob, plan.id, out, &options()).await,
        Err(FilesError::NotFound(_) | FilesError::Forbidden(_))
    ));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_drive_belongs_to_the_tenant(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let (one, two) = (setup.account("one").await, setup.account("two").await);
    let files = &setup.files;
    let drive = setup.identity.add_drive(setup.tenant, "Acme", WHO).await.unwrap();
    assert_eq!(setup.identity.drives(setup.tenant).await.unwrap()[0].name, "Acme");
    // Nobody logs in as a drive, and it always has files.
    assert!(setup.identity.set_password(drive, "a password for nobody at all", WHO).await.is_err());
    assert!(setup.identity.revoke_service(drive, Service::Files, WHO).await.is_err());

    // A drive starts with its trash, and nobody but those with grants.
    let nodes = files.nodes(drive).await.unwrap();
    assert!(nodes.len() == 1 && nodes[0].role == Some(Role::Trash));
    assert!(!files.access(one, drive).await.unwrap().any());
    for member in [one, two] {
        setup.identity.set_file_access(drive, None, Principal::Account(member), "randws", WHO).await.unwrap();
    }
    let as_one = files.access(one, drive).await.unwrap();
    let as_two = files.access(two, drive).await.unwrap();
    assert!(as_one.may_create_top_level());
    let contracts = files.create(&as_one, NewNode::directory(None, "Contracts"), &options()).await.unwrap().node;
    let text = setup.content(drive, b"signed").await;
    let deal = NewNode::file(Some(contracts.id), "deal.txt", text, None);
    let deal = files.create(&as_two, deal, &options()).await.unwrap().node;
    assert_eq!(files.rights(&as_two, deal.id).await.unwrap(), Rights::ALL);
    assert_eq!(files.quota(drive).await.unwrap().0, 6);
    assert!(files.shared_with(two).await.unwrap().iter().any(|store| store.owner == drive && store.drive));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_drive_has_a_trash_that_keeps_the_rights(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let (one, two) = (setup.account("one").await, setup.account("two").await);
    let files = &setup.files;
    let drive = setup.identity.add_drive(setup.tenant, "Team", WHO).await.unwrap();
    setup.identity.set_file_access(drive, None, Principal::Account(one), "randws", WHO).await.unwrap();
    let as_one = files.access(one, drive).await.unwrap();
    let projects = files.create(&as_one, NewNode::directory(None, "Projects"), &options()).await.unwrap().node;
    let contracts = files.create(&as_one, NewNode::directory(None, "Contracts"), &options()).await.unwrap().node;
    let text = setup.content(drive, b"plan").await;
    let plan = files.create(&as_one, NewNode::file(Some(projects.id), "plan.txt", text, None), &options()).await;
    let plan = plan.unwrap().node;
    let text = setup.content(drive, b"deal").await;
    let deal = files.create(&as_one, NewNode::file(Some(contracts.id), "deal.txt", text, None), &options()).await;
    let deal = deal.unwrap().node;
    // Two may read and delete in Projects, nothing else – no right on the trash itself.
    setup.identity.set_file_access(drive, Some(projects.id), Principal::Account(two), "rd", WHO).await.unwrap();
    let as_two = files.access(two, drive).await.unwrap();
    let trash = files.nodes(drive).await.unwrap().into_iter().find(|node| node.role == Some(Role::Trash)).unwrap();
    let into_trash = NodeUpdate { parent: Some(Some(trash.id)), ..NodeUpdate::default() };

    // Deleting needs only the right to delete; in the trash the file keeps the rights of where it lay.
    let moved = files.update(&as_two, plan.id, into_trash.clone(), &options()).await.unwrap().node;
    assert_eq!((moved.parent, moved.trashed_from), (Some(trash.id), Some(projects.id)));
    let view = files.view(as_two.clone()).await.unwrap();
    assert!(view.readable(plan.id) && view.rights(plan.id).contains(Rights::DELETE));
    assert!(view.node(trash.id).is_some() && view.rights(trash.id).is_empty());
    // What two may not reach stays hidden, in the trash as well.
    files.update(&as_one, deal.id, into_trash.clone(), &options()).await.unwrap();
    let view = files.view(as_two.clone()).await.unwrap();
    assert!(view.node(deal.id).is_none());
    assert!(matches!(
        files
            .update(&as_two, deal.id, NodeUpdate { name: Some("x".into()), ..NodeUpdate::default() }, &options())
            .await,
        Err(FilesError::NotFound(_) | FilesError::Forbidden(_))
    ));
    // Taking it out is a move: two may not, one may – and the file forgets where it came from.
    let back = NodeUpdate { parent: Some(Some(projects.id)), ..NodeUpdate::default() };
    assert!(matches!(files.update(&as_two, plan.id, back.clone(), &options()).await, Err(FilesError::Forbidden(_))));
    let restored = files.update(&as_one, plan.id, back, &options()).await.unwrap().node;
    assert_eq!((restored.parent, restored.trashed_from), (Some(projects.id), None));
    // Destroying in the trash takes the rights of where it lay too.
    files.update(&as_two, plan.id, into_trash, &options()).await.unwrap();
    files.destroy(&as_two, plan.id, false).await.unwrap();
    assert!(files.get(drive, &[plan.id]).await.unwrap().is_empty());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_is_deleted_in_a_share_goes_into_a_trash_nobody_shows(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let (alice, bob, carol) = (setup.account("alice").await, setup.account("bob").await, setup.account("carol").await);
    let files = &setup.files;
    let me = own(alice);
    let shared = files.create(&me, NewNode::directory(None, "Shared"), &options()).await.unwrap().node;
    let file = async |parent: Option<Uuid>, name: &'static str| {
        let content = setup.content(alice, name.as_bytes()).await;
        files.create(&me, NewNode::file(parent, name, content, None), &options()).await.unwrap().node
    };
    // Alice's own, deleted: bob never learns of it.
    let secret = file(None, "plan.txt").await;
    let trash = files.trash(&me, secret.id).await.unwrap();
    assert_eq!((trash.name.as_str(), trash.trashed_from), ("plan.txt", None));
    let trash = trash.parent.unwrap();
    let grant = async |who, rights| {
        setup.identity.set_file_access(alice, Some(shared.id), Principal::Account(who), rights, WHO).await.unwrap();
        files.access(who, alice).await.unwrap()
    };
    let as_bob = grant(bob, "rd").await;
    assert!(files.view(as_bob.clone()).await.unwrap().node(trash).is_none());

    // The name is the same whether or not one like it is there.
    let (taken, free) = (file(Some(shared.id), "plan.txt").await, file(Some(shared.id), "free.txt").await);
    for (node, stem) in [(&taken, "plan (20"), (&free, "free (20")] {
        let gone = files.trash(&as_bob, node.id).await.unwrap();
        assert_eq!((gone.parent, gone.trashed_from), (Some(trash), Some(shared.id)));
        assert!(gone.name.starts_with(stem) && gone.name.ends_with(").txt"), "{}", gone.name);
        assert_eq!(gone.name.len(), "plan (2026-12-23 14.30.05.123).txt".len());
        // Once more is harmless.
        assert_eq!(files.trash(&as_bob, node.id).await.unwrap(), gone);
    }
    // The same where bob knows the trash by now and names it himself, whatever he asks for.
    let again = file(Some(shared.id), "plan.txt").await;
    let into = NodeUpdate { parent: Some(Some(trash)), ..NodeUpdate::default() };
    for on_exists in [OnExists::Refuse, OnExists::Replace] {
        let gone = files.update(&as_bob, again.id, into.clone(), &SetOptions { on_exists, ..options() }).await.unwrap();
        assert!(gone.node.name.starts_with("plan (20") && gone.destroyed.is_empty(), "{}", gone.node.name);
    }
    // He sees what he could read before, and nothing else there.
    let view = files.view(as_bob.clone()).await.unwrap();
    assert!(view.readable(taken.id) && view.node(secret.id).is_none() && view.rights(trash).is_empty());
    assert!(matches!(files.trash(&as_bob, secret.id).await, Err(FilesError::NotFound(_))));

    // It takes the right to delete, and Alice's own names get a number.
    let kept = file(Some(shared.id), "plan.txt").await;
    let as_carol = grant(carol, "ranw").await;
    assert!(matches!(files.trash(&as_carol, kept.id).await, Err(FilesError::Forbidden(_))));
    assert!(matches!(files.trash(&as_carol, taken.id).await, Err(FilesError::Forbidden(_))));
    assert_eq!(files.trash(&me, kept.id).await.unwrap().name, "plan (2).txt");
    assert!(matches!(files.trash(&me, trash).await, Err(FilesError::Forbidden(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn locks_keep_others_out(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let files = &setup.files;
    let shared = files.create(&own(alice), NewNode::directory(None, "Shared"), &options()).await.unwrap().node;
    setup.identity.set_file_access(alice, Some(shared.id), Principal::Account(bob), "randw", WHO).await.unwrap();
    let as_bob = files.access(bob, alice).await.unwrap();

    let request =
        LockRequest { exclusive: true, deep: true, owner_info: None, timeout: jiff::SignedDuration::from_mins(5) };
    let lock = files.lock(&own(alice), shared.id, request.clone()).await.unwrap();
    assert!(matches!(files.lock(&as_bob, shared.id, request).await, Err(FilesError::Locked)));
    assert!(matches!(files.check_unlocked(&as_bob, shared.id, false, &[]).await, Err(FilesError::Locked)));
    assert!(files.check_unlocked(&own(alice), shared.id, false, std::slice::from_ref(&lock.token)).await.is_ok());
    assert!(matches!(files.unlock(&as_bob, &lock.token).await, Err(FilesError::Forbidden(_))));
    files.unlock(&own(alice), &lock.token).await.unwrap();
    assert!(files.check_unlocked(&as_bob, shared.id, true, &[]).await.is_ok());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn the_journal_tells_what_changed(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let files = &setup.files;
    let me = own(alice);

    let start = files.state(alice).await.unwrap();
    let a = files.create(&me, NewNode::directory(None, "a"), &options()).await.unwrap().node;
    let b = files.create(&me, NewNode::directory(None, "b"), &options()).await.unwrap().node;
    let middle = files.state(alice).await.unwrap();
    let rename = NodeUpdate { name: Some("c".into()), ..NodeUpdate::default() };
    files.update(&me, a.id, rename, &options()).await.unwrap();
    files.destroy(&me, b.id, false).await.unwrap();

    let changes = files.changes(alice, start, None).await.unwrap();
    assert_eq!((changes.created, changes.updated, changes.destroyed), (vec![a.id], vec![], vec![]));
    let changes = files.changes(alice, middle, None).await.unwrap();
    assert_eq!((changes.created, changes.updated, changes.destroyed), (vec![], vec![a.id], vec![b.id]));
    // A change of sharing is a change of everything it covers.
    let before = files.state(alice).await.unwrap();
    files.touch(alice, Some(a.id)).await.unwrap();
    assert_eq!(files.changes(alice, before, None).await.unwrap().updated, vec![a.id]);

    kernoid_files::prune_changes(&setup.pool, jiff::Timestamp::now() + jiff::SignedDuration::from_secs(1), 100)
        .await
        .unwrap();
    assert!(matches!(files.changes(alice, start, None).await, Err(FilesError::CannotCalculateChanges)));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_change_larger_than_asked_for_is_not_cut(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let files = &setup.files;
    let me = own(alice);
    let top = files.create(&me, NewNode::directory(None, "top"), &options()).await.unwrap().node;
    for name in ["a", "b", "c"] {
        files.create(&me, NewNode::directory(Some(top.id), name), &options()).await.unwrap();
    }
    let start = files.state(alice).await.unwrap();
    // One change of four nodes.
    files.destroy(&me, top.id, true).await.unwrap();
    assert!(matches!(files.changes(alice, start, Some(2)).await, Err(FilesError::CannotCalculateChanges)));
    assert_eq!(files.changes(alice, start, Some(4)).await.unwrap().destroyed.len(), 4);
    // After a smaller one, that one is told first.
    let next = files.create(&me, NewNode::directory(None, "next"), &options()).await.unwrap().node;
    let first = files.changes(alice, start, Some(4)).await.unwrap();
    assert!(first.has_more_changes);
    let rest = files.changes(alice, first.new_state as i64, Some(4)).await.unwrap();
    assert_eq!((rest.created, rest.has_more_changes), (vec![next.id], false));
}

/// A colleague copies a file at the moment its owner is erased: they have the whole file or none.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_copy_made_during_an_erasure_is_whole_or_not_there(pool: PgPool) {
    use kernoid_files::holder::FilesHolder;
    use kernoid_privacy::holder::{Holder, Scope, Subject};
    let setup = setup(pool, Limits::default()).await;
    let bob = setup.account("bob").await;
    let (mut copied, mut refused) = (0, 0);
    for round in 0..12_u64 {
        let owner = setup.account(&format!("owner{round}")).await;
        let content = setup.content(owner, b"shared bytes").await;
        let node = NewNode::file(None, "a.txt", content, None);
        let node = setup.files.create(&own(owner), node, &options()).await.unwrap().node;
        let holder = FilesHolder::new(setup.files.clone());
        let subject = Subject { owner: setup.tenant.to_string(), id: owner.to_string() };
        let scope = Scope::default();
        let (mine, theirs) = (own(bob), own(owner));
        let copy = async {
            tokio::time::sleep(std::time::Duration::from_micros(round * 400)).await;
            let copying = Copying {
                from: &theirs,
                node: node.id,
                to: &mine,
                parent: None,
                name: format!("{round}.txt"),
                options: options(),
                alone: false,
            };
            Ok::<_, FilesError>(setup.files.copy(copying).await?.node)
        };
        let (erased, copy) = tokio::join!(holder.erase(&subject, &scope), copy);
        erased.unwrap();
        // The worker, right after.
        sqlx::query!("UPDATE blob_garbage SET due_at = now() WHERE due_at < now() + interval '15 minutes'")
            .execute(&setup.pool)
            .await
            .unwrap();
        setup.collect().await;
        match copy {
            Ok(copy) => {
                copied += 1;
                let readable = setup.files.readable(&own(bob), copy.content.unwrap()).await.unwrap();
                assert_eq!(setup.read(&readable.content).await, b"shared bytes");
            }
            Err(_) => refused += 1,
        }
        assert!(setup.files.nodes(bob).await.unwrap().len() == copied + 1);
    }
    assert_eq!(copied + refused, 12);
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

/// What a hold keeps goes nowhere for good (KPR 0020, 5.3): files, what is in a directory, and every version.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_hold_keeps_files_and_their_versions(pool: PgPool) {
    let setup = setup(pool.clone(), Limits { versions_kept: 1, ..Limits::default() }).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let files = &setup.files;
    let (me, him) = (own(alice), own(bob));
    let directory = async |parent: Option<Uuid>, name: &str| {
        files.create(&me, NewNode::directory(parent, name), &options()).await.unwrap().node.id
    };
    let write = async |access: &FileAccess, parent: Option<Uuid>, name: &str, bytes: &'static [u8]| {
        let content = setup.content(access.owner, bytes).await;
        files.create(access, NewNode::file(parent, name, content, None), &options()).await.unwrap().node.id
    };
    let held =
        |result: kernoid_files::Result<Vec<Uuid>>| assert!(matches!(result, Err(FilesError::Held)), "{result:?}");
    let case = directory(None, "Case").await;
    let inner = directory(Some(case), "Inner").await;
    let report = write(&me, Some(inner), "report", b"1").await;
    let free = write(&me, None, "free", b"1").await;
    let theirs = write(&him, None, "theirs", b"1").await;
    let trash = files.nodes(alice).await.unwrap().into_iter().find(|node| node.role == Some(Role::Trash)).unwrap().id;

    // A directory: with all below it, into the trash but not out of it.
    hold(&pool, alice, "object", &case.to_string()).await;
    for node in [report, inner, case] {
        held(files.destroy(&me, node, true).await);
    }
    files.destroy(&me, free, true).await.unwrap();
    let away = NodeUpdate { parent: Some(Some(trash)), ..NodeUpdate::default() };
    files.update(&me, report, away, &options()).await.unwrap();
    held(files.destroy(&me, report, true).await);
    let away = Copying {
        from: &me,
        node: report,
        to: &him,
        parent: None,
        name: "report".into(),
        options: options(),
        alone: false,
    };
    assert!(matches!(files.move_across(away).await, Err(FilesError::Held)));
    // Its versions stay, more than are kept otherwise.
    for bytes in [b"22".as_slice(), b"333", b"4444"] {
        let content = setup.content(alice, bytes).await;
        let written = NodeUpdate { content: Some(content), ..NodeUpdate::default() };
        files.update(&me, report, written, &options()).await.unwrap();
    }
    assert_eq!(files.versions(&me, report).await.unwrap().len(), 4);
    lift(&pool).await;
    let content = setup.content(alice, b"55555").await;
    let written = NodeUpdate { content: Some(content), ..NodeUpdate::default() };
    files.update(&me, report, written, &options()).await.unwrap();
    assert_eq!(files.versions(&me, report).await.unwrap().len(), 2);

    // A person: not the neighbour, and not what is empty.
    hold(&pool, alice, "subject", &alice.to_string()).await;
    held(files.destroy(&me, report, true).await);
    files.destroy(&me, case, true).await.unwrap();
    files.destroy(&him, theirs, true).await.unwrap();
    lift(&pool).await;
    hold(&pool, alice, "kind", "files").await;
    held(files.destroy(&me, report, true).await);
    lift(&pool).await;
    files.destroy(&me, report, true).await.unwrap();
}

/// Who sees a directory only in one of two places learns of everything in it when it moves between them.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_move_across_a_share_is_told_for_everything_below(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let (alice, bob) = (setup.account("alice").await, setup.account("bob").await);
    let files = &setup.files;
    let me = own(alice);
    let make = async |parent: Option<Uuid>, name: &str| {
        files.create(&me, NewNode::directory(parent, name), &options()).await.unwrap().node.id
    };
    let shared = make(None, "Shared").await;
    let private = make(None, "Private").await;
    let moved = make(Some(private), "moved").await;
    let child = make(Some(moved), "child").await;
    let grandchild = make(Some(child), "grandchild").await;
    setup.identity.set_file_access(alice, Some(shared), Principal::Account(bob), "r", WHO).await.unwrap();

    let sorted = |mut ids: Vec<Uuid>| {
        ids.sort_unstable();
        ids
    };
    for to in [shared, private] {
        let start = files.state(alice).await.unwrap();
        let update = NodeUpdate { parent: Some(Some(to)), ..NodeUpdate::default() };
        files.update(&me, moved, update, &options()).await.unwrap();
        let changes = files.changes(alice, start, None).await.unwrap();
        assert_eq!(sorted(changes.updated), sorted(vec![moved, child, grandchild]));
    }
    // Within the same shares, only what moved.
    let start = files.state(alice).await.unwrap();
    let rename = NodeUpdate { name: Some("renamed".into()), ..NodeUpdate::default() };
    files.update(&me, moved, rename, &options()).await.unwrap();
    assert_eq!(files.changes(alice, start, None).await.unwrap().updated, vec![moved]);
}

/// What is removed after a copy is what was copied: something that came in or changed meanwhile keeps it all.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_original_that_changed_since_its_copy_stays(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let files = &setup.files;
    let me = own(alice);
    let top = files.create(&me, NewNode::directory(None, "top"), &options()).await.unwrap().node;
    let copying = |name: &str| Copying {
        from: &me,
        node: top.id,
        to: &me,
        parent: None,
        name: name.into(),
        options: options(),
        alone: false,
    };
    let copied = files.copy(copying("one")).await.unwrap();
    let late = files.create(&me, NewNode::directory(Some(top.id), "late"), &options()).await.unwrap().node;
    assert!(matches!(files.destroy_copied(&me, &copied.original).await, Err(FilesError::Changed)));
    assert_eq!(files.get(alice, &[top.id, late.id]).await.unwrap().len(), 2);
    let copied = files.copy(copying("two")).await.unwrap();
    assert_eq!(files.destroy_copied(&me, &copied.original).await.unwrap().len(), 2);
    assert!(files.get(alice, &[top.id, late.id]).await.unwrap().is_empty());
}

/// Finds malware in what says so; cannot be asked while it is `down`.
#[derive(Debug, Default)]
struct Words {
    down: std::sync::atomic::AtomicBool,
}

impl Scanner for Words {
    fn module(&self) -> &'static str {
        "clamav"
    }
    fn max_size(&self) -> u64 {
        1 << 30
    }
    fn refuse_unchecked(&self) -> bool {
        false
    }
    fn scan(
        &self,
        mut content: futures_util::stream::BoxStream<'static, Bytes>,
    ) -> futures_util::future::BoxFuture<'static, Result<Verdict, String>> {
        let down = self.down.load(std::sync::atomic::Ordering::Relaxed);
        Box::pin(async move {
            let mut all = Vec::new();
            while let Some(chunk) = content.next().await {
                all.extend_from_slice(&chunk);
            }
            match (down, all.starts_with(b"malware")) {
                (true, _) => Err("down".into()),
                (_, true) => Ok(Verdict::Infected("Test".into())),
                _ => Ok(Verdict::Clean),
            }
        })
    }
}

/// Takes the parts of a file out of object storage.
async fn lose(setup: &Setup, content: Uuid) {
    let stored = setup.files.existing(content).await.unwrap();
    setup.files.blobs().delete(stored.tenant, &format!("{}/0", stored.prefix)).await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_content_that_cannot_be_read_holds_up_no_scan(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let me = own(alice);
    let mut contents = Vec::new();
    for text in ["lost", "clean", "malware"] {
        let content = setup.content(alice, text.as_bytes()).await;
        let node = setup.files.create(&me, NewNode::file(None, text, content, None), &options()).await.unwrap().node;
        contents.push(node.content.unwrap());
    }
    lose(&setup, contents[0]).await;
    sqlx::query!(
        "INSERT INTO tenant_modules (tenant_id, module) SELECT tenant_id, 'clamav' FROM accounts WHERE id = $1",
        alice
    )
    .execute(&setup.pool)
    .await
    .unwrap();
    let words = Arc::new(Words::default());
    let blobs = setup.files.blobs().clone().with_scanner(words.clone());
    let files = Files::new(setup.pool.clone(), blobs, Limits::default());

    // Not asked: everything waits, and nothing is noted about the contents.
    words.down.store(true, std::sync::atomic::Ordering::Relaxed);
    // The first cannot be read, whoever scans; the scanner fails at the second.
    let round = files.scan_stored(10).await.unwrap();
    assert_eq!((round.claimed, round.unreadable, round.unscanned), (3, 1, 2));
    words.down.store(false, std::sync::atomic::Ordering::Relaxed);
    let round = files.scan_stored(10).await.unwrap();
    assert_eq!((round.claimed, round.clean, round.infected, round.unscanned), (2, 1, 1, 0));
    assert_eq!(files.scan_stored(10).await.unwrap().claimed, 0);

    // After an hour it is tried again.
    let error = sqlx::query_scalar!("SELECT scan_error FROM file_contents WHERE id = $1", contents[0]);
    assert!(error.fetch_one(&setup.pool).await.unwrap().is_some());
    sqlx::query!("UPDATE file_contents SET scanned_at = now() - interval '61 minutes' WHERE id = $1", contents[0])
        .execute(&setup.pool)
        .await
        .unwrap();
    assert_eq!(files.scan_stored(10).await.unwrap().unreadable, 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_scan_stops_where_nothing_can_be_read(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    for n in 0..8 {
        let content = setup.content(alice, b"x").await;
        let node = NewNode::file(None, format!("{n}"), content, None);
        let node = setup.files.create(&own(alice), node, &options()).await.unwrap().node;
        lose(&setup, node.content.unwrap()).await;
    }
    sqlx::query!(
        "INSERT INTO tenant_modules (tenant_id, module) SELECT tenant_id, 'clamav' FROM accounts WHERE id = $1",
        alice
    )
    .execute(&setup.pool)
    .await
    .unwrap();
    let blobs = setup.files.blobs().clone().with_scanner(Arc::new(Words::default()));
    let files = Files::new(setup.pool.clone(), blobs, Limits::default());
    let round = files.scan_stored(10).await.unwrap();
    assert_eq!((round.claimed, round.unreadable, round.unscanned), (8, 5, 3));
    // The next goes on behind them.
    assert_eq!(files.scan_stored(10).await.unwrap().unreadable, 3);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_text_that_cannot_be_read_is_indexed_later(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let (files, me) = (&setup.files, own(alice));
    let content = setup.content(alice, b"minutes of the meeting").await;
    let part = format!("{}/0", content.prefix);
    let tenant = content.tenant;
    let node =
        files.create(&me, NewNode::file(None, "a.txt", content, Some("text/plain".into())), &options()).await.unwrap();
    let kept = files.blobs().get(tenant, &part).await.unwrap();
    files.blobs().delete(tenant, &part).await.unwrap();
    assert_eq!(files.index_pending(10).await.unwrap(), 1);
    // Not again at once, and not given up.
    assert_eq!(files.index_pending(10).await.unwrap(), 0);
    files.blobs().put(tenant, &part, kept).await.unwrap();
    sqlx::query!("UPDATE file_contents SET index_after = now() - interval '1 second'")
        .execute(&setup.pool)
        .await
        .unwrap();
    assert_eq!(files.index_pending(10).await.unwrap(), 1);
    assert!(files.body_matches(alice, "meeting").await.unwrap().contains(&node.node.id));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_trash_lets_go_of_very_large_directories(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let (files, me) = (&setup.files, own(alice));
    let big = files.create(&me, NewNode::directory(None, "Big"), &options()).await.unwrap().node;
    sqlx::query!(
        "INSERT INTO file_nodes (id, account_id, parent_id, name, node_type, created, modified, accessed)
         SELECT gen_random_uuid(), $1, $2, 'd' || n, 'directory', now(), now(), now() FROM generate_series(1, $3) n",
        alice,
        big.id,
        kernoid_files::MAX_DESTROY as i32 + 1,
    )
    .execute(&setup.pool)
    .await
    .unwrap();
    assert!(matches!(files.destroy(&me, big.id, true).await, Err(FilesError::TooMany(_))));
    files.trash(&me, big.id).await.unwrap();
    sqlx::query!("UPDATE file_nodes SET changed = now() - interval '1 year' WHERE id = $1", big.id)
        .execute(&setup.pool)
        .await
        .unwrap();
    sqlx::query!("UPDATE tenants SET files_trash_retention_days = 30").execute(&setup.pool).await.unwrap();
    let mut rounds = 0;
    while files.apply_trash_retention(10).await.unwrap() > 0 {
        rounds += 1;
    }
    assert!(rounds > 1);
    let left =
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_nodes WHERE id = $1 OR parent_id = $1"#, big.id);
    assert_eq!(left.fetch_one(&setup.pool).await.unwrap(), 0);
}

/// Runs the trash retention while another change of alice's store is under way: it has found what is due, and waits for
/// the store when `other` is committed.
async fn retention_overtaken(setup: &Setup, other: sqlx::Transaction<'static, sqlx::Postgres>) -> u64 {
    let commit = async {
        let waits = async || {
            sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                  WHERE datname = current_database() AND wait_event_type = 'Lock') AS "waits!""#
            )
            .fetch_one(&setup.pool)
            .await
            .unwrap()
        };
        while !waits().await {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        other.commit().await.unwrap();
    };
    let both = async { tokio::join!(setup.files.apply_trash_retention(10), commit).0.unwrap() };
    tokio::time::timeout(std::time::Duration::from_secs(30), both).await.expect("it waits for the other change")
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn what_is_taken_out_of_the_trash_meanwhile_is_not_destroyed(pool: PgPool) {
    let setup = setup(pool, Limits::default()).await;
    let alice = setup.account("alice").await;
    let (files, me) = (&setup.files, own(alice));
    sqlx::query!("UPDATE tenants SET files_trash_retention_days = 30").execute(&setup.pool).await.unwrap();
    // One that goes at once, and one that goes in parts.
    for children in [1, kernoid_files::MAX_DESTROY as i32 + 1] {
        let folder =
            files.create(&me, NewNode::directory(None, format!("F{children}")), &options()).await.unwrap().node;
        sqlx::query!(
            "INSERT INTO file_nodes (id, account_id, parent_id, name, node_type, created, modified, accessed)
             SELECT gen_random_uuid(), $1, $2, 'd' || n, 'directory', now(), now(), now() FROM generate_series(1, $3) n",
            alice,
            folder.id,
            children,
        )
        .execute(&setup.pool)
        .await
        .unwrap();
        files.trash(&me, folder.id).await.unwrap();
        let old = async || {
            sqlx::query!("UPDATE file_nodes SET changed = now() - interval '1 year' WHERE id = $1", folder.id)
                .execute(&setup.pool)
                .await
                .unwrap();
        };
        let lock = async || {
            let mut other = setup.pool.begin().await.unwrap();
            sqlx::query!("UPDATE file_accounts SET modseq = modseq + 1 WHERE account_id = $1", alice)
                .execute(&mut *other)
                .await
                .unwrap();
            other
        };
        let left = async || {
            sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM file_nodes WHERE parent_id = $1"#, folder.id)
                .fetch_one(&setup.pool)
                .await
                .unwrap()
        };

        old().await;
        let mut other = lock().await;
        sqlx::query!("UPDATE file_nodes SET parent_id = NULL WHERE id = $1", folder.id)
            .execute(&mut *other)
            .await
            .unwrap();
        assert_eq!(retention_overtaken(&setup, other).await, 0);
        assert_eq!(left().await, i64::from(children), "taken out");

        // Put there anew, its days begin anew.
        files.trash(&me, folder.id).await.unwrap();
        old().await;
        let mut other = lock().await;
        sqlx::query!("UPDATE file_nodes SET changed = now() WHERE id = $1", folder.id)
            .execute(&mut *other)
            .await
            .unwrap();
        assert_eq!(retention_overtaken(&setup, other).await, 0);
        assert_eq!(left().await, i64::from(children), "put there again");
        old().await;
        assert!(files.apply_trash_retention(10).await.unwrap() > 0);
    }
}
