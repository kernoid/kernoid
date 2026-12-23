// SPDX-License-Identifier: MIT
//! Two folders kept in step with one store of a real kernoid (`scripts/client-check.sh` starts one and names it): a
//! file made in one reaches the other, a change comes back, a change on both sides keeps both, a deletion carries over;
//! moves stay moves, large files go in pieces and transfers that broke off go on, vaults are kept in step with the
//! key. Without `KERNOID_TEST_SERVER` the tests do nothing.

use std::path::{Path, PathBuf};

use kernoid_client::sync::{
    Confirm, Error, Folder, PIECE, Report, Why,
    state::{Pieces, State},
};
use kernoid_client::{Client, FILENODE, Options, files};

#[path = "support/old_vault.rs"]
mod old_vault;

async fn client() -> Option<Client> {
    login("KERNOID_TEST_ADDRESS", "KERNOID_TEST_PASSWORD").await
}

async fn login(address: &str, password: &str) -> Option<Client> {
    let server = std::env::var("KERNOID_TEST_SERVER").ok()?;
    let address = std::env::var(address).ok()?;
    let password = std::env::var(password).expect("a password beside the address");
    let url = kernoid_client::session_url(Some(&server), &address).unwrap();
    Some(Client::connect(&url, &address, &password, &Options::default()).await.unwrap())
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// A round that did nothing – vaults of the account whose key is not at hand aside (the SDK's test leaves one).
fn nothing(report: Report) {
    assert_eq!(Report { locked: Vec::new(), ..report }, Report::default());
}

/// Waits a moment, so that a file written again gets another modification time on every file system.
async fn tick() {
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_folders_kept_in_step() {
    let Some(client) = client().await else { return };
    let store = client.primary(FILENODE).unwrap();
    let work: PathBuf = std::env::temp_dir().join(format!("kernoid-sync-server-{}", std::process::id()));
    let (a, b) = (work.join("a"), work.join("b"));
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    let mut two = Folder::open(&b, &store, &work.join("b.db")).unwrap();
    one.sync(&client).await.unwrap();
    two.sync(&client).await.unwrap();

    // Made in one, it reaches the other – a directory with a file in it.
    std::fs::create_dir_all(a.join("Sync test")).unwrap();
    std::fs::write(a.join("Sync test/notes.txt"), "first").unwrap();
    let report = one.sync(&client).await.unwrap();
    assert_eq!((report.uploaded, report.directories, report.failed.len()), (1, 1, 0), "{report:?}");
    let report = two.sync(&client).await.unwrap();
    assert_eq!((report.downloaded, report.failed.len()), (1, 0), "{report:?}");
    assert_eq!(read(&b.join("Sync test/notes.txt")), "first");
    // Nothing changed since: nothing to do on either side.
    nothing(one.sync(&client).await.unwrap());
    nothing(two.sync(&client).await.unwrap());

    // Changed in the other, it comes back.
    tick().await;
    std::fs::write(b.join("Sync test/notes.txt"), "second, longer").unwrap();
    assert_eq!(two.sync(&client).await.unwrap().uploaded, 1);
    assert_eq!(one.sync(&client).await.unwrap().downloaded, 1);
    assert_eq!(read(&a.join("Sync test/notes.txt")), "second, longer");

    // Changed on both sides: the server's version keeps the name, the local one a copy beside it – uploaded next.
    tick().await;
    std::fs::write(a.join("Sync test/notes.txt"), "from a").unwrap();
    std::fs::write(b.join("Sync test/notes.txt"), "from b, longer").unwrap();
    one.sync(&client).await.unwrap();
    let report = two.sync(&client).await.unwrap();
    assert_eq!(report.conflicts, ["Sync test/notes.txt"], "{report:?}");
    assert_eq!(read(&b.join("Sync test/notes.txt")), "from a");
    let copy = std::fs::read_dir(b.join("Sync test"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.to_string_lossy().contains("(conflict "))
        .expect("a conflict copy");
    assert_eq!(read(&copy), "from b, longer");
    assert_eq!(two.sync(&client).await.unwrap().uploaded, 1);
    one.sync(&client).await.unwrap();
    assert!(a.join("Sync test").join(copy.file_name().unwrap()).exists(), "the copy reached the other folder");

    // Deleted in one, gone in the other – the directory with what is in it, to the store's trash. Another file keeps the
    // folder from being empty, which would be asked about.
    std::fs::write(a.join("stays.txt"), "stays").unwrap();
    one.sync(&client).await.unwrap();
    two.sync(&client).await.unwrap();
    std::fs::remove_dir_all(a.join("Sync test")).unwrap();
    assert_eq!(one.sync(&client).await.unwrap().deleted_there, 1);
    assert_eq!(two.sync(&client).await.unwrap().deleted_here, 1);
    assert!(!b.join("Sync test").exists());
    empty(&mut one, &a, &client).await;
    std::fs::remove_dir_all(&work).unwrap();
}

/// Deletes everything in a folder and the store, as the person who says so.
async fn empty(folder: &mut Folder, at: &Path, client: &Client) {
    for entry in std::fs::read_dir(at).unwrap().map(|entry| entry.unwrap().path()) {
        if entry.is_dir() { std::fs::remove_dir_all(entry).unwrap() } else { std::fs::remove_file(entry).unwrap() }
    }
    folder.confirm(Confirm::Deleted);
    let report = folder.sync(client).await.unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
}

fn why(result: Result<Report, Error>) -> Why {
    match result {
        Err(Error::Refused(refusal)) => refusal.why,
        other => panic!("not refused: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_gone_or_emptied_deletes_nothing_unasked() {
    let Some(client) = client().await else { return };
    let store = client.primary(FILENODE).unwrap();
    let work: PathBuf = std::env::temp_dir().join(format!("kernoid-sync-gone-{}", std::process::id()));
    let a = work.join("a");
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    std::fs::create_dir_all(a.join("Bleibt")).unwrap();
    std::fs::write(a.join("Bleibt/x.txt"), "x").unwrap();
    one.sync(&client).await.unwrap();
    let before = ids(&client, &store).await;

    std::fs::remove_dir_all(&a).unwrap();
    assert_eq!(why(one.sync(&client).await), Why::Missing);
    // Opened anew, as an app does at its start: still not made and not taken for emptied.
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    assert_eq!(why(one.sync(&client).await), Why::Missing);
    std::fs::create_dir_all(&a).unwrap();
    assert!(matches!(why(one.sync(&client).await), Why::Other | Why::Empty));
    assert_eq!(ids(&client, &store).await, before);

    one.confirm(Confirm::FetchAgain);
    let report = one.sync(&client).await.unwrap();
    assert_eq!((report.deleted_there, report.failed.len()), (0, 0), "{report:?}");
    assert_eq!(read(&a.join("Bleibt/x.txt")), "x");
    assert_eq!(ids(&client, &store).await, before);
    nothing(one.sync(&client).await.unwrap());
    empty(&mut one, &a, &client).await;
    std::fs::remove_dir_all(&work).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn files_there_already_are_compared_not_copied() {
    let Some(client) = client().await else { return };
    let store = client.primary(FILENODE).unwrap();
    let work: PathBuf = std::env::temp_dir().join(format!("kernoid-sync-again-{}", std::process::id()));
    let a = work.join("a");
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    std::fs::create_dir_all(a.join("Schon da")).unwrap();
    std::fs::write(a.join("Schon da/gleich.txt"), "gleich").unwrap();
    std::fs::write(a.join("Schon da/anders.txt"), "wie im Speicher").unwrap();
    one.sync(&client).await.unwrap();

    // The state is lost – or was not written yet when the round broke off.
    std::fs::write(a.join("Schon da/anders.txt"), "hier inzwischen anders").unwrap();
    let mut again = Folder::open(&a, &store, &work.join("again.db")).unwrap();
    let report = again.sync(&client).await.unwrap();
    assert_eq!(report.conflicts, ["Schon da/anders.txt"], "{report:?}");
    assert_eq!(report.failed, []);
    assert_eq!(read(&a.join("Schon da/gleich.txt")), "gleich");
    assert_eq!(read(&a.join("Schon da/anders.txt")), "wie im Speicher");
    let there = std::fs::read_dir(a.join("Schon da")).unwrap().count();
    assert_eq!(there, 3, "one copy, of what differs");
    assert_eq!(again.sync(&client).await.unwrap().uploaded, 1);
    nothing(again.sync(&client).await.unwrap());
    empty(&mut again, &a, &client).await;
    std::fs::remove_dir_all(&work).unwrap();
}

/// On a file system that takes both spellings for one (macOS and Windows by default): nothing of either side is lost.
#[tokio::test(flavor = "multi_thread")]
async fn names_that_are_one_here_keep_both_files() {
    let Some(client) = client().await else { return };
    let store = client.primary(FILENODE).unwrap();
    let work: PathBuf = std::env::temp_dir().join(format!("kernoid-sync-case-{}", std::process::id()));
    let (a, b) = (work.join("a"), work.join("b"));
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    let mut two = Folder::open(&b, &store, &work.join("b.db")).unwrap();
    if !b.join(".KERNOID-FOLDER").exists() {
        std::fs::remove_dir_all(&work).unwrap();
        return;
    }
    std::fs::create_dir_all(a.join("Namen")).unwrap();
    std::fs::write(a.join("Namen/Bericht.txt"), "aus a").unwrap();
    std::fs::write(a.join("Namen/bleibt.txt"), "bleibt").unwrap();
    one.sync(&client).await.unwrap();
    std::fs::create_dir_all(b.join("namen")).unwrap();
    std::fs::write(b.join("namen/bericht.txt"), "aus b, anders").unwrap();
    let report = two.sync(&client).await.unwrap();
    assert_eq!(report.failed, []);
    assert_eq!(report.conflicts, ["Namen/Bericht.txt"], "{report:?}");
    assert_eq!(read(&b.join("Namen/Bericht.txt")), "aus a");
    let copies = |at: &Path| -> Vec<String> {
        let names = std::fs::read_dir(at).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
        names.filter(|name| name.contains("(conflict ")).collect()
    };
    assert_eq!(read(&b.join("Namen").join(&copies(&b.join("Namen"))[0])), "aus b, anders");
    two.sync(&client).await.unwrap();
    one.sync(&client).await.unwrap();
    assert_eq!(copies(&a.join("Namen")).len(), 1);

    // Spelled anew in one folder, it is in the other – the same node.
    let before = ids(&client, &store).await;
    std::fs::rename(a.join("Namen/Bericht.txt"), a.join("Namen/BERICHT.txt")).unwrap();
    let report = one.sync(&client).await.unwrap();
    assert_eq!((report.moved, report.uploaded, report.deleted_there), (1, 0, 0), "{report:?}");
    let report = two.sync(&client).await.unwrap();
    assert_eq!((report.moved, report.downloaded, report.failed.len()), (1, 0, 0), "{report:?}");
    assert_eq!(ids(&client, &store).await["BERICHT.txt"], before["Bericht.txt"]);
    let names: Vec<_> = std::fs::read_dir(b.join("Namen")).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(names.contains(&"BERICHT.txt".into()), "{names:?}");
    nothing(one.sync(&client).await.unwrap());
    nothing(two.sync(&client).await.unwrap());
    empty(&mut one, &a, &client).await;
    std::fs::remove_dir_all(&work).unwrap();
}

/// What is deleted in a folder shared with somebody goes into the owner's trash, which does not show there – or it
/// stays, and is said to in every round: without the right to delete, and on a server that does not know how.
#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_in_a_share_goes_into_the_owners_trash_or_stays() {
    let Some(alice) = client().await else { return };
    let Some(bob) = login("KERNOID_TEST_VAULT_ADDRESS", "KERNOID_TEST_VAULT_PASSWORD").await else { return };
    let store = alice.primary(FILENODE).unwrap();
    let work: PathBuf = std::env::temp_dir().join(format!("kernoid-sync-shared-{}", std::process::id()));
    let (a, b) = (work.join("a"), work.join("b"));
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    std::fs::create_dir_all(a.join("Geteilt/Ordner")).unwrap();
    std::fs::create_dir_all(a.join("Nur lesen")).unwrap();
    for name in ["Geteilt/wichtig.txt", "Geteilt/noch.txt", "Geteilt/Ordner/darin.txt", "Nur lesen/fest.txt"] {
        std::fs::write(a.join(name), name).unwrap();
    }
    one.sync(&alice).await.unwrap();
    // One of the same name is in the trash already.
    std::fs::write(a.join("wichtig.txt"), "meine").unwrap();
    one.sync(&alice).await.unwrap();
    std::fs::remove_file(a.join("wichtig.txt")).unwrap();
    one.sync(&alice).await.unwrap();
    let trash = files::trash(&alice, &store).await.unwrap().unwrap().id;
    let nodes = nodes_of(&alice, &store).await;
    let id = |parent: &str, name: &str| {
        let parent = nodes.iter().find(|node| node.name == parent).unwrap();
        let found = nodes.iter().find(|node| node.name == name && node.parent_id.as_ref() == Some(&parent.id));
        found.unwrap().id.clone()
    };
    let (important, folder) = (id("Geteilt", "wichtig.txt"), id("Geteilt", "Ordner"));
    let (inside, fixed) = (id("Ordner", "darin.txt"), id("Nur lesen", "fest.txt"));
    let address = std::env::var("KERNOID_TEST_VAULT_ADDRESS").unwrap();
    let principal = files::find_principals(&alice, &address).await.unwrap().remove(0);
    for (name, level) in [("Geteilt", files::Level::Full), ("Nur lesen", files::Level::Read)] {
        let node = nodes.iter().find(|node| node.name == name).unwrap();
        files::share(&alice, &store, &node.id, &[(principal.id.clone(), level)]).await.unwrap();
    }

    // The store is there for the one shared with from their next session on.
    let bob = match bob.session.accounts.contains_key(&store) {
        true => bob,
        false => login("KERNOID_TEST_VAULT_ADDRESS", "KERNOID_TEST_VAULT_PASSWORD").await.unwrap(),
    };
    assert!(files::trash(&bob, &store).await.unwrap().is_none(), "nothing in it is for him");
    let mut two = Folder::open(&b, &store, &work.join("b.db")).unwrap();
    two.sync(&bob).await.unwrap();
    assert_eq!(read(&b.join("Geteilt/wichtig.txt")), "Geteilt/wichtig.txt");
    std::fs::remove_file(b.join("Geteilt/wichtig.txt")).unwrap();
    std::fs::remove_dir_all(b.join("Geteilt/Ordner")).unwrap();
    std::fs::remove_file(b.join("Nur lesen/fest.txt")).unwrap();
    let known = files::trashes_unseen(&bob, &store);
    for round in 0..3 {
        let report = two.sync(&bob).await.unwrap();
        let failed: std::collections::BTreeSet<&str> = report.failed.iter().map(|(path, _)| path.as_str()).collect();
        assert!(failed.contains("Nur lesen/fest.txt"), "{report:?}");
        assert_eq!((report.downloaded, report.uploaded, report.deleted_here), (0, 0, 0), "{report:?}");
        if known {
            assert_eq!(failed.len(), 1, "{report:?}");
            assert_eq!(report.deleted_there > 0, round == 0, "{report:?}");
        } else {
            assert!(failed.contains("Geteilt/wichtig.txt") && report.deleted_there == 0, "{report:?}");
        }
    }
    // The trash he sees by now, with what he could read, is not fetched, nor what lies there taken for moved.
    let mut there: Vec<String> = Vec::new();
    for dir in [b.clone(), b.join("Geteilt"), b.join("Nur lesen")] {
        there.extend(std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()));
    }
    there.retain(|name| !name.starts_with('.'));
    there.sort();
    assert_eq!(there, ["Geteilt", "Nur lesen", "noch.txt"]);

    // Nor by a folder that begins now and reads the store whole.
    let c = work.join("c");
    let report = Folder::open(&c, &store, &work.join("c.db")).unwrap().sync(&bob).await.unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
    let mut top: Vec<_> = std::fs::read_dir(&c).unwrap().map(|e| e.unwrap().file_name()).collect();
    top.retain(|name| !name.to_string_lossy().starts_with('.'));
    top.sort();
    assert_eq!(top, ["Geteilt", "Nur lesen"]);

    // For Alice nothing is lost: what went lies in her trash, the folder with what it held.
    let after = nodes_of(&alice, &store).await;
    let parent = |id: &str| after.iter().find(|node| node.id == id).unwrap().parent_id.clone();
    assert_eq!(parent(&inside).as_ref(), Some(&folder));
    assert_ne!(parent(&fixed).as_ref(), Some(&trash));
    for id in [&important, &folder] {
        assert_eq!(parent(id).as_ref() == Some(&trash), known);
    }
    let report = one.sync(&alice).await.unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(a.join("Geteilt/wichtig.txt").exists(), !known);
    assert_eq!(a.join("Geteilt/Ordner/darin.txt").exists(), !known);
    assert!(a.join("Nur lesen/fest.txt").exists() && a.join("Geteilt/noch.txt").exists());

    if known {
        // Taken back by Alice, it is back for both.
        let back = nodes.iter().find(|node| node.name == "Geteilt").unwrap();
        files::move_to(&alice, &store, &folder, Some(&back.id)).await.unwrap();
        one.sync(&alice).await.unwrap();
        two.sync(&bob).await.unwrap();
        for dir in [&a, &b] {
            assert!(std::fs::read_dir(dir.join("Geteilt")).unwrap().any(|entry| {
                let inside = entry.unwrap().path().join("darin.txt");
                inside.exists() && read(&inside) == "Geteilt/Ordner/darin.txt"
            }));
        }
    }
    empty(&mut one, &a, &alice).await;
    std::fs::remove_dir_all(&work).unwrap();
}

async fn nodes_of(client: &Client, store: &str) -> Vec<files::FileNode> {
    files::snapshot(client, store).await.unwrap().nodes
}

/// The ids of the store's nodes by name, for what keeps its node.
async fn ids(client: &Client, store: &str) -> std::collections::BTreeMap<String, String> {
    let snapshot = files::snapshot(client, store).await.unwrap();
    snapshot.nodes.into_iter().map(|node| (node.name, node.id)).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn moves_stay_moves() {
    let Some(client) = client().await else { return };
    let store = client.primary(FILENODE).unwrap();
    let work: PathBuf = std::env::temp_dir().join(format!("kernoid-sync-moves-{}", std::process::id()));
    let (a, b) = (work.join("a"), work.join("b"));
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    let mut two = Folder::open(&b, &store, &work.join("b.db")).unwrap();
    std::fs::create_dir_all(a.join("Move test/Inner")).unwrap();
    std::fs::write(a.join("Move test/Inner/deep.txt"), "deep").unwrap();
    std::fs::write(a.join("Move test/loose.txt"), "loose").unwrap();
    one.sync(&client).await.unwrap();
    two.sync(&client).await.unwrap();
    let before = ids(&client, &store).await;

    // Moved here: on the server the same nodes, at the new paths; nothing sent again.
    std::fs::rename(a.join("Move test/Inner"), a.join("Move test/Renamed")).unwrap();
    std::fs::rename(a.join("Move test/loose.txt"), a.join("Move test/Renamed/loose.txt")).unwrap();
    let report = one.sync(&client).await.unwrap();
    assert_eq!((report.moved, report.uploaded, report.deleted_there, report.failed.len()), (2, 0, 0, 0), "{report:?}");
    let after = ids(&client, &store).await;
    assert_eq!(after["Renamed"], before["Inner"]);
    assert_eq!(after["loose.txt"], before["loose.txt"]);

    // In the other folder, a move from the server: nothing downloaded.
    let report = two.sync(&client).await.unwrap();
    assert_eq!((report.moved, report.downloaded, report.deleted_here), (2, 0, 0), "{report:?}");
    assert_eq!(read(&b.join("Move test/Renamed/deep.txt")), "deep");
    assert_eq!(read(&b.join("Move test/Renamed/loose.txt")), "loose");
    assert!(!b.join("Move test/Inner").exists());
    nothing(one.sync(&client).await.unwrap());
    nothing(two.sync(&client).await.unwrap());

    empty(&mut one, &a, &client).await;
    std::fs::remove_dir_all(&work).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn large_files_go_in_pieces_and_transfers_go_on() {
    let Some(client) = client().await else { return };
    let store = client.primary(FILENODE).unwrap();
    let work: PathBuf = std::env::temp_dir().join(format!("kernoid-sync-pieces-{}", std::process::id()));
    let (a, b) = (work.join("a"), work.join("b"));
    std::fs::create_dir_all(a.join("Pieces")).unwrap();
    // Two and a half pieces, not repeating, so that a piece out of place shows.
    let content: Vec<u8> = (0..(PIECE * 5 / 2)).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(a.join("Pieces/large.bin"), &content).unwrap();

    // The first piece sent before, as by a round that broke off: the round sends only the others.
    let meta = std::fs::metadata(a.join("Pieces/large.bin")).unwrap();
    let modified = meta.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as i128;
    let first = client
        .upload(
            &store,
            "application/octet-stream",
            std::io::Cursor::new(content[..PIECE as usize].to_vec()),
            PIECE,
            |_, _| {},
        )
        .await
        .unwrap();
    {
        let state = State::open(&work.join("a.db")).unwrap();
        state.set_meta("store", &store).unwrap();
        let started = jiff::Timestamp::now().as_second();
        let pieces = Pieces { size: meta.len(), modified, blobs: vec![first.blob_id], started, session: None };
        state.set_upload("Pieces/large.bin", Some(&pieces)).unwrap();
    }
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    let report = one.sync(&client).await.unwrap();
    assert_eq!((report.uploaded, report.failed.len()), (1, 0), "{report:?}");
    assert!(State::open(&work.join("a.db")).unwrap().upload("Pieces/large.bin").unwrap().is_none());

    // The same in an upload session, which the round goes on with; one that is gone, or of the file as it was, is replaced.
    assert!(client.has_upload_sessions(&store));
    let sessions = async || {
        let args = serde_json::json!({ "accountId": store, "ids": null });
        let using = [kernoid_client::UPLOAD_SESSIONS];
        client.call(&using, "UploadSession/get", args).await.unwrap()["list"].as_array().unwrap().len()
    };
    for (name, seen, sent) in [("same.bin", 0, true), ("gone.bin", 0, false), ("other.bin", 1, true)] {
        let path = format!("Pieces/{name}");
        std::fs::write(a.join(&path), &content).unwrap();
        let meta = std::fs::metadata(a.join(&path)).unwrap();
        let modified = meta.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as i128;
        let session = client.open_upload(&store, "application/octet-stream", meta.len()).await.unwrap();
        let part = bytes::Bytes::copy_from_slice(&content[..PIECE as usize]);
        client.upload_part(&store, &session.id, 0, part, |_, _| {}).await.unwrap();
        if !sent {
            client.discard_upload(&store, &session.id).await.unwrap();
        }
        let started = jiff::Timestamp::now().as_second();
        let session = Some(session.id);
        let pieces = Pieces { size: meta.len(), modified: modified - seen, blobs: Vec::new(), started, session };
        State::open(&work.join("a.db")).unwrap().set_upload(&path, Some(&pieces)).unwrap();
        let report = one.sync(&client).await.unwrap();
        assert_eq!((report.uploaded, report.failed.len()), (1, 0), "{name}: {report:?}");
        assert!(State::open(&work.join("a.db")).unwrap().upload(&path).unwrap().is_none());
        assert_eq!(sessions().await, 0, "{name}");
    }

    // A download that broke off after the first piece goes on from there.
    let snapshot = files::snapshot(&client, &store).await.unwrap();
    let blob = snapshot.nodes.iter().find(|n| n.name == "large.bin").unwrap().blob_id.clone().unwrap();
    std::fs::create_dir_all(b.join("Pieces")).unwrap();
    std::fs::write(b.join("Pieces/large.bin.kernoid-part"), &content[..PIECE as usize]).unwrap();
    {
        let state = State::open(&work.join("b.db")).unwrap();
        state.set_meta("store", &store).unwrap();
        state.set_download("Pieces/large.bin", Some(&blob)).unwrap();
    }
    let mut two = Folder::open(&b, &store, &work.join("b.db")).unwrap();
    let report = two.sync(&client).await.unwrap();
    assert_eq!((report.downloaded, report.failed.len()), (4, 0), "{report:?}");
    for name in ["large.bin", "same.bin", "gone.bin", "other.bin"] {
        assert!(std::fs::read(b.join("Pieces").join(name)).unwrap() == content, "{name}: the whole file, in order");
    }
    assert!(!b.join("Pieces/large.bin.kernoid-part").exists());

    empty(&mut one, &a, &client).await;
    std::fs::remove_dir_all(&work).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vault_is_kept_in_step_with_the_key() {
    use kernoid_client::e2e::E2e;
    let Some(client) = login("KERNOID_TEST_VAULT_ADDRESS", "KERNOID_TEST_VAULT_PASSWORD").await else { return };
    let mut e2e = E2e::load(&client).await.unwrap();
    if !e2e.vaults_allowed() || e2e.has_key() {
        return;
    }
    let code = e2e.setup(&client, kernoid_crypt::openpgp::Kind::Pqc).await.unwrap();
    let store = client.primary(FILENODE).unwrap();
    let address = std::env::var("KERNOID_TEST_VAULT_ADDRESS").unwrap();
    let Some(vault) = old_vault::openpgp_vault(&client, &mut e2e, &address, "Tresor").await else { return };
    let work: PathBuf = std::env::temp_dir().join(format!("kernoid-sync-vault-{}", std::process::id()));
    let (a, b) = (work.join("a"), work.join("b"));
    let mut one = Folder::open(&a, &store, &work.join("a.db")).unwrap();
    let mut two = Folder::open(&b, &store, &work.join("b.db")).unwrap();
    one.sync_with(&client, Some(&mut e2e)).await.unwrap();
    assert!(a.join("Tresor").is_dir(), "the vault by its real name");

    // Made here, encrypted on the server: ids and ciphertext only.
    std::fs::create_dir_all(a.join("Tresor/Akten")).unwrap();
    std::fs::write(a.join("Tresor/Akten/brief.txt"), "nur für Mitglieder").unwrap();
    let report = one.sync_with(&client, Some(&mut e2e)).await.unwrap();
    assert_eq!((report.uploaded, report.directories, report.failed.len()), (1, 1, 0), "{report:?}");
    let snapshot = files::snapshot(&client, &store).await.unwrap();
    assert!(snapshot.nodes.iter().all(|n| n.name != "Akten" && n.name != "brief.txt"));
    let blob = snapshot.nodes.iter().find(|n| n.in_vault() && !n.is_directory()).unwrap().blob_id.clone().unwrap();
    let mut raw = Vec::new();
    client.download(&store, &blob, "x", "application/octet-stream", &mut raw, &mut |_, _| {}).await.unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("Mitglieder"));

    // Without the key: a folder that knows the names already keeps them, and nothing is deleted on either side…
    nothing(one.sync(&client).await.unwrap());
    assert!(a.join("Tresor/Akten/brief.txt").exists());
    // …and one that never had the key leaves the vault out.
    let report = two.sync(&client).await.unwrap();
    assert!(!b.join("Tresor").exists() && report.locked == [vault.clone()], "{report:?}");

    // With it, the other folder gets the real names and the content; a move stays within the vault.
    e2e.lock();
    e2e.unlock(&code).unwrap();
    let report = two.sync_with(&client, Some(&mut e2e)).await.unwrap();
    assert_eq!((report.downloaded, report.failed.len()), (1, 0), "{report:?}");
    assert_eq!(read(&b.join("Tresor/Akten/brief.txt")), "nur für Mitglieder");
    std::fs::rename(b.join("Tresor/Akten/brief.txt"), b.join("Tresor/brief.txt")).unwrap();
    let report = two.sync_with(&client, Some(&mut e2e)).await.unwrap();
    assert_eq!((report.moved, report.uploaded, report.failed.len()), (1, 0, 0), "{report:?}");
    let report = one.sync_with(&client, Some(&mut e2e)).await.unwrap();
    assert_eq!((report.moved, report.downloaded), (1, 0), "{report:?}");
    assert_eq!(read(&a.join("Tresor/brief.txt")), "nur für Mitglieder");

    space_vault_in_step(&store, &mut e2e, &client, &mut one, &mut two, &a, &b).await;
    std::fs::remove_dir_all(&work).unwrap();
}

/// A client logged in by a session token – what the relay takes to found a space.
async fn by_token(address: &str, password: &str) -> Client {
    let server = std::env::var("KERNOID_TEST_SERVER").unwrap();
    let (address, password) = (std::env::var(address).unwrap(), std::env::var(password).unwrap());
    let host = url::Url::parse(&server).unwrap();
    let http = kernoid_http::Client::builder()
        .resolve(host.host_str().unwrap(), std::net::Ipv4Addr::LOCALHOST.into())
        .build()
        .unwrap();
    let session: serde_json::Value = http
        .post(format!("{server}/v1/sessions"))
        .json(&serde_json::json!({ "address": address, "password": password }))
        .send()
        .await
        .unwrap()
        .json(1 << 20)
        .await
        .unwrap();
    let token = session["token"].as_str().unwrap_or_else(|| panic!("no session: {session}"));
    let url = kernoid_client::session_url(Some(&server), &address).unwrap();
    Client::connect_with_token(&url, token, &Options::default()).await.unwrap()
}

/// A vault on a space (KPR 0006, 10) in two folders: made in one, it reaches the other through the account's code;
/// changes, moves and deletions carry over – a deletion into the vault's trash.
#[allow(clippy::too_many_arguments)]
async fn space_vault_in_step(
    store: &str,
    e2e: &mut kernoid_client::e2e::E2e,
    client: &Client,
    one: &mut Folder,
    two: &mut Folder,
    a: &Path,
    b: &Path,
) {
    use kernoid_client::e2e::Vaults;
    let by_token = by_token("KERNOID_TEST_VAULT_ADDRESS", "KERNOID_TEST_VAULT_PASSWORD").await;
    let (here, there) = (Vaults::in_memory("folder a").unwrap(), Vaults::in_memory("folder b").unwrap());
    let vault = here.create(&by_token, e2e, store, None, "Raum").await.unwrap();
    one.sync_all(client, Some(e2e), Some(&here)).await.unwrap();
    assert!(a.join("Raum").is_dir(), "the vault by its name in the space");

    std::fs::create_dir_all(a.join("Raum/Plan")).unwrap();
    std::fs::write(a.join("Raum/Plan/plan.txt"), "erster Entwurf").unwrap();
    let report = one.sync_all(client, Some(e2e), Some(&here)).await.unwrap();
    assert_eq!((report.uploaded, report.directories, report.failed.len()), (1, 1, 0), "{report:?}");
    // The store sees nothing in it.
    assert!(files::children(client, store, Some(&vault)).await.unwrap().is_empty());

    let report = two.sync_all(client, Some(e2e), Some(&there)).await.unwrap();
    assert_eq!((report.downloaded, report.failed.len()), (1, 0), "{report:?}");
    assert_eq!(read(&b.join("Raum/Plan/plan.txt")), "erster Entwurf");
    let report = two.sync_all(client, Some(e2e), Some(&there)).await.unwrap();
    assert_eq!((report.downloaded, report.uploaded, report.moved, report.failed.len()), (0, 0, 0, 0), "{report:?}");

    // Moved there, it moves here; changed here, it changes there.
    std::fs::rename(b.join("Raum/Plan/plan.txt"), b.join("Raum/plan.txt")).unwrap();
    let report = two.sync_all(client, Some(e2e), Some(&there)).await.unwrap();
    assert_eq!((report.moved, report.uploaded, report.failed.len()), (1, 0, 0), "{report:?}");
    let report = one.sync_all(client, Some(e2e), Some(&here)).await.unwrap();
    assert_eq!((report.moved, report.downloaded, report.failed.len()), (1, 0, 0), "{report:?}");
    assert_eq!(read(&a.join("Raum/plan.txt")), "erster Entwurf");
    tick().await;
    std::fs::write(a.join("Raum/plan.txt"), "zweiter Entwurf").unwrap();
    let report = one.sync_all(client, Some(e2e), Some(&here)).await.unwrap();
    assert_eq!((report.uploaded, report.failed.len()), (1, 0), "{report:?}");
    let report = two.sync_all(client, Some(e2e), Some(&there)).await.unwrap();
    assert_eq!((report.downloaded, report.failed.len()), (1, 0), "{report:?}");
    assert_eq!(read(&b.join("Raum/plan.txt")), "zweiter Entwurf");

    // Deleted there: into the vault's trash, and gone here.
    std::fs::remove_file(b.join("Raum/plan.txt")).unwrap();
    let report = two.sync_all(client, Some(e2e), Some(&there)).await.unwrap();
    assert_eq!((report.deleted_there, report.failed.len()), (1, 0), "{report:?}");
    let report = one.sync_all(client, Some(e2e), Some(&here)).await.unwrap();
    assert_eq!((report.deleted_here, report.failed.len()), (1, 0), "{report:?}");
    assert!(!a.join("Raum/plan.txt").exists());
    let node = files::get(client, store, &vault).await.unwrap();
    assert!(here.list(&node, None).await.unwrap().iter().any(|e| e.name == "plan.txt" && e.trashed));

    // The vault's folder moved and renamed there: moved in the store, renamed in the space.
    std::fs::create_dir_all(b.join("Archiv")).unwrap();
    std::fs::rename(b.join("Raum"), b.join("Archiv/Raum alt")).unwrap();
    let report = two.sync_all(client, Some(e2e), Some(&there)).await.unwrap();
    assert_eq!((report.moved, report.failed.len()), (1, 0), "{report:?}");
    let node = files::get(client, store, &vault).await.unwrap();
    assert!(node.parent_id.is_some(), "moved in the store");
    assert_eq!(there.name(&node).await.unwrap().as_deref(), Some("Raum alt"));
    let report = one.sync_all(client, Some(e2e), Some(&here)).await.unwrap();
    assert_eq!(report.failed.len(), 0, "{report:?}");
    assert!(a.join("Archiv/Raum alt/Plan").is_dir(), "{report:?}");
}
