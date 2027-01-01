// SPDX-License-Identifier: MIT
//! Folders kept in step over a space without a server: several devices in one process, over real connections on this
//! machine. Two processes: `scripts/peer-check.sh`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kernoid_client::sync::device::{Access, Answer, Device, Happening, Limited, Question, Setup, ask};
use kernoid_client::sync::keys::{Keep, Keys};
use kernoid_client::sync::room::{self, Usage};
use kernoid_client::sync::space::SpaceFolder;
use kernoid_client::sync::state::State;
use kernoid_client::sync::{Names, Report};

/// A directory of a test, gone afterwards.
struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Place {
        let path = std::env::temp_dir().join(format!("kernoid-space-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Place(path)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    kernoid_client::sync::scan(root)
        .unwrap()
        .into_iter()
        .map(|(path, local)| {
            let content =
                if local.directory { b"<directory>".to_vec() } else { std::fs::read(root.join(&path)).unwrap() };
            (path, content)
        })
        .collect()
}

mod direct {
    //! Devices driven round by round.
    use super::*;
    use kernoid_blob::{Blobs, MemoryBlobs};
    use kernoid_core::SpaceId;
    use kernoid_crypt::stream::Permission;
    use kernoid_spaces::peer::{Limits, PeerNode, join};
    use kernoid_spaces::store::Store;
    use kernoid_spaces::vault;

    pub struct Machine {
        pub node: PeerNode,
        pub folder: SpaceFolder,
        pub root: PathBuf,
        pub settings: State,
        pub partial: PathBuf,
        pub blobs: Arc<MemoryBlobs>,
    }

    impl Machine {
        /// Clears what was of no use for `days`, after `passed` days in which another device was reached.
        pub fn sweep(&self, passed: u64, days: Option<u32>) -> u64 {
            let passed = Duration::from_secs(passed * 24 * 60 * 60);
            self.node.with(|s| room::sweep(s, &self.settings, &self.partial, passed, days)).unwrap().parts
        }

        pub fn usage(&self) -> Usage {
            self.node.with(|s| room::usage(s, &self.partial)).unwrap()
        }

        /// What a break leaves between keeping a content and noting whose it is.
        pub fn forget_whose_contents(&self) {
            self.node.with(|streams| {
                for (part, _) in streams.held_originals().unwrap() {
                    let bytes = self.blobs.get(&part).unwrap().unwrap();
                    streams.discard_original(&part).unwrap();
                    self.blobs.put(&bytes).unwrap();
                }
            });
        }

        pub fn round(&mut self) -> Report {
            // What failed in a round – something moved here and elsewhere, for example – is done in the next one:
            // `settle` waits until nothing fails any more.
            self.folder.round(&self.node, true).unwrap()
        }

        pub fn write(&self, path: &str, content: &str) {
            let at = self.root.join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, content).unwrap();
        }
    }

    /// A machine whose node was stopped, with a new one.
    pub fn again(machine: Machine, place: &Place, space: &SpaceId) -> Machine {
        let Machine { node, folder, root, settings, partial, blobs } = machine;
        drop(folder);
        let streams = node.with(|held| std::mem::replace(held, self::streams("none").0));
        let name = root.file_name().unwrap().to_str().unwrap().to_owned();
        node.stop();
        let mut folder = SpaceFolder::open(&root, space, &place.0.join(format!("{name}.db"))).unwrap();
        folder.set_names(Names { windows: false, ignore_case: false });
        let node = PeerNode::with_partials(streams, limits(), Some(partial.clone())).unwrap();
        Machine { node, folder, root, settings, partial, blobs }
    }

    pub fn limits() -> Limits {
        Limits { retry: (Duration::from_millis(20), Duration::from_millis(200)), ..Limits::default() }
    }

    type Made = (kernoid_spaces::streams::Streams, Arc<MemoryBlobs>);

    fn streams(name: &str) -> Made {
        let blobs = Arc::new(MemoryBlobs::default());
        (vault::open(Store::in_memory().unwrap(), name, None).unwrap().with_blobs(blobs.clone()), blobs)
    }

    fn machine(place: &Place, name: &str, (streams, blobs): Made, space: &SpaceId) -> Machine {
        let root = place.0.join(name);
        let mut folder = SpaceFolder::open(&root, space, &place.0.join(format!("{name}.db"))).unwrap();
        folder.set_names(Names { windows: false, ignore_case: false });
        let settings = State::open(&place.0.join(format!("{name}.settings"))).unwrap();
        let partial = place.0.join(format!("{name}.partial"));
        let node = PeerNode::with_partials(streams, limits(), Some(partial.clone())).unwrap();
        Machine { node, folder, root, settings, partial, blobs }
    }

    /// `count` devices of one space; each reaches the first one.
    pub fn machines(place: &Place, count: usize) -> (SpaceId, String, Vec<Machine>) {
        let mut first = streams("m0");
        let space = vault::found_among_peers(&mut first.0, Some("m0"), None, "Shared").unwrap();
        let mut all = vec![machine(place, "m0", first, &space)];
        let at = all[0].node.listen("127.0.0.1:0".parse().unwrap()).unwrap().to_string();
        for index in 1..count {
            let name = format!("m{index}");
            let may = [Permission::Write, Permission::Members, Permission::Purge];
            let invitation =
                all[0].node.with(|s| s.invite_among_peers(&space, std::slice::from_ref(&at), false, &may)).unwrap();
            let mut new = streams(&name);
            new.0.accept_among_peers(&invitation, Some(&name), None).unwrap();
            join(&mut new.0, &space, &limits()).unwrap();
            all.push(machine(place, &name, new, &space));
        }
        (space, at, all)
    }

    /// Runs rounds until every folder holds the same and nothing moves any more.
    #[track_caller]
    pub fn settle(machines: &mut [Machine]) {
        let began = Instant::now();
        let mut calm = 0;
        let mut reports: Vec<Report> = Vec::new();
        while calm < 4 {
            assert!(
                began.elapsed() < Duration::from_secs(120),
                "never the same: {:#?}\n{reports:?}",
                machines.iter().map(|m| files(&m.root).into_keys().collect::<Vec<_>>()).collect::<Vec<_>>()
            );
            reports = machines.iter_mut().map(Machine::round).collect();
            let quiet =
                reports.iter().all(|report| Report { skipped: report.skipped.clone(), ..Report::default() } == *report);
            let shown: Vec<_> = machines.iter().map(|machine| files(&machine.root)).collect();
            let states: BTreeSet<String> = machines
                .iter()
                .map(|m| {
                    m.node.with(|s| {
                        let space = s.spaces().unwrap()[0].clone();
                        let mut all: Vec<String> = s
                            .streams(&space)
                            .unwrap()
                            .iter()
                            .map(|state| {
                                format!("{}{}", state.stream, s.log(&space, &state.stream).unwrap().shown.state())
                            })
                            .collect();
                        all.sort();
                        all.concat()
                    })
                })
                .collect();
            calm =
                if quiet && states.len() == 1 && shown.windows(2).all(|two| two[0] == two[1]) { calm + 1 } else { 0 };
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

use direct::{machines, settle};

#[test]
fn what_is_done_on_one_is_done_on_the_other() {
    let place = Place::new("plain");
    let (space, at, mut all) = machines(&place, 2);
    all[1].node.connect(&space, &at).unwrap();
    all[0].write("Projects/plan.txt", "one");
    all[0].write("empty", "");
    all[1].write("Photos/2026/sea.jpg", "blue");
    settle(&mut all);
    assert_eq!(files(&all[0].root).len(), 6);
    // Changed, moved with its directory, deleted.
    all[1].write("Projects/plan.txt", "two");
    std::fs::rename(all[0].root.join("Photos"), all[0].root.join("Pictures")).unwrap();
    std::fs::remove_file(all[1].root.join("empty")).unwrap();
    settle(&mut all);
    let shown = files(&all[0].root);
    assert_eq!(
        shown.keys().collect::<Vec<_>>(),
        ["Pictures", "Pictures/2026", "Pictures/2026/sea.jpg", "Projects", "Projects/plan.txt"]
    );
    assert_eq!(shown["Projects/plan.txt"], b"two");
    // A whole directory deleted.
    std::fs::remove_dir_all(all[1].root.join("Pictures")).unwrap();
    settle(&mut all);
    assert_eq!(files(&all[0].root).len(), 2);
}

/// Each directory is a stream that is known only once the one above was read: no waiting for news in between.
#[test]
fn directories_in_directories_arrive_at_once() {
    let place = Place::new("deep");
    let (space, at, mut all) = machines(&place, 2);
    all[1].node.connect(&space, &at).unwrap();
    all[0].write("first.txt", "first");
    settle(&mut all);
    for index in 0..4 {
        let began = Instant::now();
        all[1].write(&format!("{index}/a/b/c/d.txt"), "deep");
        settle(&mut all);
        let took = began.elapsed();
        assert!(took < direct::limits().wait.mul_f32(0.8), "{took:?}");
    }
}

#[test]
fn what_was_done_at_the_same_time_is_kept() {
    let place = Place::new("apart");
    let (space, at, mut all) = machines(&place, 2);
    all[0].write("both.txt", "at first");
    all[0].write("deleted.txt", "at first");
    all[0].write("Folder/old.txt", "old");
    all[0].write("moved.txt", "moved");
    for machine in &mut all {
        machine.round();
    }
    let b = &all[1];
    b.node.connect(&space, &at).unwrap();
    settle(&mut all);
    // Apart: nothing travels until both have done their rounds.
    let (one, two) = (&all[0], &all[1]);
    one.write("both.txt", "from one");
    two.write("both.txt", "from the other");
    std::fs::remove_file(one.root.join("deleted.txt")).unwrap();
    two.write("deleted.txt", "changed instead");
    std::fs::remove_dir_all(one.root.join("Folder")).unwrap();
    two.write("Folder/new.txt", "new");
    one.write("same name.txt", "one's");
    two.write("same name.txt", "the other's");
    one.write("same.txt", "the same");
    two.write("same.txt", "the same");
    one.write("Made twice/1.txt", "1");
    two.write("Made twice/2.txt", "2");
    std::fs::create_dir(one.root.join("Here")).unwrap();
    std::fs::rename(one.root.join("moved.txt"), one.root.join("Here/moved.txt")).unwrap();
    std::fs::create_dir(two.root.join("There")).unwrap();
    std::fs::rename(two.root.join("moved.txt"), two.root.join("There/moved.txt")).unwrap();
    // Each puts its changes into its own copy with the other's locked: neither can know.
    std::thread::scope(|scope| {
        for machine in all.iter_mut() {
            scope.spawn(move || machine.round());
        }
    });
    settle(&mut all);
    let shown = files(&all[0].root);
    let with = |content: &str| shown.values().filter(|found| *found == content.as_bytes()).count();
    for content in
        ["from one", "from the other", "changed instead", "new", "one's", "the other's", "the same", "1", "2", "moved"]
    {
        assert_eq!(with(content), 1, "{content}: {:?}", shown.keys());
    }
    assert!(shown.contains_key("Made twice/1.txt") && shown.contains_key("Made twice/2.txt"));
    assert!(shown.contains_key("Folder/new.txt") && !shown.contains_key("Folder/old.txt"), "{:?}", shown.keys());
}

#[test]
fn a_folder_that_vanished_deletes_nothing() {
    let place = Place::new("vanished");
    let (_, _, mut all) = machines(&place, 1);
    all[0].write("a.txt", "a");
    all[0].round();
    let machine = &mut all[0];
    // As if its disk were not there: gone, or only the place it is seen at.
    let aside = place.0.join("aside");
    std::fs::rename(&machine.root, &aside).unwrap();
    let why = machine.folder.round(&machine.node, false).unwrap_err().to_string();
    assert!(why.contains("is gone"), "{why}");
    std::fs::create_dir(&machine.root).unwrap();
    assert!(machine.folder.round(&machine.node, false).is_err());
    // Back again, and really emptied.
    std::fs::remove_dir(&machine.root).unwrap();
    std::fs::rename(&aside, &machine.root).unwrap();
    assert_eq!(machine.folder.round(&machine.node, false).unwrap(), Report::default());
    std::fs::remove_file(machine.root.join("a.txt")).unwrap();
    assert_eq!(machine.folder.round(&machine.node, false).unwrap().deleted_there, 1);
}

#[cfg(unix)]
#[test]
fn nothing_is_written_through_a_link() {
    let place = Place::new("link");
    let (space, at, mut all) = machines(&place, 2);
    let outside = place.0.join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, all[1].root.join("Docs")).unwrap();
    all[0].write("Docs/evil.txt", "evil");
    all[0].round();
    all[1].node.connect(&space, &at).unwrap();
    let began = Instant::now();
    loop {
        let machine = &mut all[1];
        let report = machine.folder.round(&machine.node, false).unwrap();
        if report.failed.iter().any(|(path, why)| path == "Docs" && why.contains("is a link")) {
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
}

/// A letter with its accent in one character or in two: two names in a space, one on some disks (macOS).
#[test]
fn names_a_disk_takes_for_one_delete_nothing() {
    use kernoid_spaces::vault::{make_directory, tree::Tree};
    let place = Place::new("spelled");
    let (space, _, mut all) = machines(&place, 1);
    let machine = &mut all[0];
    machine.write("caf\u{e9}/one.txt", "one");
    machine.round();
    machine.node.with(|s| make_directory(s, &space, None, "cafe\u{301}")).unwrap();
    for _ in 0..4 {
        machine.round();
    }
    let tree = machine.node.with(|s| Tree::read(s, &space)).unwrap();
    assert_eq!((tree.items.len(), tree.trashed.len()), (3, 0));
    let shown = files(&machine.root);
    assert!(shown.contains_key("caf\u{e9}/one.txt"), "{:?}", shown.keys());
}

/// Random changes on several devices, now and then in step: at the end all have the same, and every content written is
/// there that nobody who had it replaced or deleted.
#[test]
fn nothing_is_lost_whatever_happens() {
    let first: u64 = std::env::var("KERNOID_TEST_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let count: u64 = std::env::var("KERNOID_TEST_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(4);
    for seed in first..first + count {
        println!("seed {seed}");
        let mut random = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = move |n: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 20) as usize % n
        };
        let place = Place::new(&format!("random-{seed}"));
        let (space, at, mut all) = machines(&place, 2 + below(2));
        for machine in &all[1..] {
            machine.node.connect(&space, &at).unwrap();
        }
        let mut alive: BTreeSet<String> = BTreeSet::new();
        for step in 0..60 {
            let index = below(all.len());
            let machine = &all[index];
            let now = files(&machine.root);
            let paths: Vec<&String> = now.iter().filter(|(_, c)| *c != b"<directory>").map(|(path, _)| path).collect();
            let directories: Vec<&String> =
                now.iter().filter(|(_, c)| *c == b"<directory>").map(|(path, _)| path).collect();
            let into = |name: String, pick: usize| match directories.get(pick) {
                Some(directory) => format!("{directory}/{name}"),
                None => name,
            };
            let gone = |alive: &mut BTreeSet<String>, path: &str| {
                for (known, content) in &now {
                    if known == path || known.starts_with(&format!("{path}/")) {
                        alive.remove(&String::from_utf8(content.clone()).unwrap());
                    }
                }
            };
            match below(10) {
                // A new file, often of a name another one uses too.
                0..=2 => {
                    let path = into(format!("f{}.txt", below(4)), below(directories.len() + 1));
                    let content = format!("{seed} {step} {index} new");
                    if now.get(&path).is_none_or(|old| old != b"<directory>") {
                        gone(&mut alive, &path);
                        machine.write(&path, &content);
                        alive.insert(content);
                    }
                }
                3..=4 if !paths.is_empty() => {
                    let path = paths[below(paths.len())];
                    let content = format!("{seed} {step} {index} changed");
                    gone(&mut alive, path);
                    machine.write(path, &content);
                    alive.insert(content);
                }
                5 if !paths.is_empty() => {
                    let path = paths[below(paths.len())];
                    gone(&mut alive, path);
                    std::fs::remove_file(machine.root.join(path)).unwrap();
                }
                6 if !now.is_empty() => {
                    let from = now.keys().nth(below(now.len())).unwrap();
                    let to = into(format!("moved{}", below(3)), below(directories.len() + 1));
                    if !now.contains_key(&to) && !to.starts_with(&format!("{from}/")) && to != *from {
                        std::fs::rename(machine.root.join(from), machine.root.join(&to)).unwrap();
                    }
                }
                7 => {
                    let path = into(format!("d{}", below(3)), below(directories.len() + 1));
                    if !now.contains_key(&path) {
                        std::fs::create_dir(machine.root.join(path)).unwrap();
                    }
                }
                8 if !directories.is_empty() && below(3) == 0 => {
                    let path = directories[below(directories.len())];
                    gone(&mut alive, path);
                    std::fs::remove_dir_all(machine.root.join(path)).unwrap();
                }
                _ => {
                    all[index].round();
                    // The most that can be cleared: at once, whoever is connected.
                    if below(3) == 0 {
                        all[index].sweep(1, Some(0));
                    }
                    if below(4) == 0 {
                        std::thread::sleep(Duration::from_millis(30));
                    }
                }
            }
        }
        settle(&mut all);
        let shown = files(&all[0].root);
        for content in &alive {
            assert!(shown.values().any(|found| found == content.as_bytes()), "seed {seed}: lost {content}\n{shown:?}");
        }
    }
}

/// What a sweep of 30 days leaves and takes.
#[test]
fn old_versions_go_after_their_time_and_only_here() {
    let place = Place::new("old");
    let (space, at, mut all) = machines(&place, 2);
    all[1].node.connect(&space, &at).unwrap();
    all[0].write("plan.txt", "one");
    all[0].write("gone.txt", "gone");
    settle(&mut all);
    all[1].write("plan.txt", "two, longer");
    std::fs::remove_file(all[1].root.join("gone.txt")).unwrap();
    settle(&mut all);
    let usage = all[0].usage();
    assert_eq!((usage.files.parts, usage.old.parts, usage.trashed.parts, usage.loose.parts), (1, 1, 1, 0));

    // Seen for the first time: whatever the clock says, it is not old yet.
    assert_eq!(all[0].sweep(400, Some(30)), 0);
    assert_eq!(all[0].sweep(29, Some(30)), 0);
    assert_eq!(all[0].sweep(400, None), 0, "for ever");
    // Used again and given up again: from the start.
    all[0].write("gone.txt", "gone");
    let mut one = all.remove(0);
    one.round();
    assert_eq!(one.sweep(0, Some(30)), 2, "what was old long enough");
    std::fs::remove_file(one.root.join("gone.txt")).unwrap();
    one.round();
    assert_eq!(one.sweep(29, Some(30)), 0, "in the trash since now");
    assert_eq!(one.sweep(30, Some(30)), 1);
    let usage = one.usage();
    assert_eq!((usage.files.parts, usage.old.parts, usage.trashed.parts), (1, 0, 0));
    all.insert(0, one);

    // The other one still has all, does not hand it back, and both go on.
    settle(&mut all);
    assert!(all[1].usage().old.parts + all[1].usage().trashed.parts >= 2);
    std::thread::sleep(Duration::from_millis(300));
    let usage = all[0].usage();
    assert_eq!((usage.old.parts, usage.trashed.parts, usage.arriving.parts), (0, 0, 0));
    assert_eq!(files(&all[0].root)["plan.txt"], b"two, longer");
    all[0].write("plan.txt", "three");
    settle(&mut all);
    assert_eq!(files(&all[1].root)["plan.txt"], b"three");
}

/// One device clears all it may while the other one is away and changes the very same files.
#[test]
fn a_device_that_was_away_loses_nothing_by_it() {
    use kernoid_spaces::vault::tree::Tree;
    let place = Place::new("away");
    let (space, at, mut all) = machines(&place, 2);
    all[0].write("trashed there.txt", "at first");
    all[0].write("trashed, moved.txt", "stays");
    all[0].write("both.txt", "at first");
    all[0].write("trashed.txt", "really");
    for machine in &mut all {
        machine.round();
    }
    all[1].node.connect(&space, &at).unwrap();
    settle(&mut all);
    // Away: nothing of the one is known to the other.
    all[1].node.stop();
    let one = &mut all[0];
    for name in ["trashed there.txt", "trashed, moved.txt", "trashed.txt"] {
        std::fs::remove_file(one.root.join(name)).unwrap();
    }
    one.write("both.txt", "from one");
    one.round();
    assert_eq!(one.sweep(0, Some(0)), 4);
    assert_eq!((one.usage().trashed.parts, one.usage().old.parts), (0, 0));
    let two = &mut all[1];
    for change in ["changed once", "changed twice"] {
        two.write("trashed there.txt", change);
        two.round();
    }
    std::fs::rename(two.root.join("trashed, moved.txt"), two.root.join("moved.txt")).unwrap();
    two.write("both.txt", "from two");
    two.write("new.txt", "new");
    two.round();
    // It clears too, before it ever met the other one again.
    two.sweep(0, Some(0));
    // Both together again, by way of the first one reaching the second.
    let records = two.node.with(|s| Tree::read(s, &space)).unwrap();
    assert!(records.items.values().all(|item| two.node.with(|s| tree_is_whole(s, item))));
    let mut again = direct::again(all.remove(1), &place, &space);
    again.node.connect(&space, &at).unwrap();
    again.round();
    all.push(again);
    settle(&mut all);
    let shown = files(&all[0].root);
    let with = |content: &str| shown.values().filter(|found| *found == content.as_bytes()).count();
    for content in ["changed twice", "stays", "from one", "from two", "new"] {
        assert_eq!(with(content), 1, "{content}: {shown:?}");
    }
    assert_eq!(with("really"), 0);
}

fn tree_is_whole(streams: &kernoid_spaces::streams::Streams, item: &kernoid_spaces::vault::tree::Item) -> bool {
    item.latest().is_none_or(|latest| streams.missing_originals(&latest.parts).unwrap().is_empty())
}

/// Until the newest version of a file has come, the one before is what there is.
#[test]
fn what_a_missing_version_replaces_stays() {
    use kernoid_spaces::vault::tree::Tree;
    let place = Place::new("missing");
    let (space, at, mut all) = machines(&place, 2);
    all[1].node.connect(&space, &at).unwrap();
    all[0].write("plan.txt", "one");
    settle(&mut all);
    all[1].write("plan.txt", "two");
    all[1].round();
    // The word of it arrives; the content was not asked for, and its only owner is gone.
    let began = Instant::now();
    let versions = |machine: &direct::Machine| {
        machine.node.with(|s| Tree::read(s, &space)).unwrap().items.values().map(|item| item.versions.len()).max()
    };
    while versions(&all[0]) != Some(2) {
        assert!(began.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(20));
    }
    all.remove(1);
    let one = &mut all[0];
    assert_eq!((one.sweep(400, Some(0)), one.sweep(400, Some(0))), (0, 0));
    assert_eq!(one.usage().files.parts, 1);
    // What is arriving of it stays as well, other beginnings go after a day.
    let latest = one.node.with(|s| Tree::read(s, &space)).unwrap();
    let part = latest.items.values().next().unwrap().latest().unwrap().parts[0].hex();
    let (coming, other) =
        (one.partial.join(format!("{part}.part")), one.partial.join(format!("{}.part", "0".repeat(64))));
    std::fs::write(&coming, "beginn").unwrap();
    std::fs::write(&other, "beginning").unwrap();
    std::fs::write(one.partial.join("something else"), "x").unwrap();
    assert_eq!((one.sweep(1, Some(0)), other.exists()), (0, true));
    assert_eq!((one.sweep(1, Some(0)), other.exists()), (1, false));
    assert!(coming.exists() && one.partial.join("something else").exists());
}

/// Killed right after a content was kept, a device handed it to nobody any more, whoever asked.
#[test]
fn what_a_break_left_is_handed_on() {
    use kernoid_spaces::vault::tree::{self, Tree};
    let place = Place::new("break");
    let (space, at, mut all) = machines(&place, 3);
    let third = all.pop().unwrap();
    all[1].node.connect(&space, &at).unwrap();
    all[0].write("kept.txt", "kept");
    settle(&mut all);
    // Found when it starts again: the third device reaches only this one.
    all[1].forget_whose_contents();
    let second = direct::again(all.pop().unwrap(), &place, &space);
    let there = second.node.listen("127.0.0.1:0".parse().unwrap()).unwrap().to_string();
    second.node.connect(&space, &at).unwrap();
    third.node.connect(&space, &there).unwrap();
    all.extend([second, third]);
    settle(&mut all);
    // And when a file comes back whose content only this one still has.
    all[1].forget_whose_contents();
    std::fs::remove_file(all[0].root.join("kept.txt")).unwrap();
    settle(&mut all);
    assert_eq!((all[0].sweep(0, Some(0)), all[2].sweep(0, Some(0))), (1, 1));
    all[1]
        .node
        .with(|streams| {
            let tree = Tree::read(streams, &space).unwrap();
            let item = tree.trashed.values().next().unwrap().clone();
            tree::place(streams, &space, &item, &item.parent, &item.name)
        })
        .unwrap();
    all[1].node.wake();
    settle(&mut all);
    assert_eq!(files(&all[0].root)["kept.txt"], b"kept");
}

/// A file that is written to all the time is not sealed again and again for nothing.
#[test]
fn a_file_that_changes_while_it_is_read_leaves_nothing() {
    let place = Place::new("busy");
    let (space, _, mut all) = machines(&place, 1);
    let one = &mut all[0];
    one.write("kept.txt", "kept");
    one.round();
    let stop = Arc::new(AtomicBool::new(false));
    let busy = one.root.join("busy.log");
    std::fs::write(&busy, vec![7; 40 << 20]).unwrap();
    let writer = {
        let (stop, busy) = (stop.clone(), busy.clone());
        std::thread::spawn(move || {
            use std::io::Write;
            let mut file = std::fs::File::options().append(true).open(busy).unwrap();
            while !stop.load(Ordering::SeqCst) {
                file.write_all(b"a line\n").unwrap();
                std::thread::sleep(Duration::from_millis(1));
            }
        })
    };
    let streams = |machine: &direct::Machine| machine.node.with(|s| s.streams(&space)).unwrap().len();
    let before = streams(one);
    for _ in 0..3 {
        assert!(one.round().failed.iter().any(|(path, why)| path == "busy.log" && why.contains("changed while")));
        let usage = one.usage();
        assert_eq!((usage.files.parts, usage.loose.parts), (1, 0));
    }
    stop.store(true, Ordering::SeqCst);
    writer.join().unwrap();
    one.round();
    let usage = one.usage();
    assert_eq!((usage.files.parts, usage.loose.parts, streams(one)), (4, 0, before + 1));
}

/// Contents no event names are being put there, or are of a kind this version does not know.
#[test]
fn what_is_not_understood_is_not_cleared() {
    let place = Place::new("unknown");
    let (space, _, all) = machines(&place, 1);
    let one = &all[0];
    let (named, loose) = one.node.with(|s| {
        let root = s.space_stream(&space).unwrap();
        let named = s.put_original(&space, &root, b"of a later version").unwrap();
        let event = serde_json::json!({ "kind": "album", "pictures": [{ "original": named[0] }] });
        s.write(&space, &root, &event).unwrap();
        (named, s.put_original(&space, &root, b"being sent").unwrap())
    });
    let missing = |parts: &[_]| one.node.with(|s| s.missing_originals(parts)).unwrap().len();
    assert_eq!((one.sweep(0, Some(0)), missing(&loose)), (0, 0), "at once");
    assert_eq!((one.sweep(1, Some(0)), missing(&loose)), (1, 1), "after a day");
    one.sweep(400, Some(0));
    assert_eq!((one.sweep(400, Some(0)), missing(&named)), (0, 0));
}

#[test]
fn a_device_from_the_first_step_on() {
    let place = Place::new("device");
    // So deep that no socket's path fits there.
    let dir = |name: &str| place.0.join("far down ".repeat(12)).join(format!("{name}-device"));
    let keys = Keys::default().keep(Keep::File);
    let ask = |dir: &Path, question: &Question| ask(dir, question, &keys);
    let setup = |name: &str, listen: bool| Setup {
        folder: place.0.join(name),
        device: name.to_owned(),
        listen: listen.then(free_address),
        reached: Vec::new(),
        keys: keys.clone(),
    };
    let mut one = Device::found(&dir("one"), &setup("one", true), "Shared").unwrap();
    std::fs::write(place.0.join("one/hello.txt"), "hello").unwrap();
    // Two that must not be the same one, and a directory inside the folder.
    assert!(Device::found(&dir("one"), &setup("one", true), "Again").is_err());
    assert!(Device::found(&place.0.join("three/inside"), &setup("three", false), "No").is_err());
    let stop = Arc::new(AtomicBool::new(false));
    let running = {
        let stop = stop.clone();
        std::thread::spawn(move || one.run(Duration::from_millis(200), false, &stop, |_| {}))
    };
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let began = Instant::now();
        while !done() {
            assert!(began.elapsed() < Duration::from_secs(60), "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    wait("the device answers", &|| ask(&dir("one"), &Question::Status).is_ok());
    // Asked while it runs.
    let question = Question::Invite { access: Access::Write, other_person: false, addresses: vec![] };
    let Answer::Invitation { invitation } = ask(&dir("one"), &question).unwrap() else { panic!() };
    let mut two = Device::invited(&dir("two"), &setup("two", false), &invitation, None).unwrap();
    // Not one of the devices yet, and nobody reached.
    drop(two);
    assert!(ask(&dir("two"), &Question::Clean).unwrap_err().to_string().contains("no other device"));
    // It takes no contents of others yet.
    let limit = |most| ask(&dir("two"), &Question::Limit { what: Limited::Contents, most: Some(most) }).unwrap();
    limit(1);
    two = Device::open(&dir("two"), &keys).unwrap();
    let told = Arc::new(Mutex::new(Vec::new()));
    let running_two = {
        let (stop, told) = (stop.clone(), told.clone());
        std::thread::spawn(move || {
            two.run(Duration::from_millis(200), false, &stop, |happening| {
                if matches!(happening, Happening::In) {
                    told.lock().unwrap().push("in");
                }
                if let Happening::Full(others) = happening {
                    assert!(others.contents_left && others.most_contents == Some(1));
                    told.lock().unwrap().push("full");
                }
            })
        })
    };
    let hello = place.0.join("two/hello.txt");
    let is_full =
        || matches!(ask(&dir("two"), &Question::Status), Ok(Answer::Status(status)) if status.others.is_full());
    wait("it is full", &is_full);
    // It looks once a round: with room again before that, there is nothing to tell.
    wait("it says so", &|| told.lock().unwrap().contains(&"full"));
    assert!(!hello.exists());
    limit(1 << 20);
    wait("the file arrives", &|| hello.exists());
    assert!(!is_full());
    assert_eq!(std::fs::read_to_string(&hello).unwrap(), "hello");
    std::fs::remove_file(&hello).unwrap();
    wait("deleted there too", &|| !place.0.join("one/hello.txt").exists());
    ask(&dir("one"), &Question::Restore { entry: "hello.txt".into() }).unwrap();
    wait("back again", &|| hello.exists());
    let Answer::Status(status) = ask(&dir("one"), &Question::Status).unwrap() else { panic!() };
    assert_eq!((status.devices.len(), status.name.as_deref()), (2, Some("Shared")));
    assert!(status.devices.iter().any(|d| !d.this && d.connected.is_some() && d.access == Access::Write));
    // One that may not manage members cannot remove another; the first one can, and the second one ends.
    assert!(ask(&dir("two"), &Question::Remove { device: "one".into() }).is_err());
    ask(&dir("one"), &Question::Remove { device: "two".into() }).unwrap();
    let result = running_two.join().unwrap();
    assert_eq!(*told.lock().unwrap(), ["in", "full"]);
    assert!(result.unwrap_err().to_string().contains("removed"));
    assert!(hello.exists(), "its folder stays");
    // What this one kept: cleared on demand, and then not brought back by mistake.
    std::fs::write(place.0.join("one/draft.txt"), "draft").unwrap();
    let trash = || {
        let Answer::Trash { entries } = ask(&dir("one"), &Question::Trash).unwrap() else { panic!() };
        entries.into_iter().map(|entry| (entry.name, entry.here)).collect::<Vec<_>>()
    };
    let files_kept = || {
        let Answer::Usage(usage) = ask(&dir("one"), &Question::Usage).unwrap() else { panic!() };
        assert_eq!(usage.days, Some(30));
        usage.files.parts
    };
    wait("sent", &|| files_kept() == 2);
    std::fs::remove_file(place.0.join("one/draft.txt")).unwrap();
    wait("deleted", &|| trash() == [("draft.txt".to_owned(), true)]);
    let Answer::Cleaned(cleaned) = ask(&dir("one"), &Question::Clean).unwrap() else { panic!() };
    assert!(cleaned.parts >= 1);
    // A limit of what others wrote: told, kept, and nothing of one's own counts.
    for (what, most) in [(Limited::Contents, Some(1 << 20)), (Limited::Records, None)] {
        ask(&dir("one"), &Question::Limit { what, most }).unwrap();
    }
    let Answer::Usage(usage) = ask(&dir("one"), &Question::Usage).unwrap() else { panic!() };
    assert_eq!((usage.others.most_contents, usage.others.most_records), (Some(1 << 20), None));
    assert_eq!((usage.others.contents, usage.others.is_full()), (0, false));
    assert_eq!(trash(), [("draft.txt".to_owned(), false)]);
    let why = ask(&dir("one"), &Question::Restore { entry: "draft.txt".into() }).unwrap_err().to_string();
    assert!(why.contains("was cleared"), "{why}");
    assert_eq!(std::fs::read_to_string(place.0.join("one/hello.txt")).unwrap(), "hello");
    stop.store(true, Ordering::SeqCst);
    running.join().unwrap().unwrap();
}

fn free_address() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}
