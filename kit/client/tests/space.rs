// SPDX-License-Identifier: MIT
//! Folders kept in step over a space without a server: several devices in one process, over real connections on this
//! machine. Two processes: `scripts/peer-check.sh`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use kernoid_client::sync::device::{Access, Answer, Device, Happening, Question, Setup, ask};
use kernoid_client::sync::space::SpaceFolder;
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
    use kernoid_base::SpaceId;
    use kernoid_blob::MemoryBlobs;
    use kernoid_crypt::stream::Permission;
    use kernoid_spaces::peer::{Limits, PeerNode, join};
    use kernoid_spaces::store::Store;
    use kernoid_spaces::vault;

    pub struct Machine {
        pub node: PeerNode,
        pub folder: SpaceFolder,
        pub root: PathBuf,
    }

    impl Machine {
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

    pub fn limits() -> Limits {
        Limits { retry: (Duration::from_millis(20), Duration::from_millis(200)), ..Limits::default() }
    }

    fn streams(name: &str) -> kernoid_spaces::streams::Streams {
        vault::open(Store::in_memory().unwrap(), name, None).unwrap().with_blobs(Arc::new(MemoryBlobs::default()))
    }

    fn machine(place: &Place, name: &str, streams: kernoid_spaces::streams::Streams, space: &SpaceId) -> Machine {
        let root = place.0.join(name);
        let mut folder = SpaceFolder::open(&root, space, &place.0.join(format!("{name}.db"))).unwrap();
        folder.set_names(Names { windows: false, ignore_case: false });
        Machine { node: PeerNode::new(streams, limits()).unwrap(), folder, root }
    }

    /// `count` devices of one space; each reaches the first one.
    pub fn machines(place: &Place, count: usize) -> (SpaceId, String, Vec<Machine>) {
        let mut first = streams("m0");
        let space = vault::found_among_peers(&mut first, Some("m0"), None, "Shared").unwrap();
        let mut all = vec![machine(place, "m0", first, &space)];
        let at = all[0].node.listen("127.0.0.1:0".parse().unwrap()).unwrap().to_string();
        for index in 1..count {
            let name = format!("m{index}");
            let may = [Permission::Write, Permission::Members, Permission::Purge];
            let invitation =
                all[0].node.with(|s| s.invite_among_peers(&space, std::slice::from_ref(&at), false, &may)).unwrap();
            let mut new = streams(&name);
            new.accept_among_peers(&invitation, Some(&name), None).unwrap();
            join(&mut new, &space, &limits()).unwrap();
            all.push(machine(place, &name, new, &space));
        }
        (space, at, all)
    }

    /// Runs rounds until every folder holds the same and nothing moves any more.
    pub fn settle(machines: &mut [Machine]) {
        let began = Instant::now();
        let mut calm = 0;
        while calm < 4 {
            assert!(
                began.elapsed() < Duration::from_secs(120),
                "never the same: {:#?}",
                machines.iter().map(|m| files(&m.root).into_keys().collect::<Vec<_>>()).collect::<Vec<_>>()
            );
            let mut quiet = true;
            for machine in machines.iter_mut() {
                let report = machine.round();
                quiet &= Report { skipped: report.skipped.clone(), ..Report::default() } == report;
            }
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
                            .map(|state| format!("{}{}", state.stream, s.log(&space, &state.stream).unwrap().state()))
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

#[test]
fn a_device_from_the_first_step_on() {
    let place = Place::new("device");
    let dir = |name: &str| place.0.join(format!("{name}-device"));
    let setup = |name: &str, listen: bool| Setup {
        folder: place.0.join(name),
        device: name.to_owned(),
        listen: listen.then(free_address),
        reached: Vec::new(),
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
    let running_two = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut told = Vec::new();
            let result = two.run(Duration::from_millis(200), false, &stop, |happening| {
                if matches!(happening, Happening::In) {
                    told.push("in");
                }
            });
            (told, result)
        })
    };
    let hello = place.0.join("two/hello.txt");
    wait("the file arrives", &|| hello.exists());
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
    let (told, result) = running_two.join().unwrap();
    assert_eq!(told, ["in"]);
    assert!(result.unwrap_err().to_string().contains("removed"));
    assert!(hello.exists(), "its folder stays");
    stop.store(true, Ordering::SeqCst);
    running.join().unwrap().unwrap();
}

fn free_address() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}
