// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid-tui sync`: a folder kept in step among devices without a server (KPR 0012, 16 to 22; `docs/peer-sync.md`) –
//! in the foreground, as a service manager wants it. It has nothing to do with an account: no login, no kernoid.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use kernoid_client::sync::device::{Access, Answer, Device, Happening, Question, Setup, Status, ask};
use kernoid_client::sync::keys::{Keep, Keys};
use kernoid_client::sync::room::Usage;
use kernoid_client::sync::{Error, Report};

use kernoid_tui::system::read_hidden;

const HELP: &str = "\
Keep a folder in step among your devices, directly, without a server.

Usage: kernoid-tui sync <command> <folder> [...]

  found <folder> --name <name>      Begin with the folder on this device
  invite <folder>                   Print an invitation for one more device; it is asked for here, so `run` has to
                                    be at work on this device when the other one joins
  join <folder> [<invitation>]      Bring this device in (without the invitation it is read from the input)
  run <folder>                      Keep the folder in step until it is stopped
  status <folder>                   The devices, and who is connected
  peer <folder> add <host:port>     Reach another device there from now on
  peer <folder> remove <host:port>
  remove <folder> <device>          Remove a device, by its name or the beginning of its id
  trash <folder>                    What was deleted
  restore <folder> <entry>          Bring something back, by its name or the beginning of its id
  usage <folder>                    The room this device takes beside the folder, to hand contents on
  clean <folder>                    Remove old versions and what is in the trash from this device now
  keep <folder> <days|forever>      How long this device keeps them otherwise (default: 30 days)

found, join:
  --device <name>      What the others see this device as (default: the machine's name)
  --listen <ip:port>   Listen there for the others: the address of this machine in the network they are in. Without it
                       this device only reaches others itself
  --at <host:port>     Where the others reach this device, if that is not the address it listens at; repeatable
  --person <name>      join: who you are, with an invitation for another person

found, join, run:
  --key <system|file|passphrase>   Where the key is kept that this device's keys are sealed with (default: the system's
                       key store, or without one a file only you can read); run moves it. The passphrase is asked for, or
                       read from the file KERNOID_SYNC_PASSPHRASE_FILE names

invite:
  --access <read|write|full>   What the device may do (default: write); full: also removing and inviting devices
  --other-person               The device is another person's, not one more of yours
  --at <host:port>             Where the new device reaches this one

run:
  --every <seconds>    How often the folder is looked at for changes (default: 3)
  --emptied            The folder was emptied on purpose: delete everything on the others too
  --quiet              Say only what goes wrong

  --state <directory>  Where this device keeps its keys and contents (default: below $XDG_STATE_HOME/kernoid/sync or
                       ~/.local/state/kernoid/sync, one per folder)
";

/// The options that take a value, and those that do not.
const VALUES: [&str; 9] =
    ["--name", "--device", "--listen", "--at", "--person", "--access", "--every", "--state", "--key"];
const FLAGS: [&str; 3] = ["--other-person", "--emptied", "--quiet"];

#[derive(Debug, Default)]
struct Given {
    words: Vec<String>,
    options: BTreeMap<String, Vec<String>>,
}

impl Given {
    fn read(arguments: impl IntoIterator<Item = String>) -> Result<Given, String> {
        let mut given = Given::default();
        let mut arguments = arguments.into_iter();
        while let Some(argument) = arguments.next() {
            if !argument.starts_with("--") {
                given.words.push(argument);
                continue;
            }
            let (name, value) = match argument.split_once('=') {
                Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
                None => (argument, None),
            };
            let value = if FLAGS.contains(&name.as_str()) && value.is_none() {
                String::new()
            } else if VALUES.contains(&name.as_str()) {
                value.or_else(|| arguments.next()).ok_or_else(|| format!("{name} needs a value"))?
            } else {
                return Err(format!("no option {name} here (see kernoid-tui sync --help)"));
            };
            given.options.entry(name).or_default().push(value);
        }
        Ok(given)
    }

    /// Fails for an option the command does not know: a mistake must not pass unseen.
    fn only(&self, known: &[&str]) -> Result<(), String> {
        match self.options.keys().find(|name| *name != "--state" && !known.contains(&name.as_str())) {
            Some(name) => Err(format!("{name} does not belong to this command (see kernoid-tui sync --help)")),
            None => Ok(()),
        }
    }

    fn one(&self, name: &str) -> Option<&str> {
        self.options.get(name).and_then(|values| values.last()).map(String::as_str)
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.options.get(name).cloned().unwrap_or_default()
    }

    fn has(&self, name: &str) -> bool {
        self.options.contains_key(name)
    }
}

fn said(error: Error) -> String {
    plain(&match error {
        Error::State(why) => why,
        other => other.to_string(),
    })
}

/// The machine's name, as the other devices show it.
fn machine() -> String {
    let named = std::process::Command::new("hostname").output().ok().and_then(|out| String::from_utf8(out.stdout).ok());
    let name = named.unwrap_or_default();
    let name = name.trim().split('.').next().unwrap_or_default();
    if name.is_empty() { "device".into() } else { name.to_owned() }
}

/// Where the device of a folder keeps what it knows.
fn place(folder: &Path) -> Result<PathBuf, String> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .ok_or("no home directory: say --state")?;
    let whole = std::path::absolute(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    // The path is the name: the folder may be gone when it is asked for.
    let name: String = whole
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_alphanumeric() || "-_".contains(c) { c } else { '.' })
        .collect();
    let name = name.trim_matches('.');
    let short: String = name.chars().skip(name.chars().count().saturating_sub(100)).collect();
    // Two paths may come out the same: FNV-1a over the whole one tells them apart.
    let sum = whole
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .fold(0x811c_9dc5u32, |sum, byte| (sum ^ u32::from(*byte)).wrapping_mul(0x0100_0193));
    Ok(base.join("kernoid/sync").join(format!("{short}-{sum:08x}")))
}

fn setup(given: &Given, folder: &Path) -> Result<Setup, String> {
    let listen = given.one("--listen").map(|at| {
        at.parse::<SocketAddr>().map_err(|_| {
            format!("{at} is not an address to listen at: an IP address of this machine and a port, 192.0.2.1:7420")
        })
    });
    Ok(Setup {
        folder: folder.to_owned(),
        device: given.one("--device").map_or_else(machine, str::to_owned),
        listen: listen.transpose()?,
        reached: given.all("--at"),
        keys: keys(given)?,
    })
}

/// How this device's key is reached, and where it is to be.
fn keys(given: &Given) -> Result<Keys, String> {
    let keys = Keys::default().passphrase(|new| {
        if let Some(file) = std::env::var_os("KERNOID_SYNC_PASSPHRASE_FILE") {
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", Path::new(&file).display()))?;
            return Ok(text.trim_end_matches(['\r', '\n']).to_owned());
        }
        let passphrase = read_hidden(if new { "New passphrase: " } else { "Passphrase: " })?;
        if new && read_hidden("Once more: ")? != passphrase {
            return Err("these are two different passphrases".into());
        }
        Ok(passphrase)
    });
    Ok(match given.one("--key") {
        Some(place) => keys.keep(place.parse().map_err(said)?),
        None => keys,
    })
}

fn kept(keep: Keep) -> &'static str {
    match keep {
        Keep::System => "sealed, with the key in the system's key store",
        Keep::File => "sealed, with the key in a file beside them",
        Keep::Passphrase => "sealed with a passphrase",
    }
}

/// Runs `kernoid-tui sync` with what came after that.
pub fn run(arguments: impl IntoIterator<Item = String>) -> Result<(), String> {
    let arguments: Vec<String> = arguments.into_iter().collect();
    if arguments.is_empty() || arguments.iter().any(|a| a == "--help" || a == "-h" || a == "help") {
        print!("{HELP}");
        return Ok(());
    }
    let given = Given::read(arguments)?;
    let words: Vec<&str> = given.words.iter().map(String::as_str).collect();
    let [command, folder, rest @ ..] = &words[..] else {
        return Err("which folder? (see kernoid-tui sync --help)".into());
    };
    let folder = Path::new(folder);
    let state = given.one("--state").map_or_else(|| place(folder), |state| Ok(PathBuf::from(state)))?;
    let keys = keys(&given)?;
    let ask = |state: &Path, question: &Question| ask(state, question, &keys);
    let done = |question: Question| ask(&state, &question).map_err(said).map(drop);
    match (*command, rest) {
        ("found", []) => {
            given.only(&["--name", "--device", "--listen", "--at", "--key"])?;
            let name = given.one("--name").ok_or("found needs --name")?;
            let device = Device::found(&state, &setup(&given, folder)?, name).map_err(said)?;
            println!("{name}: {}, kept in {}", folder.display(), state.display());
            println!("its keys: {}", kept(device.key()));
        }
        ("join", [] | [_]) => {
            given.only(&["--device", "--listen", "--at", "--person", "--key"])?;
            let invitation = match rest {
                [invitation] => (*invitation).to_owned(),
                _ => read_invitation()?,
            };
            let device = Device::invited(&state, &setup(&given, folder)?, &invitation, given.one("--person"));
            let key = device.map_err(said)?.key();
            println!("{} waits to be let in: that happens with `kernoid-tui sync run`", folder.display());
            println!("its keys: {}", kept(key));
        }
        ("run", []) => {
            given.only(&["--every", "--emptied", "--quiet", "--key"])?;
            let every: f64 = given.one("--every").unwrap_or("3").parse().map_err(|_| "--every takes seconds")?;
            if !(0.1..=86400.0).contains(&every) {
                return Err("--every takes seconds, from 0.1 to a day".into());
            }
            let quiet = given.has("--quiet");
            let mut device = Device::open(&state, &keys).map_err(said)?;
            let mut last = String::new();
            let every = Duration::from_secs_f64(every);
            device
                .run(every, given.has("--emptied"), &AtomicBool::new(false), |it| tell(it, quiet, &mut last))
                .map_err(said)?;
        }
        ("invite", []) => {
            given.only(&["--access", "--other-person", "--at"])?;
            let access = match given.one("--access").unwrap_or("write") {
                "read" => Access::Read,
                "write" => Access::Write,
                "full" => Access::Full,
                other => return Err(format!("--access is read, write or full, not {other}")),
            };
            let question =
                Question::Invite { access, other_person: given.has("--other-person"), addresses: given.all("--at") };
            if let Answer::Invitation { invitation } = ask(&state, &question).map_err(said)? {
                println!("{invitation}");
                eprintln!("For one device, once, within a day. Whoever has it can come in: send it safely.");
            }
        }
        ("status", []) => {
            given.only(&[])?;
            if let Answer::Status(status) = ask(&state, &Question::Status).map_err(said)? {
                show(&status);
            }
        }
        ("trash", []) => {
            given.only(&[])?;
            if let Answer::Trash { entries } = ask(&state, &Question::Trash).map_err(said)? {
                for entry in entries {
                    let gone = if entry.here { "" } else { "  (content cleared from this device)" };
                    let slash = if entry.directory { "/" } else { "" };
                    println!("{}  {}{slash}{gone}", short(&entry.id), plain(&entry.name));
                }
            }
        }
        ("restore", [entry]) => {
            given.only(&[])?;
            let question = Question::Restore { entry: (*entry).to_owned() };
            if let Answer::Restored { without } = ask(&state, &question).map_err(said)? {
                for name in without {
                    eprintln!("not {}: its content was cleared from this device", plain(&name));
                }
            }
        }
        ("usage", []) => {
            given.only(&[])?;
            if let Answer::Usage(usage) = ask(&state, &Question::Usage).map_err(said)? {
                show_usage(&usage);
            }
        }
        ("clean", []) => {
            given.only(&[])?;
            if let Answer::Cleaned(removed) = ask(&state, &Question::Clean).map_err(said)? {
                println!("removed from this device: {}", size(removed.bytes));
            }
        }
        ("keep", [days]) => {
            given.only(&[])?;
            let days = match *days {
                "forever" => None,
                days => Some(days.parse().map_err(|_| "keep takes a number of days, or forever")?),
            };
            done(Question::Keep { days })?;
        }
        ("remove", [device]) => {
            given.only(&[])?;
            done(Question::Remove { device: (*device).to_owned() })?;
            println!("removed; what it has already it keeps, what is written from now on it cannot read");
        }
        ("peer", ["add", address]) => {
            given.only(&[])?;
            done(Question::AddPeer { address: (*address).to_owned() })?;
        }
        ("peer", ["remove", address]) => {
            given.only(&[])?;
            done(Question::RemovePeer { address: (*address).to_owned() })?;
            println!("not reached any more once `run` starts again");
        }
        _ => return Err(format!("sync {command}: not a command, or not like this (see kernoid-tui sync --help)")),
    }
    Ok(())
}

fn read_invitation() -> Result<String, String> {
    if std::io::stdin().is_terminal() {
        print!("Invitation: ");
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
        return Ok(line);
    }
    let mut text = String::new();
    std::io::stdin().take(1 << 20).read_to_string(&mut text).map_err(|e| e.to_string())?;
    Ok(text)
}

/// Names and reasons come from other devices: nothing in them may steer the terminal or turn the line around.
fn plain(text: &str) -> String {
    let steers = |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    text.chars().map(|c| if steers(c) { '\u{fffd}' } else { c }).collect()
}

fn short(id: &str) -> &str {
    let id = id.strip_prefix("sha256:").unwrap_or(id);
    id.get(..12).unwrap_or(id)
}

fn tell(happening: Happening, quiet: bool, last: &mut String) {
    let (line, wrong) = match happening {
        Happening::Listening(address) => (format!("listening at {address}"), false),
        Happening::Waiting(why) => (format!("not let in yet: {}", plain(&why)), true),
        Happening::In => ("let in".into(), false),
        Happening::Problem(why) => (plain(&why), true),
        Happening::Cleaned(removed) => {
            (format!("old versions and trash removed from this device: {}", size(removed.bytes)), false)
        }
        Happening::Round(report) => {
            let (line, wrong) = summed(&report);
            if line.is_empty() {
                // Everything is as it should be: the next trouble is a new one.
                if report.failed.is_empty() {
                    last.clear();
                }
                return;
            }
            (line, wrong)
        }
    };
    if (quiet && !wrong) || line == *last {
        return;
    }
    // A service's output may be closed; the folder is kept in step all the same.
    let _ = if wrong { writeln!(std::io::stderr(), "{line}") } else { writeln!(std::io::stdout(), "{line}") };
    *last = line;
}

/// What a round did, in a line; whether something is wrong.
fn summed(report: &Report) -> (String, bool) {
    let mut parts = Vec::new();
    for (count, what) in [
        (report.uploaded, "sent"),
        (report.downloaded, "received"),
        (report.moved, "moved"),
        (report.deleted_here, "deleted here"),
        (report.deleted_there, "deleted on the others"),
        (report.directories, "directories"),
        (report.waiting.len(), "still to come"),
    ] {
        if count > 0 {
            parts.push(format!("{count} {what}"));
        }
    }
    for path in &report.conflicts {
        parts.push(format!("changed on two devices, both kept: {}", plain(path)));
    }
    for (path, why) in &report.failed {
        parts.push(format!("{}: {}", plain(path), plain(why)));
    }
    (parts.join(", "), !report.failed.is_empty())
}

fn size(bytes: u64) -> String {
    let units = ["KiB", "MiB", "GiB", "TiB"];
    let mut amount = bytes as f64 / 1024.0;
    let mut unit = 0;
    while amount >= 1024.0 && unit + 1 < units.len() {
        amount /= 1024.0;
        unit += 1;
    }
    format!("{amount:.1} {}", units[unit])
}

fn show_usage(usage: &Usage) {
    for (what, bytes) in [
        ("files as they are", usage.files.bytes),
        ("old versions", usage.old.bytes),
        ("in the trash", usage.trashed.bytes),
        ("belongs to no file (yet)", usage.loose.bytes),
        ("arriving", usage.arriving.bytes),
        ("keys and what was written", usage.database),
    ] {
        println!("{:>12}  {what}", size(bytes));
    }
    match usage.days {
        Some(days) => println!("old versions and trash are kept for {days} days in which another device is reached"),
        None => println!("old versions and trash are kept for ever"),
    }
}

fn show(status: &Status) {
    println!("{}  {}", plain(status.name.as_deref().unwrap_or("?")), status.folder.display());
    if status.waiting {
        println!("waits to be let in");
    } else if !status.member {
        println!("this device was removed; the folder stays as it is");
    }
    if let Some(key) = status.key {
        println!("its keys: {}", kept(key));
    }
    if let Some(listen) = &status.listen {
        println!("listens at {listen}");
    }
    for device in &status.devices {
        let mut notes = vec![match device.access {
            Access::Read => "reads".to_owned(),
            Access::Write => "writes".to_owned(),
            Access::Full => "writes, manages devices".to_owned(),
        }];
        if device.this {
            notes.push("this device".into());
        }
        if device.keeper {
            notes.push("lets others in".into());
        }
        if device.suspended {
            notes.push(
                "removed at the same time as others changed the devices: ask it back in, or remove it again".into(),
            );
        }
        if let Some(address) = device.connected {
            notes.push(format!("connected: {address}"));
        }
        println!("{}  {}  {}", short(&device.id), plain(device.name.as_deref().unwrap_or("?")), notes.join(", "));
    }
    for peer in &status.peers {
        match status.problems.iter().find(|(address, _)| address == peer) {
            Some((_, why)) => println!("{}: {}", plain(peer), plain(why)),
            None => println!("{}", plain(peer)),
        }
    }
    if status.aside > 0 {
        println!("{} records set aside: whoever wrote them had no right to, as far as this device knows", status.aside);
    }
    if status.missing > 0 {
        println!("{} records are missing that others refer to", status.missing);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(words: &str) -> Result<Given, String> {
        Given::read(words.split(' ').map(str::to_owned))
    }

    #[test]
    fn arguments_are_read_and_mistakes_refused() {
        let read = given("found /tmp/x --name=Team --at a:1 --at b:2").unwrap();
        assert_eq!(read.words, ["found", "/tmp/x"]);
        assert_eq!((read.one("--name"), read.all("--at").len()), (Some("Team"), 2));
        assert!(read.only(&["--name"]).is_err() && read.only(&["--name", "--at"]).is_ok());
        assert!(given("run x --evry 3").is_err() && given("run x --every").is_err());
        assert!(run(["frobnicate".to_owned(), "x".to_owned()]).is_err());
        assert!(run(["found".to_owned(), "x".to_owned()]).unwrap_err().contains("--name"));
        assert_eq!(plain("a\u{1b}[2J\u{202e}b"), "a\u{fffd}[2J\u{fffd}b");
        assert_eq!(said(Error::State("no\u{7}".into())), "no\u{fffd}");
    }

    #[test]
    fn sizes_are_said_in_the_unit_that_fits() {
        let said = [0, 1536, 5 << 20, 3 << 40, u64::MAX].map(size);
        assert_eq!(said, ["0.0 KiB", "1.5 KiB", "5.0 MiB", "3.0 TiB", "16777216.0 TiB"]);
        assert!(run(["keep".to_owned(), "x".to_owned(), "-1".to_owned()]).unwrap_err().contains("days"));
    }

    #[test]
    fn a_folder_has_its_own_place() {
        let (one, two) = (place(Path::new("/srv/a b")).unwrap(), place(Path::new("/srv/c")).unwrap());
        assert_ne!(one, two);
        assert!(one.to_string_lossy().contains("kernoid/sync/srv.a.b-"), "{}", one.display());
        assert_ne!(one, place(Path::new("/srv/a.b")).unwrap());
    }
}
