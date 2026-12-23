// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid-tui sync`: a folder kept in step among devices without a server (KPR 0012, 16 to 22; `docs/peer-sync.md`) –
//! in the foreground, as a service manager wants it. It has nothing to do with an account: no login, no kernoid.

use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use kernoid_base::cli::Stop;
use kernoid_client::sync::device::{Access, Answer, Device, Happening, Limited, Question, Setup, Status, ask};
use kernoid_client::sync::keys::{Keep, Keys};
use kernoid_client::sync::room::{Others, Usage};
use kernoid_client::sync::{Error, Report};
use kernoid_tui::system::read_hidden;

kernoid_base::commands! {
    /// Keep a folder in step among your devices, directly, without a server.
    pub struct Sync {
        /// Where this device keeps its keys and contents (default: below $XDG_STATE_HOME/kernoid/sync or
        /// ~/.local/state/kernoid/sync, one per folder).
        #[arg(long, global)]
        state: Option<PathBuf>,
        /// A file with the passphrase of this device's keys (see --key), for a service; without it, it is asked for.
        #[arg(long, env = "KERNOID_SYNC_PASSPHRASE_FILE", global)]
        passphrase_file: Option<PathBuf>,
        #[arg(command)]
        command: Command,
    }
}

kernoid_base::commands! {
    pub enum Command {
        /// Begin with the folder on this device.
        Found {
            folder: PathBuf,
            /// What the shared folder is called.
            #[arg(long)]
            name: String,
            #[arg(flatten)]
            here: Here,
        },
        /// Print an invitation for one more device.
        ///
        /// It is asked for here, so `run` has to be at work on this device when the other one joins.
        Invite {
            folder: PathBuf,
            /// What the device may do; full: also removing and inviting devices.
            #[arg(long, default = "write", values = &["read", "write", "full"])]
            access: String,
            /// The device is another person's, not one more of yours.
            #[arg(long)]
            other_person: bool,
            /// Where the new device reaches this one (host:port); repeatable.
            #[arg(long)]
            at: Vec<String>,
        },
        /// Bring this device in.
        Join {
            folder: PathBuf,
            /// The invitation; without it, it is read from the input.
            #[arg(secret)]
            invitation: Option<String>,
            #[arg(flatten)]
            here: Here,
            /// Who you are, with an invitation for another person.
            #[arg(long)]
            person: Option<String>,
        },
        /// Keep the folder in step until it is stopped.
        Run {
            folder: PathBuf,
            /// How often the folder is looked at for changes, in seconds.
            #[arg(long, default = "3")]
            every: f64,
            /// The folder was emptied on purpose: delete everything on the others too.
            #[arg(long)]
            emptied: bool,
            /// Say only what goes wrong.
            #[arg(long)]
            quiet: bool,
            /// Move the key that this device's keys are sealed with there: the system's key store, a file only you can
            /// read, or a passphrase.
            #[arg(long, values = &["system", "file", "passphrase"])]
            key: Option<String>,
        },
        /// The devices, and who is connected.
        Status { folder: PathBuf },
        /// Reach another device at an address from now on, or no longer.
        Peer {
            folder: PathBuf,
            /// add or remove
            #[arg(values = &["add", "remove"])]
            change: String,
            /// The address, host:port.
            address: String,
        },
        /// Remove a device.
        Remove {
            folder: PathBuf,
            /// Its name or the beginning of its id.
            device: String,
        },
        /// What was deleted.
        Trash { folder: PathBuf },
        /// Bring something back that was deleted.
        Restore {
            folder: PathBuf,
            /// Its name or the beginning of its id.
            entry: String,
        },
        /// The room this device takes beside the folder, to hand contents on.
        Usage { folder: PathBuf },
        /// Remove old versions and what is in the trash from this device now.
        ///
        /// Only while another device is connected; the files, and what the other devices have, stay as they are.
        Clean { folder: PathBuf },
        /// How long this device keeps old versions and the trash otherwise (at first 30 days).
        Keep {
            folder: PathBuf,
            /// A number of days, or forever.
            days: Days,
        },
        /// The most this device takes of what the others put into the folder (at first 100G).
        ///
        /// What is beyond it stays with them, and comes once there is room. Nothing that is here is removed.
        Limit {
            folder: PathBuf,
            /// A size (500M, 50G, 2T), or none.
            most: Most,
            /// Of names, versions and who may what, not of contents (at first 1G).
            #[arg(long)]
            records: bool,
        },
    }
}

kernoid_base::commands! {
    /// This device, as the others find it.
    pub struct Here {
        /// What the others see this device as (default: the machine's name).
        #[arg(long)]
        device: Option<String>,
        /// Listen there (ip:port) for the others: the address of this machine in the network they are in. Without it
        /// this device only reaches others itself.
        #[arg(long)]
        listen: Option<String>,
        /// Where the others reach this device (host:port), if that is not the address it listens at; repeatable.
        #[arg(long)]
        at: Vec<String>,
        /// Where the key is kept that this device's keys are sealed with: the system's key store, a file only you can
        /// read, or a passphrase (default: system, or file where there is no key store).
        #[arg(long, values = &["system", "file", "passphrase"])]
        key: Option<String>,
    }
}

/// How many days old versions are kept; none for ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Days(Option<u32>);

impl FromStr for Days {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "forever" => Ok(Days(None)),
            days => days.parse().map(|days| Days(Some(days))).map_err(|_| "a number of days, or forever".into()),
        }
    }
}

/// How many bytes are taken at most; none for no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Most(Option<u64>);

impl FromStr for Most {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text == "none" {
            return Ok(Most(None));
        }
        let units = [("M", 20), ("G", 30), ("T", 40)];
        let size = units.iter().find_map(|(unit, shift)| {
            let number: u64 = text.strip_suffix(unit)?.parse().ok()?;
            number.checked_mul(1 << shift)
        });
        size.map(|size| Most(Some(size))).ok_or_else(|| "a size like 500M, 50G or 2T, or none".into())
    }
}

impl Command {
    fn folder(&self) -> &Path {
        match self {
            Self::Found { folder, .. }
            | Self::Invite { folder, .. }
            | Self::Join { folder, .. }
            | Self::Run { folder, .. }
            | Self::Status { folder }
            | Self::Peer { folder, .. }
            | Self::Remove { folder, .. }
            | Self::Trash { folder }
            | Self::Restore { folder, .. }
            | Self::Usage { folder }
            | Self::Clean { folder }
            | Self::Keep { folder, .. }
            | Self::Limit { folder, .. } => folder,
        }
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

fn setup(here: Here, folder: &Path, keys: Keys) -> Result<Setup, String> {
    let listen = here.listen.map(|at| {
        at.parse::<SocketAddr>().map_err(|_| {
            format!("{at} is not an address to listen at: an IP address of this machine and a port, 192.0.2.1:7420")
        })
    });
    Ok(Setup {
        folder: folder.to_owned(),
        device: here.device.unwrap_or_else(machine),
        listen: listen.transpose()?,
        reached: here.at,
        keys,
    })
}

/// How this device's key is reached, and where it is to be.
fn keys(command: &Command, passphrase: Option<PathBuf>) -> Result<Keys, String> {
    let keys = Keys::default().passphrase(move |new| {
        if let Some(file) = &passphrase {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
            return Ok(text.trim_end_matches(['\r', '\n']).to_owned());
        }
        let passphrase = read_hidden(if new { "New passphrase: " } else { "Passphrase: " })?;
        if new && read_hidden("Once more: ")? != passphrase {
            return Err("these are two different passphrases".into());
        }
        Ok(passphrase)
    });
    let (Command::Found { here: Here { key, .. }, .. }
    | Command::Join { here: Here { key, .. }, .. }
    | Command::Run { key, .. }) = command
    else {
        return Ok(keys);
    };
    Ok(match key {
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

/// Reads what came after `kernoid-tui sync`.
pub fn read(arguments: impl IntoIterator<Item = OsString>) -> Result<Sync, Stop> {
    kernoid_base::cli::read("kernoid-tui sync", env!("CARGO_PKG_VERSION"), arguments, |name| std::env::var_os(name))
}

/// Runs `kernoid-tui sync`.
pub fn run(sync: Sync) -> Result<(), String> {
    let folder = sync.command.folder().to_owned();
    let state = sync.state.map_or_else(|| place(&folder), Ok)?;
    let keys = keys(&sync.command, sync.passphrase_file)?;
    let ask = |state: &Path, question: &Question| ask(state, question, &keys);
    let done = |question: Question| ask(&state, &question).map_err(said).map(drop);
    match sync.command {
        Command::Found { name, here, .. } => {
            let device = Device::found(&state, &setup(here, &folder, keys)?, &name).map_err(said)?;
            println!("{name}: {}, kept in {}", folder.display(), state.display());
            println!("its keys: {}", kept(device.key()));
        }
        Command::Join { invitation, here, person, .. } => {
            let invitation = invitation.map_or_else(read_invitation, Ok)?;
            let device = Device::invited(&state, &setup(here, &folder, keys)?, &invitation, person.as_deref());
            let key = device.map_err(said)?.key();
            println!("{} waits to be let in: that happens with `kernoid-tui sync run`", folder.display());
            println!("its keys: {}", kept(key));
        }
        Command::Run { every, emptied, quiet, .. } => {
            if !(0.1..=86400.0).contains(&every) {
                return Err("--every takes seconds, from 0.1 to a day".into());
            }
            let mut device = Device::open(&state, &keys).map_err(said)?;
            let mut last = String::new();
            let every = Duration::from_secs_f64(every);
            device.run(every, emptied, &AtomicBool::new(false), |it| tell(it, quiet, &mut last)).map_err(said)?;
        }
        Command::Invite { access, other_person, at, .. } => {
            let access = match access.as_str() {
                "read" => Access::Read,
                "full" => Access::Full,
                _ => Access::Write,
            };
            let question = Question::Invite { access, other_person, addresses: at };
            if let Answer::Invitation { invitation } = ask(&state, &question).map_err(said)? {
                println!("{invitation}");
                eprintln!("For one device, once, within a day. Whoever has it can come in: send it safely.");
            }
        }
        Command::Status { .. } => {
            if let Answer::Status(status) = ask(&state, &Question::Status).map_err(said)? {
                show(&status);
            }
        }
        Command::Trash { .. } => {
            if let Answer::Trash { entries } = ask(&state, &Question::Trash).map_err(said)? {
                for entry in entries {
                    let gone = if entry.here { "" } else { "  (content cleared from this device)" };
                    let slash = if entry.directory { "/" } else { "" };
                    println!("{}  {}{slash}{gone}", short(&entry.id), plain(&entry.name));
                }
            }
        }
        Command::Restore { entry, .. } => {
            if let Answer::Restored { without } = ask(&state, &Question::Restore { entry }).map_err(said)? {
                for name in without {
                    eprintln!("not {}: its content was cleared from this device", plain(&name));
                }
            }
        }
        Command::Usage { .. } => {
            if let Answer::Usage(usage) = ask(&state, &Question::Usage).map_err(said)? {
                show_usage(&usage);
            }
        }
        Command::Clean { .. } => {
            if let Answer::Cleaned(removed) = ask(&state, &Question::Clean).map_err(said)? {
                println!("removed from this device: {}", size(removed.bytes));
            }
        }
        Command::Keep { days, .. } => done(Question::Keep { days: days.0 })?,
        Command::Limit { most, records, .. } => {
            let what = if records { Limited::Records } else { Limited::Contents };
            done(Question::Limit { what, most: most.0 })?;
        }
        Command::Remove { device, .. } => {
            done(Question::Remove { device })?;
            println!("removed; what it has already it keeps, what is written from now on it cannot read");
        }
        Command::Peer { change, address, .. } if change == "add" => done(Question::AddPeer { address })?,
        Command::Peer { address, .. } => {
            done(Question::RemovePeer { address })?;
            println!("not reached any more once `run` starts again");
        }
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

/// Names and reasons come from other devices, or from a server: nothing in them may steer the terminal or turn the line around.
pub(crate) fn plain(text: &str) -> String {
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
        Happening::Full(others) => (left(&others).join("; "), true),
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

/// What was left with the others for want of room.
fn left(others: &Others) -> Vec<String> {
    let mut lines = Vec::new();
    for (left, what, taken, most, flag) in [
        (others.contents_left, "contents", others.contents, others.most_contents, ""),
        (others.records_left, "names and versions", others.records, others.most_records, " --records"),
    ] {
        if let (true, Some(most)) = (left, most) {
            let (taken, most) = (size(taken), size(most));
            lines.push(format!(
                "full: {what} the others wrote are left with them, since {taken} of {most} are taken – see usage, clean \
                 and limit{flag}"
            ));
        }
    }
    lines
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
    let others = &usage.others;
    for (what, taken, most) in [
        ("contents", others.contents, others.most_contents),
        ("names and versions", others.records, others.most_records),
    ] {
        let most = most.map_or_else(|| "without a limit".to_owned(), |most| format!("of at most {}", size(most)));
        println!("{what} from the others: {} {most}", size(taken));
    }
    left(others).iter().for_each(|line| println!("{line}"));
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
    left(&status.others).iter().for_each(|line| println!("{line}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_read_and_mistakes_refused() {
        let differences = kernoid_base::cli::differences::<Sync>(
            "kernoid-tui sync",
            include_str!("testdata/sync-outline.txt"),
            include_str!("testdata/sync-cases.txt"),
        );
        assert!(differences.is_empty(), "{}", differences.join("\n"));
        assert_eq!(plain("a\u{1b}[2J\u{202e}b"), "a\u{fffd}[2J\u{fffd}b");
        assert_eq!(said(Error::State("no\u{7}".into())), "no\u{fffd}");
    }

    #[test]
    fn sizes_are_said_in_the_unit_that_fits() {
        let said = [0, 1536, 5 << 20, 3 << 40, u64::MAX].map(size);
        assert_eq!(said, ["0.0 KiB", "1.5 KiB", "5.0 MiB", "3.0 TiB", "16777216.0 TiB"]);
    }

    #[test]
    fn what_was_left_is_told() {
        let mut others = Others { contents: 3 << 30, most_contents: Some(4 << 30), ..Others::default() };
        assert!(left(&others).is_empty());
        (others.contents_left, others.records_left, others.most_records) = (true, true, Some(1 << 30));
        let lines = left(&others);
        assert!(lines[0].contains("3.0 GiB of 4.0 GiB") && lines[1].ends_with("--records"), "{lines:?}");
    }

    /// `cargo test -- --ignored print_the_outline --nocapture`, for `testdata/sync-outline.txt`.
    #[test]
    #[ignore = "prints"]
    fn print_the_outline() {
        print!("{}", kernoid_base::cli::program::<Sync>("kernoid-tui sync").outline());
    }

    #[test]
    fn a_folder_has_its_own_place() {
        let (one, two) = (place(Path::new("/srv/a b")).unwrap(), place(Path::new("/srv/c")).unwrap());
        assert_ne!(one, two);
        assert!(one.to_string_lossy().contains("kernoid/sync/srv.a.b-"), "{}", one.display());
        assert_ne!(one, place(Path::new("/srv/a.b")).unwrap());
    }
}
