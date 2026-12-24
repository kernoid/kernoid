// SPDX-License-Identifier: AGPL-3.0-or-later
//! Running one job: its working directory, the command or container, heartbeats, logs, results and its end.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::Config;
use crate::client::{Beat, Client, Finish, LogLine, RunnerJob};

/// The longest a job may run, whatever it asks.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 3600);
/// The largest result file sent.
pub const MAX_RESULT: u64 = 256 * 1024 * 1024;

/// What a job's payload says to run.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    /// The program and its arguments; in a container, the command after the image (empty: the image's own).
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Seconds; at most a day. Default: an hour.
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    /// Files of the working directory sent as results when the job succeeded, by relative path.
    #[serde(default)]
    pub results: Vec<String>,
    /// `container`: the image, best by digest.
    #[serde(default)]
    pub image: Option<String>,
    /// `container`: with network (default: none).
    #[serde(default)]
    pub network: bool,
    /// `container`: a memory limit as the tool takes it (`512m`).
    #[serde(default)]
    pub memory: Option<String>,
    /// `container`: CPUs (`1.5`).
    #[serde(default)]
    pub cpus: Option<String>,
}

/// Without the command and the values of the environment, which may hold secrets.
impl std::fmt::Debug for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spec").field("image", &self.image).field("env", &self.env.keys()).finish_non_exhaustive()
    }
}

impl Spec {
    pub fn timeout(&self) -> Duration {
        self.timeout_seconds.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600))
    }

    /// What is wrong with it for `kind`, if anything.
    pub fn check(&self, kind: &str) -> Result<(), String> {
        for name in &self.results {
            result_name(name)?;
        }
        for key in self.env.keys() {
            // A container tool reads a name as an option or a pattern otherwise.
            let odd = |c: char| c.is_whitespace() || c.is_control() || c == '*';
            let tool = kind == "container" && (key.starts_with(['-', '#']) || key.contains(odd));
            if key.is_empty() || key.contains(['=', '\0']) || tool {
                return Err(format!("an environment variable may not be called {key:?}"));
            }
        }
        if self.env.values().any(|value| value.contains('\0')) {
            return Err("an environment variable may not hold a NUL".into());
        }
        if self.timeout_seconds.is_some_and(|seconds| Duration::from_secs(seconds) > MAX_TIMEOUT) {
            return Err(format!("a job may take at most {} seconds", MAX_TIMEOUT.as_secs()));
        }
        match kind {
            "process" if self.command.is_empty() => Err("a process needs a command".into()),
            "process" if self.image.is_some() => Err("a process has no image".into()),
            // Not to be taken for limits there are none of.
            "process" if self.network || self.memory.is_some() || self.cpus.is_some() => {
                Err("network, memory and cpus are for containers".into())
            }
            "process" => Ok(()),
            "container" => match &self.image {
                Some(image) if !image.is_empty() && !image.starts_with('-') => Ok(()),
                _ => Err("a container needs an image".into()),
            },
            other => Err(format!("this runner does not run {other:?}")),
        }
    }
}

/// A result's path, relative and below the working directory; its name in the manifest has `/` as `_`.
pub fn result_name(path: &str) -> Result<String, String> {
    let relative = Path::new(path);
    let plain = !path.is_empty() && relative.components().all(|component| matches!(component, Component::Normal(_)));
    let name = path.replace('/', "_");
    let valid = name.len() <= 200
        && !name.starts_with('.')
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if plain && valid { Ok(name) } else { Err(format!("a result may not be called {path:?}")) }
}

/// Where a job runs: a directory of its attempt that only the runner's user reads, and in it the one the job works in. It
/// goes with the value, however the run ends.
#[derive(Debug)]
pub struct Place {
    outer: PathBuf,
}

impl Place {
    /// `<work_dir>/<job>-<attempt>`, made anew.
    pub fn make(work_dir: &Path, job: uuid::Uuid, attempt: u32) -> std::io::Result<Place> {
        let place = Place { outer: work_dir.join(format!("{job}-{attempt}")) };
        place.remove()?;
        private_dir(false).create(&place.outer)?;
        std::fs::create_dir(place.work())?;
        Ok(place)
    }

    /// The job's working directory.
    pub fn work(&self) -> PathBuf {
        self.outer.join("work")
    }

    fn env_file(&self) -> PathBuf {
        self.outer.join("env")
    }

    fn remove(&self) -> std::io::Result<()> {
        let remove = || match std::fs::remove_dir_all(&self.outer) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
        // A job may leave directories nobody writes in, as caches of packages are.
        #[cfg(unix)]
        if remove().is_err() {
            open_up(&self.outer);
        }
        remove()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// Lets the runner's user enter and write in a directory and all below it, as far as they are its own; links are not
/// followed.
#[cfg(unix)]
fn open_up(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut directories = vec![dir.to_owned()];
    while let Some(dir) = directories.pop() {
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let below = entries.flatten().filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()));
        directories.extend(below.map(|entry| entry.path()));
    }
}

/// Makes directories only their owner enters.
fn private_dir(recursive: bool) -> std::fs::DirBuilder {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
}

/// Makes the directory the jobs' directories are in, or checks the one that is there: nobody but the runner's user (and
/// root) may be able to put another in its place, or to rename what is in it.
pub fn prepare_work_dir(dir: &Path) -> Result<(), String> {
    let failed = |error: std::io::Error| format!("the working directory {}: {error}", dir.display());
    private_dir(true).create(dir).map_err(failed)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let user = rustix::process::geteuid().as_raw();
        let (itself, target) = (dir.symlink_metadata().map_err(failed)?, dir.metadata().map_err(failed)?);
        if [&itself, &target].iter().any(|found| found.uid() != user && found.uid() != 0) {
            return Err(format!("the working directory {} belongs to another user", dir.display()));
        }
        let mode = target.permissions().mode();
        // Others write in it, and no sticky bit keeps them from what is not theirs.
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            if target.uid() != user {
                return Err(format!("others may write in the working directory {}", dir.display()));
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode & 0o7755)).map_err(failed)?;
        }
    }
    Ok(())
}

/// How long a runner that starts waits for another one to clean up.
const CLEANING: Duration = Duration::from_secs(60);

/// Says that a runner works in `dir` from now on – by a lock on the directory that all of them share, until the value is
/// dropped or the process is gone –, and removes what runners that were killed left there: their jobs' directories and,
/// with a container tool, their containers. Only when no other runner works in it: its jobs' directories look the same.
pub async fn hold_work_dir(dir: &Path, tool: Option<&str>) -> std::io::Result<std::fs::File> {
    let held = std::fs::File::open(dir)?;
    // One shared with others, like `/tmp`: their locks say nothing about this user's runners.
    if !is_own(&held.metadata()?) {
        return Err(std::io::Error::other("it belongs to another user"));
    }
    match held.try_lock() {
        Ok(()) => {
            clean(dir, tool).await?;
            held.unlock()?;
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            tracing::debug!("another runner works in the same directory; what is left in it stays");
        }
        Err(std::fs::TryLockError::Error(error)) => return Err(error),
    }
    let until = tokio::time::Instant::now() + CLEANING;
    loop {
        match held.try_lock_shared() {
            Ok(()) => return Ok(held),
            Err(std::fs::TryLockError::WouldBlock) if tokio::time::Instant::now() < until => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(unix)]
fn is_own(found: &std::fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::uid(found) == rustix::process::geteuid().as_raw()
}

#[cfg(not(unix))]
fn is_own(_: &std::fs::Metadata) -> bool {
    true
}

/// The job and attempt a directory is of, by its name ([`Place::make`]).
fn left_by(name: &str) -> Option<(uuid::Uuid, u32)> {
    let (job, attempt) = (name.get(..36)?, name.get(36..)?.strip_prefix('-')?);
    let left = (uuid::Uuid::try_parse(job).ok()?, attempt.parse().ok()?);
    (format!("{}-{}", left.0, left.1) == name).then_some(left)
}

async fn clean(dir: &Path, tool: Option<&str>) -> std::io::Result<()> {
    // All there is now: what another runner makes meanwhile is none of it.
    let entries: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    for entry in entries {
        let Some((job, attempt)) = entry.file_name().to_str().and_then(left_by) else { continue };
        // Directories themselves, no links to some.
        if !entry.metadata().is_ok_and(|found| found.is_dir() && is_own(&found)) {
            continue;
        }
        if let Some(tool) = tool {
            // It may still run, and write there.
            remove_container(tool, &container_name(job, attempt)).await;
        }
        let place = Place { outer: entry.path() };
        match tokio::task::spawn_blocking(move || place.remove()).await.map_err(std::io::Error::other)? {
            Ok(()) => tracing::info!(%job, attempt, "removed what a runner that was killed left of a job"),
            Err(error) => tracing::warn!(%error, %job, attempt, "removing what a killed runner left"),
        }
    }
    Ok(())
}

/// The name a job's container has, by which it is removed.
pub fn container_name(job: uuid::Uuid, attempt: u32) -> String {
    format!("kernoid-runner-{job}-{attempt}")
}

/// What of the runner's environment a container tool needs.
const TOOL_ENV: [&str; 5] = ["PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST", "CONTAINER_HOST"];

/// Whether a variable means something to the container tool itself, to what it starts on this machine, or to the system's
/// libraries: a job's variable of that name reaches the container by a file, never the tool's own environment.
fn steers_the_tool(name: &str) -> bool {
    const NAMES: [&str; 17] = [
        "PATH",
        "HOME",
        "USER",
        "SHELL",
        "IFS",
        "ENV",
        "BASH_ENV",
        "TMPDIR",
        "TMP",
        "TEMP",
        "LOCPATH",
        "GCONV_PATH",
        "HOSTALIASES",
        "RES_OPTIONS",
        "LOCALDOMAIN",
        "SSH_AUTH_SOCK",
        "SSH_ASKPASS",
    ];
    const PREFIXES: [&str; 20] = [
        "LD_",
        "DYLD_",
        "GLIBC_",
        "MALLOC_",
        "NSS_",
        "DOCKER_",
        "CONTAINER",
        "PODMAN_",
        "BUILD",
        "STORAGE_",
        "REGISTR",
        "XDG_",
        "GO",
        "OTEL_",
        "SSL_CERT_",
        "DBUS_",
        "NOTIFY_",
        "LISTEN_",
        "NETAVARK_",
        "_CONTAINERS_",
    ];
    let name = name.to_ascii_uppercase();
    NAMES.contains(&name.as_str()) || name.ends_with("_PROXY") || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// The command for `kind`, run in `place`. No value of the job's environment is on its command line, where every user of
/// the machine reads it: `process` has them in its environment, a container tool in its own (`--env NAME`) or, where
/// they would steer the tool, in a file of `place`.
pub fn command(config: &Config, job: &RunnerJob, spec: &Spec, place: &Place) -> Result<Command, String> {
    let work = place.work();
    let mut command = match job.kind.as_str() {
        "process" => {
            let mut command = Command::new(&spec.command[0]);
            command.args(&spec.command[1..]).current_dir(&work).env_clear();
            if let Some(path) = std::env::var_os("PATH") {
                command.env("PATH", path);
            }
            command.env("HOME", &work).envs(&spec.env);
            command
        }
        "container" => {
            let tool = config.container_tool.as_deref().ok_or("no container tool")?;
            let image = spec.image.as_deref().ok_or("no image")?;
            let mut command = tool_command(tool);
            command.args(["run", "--rm", "--init", "--name", &container_name(job.id, job.attempt)]);
            command.args(["--workdir", "/work", "--volume"]).arg(format!("{}:/work", work.display()));
            if !spec.network {
                command.args(["--network", "none"]);
            }
            if let Some(memory) = &spec.memory {
                command.arg(format!("--memory={memory}"));
            }
            if let Some(cpus) = &spec.cpus {
                command.arg(format!("--cpus={cpus}"));
            }
            let mut file = String::new();
            for (key, value) in &spec.env {
                if !steers_the_tool(key) {
                    command.arg("--env").arg(key).env(key, value);
                } else if value.contains(['\n', '\r']) {
                    return Err(format!("the environment variable {key} may not have several lines"));
                } else {
                    file.push_str(&format!("{key}={value}\n"));
                }
            }
            if !file.is_empty() {
                write_private(&place.env_file(), &file).map_err(|error| format!("the environment: {error}"))?;
                command.arg("--env-file").arg(place.env_file());
            }
            // The image is one argument: `--` is not needed, it was checked not to start with `-`.
            command.arg(image).args(&spec.command);
            command
        }
        other => return Err(format!("this runner does not run {other:?}")),
    };
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    // Its own process group: a signal reaches all it starts.
    #[cfg(unix)]
    command.process_group(0);
    Ok(command)
}

/// The container tool with the environment it needs.
fn tool_command(tool: &str) -> Command {
    let mut command = Command::new(tool);
    command.env_clear();
    command.envs(TOOL_ENV.iter().filter_map(|key| Some((key, std::env::var_os(key)?))));
    command
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    std::io::Write::write_all(&mut options.open(path)?, text.as_bytes())
}

/// How long what a job started may take to end after it was told to (`SIGTERM`), before it is killed.
const GRACE: Duration = Duration::from_secs(5);
/// How long the output is still read after everything of a job ended: only what left its process group holds it open.
const DRAIN: Duration = Duration::from_secs(2);
/// How long the last lines of a job may take to be sent; for a runner that stops.
const LAST_LINES: Duration = Duration::from_secs(60);
const LAST_LINES_STOPPING: Duration = Duration::from_secs(10);
/// How long the container tool may take to remove a container.
const REMOVE: Duration = Duration::from_secs(30);

/// A job's process and all it started, as far as it stayed in its process group (`setsid` leaves it). Killed when this is
/// dropped before it ended.
struct Group {
    child: Child,
    #[cfg(unix)]
    id: Option<rustix::process::Pid>,
}

impl Group {
    fn new(child: Child) -> Group {
        Group {
            #[cfg(unix)]
            id: child.id().and_then(|id| rustix::process::Pid::from_raw(id.try_into().ok()?)),
            child,
        }
    }

    /// Tells all of it to end, waits for [`GRACE`], and kills what is left.
    #[cfg(unix)]
    async fn end(&mut self) {
        use rustix::process::{Signal, kill_process_group, test_kill_process_group};
        let Some(id) = self.id else { return };
        if test_kill_process_group(id).is_ok() {
            let _ = kill_process_group(id, Signal::TERM);
            let until = tokio::time::Instant::now() + GRACE;
            while tokio::time::Instant::now() < until {
                // Reaped, or the group would seem to be there.
                let _ = self.child.try_wait();
                if test_kill_process_group(id).is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = kill_process_group(id, Signal::KILL);
        }
        let _ = self.child.wait().await;
        self.id = None;
    }

    #[cfg(not(unix))]
    async fn end(&mut self) {
        let _ = self.child.kill().await;
    }
}

#[cfg(unix)]
impl Drop for Group {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let _ = rustix::process::kill_process_group(id, rustix::process::Signal::KILL);
        }
    }
}

/// Why a job was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    TimedOut(u64),
    Cancelled,
    Lost,
    Shutdown,
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stop::TimedOut(seconds) => write!(f, "timed out after {seconds} s"),
            Stop::Cancelled => f.write_str("cancelled"),
            Stop::Lost => f.write_str("the lease was lost"),
            Stop::Shutdown => f.write_str("the runner stopped"),
        }
    }
}

impl Stop {
    /// How the job ends by it; `None` where it is not this runner's to end any more.
    fn finish(self) -> Option<Finish> {
        match self {
            Stop::Lost => None,
            // A stopping runner gives the job back for another attempt.
            Stop::Shutdown => Some(Finish::Retry(self.to_string())),
            Stop::TimedOut(_) | Stop::Cancelled => Some(Finish::Failed(self.to_string())),
        }
    }
}

/// Waits until the job is cancelled or lost, or the runner stops.
async fn stopped(held: &mut watch::Receiver<Beat>, shutdown: &CancellationToken) -> Stop {
    tokio::select! {
        beat = held.wait_for(|beat| *beat != Beat::Keep) => match beat.map(|beat| *beat) {
            Ok(Beat::Cancel) => Stop::Cancelled,
            // Without heartbeats the job is not kept.
            _ => Stop::Lost,
        },
        _ = shutdown.cancelled() => Stop::Shutdown,
    }
}

/// Runs `job` to its end and tells the program. The job is kept by heartbeats until the program knows how it ended –
/// also while what it started ends, and while its results are sent.
pub async fn run_job(client: &Client, config: &Config, job: RunnerJob, shutdown: &CancellationToken) {
    let id = job.id;
    let (tell, held) = watch::channel(Beat::Keep);
    let mut beats = tokio::task::JoinSet::new();
    beats.spawn(heartbeats(client.clone(), job.clone(), tell));
    let finish = match Place::make(&config.work_dir, id, job.attempt) {
        Ok(place) => {
            let finish = run_in(client, config, &job, &place, held, shutdown).await;
            if let Err(error) = tokio::task::spawn_blocking(move || place.remove()).await.unwrap_or(Ok(())) {
                tracing::warn!(%error, %id, "removing the working directory");
            }
            finish.unwrap_or_else(|error| Some(Finish::Failed(error)))
        }
        Err(error) => Some(Finish::Failed(format!("the working directory: {error}"))),
    };
    tracing::info!(%id, ?finish, "job ended");
    let Some(finish) = finish else { return };
    for pause in [1, 4, 0] {
        match client.finish(&job, &finish).await {
            Ok(()) => return,
            Err(error) => tracing::warn!(%error, %id, "ending a job"),
        }
        tokio::time::sleep(Duration::from_secs(pause)).await;
    }
    // The lease ends, and the job is handed out again.
}

/// What a payload says, or what is wrong with it – without its values, which may be secrets: the message is kept.
fn read_spec(payload: &serde_json::Value) -> Result<Spec, String> {
    Spec::deserialize(payload).map_err(|error| {
        let error = error.to_string();
        let named = ["unknown field", "missing field", "duplicate field"].iter().any(|start| error.starts_with(start));
        format!("the payload: {}", if named { &error } else { "a field is not of its type" })
    })
}

async fn run_in(
    client: &Client,
    config: &Config,
    job: &RunnerJob,
    place: &Place,
    mut held: watch::Receiver<Beat>,
    shutdown: &CancellationToken,
) -> Result<Option<Finish>, String> {
    let spec = read_spec(&job.payload)?;
    spec.check(&job.kind)?;
    let child = command(config, job, &spec, place)?.spawn().map_err(|error| format!("starting: {error}"))?;
    let mut group = Group::new(child);

    let (lines, receive) = mpsc::channel(256);
    let drained = CancellationToken::new();
    let mut readers = tokio::task::JoinSet::new();
    if let Some(stdout) = group.child.stdout.take() {
        readers.spawn(read_lines(stdout, "stdout", lines.clone(), drained.clone()));
    }
    if let Some(stderr) = group.child.stderr.take() {
        readers.spawn(read_lines(stderr, "stderr", lines.clone(), drained.clone()));
    }
    let mut sender = tokio::task::JoinSet::new();
    sender.spawn(send_logs(client.clone(), job.clone(), receive, config.max_log));

    let ended = tokio::select! {
        status = group.child.wait() => Ok(status),
        _ = tokio::time::sleep(spec.timeout()) => Err(Stop::TimedOut(spec.timeout().as_secs())),
        stop = stopped(&mut held, shutdown) => Err(stop),
    };
    // A job ends with its command: what it left running ends, too.
    group.end().await;
    if let (Some(tool), "container") = (&config.container_tool, job.kind.as_str())
        && !matches!(&ended, Ok(Ok(status)) if status.success())
    {
        // The tool's client ended, which says nothing about the container.
        remove_container(tool, &container_name(job.id, job.attempt)).await;
    }

    let _ = tokio::time::timeout(DRAIN, async { while readers.join_next().await.is_some() {} }).await;
    drained.cancel();
    let said = async {
        while readers.join_next().await.is_some() {}
        let _ = lines.send(LogLine { seq: 0, stream: "event", text: describe(&ended) }).await;
        drop(lines);
        while sender.join_next().await.is_some() {}
    };
    let most = if shutdown.is_cancelled() { LAST_LINES_STOPPING } else { LAST_LINES };
    if tokio::time::timeout(most, said).await.is_err() {
        tracing::warn!(id = %job.id, "the last lines of a job were not sent in time");
    }

    let status = match ended {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => return Err(format!("waiting: {error}")),
        Err(stop) => return Ok(stop.finish()),
    };
    if !status.success() {
        return Ok(Some(Finish::Failed(match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "ended by a signal".to_owned(),
        })));
    }
    tokio::select! {
        stop = stopped(&mut held, shutdown) => Ok(stop.finish()),
        sent = send_results(client, job, &spec, place) => sent.map(|()| Some(Finish::Done)),
    }
}

async fn remove_container(tool: &str, name: &str) {
    let mut command = tool_command(tool);
    command.args(["rm", "--force", name]).kill_on_drop(true);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    match tokio::time::timeout(REMOVE, command.status()).await {
        // One that is gone already may be an error, too.
        Ok(Ok(status)) => tracing::debug!(name, %status, "removed a container"),
        Ok(Err(error)) => tracing::warn!(name, %error, "removing a container"),
        Err(_) => tracing::warn!(name, "removing a container took too long"),
    }
}

async fn send_results(client: &Client, job: &RunnerJob, spec: &Spec, place: &Place) -> Result<(), String> {
    for path in &spec.results {
        let name = result_name(path)?;
        let (work, relative) = (place.work(), path.clone());
        let read = tokio::task::spawn_blocking(move || read_result(&work, &relative)).await;
        let bytes = read.map_err(|error| format!("reading {path}: {error}"))??;
        client.result(job, &name, bytes.into()).await.map_err(|error| format!("sending {path}: {error}"))?;
    }
    Ok(())
}

/// A result's bytes: a file in the job's directory. No link leads out of it – the job, in its container, does not see
/// what the runner sees.
fn read_result(work: &Path, path: &str) -> Result<Vec<u8>, String> {
    let mut file = work.to_owned();
    let mut found = None;
    for component in Path::new(path).components() {
        file.push(component);
        let metadata = file.symlink_metadata().map_err(|_| format!("no result {path}"))?;
        if metadata.is_symlink() {
            return Err(format!("the result {path} is a link"));
        }
        found = Some(metadata);
    }
    let size = match found {
        Some(metadata) if metadata.is_file() => metadata.len(),
        _ => return Err(format!("the result {path} is not a file")),
    };
    if size > MAX_RESULT {
        return Err(format!("the result {path} is larger than {MAX_RESULT} bytes"));
    }
    std::fs::read(&file).map_err(|error| format!("reading {path}: {error}"))
}

fn describe(ended: &Result<std::io::Result<std::process::ExitStatus>, Stop>) -> String {
    match ended {
        Ok(Ok(status)) => format!("ended: {status}"),
        Ok(Err(error)) => format!("waiting failed: {error}"),
        Err(stop) => format!("stopped: {stop}"),
    }
}

/// The longest line sent, in bytes – the program keeps no longer ones. Longer output without a line break is cut into
/// lines of it, so that no job makes the runner hold more.
const MAX_LINE: usize = 16 * 1024;
/// The most still read of a stream once the job's processes ended: more than a pipe holds.
const MAX_REST: usize = 1024 * 1024;

/// Cuts a stream into lines.
#[derive(Default)]
struct Lines {
    line: Vec<u8>,
    /// The line began before `line`: its first pieces are out.
    cut: bool,
}

impl Lines {
    /// Takes bytes; what became a line (or a piece of one) goes to `out`.
    fn take(&mut self, mut bytes: &[u8], out: &mut Vec<String>) {
        while !bytes.is_empty() {
            let room = MAX_LINE - self.line.len();
            match bytes.iter().take(room + 1).position(|byte| *byte == b'\n') {
                Some(end) => {
                    self.line.extend_from_slice(&bytes[..end]);
                    bytes = &bytes[end + 1..];
                    while self.line.last() == Some(&b'\r') {
                        self.line.pop();
                    }
                    self.end(out);
                }
                None => {
                    let (now, later) = bytes.split_at(room.min(bytes.len()));
                    self.line.extend_from_slice(now);
                    bytes = later;
                    if self.line.len() == MAX_LINE {
                        // A character is not cut: its first bytes wait for the rest.
                        let whole = match std::str::from_utf8(&self.line) {
                            Err(error) if error.error_len().is_none() => error.valid_up_to(),
                            _ => MAX_LINE,
                        };
                        let rest = self.line.split_off(whole);
                        self.out(out);
                        self.line = rest;
                        self.cut = true;
                    }
                }
            }
        }
    }

    /// The line is complete.
    fn end(&mut self, out: &mut Vec<String>) {
        if !self.line.is_empty() || !self.cut {
            self.out(out);
        }
        self.cut = false;
    }

    fn out(&mut self, out: &mut Vec<String>) {
        let text = String::from_utf8_lossy(&self.line);
        // What is no text grows when it is replaced.
        let mut rest = &*text;
        while rest.len() > MAX_LINE {
            let (now, later) = rest.split_at(rest.floor_char_boundary(MAX_LINE));
            out.push(now.to_owned());
            rest = later;
        }
        out.push(rest.to_owned());
        self.line.clear();
    }
}

/// Reads a stream to its end – or, once `drained`, as long as something is there.
async fn read_lines(
    stream: impl AsyncRead + Unpin,
    name: &'static str,
    lines: mpsc::Sender<LogLine>,
    drained: CancellationToken,
) {
    let mut reader = BufReader::new(stream);
    let (mut cutter, mut out, mut rest) = (Lines::default(), Vec::new(), 0);
    loop {
        let taken = tokio::select! {
            biased;
            bytes = reader.fill_buf() => match bytes {
                Ok(bytes) => {
                    cutter.take(bytes, &mut out);
                    bytes.len()
                }
                Err(_) => 0,
            },
            _ = drained.cancelled() => 0,
        };
        reader.consume(taken);
        if drained.is_cancelled() {
            rest += taken;
        }
        let ended = taken == 0 || rest > MAX_REST;
        if ended && !cutter.line.is_empty() {
            cutter.end(&mut out);
        }
        for text in out.drain(..) {
            if lines.send(LogLine { seq: 0, stream: name, text }).await.is_err() {
                return;
            }
        }
        if ended {
            return;
        }
    }
}

/// A batch of lines is sent at so many lines or bytes, or after a second.
const BATCH: usize = 200;
const BATCH_BYTES: usize = 256 * 1024;

/// Sends lines in batches, numbered from 1; more than `max` bytes are dropped.
async fn send_logs(client: Client, job: RunnerJob, mut lines: mpsc::Receiver<LogLine>, max: usize) {
    let (mut seq, mut sent, mut said) = (0_u64, 0_usize, false);
    let (mut batch, mut bytes) = (Vec::new(), 0);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        let mut due = false;
        let open = tokio::select! {
            line = lines.recv() => match line {
                Some(mut line) => {
                    // An empty line is one, too.
                    let size = line.text.len() + 1;
                    if sent + size > max && line.stream != "event" {
                        if !said {
                            said = true;
                            seq += 1;
                            batch.push(LogLine { seq, stream: "event", text: "output beyond the limit is dropped".into() });
                        }
                    } else {
                        sent += size;
                        bytes += size;
                        seq += 1;
                        line.seq = seq;
                        batch.push(line);
                    }
                    true
                }
                None => false,
            },
            _ = tick.tick() => { due = true; true },
        };
        if !batch.is_empty() && (due || !open || batch.len() >= BATCH || bytes >= BATCH_BYTES) {
            // Sent again with the same numbers when it failed: the program writes each once.
            for _ in 0..3 {
                match client.logs(&job, &batch).await {
                    Ok(true) => break,
                    // Not this runner's job any more: nobody wants its output.
                    Ok(false) => return,
                    Err(error) => {
                        tracing::warn!(%error, job = %job.id, "sending logs");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
            batch.clear();
            bytes = 0;
        }
        if !open {
            return;
        }
    }
}

/// Heartbeats every third of the lease, until the job was cancelled or lost – which it tells – or the task is dropped.
/// A cancelled job is kept on: what it started still has to end.
async fn heartbeats(client: Client, job: RunnerJob, tell: watch::Sender<Beat>) {
    let every = (Duration::from_secs(job.lease_seconds) / 3).max(Duration::from_secs(1));
    loop {
        tokio::time::sleep(every).await;
        // One that hangs must not cost the lease.
        match tokio::time::timeout(every.max(Duration::from_secs(5)), client.heartbeat(&job)).await {
            Ok(Ok(beat)) => {
                tell.send_if_modified(|told| std::mem::replace(told, beat) != beat);
                if beat == Beat::Lost {
                    return;
                }
            }
            Ok(Err(error)) => tracing::warn!(%error, job = %job.id, "heartbeat"),
            Err(_) => tracing::warn!(job = %job.id, "a heartbeat took too long"),
        }
    }
}

/// The working directory of jobs, by default below the system's temporary directory: one per user of the machine.
pub fn default_work_dir() -> PathBuf {
    #[cfg(unix)]
    let name = format!("kernoid-runner-{}", rustix::process::geteuid().as_raw());
    #[cfg(not(unix))]
    let name = "kernoid-runner";
    std::env::temp_dir().join(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(value: serde_json::Value) -> Spec {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn specs_are_checked() {
        assert!(spec(json!({ "command": ["make"] })).check("process").is_ok());
        assert!(spec(json!({})).check("process").is_err());
        assert!(spec(json!({ "command": ["x"], "image": "alpine" })).check("process").is_err());
        assert!(spec(json!({ "image": "alpine@sha256:00" })).check("container").is_ok());
        assert!(spec(json!({ "image": "--privileged" })).check("container").is_err());
        assert!(spec(json!({ "command": ["x"] })).check("sandbox").is_err());
        assert!(spec(json!({ "command": ["x"], "env": { "A=B": "c" } })).check("process").is_err());
        assert!(serde_json::from_value::<Spec>(json!({ "command": ["x"], "privileged": true })).is_err());
        assert!(spec(json!({ "command": ["x"], "timeout_seconds": 86_401 })).check("process").is_err());
        assert_eq!(spec(json!({ "timeout_seconds": 86_400 })).timeout(), MAX_TIMEOUT);
        for limit in [json!({ "network": true }), json!({ "memory": "512m" }), json!({ "cpus": "1" })] {
            let mut job = json!({ "command": ["x"] });
            job.as_object_mut().unwrap().extend(limit.as_object().unwrap().clone());
            assert!(spec(job).check("process").is_err(), "{limit}: not a limit there is none of");
        }
    }

    #[test]
    fn results_stay_in_the_working_directory() {
        assert_eq!(result_name("out/report.txt").unwrap(), "out_report.txt");
        for bad in ["../secret", "/etc/passwd", "", ".hidden", "a b", "out/../../x"] {
            assert!(result_name(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_place_goes_whatever_the_job_left_and_however_it_ends() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new("place");
        let outside = dir.0.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o500)).unwrap();
        let jobs = dir.0.join("jobs");
        std::fs::create_dir(&jobs).unwrap();
        let place = Place::make(&jobs, uuid::Uuid::from_u128(1), 1).unwrap();
        let locked = place.work().join("cache/locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("file"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, locked.join("link")).unwrap();
        for locked in [&locked, locked.parent().unwrap()] {
            std::fs::set_permissions(locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        drop(place);
        assert_eq!(std::fs::read_dir(&jobs).unwrap().count(), 0);
        assert_eq!(outside.metadata().unwrap().permissions().mode() & 0o777, 0o500, "links are not followed");
    }

    #[tokio::test]
    async fn what_a_killed_runner_left_goes_with_the_next_start() {
        let dir = std::env::temp_dir().join(format!("kernoid-runner-left-{}", uuid::Uuid::now_v7()));
        prepare_work_dir(&dir).unwrap();
        let leave = || {
            let place = Place::make(&dir, uuid::Uuid::now_v7(), 2).unwrap();
            std::fs::write(place.work().join("secret"), "x").unwrap();
            let left = place.outer.clone();
            std::mem::forget(place);
            left
        };
        let left = leave();
        let others = ["notes", "0193-1", "01a18341-913a-770e-b317-6d0f9a474607-x"].map(|name| dir.join(name));
        others.iter().for_each(|other| std::fs::create_dir(other).unwrap());
        // A file of such a name is none of the runner's either.
        let file = dir.join(format!("{}-1", uuid::Uuid::now_v7()));
        std::fs::write(&file, "x").unwrap();

        let first = hold_work_dir(&dir, None).await.unwrap();
        assert!(!left.exists() && file.exists() && others.iter().all(|other| other.exists()));
        // While one runs, another removes nothing: it may be its job's.
        let running = leave();
        let second = hold_work_dir(&dir, None).await.unwrap();
        assert!(running.exists());
        drop((first, second));
        drop(hold_work_dir(&dir, None).await.unwrap());
        assert!(!running.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn config(work_dir: &Path) -> Config {
        Config {
            name: "t".into(),
            capabilities: vec![],
            kinds: vec!["container".into()],
            work_dir: work_dir.to_owned(),
            container_tool: Some("podman".into()),
            concurrency: 1,
            max_log: 1024,
        }
    }

    fn job(payload: serde_json::Value) -> RunnerJob {
        let id = uuid::Uuid::from_u128(7);
        RunnerJob { id, kind: "container".into(), payload, attempt: 2, max_attempts: 3, lease_seconds: 60 }
    }

    /// A directory of the test, removed at its end.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("kernoid-runner-{name}-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            Dir(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn containers_run_without_network_and_with_the_directory_at_work() {
        let dir = Dir::new("container");
        let payload = json!({
            "image": "alpine", "command": ["sh", "-c", "true"], "memory": "1g",
            "env": { "A": "secret-1", "PATH": "secret-2", "docker_host": "secret-3", "https_proxy": "secret-4" },
        });
        let job = job(payload.clone());
        let place = Place::make(&dir.0, job.id, job.attempt).unwrap();
        let command = command(&config(&dir.0), &job, &spec(payload), &place).unwrap();
        let args: Vec<_> = command.as_std().get_args().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert_eq!(command.as_std().get_program(), "podman");
        let volume = format!("{}:/work", place.work().display());
        let file = place.outer.join("env").display().to_string();
        assert_eq!(
            args,
            [
                "run",
                "--rm",
                "--init",
                "--name",
                "kernoid-runner-00000000-0000-0000-0000-000000000007-2",
                "--workdir",
                "/work",
                "--volume",
                &volume,
                "--network",
                "none",
                "--memory=1g",
                "--env",
                "A",
                "--env-file",
                &file,
                "alpine",
                "sh",
                "-c",
                "true"
            ]
        );
        let env: BTreeMap<_, _> = command.as_std().get_envs().collect();
        assert_eq!(env["A".as_ref() as &std::ffi::OsStr], Some("secret-1".as_ref()));
        assert!(!env.values().flatten().any(|value| ["secret-2", "secret-3", "secret-4"].iter().any(|s| value == s)));
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "PATH=secret-2\ndocker_host=secret-3\nhttps_proxy=secret-4\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(Path::new(&file)), mode(&place.outer)), (0o600, 0o700));
        }
    }

    #[test]
    fn a_containers_variables_are_names_and_nothing_else() {
        for name in ["-v", "#x", "A*", "A B", "A\nB", ""] {
            assert!(spec(json!({ "image": "alpine", "env": { name: "x" } })).check("container").is_err(), "{name:?}");
        }
        assert!(spec(json!({ "image": "alpine", "env": { "A": "x\u{0}" } })).check("container").is_err());
        let dir = Dir::new("lines");
        let payload = json!({ "image": "alpine", "env": { "PATH": "a\nLD_PRELOAD=b" } });
        let place = Place::make(&dir.0, uuid::Uuid::nil(), 1).unwrap();
        assert!(command(&config(&dir.0), &job(payload.clone()), &spec(payload), &place).is_err());
    }

    #[test]
    fn a_payloads_values_are_in_no_message() {
        let wrong = json!({ "command": ["x"], "env": "secret-token" });
        assert_eq!(read_spec(&wrong).unwrap_err(), "the payload: a field is not of its type");
        assert!(read_spec(&json!({ "privileged": true })).unwrap_err().contains("privileged"));
        let right = spec(json!({ "command": ["secret-a"], "env": { "A": "secret-b" } }));
        assert!(!format!("{right:?}").contains("secret"));
        assert!(!format!("{:?}", job(json!("secret"))).contains("secret"));
    }

    #[cfg(unix)]
    #[test]
    fn the_working_directory_is_the_runners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new("private");
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        let made = dir.0.join("a/b");
        prepare_work_dir(&made).unwrap();
        assert_eq!(mode(&made), 0o700);
        // One that was there, which its group writes in.
        std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o775)).unwrap();
        prepare_work_dir(&made).unwrap();
        assert_eq!(mode(&made), 0o755);
        std::fs::write(dir.0.join("file"), "").unwrap();
        assert!(prepare_work_dir(&dir.0.join("file")).is_err());

        // What an earlier attempt left is gone.
        let place = Place::make(&made, uuid::Uuid::nil(), 1).unwrap();
        std::fs::write(place.work().join("left"), "").unwrap();
        let place = Place::make(&made, uuid::Uuid::nil(), 1).unwrap();
        assert_eq!(std::fs::read_dir(place.work()).unwrap().count(), 0);
        assert_eq!(mode(&place.outer), 0o700);
    }

    fn cut(pieces: &[&[u8]]) -> Vec<String> {
        let (mut lines, mut out) = (Lines::default(), Vec::new());
        for piece in pieces {
            lines.take(piece, &mut out);
        }
        if !lines.line.is_empty() {
            lines.end(&mut out);
        }
        out
    }

    #[test]
    fn output_is_cut_into_bounded_lines() {
        assert_eq!(cut(&[b"a\r\n\nb", b"c\nd"]), ["a", "", "bc", "d"]);
        // Exactly the longest, and one more.
        let full = "x".repeat(MAX_LINE);
        assert_eq!(cut(&[full.as_bytes(), b"\ny\n"]), [&full, "y"]);
        assert_eq!(cut(&[full.as_bytes(), b"z\n"]), [&full, "z"]);
        // No character is torn.
        let wide = format!("x{}", "ä".repeat(MAX_LINE));
        let pieces = cut(&[wide.as_bytes()]);
        assert_eq!(pieces.concat(), wide);
        assert!(pieces.iter().all(|piece| piece.len() <= MAX_LINE));
        // What is no text stays bounded, too.
        assert!(cut(&[&[0xff; 3 * MAX_LINE]]).iter().all(|piece| piece.len() <= MAX_LINE));
    }
}
