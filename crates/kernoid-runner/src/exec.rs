// SPDX-License-Identifier: AGPL-3.0-or-later
//! Running one job: its working directory, the command or container, heartbeats, logs, results and its end.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::Config;
use crate::client::{Beat, Client, Finish, LogLine, RunnerJob};

/// The longest a job may run, whatever it asks.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 3600);
/// The largest result file sent.
pub const MAX_RESULT: u64 = 256 * 1024 * 1024;

/// What a job's payload says to run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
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

impl Spec {
    pub fn timeout(&self) -> Duration {
        self.timeout_seconds.map(Duration::from_secs).unwrap_or(Duration::from_secs(3600)).min(MAX_TIMEOUT)
    }

    /// What is wrong with it for `kind`, if anything.
    pub fn check(&self, kind: &str) -> Result<(), String> {
        for name in &self.results {
            result_name(name)?;
        }
        for key in self.env.keys() {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(format!("an environment variable may not be called {key:?}"));
            }
        }
        match kind {
            "process" if self.command.is_empty() => Err("a process needs a command".into()),
            "process" if self.image.is_some() => Err("a process has no image".into()),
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

/// The command for `kind`, run in `dir`.
pub fn command(config: &Config, kind: &str, spec: &Spec, dir: &Path) -> Result<Command, String> {
    let mut command = match kind {
        "process" => {
            let mut command = Command::new(&spec.command[0]);
            command.args(&spec.command[1..]).current_dir(dir).env_clear();
            if let Some(path) = std::env::var_os("PATH") {
                command.env("PATH", path);
            }
            command.env("HOME", dir).envs(&spec.env);
            command
        }
        "container" => {
            let tool = config.container_tool.as_deref().ok_or("no container tool")?;
            let image = spec.image.as_deref().ok_or("no image")?;
            let mut command = Command::new(tool);
            command.args(["run", "--rm", "--init", "--workdir", "/work", "--volume"]);
            command.arg(format!("{}:/work", dir.display()));
            if !spec.network {
                command.args(["--network", "none"]);
            }
            if let Some(memory) = &spec.memory {
                command.arg(format!("--memory={memory}"));
            }
            if let Some(cpus) = &spec.cpus {
                command.arg(format!("--cpus={cpus}"));
            }
            for (key, value) in &spec.env {
                command.arg("--env").arg(format!("{key}={value}"));
            }
            // The image is one argument: `--` is not needed, it was checked not to start with `-`.
            command.arg(image).args(&spec.command);
            command.env_clear();
            for key in ["PATH", "HOME", "XDG_RUNTIME_DIR", "DOCKER_HOST", "CONTAINER_HOST"] {
                if let Some(value) = std::env::var_os(key) {
                    command.env(key, value);
                }
            }
            command
        }
        other => return Err(format!("this runner does not run {other:?}")),
    };
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    Ok(command)
}

/// Runs `job` to its end and tells the program.
pub async fn run_job(client: &Client, config: &Config, job: RunnerJob, shutdown: &CancellationToken) {
    let id = job.id;
    let dir = config.work_dir.join(id.to_string());
    let finish = match run_in(client, config, &job, &dir, shutdown).await {
        Ok(finish) => finish,
        Err(error) => Finish::Failed(error),
    };
    if let Err(error) = tokio::fs::remove_dir_all(&dir).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%error, %id, "removing the working directory");
    }
    tracing::info!(%id, ?finish, "job ended");
    if let Err(error) = client.finish(id, &finish).await {
        // The lease ends, and the job is handed out again.
        tracing::warn!(%error, %id, "ending a job");
    }
}

async fn run_in(
    client: &Client,
    config: &Config,
    job: &RunnerJob,
    dir: &Path,
    shutdown: &CancellationToken,
) -> Result<Finish, String> {
    let spec: Spec = serde_json::from_value(job.payload.clone()).map_err(|error| format!("the payload: {error}"))?;
    spec.check(&job.kind)?;
    tokio::fs::create_dir_all(dir).await.map_err(|error| format!("the working directory: {error}"))?;
    let mut child = command(config, &job.kind, &spec, dir)?.spawn().map_err(|error| format!("starting: {error}"))?;

    let (lines, receive) = mpsc::channel(256);
    let mut readers = tokio::task::JoinSet::new();
    if let Some(stdout) = child.stdout.take() {
        readers.spawn(read_lines(stdout, "stdout", lines.clone()));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.spawn(read_lines(stderr, "stderr", lines.clone()));
    }
    let sender = tokio::spawn(send_logs(client.clone(), job.id, receive, config.max_log));

    let stop = CancellationToken::new();
    let beats = tokio::spawn(heartbeats(client.clone(), job.id, Duration::from_secs(job.lease_seconds), stop.clone()));
    let ended = tokio::select! {
        status = child.wait() => Ok(status),
        _ = tokio::time::sleep(spec.timeout()) => Err(format!("timed out after {} s", spec.timeout().as_secs())),
        _ = stop.cancelled() => Err("cancelled".to_owned()),
        _ = shutdown.cancelled() => Err("the runner stopped".to_owned()),
    };
    if ended.is_err() {
        let _ = child.kill().await;
    }
    while readers.join_next().await.is_some() {}
    let _ = lines.send(LogLine { seq: 0, stream: "event", text: describe(&ended) }).await;
    drop(lines);
    let _ = sender.await;
    stop.cancel();
    let lost = matches!(beats.await, Ok(Beat::Lost));
    if lost {
        return Err("the lease was lost".into());
    }
    let status = match ended {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => return Err(format!("waiting: {error}")),
        // A stopping runner gives the job back for another attempt.
        Err(reason) if shutdown.is_cancelled() => return Ok(Finish::Retry(reason)),
        Err(reason) => return Err(reason),
    };
    if !status.success() {
        return Ok(Finish::Failed(match status.code() {
            Some(code) => format!("exit status {code}"),
            None => "ended by a signal".to_owned(),
        }));
    }
    for path in &spec.results {
        let name = result_name(path)?;
        let file = dir.join(path);
        let size = tokio::fs::metadata(&file).await.map_err(|_| format!("no result {path}"))?.len();
        if size > MAX_RESULT {
            return Err(format!("the result {path} is larger than {MAX_RESULT} bytes"));
        }
        let bytes = tokio::fs::read(&file).await.map_err(|error| format!("reading {path}: {error}"))?;
        client.result(job.id, &name, bytes.into()).await.map_err(|error| format!("sending {path}: {error}"))?;
    }
    Ok(Finish::Done)
}

fn describe(ended: &Result<std::io::Result<std::process::ExitStatus>, String>) -> String {
    match ended {
        Ok(Ok(status)) => format!("ended: {status}"),
        Ok(Err(error)) => format!("waiting failed: {error}"),
        Err(reason) => format!("stopped: {reason}"),
    }
}

async fn read_lines(stream: impl AsyncRead + Unpin, name: &'static str, lines: mpsc::Sender<LogLine>) {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let text = String::from_utf8_lossy(&line).trim_end_matches(['\n', '\r']).to_owned();
                if lines.send(LogLine { seq: 0, stream: name, text }).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// Sends lines in batches – every second, or at 200 lines – numbered from 1; more than `max` bytes are dropped.
async fn send_logs(client: Client, job: uuid::Uuid, mut lines: mpsc::Receiver<LogLine>, max: usize) {
    let (mut seq, mut sent, mut said) = (0_u64, 0_usize, false);
    let mut batch = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        let open = tokio::select! {
            line = lines.recv() => match line {
                Some(mut line) => {
                    if sent + line.text.len() > max && line.stream != "event" {
                        if !said {
                            said = true;
                            seq += 1;
                            batch.push(LogLine { seq, stream: "event", text: "output beyond the limit is dropped".into() });
                        }
                    } else {
                        sent += line.text.len();
                        seq += 1;
                        line.seq = seq;
                        batch.push(line);
                    }
                    true
                }
                None => false,
            },
            _ = tick.tick() => true,
        };
        if !batch.is_empty() && (batch.len() >= 200 || !open || lines.is_empty()) {
            // Sent again with the same numbers when it failed: the program writes each once.
            for _ in 0..3 {
                match client.logs(job, &batch).await {
                    Ok(()) => break,
                    Err(error) => {
                        tracing::warn!(%error, %job, "sending logs");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
            batch.clear();
        }
        if !open {
            return;
        }
    }
}

/// Heartbeats every third of the lease until `stop`; cancels `stop` when the job was cancelled or lost.
async fn heartbeats(client: Client, job: uuid::Uuid, lease: Duration, stop: CancellationToken) -> Beat {
    let every = (lease / 3).max(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = stop.cancelled() => return Beat::Keep,
            _ = tokio::time::sleep(every) => {}
        }
        match client.heartbeat(job).await {
            Ok(Beat::Keep) => {}
            Ok(beat) => {
                stop.cancel();
                return beat;
            }
            Err(error) => tracing::warn!(%error, %job, "heartbeat"),
        }
    }
}

/// The working directory of jobs, by default below the system's temporary directory.
pub fn default_work_dir() -> PathBuf {
    std::env::temp_dir().join("kernoid-runner")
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
        assert_eq!(spec(json!({ "timeout_seconds": 999_999 })).timeout(), MAX_TIMEOUT);
    }

    #[test]
    fn results_stay_in_the_working_directory() {
        assert_eq!(result_name("out/report.txt").unwrap(), "out_report.txt");
        for bad in ["../secret", "/etc/passwd", "", ".hidden", "a b", "out/../../x"] {
            assert!(result_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn containers_run_without_network_and_with_the_directory_at_work() {
        let config = Config {
            name: "t".into(),
            capabilities: vec![],
            kinds: vec!["container".into()],
            work_dir: "/w".into(),
            container_tool: Some("podman".into()),
            concurrency: 1,
            max_log: 1024,
        };
        let spec =
            spec(json!({ "image": "alpine", "command": ["sh", "-c", "true"], "env": { "A": "1" }, "memory": "1g" }));
        let command = command(&config, "container", &spec, Path::new("/w/j")).unwrap();
        let args: Vec<_> = command.as_std().get_args().map(|arg| arg.to_string_lossy().into_owned()).collect();
        assert_eq!(command.as_std().get_program(), "podman");
        assert_eq!(
            args,
            [
                "run",
                "--rm",
                "--init",
                "--workdir",
                "/work",
                "--volume",
                "/w/j:/work",
                "--network",
                "none",
                "--memory=1g",
                "--env",
                "A=1",
                "alpine",
                "sh",
                "-c",
                "true"
            ]
        );
    }
}
