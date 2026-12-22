// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid jobs`: the queue and its schedules (KPR 0018).

use kernoid_config::ensure;
use kernoid_config::{
    Config,
    error::{self, Context},
};
use uuid::Uuid;

kernoid_base::commands! {
    pub(crate) enum JobsCommand {
        /// Jobs, newest first.
        List {
            /// Only jobs in this state: ready, running, done, failed, cancelled.
            #[arg(long)]
            state: Option<String>,
            #[arg(long)]
            kind: Option<String>,
            #[arg(long, default = "50")]
            limit: u32,
        },
        /// One job with its payload and last error.
        Show {
            job: Uuid,
        },
        /// A failed or cancelled job ready again, its attempts from the start.
        Retry {
            job: Uuid,
        },
        /// Cancel a job: a waiting one at once, a running one at its worker's next heartbeat.
        Cancel {
            job: Uuid,
        },
        /// The schedules with their last and next runs.
        Schedules,
        /// Pause a schedule: it makes no jobs until resumed.
        Pause {
            name: String,
        },
        Resume {
            name: String,
        },
    }
}

pub(crate) async fn run(config: &Config, command: JobsCommand) -> error::Result<()> {
    use kernoid_platform::jobs::kernoid_jobs::State;
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let queue = kernoid_platform::jobs::Queue::new(db);
    let time = |at: Option<jiff::Timestamp>| at.map_or_else(|| "-".to_owned(), |at| at.to_string());
    match command {
        JobsCommand::List { state, kind, limit } => {
            let state = match state {
                Some(state) => {
                    Some(State::from_text(&state).context("a state is ready, running, done, failed or cancelled")?)
                }
                None => None,
            };
            let filter = kernoid_platform::jobs::JobFilter { state, kind, limit, before: None };
            for job in queue.list(&filter).await? {
                println!(
                    "{}  {:<9}  {}/{}  {}  {}",
                    job.id,
                    job.state.as_str(),
                    job.attempts,
                    job.max_attempts,
                    job.run_at,
                    job.kind
                );
            }
        }
        JobsCommand::Show { job } => {
            let job = queue.job(job).await?.context("no such job")?;
            println!("{job:#?}");
        }
        JobsCommand::Retry { job } => {
            ensure!(queue.retry(job).await?, "the job is neither failed nor cancelled (or one of its key waits)");
        }
        JobsCommand::Cancel { job } => ensure!(queue.cancel(job).await?, "the job has ended already"),
        JobsCommand::Schedules => {
            for schedule in queue.schedules().await? {
                let when = match (&schedule.cron, &schedule.at) {
                    (Some(cron), _) => format!("{cron} ({})", schedule.zone.as_deref().unwrap_or("UTC")),
                    (None, Some(at)) => at.to_string(),
                    (None, None) => "-".to_owned(),
                };
                let paused = if schedule.paused { "  (paused)" } else { "" };
                println!(
                    "{}  {}  last {}  next {}{paused}",
                    schedule.name,
                    when,
                    time(schedule.last_run),
                    time(schedule.next_run)
                );
            }
        }
        JobsCommand::Pause { name } => ensure!(queue.pause_schedule(&name, true).await?, "no such schedule"),
        JobsCommand::Resume { name } => ensure!(queue.pause_schedule(&name, false).await?, "no such schedule"),
    }
    Ok(())
}
