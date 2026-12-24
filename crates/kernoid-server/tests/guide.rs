// SPDX-License-Identifier: AGPL-3.0-or-later
//! The programs docs/building-on-kernoid.md and docs/runners.md show: they compile, and are what the pages show.
#![allow(dead_code, reason = "the programs are shown and compiled, not run")]

/// What the programs call of the crate of this name, which kernoid itself does without.
mod tracing_subscriber {
    pub mod fmt {
        pub fn init() {}
    }
}

/// "Beside kernoid: `kernoid-auth`".
mod beside {
    use super::tracing_subscriber;
    // <page building-on-kernoid.md>
    use std::sync::Arc;

    use axum::{Router, routing::get};
    use kernoid_auth::{
        relying::{RelyingParty, Settings},
        sessions::{self, DbSessions, kernoid_db::Db},
        web::{Auth, Authenticated},
    };

    #[tokio::main]
    async fn main() -> Result<(), Box<dyn std::error::Error>> {
        tracing_subscriber::fmt::init(); // the program's log
        let settings: Settings = toml::from_str(&std::fs::read_to_string("login.toml")?)?;
        let db = Db::from(sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?);
        sessions::migrate(&db).await?; // makes the table of the sessions, as its owner
        let auth = Auth::new(RelyingParty::new(settings)?, Arc::new(DbSessions::new(db)))
            .with_after_logout("https://music.example.org/goodbye")
            .with_after_failure("/welcome");
        let app = Router::new()
            .route("/library", get(library))
            .route("/welcome", get(|| async { "Log in at /auth/login?next=/library" }))
            .merge(Auth::routes())
            .with_state(auth);
        axum::serve(tokio::net::TcpListener::bind("127.0.0.1:8112").await?, app).await?;
        Ok(())
    }

    async fn library(Authenticated(who): Authenticated) -> &'static str {
        if who.has_role("librarian") { "all of it" } else { "your parts" }
    }
    // </page>
}

/// "kernoid built in".
mod within {
    use super::tracing_subscriber;
    // <page building-on-kernoid.md>
    use std::path::Path;

    use axum::{
        Router,
        body::Bytes,
        extract::DefaultBodyLimit,
        routing::{get, post},
    };
    use kernoid_config::Config;
    use kernoid_server::embedded::{Embedded, Program, Session};
    use tokio_util::sync::CancellationToken;

    #[tokio::main]
    async fn main() -> Result<(), Box<dyn std::error::Error>> {
        tracing_subscriber::fmt::init(); // the program's log
        let config = Config::load(Some(Path::new("kernoid.toml")))?; // and KERNOID__… variables
        let shutdown = CancellationToken::new();
        let program = Program::new().without_personal_data(); // or .holder(…): what it keeps about people
        let kernoid = Embedded::start_with(config, program, shutdown.clone()).await?; // migrates, starts the worker
        let routes = Router::new()
            .route("/music/me", get(|session: Session| async move { session.account.display_name }))
            .with_state(kernoid.state().clone());
        let recordings = Router::new()
            .route("/music/recordings", post(record))
            .layer(DefaultBodyLimit::max(256 * 1024 * 1024))
            .with_state(kernoid.state().clone());
        let app = kernoid.router_with(routes, recordings); // kernoid's routes and the program's, one origin
        let stop = shutdown.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            stop.cancel();
        });
        kernoid.serve(app, shutdown).await?; // on http.listen – or a listener of the program's own
        Ok(())
    }

    /// Takes the session before the body: without a login, nothing large is read.
    async fn record(session: Session, recording: Bytes) -> String {
        format!("{} bytes of {}", recording.len(), session.account.display_name)
    }
    // </page>
}

/// "The program's side" of runners.
mod runners {
    use super::tracing_subscriber;
    // <page runners.md>
    use std::{path::PathBuf, sync::Arc};

    use axum::{Router, body::Bytes};
    use kernoid_auth::relying::{RelyingParty, Settings};
    use kernoid_platform::jobs::{
        self, Queue,
        kernoid_db::Db,
        kernoid_jobs::NewJob,
        runner::{self, Results, RunnerOptions, ServiceAccounts},
        worker::BoxFuture,
    };
    use serde_json::json;

    /// Keeps the files that jobs send as their results.
    struct Files(PathBuf);

    impl Results for Files {
        fn put<'a>(&'a self, job: uuid::Uuid, name: &'a str, bytes: Bytes) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                let dir = self.0.join(job.to_string());
                tokio::fs::create_dir_all(&dir).await.map_err(|error| error.to_string())?;
                tokio::fs::write(dir.join(name), bytes).await.map_err(|error| error.to_string())
            })
        }
    }

    #[tokio::main]
    async fn main() -> Result<(), Box<dyn std::error::Error>> {
        tracing_subscriber::fmt::init(); // the program's log
        let db = Db::from(sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?);
        jobs::migrate(&db).await?; // makes the tables of the queue, as their owner
        let queue = Queue::new(db);

        // The login of the program, a confidential application of the project whose role `runner` counts.
        let settings: Settings = toml::from_str(&std::fs::read_to_string("login.toml")?)?;
        let runners = Arc::new(ServiceAccounts::new(RelyingParty::new(settings)?));
        let results = Arc::new(Files("results".into()));
        let app =
            Router::new().nest("/queue", runner::router(queue.clone(), runners, results, RunnerOptions::default()));

        let job = json!({
            "image": "docker.io/library/alpine:3.22",
            "command": ["sh", "-c", "uname -a | tee system.txt"],
            "results": ["system.txt"],
            "timeout_seconds": 600,
        });
        queue.add_now(NewJob::new("container", job).requires(["linux-arm64"]).max_attempts(3)).await?;

        axum::serve(tokio::net::TcpListener::bind("127.0.0.1:8112").await?, app).await?;
        Ok(())
    }
    // </page>
}

#[test]
fn the_pages_show_the_programs() {
    let here = include_str!("guide.rs");
    let mut shown = 0;
    // In two parts, not to find itself.
    for rest in here.split(concat!("    // <", "page ")).skip(1) {
        let (page, rest) = rest.split_once(">\n").unwrap();
        let (program, _) = rest.split_once("    // </page>\n").unwrap();
        let program: String =
            program.lines().map(|line| format!("{}\n", line.strip_prefix("    ").unwrap_or(line))).collect();
        // Only in the repository: a published crate has no pages.
        let path = format!("{}/../../docs/{page}", env!("CARGO_MANIFEST_DIR"));
        let Ok(text) = std::fs::read_to_string(path) else { return };
        assert!(text.contains(&format!("```rust\n{program}```")), "docs/{page} is to show:\n{program}");
        shown += 1;
    }
    assert_eq!(shown, 3);
}
