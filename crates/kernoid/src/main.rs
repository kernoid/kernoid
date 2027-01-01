// SPDX-License-Identifier: AGPL-3.0-or-later
//! The kernoid program: one binary, one container image; the configuration decides which roles a process takes on.
//! `cli` holds the commands, `serve` the roles of a process, `worker` the role `worker`.

mod cli;
mod otlp;
mod serve;
mod worker;

use std::{process::ExitCode, sync::Arc};

use kernoid_config::Config;
use kernoid_modules::Module;
use kernoid_runtime::bail;
use kernoid_runtime::error::{self, Context};

use cli::{Cli, Command};

/// The licences of what others made and is in the server (`scripts/licenses.py`); the web app and the login UI bring theirs.
const LICENSES: &str = include_str!("../licenses.txt");

/// The modules compiled into kernoid; each is off unless `[modules.<name>] enabled = true`.
const MODULES: &[&dyn Module] = &[&kernoid_modules::clamav::ClamAvModule, &kernoid_modules::jitsi::JitsiModule];

#[tokio::main]
async fn main() -> error::Result<ExitCode> {
    // A relay by itself reads neither kernoid's configuration nor its database, and has options of its own.
    let mut arguments = std::env::args_os().skip(1).peekable();
    if arguments.next_if(|argument| argument == "relay-alone").is_some() {
        return Ok(kernoid_relay::program::main("kernoid relay-alone", arguments, LICENSES).await);
    }
    let cli: Cli = kernoid_runtime::cli::parse("kernoid", env!("CARGO_PKG_VERSION"));
    match cli.command {
        Command::Openapi => {
            println!("{}", kernoid_server::openapi().to_pretty_json()?);
            return Ok(ExitCode::SUCCESS);
        }
        Command::GraphqlSchema => {
            print!("{}", kernoid_server::graphql_schema());
            return Ok(ExitCode::SUCCESS);
        }
        Command::Licenses => {
            kernoid_runtime::cli::print_text(&licenses());
            return Ok(ExitCode::SUCCESS);
        }
        Command::RelayAlone(_) => bail!("relay-alone comes first: kernoid relay-alone [OPTIONS] <COMMAND>"),
        _ => {}
    }
    let config = Arc::new(Config::load(cli.config.as_deref()).context("loading the configuration")?);
    kernoid_server::trust_ca_roots(&config).context("outbound.ca_roots")?;
    kernoid_server::refuse_leaked_passwords(&config).context("login.leaked_passwords")?;
    let traces = init_logging(&config)?;
    let result = cli::run(&config, cli.command).await;
    if let Some(traces) = traces {
        traces.shutdown();
    }
    Ok(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // An error may quote what somebody else wrote.
            eprintln!("{}", cli::out::lines(&format!("Error: {error:?}")));
            ExitCode::FAILURE
        }
    })
}

fn licenses() -> String {
    let mut all = LICENSES.to_owned();
    for folder in [kernoid_web::WEB_APP, kernoid_web::LOGIN_UI] {
        // Without a build of web/ there is nothing of it in the program either.
        if let Some(text) = folder.get("licenses.txt").and_then(|file| std::str::from_utf8(file.data()).ok()) {
            all.push_str(&format!("{}\n{text}", "-".repeat(80)));
        }
    }
    all
}

/// Logs to stdout as text or JSON; with `log.otlp_endpoint`, traces also go to an OpenTelemetry collector. The
/// returned exporter must be shut down at exit, so that the last traces are sent.
fn init_logging(config: &Config) -> error::Result<Option<otlp::Exporter>> {
    use kernoid_runtime::logging::Filter;
    let filter = Filter::from_setting_or_env(config.log.filter.as_deref()).context("log.filter")?;
    let (hook, exporter) = match &config.log.otlp_endpoint {
        Some(endpoint) => {
            let (hook, exporter) = otlp::exporter(endpoint).map_err(error::Error::msg).context("log.otlp_endpoint")?;
            (Some(hook), Some(exporter))
        }
        None => (None, None),
    };
    kernoid_runtime::logging::init(filter, config.log.format, hook)?;
    Ok(exporter)
}
