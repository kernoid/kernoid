// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid-tui`: logs in with an address and an app password – or as a device, with a code entered on kernoid's
//! login page – over JMAP and opens the app in the terminal.

mod app;
mod sync;
mod ui;

use std::{
    io::{IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
    sync::mpsc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use kernoid_tui::{
    block, config,
    jmap::{
        self, Client,
        push::{self, Heard},
        srv::Target,
    },
    servers,
};
use ratatui::crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind},
    execute,
};

use crate::app::{App, Background};

kernoid_base::commands! {
    /// kernoid in the terminal: mail, files, calendars, contacts and tasks.
    ///
    /// The password is an app password (made in the account settings); it comes from KERNOID_PASSWORD, from
    /// --password-command, or is asked for – never give it as an argument. With --device, no password: the app shows a
    /// code to enter on kernoid's login page on another device, and keeps the login in the system's key store. End-to-end encrypted mail is read once the
    /// account's key is unlocked with its recovery code: from KERNOID_RECOVERY_CODE, or asked for in the app (K).
    struct Args {
        /// The address to log in with.
        #[arg(long, short = 'a', env = "KERNOID_ADDRESS")]
        address: Option<String>,
        /// The server, e.g. https://login.example.org; without it, the domain of the address.
        #[arg(long, short = 's', env = "KERNOID_SERVER")]
        server: Option<String>,
        /// A command that prints the password, e.g. `security find-generic-password -s kernoid -w`.
        #[arg(long)]
        password_command: Option<String>,
        /// Where downloads go (default: the download directory).
        #[arg(long)]
        downloads: Option<PathBuf>,
        /// Allow plain HTTP to hosts other than this machine – the password travels readable.
        #[arg(long)]
        allow_http: bool,
        /// The settings file (default: ~/.config/kernoid/tui.toml).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Log in, list the accounts of the session and quit.
        #[arg(long)]
        check: bool,
        /// Log in as a device: with a code entered on kernoid's login page, not with an app password.
        #[arg(long)]
        device: bool,
        /// Forget the device login kept for the server, and log in anew.
        #[arg(long, requires = "device")]
        forget_login: bool,
    }
}

fn main() -> ExitCode {
    // A folder among devices without a server: a program of its own, before anything asks for an account.
    let mut arguments = std::env::args_os().skip(1);
    let result = if arguments.next().is_some_and(|first| first == "sync") {
        match sync::read(arguments) {
            Ok(sync) => sync::run(sync),
            Err(stop) => return stop.print(),
        }
    } else {
        run(kernoid_base::cli::parse("kernoid-tui", env!("CARGO_PKG_VERSION")))
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kernoid-tui: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let path = args.config.clone().or_else(config::path);
    let file = config::load(path.as_deref())?;
    let options = jmap::Options {
        allow_http: args.allow_http || file.allow_http,
        user_agent: concat!("kernoid-tui/", env!("CARGO_PKG_VERSION")).into(),
    };
    let server = args.server.or(file.server);
    let address = args.address.or(file.address);
    let client = if args.device || file.device {
        let address = address.unwrap_or_default();
        if server.is_none() && address.is_empty() {
            return Err("give a server: --server or `server` in the settings".into());
        }
        let session_url = jmap::session_url(server.as_deref(), &address).map_err(|e| e.to_string())?;
        log_in_as_device(&session_url, args.forget_login, &options)?
    } else {
        let address = address.ok_or("give an address: --address or `address` in the settings")?;
        let session_url = jmap::session_url(server.as_deref(), &address).map_err(|e| e.to_string())?;
        let password =
            config::password(args.password_command.as_deref().or(file.password_command.as_deref()), &address)?;
        log_in(&session_url, server.is_none(), &address, &password, &options)?
    };
    if args.check {
        println!("logged in to {} as {}", client.origin(), sync::plain(&client.session.username));
        for (id, account) in &client.session.accounts {
            let mut capabilities: Vec<&str> = account
                .account_capabilities
                .keys()
                .map(|c| c.strip_prefix("urn:ietf:params:jmap:").unwrap_or(c))
                .collect();
            capabilities.sort_unstable();
            let drive = if account.drive { " (drive)" } else { "" };
            let line = format!("{id}  {}{drive}  {}", account.name, capabilities.join(" "));
            println!("{}", sync::plain(&line));
        }
        return Ok(());
    }
    let downloads = config::downloads(args.downloads.or(file.downloads));
    let (sender, receiver) = mpsc::channel();
    let pushed = sender.clone();
    {
        let _runtime = kernoid_tui::RUNTIME.enter();
        push::listen_with_alerts(client.clone(), move |heard| {
            let event = match heard {
                Heard::Push(push) => Background::Push(push),
                Heard::TaskAlert(alert) => Background::Alert(alert),
            };
            pushed.send(event).is_ok()
        });
    }
    let mut app = App::new(client, downloads, sender, config::recovery_code());
    let mut terminal = ratatui::try_init().map_err(|e| e.to_string())?;
    // Clicks and the wheel (app/mouse.rs); while it is on, Shift and drag selects text in most terminals.
    let mouse = |on: bool| {
        let mut out = std::io::stdout();
        if on { execute!(out, EnableMouseCapture) } else { execute!(out, DisableMouseCapture) }
    };
    mouse(true).map_err(|e| e.to_string())?;
    let result = (|| -> Result<(), String> {
        while !app.quit {
            terminal.draw(|frame| ui::draw(frame, &mut app)).map_err(|e| e.to_string())?;
            if let Some(edited) = app.edit.take() {
                mouse(false).map_err(|e| e.to_string())?;
                ratatui::restore();
                let text = edit(&app.edit_text(&edited));
                terminal = ratatui::try_init().map_err(|e| e.to_string())?;
                mouse(true).map_err(|e| e.to_string())?;
                terminal.clear().map_err(|e| e.to_string())?;
                app.edited(edited, text);
                continue;
            }
            while let Ok(event) = receiver.try_recv() {
                app.background(event);
            }
            app.check_day();
            if event::poll(Duration::from_millis(150)).map_err(|e| e.to_string())? {
                match event::read().map_err(|e| e.to_string())? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => app.key(key),
                    Event::Mouse(mouse) => app.mouse(mouse),
                    _ => {}
                }
            }
        }
        Ok(())
    })();
    let _ = mouse(false);
    ratatui::restore();
    result
}

/// Logs in at `session_url`; when no server was given and the domain of the address serves no JMAP, at the servers
/// its SRV records `_jmap._tcp` name (RFC 8620, 2.2) – those outside the domain once the person confirmed them, and none
/// if somebody answers for the domain without its certificate.
fn log_in(
    session_url: &str,
    discover: bool,
    address: &str,
    password: &str,
    options: &jmap::Options,
) -> Result<Client, String> {
    let refused = |url: &str, error: jmap::Error| match error {
        jmap::Error::Unauthorized => format!("{address}: the address or app password was not accepted"),
        error => format!("{url}: {error}"),
    };
    let first = match block(Client::connect(session_url, address, password, options)) {
        Ok(client) => return Ok(client),
        Err(jmap::Error::Unauthorized) => return Err(refused(session_url, jmap::Error::Unauthorized)),
        Err(error) if !discover => return Err(refused(session_url, error)),
        Err(error) => refused(session_url, error),
    };
    if block(jmap::srv::is_tls_refused(session_url, options)).unwrap_or(true) {
        return Err(format!(
            "{first}; the connection is not safe, so no other server is tried: name one with --server"
        ));
    }
    let domain = address.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
    let targets = match block(jmap::srv::lookup(domain)) {
        Ok(targets) if !targets.is_empty() => targets,
        Ok(_) => return Err(format!("{first}; and _jmap._tcp.{domain} names no server")),
        Err(error) => return Err(format!("{first}; and _jmap._tcp.{domain}: {error}")),
    };
    let mut errors = vec![first];
    let known = config::state_directory().map(|directory| directory.join("servers"));
    for target in targets {
        let url = target.session_url();
        if !servers::is_allowed(domain, &target, known.as_deref(), || confirm(domain, &target))? {
            errors.push(format!("{}: not confirmed", target.host));
            continue;
        }
        match block(Client::connect(&url, address, password, options)) {
            Ok(client) => return Ok(client),
            Err(jmap::Error::Unauthorized) => return Err(refused(&url, jmap::Error::Unauthorized)),
            Err(error) => errors.push(refused(&url, error)),
        }
    }
    Err(errors.join("; "))
}

/// Asks whether the password may go to a server outside the domain of the address.
fn confirm(domain: &str, target: &Target) -> Result<bool, String> {
    let url = target.session_url();
    if !std::io::stdin().is_terminal() {
        return Err(format!(
            "DNS names a server outside {domain}: {}; if it is yours, name it with --server https://{}",
            target.host,
            url.trim_start_matches("https://").trim_end_matches("/.well-known/jmap")
        ));
    }
    eprintln!("{domain} serves no JMAP itself; DNS names a server outside it: {} (port {})", target.host, target.port);
    eprint!("Send your address and password there? It is asked once. [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
    Ok(matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// Logs in as a device at the server of `session_url`: with the login kept in the key store, or with a code the
/// person enters on kernoid's login page; the access token is renewed in the background from then on.
fn log_in_as_device(session_url: &str, forget: bool, options: &jmap::Options) -> Result<Client, String> {
    let origin = session_url
        .find("://")
        .and_then(|scheme| session_url[scheme + 3..].find('/').map(|path| &session_url[..scheme + 3 + path]))
        .unwrap_or(session_url)
        .to_owned();
    if forget {
        kernoid_tui::login::forget(&origin);
    }
    let tokens = block(kernoid_tui::login::tokens(&origin, options, |login| {
        eprintln!("To log in, open {} on any device", login.verification_uri);
        eprintln!("and enter the code {}", login.user_code);
        if let Some(complete) = &login.verification_uri_complete {
            eprintln!("(or open {complete})");
        }
        eprintln!("Waiting for the login …");
    }))?;
    let client = block(Client::connect_with_token(session_url, &tokens.access_token, options))
        .map_err(|error| format!("{session_url}: {error}"))?;
    kernoid_tui::login::renew_in_background(client.clone(), tokens, origin, options.clone());
    Ok(client)
}

/// Opens a text – a message, an event, a contact, a task – in `$VISUAL` or `$EDITOR` (`vi` without either); what the user
/// wrote, once the editor closed.
fn edit(text: &str) -> Result<String, String> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
    let path = std::env::temp_dir().join(format!("kernoid-message-{}-{stamp}.eml", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = (|| {
        let mut file = options.open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        drop(file);
        let editor = std::env::var("VISUAL")
            .or_else(|_| std::env::var("EDITOR"))
            .ok()
            .filter(|e| !e.trim().is_empty())
            .unwrap_or_else(|| if cfg!(windows) { "notepad".into() } else { "vi".into() });
        let status = if cfg!(windows) {
            std::process::Command::new(&editor).arg(&path).status()
        } else {
            // The path is passed as an argument of the shell, so it needs no quoting.
            std::process::Command::new("sh").arg("-c").arg(format!("{editor} \"$1\"")).arg("sh").arg(&path).status()
        };
        let status = status.map_err(|e| format!("{editor}: {e}"))?;
        if !status.success() {
            return Err(format!("{editor} ended with {status}"));
        }
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    })();
    // What was written until an error is not lost.
    if let Err(error) = &result
        && std::fs::read_to_string(&path).is_ok_and(|written| written != text)
    {
        return Err(format!("{error}; the text is in {}", path.display()));
    }
    let _ = std::fs::remove_file(&path);
    result
}

#[cfg(test)]
mod tests {
    use super::Args;

    /// Every option, default and variable that scripts rely on is there and read the same.
    #[test]
    fn the_arguments_stay() {
        let differences = kernoid_base::cli::differences::<Args>(
            "kernoid-tui",
            include_str!("testdata/outline.txt"),
            include_str!("testdata/cases.txt"),
        );
        assert!(differences.is_empty(), "{}", differences.join("\n"));
    }
}
