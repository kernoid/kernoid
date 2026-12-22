// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid bootstrap`: an empty installation set up in one step (KPR 0024, 7) – once, however often it is run.

use std::{
    fs::File,
    io::Write as _,
    path::{Path, PathBuf},
};

use jiff::Timestamp;
use kernoid_accounts::{
    bootstrap::{Bootstrap, Bootstrapped, NewService},
    password_link::LINK_PREFIX,
    service::SECRET_PREFIX,
    token::Token,
};
use kernoid_config::{
    Config,
    error::{self, Context},
};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{OPERATOR, address, domain, identity, oidc, read_input};

kernoid_base::commands! {
    pub(crate) struct BootstrapArgs {
        /// The host the instance is reached under, e.g. login.example.org.
        #[arg(long)]
        host: String,
        /// The tenant's mail domain; it counts as proven.
        #[arg(long)]
        domain: String,
        /// The first administrator's address, on DOMAIN.
        #[arg(long)]
        administrator: String,
        /// The administrator's name; without, the part of the address before the @.
        #[arg(long)]
        administrator_name: Option<String>,
        /// The instance's name; without, its host.
        #[arg(long)]
        instance_name: Option<String>,
        /// The tenant's name; without, its domain.
        #[arg(long)]
        tenant_name: Option<String>,
        /// Make a service account of this name that administers the instance, with one secret.
        #[arg(long)]
        service_account: Option<String>,
        /// Its id, if it must be known beforehand; without, kernoid chooses one.
        #[arg(long, requires = "service_account")]
        service_account_id: Option<Uuid>,
        /// When the service account's secret stops working (RFC 3339), within a year; without, in 365 days.
        #[arg(long, requires = "service_account")]
        service_secret_expires: Option<Timestamp>,
        /// Take the service account's secret from this file (kss1.…) instead of making one; it is not printed.
        #[arg(long, requires = "service_account")]
        service_secret_file: Option<PathBuf>,
        /// Take the token of the administrator's link from this file (kpl1.…) instead of making one; it is not printed.
        #[arg(long)]
        link_token_file: Option<PathBuf>,
        /// Write the link and the secret to this file, readable by its owner only, not to standard output.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    }
}

pub(crate) async fn run(config: &Config, args: BootstrapArgs) -> error::Result<()> {
    let administrator = address(&args.administrator)?;
    let local = administrator.as_str().split('@').next().unwrap_or_default().to_owned();
    let service = match args.service_account {
        None => None,
        Some(name) => Some(NewService {
            name,
            id: args.service_account_id,
            secret: args.service_secret_file.as_deref().map(|file| token(SECRET_PREFIX, file)).transpose()?,
            expires_at: args.service_secret_expires,
        }),
    };
    let wanted = Bootstrap {
        host: domain(&args.host)?,
        instance_name: args.instance_name.unwrap_or_else(|| args.host.clone()),
        domain: domain(&args.domain)?,
        tenant_name: args.tenant_name.unwrap_or_else(|| args.domain.clone()),
        administrator,
        administrator_name: args.administrator_name.unwrap_or(local),
        link: args.link_token_file.as_deref().map(|file| token(LINK_PREFIX, file)).transpose()?,
        service,
    };
    // Before anything is made: a secret with nowhere to go would be lost.
    let output = args.output.as_deref().map(Private::create).transpose()?;

    // What was made beforehand is known where it is needed, and would only end up in a log.
    let given = (wanted.link.is_some(), wanted.service.as_ref().is_some_and(|service| service.secret.is_some()));
    let host = wanted.host.clone();
    let names = Names {
        host: wanted.host.to_string(),
        domain: wanted.domain.to_string(),
        administrator: wanted.administrator.to_string(),
        service: wanted.service.as_ref().map(|service| service.name.clone()),
        login: format!("{}/login", oidc(config).await?.issuer(host.as_str())),
    };
    let mut done = identity(config).await?.bootstrap(wanted, OPERATOR).await?;
    done.link = done.link.filter(|_| !given.0);
    done.secret = done.secret.filter(|_| !given.1);
    let full = Zeroizing::new(names.report(&done, args.json, true));
    match output {
        Some(file) if done.created => {
            let path = file.path.display().to_string();
            file.keep(&full).with_context(|| {
                format!(
                    "everything was set up, but the link and the secret could not be written to {path}; make new ones \
                     with `kernoid account password-link` and `kernoid account service-secret add`"
                )
            })?;
            print!("{}", names.report(&done, args.json, false));
            eprintln!("The link and the secret are in {path}.");
        }
        _ => print!("{}", *full),
    }
    if !done.created {
        eprintln!("Nothing changed: {} and {} are there already.", names.host, names.domain);
        if done.administrator.is_none() {
            eprintln!("There is no account {}; `kernoid account add` makes one.", names.administrator);
        }
        if let (Some(name), None) = (&names.service, done.service) {
            eprintln!("There is no active service account {name}; `kernoid account add-service` makes one.");
        }
    }
    Ok(())
}

/// A token from `file`, `-` for standard input.
fn token(prefix: &str, file: &Path) -> error::Result<Token> {
    let raw = Zeroizing::new(read_input(file)?);
    let text = std::str::from_utf8(&raw).unwrap_or_default();
    Token::parse(prefix, text).with_context(|| format!("reading {}", file.display()))
}

/// What the ids belong to, for people who read them.
struct Names {
    host: String,
    domain: String,
    administrator: String,
    service: Option<String>,
    login: String,
}

impl Names {
    fn report(&self, done: &Bootstrapped, as_json: bool, secrets: bool) -> String {
        let link = done.link.as_ref().filter(|_| secrets).map(|link| (link.url(&self.login), link.expires_at));
        let secret = done.secret.as_ref().filter(|_| secrets);
        if as_json {
            let mut value = json!({
                "created": done.created,
                "instance": done.instance,
                "tenant": done.tenant,
                "administrator": done.administrator,
                "service_account": done.service,
            });
            if let Some((url, expires_at)) = link {
                value["password_link"] = json!({ "url": url, "expires_at": expires_at });
            }
            if let Some(secret) = secret {
                value["service_secret"] = json!({
                    "id": secret.id, "secret": secret.secret.expose(), "expires_at": secret.expires_at,
                });
            }
            return format!("{value:#}\n");
        }
        let mut lines = vec![
            ("instance", format!("{}  {}", done.instance, self.host)),
            ("tenant", format!("{}  {}", done.tenant, self.domain)),
        ];
        if let Some(id) = done.administrator {
            lines.push(("administrator", format!("{id}  {}", self.administrator)));
        }
        if let Some((url, expires_at)) = link {
            lines.push(("password link", format!("{url}  (once, until {expires_at:.0})")));
        }
        if let (Some(id), Some(name)) = (done.service, &self.service) {
            lines.push(("service account", format!("{id}  {name}")));
        }
        if let Some(secret) = secret {
            lines.push((
                "service secret",
                format!("{}  (shown once, until {:.0})", secret.secret.expose(), secret.expires_at),
            ));
        }
        lines.into_iter().map(|(name, value)| format!("{name:<16} {value}\n")).collect()
    }
}

/// A file that only its owner can read, in place under its name once it is complete.
struct Private {
    path: PathBuf,
    waiting: PathBuf,
    file: Option<File>,
}

impl Private {
    fn create(path: &Path) -> error::Result<Self> {
        let mut waiting = path.as_os_str().to_owned();
        waiting.push(".new");
        let waiting = PathBuf::from(waiting);
        // One left by a run that was stopped; created anew, so that its mode and owner are ours.
        let _ = std::fs::remove_file(&waiting);
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&waiting).with_context(|| format!("writing {}", path.display()))?;
        Ok(Self { path: path.to_owned(), waiting, file: Some(file) })
    }

    fn keep(mut self, content: &str) -> std::io::Result<()> {
        if let Some(mut file) = self.file.take() {
            let written = file.write_all(content.as_bytes()).and_then(|()| file.sync_all());
            if let Err(error) = written.and_then(|()| std::fs::rename(&self.waiting, &self.path)) {
                let _ = std::fs::remove_file(&self.waiting);
                return Err(error);
            }
        }
        Ok(())
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = std::fs::remove_file(&self.waiting);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_appears_complete_and_private_or_not_at_all() {
        let directory = std::env::temp_dir().join(format!("kernoid-bootstrap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("result");
        drop(Private::create(&path).unwrap());
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0, "nothing was made: nothing stays");
        Private::create(&path).unwrap().keep("secret\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "secret\n");
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
