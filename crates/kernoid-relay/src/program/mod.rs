// SPDX-License-Identifier: AGPL-3.0-or-later
//! A relay by itself as a program (KPR 0012, 14): one file of SQLite, or PostgreSQL, and nothing else – no accounts, and
//! object storage only for large originals, where `blob` names one. The binaries `kernoid-relay` and `kernoid relay-alone`
//! are both [`main`](crate::program::main).
//!
//! Who may found a space is a setting: holders of a founding key (`keys`), anyone, or nobody. A key travels in the
//! header that carries a session elsewhere ([`crate::FOUNDER_HEADER`]).

mod config;
mod keys;
mod limits;
mod serve;

pub use config::Config;

use std::{ffi::OsString, path::PathBuf, process::ExitCode, sync::Arc};

use kernoid_base::SpaceId;
use kernoid_blob::{
    S3Config,
    objects::{FolderObjects, Objects, s3::S3Objects},
};
use kernoid_config::{
    Blob, bail,
    error::{self, Context},
};
use kernoid_db::{Db, sqlite::SqliteDb};
use uuid::Uuid;

use crate::{Relay, migrate};
use keys::Keys;

/// The tenant all spaces of the program are kept for: it has no others.
const TENANT: Uuid = Uuid::nil();

kernoid_base::commands! {
    /// A relay of end-to-end encrypted spaces: it keeps them for the devices in them, and cannot read them.
    pub struct Program {
        /// Configuration file (TOML); `KERNOID_RELAY__…` environment variables override it.
        #[arg(long, short = 'c', env = "KERNOID_RELAY_CONFIG", global)]
        config: Option<PathBuf>,
        /// The directory the relay keeps its file in, instead of the configuration's.
        #[arg(long, global)]
        data: Option<PathBuf>,
        /// A program whose spaces the relay keeps, by its scheme, instead of the configuration's; may be repeated.
        #[arg(long = "domain", global)]
        domains: Vec<String>,
        #[arg(command)]
        command: Command,
    }
}

kernoid_base::commands! {
    pub enum Command {
        /// Run the relay until SIGINT or SIGTERM.
        Serve,
        /// The spaces the relay keeps.
        Spaces(SpacesCommand),
        /// Founding keys: who holds one may found spaces.
        Keys(KeysCommand),
        /// Write a copy of the relay's SQLite file into a new file, also while the relay runs.
        Backup { file: PathBuf },
        /// Read the configuration, print it with secrets hidden, then exit.
        CheckConfig,
    }
}

kernoid_base::commands! {
    pub enum SpacesCommand {
        /// All spaces, newest first: identity, program, the founding key's name, size and last write.
        List,
        /// Remove a space with everything it holds. Its devices keep what they have.
        Remove { space: String },
    }
}

kernoid_base::commands! {
    pub enum KeysCommand {
        /// Make a founding key and print it. It is shown this once.
        Add {
            /// Whose it is, or what for.
            name: String,
        },
        /// All founding keys with their identities, also revoked ones.
        List,
        /// Revoke a founding key: it founds nothing more; the spaces it founded go on.
        Revoke { id: Uuid },
    }
}

/// Runs the program called as `name` with `arguments`.
pub async fn main(name: &str, arguments: impl IntoIterator<Item = OsString>) -> ExitCode {
    let version = env!("CARGO_PKG_VERSION");
    let program = match kernoid_base::cli::read::<Program>(name, version, arguments, |name| std::env::var_os(name)) {
        Ok(program) => program,
        Err(stop) => return stop.print(),
    };
    match program.run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:?}");
            ExitCode::FAILURE
        }
    }
}

impl Program {
    async fn run(self) -> error::Result<()> {
        let mut config = Config::load(self.config.as_deref()).context("loading the configuration")?;
        if let Some(data) = self.data {
            config.data = data;
        }
        if !self.domains.is_empty() {
            config.domains = self.domains;
        }
        config.check()?;
        match self.command {
            Command::Serve => serve::serve(config).await,
            Command::CheckConfig => {
                println!("{config:#?}");
                Ok(())
            }
            Command::Backup { file } => {
                let Some(sqlite) = Opened::existing(&config).await?.sqlite else {
                    bail!("the relay is in PostgreSQL: back it up with PostgreSQL's own tools, e.g. pg_dump");
                };
                sqlite.backup(&file).await.with_context(|| format!("writing {}", file.display()))?;
                println!("{}", file.display());
                if matches!(config.blob, Some(Blob::Folder(_) | Blob::S3(_))) {
                    // Beside the name, which is all a script reads.
                    eprintln!("originals larger than 64 KiB are where `blob` says: back that up now, too");
                }
                Ok(())
            }
            Command::Spaces(command) => spaces(&Opened::existing(&config).await?, &config, command).await,
            Command::Keys(command) => keys(&config, command).await,
        }
    }
}

/// The relay's database, with its tables made.
struct Opened {
    db: Db,
    keys: Keys,
    /// None in PostgreSQL.
    sqlite: Option<SqliteDb>,
}

impl Opened {
    /// For commands that only make sense where a relay is: a mistyped directory is told rather than made.
    async fn existing(config: &Config) -> error::Result<Self> {
        if config.is_new() {
            bail!("no relay is here: {} does not exist – see --data and `data`", config.file().display());
        }
        Self::open(config).await
    }

    async fn open(config: &Config) -> error::Result<Self> {
        let (db, sqlite): (Db, _) = match &config.database.url {
            Some(url) => {
                let options = url.expose().parse::<sqlx::postgres::PgConnectOptions>().context("database.url")?;
                let options = options
                    .application_name("kernoid-relay")
                    .options([("statement_timeout", "60000"), ("idle_in_transaction_session_timeout", "60000")]);
                let pool = sqlx::postgres::PgPoolOptions::new().max_connections(config.database.max_connections);
                (pool.connect_with(options).await.context("connecting to PostgreSQL")?.into(), None)
            }
            None => {
                make_directory(&config.data).with_context(|| format!("making {}", config.data.display()))?;
                let file = config.file();
                let sqlite = SqliteDb::open(&file).await.with_context(|| format!("opening {}", file.display()))?;
                (sqlite.clone().into(), Some(sqlite))
            }
        };
        migrate(&db).await.context("making the relay's tables")?;
        let keys = Keys::open(db.clone()).await.context("making the table of keys")?;
        Ok(Self { db, keys, sqlite })
    }

    /// The relay as the configuration describes it.
    fn relay(&self, config: &Config) -> error::Result<Relay> {
        let founders = keys::ByKey { keys: self.keys.clone(), founding: config.founding };
        let open_for = (config.founding == config::Founding::Anyone).then_some(TENANT);
        let mut relay = Relay::alone(self.db.clone(), &config.domains, open_for, Arc::new(founders));
        let limits = &config.limits;
        if limits.bytes > 0 {
            relay = relay.with_quota(limits.bytes);
        }
        if limits.space_bytes > 0 {
            relay = relay.with_space_quota(limits.space_bytes);
        }
        if limits.spaces > 0 {
            relay = relay.with_max_spaces(limits.spaces);
        }
        if let Some(objects) = config.blob.as_ref().map(objects).transpose().context("blob")?.flatten() {
            relay = relay.with_blobs(objects);
        }
        Ok(relay)
    }
}

/// The place `blob` names; none in the database.
fn objects(blob: &Blob) -> error::Result<Option<Arc<dyn Objects>>> {
    Ok(match blob {
        Blob::Folder(folder) => Some(Arc::new(FolderObjects::open(&folder.path)?)),
        Blob::S3(s3) => {
            let (id, secret) = (s3.access_key_id.expose(), s3.secret_access_key.expose());
            let mut config = S3Config::new(s3.bucket.as_str(), s3.region.as_str(), id, secret);
            config.endpoint = s3.endpoint.clone();
            config.allow_http = s3.allow_http;
            Some(Arc::new(S3Objects::new(&config)?))
        }
        Blob::Database | Blob::Memory => None,
    })
}

/// Makes a directory that only this user may look into; one that is there stays as it is.
fn make_directory(path: &std::path::Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

async fn spaces(opened: &Opened, config: &Config, command: SpacesCommand) -> error::Result<()> {
    let relay = opened.relay(config)?;
    match command {
        SpacesCommand::List => {
            let keys = opened.keys.all().await?;
            for space in relay.spaces(TENANT).await? {
                let founder = space.founder.and_then(|id| keys.iter().find(|key| key.id == id));
                let founder = founder.map_or("-", |key| key.name.as_str());
                println!("{}\t{}\t{founder}\t{} bytes\t{}", space.space, space.domain, space.bytes, space.written_at);
            }
        }
        SpacesCommand::Remove { space } => {
            if space.parse::<SpaceId>().is_err() || !relay.remove_space(TENANT, &space).await? {
                bail!("the relay has no space {space}");
            }
            println!("removed {space}");
        }
    }
    Ok(())
}

async fn keys(config: &Config, command: KeysCommand) -> error::Result<()> {
    match command {
        KeysCommand::Add { name } => {
            let new = config.is_new();
            let key = Opened::open(config).await?.keys.add(&name).await?;
            if new {
                // Beside the key, which is all a script reads.
                eprintln!("no relay was here: a new one was made, {}", config.file().display());
            }
            println!("{key}");
        }
        KeysCommand::List => {
            for key in Opened::existing(config).await?.keys.all().await? {
                let revoked = key.revoked_at.map_or_else(String::new, |at| format!("\trevoked {at}"));
                println!("{}\t{}\t{}{revoked}", key.id, key.name, key.created_at);
            }
        }
        KeysCommand::Revoke { id } => {
            if !Opened::existing(config).await?.keys.revoke(id).await? {
                bail!("no founding key {id} that is valid");
            }
            println!("revoked {id}");
        }
    }
    Ok(())
}
