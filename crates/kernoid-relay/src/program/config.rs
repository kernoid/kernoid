// SPDX-License-Identifier: AGPL-3.0-or-later
//! The program's configuration: a TOML file and environment variables, read as kernoid reads its own
//! (`kernoid_config::read`). Every key has a default.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use ipnet::IpNet;
use kernoid_config::{
    Blob, ForwardedHeaders, LogFormat, Secret, Tls, bail,
    error::{self, Context},
};
use serde::Deserialize;

/// Prefix of the environment variables that override keys: `KERNOID_RELAY__HTTP__LISTEN` is `http.listen`.
pub const ENV_PREFIX: &str = "KERNOID_RELAY__";

const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// The directory of the relay's file, `relay.db`.
    pub data: PathBuf,
    /// The programs whose spaces the relay keeps, by their schemes.
    pub domains: Vec<String>,
    pub founding: Founding,
    pub http: Http,
    pub database: Database,
    /// Where originals larger than 64 KiB go, `folder` or `s3`; without it they are in the database, as is what was
    /// stored before.
    pub blob: Option<Blob>,
    pub limits: Limits,
    pub log: Log,
}

/// Who may found a space. Whoever is in a space takes others in, on every relay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Founding {
    /// Holders of a founding key.
    #[default]
    Key,
    Anyone,
    /// The spaces that are there go on.
    Nobody,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Http {
    pub listen: SocketAddr,
    /// Without it, plain HTTP: for a reverse proxy in front.
    pub tls: Option<Tls>,
    /// The proxies whose forwarded headers are believed.
    pub trusted_proxies: Vec<IpNet>,
    /// Which headers they set, `x-forwarded` or `forwarded`; the others are not read.
    pub forwarded_headers: ForwardedHeaders,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Database {
    /// A database of PostgreSQL instead of the file.
    pub url: Option<Secret>,
    pub max_connections: u32,
}

/// 0 is no limit.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// What all spaces take together.
    pub bytes: u64,
    /// What one space takes.
    pub space_bytes: u64,
    pub spaces: u32,
    /// Requests of one address (of IPv6: a /64) in a second, on average.
    pub requests_per_second: u32,
    /// How many it may make at once.
    pub burst: u32,
    /// Connections open at once.
    pub connections: u32,
    /// Of one address; those of `http.trusted_proxies` count towards `connections` alone.
    pub connections_per_address: u32,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Log {
    /// Filter of targets and levels, e.g. `info,kernoid_relay=debug`; `RUST_LOG` without it.
    pub filter: Option<String>,
    pub format: LogFormat,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            data: "relay-data".into(),
            domains: vec!["kernoid".into()],
            founding: Founding::default(),
            http: Http::default(),
            database: Database::default(),
            blob: None,
            limits: Limits::default(),
            log: Log::default(),
        }
    }
}

impl Default for Http {
    fn default() -> Self {
        Self {
            listen: (Ipv4Addr::LOCALHOST, 8480).into(),
            tls: None,
            trusted_proxies: Vec::new(),
            forwarded_headers: ForwardedHeaders::default(),
        }
    }
}

impl Default for Database {
    fn default() -> Self {
        Self { url: None, max_connections: 10 }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 10 * GIB,
            space_bytes: 2 * GIB,
            spaces: 1000,
            requests_per_second: 50,
            burst: 1000,
            connections: 500,
            connections_per_address: 100,
        }
    }
}

impl Config {
    pub(super) fn load(path: Option<&Path>) -> error::Result<Self> {
        Ok(kernoid_config::read(&kernoid_config::text_of(path)?, std::env::vars(), ENV_PREFIX)?)
    }

    /// The relay's file; unused with PostgreSQL.
    pub(super) fn file(&self) -> PathBuf {
        self.data.join("relay.db")
    }

    /// Whether the relay's file is yet to be made.
    pub(super) fn is_new(&self) -> bool {
        self.database.url.is_none() && !self.file().exists()
    }

    /// Refuses what makes no relay.
    pub(super) fn check(&self) -> error::Result<()> {
        if self.domains.is_empty() {
            bail!("domains: name at least one program");
        }
        for domain in &self.domains {
            let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
            if domain.is_empty() || domain.len() > 32 || !domain.chars().all(plain) {
                bail!("domains: {domain:?} is no scheme – 1 to 32 characters of a-z, 0-9 and -");
            }
        }
        if matches!(self.blob, Some(Blob::Memory)) {
            bail!("blob.kind: \"folder\", \"s3\" or \"database\" – what is in memory is lost when the relay stops");
        }
        if self.database.max_connections == 0 {
            bail!("database.max_connections: at least 1");
        }
        if self.limits.requests_per_second > 0 && self.limits.burst == 0 {
            bail!("limits.burst: at least 1");
        }
        kernoid_config::log::Filter::from_setting_or_env(self.log.filter.as_deref()).context("log.filter")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(toml: &str, env: &[(&str, &str)]) -> Result<Config, kernoid_config::Error> {
        kernoid_config::read(toml, env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())), ENV_PREFIX)
    }

    #[test]
    fn nothing_need_be_said() {
        let config = read("", &[]).unwrap();
        config.check().unwrap();
        assert_eq!((config.domains, config.founding), (vec!["kernoid".to_owned()], Founding::Key));
        assert!(config.http.listen.ip().is_loopback());
        let set = read("[http]\nforwarded_headers = \"forwarded\"", &[]).unwrap();
        assert_eq!(
            (config.http.forwarded_headers, set.http.forwarded_headers),
            (ForwardedHeaders::XForwarded, ForwardedHeaders::Forwarded)
        );
    }

    #[test]
    fn the_environment_overrides_the_file() {
        let file = "domains = [\"example\"]\nfounding = \"nobody\"\n[limits]\nspaces = 3";
        // kernoid's own variables are not the relay's.
        let env = [("KERNOID_RELAY__FOUNDING", "anyone"), ("KERNOID__ROLES", "[\"api\"]")];
        let config = read(file, &env).unwrap();
        assert_eq!((config.founding, config.limits.spaces), (Founding::Anyone, 3));
        assert_eq!(config.limits.bytes, Limits::default().bytes, "the others keep their defaults");
    }

    #[test]
    fn mistakes_are_told() {
        assert!(read("domain = [\"example\"]", &[]).is_err());
        assert!(read("founding = \"everyone\"", &[]).is_err());
        assert!(read("[blob]\nkind = \"folder\"", &[]).is_err(), "a folder has a path");
        assert!(read("[blob]\nkind = \"memory\"", &[]).unwrap().check().is_err());
        for toml in ["domains = []", "domains = [\"Example\"]", "domains = [\"a/b\"]", "[limits]\nburst = 0"] {
            assert!(read(toml, &[]).unwrap().check().is_err(), "{toml}");
        }
    }

    #[test]
    fn the_database_s_password_is_not_printed() {
        let config = read("database.url = \"postgres://relay:hunter2@db/relay\"", &[]).unwrap();
        assert!(!format!("{config:?}").contains("hunter2"));
    }
}
