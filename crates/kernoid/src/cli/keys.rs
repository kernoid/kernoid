// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid keys`, `signing-key`, `saml-key` and `acme`: tenant keys and the main key, the keys an instance signs
//! with, certificates.

use kernoid_config::Config;
use kernoid_platform::privacy::Privacy;
use kernoid_runtime::{
    bail,
    error::{self, Context},
    format_err,
};
use kernoid_server::{acme, rewrap};
use kernoid_smtp::dane;
use kernoid_store::{MainKeys, Purpose, TenantKeys, events::EventStore, rewrap::Tally};
use uuid::Uuid;

use super::{OPERATOR, identity, main_keys, oidc};

kernoid_runtime::commands! {
    pub(crate) enum KeysCommand {
        /// Count everything sealed with a main key, by the key that sealed it.
        Status,
        /// Add a tenant's next key; new content is encrypted with it, older content stays readable.
        Rotate {
            /// The tenant's id.
            tenant: Uuid,
        },
        /// Seal everything again with the current main key (after changing it); runs as the owner (database.migrate_url).
        Rewrap,
    }
}

kernoid_runtime::commands! {
    pub(crate) enum SigningKeyCommand {
        List {
            instance: Uuid,
        },
        /// Create a key: published at once, signing only once activated.
        Add {
            instance: Uuid,
        },
        /// Sign with this key from now on; the key active so far stays published, inactive.
        Activate {
            instance: Uuid,
            kid: String,
        },
        /// Remove an inactive key whose tokens have expired.
        Remove {
            instance: Uuid,
            kid: String,
        },
    }
}

kernoid_runtime::commands! {
    pub(crate) enum SamlKeyCommand {
        /// kernoid's keys towards SAML providers; with `--tenant`, the tenant's as the identity provider of its services.
        List {
            instance: Uuid,
            #[arg(long)]
            tenant: Option<Uuid>,
        },
        /// Start a change: a new key, in the metadata at once, signing only once activated.
        Add {
            instance: Uuid,
            #[arg(long)]
            tenant: Option<Uuid>,
        },
        /// Sign with the waiting key from now on; the key active so far leaves the metadata.
        Activate {
            instance: Uuid,
            id: Uuid,
            #[arg(long)]
            tenant: Option<Uuid>,
        },
    }
}

kernoid_runtime::commands! {
    pub(crate) enum AcmeCommand {
        /// Every instance domain with its certificate's end, or why ordering one failed.
        Status,
        /// Make the key that is to follow a domain's, and show the TLSA records of both. A renewal keeps the key; the next
        /// one is used after `use-next-key`.
        NextKey { domain: String },
        /// Order a certificate with the next key, within the hour. Refused while TLSA records are published and none is
        /// the next key's.
        UseNextKey {
            domain: String,
            /// Do not look at DNS, e.g. when the key in use has become known to others.
            #[arg(long)]
            force: bool,
        },
    }
}

pub(crate) async fn run(config: &Config, command: KeysCommand) -> error::Result<()> {
    let main_keys = main_keys(config)?;
    match command {
        KeysCommand::Status => {
            let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
            let privacy = privacy(config, &db, &main_keys)?;
            print(&rewrap::count(&db, &main_keys, &privacy).await?);
        }
        KeysCommand::Rotate { tenant } => {
            let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
            let number = TenantKeys::with_main_keys(db, main_keys).rotate(tenant).await?;
            println!("tenant {tenant}: key {number} is current");
        }
        KeysCommand::Rewrap => {
            let owner = kernoid_store::connect_owner(&config.database).await.context("connecting as the owner")?;
            let privacy = privacy(config, &owner, &main_keys)?;
            let tallies = rewrap::seal_again(&owner, &main_keys, &privacy).await?;
            print(&tallies);
            let again: u64 = tallies.iter().map(|(_, tally)| tally.again).sum();
            println!();
            println!("sealed {again} again with the current main key");
            let left: u64 = tallies.iter().map(|(_, tally)| tally.unknown).sum();
            if left > 0 {
                kernoid_runtime::bail!(
                    "no configured main key opens {left} of them: add the key that sealed them as a previous one"
                );
            }
        }
    }
    Ok(())
}

/// Privacy with the object storage its lists are in.
fn privacy(config: &Config, db: &kernoid_store::PgPool, main: &MainKeys) -> error::Result<Privacy> {
    let keys = std::sync::Arc::new(TenantKeys::with_main_keys(db.clone(), main.clone()));
    let blobs = kernoid_store::BlobStore::open(&config.blob, keys, db.clone())?;
    Ok(Privacy::new(EventStore::new(db.clone()), main.clone()).with_blobs(blobs))
}

fn print(tallies: &[(Purpose, Tally)]) {
    println!("{:<32} {:>10} {:>10} {:>10}", "sealed with the main key", "current", "previous", "unknown");
    for (purpose, tally) in tallies {
        println!("{:<32} {:>10} {:>10} {:>10}", purpose.name(), tally.current, tally.previous, tally.unknown);
    }
}

pub(crate) async fn signing_key(config: &Config, command: SigningKeyCommand) -> error::Result<()> {
    let oidc = oidc(config).await?;
    match command {
        SigningKeyCommand::List { instance } => {
            for key in oidc.signing_keys(instance).await? {
                println!("{}  {:<8}  {}  since {}", key.kid, key.state.as_str(), key.algorithm, key.state_since);
            }
        }
        SigningKeyCommand::Add { instance } => println!("{}", oidc.add_signing_key(instance, OPERATOR).await?),
        SigningKeyCommand::Activate { instance, kid } => oidc.activate_signing_key(instance, &kid, OPERATOR).await?,
        SigningKeyCommand::Remove { instance, kid } => oidc.remove_signing_key(instance, &kid, OPERATOR).await?,
    }
    Ok(())
}

/// The instance of a tenant's keys; refused if the tenant is not one of it.
async fn holder(config: &Config, instance: Uuid, tenant: Uuid) -> error::Result<kernoid_accounts::InstanceInfo> {
    identity(config).await?.tenant(instance, tenant).await?;
    super::app::instance_of(config, instance).await
}

pub(crate) async fn saml_key(config: &Config, command: SamlKeyCommand) -> error::Result<()> {
    let oidc = oidc(config).await?;
    match command {
        SamlKeyCommand::List { instance, tenant } => {
            let keys = match tenant {
                Some(tenant) => oidc.saml_idp_keys(&holder(config, instance, tenant).await?, tenant).await?,
                None => oidc.saml_keys(instance).await?,
            };
            for key in keys {
                println!("{}  {:<7}  since {}  {}", key.id, key.state, key.state_since, key.fingerprint);
            }
        }
        SamlKeyCommand::Add { instance, tenant } => {
            let id = match tenant {
                Some(tenant) => oidc.add_saml_idp_key(&holder(config, instance, tenant).await?, tenant).await?,
                None => oidc.add_saml_key(&super::app::instance_of(config, instance).await?).await?,
            };
            println!("{id}");
        }
        SamlKeyCommand::Activate { instance, id, tenant } => match tenant {
            Some(tenant) => oidc.activate_saml_idp_key(instance, tenant, id).await?,
            None => oidc.activate_saml_key(instance, id).await?,
        },
    }
    Ok(())
}

pub(crate) async fn acme(config: &Config, command: AcmeCommand) -> error::Result<()> {
    match command {
        AcmeCommand::Status => acme_status(config).await,
        AcmeCommand::NextKey { domain } => {
            let domain = super::domain(&domain)?;
            let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
            let issued = acme::prepare_next_key(&db, &main_keys(config)?, domain.as_str()).await?;
            println!("in use  _25._tcp.{domain}. IN TLSA {}", dane::record_of_key(&issued.public_key));
            if let Some(next) = issued.next {
                println!("next    _25._tcp.{domain}. IN TLSA {}", dane::record_of_key(&next.public_key));
            }
            println!();
            println!(
                "If you publish TLSA records, publish both, wait until the old answer has left every cache (twice the \
                 records' TTL), then run `kernoid acme use-next-key {domain}`."
            );
            Ok(())
        }
        AcmeCommand::UseNextKey { domain, force } => {
            let domain = super::domain(&domain)?;
            let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
            let next = acme::issued(&db, domain.as_str()).await?.and_then(|issued| issued.next);
            let next =
                next.with_context(|| format!("no next key waits: `kernoid acme next-key {domain}` makes one"))?;
            if !force {
                let dns = kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS: {error}"))?;
                let published = dane::published(&dns, domain.as_str())
                    .await
                    .context("whether TLSA records are published (--force does not look)")?;
                if !published.records.is_empty() && !published.usable.accepts_key(&next.public_key) {
                    bail!(
                        "_25._tcp.{domain} has TLSA records, and none names the next key: mail servers that check DANE \
                         would deliver nothing. Publish `{}` first, or use --force",
                        dane::record_of_key(&next.public_key)
                    );
                }
            }
            acme::use_next_key(&db, domain.as_str()).await?;
            println!(
                "the worker orders a certificate with the next key within the hour; `kernoid acme status` says when it is \
                 done. Remove the TLSA record of the key before it only then"
            );
            Ok(())
        }
    }
}

async fn acme_status(config: &Config) -> error::Result<()> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    for state in kernoid_server::acme::status(&db).await? {
        let certificate = state.not_after.map_or_else(|| "no certificate".to_owned(), |end| format!("until {end}"));
        let failed = state.last_error.map(|error| {
            let next = state.next_attempt_at.map(|t| t.to_string()).unwrap_or_default();
            format!("  – {} failed attempt(s), next {next}: {error}", state.attempts)
        });
        println!("{:<40} {certificate}{}", state.domain, failed.unwrap_or_default());
        // A chain that cannot be read is no reason to leave out the other domains.
        if let Ok(Some(next)) = acme::issued(&db, &state.domain).await.map(|issued| issued.and_then(|it| it.next)) {
            let when = if next.wanted { "used with the next order" } else { "waits" };
            println!("{:<40} next key since {}, {when}", "", next.since);
        }
    }
    Ok(())
}
