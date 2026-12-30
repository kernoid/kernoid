// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid keys`, `signing-key`, `saml-key` and `acme`: tenant keys and the main key, the keys an instance signs
//! with, certificates.

use kernoid_config::Config;
use kernoid_platform::privacy::Privacy;
use kernoid_runtime::error::{self, Context};
use kernoid_server::rewrap;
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

/// How often the worker looks for certificates to order or renew.
pub(crate) async fn acme_status(config: &Config) -> error::Result<()> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    for state in kernoid_server::acme::status(&db).await? {
        let certificate = state.not_after.map_or_else(|| "no certificate".to_owned(), |end| format!("until {end}"));
        let failed = state.last_error.map(|error| {
            let next = state.next_attempt_at.map(|t| t.to_string()).unwrap_or_default();
            format!("  – {} failed attempt(s), next {next}: {error}", state.attempts)
        });
        println!("{:<40} {certificate}{}", state.domain, failed.unwrap_or_default());
    }
    Ok(())
}
