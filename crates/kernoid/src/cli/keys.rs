// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid keys`, `signing-key`, `saml-key` and `acme`: tenant keys and the main key, the keys an instance signs
//! with, certificates.

use kernoid_accounts::Identity;
use kernoid_config::{
    Config,
    error::{self, Context},
};
use kernoid_passport::Oidc;
use kernoid_platform::privacy::Privacy;
use kernoid_store::{TenantKeys, events::EventStore};
use uuid::Uuid;

use super::{OPERATOR, identity, main_keys, oidc};

kernoid_base::commands! {
    pub(crate) enum KeysCommand {
        /// Count the tenant keys by the main key that wraps them.
        Status,
        /// Add a tenant's next key; new content is encrypted with it, older content stays readable.
        Rotate {
            /// The tenant's id.
            tenant: Uuid,
        },
        /// Wrap every tenant key with the current main key (after changing it); runs as the owner (database.migrate_url).
        Rewrap,
    }
}

kernoid_base::commands! {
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

kernoid_base::commands! {
    pub(crate) enum SamlKeyCommand {
        List {
            instance: Uuid,
        },
        /// Start a change: a new key, in the metadata at once, signing only once activated.
        Add {
            instance: Uuid,
        },
        /// Sign with the waiting key from now on; the key active so far leaves the metadata.
        Activate {
            instance: Uuid,
            id: Uuid,
        },
    }
}

kernoid_base::commands! {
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
            let status = kernoid_store::wrap_status(&db, &main_keys).await?;
            println!("tenant keys wrapped with the current main key: {}", status.current);
            println!("                      with a previous main key: {}", status.previous);
            println!("                          with an unknown key: {}", status.unknown);
        }
        KeysCommand::Rotate { tenant } => {
            let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
            let number = TenantKeys::with_main_keys(db, main_keys).rotate(tenant).await?;
            println!("tenant {tenant}: key {number} is current");
        }
        KeysCommand::Rewrap => {
            let owner = kernoid_store::connect_owner(&config.database).await.context("connecting as the owner")?;
            let count = kernoid_store::rewrap(&owner, &main_keys).await?;
            println!("rewrapped {count} tenant keys with the current main key");
            let identity = Identity::with_secrets(EventStore::new(owner.clone()), main_keys.clone());
            println!(
                "sealed {} webhooks' secrets again with the current main key",
                identity.webhooks()?.seal_again().await?
            );
            let keys = std::sync::Arc::new(TenantKeys::with_main_keys(owner.clone(), main_keys.clone()));
            let blobs = kernoid_store::BlobStore::open(&config.blob, keys, owner.clone())?;
            let privacy = Privacy::new(EventStore::new(owner.clone()), main_keys.clone()).with_blobs(blobs);
            println!("sealed {} secrets of privacy again with the current main key", privacy.rewrap().await?);
            let oidc = Oidc::new(EventStore::new(owner), main_keys, config.http.public_scheme.as_str())
                .public_port(config.http.public_port);
            println!("sealed {} signing keys again with the current main key", oidc.rewrap_signing_keys().await?);
        }
    }
    Ok(())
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

pub(crate) async fn saml_key(config: &Config, command: SamlKeyCommand) -> error::Result<()> {
    let oidc = oidc(config).await?;
    match command {
        SamlKeyCommand::List { instance } => {
            for key in oidc.saml_keys(instance).await? {
                println!("{}  {:<7}  since {}  {}", key.id, key.state, key.state_since, key.fingerprint);
            }
        }
        SamlKeyCommand::Add { instance } => {
            let info = identity(config)
                .await?
                .instances()
                .await?
                .into_iter()
                .find(|info| info.id == instance)
                .context("no such instance")?;
            println!("{}", oidc.add_saml_key(&info).await?);
        }
        SamlKeyCommand::Activate { instance, id } => oidc.activate_saml_key(instance, id).await?,
    }
    Ok(())
}

/// How often the worker looks for certificates to order or renew.
pub(crate) async fn acme_status(config: &Config) -> error::Result<()> {
    let db = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    for state in kernoid_server::acme::status(&db).await? {
        let certificate = state.not_after.map_or_else(|| "no certificate".to_owned(), |end| format!("until {end}"));
        print!("{:<40} {certificate}", state.domain);
        if let Some(error) = state.last_error {
            print!(
                "  – {} failed attempt(s), next {}: {error}",
                state.attempts,
                state.next_attempt_at.map(|t| t.to_string()).unwrap_or_default()
            );
        }
        println!();
    }
    Ok(())
}
