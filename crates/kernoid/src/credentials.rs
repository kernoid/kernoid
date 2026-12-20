// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid credentials`: the instance's keys and trust configurations, a tenant's purposes and credential types,
//! offers and issued credentials (KPR 0022, 12) – what the REST and GraphQL administration does, for the operator.
//! Settings are JSON files in the form of the REST API's bodies.

use std::path::PathBuf;

use clap::Subcommand;
use kernoid_accounts::InstanceInfo;
use kernoid_config::{
    Config,
    error::{self, Context},
};
use kernoid_passport::credentials::{
    config::{PurposeSettings, TrustSettings, TypeSettings},
    keys::KeyPurpose,
};
use uuid::Uuid;

use super::{OPERATOR, identity, oidc};

#[derive(Debug, Subcommand)]
pub(crate) enum CredentialsCommand {
    /// The instance's keys: `access` signs requests to wallets, `issuing` credentials and status lists.
    Keys {
        instance: Uuid,
    },
    /// Add a key, not active yet.
    AddKey {
        instance: Uuid,
        /// `access` or `issuing`.
        purpose: String,
    },
    /// Print a certificate request (PEM) for a key, for the operator's certification authority.
    KeyRequest {
        instance: Uuid,
        key: Uuid,
    },
    /// Set the certificate chain of a key from a PEM file, leaf first.
    ImportChain {
        instance: Uuid,
        key: Uuid,
        file: PathBuf,
    },
    /// Make a key the active one of its purpose.
    ActivateKey {
        instance: Uuid,
        key: Uuid,
    },
    /// Remove a key that is not active.
    RemoveKey {
        instance: Uuid,
        key: Uuid,
    },
    /// The instance's trust configurations.
    Trust {
        instance: Uuid,
    },
    /// Add a trust configuration from a JSON file (`name`, `format`, `credential_type`, `anchors`, `subject_claims`).
    AddTrust {
        instance: Uuid,
        file: PathBuf,
    },
    RemoveTrust {
        instance: Uuid,
        id: Uuid,
    },
    /// A tenant's purposes.
    Purposes {
        tenant: Uuid,
    },
    /// Add a purpose from a JSON file (`name`, `use`, `query`, `trust`).
    AddPurpose {
        tenant: Uuid,
        file: PathBuf,
    },
    RemovePurpose {
        tenant: Uuid,
        id: Uuid,
    },
    /// A tenant's credential types.
    Types {
        instance: Uuid,
        tenant: Uuid,
    },
    /// Add a credential type from a JSON file (`name`, `title`, `claims`, `formats`, `lifetime_secs`).
    AddType {
        tenant: Uuid,
        file: PathBuf,
    },
    RemoveType {
        tenant: Uuid,
        id: Uuid,
    },
    /// Offer a credential of a type to an account: prints the wallet's link (and the transaction code).
    Offer {
        instance: Uuid,
        tenant: Uuid,
        account: Uuid,
        credential_type: Uuid,
        /// Ask the wallet for a transaction code.
        #[arg(long)]
        tx_code: bool,
    },
    /// The credentials a tenant issued.
    Issued {
        tenant: Uuid,
    },
    /// Revoke (1), suspend (2) or reinstate (0) an issued credential; revoked stays revoked.
    SetStatus {
        tenant: Uuid,
        id: Uuid,
        status: u8,
    },
}

fn json<T: serde::de::DeserializeOwned>(file: &PathBuf) -> error::Result<T> {
    let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("reading {} as JSON", file.display()))
}

async fn instance_info(config: &Config, id: Uuid) -> error::Result<InstanceInfo> {
    identity(config).await?.instances().await?.into_iter().find(|i| i.id == id).context("no such instance")
}

pub(crate) async fn run(config: &Config, command: CredentialsCommand) -> error::Result<()> {
    let oidc = oidc(config).await?;
    match command {
        CredentialsCommand::Keys { instance } => {
            for key in oidc.credential_keys(instance).await? {
                let state = if key.active { "active" } else { "waiting" };
                println!(
                    "{}  {:<7}  {:<7}  {}  {}",
                    key.id,
                    key.purpose.as_str(),
                    state,
                    key.leaf_hash,
                    key.chain.join(" < ")
                );
            }
        }
        CredentialsCommand::AddKey { instance, purpose } => {
            let purpose = KeyPurpose::parse(&purpose).context("the purpose is access or issuing")?;
            let info = instance_info(config, instance).await?;
            oidc.active_credential_key(&info, purpose).await?;
            println!("{}", oidc.add_credential_key(&info, purpose).await?);
        }
        CredentialsCommand::KeyRequest { instance, key } => {
            print!("{}", oidc.credential_key_request(&instance_info(config, instance).await?, key).await?);
        }
        CredentialsCommand::ImportChain { instance, key, file } => {
            let pem = std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            oidc.import_credential_chain(instance, key, &pem).await?;
        }
        CredentialsCommand::ActivateKey { instance, key } => oidc.activate_credential_key(instance, key).await?,
        CredentialsCommand::RemoveKey { instance, key } => oidc.remove_credential_key(instance, key).await?,
        CredentialsCommand::Trust { instance } => {
            for trust in oidc.credential_trusts(instance).await? {
                let s = trust.settings;
                println!("{}  {}  {}  {}", trust.id, s.format, s.credential_type, s.name);
            }
        }
        CredentialsCommand::AddTrust { instance, file } => {
            let settings: TrustSettings = json(&file)?;
            println!("{}", oidc.add_credential_trust(instance, &settings, OPERATOR).await?);
        }
        CredentialsCommand::RemoveTrust { instance, id } => {
            oidc.remove_credential_trust(instance, id, OPERATOR).await?
        }
        CredentialsCommand::Purposes { tenant } => {
            for purpose in oidc.credential_purposes(tenant).await? {
                println!("{}  {:<5}  {}", purpose.id, purpose.settings.use_.as_str(), purpose.settings.name);
            }
        }
        CredentialsCommand::AddPurpose { tenant, file } => {
            let settings: PurposeSettings = json(&file)?;
            println!("{}", oidc.add_credential_purpose(tenant, &settings, OPERATOR).await?);
        }
        CredentialsCommand::RemovePurpose { tenant, id } => {
            oidc.remove_credential_purpose(tenant, id, OPERATOR).await?
        }
        CredentialsCommand::Types { instance, tenant } => {
            let instance = instance_info(config, instance).await?;
            for kind in oidc.credential_types(tenant).await? {
                let vct = oidc.vct(&instance, tenant, &kind.settings.name);
                println!("{}  {}  {}  {}", kind.id, kind.settings.formats.join(","), vct, kind.settings.title);
            }
        }
        CredentialsCommand::AddType { tenant, file } => {
            let settings: TypeSettings = json(&file)?;
            println!("{}", oidc.add_credential_type(tenant, &settings, OPERATOR).await?);
        }
        CredentialsCommand::RemoveType { tenant, id } => oidc.remove_credential_type(tenant, id, OPERATOR).await?,
        CredentialsCommand::Offer { instance, tenant, account, credential_type, tx_code } => {
            let instance = instance_info(config, instance).await?;
            let made =
                oidc.make_credential_offer(&instance, tenant, account, credential_type, tx_code, OPERATOR).await?;
            println!("{}", made.uri);
            if let Some(code) = made.tx_code {
                eprintln!("transaction code: {code}");
            }
            eprintln!("valid until {}", made.expires_at);
        }
        CredentialsCommand::Issued { tenant } => {
            for issued in oidc.issued_credentials(tenant, None).await? {
                println!(
                    "{}  {}  {:<9}  status {}  until {}",
                    issued.id, issued.account, issued.format, issued.status, issued.expires_at
                );
            }
        }
        CredentialsCommand::SetStatus { tenant, id, status } => {
            oidc.set_issued_status(tenant, id, status, OPERATOR).await?
        }
    }
    Ok(())
}
