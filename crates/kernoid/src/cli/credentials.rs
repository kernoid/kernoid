// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid credentials`: the instance's keys, trust configurations and status lists, a tenant's issuer settings,
//! purposes and credential types, offers, waiting requests and issued credentials, and accounts' links (KPR 0022, 12)
//! – what the REST and GraphQL administration does, for the operator. Settings are JSON files in the form of the
//! passport's settings (the REST API's bodies without `id`).

use std::path::PathBuf;

use kernoid_accounts::InstanceInfo;
use kernoid_config::{
    Config,
    error::{self, Context},
};
use kernoid_passport::credentials::{
    authorization::IssuerSettings,
    config::{PurposeSettings, TrustSettings, TypeSettings},
    keys::KeyPurpose,
};
use uuid::Uuid;

use super::{OPERATOR, identity, oidc};

kernoid_base::commands! {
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
        /// Replace a trust configuration from a JSON file.
        ChangeTrust {
            instance: Uuid,
            id: Uuid,
            file: PathBuf,
        },
        RemoveTrust {
            instance: Uuid,
            id: Uuid,
        },
        /// Read a trust configuration's trusted list again now.
        RefreshTrust {
            instance: Uuid,
            id: Uuid,
        },
        /// A tenant's issuer settings as JSON (`wallet_attestation`, `attesters`).
        Issuer {
            tenant: Uuid,
        },
        /// Set a tenant's issuer settings from a JSON file.
        SetIssuer {
            tenant: Uuid,
            file: PathBuf,
        },
        /// A tenant's purposes.
        Purposes {
            tenant: Uuid,
        },
        /// Add a purpose from a JSON file (`name`, `use`, `query`, `trust`, optionally `registration_certificate` and
        /// `registrar_dataset`).
        AddPurpose {
            tenant: Uuid,
            file: PathBuf,
        },
        /// Replace a purpose from a JSON file.
        ChangePurpose {
            tenant: Uuid,
            id: Uuid,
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
        /// Add a credential type from a JSON file (`name`, `title`, `claims`, `formats`, `lifetime_secs`, optionally
        /// `approval`).
        AddType {
            tenant: Uuid,
            file: PathBuf,
        },
        /// Replace a credential type from a JSON file.
        ChangeType {
            tenant: Uuid,
            id: Uuid,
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
        /// A tenant's offers.
        Offers {
            tenant: Uuid,
            /// Only those to this account.
            #[arg(long)]
            account: Option<Uuid>,
        },
        /// Withdraw an offer that was not redeemed.
        WithdrawOffer {
            tenant: Uuid,
            id: Uuid,
        },
        /// Requests of types that need approval.
        Deferred {
            tenant: Uuid,
        },
        /// Approve a waiting request: the wallet fetches its credentials.
        Approve {
            tenant: Uuid,
            id: Uuid,
        },
        /// Decline a waiting request.
        Decline {
            tenant: Uuid,
            id: Uuid,
        },
        /// The credentials a tenant issued.
        Issued {
            tenant: Uuid,
            /// Only those of this account.
            #[arg(long)]
            account: Option<Uuid>,
        },
        /// Revoke (1), suspend (2) or reinstate (0) an issued credential; revoked stays revoked.
        SetStatus {
            tenant: Uuid,
            id: Uuid,
            status: u8,
        },
        /// The instance's status lists.
        StatusLists {
            instance: Uuid,
        },
        /// The credentials linked to an account for logging in.
        Links {
            account: Uuid,
        },
        /// Remove a credential's link to an account.
        Unlink {
            account: Uuid,
            link: Uuid,
        },
    }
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
        CredentialsCommand::ChangeTrust { instance, id, file } => {
            let settings: TrustSettings = json(&file)?;
            oidc.change_credential_trust(instance, id, &settings, OPERATOR).await?
        }
        CredentialsCommand::RemoveTrust { instance, id } => {
            oidc.remove_credential_trust(instance, id, OPERATOR).await?
        }
        CredentialsCommand::RefreshTrust { instance, id } => {
            oidc.refresh_trusted_list(instance, id).await?;
            let trust = oidc.credential_trust(instance, id).await?;
            if let Some(list) = trust.list {
                println!("{} anchors from {} lists", list.anchors.len(), list.lists);
                if let Some(error) = list.error {
                    eprintln!("last error: {error}");
                }
            }
        }
        CredentialsCommand::Issuer { tenant } => {
            let settings = oidc.credential_issuer_settings(tenant).await?;
            println!("{}", serde_json::to_string_pretty(&settings).context("writing JSON")?);
        }
        CredentialsCommand::SetIssuer { tenant, file } => {
            let settings: IssuerSettings = json(&file)?;
            oidc.set_credential_issuer_settings(tenant, &settings, OPERATOR).await?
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
        CredentialsCommand::ChangePurpose { tenant, id, file } => {
            let settings: PurposeSettings = json(&file)?;
            oidc.change_credential_purpose(tenant, id, &settings, OPERATOR).await?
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
        CredentialsCommand::ChangeType { tenant, id, file } => {
            let settings: TypeSettings = json(&file)?;
            oidc.change_credential_type(tenant, id, &settings, OPERATOR).await?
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
        CredentialsCommand::Offers { tenant, account } => {
            for offer in oidc.credential_offers(tenant, account).await? {
                let state = if offer.withdrawn {
                    "withdrawn"
                } else if offer.redeemed_at.is_some() {
                    "redeemed"
                } else {
                    "open"
                };
                println!(
                    "{}  {}  {}  {:<9}  until {}",
                    offer.id, offer.account, offer.credential_type, state, offer.expires_at
                );
            }
        }
        CredentialsCommand::WithdrawOffer { tenant, id } => {
            oidc.withdraw_credential_offer(tenant, id, OPERATOR).await?
        }
        CredentialsCommand::Deferred { tenant } => {
            for request in oidc.deferred_requests(tenant, None).await? {
                println!(
                    "{}  {}  {}  {:<9}  {:<8}  {} credential(s)  until {}",
                    request.id,
                    request.account,
                    request.credential_type,
                    request.format,
                    request.state,
                    request.count,
                    request.expires_at
                );
            }
        }
        CredentialsCommand::Approve { tenant, id } => oidc.decide_deferred(tenant, id, true).await?,
        CredentialsCommand::Decline { tenant, id } => oidc.decide_deferred(tenant, id, false).await?,
        CredentialsCommand::Issued { tenant, account } => {
            for issued in oidc.issued_credentials(tenant, account).await? {
                println!(
                    "{}  {}  {:<9}  status {}  until {}",
                    issued.id, issued.account, issued.format, issued.status, issued.expires_at
                );
            }
        }
        CredentialsCommand::SetStatus { tenant, id, status } => {
            oidc.set_issued_status(tenant, id, status, OPERATOR).await?
        }
        CredentialsCommand::StatusLists { instance } => {
            for list in oidc.status_lists(&instance_info(config, instance).await?).await? {
                println!("{}  {}/{}  {}  {}", list.id, list.used, list.size, list.updated_at, list.uri);
            }
        }
        CredentialsCommand::Links { account } => {
            for link in oidc.credential_links(account).await? {
                println!(
                    "{}  {}  {}  {}",
                    link.id,
                    link.trust,
                    link.trust_name.as_deref().unwrap_or("-"),
                    link.created_at
                );
            }
        }
        CredentialsCommand::Unlink { account, link } => oidc.unlink_credential(account, link, OPERATOR).await?,
    }
    Ok(())
}
