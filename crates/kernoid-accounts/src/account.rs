// SPDX-License-Identifier: AGPL-3.0-or-later
//! The account: a login, a mailbox and an owner of calendars and files at once (KPR 0001). Its login name is its
//! primary address; aliases are further addresses. Every address is on a domain the tenant has verified and belongs
//! to one account in the whole installation. Accounts are owned by their tenant.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_store::events::{
    Error, Event, EventStore, InlineFuture,
    aggregate::{Aggregate, DomainEvent},
    inline,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use kernoid_store::policies::Policies;

use crate::{
    Address, AtMember, Identity, IdentityError, Result,
    app_login::AppLogins,
    contact,
    page::{Page, Paged},
    password, password_link,
    role::Principal,
    services::{Service, ServiceState},
    tenant::Tenant,
    valid_name,
};

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum AccountEvent {
    #[serde(rename = "account.added")]
    Added { address: Address, display_name: String, services: Vec<Service> },
    #[serde(rename = "account.renamed")]
    Renamed { display_name: String },
    /// The language of the emails kernoid writes to the account (`language`); `None` for the tenant's.
    #[serde(rename = "account.language_set")]
    LanguageSet { language: Option<String> },
    #[serde(rename = "account.alias_added")]
    AliasAdded { address: Address },
    #[serde(rename = "account.alias_removed")]
    AliasRemoved { address: Address },
    /// An alias becomes the primary address (the login name); the former primary address becomes an alias.
    #[serde(rename = "account.primary_address_changed")]
    PrimaryAddressChanged { address: Address },
    /// The hash itself is a credential, kept in `account_passwords`, never in an event; with what stayed logged in, if
    /// whoever changed their own wanted that.
    #[serde(rename = "account.password_changed")]
    PasswordChanged(Option<Keep>),
    /// A one-time link to set the password was made (`password_link`); its token is a credential and not in the event.
    #[serde(rename = "account.password_link_made")]
    PasswordLinkMade { expires_at: Timestamp },
    /// The account can no longer log in.
    #[serde(rename = "account.deactivated")]
    Deactivated,
    #[serde(rename = "account.reactivated")]
    Reactivated,
    /// The account's data is kept but not used until a request on it is decided (KPR 0020): it cannot log in. Apart
    /// from `account.deactivated`, which an administrator takes back.
    #[serde(rename = "account.restricted")]
    Restricted,
    /// The restriction ended; `active`: the account logs in again – unless an administrator deactivated it.
    #[serde(rename = "account.restriction_lifted")]
    RestrictionLifted { active: bool },
    /// TOTP set up and confirmed; the secret is in `account_totp`, sealed.
    #[serde(rename = "account.totp_enabled")]
    TotpEnabled,
    #[serde(rename = "account.totp_removed")]
    TotpRemoved,
    /// A passkey registered; its public key is in `account_passkeys`.
    #[serde(rename = "account.passkey_added")]
    PasskeyAdded { id: Uuid, name: String },
    #[serde(rename = "account.passkey_removed")]
    PasskeyRemoved { id: Uuid },
    /// New recovery codes replace all earlier ones; the codes are in `account_recovery_codes`, hashed.
    #[serde(rename = "account.recovery_codes_generated")]
    RecoveryCodesGenerated { count: u32 },
    #[serde(rename = "account.recovery_codes_removed")]
    RecoveryCodesRemoved,
    /// An identity at an external identity provider (its `sub`) logs in as this account.
    #[serde(rename = "account.link_added")]
    LinkAdded { idp: Uuid, subject: String },
    #[serde(rename = "account.link_removed")]
    LinkRemoved { idp: Uuid, subject: String },
    /// The identifier a directory knows the account by (SCIM `externalId`).
    #[serde(rename = "account.external_id_set")]
    ExternalIdSet { external_id: Option<String> },
    /// The account agreed that an application may have these scopes (replacing an earlier consent to it).
    #[serde(rename = "account.consent_granted")]
    ConsentGranted { application: Uuid, scopes: Vec<String> },
    #[serde(rename = "account.consent_revoked")]
    ConsentRevoked { application: Uuid },
    /// Logins of an application that kept their tokens ended (`app_login`): one, or all with a new password.
    #[serde(rename = "account.app_logins_ended")]
    AppLoginsEnded { application: Uuid, count: u32 },
    /// How many bytes the account's emails may take; none for no limit (KPR 0002, 8).
    #[serde(rename = "account.mail_quota_set")]
    MailQuotaSet { bytes: Option<u64> },
    /// How many bytes the account's files may take; none for the tenant's default (KPR 0005, 13).
    #[serde(rename = "account.files_quota_set")]
    FilesQuotaSet { bytes: Option<u64> },
    /// An app password for a mail program; its hash is in `account_app_passwords`.
    #[serde(rename = "account.app_password_added")]
    AppPasswordAdded { id: Uuid, name: String },
    #[serde(rename = "account.app_password_removed")]
    AppPasswordRemoved { id: Uuid },
    /// A shared mailbox (KPR 0002, 12.1): an account nobody logs in as.
    #[serde(rename = "account.shared_added")]
    SharedAdded { address: Address, display_name: String },
    /// Access to the account's mail (KPR 0002, 12.2): to the whole store or one mailbox, replacing an earlier grant
    /// to the same grantee there.
    #[serde(rename = "account.mail_access_set")]
    MailAccessSet { grantee: Principal, mailbox: Option<Uuid>, rights: String, send_as: bool },
    #[serde(rename = "account.mail_access_removed")]
    MailAccessRemoved { grantee: Principal, mailbox: Option<Uuid> },
    /// Access to one of the account's calendars or address books (KPR 0004, 9), replacing an earlier grant to the
    /// same grantee there.
    #[serde(rename = "account.collection_access_set")]
    CollectionAccessSet { grantee: Principal, collection_type: String, collection: Uuid, level: String },
    #[serde(rename = "account.collection_access_removed")]
    CollectionAccessRemoved { grantee: Principal, collection: Uuid },
    /// A drive of the tenant (KPR 0005, 12): an account that holds files, without a login and without an address.
    #[serde(rename = "account.drive_added")]
    DriveAdded { display_name: String },
    /// A service account (KPR 0023, 5): software acting on its own, logging in only with its secrets.
    #[serde(rename = "account.service_added")]
    ServiceAdded { display_name: String },
    /// A secret of a service account; the secret itself is only in `service_secrets`, as its hash.
    #[serde(rename = "account.service_secret_added")]
    ServiceSecretAdded { id: Uuid, expires_at: Option<jiff::Timestamp> },
    #[serde(rename = "account.service_secret_removed")]
    ServiceSecretRemoved { id: Uuid },
    /// Access to the account's files (KPR 0005, 11): to one directory and what lies below it, or to the whole store,
    /// replacing an earlier grant to the same grantee there. Rights are letters of `randws`.
    #[serde(rename = "account.file_access_set")]
    FileAccessSet { grantee: Principal, node: Option<Uuid>, rights: String },
    #[serde(rename = "account.file_access_removed")]
    FileAccessRemoved { grantee: Principal, node: Option<Uuid> },
    /// An administrator made a directory in a drive (KPR 0005, 12), by its id: its name is data, not an event.
    #[serde(rename = "account.directory_added")]
    DirectoryAdded { node: Uuid },
    /// A link to one of the account's files or directories for people without an account (KPR 0005, 11.3); its token
    /// and password are not in the event.
    #[serde(rename = "account.file_link_added")]
    FileLinkAdded {
        id: Uuid,
        node: Uuid,
        expires_at: Option<Timestamp>,
        password: bool,
        /// What the link lets people do.
        read: bool,
        add: bool,
        /// Links made before there was a choice may.
        #[serde(default = "yes")]
        download: bool,
    },
    #[serde(rename = "account.file_link_removed")]
    FileLinkRemoved { id: Uuid },
    /// An account without a native address (KPR 0003, 1): for logins – and files, if granted – only.
    #[serde(rename = "account.external_added")]
    ExternalAdded { display_name: String, services: Vec<Service> },
    /// A login name of its own, unique in the instance (KPR 0003, 2); `None` removes it.
    #[serde(rename = "account.username_set")]
    UsernameSet { username: Option<String> },
    /// The contact address, of any domain; a verified one is a login and unique in the instance.
    #[serde(rename = "account.email_set")]
    EmailSet { email: Option<String>, verified: bool },
    /// A service waits for an administrator (KPR 0003, 4).
    #[serde(rename = "account.service_requested")]
    ServiceRequested { service: Service },
    #[serde(rename = "account.service_granted")]
    ServiceGranted { service: Service },
    #[serde(rename = "account.service_revoked")]
    ServiceRevoked { service: Service },
    /// An OpenPGP key made by the account's client (KPR 0006, 4); the public key and the protected copies of its
    /// secret key are in `openpgp_keys` and `openpgp_key_copies`. Any earlier key in use is retired in the same command.
    /// `login`: what whoever added it was logged in with.
    #[serde(rename = "account.openpgp_key_added")]
    OpenPgpKeyAdded {
        fingerprint: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login: Option<crate::openpgp::KeyLogin>,
    },
    /// The key decrypts what was encrypted to it; nothing is encrypted to it again.
    #[serde(rename = "account.openpgp_key_retired")]
    OpenPgpKeyRetired {
        fingerprint: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login: Option<crate::openpgp::KeyLogin>,
    },
    /// A protected copy of the key's secret key, added or replaced (`label`: `recovery`, `tenant`, `passkey:…`, …).
    #[serde(rename = "account.openpgp_key_copy_set")]
    OpenPgpKeyCopySet { fingerprint: String, label: String },
    #[serde(rename = "account.openpgp_key_copy_removed")]
    OpenPgpKeyCopyRemoved { fingerprint: String, label: String },
    /// Mail encrypted to the account's key on arrival (KPR 0006, 5.1).
    #[serde(rename = "account.mail_e2e_set")]
    MailE2eSet {
        on: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login: Option<crate::openpgp::KeyLogin>,
    },
    /// The account's personal data was erased (KPR 0020, 2.3): it cannot log in, its addresses, logins, links and
    /// credentials are gone and its name is empty; what earlier events said of it reads as erased once its subject
    /// key is destroyed. The account's id stays, so that what refers to it does not break.
    #[serde(rename = "account.erased")]
    Erased,
    /// A drive was removed with the grants on it (KPR 0005, 12); what it still held is destroyed after this. Its id
    /// stays, so that what refers to it does not break.
    #[serde(rename = "account.removed")]
    Removed,
}

/// The members of account events that name or identify a person (KPR 0020, 2.3): sealed under the account's subject
/// key, so that erasing the account makes them unreadable while the events stay.
pub const ERASABLE: &[(&str, &[&str])] = &[
    ("account.added", &["address", "display_name"]),
    ("account.renamed", &["display_name"]),
    ("account.alias_added", &["address"]),
    ("account.alias_removed", &["address"]),
    ("account.primary_address_changed", &["address"]),
    ("account.shared_added", &["address", "display_name"]),
    ("account.external_added", &["display_name"]),
    ("account.username_set", &["username"]),
    ("account.email_set", &["email"]),
    ("account.link_added", &["subject"]),
    ("account.link_removed", &["subject"]),
    ("account.external_id_set", &["external_id"]),
    ("account.passkey_added", &["name"]),
    ("account.app_password_added", &["name"]),
];

/// What a shared mailbox always has (KPR 0003, 4).
const SHARED_SERVICES: [Service; 2] = [Service::Mail, Service::Calendars];

/// What an erased address reads as: an address that can never be anyone's (`.invalid`, RFC 2606).
pub const ERASED_ADDRESS: &str = "erased@erased.invalid";

impl DomainEvent for AccountEvent {
    fn erasable(event_type: &str) -> &'static [&'static str] {
        ERASABLE.iter().find(|(t, _)| *t == event_type).map(|(_, members)| *members).unwrap_or(&[])
    }

    fn erased(_event_type: &str, member: &str) -> serde_json::Value {
        match member {
            "address" => serde_json::Value::String(ERASED_ADDRESS.into()),
            "username" | "email" | "external_id" => serde_json::Value::Null,
            _ => serde_json::Value::String(String::new()),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Account {
    pub exists: bool,
    pub display_name: String,
    pub language: Option<String>,
    pub primary: Option<Address>,
    pub aliases: BTreeSet<Address>,
    /// Neither deactivated nor restricted.
    pub active: bool,
    pub deactivated: bool,
    pub restricted: bool,
    pub has_password: bool,
    pub totp: bool,
    pub passkeys: BTreeSet<Uuid>,
    pub recovery_codes: bool,
    /// External identities: (identity provider, subject).
    pub links: BTreeSet<(Uuid, String)>,
    pub external_id: Option<String>,
    /// Applications the account consented to, with the scopes.
    pub consents: BTreeMap<Uuid, Vec<String>>,
    pub mail_quota: Option<u64>,
    pub files_quota: Option<u64>,
    pub app_passwords: BTreeSet<Uuid>,
    /// A shared mailbox: no login of any kind.
    pub shared: bool,
    /// A drive (KPR 0005, 12): files only, no login of any kind, no address.
    pub drive: bool,
    /// A service account (KPR 0023, 5): logs in only with its secrets.
    pub service: bool,
    pub service_secrets: BTreeSet<Uuid>,
    /// Grants on the account's files: (grantee, directory or the whole store) → rights.
    pub file_access: BTreeMap<(Principal, Option<Uuid>), String>,
    /// Links to the account's files.
    pub file_links: BTreeSet<Uuid>,
    /// Grants on the account's mail: (grantee, mailbox) → (rights, send as).
    pub mail_access: BTreeMap<(Principal, Option<Uuid>), (String, bool)>,
    /// Grants on the account's calendars and address books: (grantee, collection) → level.
    pub collection_access: BTreeMap<(Principal, Uuid), String>,
    pub services: BTreeMap<Service, ServiceState>,
    pub username: Option<String>,
    /// The contact address and whether it is verified.
    pub email: Option<(String, bool)>,
    /// OpenPGP keys by fingerprint: whether retired.
    pub openpgp_keys: BTreeMap<String, bool>,
    /// Protected copies: (fingerprint, label).
    pub openpgp_copies: BTreeSet<(String, String)>,
    pub mail_e2e: bool,
    pub removed: bool,
}

impl Account {
    /// What removes every app password of the account.
    pub(crate) fn no_app_passwords(&self) -> impl Iterator<Item = AccountEvent> {
        self.app_passwords.iter().map(|id| AccountEvent::AppPasswordRemoved { id: *id })
    }

    pub(crate) fn has_address(&self, address: &Address) -> bool {
        self.primary.as_ref() == Some(address) || self.aliases.contains(address)
    }

    /// What deactivating or reactivating it means: a restriction is apart from that and outlasts both.
    fn activation(&self, active: bool) -> Vec<AccountEvent> {
        match (self.deactivated, active) {
            (false, false) => vec![AccountEvent::Deactivated],
            (true, true) if self.restricted => vec![AccountEvent::Reactivated, AccountEvent::Restricted],
            (true, true) => vec![AccountEvent::Reactivated],
            _ => Vec::new(),
        }
    }
}

impl Aggregate for Account {
    const TYPE: &'static str = "account";
    type Event = AccountEvent;

    fn apply(&mut self, event: AccountEvent) {
        match event {
            AccountEvent::Added { address, display_name, services } => {
                *self = Self {
                    exists: true,
                    display_name,
                    primary: Some(address),
                    active: true,
                    services: services.into_iter().map(|service| (service, ServiceState::On)).collect(),
                    ..Self::default()
                };
            }
            AccountEvent::ExternalAdded { display_name, services } => {
                *self = Self {
                    exists: true,
                    display_name,
                    active: true,
                    services: services.into_iter().map(|service| (service, ServiceState::On)).collect(),
                    ..Self::default()
                };
            }
            AccountEvent::UsernameSet { username } => self.username = username,
            AccountEvent::EmailSet { email, verified } => self.email = email.map(|email| (email, verified)),
            AccountEvent::ServiceRequested { service } => {
                self.services.insert(service, ServiceState::Requested);
            }
            AccountEvent::ServiceGranted { service } => {
                self.services.insert(service, ServiceState::On);
            }
            AccountEvent::ServiceRevoked { service } => {
                self.services.remove(&service);
            }
            AccountEvent::OpenPgpKeyAdded { fingerprint, .. } => {
                self.openpgp_keys.insert(fingerprint, false);
            }
            AccountEvent::OpenPgpKeyRetired { fingerprint, .. } => {
                self.openpgp_keys.insert(fingerprint, true);
            }
            AccountEvent::OpenPgpKeyCopySet { fingerprint, label } => {
                self.openpgp_copies.insert((fingerprint, label));
            }
            AccountEvent::OpenPgpKeyCopyRemoved { fingerprint, label } => {
                self.openpgp_copies.remove(&(fingerprint, label));
            }
            AccountEvent::MailE2eSet { on, .. } => self.mail_e2e = on,
            AccountEvent::Erased => {
                self.active = false;
                self.deactivated = true;
                self.removed = true;
                self.display_name.clear();
                self.primary = None;
                self.aliases.clear();
                self.username = None;
                self.email = None;
                self.links.clear();
                self.external_id = None;
                self.has_password = false;
                self.totp = false;
                self.passkeys.clear();
                self.recovery_codes = false;
                self.app_passwords.clear();
                self.service_secrets.clear();
                self.consents.clear();
                self.services.clear();
                self.mail_access.clear();
                self.file_access.clear();
                self.file_links.clear();
                self.collection_access.clear();
                self.openpgp_keys.clear();
                self.openpgp_copies.clear();
                self.mail_e2e = false;
            }
            AccountEvent::Removed => {
                self.active = false;
                self.removed = true;
                self.file_access.clear();
                self.file_links.clear();
            }
            AccountEvent::Renamed { display_name } => self.display_name = display_name,
            AccountEvent::LanguageSet { language } => self.language = language,
            AccountEvent::AliasAdded { address } => {
                self.aliases.insert(address);
            }
            AccountEvent::AliasRemoved { address } => {
                self.aliases.remove(&address);
            }
            AccountEvent::PrimaryAddressChanged { address } => {
                self.aliases.remove(&address);
                if let Some(former) = self.primary.replace(address) {
                    self.aliases.insert(former);
                }
            }
            AccountEvent::PasswordChanged(_) => self.has_password = true,
            AccountEvent::PasswordLinkMade { .. } => {}
            AccountEvent::Deactivated => {
                self.deactivated = true;
                self.active = false;
            }
            // Where a restriction stays, it follows as an event of its own.
            AccountEvent::Reactivated => {
                self.deactivated = false;
                self.restricted = false;
                self.active = true;
            }
            AccountEvent::Restricted => {
                self.restricted = true;
                self.active = false;
            }
            AccountEvent::RestrictionLifted { active } => {
                self.restricted = false;
                self.active = active;
            }
            AccountEvent::TotpEnabled => self.totp = true,
            AccountEvent::TotpRemoved => self.totp = false,
            AccountEvent::PasskeyAdded { id, .. } => {
                self.passkeys.insert(id);
            }
            AccountEvent::PasskeyRemoved { id } => {
                self.passkeys.remove(&id);
            }
            AccountEvent::RecoveryCodesGenerated { .. } => self.recovery_codes = true,
            AccountEvent::RecoveryCodesRemoved => self.recovery_codes = false,
            AccountEvent::LinkAdded { idp, subject } => {
                self.links.insert((idp, subject));
            }
            AccountEvent::LinkRemoved { idp, subject } => {
                self.links.remove(&(idp, subject));
            }
            AccountEvent::ExternalIdSet { external_id } => self.external_id = external_id,
            AccountEvent::ConsentGranted { application, scopes } => {
                self.consents.insert(application, scopes);
            }
            AccountEvent::ConsentRevoked { application } => {
                self.consents.remove(&application);
            }
            AccountEvent::AppLoginsEnded { .. } => {}
            AccountEvent::MailQuotaSet { bytes } => self.mail_quota = bytes,
            AccountEvent::FilesQuotaSet { bytes } => self.files_quota = bytes,
            AccountEvent::AppPasswordAdded { id, .. } => {
                self.app_passwords.insert(id);
            }
            AccountEvent::AppPasswordRemoved { id } => {
                self.app_passwords.remove(&id);
            }
            AccountEvent::SharedAdded { address, display_name } => {
                *self = Self {
                    exists: true,
                    display_name,
                    primary: Some(address),
                    active: true,
                    shared: true,
                    services: SHARED_SERVICES.map(|service| (service, ServiceState::On)).into(),
                    ..Self::default()
                };
            }
            AccountEvent::MailAccessSet { grantee, mailbox, rights, send_as } => {
                self.mail_access.insert((grantee, mailbox), (rights, send_as));
            }
            AccountEvent::MailAccessRemoved { grantee, mailbox } => {
                self.mail_access.remove(&(grantee, mailbox));
            }
            AccountEvent::CollectionAccessSet { grantee, collection, level, .. } => {
                self.collection_access.insert((grantee, collection), level);
            }
            AccountEvent::CollectionAccessRemoved { grantee, collection } => {
                self.collection_access.remove(&(grantee, collection));
            }
            AccountEvent::DriveAdded { display_name } => {
                *self = Self {
                    exists: true,
                    display_name,
                    active: true,
                    drive: true,
                    services: BTreeMap::from([(Service::Files, ServiceState::On)]),
                    ..Self::default()
                };
            }
            AccountEvent::ServiceAdded { display_name } => {
                *self = Self { exists: true, display_name, active: true, service: true, ..Self::default() };
            }
            AccountEvent::ServiceSecretAdded { id, .. } => {
                self.service_secrets.insert(id);
            }
            AccountEvent::ServiceSecretRemoved { id } => {
                self.service_secrets.remove(&id);
            }
            AccountEvent::FileAccessSet { grantee, node, rights } => {
                self.file_access.insert((grantee, node), rights);
            }
            AccountEvent::FileAccessRemoved { grantee, node } => {
                self.file_access.remove(&(grantee, node));
            }
            AccountEvent::DirectoryAdded { .. } => {}
            AccountEvent::FileLinkAdded { id, .. } => {
                self.file_links.insert(id);
            }
            AccountEvent::FileLinkRemoved { id } => {
                self.file_links.remove(&id);
            }
        }
    }
}

/// Keeps `accounts` and `addresses` current, in the transaction of the events.
pub(crate) async fn project(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let tenant = event.owner;
        let id = Uuid::parse_str(&event.aggregate.aggregate_id).map_err(|error| Error::Decode {
            event_type: event.event_type.clone(),
            revision: event.revision,
            message: format!("account id: {error}"),
        })?;
        let happened = AccountEvent::decode(&event.event_type, event.revision, event.payload.clone())?;
        // A login may end with it: what is open with one – streams, push subscriptions – looks again.
        if matches!(
            happened,
            AccountEvent::PasswordChanged(_)
                | AccountEvent::AppPasswordRemoved { .. }
                | AccountEvent::TotpEnabled
                | AccountEvent::PasskeyAdded { .. }
                | AccountEvent::Deactivated
                | AccountEvent::Restricted
                | AccountEvent::ServiceRevoked { .. }
                | AccountEvent::Erased
        ) {
            kernoid_store::feed::publish(&mut *connection, id).await?;
        }
        match happened {
            AccountEvent::Added { address, display_name, services } => {
                sqlx::query!(
                    "INSERT INTO accounts (id, tenant_id, display_name, primary_address) VALUES ($1, $2, $3, $4)",
                    id,
                    tenant,
                    display_name,
                    address.as_str(),
                )
                .execute(&mut *connection)
                .await?;
                insert_address(connection, tenant, id, &address, true).await?;
                for service in services {
                    set_service(connection, id, service, Some(ServiceState::On)).await?;
                }
            }
            AccountEvent::ExternalAdded { display_name, services } => {
                sqlx::query!(
                    "INSERT INTO accounts (id, tenant_id, display_name) VALUES ($1, $2, $3)",
                    id,
                    tenant,
                    display_name,
                )
                .execute(&mut *connection)
                .await?;
                for service in services {
                    set_service(connection, id, service, Some(ServiceState::On)).await?;
                }
            }
            AccountEvent::UsernameSet { username } => {
                sqlx::query!("UPDATE accounts SET username = $2 WHERE id = $1", id, username)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!("DELETE FROM account_usernames WHERE account_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
                if let Some(username) = username {
                    sqlx::query!(
                        "INSERT INTO account_usernames (instance_id, username, account_id)
                         SELECT instance_id, $2, $1 FROM tenants WHERE id = $3",
                        id,
                        username,
                        tenant,
                    )
                    .execute(&mut *connection)
                    .await?;
                }
            }
            AccountEvent::EmailSet { email, verified } => {
                password_link::remove(connection, id).await?;
                contact::remove(connection, id).await?;
                sqlx::query!("UPDATE accounts SET email = $2, email_verified = $3 WHERE id = $1", id, email, verified)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!("DELETE FROM account_emails WHERE account_id = $1", id).execute(&mut *connection).await?;
                if let Some(email) = email.filter(|_| verified) {
                    sqlx::query!(
                        "INSERT INTO account_emails (instance_id, email, account_id)
                         SELECT instance_id, $2, $1 FROM tenants WHERE id = $3",
                        id,
                        email,
                        tenant,
                    )
                    .execute(&mut *connection)
                    .await?;
                }
            }
            AccountEvent::ServiceRequested { service } => {
                set_service(connection, id, service, Some(ServiceState::Requested)).await?;
            }
            AccountEvent::ServiceGranted { service } => {
                set_service(connection, id, service, Some(ServiceState::On)).await?;
            }
            AccountEvent::ServiceRevoked { service } => {
                set_service(connection, id, service, None).await?;
            }
            // Keys and copies are written by the command, which holds their bytes.
            AccountEvent::OpenPgpKeyAdded { .. } | AccountEvent::OpenPgpKeyCopySet { .. } => {}
            AccountEvent::OpenPgpKeyRetired { fingerprint, .. } => {
                sqlx::query!(
                    "UPDATE openpgp_keys SET retired_at = coalesce(retired_at, now())
                     WHERE fingerprint = $1 AND account_id = $2",
                    fingerprint,
                    id,
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::OpenPgpKeyCopyRemoved { fingerprint, label } => {
                sqlx::query!(
                    "DELETE FROM openpgp_key_copies c USING openpgp_keys k
                     WHERE c.fingerprint = k.fingerprint AND k.account_id = $1 AND c.fingerprint = $2 AND c.label = $3",
                    id,
                    fingerprint,
                    label,
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::Erased => erase_rows(connection, id).await?,
            AccountEvent::MailE2eSet { on, .. } => {
                sqlx::query!("UPDATE accounts SET mail_e2e = $2 WHERE id = $1", id, on)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::Renamed { display_name } => {
                sqlx::query!("UPDATE accounts SET display_name = $2 WHERE id = $1", id, display_name)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::LanguageSet { language } => {
                sqlx::query!("UPDATE accounts SET language = $2 WHERE id = $1", id, language)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::AliasAdded { address } => insert_address(connection, tenant, id, &address, false).await?,
            AccountEvent::AliasRemoved { address } => {
                sqlx::query!("DELETE FROM addresses WHERE address = $1 AND account_id = $2", address.as_str(), id)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::PrimaryAddressChanged { address } => {
                // Unset first: one primary address per account (addresses_one_primary).
                sqlx::query!("UPDATE addresses SET is_primary = false WHERE account_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!(
                    "UPDATE addresses SET is_primary = true WHERE account_id = $1 AND address = $2",
                    id,
                    address.as_str(),
                )
                .execute(&mut *connection)
                .await?;
                sqlx::query!("UPDATE accounts SET primary_address = $2 WHERE id = $1", id, address.as_str())
                    .execute(&mut *connection)
                    .await?;
            }
            // Links to set a password end with whatever they rest on.
            AccountEvent::PasswordChanged(_) => password_link::remove(connection, id).await?,
            AccountEvent::PasswordLinkMade { .. } => {}
            // Beside the event, which only says what `app_login` did.
            AccountEvent::AppLoginsEnded { .. } => {}
            AccountEvent::Deactivated | AccountEvent::Restricted => {
                password_link::remove(connection, id).await?;
                // A service account's tokens; its secrets log in again once it is active.
                sqlx::query!(
                    "DELETE FROM service_admin_tokens
                     WHERE secret_id IN (SELECT id FROM service_secrets WHERE account_id = $1)",
                    id,
                )
                .execute(&mut *connection)
                .await?;
                // And those of its wallets, with the codes that would become some.
                sqlx::query!("DELETE FROM credential_access_tokens WHERE account_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query!("DELETE FROM credential_authorizations WHERE account_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
                // Not when the transaction began: a token may have been issued while it waited (`hold_active`).
                sqlx::query!(
                    "UPDATE accounts SET active = false, deactivated_at = clock_timestamp() WHERE id = $1",
                    id,
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::Reactivated | AccountEvent::RestrictionLifted { active: true } => {
                sqlx::query!("UPDATE accounts SET active = true WHERE id = $1", id).execute(&mut *connection).await?;
            }
            AccountEvent::RestrictionLifted { active: false } => {}
            // Enabling, adding and generating are written by the command, which holds the secret, key or codes.
            AccountEvent::TotpEnabled
            | AccountEvent::PasskeyAdded { .. }
            | AccountEvent::AppPasswordAdded { .. }
            | AccountEvent::RecoveryCodesGenerated { .. } => {}
            AccountEvent::AppPasswordRemoved { id: app_password } => {
                sqlx::query!("DELETE FROM account_app_passwords WHERE id = $1 AND account_id = $2", app_password, id)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::RecoveryCodesRemoved => {
                sqlx::query!("DELETE FROM account_recovery_codes WHERE account_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::TotpRemoved => {
                sqlx::query!("DELETE FROM account_totp WHERE account_id = $1", id).execute(&mut *connection).await?;
            }
            AccountEvent::PasskeyRemoved { id: passkey } => {
                sqlx::query!("DELETE FROM account_passkeys WHERE id = $1 AND account_id = $2", passkey, id)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::LinkAdded { idp, subject } => {
                sqlx::query!(
                    "INSERT INTO account_links (idp_id, subject, account_id) VALUES ($1, $2, $3)",
                    idp,
                    subject,
                    id,
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::ExternalIdSet { external_id } => {
                sqlx::query!("UPDATE accounts SET external_id = $2 WHERE id = $1", id, external_id)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::ConsentGranted { application, scopes } => {
                sqlx::query!(
                    "INSERT INTO consents (account_id, application_id, scopes, granted_at) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (account_id, application_id) DO UPDATE SET scopes = $3, granted_at = $4",
                    id,
                    application,
                    &scopes,
                    event.created_at.to_sqlx(),
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::ConsentRevoked { application } => {
                sqlx::query!("DELETE FROM consents WHERE account_id = $1 AND application_id = $2", id, application)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::LinkRemoved { idp, subject } => {
                sqlx::query!(
                    "DELETE FROM account_links WHERE idp_id = $1 AND subject = $2 AND account_id = $3",
                    idp,
                    subject,
                    id,
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::MailQuotaSet { bytes } => {
                let bytes = bytes.map(|bytes| i64::try_from(bytes).unwrap_or(i64::MAX));
                sqlx::query!("UPDATE accounts SET mail_quota = $2 WHERE id = $1", id, bytes)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::FilesQuotaSet { bytes } => {
                let bytes = bytes.map(|bytes| i64::try_from(bytes).unwrap_or(i64::MAX));
                sqlx::query!("UPDATE accounts SET files_quota = $2 WHERE id = $1", id, bytes)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::SharedAdded { address, display_name } => {
                sqlx::query!(
                    "INSERT INTO accounts (id, tenant_id, display_name, primary_address, kind)
                     VALUES ($1, $2, $3, $4, 'shared')",
                    id,
                    tenant,
                    display_name,
                    address.as_str(),
                )
                .execute(&mut *connection)
                .await?;
                insert_address(connection, tenant, id, &address, true).await?;
                for service in SHARED_SERVICES {
                    set_service(connection, id, service, Some(ServiceState::On)).await?;
                }
            }
            AccountEvent::MailAccessSet { grantee, mailbox, rights, send_as } => {
                let (account, group) = match grantee {
                    Principal::Account(account) => (Some(account), None),
                    Principal::Group(group) => (None, Some(group)),
                };
                sqlx::query!(
                    "DELETE FROM mail_access WHERE owner_id = $1 AND mailbox_id IS NOT DISTINCT FROM $2
                     AND grantee_account IS NOT DISTINCT FROM $3 AND grantee_group IS NOT DISTINCT FROM $4",
                    id,
                    mailbox,
                    account,
                    group,
                )
                .execute(&mut *connection)
                .await?;
                sqlx::query!(
                    "INSERT INTO mail_access (owner_id, mailbox_id, grantee_account, grantee_group, rights, send_as, granted_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    id,
                    mailbox,
                    account,
                    group,
                    rights,
                    send_as,
                    event.created_at.to_sqlx(),
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::MailAccessRemoved { grantee, mailbox } => {
                let (account, group) = match grantee {
                    Principal::Account(account) => (Some(account), None),
                    Principal::Group(group) => (None, Some(group)),
                };
                sqlx::query!(
                    "DELETE FROM mail_access WHERE owner_id = $1 AND mailbox_id IS NOT DISTINCT FROM $2
                     AND grantee_account IS NOT DISTINCT FROM $3 AND grantee_group IS NOT DISTINCT FROM $4",
                    id,
                    mailbox,
                    account,
                    group,
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::CollectionAccessSet { grantee, collection_type, collection, level } => {
                let (account, group) = match grantee {
                    Principal::Account(account) => (Some(account), None),
                    Principal::Group(group) => (None, Some(group)),
                };
                sqlx::query!(
                    "DELETE FROM collection_access WHERE collection_id = $1
                     AND grantee_account IS NOT DISTINCT FROM $2 AND grantee_group IS NOT DISTINCT FROM $3",
                    collection,
                    account,
                    group,
                )
                .execute(&mut *connection)
                .await?;
                sqlx::query!(
                    "INSERT INTO collection_access
                         (owner_id, collection_type, collection_id, grantee_account, grantee_group, level, granted_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    id,
                    collection_type,
                    collection,
                    account,
                    group,
                    level,
                    event.created_at.to_sqlx(),
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::CollectionAccessRemoved { grantee, collection } => {
                let (account, group) = match grantee {
                    Principal::Account(account) => (Some(account), None),
                    Principal::Group(group) => (None, Some(group)),
                };
                sqlx::query!(
                    "DELETE FROM collection_access WHERE collection_id = $1
                     AND grantee_account IS NOT DISTINCT FROM $2 AND grantee_group IS NOT DISTINCT FROM $3",
                    collection,
                    account,
                    group,
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::DriveAdded { display_name } => {
                sqlx::query!(
                    "INSERT INTO accounts (id, tenant_id, display_name, kind) VALUES ($1, $2, $3, 'drive')",
                    id,
                    tenant,
                    display_name,
                )
                .execute(&mut *connection)
                .await?;
                set_service(connection, id, Service::Files, Some(ServiceState::On)).await?;
            }
            AccountEvent::ServiceAdded { display_name } => {
                sqlx::query!(
                    "INSERT INTO accounts (id, tenant_id, display_name, kind) VALUES ($1, $2, $3, 'service')",
                    id,
                    tenant,
                    display_name,
                )
                .execute(&mut *connection)
                .await?;
            }
            // Adding is written by the command, which holds the secret.
            AccountEvent::ServiceSecretAdded { .. } => {}
            AccountEvent::ServiceSecretRemoved { id: secret } => {
                sqlx::query!("DELETE FROM service_secrets WHERE id = $1 AND account_id = $2", secret, id)
                    .execute(&mut *connection)
                    .await?;
            }
            AccountEvent::FileAccessSet { grantee, node, rights } => {
                let (account, group) = match grantee {
                    Principal::Account(account) => (Some(account), None),
                    Principal::Group(group) => (None, Some(group)),
                };
                sqlx::query!(
                    "DELETE FROM file_access WHERE owner_id = $1 AND node_id IS NOT DISTINCT FROM $2
                     AND grantee_account IS NOT DISTINCT FROM $3 AND grantee_group IS NOT DISTINCT FROM $4",
                    id,
                    node,
                    account,
                    group,
                )
                .execute(&mut *connection)
                .await?;
                sqlx::query!(
                    "INSERT INTO file_access (owner_id, node_id, grantee_account, grantee_group, rights, granted_at)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    id,
                    node,
                    account,
                    group,
                    rights,
                    event.created_at.to_sqlx(),
                )
                .execute(&mut *connection)
                .await?;
            }
            AccountEvent::FileAccessRemoved { grantee, node } => {
                let (account, group) = match grantee {
                    Principal::Account(account) => (Some(account), None),
                    Principal::Group(group) => (None, Some(group)),
                };
                sqlx::query!(
                    "DELETE FROM file_access WHERE owner_id = $1 AND node_id IS NOT DISTINCT FROM $2
                     AND grantee_account IS NOT DISTINCT FROM $3 AND grantee_group IS NOT DISTINCT FROM $4",
                    id,
                    node,
                    account,
                    group,
                )
                .execute(&mut *connection)
                .await?;
            }
            // Made by the command, in this transaction.
            AccountEvent::DirectoryAdded { .. } => {}
            AccountEvent::Removed => {
                sqlx::query!(
                    "UPDATE accounts SET active = false, removed_at = $2 WHERE id = $1",
                    id,
                    event.created_at.to_sqlx(),
                )
                .execute(&mut *connection)
                .await?;
                sqlx::query!("DELETE FROM file_access WHERE owner_id = $1", id).execute(&mut *connection).await?;
                sqlx::query!("DELETE FROM file_links WHERE owner_id = $1", id).execute(&mut *connection).await?;
                sqlx::query!("DELETE FROM policies WHERE place_kind = 'store' AND place_id = $1", id)
                    .execute(&mut *connection)
                    .await?;
            }
            // The row – with the token – is written by the command (`file_link`).
            AccountEvent::FileLinkAdded { .. } => {}
            AccountEvent::FileLinkRemoved { id: link } => {
                sqlx::query!("DELETE FROM file_links WHERE id = $1", link).execute(&mut *connection).await?;
            }
        }
    }
    Ok(())
}

async fn set_service(
    connection: &mut PgConnection,
    account: Uuid,
    service: Service,
    state: Option<ServiceState>,
) -> std::result::Result<(), Error> {
    match state {
        Some(state) => {
            sqlx::query!(
                "INSERT INTO account_services (account_id, service, state) VALUES ($1, $2, $3)
                 ON CONFLICT (account_id, service) DO UPDATE SET state = $3",
                account,
                service.as_str(),
                state.as_str(),
            )
            .execute(&mut *connection)
            .await?;
        }
        None => {
            sqlx::query!(
                "DELETE FROM account_services WHERE account_id = $1 AND service = $2",
                account,
                service.as_str()
            )
            .execute(&mut *connection)
            .await?;
        }
    }
    Ok(())
}

/// Before an address is given to an account or group: its domain is still the tenant's and stays so until the
/// transaction ends, and it is not where another account proved to receive mail – whoever got such an address would
/// receive that account's messages, codes for a new password among them.
pub(crate) async fn hold_domain(
    connection: &mut PgConnection,
    tenant: Uuid,
    account: Option<Uuid>,
    address: &Address,
) -> std::result::Result<(), Error> {
    let domain = address.domain();
    let held = sqlx::query_scalar!(
        r#"SELECT 1 AS "held!" FROM tenant_domains WHERE tenant_id = $1 AND domain = $2 AND verified FOR SHARE"#,
        tenant,
        domain.as_str(),
    )
    .fetch_optional(&mut *connection)
    .await?;
    if held.is_none() {
        return Err(Error::Refused(Box::new(IdentityError::Refused(format!(
            "{domain} is not a verified domain of the tenant"
        )))));
    }
    let contact = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM account_emails e JOIN tenants t ON t.instance_id = e.instance_id
                          WHERE t.id = $1 AND e.email = $2 AND e.account_id IS DISTINCT FROM $3) AS "taken!""#,
        tenant,
        address.as_str(),
        account,
    )
    .fetch_one(&mut *connection)
    .await?;
    if contact {
        return Err(Error::Refused(Box::new(IdentityError::Exists("an account with this address"))));
    }
    Ok(())
}

async fn insert_address(
    connection: &mut PgConnection,
    tenant: Uuid,
    account: Uuid,
    address: &Address,
    primary: bool,
) -> std::result::Result<(), Error> {
    hold_domain(connection, tenant, Some(account), address).await?;
    let domain = address.domain();
    sqlx::query!(
        "INSERT INTO addresses (address, tenant_id, account_id, is_primary, domain) VALUES ($1, $2, $3, $4, $5)",
        address.as_str(),
        tenant,
        account,
        primary,
        domain.as_str(),
    )
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// An account as lookups return it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub instance: Uuid,
    pub tenant: Uuid,
    pub id: Uuid,
    pub display_name: String,
    /// The login name to show: the primary address, else the username, else the contact address (KPR 0003, 2).
    pub address: String,
    /// It has a primary address on a domain of its tenant (KPR 0003, 1).
    pub native: bool,
    pub active: bool,
    /// A shared mailbox (KPR 0002, 12.1).
    pub shared: bool,
    /// A drive (KPR 0005, 12): a file store of the tenant.
    pub drive: bool,
    /// A service account (KPR 0023, 5).
    pub service: bool,
    /// Erased, or a drive that was removed.
    pub removed: bool,
}

pub(crate) fn existing(account: &Account) -> Result<()> {
    if account.exists && !account.removed { Ok(()) } else { Err(IdentityError::NotFound("the account")) }
}

/// Credentials only for accounts people log in as – not for shared mailboxes (KPR 0002, 12.1) or drives (KPR 0005,
/// 12).
pub(crate) fn with_login(account: &Account) -> Result<()> {
    if account.shared {
        Err(IdentityError::Refused("nobody logs in as a shared mailbox".into()))
    } else if account.drive {
        Err(IdentityError::Refused("nobody logs in as a drive".into()))
    } else if account.service {
        Err(IdentityError::Refused("a service account logs in only with its secrets".into()))
    } else {
        Ok(())
    }
}

/// The address must be on a domain the tenant has verified.
pub(crate) fn on_verified_domain(tenant: &Tenant, address: &Address) -> Result<()> {
    match tenant.domains.get(&address.domain()) {
        Some(domain) if domain.verified => Ok(()),
        _ => Err(IdentityError::Refused(format!("{} is not a verified domain of the tenant", address.domain()))),
    }
}

/// What `account.erased` does to the read models: personal data, logins and credentials of the account go, and with
/// them what others gave it – memberships, roles, grants – and what it gave others of its own. Rows of others that only
/// name the account by its id (the messages it sent, the groups it made) stay.
async fn erase_rows(connection: &mut PgConnection, id: Uuid) -> std::result::Result<(), Error> {
    // The picture's object goes with its row.
    let picture = sqlx::query!("SELECT tenant_id, version FROM account_avatars WHERE account_id = $1", id)
        .fetch_optional(&mut *connection)
        .await?;
    if let Some(picture) = picture {
        let key = format!("avatars/{id}/{}", picture.version);
        kernoid_store::garbage::mark_now(&mut *connection, picture.tenant_id, &key).await?;
    }
    sqlx::query!(
        "UPDATE accounts SET active = false, display_name = '', primary_address = NULL, username = NULL,
                email = NULL, email_verified = false, external_id = NULL, language = NULL, mail_e2e = false,
                removed_at = coalesce(removed_at, now())
         WHERE id = $1",
        id,
    )
    .execute(&mut *connection)
    .await?;
    password_link::remove(connection, id).await?;
    contact::remove(connection, id).await?;
    // Its names and the ways to log in.
    sqlx::query!("DELETE FROM addresses WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_usernames WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_emails WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_links WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_passwords WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_totp WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_passkeys WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_recovery_codes WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_app_passwords WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM service_secrets WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_avatars WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM account_services WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM policies WHERE place_kind = 'store' AND place_id = $1", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM known_devices WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM openpgp_key_copies WHERE fingerprint IN (SELECT fingerprint FROM openpgp_keys WHERE account_id = $1)", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM openpgp_keys WHERE account_id = $1", id).execute(&mut *connection).await?;
    // Sessions and what hangs on them: their rows stay a day (`clean_up`), without where they came from.
    sqlx::query!("DELETE FROM idp_sessions WHERE session_id IN (SELECT id FROM sessions WHERE account_id = $1)", id)
        .execute(&mut *connection)
        .await?;
    // What SAML applications know it by, and logouts on their way there.
    sqlx::query!(
        "DELETE FROM saml_app_sessions WHERE session_id IN (SELECT id FROM sessions WHERE account_id = $1)",
        id
    )
    .execute(&mut *connection)
    .await?;
    sqlx::query!(
        "DELETE FROM saml_logout_notices WHERE session_id IN (SELECT id FROM sessions WHERE account_id = $1)",
        id
    )
    .execute(&mut *connection)
    .await?;
    sqlx::query!(
        "DELETE FROM saml_app_logouts WHERE sessions && ARRAY(SELECT id FROM sessions WHERE account_id = $1)",
        id
    )
    .execute(&mut *connection)
    .await?;
    sqlx::query!("DELETE FROM saml_name_ids WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!(
        "UPDATE sessions SET terminated_at = coalesce(terminated_at, now()), client_address = NULL, user_agent = NULL
         WHERE account_id = $1",
        id,
    )
    .execute(&mut *connection)
    .await?;
    sqlx::query!("DELETE FROM webauthn_challenges WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM idp_logins WHERE account_id = $1 OR link_account = $1 OR proposal_account = $1", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM push_subscriptions WHERE account_id = $1", id).execute(&mut *connection).await?;
    // What the devices of others were last told of its stores.
    sqlx::query!(
        "UPDATE push_subscriptions SET sent = sent - $1::text WHERE jsonb_exists(sent, $1::text)",
        id.to_string()
    )
    .execute(&mut *connection)
    .await?;
    // The logins of its apps; what they were made with is forgotten at once, the rest of them with their tokens.
    sqlx::query!(
        "UPDATE auth_requests SET user_agent = NULL
         WHERE session_id IN (SELECT id FROM sessions WHERE account_id = $1)
            OR id IN (SELECT family FROM refresh_tokens WHERE account_id = $1)",
        id,
    )
    .execute(&mut *connection)
    .await?;
    sqlx::query!("DELETE FROM refresh_tokens WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM access_tokens WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM authorization_codes WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM consents WHERE account_id = $1", id).execute(&mut *connection).await?;
    // Digital credentials: the way to them and what waits for a wallet. What was issued stays recorded by the
    // account's id, for its entry in the status list says that it is revoked.
    sqlx::query!("DELETE FROM credential_access_tokens WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM credential_authorizations WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM credential_deferred WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM credential_offers WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM credential_links WHERE account_id = $1", id).execute(&mut *connection).await?;
    // What it may, as a member and by itself.
    sqlx::query!("DELETE FROM group_members WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM scim_target_assignments WHERE principal_kind = 'account' AND principal_id = $1", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM role_assignments WHERE principal_kind = 'account' AND principal_id = $1", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM instance_role_assignments WHERE principal_kind = 'account' AND principal_id = $1", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM project_authorizations WHERE principal_kind = 'account' AND principal_id = $1", id)
        .execute(&mut *connection)
        .await?;
    // Grants to it on the stores of others, and to others on its own.
    sqlx::query!("DELETE FROM mail_access WHERE owner_id = $1 OR grantee_account = $1", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM collection_access WHERE owner_id = $1 OR grantee_account = $1", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM file_access WHERE owner_id = $1 OR grantee_account = $1", id)
        .execute(&mut *connection)
        .await?;
    sqlx::query!("DELETE FROM file_links WHERE owner_id = $1", id).execute(&mut *connection).await?;
    // Keys of others' vaults and encrypted collections, wrapped for it.
    sqlx::query!("DELETE FROM file_vault_keys WHERE account_id = $1", id).execute(&mut *connection).await?;
    sqlx::query!("DELETE FROM collection_keys WHERE account_id = $1", id).execute(&mut *connection).await?;
    Ok(())
}

/// Runs password hashing off the async threads.
pub(crate) async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.expect("hashing does not panic")
}

/// What [`Identity::update_account`] changes, all at once or nothing; what is `None` stays.
#[derive(Clone, Default)]
pub struct AccountUpdate {
    pub display_name: Option<String>,
    /// The new login name: one of the account's aliases.
    pub primary_address: Option<Address>,
    /// Whether [`primary_address`](Self::primary_address) may also be an address the account does not have yet.
    pub new_address: bool,
    pub external_id: Option<Option<String>>,
    pub active: Option<bool>,
    pub password: Option<String>,
    pub files_quota: Option<Option<u64>>,
    /// Further addresses, on verified domains of the tenant; those the account has already stay as they are.
    pub add_aliases: Vec<Address>,
    /// A new username, for an account without an address of its own – where it is the login name.
    pub username: Option<String>,
}

impl std::fmt::Debug for AccountUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountUpdate")
            .field("display_name", &self.display_name)
            .field("primary_address", &self.primary_address)
            .field("new_address", &self.new_address)
            .field("external_id", &self.external_id)
            .field("active", &self.active)
            .field("files_quota", &self.files_quota)
            .field("add_aliases", &self.add_aliases)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

impl AccountUpdate {
    /// Whether it changes how someone gets into the account, or keeps them out.
    pub fn touches_access(&self) -> bool {
        self.primary_address.is_some()
            || self.active.is_some()
            || self.password.is_some()
            || !self.add_aliases.is_empty()
            || self.username.is_some()
    }
}

/// An account to create in one command ([`Identity::create_account`]): with everything, or not at all.
#[derive(Clone, Default)]
pub struct NewAccount<'a> {
    pub display_name: &'a str,
    /// The primary address; without one, the account is external (KPR 0003, 1).
    pub address: Option<&'a Address>,
    pub aliases: Vec<Address>,
    /// The contact address, and whether it is confirmed.
    pub email: Option<(&'a Address, bool)>,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
    pub external_id: Option<&'a str>,
    /// Created, but not to be used until someone activates it.
    pub inactive: bool,
}

impl std::fmt::Debug for NewAccount<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAccount")
            .field("display_name", &self.display_name)
            .field("address", &self.address)
            .field("aliases", &self.aliases)
            .field("email", &self.email)
            .field("username", &self.username)
            .field("external_id", &self.external_id)
            .field("inactive", &self.inactive)
            .finish_non_exhaustive()
    }
}

/// What somebody who changes their own password keeps logged in; by default nothing but the session it is changed in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keep {
    /// The logins of applications (`app_login`).
    #[serde(default)]
    pub app_logins: bool,
    /// The app passwords, with which mail programs and other devices log in.
    #[serde(default)]
    pub app_passwords: bool,
}

/// What a change of an account ends in its transaction: its sessions but for `except`, and with `app_logins` those of
/// applications.
struct Ends {
    store: EventStore,
    instance: Uuid,
    tenant: Uuid,
    except: Option<Uuid>,
    app_logins: bool,
    creator: String,
}

/// The projection, and the hash of a new password beside it. `link` is the hash of the one-time link used for it, which
/// must still be there: a link works once, however many use it at the same moment. `ends` are the sessions that end with
/// the change – after the password's row is written, which a login under way holds until its session is there.
fn storing_password(
    account: Uuid,
    hash: Option<String>,
    link: Option<Vec<u8>>,
    ends: Option<Ends>,
) -> impl for<'c> Fn(&'c mut PgConnection, &'c [Event]) -> InlineFuture<'c> + Send + Sync {
    inline(move |connection, events| {
        let (hash, link) = (hash.clone(), link.clone());
        let ends = ends.as_ref().map(|ends| Ends { store: ends.store.clone(), creator: ends.creator.clone(), ..*ends });
        Box::pin(async move {
            // Before the projection, which ends every link of the account.
            if let Some(link) = link {
                password_link::consume(connection, &link).await?;
            }
            project(connection, events).await?;
            if let Some(hash) = hash {
                sqlx::query!(
                    "INSERT INTO account_passwords (account_id, hash) VALUES ($1, $2)
                     ON CONFLICT (account_id) DO UPDATE SET hash = excluded.hash, changed_at = now()",
                    account,
                    hash,
                )
                .execute(&mut *connection)
                .await?;
            }
            if let Some(Ends { store, instance, tenant, except, app_logins, creator }) = ends {
                let owner = (instance, tenant);
                // First, while the logins bound to a session still count as good.
                if app_logins {
                    let which = AppLogins::of(account);
                    crate::app_login::end(&store, connection, owner, which, account, &creator).await?;
                }
                crate::session::end_sessions(&store, connection, owner, account, except, &creator).await?;
            }
            Ok(())
        }) as InlineFuture<'_>
    })
}

impl Identity {
    /// Changes several things of an account in one command: they take effect together or not at all. A new password and
    /// deactivating the account end its sessions and the logins of its apps with it, a new password its app passwords,
    /// too.
    pub async fn update_account(&self, account: Uuid, change: &AccountUpdate, creator: &str) -> Result<()> {
        self.change_account(account, change, false, creator).await
    }

    /// The same; `administered`: reactivating a restricted account is refused, for no administrator lifts a restriction
    /// here.
    pub(crate) async fn change_account(
        &self,
        account: Uuid,
        change: &AccountUpdate,
        administered: bool,
        creator: &str,
    ) -> Result<()> {
        let display_name = change.display_name.as_deref().map(valid_name).transpose().at("display_name")?;
        let external_id = match &change.external_id {
            Some(external_id) => Some(crate::provisioning::valid_external_id(external_id.as_deref())?),
            None => None,
        };
        let (instance, tenant) = self.account_owner(account).await?;
        let hash = match change.password.clone() {
            Some(password) => {
                let mut rules = self.password_rules_of(account).await?;
                rules.names.extend([&change.display_name, &change.username].into_iter().flatten().cloned());
                Some(blocking(move || rules.hash(&password)).await.at("password")?)
            }
            None => None,
        };
        let username = change.username.as_deref().map(crate::login::valid_username).transpose().at("username")?;
        if username.is_some() || !change.add_aliases.is_empty() {
            let state = self.tenant(instance, tenant).await?.state;
            if username.is_some() && !state.login_policy.usernames {
                return Err(IdentityError::Refused("the tenant does not use usernames".into()).at("username"));
            }
            for address in &change.add_aliases {
                on_verified_domain(&state, address).at("aliases")?;
            }
        }
        let sets_password = hash.is_some();
        let ends = (sets_password || change.active == Some(false)).then(|| self.ends(instance, tenant, None, creator));
        let store = storing_password(account, hash, None, ends);
        let identity = self.under(|c| {
            c.instance = Some(instance);
            if change.active == Some(false) {
                c.keep_admin.get_or_insert_default().insert(tenant);
            }
        });
        let decide = |state: &Account| {
            existing(state)?;
            if administered && change.active == Some(true) && state.restricted {
                let refused = "the account is restricted; it is active again once that ends";
                return Err(IdentityError::Refused(refused.into()).at("active"));
            }
            let mut events = Vec::new();
            if let Some(name) = display_name.as_ref().filter(|name| **name != state.display_name) {
                events.push(AccountEvent::Renamed { display_name: name.clone() });
            }
            if let Some(address) = change.primary_address.as_ref().filter(|new| state.primary.as_ref() != Some(*new)) {
                if !state.aliases.contains(address) {
                    if !change.new_address {
                        return Err(IdentityError::NotFound("the alias").at("primary_address"));
                    }
                    events.push(AccountEvent::AliasAdded { address: address.clone() });
                }
                events.push(AccountEvent::PrimaryAddressChanged { address: address.clone() });
            }
            let known =
                |address: &Address| state.has_address(address) || change.primary_address.as_ref() == Some(address);
            let added = change.add_aliases.iter().filter(|address| !known(address)).collect::<BTreeSet<_>>();
            if !added.is_empty() && state.primary.is_none() && change.primary_address.is_none() {
                return Err(IdentityError::Refused("the account has no address of its own".into()).at("aliases"));
            }
            events.extend(added.into_iter().map(|address| AccountEvent::AliasAdded { address: address.clone() }));
            if let Some(username) = username.as_ref().filter(|new| state.username.as_ref() != Some(*new)) {
                with_login(state).at("username")?;
                if state.primary.is_some() {
                    let refused = "the account logs in with its address";
                    return Err(IdentityError::Refused(refused.into()).at("username"));
                }
                events.push(AccountEvent::UsernameSet { username: Some(username.clone()) });
            }
            if let Some(external_id) = external_id.as_ref().filter(|new| **new != state.external_id) {
                events.push(AccountEvent::ExternalIdSet { external_id: external_id.clone() });
            }
            if let Some(bytes) = change.files_quota.filter(|new| *new != state.files_quota) {
                events.push(AccountEvent::FilesQuotaSet { bytes });
            }
            if sets_password {
                with_login(state).at("password")?;
                events.push(AccountEvent::PasswordChanged(None));
                events.extend(state.no_app_passwords());
            }
            events.extend(change.active.map(|active| state.activation(active)).unwrap_or_default());
            Ok(events)
        };
        identity
            .events
            .execute_with(instance, tenant, &account.to_string(), creator, decide, store)
            .await
            .map(drop)
            .map_err(|error| address_error(error, change.primary_address.as_ref(), "primary_address"))
    }

    fn ends(&self, instance: Uuid, tenant: Uuid, except: Option<Uuid>, creator: &str) -> Ends {
        Ends { store: self.events.clone(), instance, tenant, except, app_logins: true, creator: creator.to_owned() }
    }

    pub(crate) async fn account_command(
        &self,
        instance: Uuid,
        tenant: Uuid,
        account: Uuid,
        creator: &str,
        address: Option<&Address>,
        decide: impl Fn(&Account) -> Result<Vec<AccountEvent>>,
    ) -> Result<()> {
        self.events
            .execute_with(instance, tenant, &account.to_string(), creator, decide, |c, e| Box::pin(project(c, e)))
            .await
            .map(drop)
            .map_err(|error| address_error(error, address, "address"))
    }

    /// The tenant an account belongs to and that tenant's instance.
    pub(crate) async fn account_owner(&self, account: Uuid) -> Result<(Uuid, Uuid)> {
        let row = sqlx::query!(
            "SELECT t.instance_id, a.tenant_id FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1",
            account,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::NotFound("the account"))?;
        Ok((row.instance_id, row.tenant_id))
    }

    /// Creates an account of `tenant` with `address` as its login name; returns its id.
    pub async fn add_account(
        &self,
        tenant: Uuid,
        address: &Address,
        display_name: &str,
        creator: &str,
    ) -> Result<Uuid> {
        self.add_account_with(tenant, address, display_name, None, creator).await
    }

    /// The same, at once with its password: one that is refused leaves no account behind.
    pub async fn add_account_with(
        &self,
        tenant: Uuid,
        address: &Address,
        display_name: &str,
        password: Option<&str>,
        creator: &str,
    ) -> Result<Uuid> {
        let new = NewAccount { display_name, address: Some(address), password, ..NewAccount::default() };
        self.create_account(tenant, &new, creator).await
    }

    /// Creates an account with everything about it in one command: a value that is refused leaves no account behind.
    pub async fn create_account(&self, tenant: Uuid, new: &NewAccount<'_>, creator: &str) -> Result<Uuid> {
        let hash = match new.password.map(str::to_owned) {
            Some(password) => {
                let email = new.email.map(|(email, _)| email.as_str());
                let names = [Some(new.display_name), new.username, email, new.address.map(Address::as_str)];
                let names = names.into_iter().flatten().map(str::to_owned).collect();
                let rules = self.password_rules(tenant, names).await?;
                Some(blocking(move || rules.hash(&password)).await.at("password")?)
            }
            None => None,
        };
        self.create_account_hashed(tenant, new, hash, creator).await
    }

    /// The same with the hash of a password made by [`password::hash`] – for a registration, which hashed it when it
    /// began – in place of the password.
    pub(crate) async fn create_account_hashed(
        &self,
        tenant: Uuid,
        new: &NewAccount<'_>,
        hash: Option<String>,
        creator: &str,
    ) -> Result<Uuid> {
        let display_name = valid_name(new.display_name).at("display_name")?;
        let external_id = crate::provisioning::valid_external_id(new.external_id)?;
        let username = new.username.map(crate::login::valid_username).transpose().at("username")?;
        let instance = self.tenant_instance(tenant).await?;
        let tenant_state = self.tenant(instance, tenant).await?.state;
        if !tenant_state.active {
            return Err(IdentityError::Refused("the tenant is deactivated".into()));
        }
        match new.address {
            Some(address) => on_verified_domain(&tenant_state, address).at("address")?,
            None if !new.aliases.is_empty() => {
                return Err(IdentityError::Refused("the account has no address of its own".into()).at("aliases"));
            }
            None => {}
        }
        for alias in &new.aliases {
            on_verified_domain(&tenant_state, alias).at("aliases")?;
        }
        if username.is_some() && !tenant_state.login_policy.usernames {
            return Err(IdentityError::Refused("the tenant does not use usernames".into()).at("username"));
        }
        if let Some((email, true)) = new.email
            && self.contact_taken(instance, email.as_str(), None).await?
        {
            return Err(IdentityError::Exists("an account with this address").at("email"));
        }
        // The services the tenant's rules give such an account (KPR 0003, 4).
        let start = crate::services::initial(&tenant_state.service_policies, new.address.is_some());
        let sets_password = hash.is_some();
        let id = Uuid::now_v7();
        let decide = |account: &Account| {
            if account.exists {
                return Err(IdentityError::Exists("the account"));
            }
            let mut events = vec![match new.address {
                Some(address) => AccountEvent::Added {
                    address: address.clone(),
                    display_name: display_name.clone(),
                    services: start.on.clone(),
                },
                None => AccountEvent::ExternalAdded { display_name: display_name.clone(), services: start.on.clone() },
            }];
            events.extend(start.requests());
            let aliases: BTreeSet<_> = new.aliases.iter().filter(|alias| Some(*alias) != new.address).collect();
            events.extend(aliases.into_iter().map(|address| AccountEvent::AliasAdded { address: address.clone() }));
            if let Some((email, verified)) = new.email {
                events.push(AccountEvent::EmailSet { email: Some(email.as_str().to_owned()), verified });
            }
            if username.is_some() {
                events.push(AccountEvent::UsernameSet { username: username.clone() });
            }
            if external_id.is_some() {
                events.push(AccountEvent::ExternalIdSet { external_id: external_id.clone() });
            }
            if sets_password {
                events.push(AccountEvent::PasswordChanged(None));
            }
            if new.inactive {
                events.push(AccountEvent::Deactivated);
            }
            Ok(events)
        };
        self.events
            .execute_with(instance, tenant, &id.to_string(), creator, decide, storing_password(id, hash, None, None))
            .await
            .map_err(|error| address_error(error, new.address, "address"))?;
        Ok(id)
    }

    pub async fn rename_account(&self, account: Uuid, display_name: &str, creator: &str) -> Result<()> {
        let display_name = valid_name(display_name).at("display_name")?;
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            existing(state)?;
            Ok(vec![AccountEvent::Renamed { display_name: display_name.clone() }])
        })
        .await
    }

    /// Sets how many bytes the account's emails may take; `None` for no limit. Emails already stored stay, even
    /// over a new, lower quota; only new ones are refused.
    pub async fn set_mail_quota(&self, account: Uuid, bytes: Option<u64>, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            existing(state)?;
            if state.mail_quota == bytes {
                return Ok(vec![]);
            }
            Ok(vec![AccountEvent::MailQuotaSet { bytes }])
        })
        .await
    }

    /// Sets how many bytes the account's files may take; `None` for the tenant's default (KPR 0005, 13). Files
    /// already stored stay, even over a new, lower quota; only more is refused.
    pub async fn set_files_quota(&self, account: Uuid, bytes: Option<u64>, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            existing(state)?;
            if state.files_quota == bytes {
                return Ok(vec![]);
            }
            Ok(vec![AccountEvent::FilesQuotaSet { bytes }])
        })
        .await
    }

    pub async fn add_alias(&self, account: Uuid, address: &Address, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        on_verified_domain(&self.tenant(instance, tenant).await?.state, address).at("address")?;
        self.account_command(instance, tenant, account, creator, Some(address), |state| {
            existing(state)?;
            if state.has_address(address) {
                return Err(IdentityError::Exists("the address").at("address"));
            }
            Ok(vec![AccountEvent::AliasAdded { address: address.clone() }])
        })
        .await
    }

    /// Removes an alias; the primary address cannot be removed – make another address primary first.
    pub async fn remove_alias(&self, account: Uuid, address: &Address, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            existing(state)?;
            if state.primary.as_ref() == Some(address) {
                return Err(IdentityError::Refused("the primary address cannot be removed".into()).at("address"));
            }
            if !state.aliases.contains(address) {
                return Err(IdentityError::NotFound("the alias").at("address"));
            }
            Ok(vec![AccountEvent::AliasRemoved { address: address.clone() }])
        })
        .await
    }

    /// Makes an alias the primary address – the login name; the former primary address stays as an alias.
    pub async fn set_primary_address(&self, account: Uuid, address: &Address, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        self.account_command(instance, tenant, account, creator, None, |state| {
            existing(state)?;
            if state.primary.as_ref() == Some(address) {
                return Ok(Vec::new());
            }
            if !state.aliases.contains(address) {
                return Err(IdentityError::NotFound("the alias").at("address"));
            }
            Ok(vec![AccountEvent::PrimaryAddressChanged { address: address.clone() }])
        })
        .await
    }

    /// Deactivates or reactivates an account; nothing happens if it is already in that state. A restricted account
    /// ([`Self::set_account_restricted`]) stays inactive until the restriction ends. Deactivating it ends its sessions
    /// and the logins of its apps for good.
    pub async fn set_account_active(&self, account: Uuid, active: bool, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        let identity = self.under(|c| {
            c.instance = Some(instance);
            if !active {
                c.keep_admin.get_or_insert_default().insert(tenant);
            }
        });
        let ends = (!active).then(|| self.ends(instance, tenant, None, creator));
        identity
            .events
            .execute_with(
                instance,
                tenant,
                &account.to_string(),
                creator,
                |state: &Account| {
                    existing(state)?;
                    Ok(state.activation(active))
                },
                storing_password(account, None, None, ends),
            )
            .await
            .map(drop)
            .map_err(|error| address_error(error, None, "address"))
    }

    /// Restricts an account while a request on its data is open (KPR 0020), or lifts that. Lifting it leaves an
    /// account inactive that an administrator deactivated, before or meanwhile.
    pub async fn set_account_restricted(&self, account: Uuid, restricted: bool, creator: &str) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        let identity = self.under(|c| {
            c.instance = Some(instance);
            if restricted {
                c.keep_admin.get_or_insert_default().insert(tenant);
            }
        });
        identity
            .account_command(instance, tenant, account, creator, None, |state| {
                existing(state)?;
                Ok(match (state.restricted, restricted) {
                    (false, true) => vec![AccountEvent::Restricted],
                    (true, false) => vec![AccountEvent::RestrictionLifted { active: !state.deactivated }],
                    _ => Vec::new(),
                })
            })
            .await
    }

    /// Whether an administrator (or a directory) deactivated the account – not whether it is restricted.
    pub async fn account_deactivated(&self, account: Uuid) -> Result<bool> {
        let (instance, _) = self.account_owner(account).await?;
        let loaded = self.events.load::<Account>(instance, &account.to_string()).await.map_err(IdentityError::Store)?;
        Ok(loaded.state.deactivated)
    }

    /// What a new password in a tenant has to be, for a person with these names and addresses.
    pub(crate) async fn password_rules(&self, tenant: Uuid, names: Vec<String>) -> Result<password::Rules> {
        Ok(password::Rules::new(&Policies::of_tenant(self.pool(), tenant, None).await?, names))
    }

    /// The same for an account that is there.
    pub(crate) async fn password_rules_of(&self, account: Uuid) -> Result<password::Rules> {
        let row = sqlx::query!(
            r#"SELECT a.tenant_id, a.display_name, a.username, a.email,
                      ARRAY(SELECT address FROM addresses WHERE account_id = a.id) AS "addresses!"
               FROM accounts a WHERE a.id = $1"#,
            account,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(IdentityError::NotFound("the account"))?;
        let mut names = row.addresses;
        names.push(row.display_name);
        names.extend([row.username, row.email].into_iter().flatten());
        self.password_rules(row.tenant_id, names).await
    }

    /// Sets the account's password and ends its sessions, the logins of its apps and its app passwords. The event
    /// records that it changed; the hash goes to `account_passwords` in the same transaction.
    pub async fn set_password(&self, account: Uuid, password: &str, creator: &str) -> Result<()> {
        self.set_password_keeping(account, password, None, Keep::default(), creator).await
    }

    /// The same, but for the session `except`, in which it was changed, and what the person wants to `keep`.
    pub(crate) async fn set_password_keeping(
        &self,
        account: Uuid,
        password: &str,
        except: Option<Uuid>,
        keep: Keep,
        creator: &str,
    ) -> Result<()> {
        let password = password.to_owned();
        let rules = self.password_rules_of(account).await?;
        let hash = blocking(move || rules.hash(&password)).await.at("password")?;
        self.store_password(account, hash, None, except, keep, creator).await
    }

    /// Stores a password's hash, using up the one-time link whose token's hash is given as `link`, and ends the
    /// account's sessions but for `except`, and the logins of its apps and its app passwords unless they are kept.
    pub(crate) async fn store_password(
        &self,
        account: Uuid,
        hash: String,
        link: Option<Vec<u8>>,
        except: Option<Uuid>,
        keep: Keep,
        creator: &str,
    ) -> Result<()> {
        let (instance, tenant) = self.account_owner(account).await?;
        let ends = Ends { app_logins: !keep.app_logins, ..self.ends(instance, tenant, except, creator) };
        let store_hash = storing_password(account, Some(hash), link, Some(ends));
        self.events
            .execute_with(
                instance,
                tenant,
                &account.to_string(),
                creator,
                |state: &Account| {
                    existing(state)?;
                    with_login(state)?;
                    let changed = AccountEvent::PasswordChanged((keep != Keep::default()).then_some(keep));
                    let ended = (!keep.app_passwords).then(|| state.no_app_passwords());
                    Ok(std::iter::once(changed).chain(ended.into_iter().flatten()).collect())
                },
                store_hash,
            )
            .await
            .map(drop)
            .map_err(|error| address_error(error, None, "address"))
    }

    pub async fn account(&self, account: Uuid) -> Result<AccountInfo> {
        self.account_where(None, Some(account)).await?.ok_or(IdentityError::NotFound("the account"))
    }

    /// The account an address – primary or alias – belongs to.
    pub async fn account_by_address(&self, address: &Address) -> Result<Option<AccountInfo>> {
        self.account_where(Some(address), None).await
    }

    async fn account_where(&self, address: Option<&Address>, id: Option<Uuid>) -> Result<Option<AccountInfo>> {
        let row = sqlx::query!(
            r#"SELECT t.instance_id, a.tenant_id, a.id, a.display_name, coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!", a.primary_address IS NOT NULL AS "native!", a.active, a.kind, a.removed_at IS NOT NULL AS "removed!"
             FROM accounts a JOIN tenants t ON t.id = a.tenant_id
             WHERE ($1::text IS NOT NULL AND a.id = (SELECT account_id FROM addresses WHERE address = $1))
                OR ($2::uuid IS NOT NULL AND a.id = $2)"#,
            address.map(Address::as_str),
            id,
        )
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|row| AccountInfo {
            instance: row.instance_id,
            tenant: row.tenant_id,
            id: row.id,
            display_name: row.display_name,
            address: row.primary_address,
            native: row.native,
            active: row.active,
            shared: row.kind == "shared",
            drive: row.kind == "drive",
            service: row.kind == "service",
            removed: row.removed,
        }))
    }

    /// The addresses of an account, each with whether it is the primary one: the primary first, then the aliases.
    pub async fn account_addresses(&self, account: Uuid) -> Result<Vec<(String, bool)>> {
        let rows = sqlx::query!(
            "SELECT address, is_primary FROM addresses WHERE account_id = $1 ORDER BY is_primary DESC, address",
            account
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows.into_iter().map(|row| (row.address, row.is_primary)).collect())
    }

    /// The tenant's accounts by login name.
    pub async fn accounts(&self, tenant: Uuid) -> Result<Vec<AccountInfo>> {
        let mut list = self.accounts_page(tenant, &Page::all()).await?.items;
        list.sort_by(|a, b| a.address.cmp(&b.address));
        Ok(list)
    }

    /// A page of them, in the order of their creation.
    pub async fn accounts_page(&self, tenant: Uuid, page: &Page) -> Result<Paged<AccountInfo>> {
        let rows = sqlx::query!(
            r#"SELECT t.instance_id, a.tenant_id, a.id, a.display_name, coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!", a.primary_address IS NOT NULL AS "native!", a.active, a.kind
             FROM accounts a JOIN tenants t ON t.id = a.tenant_id
             WHERE a.tenant_id = $1 AND a.removed_at IS NULL AND ($2::uuid IS NULL OR a.id > $2) ORDER BY a.id LIMIT $3"#,
            tenant,
            page.after_id()?,
            page.rows(),
        )
        .fetch_all(self.pool())
        .await?;
        let list = rows
            .into_iter()
            .map(|row| AccountInfo {
                instance: row.instance_id,
                tenant: row.tenant_id,
                id: row.id,
                display_name: row.display_name,
                address: row.primary_address,
                native: row.native,
                active: row.active,
                shared: row.kind == "shared",
                drive: row.kind == "drive",
                service: row.kind == "service",
                removed: false,
            })
            .collect();
        Ok(page.of(list, |item| item.id.to_string()))
    }

    /// Checks a login at `instance` with a login name (KPR 0003, 2: an address, a username, a verified contact
    /// address) and a password. Every failure that could tell whether an account exists is the same
    /// `InvalidCredentials`, and takes as long; only after a correct password does the answer say that the account or
    /// its tenant is deactivated. A hash made with older parameters is replaced.
    pub async fn authenticate(&self, instance: Uuid, login: &str, password: &str) -> Result<AccountInfo> {
        let account = self.find_login(instance, login).await?;
        Ok(self.check_password(account, password).await?.0)
    }

    /// The same for an account already found – or not: `None` takes as long as a wrong password. Returns with it when
    /// the password was set.
    pub(crate) async fn check_password(
        &self,
        account: Option<Uuid>,
        password: &str,
    ) -> Result<(AccountInfo, Timestamp)> {
        let row = match account {
            Some(account) => {
                sqlx::query!(
                    r#"SELECT t.instance_id, a.tenant_id, a.id, a.display_name,
                          coalesce(a.primary_address, a.username, a.email, '') AS "primary_address!",
                          a.primary_address IS NOT NULL AS "native!", a.active, a.kind,
                          t.active AS tenant_active, p.hash AS "hash?", p.changed_at AS "changed_at?"
                   FROM accounts a
                   JOIN tenants t ON t.id = a.tenant_id
                   LEFT JOIN account_passwords p ON p.account_id = a.id
                   WHERE a.id = $1"#,
                    account,
                )
                .fetch_optional(self.pool())
                .await?
            }
            None => None,
        };
        let hash = row.as_ref().and_then(|row| row.hash.clone());
        let attempt = password.to_owned();
        let checked = hash.clone();
        let matches = blocking(move || password::verify(checked.as_deref(), &attempt)).await;
        let Some(row) = row.filter(|_| matches) else { return Err(IdentityError::InvalidCredentials) };
        let Some(changed_at) = row.changed_at else { return Err(IdentityError::InvalidCredentials) };
        if !row.active || !row.tenant_active {
            return Err(IdentityError::AccountDeactivated);
        }
        if let Some(hash) = hash.filter(|hash| password::needs_rehash(hash)) {
            let password = password.to_owned();
            match blocking(move || password::hash_unchecked(&password)).await {
                Ok(new) => {
                    let updated = sqlx::query!(
                        "UPDATE account_passwords SET hash = $2 WHERE account_id = $1 AND hash = $3",
                        row.id,
                        new,
                        hash,
                    )
                    .execute(self.pool())
                    .await;
                    if let Err(error) = updated {
                        tracing::warn!(%error, "could not store the rehashed password");
                    }
                }
                Err(error) => tracing::warn!(%error, "could not rehash the password"),
            }
        }
        let info = AccountInfo {
            instance: row.instance_id,
            tenant: row.tenant_id,
            id: row.id,
            display_name: row.display_name,
            address: row.primary_address,
            native: row.native,
            active: row.active,
            shared: row.kind == "shared",
            drive: row.kind == "drive",
            service: row.kind == "service",
            removed: false,
        };
        Ok((info, changed_at.to_jiff()))
    }
}

/// Like the tenant and instance commands: a broken uniqueness rule on an address means it is taken – the one the
/// request gave as `member`.
pub(crate) fn address_error(
    error: kernoid_store::events::aggregate::CommandError<IdentityError>,
    address: Option<&Address>,
    member: &str,
) -> IdentityError {
    use kernoid_store::events::aggregate::CommandError;
    match error {
        CommandError::Refused(error) => error,
        // `hold_domain`'s, about the address given.
        CommandError::Store(Error::Refused(refusal)) if address.is_some() => {
            IdentityError::from(Error::Refused(refusal)).at(member)
        }
        // Two requests took the same name in this moment: the index of one of the login names says which.
        CommandError::Store(Error::Database(sqlx::Error::Database(database))) if database.is_unique_violation() => {
            match (database.table(), address) {
                (Some("account_usernames"), _) => IdentityError::Exists("the username").at("username"),
                (Some("account_emails"), _) => IdentityError::Exists("an account with this address").at("email"),
                (_, Some(address)) => IdentityError::AddressTaken(address.clone()).at(member),
                (Some("addresses"), None) => IdentityError::Exists("the address"),
                _ => Error::Database(sqlx::Error::Database(database)).into(),
            }
        }
        CommandError::Store(error) => error.into(),
    }
}
