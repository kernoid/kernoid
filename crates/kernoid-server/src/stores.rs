// SPDX-License-Identifier: AGPL-3.0-or-later
//! What an installation keeps, opened from its configuration: the database, the keys, object storage, events, and the
//! stores and services on top of them. The program `kernoid`, its commands, its worker and programs that build kernoid
//! in ([`embedded`](crate::embedded)) all put these together here.

use std::sync::Arc;

use kernoid_accounts::Identity;
use kernoid_config::Config;
use kernoid_passport::Oidc;
use kernoid_platform::{
    notify::Notify,
    privacy::{Privacy, kernoid_privacy::holder::Holder},
};
use kernoid_store::{BlobStore, MainKeys, PgPool, TenantKeys, crypto::Key, events::EventStore};

/// Why the stores did not open.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// Which key, and what is wrong with it.
    #[error("{0}: {1}")]
    MainKey(String, String),
    #[error("outbound.ca_roots: {0}")]
    CaRoots(kernoid_http::Error),
    #[error("login.leaked_passwords: {0}")]
    LeakedPasswords(std::io::Error),
    #[error("the program's policies: {0}")]
    Policies(kernoid_accounts::IdentityError),
    #[error("migrating kernoid's schema: {0}")]
    Migrate(#[from] kernoid_store::MigrateError),
    #[error("connecting to PostgreSQL: {0}")]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Owner(#[from] kernoid_store::OwnerError),
    #[error("object storage: {0}")]
    Blob(#[from] kernoid_store::BlobError),
    #[error("events: {0}")]
    Events(#[from] kernoid_store::events::Error),
    #[error("the queue: {0}")]
    Queue(#[from] kernoid_platform::jobs::QueueError),
    #[error("limits: {0}")]
    Limits(#[from] kernoid_platform::limits::LimitError),
    #[error("privacy: {0}")]
    Privacy(#[from] kernoid_platform::privacy::PrivacyError),
    #[error("notifications: {0}")]
    Notify(#[from] kernoid_platform::notify::NotifyError),
    #[error("webhooks: {0}")]
    Webhooks(#[from] kernoid_platform::webhooks::WebhookError),
    #[error("identity: {0}")]
    Identity(#[from] kernoid_accounts::IdentityError),
    #[error("http.acme: {0}")]
    Acme(#[from] crate::acme::AcmeError),
    #[error("http.acme.http_listen: {0}")]
    Challenges(#[from] crate::ServeError),
    #[error("the list of erased subjects: {0}")]
    AfterRestore(#[from] crate::removal::ClearError),
    #[error("two holders of personal data are named {0:?}")]
    HolderName(String),
    #[error("relay.open_for_tenant is not a tenant's id")]
    OpenForTenant,
}

/// The main keys of the configuration: the current one and those before it.
pub fn main_keys(config: &Config) -> Result<MainKeys, StartError> {
    let read = |name: String, key: &kernoid_runtime::Secret| {
        Key::from_hex(key.expose()).map_err(|error| StartError::MainKey(name, error.to_string()))
    };
    let encryption = &config.encryption;
    let previous = encryption.previous_main_keys.iter().enumerate();
    Ok(MainKeys::new(
        read("encryption.main_key".into(), &encryption.main_key)?,
        previous.map(|(i, key)| read(format!("encryption.previous_main_keys[{i}]"), key)).collect::<Result<_, _>>()?,
    ))
}

/// Renumbers the events of a restored database, and brings what the building blocks on kernoid-db keep (KPR 0025, 3) up to
/// date, after the tables kernoid's own migrations made, as the `owner` of the schema. `separated`: the server works under a role of its own (`database.url`), which gets
/// what it needs of those kernoid's migrations do not know.
pub async fn migrate_parts(owner: &PgPool, config: &Config, separated: bool) -> Result<(), StartError> {
    use kernoid_platform::{jobs, limits, notify, privacy, webhooks};
    // Before anything serves again: webhooks and other followers of the events would pass over what comes now.
    let renumbered = kernoid_store::events::restore::renumber_restored(owner).await?;
    if renumbered > 0 {
        tracing::info!(
            events = renumbered,
            "events of another PostgreSQL cluster renumbered: the database was restored"
        );
    }
    let db = jobs::kernoid_db::postgres::PostgresDb::new(owner.clone());
    jobs::migrate(&db.clone().into()).await?;
    limits::migrate(&db.clone().into()).await?;
    webhooks::migrate(&db.clone().into()).await?;
    notify::migrate(&db.clone().into()).await?;
    privacy::migrate(&db.clone().into()).await?;
    if separated {
        let runtime = kernoid_store::runtime_role(&config.database)?;
        limits::grant(owner, &runtime).await?;
        db.grant(webhooks::part(), &runtime).await.map_err(webhooks::WebhookError::from)?;
    }
    Ok(())
}

/// Everything of an installation that is stored. Cheap to clone.
#[derive(Clone)]
pub struct Stores {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub main_keys: MainKeys,
    pub keys: Arc<TenantKeys>,
    pub blobs: BlobStore,
    /// Account events are written with their personal data erasable (KPR 0020, 2.3).
    pub events: EventStore,
}

impl std::fmt::Debug for Stores {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stores").finish_non_exhaustive()
    }
}

impl Stores {
    /// Connects to the database and object storage of `config`; the schema must be there (`kernoid migrate`).
    pub async fn open(config: Arc<Config>) -> Result<Self, StartError> {
        let main_keys = main_keys(&config)?;
        let db = kernoid_store::connect(&config.database).await?;
        let keys = Arc::new(TenantKeys::with_main_keys(db.clone(), main_keys.clone()));
        let blobs = BlobStore::open(&config.blob, keys.clone(), db.clone())?;
        let events =
            EventStore::new(db.clone()).with_erasure(kernoid_platform::privacy::erasure(db.clone(), main_keys.clone()));
        Ok(Self { config, db, main_keys, keys, blobs, events })
    }

    pub fn identity(&self) -> Identity {
        Identity::with_secrets(self.events.clone(), self.main_keys.clone())
    }

    pub fn oidc(&self) -> Oidc {
        oidc(&self.config, self.events.clone(), self.main_keys.clone())
    }

    /// How far requests to addresses from administrators and devices may go (`[outbound]`).
    pub fn reach(&self) -> kernoid_passport::outbound::Reach {
        kernoid_passport::outbound::Reach {
            allow_private: self.config.outbound.allow_private_networks,
            trust_proxy: self.config.outbound.trust_proxy,
        }
    }

    /// The installation's limits (KPR 0021), as `[limits]` says.
    pub fn limits(&self) -> crate::limits::InstallationLimits {
        crate::limits::InstallationLimits::new(self.db.clone(), &self.config.limits)
    }

    /// The installation's privacy (KPR 0020) with every store as a holder – also of services that are switched off:
    /// what they kept is still there. Identity comes first, so that nothing is added to the others meanwhile; mail
    /// after calendars and contacts, which hang on its store; the relay after files, whose vaults it keeps.
    pub fn privacy(&self) -> Result<Privacy, StartError> {
        let privacy = Privacy::new(self.events.clone(), self.main_keys.clone())
            .with_blobs(self.blobs.clone())
            .with_holder(Arc::new(kernoid_accounts::erasable::AccountHolder::new(self.identity())))
            .with_holder(Arc::new(kernoid_platform::notify::holder::NotifyHolder::new(self.inboxes())));
        #[cfg(feature = "data")]
        let privacy = privacy
            .with_holder(Arc::new(kernoid_groupware::holder::GroupwareHolder::new(self.groupware())))
            .with_holder(Arc::new(kernoid_mail::holder::MailHolder::new(self.mail())))
            .with_holder(Arc::new(kernoid_files::holder::FilesHolder::new(self.files())));
        #[cfg(feature = "relay")]
        let privacy = privacy.with_holder(Arc::new(kernoid_relay::holder::RelayHolder::new(self.relay()?)));
        Ok(privacy)
    }

    /// The same with the holders of the program kernoid is built into, asked after kernoid's own.
    pub fn privacy_with(&self, holders: Vec<Arc<dyn Holder>>) -> Result<Privacy, StartError> {
        let mut privacy = self.privacy()?;
        for holder in holders {
            // Entries of an export lie below the holder's name.
            if privacy.inventory().iter().any(|(name, _)| name == holder.name()) {
                return Err(StartError::HolderName(holder.name().to_owned()));
            }
            privacy = privacy.with_holder(holder);
        }
        Ok(privacy)
    }

    /// The inboxes of notifications, without the ways out: nothing sent through this one leaves kernoid.
    fn inboxes(&self) -> Notify {
        use crate::notify::{AccountRecipients, TenantSealer};
        let http = &self.config.http;
        let recipients = AccountRecipients::new(self.db.clone(), http.public_scheme.as_str(), http.public_port);
        let recipients = if self.runs_mail() { recipients } else { recipients.without_mail() };
        let sealer = TenantSealer::new(self.keys.clone(), self.main_keys.clone());
        Notify::new(self.db.clone(), Arc::new(recipients), Arc::new(sealer))
    }

    /// Whether this installation keeps its accounts' mail (KPR 0008, 4).
    fn runs_mail(&self) -> bool {
        self.config.services.mail && cfg!(feature = "mail")
    }

    /// The operator's relay for kernoid's own messages, where kernoid keeps no mail (`mail.notification_relay`).
    pub fn notification_relay(&self) -> Option<Arc<kernoid_smtp::client::Relay>> {
        let relay = self.config.mail.notification_relay.as_ref().filter(|_| !self.config.services.mail)?;
        Some(Arc::new(notification_relay(relay)))
    }

    /// Notifications (KPR 0019): kernoid's own kinds declared, mail through the queue of the mail store (with the
    /// service `mail`) or the operator's relay, push through JMAP's push subscriptions, deliveries as jobs.
    pub async fn notify(&self) -> Result<Notify, StartError> {
        self.notify_as(None).await
    }

    /// As [`notify`](Self::notify), with what comes from kernoid itself in the name and the look of `brand`.
    pub async fn notify_as(&self, brand: Option<&crate::brand::Brand>) -> Result<Notify, StartError> {
        use crate::notify::{KernoidMailer, kernoid_kinds};
        let mut notify = self.inboxes().with_jobs(kernoid_platform::jobs::Queue::new(self.db.clone()));
        let mut mailer = KernoidMailer::default();
        #[cfg(feature = "data")]
        if self.config.services.mail {
            mailer = mailer.with_queue(self.mail());
        }
        if let Some(relay) = self.notification_relay() {
            mailer = mailer.with_relay(relay);
        }
        if let (Some(from), true) = (&self.config.mail.notification_from, mailer.sends()) {
            notify = notify.with_mail(Arc::new(mailer), from.clone());
        }
        #[cfg(feature = "data")]
        if self.config.services.jmap() {
            notify = notify.with_push(Arc::new(self.web_push()));
        }
        if let Some(brand) = brand {
            notify = notify.with_letterhead(brand.letterhead());
        }
        let name = brand.map_or("kernoid", |brand| brand.name());
        notify.declare(kernoid_platform::notify::KERNOID, name, &kernoid_kinds(), true).await?;
        Ok(notify)
    }
}

/// kernoid as an OpenID provider, on these events.
pub fn oidc(config: &Config, events: EventStore, main_keys: MainKeys) -> Oidc {
    Oidc::new(events, main_keys, config.http.public_scheme.as_str())
        .public_port(config.http.public_port)
        .allow_private_networks(config.outbound.allow_private_networks)
        .trust_proxy(config.outbound.trust_proxy)
}

pub(crate) fn notification_relay(relay: &kernoid_config::SmtpRelay) -> kernoid_smtp::client::Relay {
    let password = || relay.password.as_ref().map(|password| password.expose().to_owned()).unwrap_or_default();
    kernoid_smtp::client::Relay {
        host: relay.host.clone(),
        port: relay.port,
        implicit_tls: relay.implicit_tls,
        credentials: relay.username.clone().map(|username| (username, password())),
    }
}

/// The stores of mail, calendars and files.
#[cfg(feature = "data")]
impl Stores {
    /// How long a message is tried before it comes back.
    pub fn queue_lifetime(&self) -> jiff::SignedDuration {
        let days = self.config.smtp.as_ref().map_or(5, |smtp| smtp.queue_days);
        jiff::SignedDuration::from_hours(24 * i64::from(days))
    }

    pub fn mail(&self) -> kernoid_mail::Mail {
        let limits = kernoid_mail::Limits {
            max_message_size: self.config.mail.max_message_size,
            queue_lifetime: self.queue_lifetime(),
        };
        let mail =
            kernoid_mail::Mail::new(self.db.clone(), self.blobs.clone(), limits).with_sending(self.limits().sending());
        if self.runs_mail() { mail } else { mail.without_mail() }
    }

    pub fn groupware(&self) -> kernoid_groupware::Groupware {
        kernoid_groupware::Groupware::new(self.mail(), self.keys.clone())
    }

    pub fn files(&self) -> kernoid_files::Files {
        let config = &self.config.files;
        let limits = kernoid_files::Limits { max_file_size: config.max_file_size, versions_kept: config.versions_kept };
        kernoid_files::Files::new(self.db.clone(), self.blobs.clone(), limits)
    }

    /// JMAP on the services of this installation, with `notify`'s inbox.
    pub fn jmap(&self, notify: Option<&Notify>) -> kernoid_jmap::Jmap {
        let config = &self.config;
        let mut jmap = kernoid_jmap::Jmap::new(
            self.mail(),
            config.mail.max_message_size.max(config.files.max_file_size),
            self.queue_lifetime(),
        )
        .with_identity(Identity::new(self.events.clone()));
        if config.services.calendars {
            jmap = jmap.with_groupware(self.groupware());
        }
        if config.services.files {
            jmap = jmap.with_files(self.files());
        }
        if let Some(notify) = notify {
            // The apps' inbox (KPR 0019, 5).
            jmap = jmap.with_notify(notify.clone());
        }
        jmap
    }

    pub fn web_push(&self) -> crate::web_push::WebPush {
        crate::web_push::WebPush::new(self.db.clone(), self.main_keys.clone(), self.reach())
    }
}

impl Stores {
    /// The tenant `relay.open_for_tenant` names, where the relay runs.
    pub fn open_tenant(&self) -> Result<Option<uuid::Uuid>, StartError> {
        let named = self.config.relay.open_for_tenant.as_deref().filter(|_| self.config.services.relay);
        named.map(uuid::Uuid::parse_str).transpose().map_err(|_| StartError::OpenForTenant)
    }
}

#[cfg(feature = "relay")]
impl Stores {
    /// The relay of this installation, as `[relay]` describes it (KPR 0012, 14).
    pub fn relay(&self) -> Result<kernoid_relay::Relay, StartError> {
        Ok(self.relay_open_for(self.open_tenant()?))
    }

    /// The same to serve requests with: a tenant that was deleted keeps nobody's spaces, so a relay that is open for one
    /// is open for no one, and says so.
    pub async fn serving_relay(&self) -> Result<kernoid_relay::Relay, StartError> {
        let mut open_for = self.open_tenant()?;
        if let Some(tenant) = open_for
            && self.identity().tenant_removed(tenant).await?
        {
            tracing::error!(%tenant, "relay.open_for_tenant names a deleted tenant: only accounts found spaces now");
            open_for = None;
        }
        Ok(self.relay_open_for(open_for))
    }

    fn relay_open_for(&self, open_for: Option<uuid::Uuid>) -> kernoid_relay::Relay {
        let config = &self.config;
        let secure = matches!(config.http.public_scheme, kernoid_config::PublicScheme::Https);
        kernoid_relay::Relay::new(
            self.db.clone(),
            self.blobs.clone(),
            &config.relay.domains,
            open_for,
            Arc::new(crate::relay::AccountFounders::new(self.identity(), secure)),
        )
    }
}
