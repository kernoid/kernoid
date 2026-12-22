// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP (RFC 8620) and JMAP Mail (RFC 8621) on the mail store (KPR 0002, 11.1): the session object, the API's
//! requests with result references, the mail methods, blobs; calendars and contacts (KPR 0004, 8.2), tasks (KPR 0004,
//! 13) and files (KPR 0005, 8). HTTP, authentication and the push stream are the server's; this crate takes a caller that is logged
//! in already.

pub mod blob;
mod blob_methods;
mod calendars;
mod contacts;
mod email;
mod email_set;
mod files;
mod instances;
mod js;
mod mailbox;
mod method;
mod notifications;
mod openpgp;
mod other;
mod principals;
pub mod push;
mod query;
mod request;
mod sharing;
mod tasks;
mod vacation;
pub use notifications::NOTIFICATIONS;
pub use tasks::{TASK_TYPES, TASKS, TASKS_PARSE};

use kernoid_mail::Mail;
use serde_json::{Value, json};
use uuid::Uuid;

pub use blob::{BlobId, Download};
pub use files::FileDownload;
pub use request::RequestError;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub const CALENDARS: &str = "urn:ietf:params:jmap:calendars";
pub const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
pub const FILENODE: &str = "urn:ietf:params:jmap:filenode";
pub const PRINCIPALS: &str = "urn:ietf:params:jmap:principals";
/// JMAP over WebSocket (RFC 8887).
pub const WEBSOCKET: &str = "urn:ietf:params:jmap:websocket";
/// kernoid's own: earlier contents of files (`FileVersion/get`, KPR 0005, 6).
pub const FILE_VERSIONS: &str = "https://kernoid.dev/jmap/file-versions";
/// kernoid's own: links to files for people without an account (`FileLink/get`, `/set`, KPR 0005, 11.3).
pub const FILE_LINKS: &str = "https://kernoid.dev/jmap/file-links";
/// Vaults on spaces (KPR 0006, 10): the relay whose spaces hold them – `relayUrl`, the base of its protocol 2 for
/// kernoid's own spaces.
pub const SPACE_VAULTS: &str = "https://kernoid.dev/jmap/space-vaults";
/// Push subscriptions through Web Push (KPR 0019, 10.2): the instance's VAPID key, which a browser's subscription names.
pub const WEB_PUSH: &str = "https://kernoid.dev/jmap/web-push";
pub use openpgp::{KeyDirectory, OPENPGP};
pub use vacation::VACATION;

/// Limits announced in the session and kept by the API.
pub const MAX_SIZE_REQUEST: usize = 10 * 1024 * 1024;
pub const MAX_CALLS_IN_REQUEST: usize = 32;
pub const MAX_OBJECTS_IN_GET: usize = 500;
pub const MAX_OBJECTS_IN_SET: usize = 500;

/// Who calls: an account, logged in, with the services it has (KPR 0003, 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub account: Uuid,
    pub tenant: Uuid,
    /// The account's login name.
    pub username: String,
    /// Mail: the account has the service `mail` and the installation the service `mail` (KPR 0008, 4).
    pub mail: bool,
    /// Calendars and contacts: the account has the service `mail` and the installation the service `calendars`; they
    /// live in the account's mail store (KPR 0004).
    pub calendars: bool,
    /// The own file store: the account has the service `files`, and the installation and its tenant have it.
    pub files: bool,
    /// Stores of others shared with the caller: off when the installation or the tenant is without files (KPR 0008,
    /// 4) – the grants stay.
    pub shared_files: bool,
    /// Vaults on spaces: the installation and the tenant have the relay (KPR 0006, 10).
    pub relay: bool,
    /// The login is an access token for tasks and nothing else (KPR 0004, 13.6): the other services are off, and what is
    /// left is a list of what it may do ([`Caller::may_call`]).
    pub tasks_only: bool,
    /// The project of the application an access token was given to: the program it speaks for (KPR 0004, 20).
    pub program: Option<Uuid>,
}

/// JMAP for one installation.
#[derive(Debug, Clone)]
pub struct Jmap {
    mail: Mail,
    /// Largest upload: the larger of `mail.max_message_size` and `files.max_file_size`.
    max_size: u64,
    /// How long submitted mail is tried (`smtp.queue_days`).
    queue_lifetime: jiff::SignedDuration,
    /// Calendars and contacts (KPR 0004, 8.2), where the installation has them.
    groupware: Option<kernoid_groupware::Groupware>,
    /// Files (KPR 0005, 8), where the installation has them.
    files: Option<kernoid_files::Files>,
    /// Grants on files and the tenant's people and groups (KPR 0005, 11); keys of accounts (KPR 0006, 4.3).
    identity: Option<kernoid_accounts::Identity>,
    /// Keys of addresses outside the instance (KPR 0006, 4.3).
    key_directory: Option<KeyDirectoryHandle>,
    /// Sends what push subscriptions need (KPR 0019, 10.2); without it, there are none.
    pusher: Option<push::PusherHandle>,
    /// Push URLs over plain HTTP, where the installation may reach private networks (tests, development).
    push_http: bool,
    /// Notifications (KPR 0019, 5), where the installation has them.
    pub(crate) notify: Option<kernoid_platform::notify::Notify>,
}

/// A [`KeyDirectory`] the server sets.
#[derive(Clone)]
pub(crate) struct KeyDirectoryHandle(pub std::sync::Arc<dyn KeyDirectory>);

impl std::fmt::Debug for KeyDirectoryHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyDirectory")
    }
}

impl std::ops::Deref for KeyDirectoryHandle {
    type Target = dyn KeyDirectory;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl Jmap {
    pub fn new(mail: Mail, max_size: u64, queue_lifetime: jiff::SignedDuration) -> Self {
        Self {
            mail,
            max_size,
            queue_lifetime,
            groupware: None,
            files: None,
            identity: None,
            key_directory: None,
            pusher: None,
            push_http: false,
            notify: None,
        }
    }

    /// The caller's inbox of notifications and its preferences (KPR 0019, 5).
    pub fn with_notify(mut self, notify: kernoid_platform::notify::Notify) -> Self {
        self.notify = Some(notify);
        self
    }

    /// Where keys of addresses outside the instance are looked up (their Web Key Directory).
    pub fn with_key_directory(mut self, directory: std::sync::Arc<dyn KeyDirectory>) -> Self {
        self.key_directory = Some(KeyDirectoryHandle(directory));
        self
    }

    /// Push subscriptions, sent through `pusher`; `http` allows push URLs over plain HTTP.
    pub fn with_pusher(mut self, pusher: std::sync::Arc<dyn push::Pusher>, http: bool) -> Self {
        self.pusher = Some(push::PusherHandle(pusher));
        self.push_http = http;
        self
    }

    pub fn with_identity(mut self, identity: kernoid_accounts::Identity) -> Self {
        self.identity = Some(identity);
        self
    }

    pub fn with_files(mut self, files: kernoid_files::Files) -> Self {
        self.files = Some(files);
        self
    }

    pub fn with_groupware(mut self, groupware: kernoid_groupware::Groupware) -> Self {
        self.groupware = Some(groupware);
        self
    }

    /// Largest upload, in bytes.
    pub fn max_size(&self) -> u64 {
        self.max_size
    }

    pub fn mail(&self) -> &Mail {
        &self.mail
    }

    /// The session object (RFC 8620, 2) for `caller`, with URLs below `base` (`https://host`): its own account and
    /// those shared with it (KPR 0002, 12.2), with the capabilities of the services it has.
    pub async fn session(&self, caller: &Caller, base: &str) -> Result<Value, SessionError> {
        let own = caller.account.to_string();
        let mut accounts = serde_json::Map::new();
        let mut primary = serde_json::Map::new();
        if caller.mail {
            accounts
                .insert(own.clone(), self.account_object(&caller.username, &kernoid_mail::Access::own(caller.account)));
            for store in self.mail.shared_with(caller.account).await? {
                let access = self.mail.access(caller.account, store.owner).await?;
                if access.any() {
                    accounts.insert(store.owner.to_string(), self.account_object(&store.address, &access));
                }
            }
            primary.insert(MAIL.into(), json!(own));
            primary.insert(SUBMISSION.into(), json!(own));
            // Only the own account has a vacation response (RFC 8621, 8).
            if let Some(entry) = accounts.get_mut(&own) {
                entry["accountCapabilities"][VACATION] = json!({});
            }
            primary.insert(VACATION.into(), json!(own));
        }
        // Calendars and address books: the own account has both; one that shares some has those (KPR 0004, 9).
        if caller.calendars
            && let Some(groupware) = &self.groupware
        {
            // Without the service `mail`, the own account is in the session for its calendars alone.
            let entry = accounts.entry(own.clone()).or_insert_with(|| {
                json!({ "name": caller.username, "isPersonal": true, "isReadOnly": false, "accountCapabilities": {} })
            });
            add_tasks(entry, true);
            for capability in [TASKS, TASKS_PARSE] {
                primary.insert(capability.into(), json!(own));
            }
            let shared = match caller.tasks_only {
                true => Vec::new(),
                false => {
                    add_groupware(Some(entry), true, true, true);
                    primary.insert(CALENDARS.into(), json!(own));
                    primary.insert(CONTACTS.into(), json!(own));
                    groupware.shared_with(caller.account).await.unwrap_or_default()
                }
            };
            for shared in shared {
                let key = shared.owner.to_string();
                let entry = accounts.entry(key).or_insert_with(|| {
                    json!({
                        "name": shared.owner_address.clone().unwrap_or_else(|| shared.owner_name.clone()),
                        "isPersonal": false,
                        "isReadOnly": true,
                        "accountCapabilities": {},
                    })
                });
                let contacts = shared.collection_type == kernoid_groupware::CollectionType::AddressBook;
                add_groupware(Some(entry), shared.takes(kernoid_groupware::Side::Events), contacts, false);
                if shared.level >= kernoid_groupware::Level::Write {
                    entry["isReadOnly"] = json!(false);
                }
            }
            for (shared, writes) in self.task_sharers(caller.account).await {
                let entry = accounts.entry(shared.owner.to_string()).or_insert_with(|| {
                    json!({
                        "name": shared.owner_address.clone().unwrap_or_else(|| shared.owner_name.clone()),
                        "isPersonal": false,
                        "isReadOnly": true,
                        "accountCapabilities": {},
                    })
                });
                add_tasks(entry, false);
                if writes {
                    entry["isReadOnly"] = json!(false);
                }
            }
        }
        // Files: the own store, and those shared with the caller – other accounts' and the tenant's drives (KPR 0005,
        // 11, 12).
        if let Some(files) = &self.files {
            if caller.files {
                let entry = accounts.entry(own.clone()).or_insert_with(|| {
                    json!({ "name": caller.username, "isPersonal": true, "isReadOnly": false, "accountCapabilities": {} })
                });
                entry["accountCapabilities"][FILENODE] =
                    files::capability(&kernoid_files::FileAccess::own(caller.account));
                entry["accountCapabilities"][FILE_VERSIONS] = json!({});
                primary.insert(FILENODE.into(), json!(own));
                primary.insert(FILE_VERSIONS.into(), json!(own));
                if self.identity.is_some() {
                    entry["accountCapabilities"][FILE_LINKS] = json!({});
                    primary.insert(FILE_LINKS.into(), json!(own));
                }
            }
            let shared = match caller.shared_files {
                true => files.shared_with(caller.account).await?,
                false => Vec::new(),
            };
            for store in shared {
                let access = files.access(caller.account, store.owner).await?;
                let entry = accounts.entry(store.owner.to_string()).or_insert_with(|| {
                    json!({ "name": store.name, "isPersonal": false, "isReadOnly": true, "accountCapabilities": {} })
                });
                entry["accountCapabilities"][FILENODE] = files::capability(&access);
                entry["accountCapabilities"][FILE_VERSIONS] = json!({});
                if self.identity.is_some() {
                    entry["accountCapabilities"][FILE_LINKS] = json!({});
                }
                let writes = access.store.contains(kernoid_files::Rights::ADD)
                    || access.nodes.values().any(|rights| {
                        rights.contains(kernoid_files::Rights::ADD) || rights.contains(kernoid_files::Rights::WRITE)
                    });
                if writes {
                    entry["isReadOnly"] = json!(false);
                }
                if store.drive {
                    entry["kernoid:drive"] = json!(true);
                }
            }
        }
        if self.identity.is_some() {
            let entry = accounts.entry(own.clone()).or_insert_with(|| {
                json!({ "name": caller.username, "isPersonal": true, "isReadOnly": false, "accountCapabilities": {} })
            });
            entry["accountCapabilities"][PRINCIPALS] = json!({ "currentUserPrincipalId": own });
            primary.insert(PRINCIPALS.into(), json!(own));
            if !caller.tasks_only {
                // Keys belong to the own account only (KPR 0006, 4.3).
                entry["accountCapabilities"][OPENPGP] = json!({});
                primary.insert(OPENPGP.into(), json!(own));
            }
        }
        // Blobs (RFC 9404) in every account the caller reaches: uploads in pieces, joined.
        for entry in accounts.values_mut() {
            entry["accountCapabilities"][blob_methods::BLOB] = blob_methods::capability(self.max_size);
        }
        if accounts.contains_key(&own) {
            primary.insert(blob_methods::BLOB.into(), json!(own));
        }
        let mut capabilities = json!({
            CORE: {
                "maxSizeUpload": self.max_size,
                "maxConcurrentUpload": 4,
                "maxSizeRequest": MAX_SIZE_REQUEST,
                "maxConcurrentRequests": 4,
                "maxCallsInRequest": MAX_CALLS_IN_REQUEST,
                "maxObjectsInGet": MAX_OBJECTS_IN_GET,
                "maxObjectsInSet": MAX_OBJECTS_IN_SET,
                "collationAlgorithms": ["i;ascii-casemap", "i;unicode-casemap"],
            },
        });
        if caller.mail {
            for capability in [MAIL, SUBMISSION, VACATION] {
                capabilities[capability] = json!({});
            }
        }
        if caller.calendars && self.groupware.is_some() {
            for capability in [TASKS, TASKS_PARSE] {
                capabilities[capability] = json!({});
            }
            if !caller.tasks_only {
                for capability in [CALENDARS, CONTACTS] {
                    capabilities[capability] = json!({});
                }
            }
        }
        if self.files.is_some() && (caller.files || caller.shared_files) {
            capabilities[FILENODE] = json!({});
            capabilities[FILE_VERSIONS] = json!({});
            if self.identity.is_some() {
                // Where a link opens: its token goes into the fragment, which browsers do not send.
                capabilities[FILE_LINKS] = json!({ "urlTemplate": format!("{base}/app/link.html#{{token}}") });
            }
        }
        if self.files.is_some() && (caller.files || caller.shared_files) && caller.relay {
            capabilities[SPACE_VAULTS] = json!({ "relayUrl": format!("{base}/relay/kernoid") });
        }
        if self.notify.is_some() && !caller.tasks_only {
            capabilities[NOTIFICATIONS] = json!({});
            let entry = accounts.entry(own.clone()).or_insert_with(|| {
                json!({ "name": caller.username, "isPersonal": true, "isReadOnly": false, "accountCapabilities": {} })
            });
            entry["accountCapabilities"][NOTIFICATIONS] = json!({});
            primary.insert(NOTIFICATIONS.into(), json!(own));
        }
        if self.identity.is_some() {
            capabilities[PRINCIPALS] = json!({});
            if !caller.tasks_only {
                capabilities[OPENPGP] = json!({});
            }
        }
        if caller.mail
            && let Some(pusher) = &self.pusher
            && let Some(key) = pusher.0.server_key(caller.tenant).await
        {
            capabilities[WEB_PUSH] = json!({ "applicationServerKey": key });
        }
        capabilities[blob_methods::BLOB] = json!({});
        // RFC 8887: requests and push over one WebSocket.
        let websocket = base.replacen("https://", "wss://", 1).replacen("http://", "ws://", 1);
        capabilities[WEBSOCKET] = json!({ "url": format!("{websocket}/jmap/ws"), "supportsPush": true });
        Ok(json!({
            "capabilities": capabilities,
            "accounts": accounts,
            "primaryAccounts": primary,
            "username": caller.username,
            "apiUrl": format!("{base}/jmap/api"),
            "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}"),
            "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/"),
            "eventSourceUrl": format!("{base}/jmap/eventsource?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
            "state": self.session_state(caller).await?,
        }))
    }

    /// The session's state: the mail store's for an account with mail or calendars, else the file store's.
    pub(crate) async fn session_state(&self, caller: &Caller) -> Result<String, SessionError> {
        if caller.mail || caller.calendars {
            return Ok(self.mail.state(caller.account).await?.to_string());
        }
        match &self.files {
            Some(files) if caller.files => Ok(files.state(caller.account).await?.to_string()),
            _ => Ok("0".into()),
        }
    }

    fn account_object(&self, name: &str, access: &kernoid_mail::Access) -> Value {
        let mut capabilities = serde_json::Map::new();
        capabilities.insert(
            MAIL.into(),
            json!({
                "maxMailboxesPerEmail": null,
                "maxMailboxDepth": null,
                "maxSizeMailboxName": 255,
                "maxSizeAttachmentsPerEmail": self.max_size,
                "emailQuerySortOptions": query::SORT_PROPERTIES,
                "mayCreateTopLevelMailbox": access.store.contains(kernoid_mail::Rights::CREATE),
            }),
        );
        if access.send_as {
            capabilities.insert(
                SUBMISSION.into(),
                json!({ "maxDelayedSend": other::MAX_DELAYED_SEND, "submissionExtensions": { "FUTURERELEASE": [] } }),
            );
        }
        json!({
            "name": name,
            "isPersonal": access.owned,
            "isReadOnly": !access.may_change(),
            "accountCapabilities": capabilities,
        })
    }

    pub fn groupware(&self) -> Option<&kernoid_groupware::Groupware> {
        self.groupware.as_ref()
    }

    /// The accounts whose changes the caller hears of: its own and those whose mail, files or task lists are shared
    /// with it.
    pub async fn watched(&self, caller: &Caller) -> Result<Vec<Uuid>, SessionError> {
        let mut accounts = vec![caller.account];
        if caller.mail {
            accounts.extend(self.mail.shared_with(caller.account).await?.into_iter().map(|store| store.owner));
        }
        if caller.calendars {
            for (shared, _) in self.task_sharers(caller.account).await {
                if !accounts.contains(&shared.owner) {
                    accounts.push(shared.owner);
                }
            }
        }
        if let Some(files) = &self.files
            && caller.shared_files
        {
            for store in files.shared_with(caller.account).await? {
                if !accounts.contains(&store.owner) {
                    accounts.push(store.owner);
                }
            }
        }
        Ok(accounts)
    }

    /// A `StateChange` (RFC 8620, 7.1) for `accounts` at their current states: mail, calendars and contacts of
    /// accounts the caller reaches as mail, tasks of those that share a list with it, files of those whose files it
    /// reaches.
    pub async fn state_change(&self, caller: &Caller, accounts: &[Uuid]) -> Result<Value, SessionError> {
        let mut changed = serde_json::Map::new();
        let shared_mail: Vec<Uuid> = match caller.mail || caller.calendars {
            true => self.mail.shared_with(caller.account).await?.into_iter().map(|store| store.owner).collect(),
            false => Vec::new(),
        };
        let shared_tasks: Vec<Uuid> = match caller.calendars {
            true => self.task_sharers(caller.account).await.into_iter().map(|(shared, _)| shared.owner).collect(),
            false => Vec::new(),
        };
        for account in accounts {
            let own = *account == caller.account;
            let mut types = serde_json::Map::new();
            let mail = caller.mail && (own || shared_mail.contains(account));
            let calendars = caller.calendars && !caller.tasks_only && (own || shared_mail.contains(account));
            let tasks = caller.calendars && self.groupware.is_some() && (own || shared_tasks.contains(account));
            if mail || calendars || tasks {
                let state = json!(self.mail.state(*account).await?.to_string());
                if mail {
                    for kind in ["Mailbox", "Email", "Thread", "EmailDelivery", "EmailSubmission"] {
                        types.insert(kind.into(), state.clone());
                    }
                }
                if calendars {
                    for kind in ["Calendar", "CalendarEvent", "CalendarEventNotification", "AddressBook", "ContactCard"]
                    {
                        types.insert(kind.into(), state.clone());
                    }
                }
                if tasks {
                    types.extend(TASK_TYPES.map(|kind| (kind.to_owned(), state.clone())));
                }
            }
            if let Some(files) = &self.files
                && (own && caller.files
                    || !own && caller.shared_files && files.access(caller.account, *account).await?.any())
            {
                types.insert("FileNode".into(), json!(files.state(*account).await?.to_string()));
            }
            changed.insert(account.to_string(), Value::Object(types));
        }
        Ok(json!({ "@type": "StateChange", "changed": changed }))
    }
}

/// Why the session or its states could not be read.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Mail(#[from] kernoid_mail::MailError),
    #[error(transparent)]
    Files(#[from] kernoid_files::FilesError),
}

/// Adds the capabilities for tasks to an account object of the session (KPR 0004, 13.1).
fn add_tasks(account: &mut Value, owned: bool) {
    let capabilities = &mut account["accountCapabilities"];
    capabilities[TASKS] = tasks::capability(owned);
    capabilities[TASKS_PARSE] = json!({});
}

/// Adds the calendar and contacts capabilities to an account object of the session (draft-ietf-jmap-calendars;
/// RFC 9610, 1.5).
fn add_groupware(account: Option<&mut Value>, calendars: bool, contacts: bool, owned: bool) {
    let Some(account) = account else { return };
    let capabilities = &mut account["accountCapabilities"];
    if calendars {
        capabilities[CALENDARS] = json!({
            "maxCalendarsPerEvent": 1,
            "minDateTime": "0001-01-01T00:00:00Z",
            "maxDateTime": "9999-12-31T23:59:59Z",
            "maxExpandedQueryDuration": "P400D",
            "maxParticipantsPerEvent": null,
            "mayCreateCalendar": owned,
        });
    }
    if contacts {
        capabilities[CONTACTS] = json!({ "maxAddressBooksPerCard": 1, "mayCreateAddressBook": owned });
    }
}
