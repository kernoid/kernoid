// SPDX-License-Identifier: AGPL-3.0-or-later
//! The API request (RFC 8620, 3): the envelope, result references (3.7), creation ids, and the methods it calls.

use std::collections::HashMap;

use serde_json::{Value, json};
use uuid::Uuid;

use kernoid_mail::Access;

use crate::{
    CALENDARS, CONTACTS, CORE, Caller, FILE_LINKS, FILE_VERSIONS, FILENODE, Jmap, MAIL, MAX_CALLS_IN_REQUEST, OPENPGP,
    PRINCIPALS, SUBMISSION, VACATION,
    blob_methods::BLOB,
    budget::{Budget, Exceeded, cost},
    method::{self, Object, Since, account_id, account_not_found, state_mismatch},
};

/// A request that cannot be run at all (RFC 8620, 3.6.1); answered as problem details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    NotJson,
    NotRequest(String),
    UnknownCapability(String),
    Limit(&'static str),
}

impl RequestError {
    /// The problem details object.
    pub fn problem(&self) -> Value {
        let (kind, detail) = match self {
            Self::NotJson => ("notJSON", "the request is not JSON".to_owned()),
            Self::NotRequest(detail) => ("notRequest", detail.clone()),
            Self::UnknownCapability(capability) => ("unknownCapability", format!("unknown capability {capability}")),
            Self::Limit(limit) => ("limit", format!("over the limit {limit}")),
        };
        let mut problem = json!({
            "type": format!("urn:ietf:params:jmap:error:{kind}"),
            "status": 400,
            "detail": detail,
        });
        if let Self::Limit(limit) = self {
            problem["limit"] = json!(limit);
        }
        problem
    }
}

/// An error of one method call (RFC 8620, 3.6.2).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct MethodError {
    pub kind: &'static str,
    pub description: Option<String>,
}

impl MethodError {
    pub fn new(kind: &'static str, description: impl Into<String>) -> Self {
        Self { kind, description: Some(description.into()) }
    }

    pub fn invalid(description: impl Into<String>) -> Self {
        Self::new("invalidArguments", description)
    }

    pub fn server_fail(error: impl std::fmt::Display) -> Self {
        tracing::warn!(%error, "a JMAP method failed");
        Self { kind: "serverFail", description: None }
    }

    pub fn value(&self) -> Value {
        let mut value = json!({ "type": self.kind });
        if let Some(description) = &self.description {
            value["description"] = json!(description);
        }
        value
    }
}

impl From<kernoid_mail::MailError> for MethodError {
    fn from(error: kernoid_mail::MailError) -> Self {
        match error {
            kernoid_mail::MailError::CannotCalculateChanges => Self::new("cannotCalculateChanges", error.to_string()),
            kernoid_mail::MailError::Missed(_) => state_mismatch(),
            kernoid_mail::MailError::NotFound(_) | kernoid_mail::MailError::Invalid(_) => {
                Self::invalid(error.to_string())
            }
            other => Self::server_fail(other),
        }
    }
}

impl From<kernoid_groupware::GroupwareError> for MethodError {
    fn from(error: kernoid_groupware::GroupwareError) -> Self {
        use kernoid_groupware::GroupwareError;
        match error {
            GroupwareError::CannotCalculateChanges => Self::new("cannotCalculateChanges", error.to_string()),
            GroupwareError::Mail(kernoid_mail::MailError::Missed(_)) => state_mismatch(),
            GroupwareError::NotFound(_) | GroupwareError::Invalid(_) | GroupwareError::Component(_) => {
                Self::invalid(error.to_string())
            }
            other => Self::server_fail(other),
        }
    }
}

pub(crate) type MethodResult = Result<Vec<(String, Value)>, MethodError>;

/// What the methods of one request share.
pub(crate) struct Context<'a> {
    pub jmap: &'a Jmap,
    pub caller: &'a Caller,
    /// Creation ids of this request and the ids they became (RFC 8620, 5.3).
    pub created: HashMap<String, String>,
    /// The bytes it may hold in memory.
    pub budget: Budget,
}

impl Context<'_> {
    /// The account `accountId` names and what the caller may do with its mail: its own, or one shared with it
    /// (KPR 0002, 12.2); any other is unknown.
    pub async fn access(&self, args: &Object) -> Result<Access, MethodError> {
        self.require_mail()?;
        let access = self.jmap.mail.access(self.caller.account, account_id(args)?).await?;
        if access.any() { Ok(access) } else { Err(account_not_found()) }
    }

    /// Mail is only for an account with the service `mail` (KPR 0003, 4), where the installation has it (KPR 0008, 4).
    fn require_mail(&self) -> Result<(), MethodError> {
        if self.caller.mail {
            Ok(())
        } else {
            Err(MethodError::new("accountNotSupportedByMethod", "this account has no mail"))
        }
    }

    /// Calendars and contacts likewise, where the installation has the service `calendars`.
    fn require_calendars(&self) -> Result<(), MethodError> {
        if self.caller.calendars {
            Ok(())
        } else {
            Err(MethodError::new("accountNotSupportedByMethod", "this account has no calendars"))
        }
    }

    /// Calendars and contacts of this installation.
    pub fn groupware(&self) -> Result<&kernoid_groupware::Groupware, MethodError> {
        self.jmap.groupware.as_ref().ok_or_else(|| MethodError::new("unknownMethod", "no calendars and contacts here"))
    }

    /// The account `accountId` names and what the caller may do with its calendars and address books: its own, or
    /// one that shares some with it (KPR 0004, 9); any other is unknown.
    pub async fn groupware_access(
        &self,
        args: &Object,
    ) -> Result<(Uuid, kernoid_groupware::CollectionAccess), MethodError> {
        self.require_calendars()?;
        let owner = account_id(args)?;
        let access = self.groupware()?.access(self.caller.account, owner).await?;
        if access.any() { Ok((owner, access)) } else { Err(account_not_found()) }
    }

    /// Counts what events, tasks or contacts of `owner` take, before they are read – all at once.
    pub async fn hold_stored(
        &self,
        groupware: &kernoid_groupware::Groupware,
        owner: Uuid,
        ids: &[Uuid],
    ) -> Result<(), MethodError> {
        let bytes = groupware.stored_size(owner, ids).await?;
        Ok(self.budget.hold(usize::try_from(bytes).unwrap_or(usize::MAX))?)
    }

    /// An id, or `#creationId` of something created earlier in this request.
    pub fn id(&self, value: &str) -> Option<Uuid> {
        match value.strip_prefix('#') {
            Some(creation) => self.created.get(creation).and_then(|id| Uuid::parse_str(id).ok()),
            None => Uuid::parse_str(value).ok(),
        }
    }
}

/// What a pointer leads to, not copied yet.
enum Pointed<'v> {
    One(&'v Value),
    Many(Vec<&'v Value>),
}

impl Pointed<'_> {
    /// A copy, as far as the request may hold it: many references to one large result multiply it.
    fn copy(self, budget: &Budget) -> Result<Value, Exceeded> {
        match self {
            Self::One(value) => {
                budget.hold_value(value)?;
                Ok(value.clone())
            }
            Self::Many(values) => {
                budget.hold(values.iter().map(|value| cost(value)).sum())?;
                Ok(Value::Array(values.into_iter().cloned().collect()))
            }
        }
    }
}

/// Follows a JSON pointer, where `*` maps over an array and flattens arrays of arrays (RFC 8620, 3.7).
fn pointer<'v>(value: &'v Value, path: &str) -> Option<Pointed<'v>> {
    let Some(path) = path.strip_prefix('/') else { return path.is_empty().then_some(Pointed::One(value)) };
    let (token, rest) = match path.find('/') {
        Some(at) => (&path[..at], &path[at..]),
        None => (path, ""),
    };
    let token = token.replace("~1", "/").replace("~0", "~");
    match value {
        Value::Array(items) if token == "*" => {
            let mut out = Vec::new();
            for item in items {
                match pointer(item, rest)? {
                    Pointed::One(Value::Array(inner)) => out.extend(inner),
                    Pointed::One(other) => out.push(other),
                    Pointed::Many(inner) => out.extend(inner),
                }
            }
            Some(Pointed::Many(out))
        }
        Value::Array(items) => pointer(items.get(token.parse::<usize>().ok()?)?, rest),
        Value::Object(map) => pointer(map.get(&token)?, rest),
        _ => None,
    }
}

/// Replaces `#name` arguments by what they refer to.
fn resolve(args: &mut Object, responses: &[(String, Value, String)], budget: &Budget) -> Result<(), MethodError> {
    budget.check()?;
    let references: Vec<String> = args.keys().filter(|key| key.starts_with('#')).cloned().collect();
    for key in references {
        let name = &key[1..];
        if args.contains_key(name) {
            return Err(MethodError::invalid(format!("both {name} and #{name}")));
        }
        let reference = args.remove(&key).unwrap_or_default();
        let (Some(of), Some(method), Some(path)) = (
            reference.get("resultOf").and_then(Value::as_str),
            reference.get("name").and_then(Value::as_str),
            reference.get("path").and_then(Value::as_str),
        ) else {
            return Err(MethodError::new("invalidResultReference", "resultOf, name and path are required"));
        };
        let found = responses
            .iter()
            .find(|(response, _, call)| call == of && response == method)
            .and_then(|(_, result, _)| pointer(result, path))
            .ok_or_else(|| MethodError::new("invalidResultReference", format!("no result for #{name}")))?;
        args.insert(name.to_owned(), found.copy(budget)?);
    }
    Ok(())
}

/// `maxObjectsInSet` (RFC 8620, 2 and 5.3), once for every method that writes: what is created, changed and destroyed –
/// or imported – counts together, and too much is refused before anything is written.
fn within_limits(name: &str, args: &Object) -> Result<(), MethodError> {
    if !["/set", "/copy", "/import"].iter().any(|method| name.ends_with(method)) {
        return Ok(());
    }
    let count = |key: &str| match args.get(key) {
        Some(Value::Object(objects)) => objects.len(),
        Some(Value::Array(ids)) => ids.len(),
        _ => 0,
    };
    // What a submission does to emails afterwards is an `Email/set` of its own (RFC 8621, 7.5), refused before sending.
    let over =
        [&["create", "update", "destroy", "emails", "blobIds"][..], &["onSuccessUpdateEmail", "onSuccessDestroyEmail"]]
            .into_iter()
            .any(|keys| keys.iter().map(|key| count(key)).sum::<usize>() > crate::MAX_OBJECTS_IN_SET);
    if over {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("at most {} objects at once", crate::MAX_OBJECTS_IN_SET),
        ));
    }
    Ok(())
}

/// Whether a request may take as long as a transfer: it has the server join, copy or read contents of any size.
pub fn moves_contents(body: &[u8]) -> bool {
    // As JSON may write the names; one written yet otherwise gets the time of any other request.
    ["Blob/copy", "Blob\\/copy", "Blob/upload", "Blob\\/upload", "UploadSession/finish", "UploadSession\\/finish"]
        .iter()
        .any(|name| body.windows(name.len()).any(|at| at == name.as_bytes()))
}

impl Jmap {
    /// Runs an API request (RFC 8620, 3.3) for `caller`.
    pub async fn api(&self, caller: &Caller, body: &[u8]) -> Result<Value, RequestError> {
        let request: Value = serde_json::from_slice(body).map_err(|_| RequestError::NotJson)?;
        let using = request
            .get("using")
            .and_then(Value::as_array)
            .ok_or_else(|| RequestError::NotRequest("using is required".into()))?;
        for capability in using {
            let capability = capability.as_str().unwrap_or_default();
            if ![
                CORE,
                MAIL,
                SUBMISSION,
                VACATION,
                CALENDARS,
                CONTACTS,
                crate::TASKS,
                crate::TASKS_PARSE,
                FILENODE,
                FILE_VERSIONS,
                FILE_LINKS,
                PRINCIPALS,
                OPENPGP,
                BLOB,
                crate::UPLOAD_SESSIONS,
                crate::NOTIFICATIONS,
            ]
            .contains(&capability)
            {
                return Err(RequestError::UnknownCapability(capability.to_owned()));
            }
        }
        let calls = request
            .get("methodCalls")
            .and_then(Value::as_array)
            .ok_or_else(|| RequestError::NotRequest("methodCalls is required".into()))?;
        if calls.len() > MAX_CALLS_IN_REQUEST {
            return Err(RequestError::Limit("maxCallsInRequest"));
        }
        let mut context =
            Context { jmap: self, caller, created: HashMap::new(), budget: Budget::new(self.mail.max_message_size()) };
        if let Some(Value::Object(ids)) = request.get("createdIds") {
            for (creation, id) in ids {
                if let Some(id) = id.as_str() {
                    context.created.insert(creation.clone(), id.to_owned());
                }
            }
        }
        let mut responses: Vec<(String, Value, String)> = Vec::new();
        for call in calls {
            let (Some(name), Some(Value::Object(args)), Some(id)) =
                (call.get(0).and_then(Value::as_str), call.get(1), call.get(2).and_then(Value::as_str))
            else {
                return Err(RequestError::NotRequest("a method call is [name, arguments, id]".into()));
            };
            let mut args = args.clone();
            let before = context.budget.held();
            let result = match resolve(&mut args, &responses, &context.budget) {
                Ok(()) => self.call(&mut context, name, args).await,
                Err(error) => Err(error),
            };
            // What the call held is dropped with it; what it answered stays.
            context.budget.back_to(before);
            match result {
                Ok(results) => {
                    context.budget.count(&results);
                    for (response, value) in results {
                        responses.push((response, value, id.to_owned()));
                    }
                }
                Err(error) => responses.push(("error".into(), error.value(), id.to_owned())),
            }
        }
        let session_state = self.session_state(caller).await.unwrap_or_default();
        let mut response = json!({
            "methodResponses": responses.into_iter().map(|(name, value, id)| json!([name, value, id])).collect::<Vec<_>>(),
            "sessionState": session_state,
        });
        if request.get("createdIds").is_some() {
            response["createdIds"] = json!(context.created);
        }
        Ok(response)
    }

    async fn call(&self, context: &mut Context<'_>, name: &str, args: Object) -> MethodResult {
        if !context.caller.may_call(name) {
            return Err(MethodError::new("accountNotSupportedByMethod", "this login is for tasks alone"));
        }
        within_limits(name, &args)?;
        match name {
            "Core/echo" => Ok(vec![("Core/echo".into(), Value::Object(args))]),
            "PushSubscription/get" => context.push_get(args).await,
            "PushSubscription/set" => context.push_set(args).await,
            "Mailbox/get" => context.mailbox_get(args).await,
            "Mailbox/changes" => context.changes(args, kernoid_mail::ObjectType::Mailbox, "Mailbox/changes").await,
            "Mailbox/query" => context.mailbox_query(args).await,
            "Mailbox/queryChanges" | "Email/queryChanges" => {
                Err(MethodError::new("cannotCalculateChanges", "query again"))
            }
            "Mailbox/set" => context.mailbox_set(args).await,
            "Email/get" => context.email_get(args).await,
            "Email/changes" => context.changes(args, kernoid_mail::ObjectType::Email, "Email/changes").await,
            "Email/query" => context.email_query(args).await,
            "Email/set" => context.email_set(args).await,
            "Email/import" => context.email_import(args).await,
            "OpenPgpKey/get" => context.openpgp_key_get(args).await,
            "OpenPgpKey/set" => context.openpgp_key_set(args).await,
            "OpenPgpKey/lookup" => context.openpgp_key_lookup(args).await,
            "E2eSettings/get" => context.e2e_settings_get(args).await,
            "E2eSettings/set" => context.e2e_settings_set(args).await,
            "SealedItem/get" => context.sealed_item_get(args).await,
            "SealedItem/set" => context.sealed_item_set(args).await,
            "CollectionKey/get" => context.collection_key_get(args).await,
            "CollectionKey/set" => context.collection_key_set(args).await,
            "Email/parse" => context.email_parse(args).await,
            "Thread/get" => context.thread_get(args).await,
            "Thread/changes" => context.changes(args, kernoid_mail::ObjectType::Thread, "Thread/changes").await,
            "Identity/get" => context.identity_get(args).await,
            "Notification/get" => context.notice_get(args).await,
            "Notification/changes" => context.notice_changes(args).await,
            "Notification/query" => context.notice_query(args).await,
            "Notification/queryChanges" => Err(MethodError::new("cannotCalculateChanges", "query again")),
            "Notification/set" => context.notice_set(args).await,
            "NotificationPreference/get" => context.preference_get(args).await,
            "NotificationPreference/set" => context.preference_set(args).await,
            "VacationResponse/get" => context.vacation_get(args).await,
            "VacationResponse/set" => context.vacation_set(args).await,
            "Identity/changes" => Err(MethodError::new("cannotCalculateChanges", "get the identities again")),
            "EmailSubmission/set" => context.submission_set(args).await,
            "EmailSubmission/get" => context.submission_get(args).await,
            "SearchSnippet/get" => context.snippet_get(args).await,
            "AddressBook/get" => context.addressbook_get(args).await,
            "AddressBook/changes" => {
                context.groupware_changes(args, kernoid_groupware::ObjectType::AddressBook, "AddressBook/changes").await
            }
            "AddressBook/set" => context.addressbook_set(args).await,
            "ContactCard/get" => context.contact_get(args).await,
            "ContactCard/changes" => {
                context.groupware_changes(args, kernoid_groupware::ObjectType::Contact, "ContactCard/changes").await
            }
            "ContactCard/query" => context.contact_query(args).await,
            "ContactCard/queryChanges" | "CalendarEvent/queryChanges" => {
                Err(MethodError::new("cannotCalculateChanges", "query again"))
            }
            "ContactCard/set" => context.contact_set(args).await,
            "Calendar/get" => context.calendar_get(args).await,
            "Calendar/changes" => {
                context.groupware_changes(args, kernoid_groupware::ObjectType::Calendar, "Calendar/changes").await
            }
            "Calendar/set" => context.calendar_set(args).await,
            "CalendarEvent/get" => context.event_get(args).await,
            "CalendarEvent/changes" => {
                context.groupware_changes(args, kernoid_groupware::ObjectType::Event, "CalendarEvent/changes").await
            }
            "CalendarEvent/query" => context.event_query(args).await,
            "CalendarEvent/set" => context.event_set(args).await,
            "CalendarEvent/parse" => context.event_parse(args).await,
            "CalendarEventNotification/get" => context.notification_get(args).await,
            "CalendarEventNotification/changes" => {
                context
                    .groupware_changes(
                        args,
                        kernoid_groupware::ObjectType::Notification,
                        "CalendarEventNotification/changes",
                    )
                    .await
            }
            "CalendarEventNotification/set" => context.notification_set(args).await,
            "TaskList/get" => context.task_list_get(args).await,
            "TaskList/changes" => {
                context.task_changes(args, kernoid_groupware::ObjectType::TaskList, "TaskList/changes").await
            }
            "TaskList/set" => context.task_list_set(args).await,
            "Task/get" => context.task_get(args).await,
            "Task/changes" => context.task_changes(args, kernoid_groupware::ObjectType::Task, "Task/changes").await,
            "Task/set" => context.task_set(args).await,
            "Task/copy" => context.task_copy(args).await,
            "Task/query" => context.task_query(args).await,
            "Task/parse" => context.task_parse(args).await,
            "TaskNotification/get" => context.task_notification_get(args).await,
            "TaskNotification/changes" => {
                context
                    .task_changes(args, kernoid_groupware::ObjectType::TaskNotification, "TaskNotification/changes")
                    .await
            }
            "TaskNotification/query" => context.task_notification_query(args).await,
            "TaskNotification/set" => context.task_notification_set(args).await,
            "Task/queryChanges" | "TaskNotification/queryChanges" => {
                Err(MethodError::new("cannotCalculateChanges", "query again"))
            }
            "ParticipantIdentity/get" => context.participant_identity_get(args).await,
            "FileNode/get" => context.file_get(args).await,
            "FileNode/changes" => context.file_changes(args).await,
            "FileNode/set" => context.file_set(args).await,
            "FileNode/copy" => context.file_copy(args).await,
            "FileNode/query" => context.file_query(args).await,
            "FileNode/queryChanges" => Err(MethodError::new("cannotCalculateChanges", "query again")),
            "FileVersion/get" => context.file_versions(args).await,
            "VaultKey/get" => context.vault_key_get(args).await,
            "VaultKey/set" => context.vault_key_set(args).await,
            "UploadSession/get" => context.upload_session_get(args).await,
            "UploadSession/set" => context.upload_session_set(args).await,
            "UploadSession/finish" => context.upload_session_finish(args).await,
            "Blob/copy" => context.blob_copy(args).await,
            "Blob/upload" => context.blob_upload(args).await,
            "Blob/get" => context.blob_get(args).await,
            "Blob/lookup" => context.blob_lookup(args).await,
            "FileLink/get" => context.file_link_get(args).await,
            "FileLink/set" => context.file_link_set(args).await,
            "Principal/get" => context.principal_get(args).await,
            "Principal/query" => context.principal_query(args).await,
            _ => Err(MethodError::new("unknownMethod", format!("{name} is not known"))),
        }
    }
}

impl Context<'_> {
    /// `*/changes` of mail: every type shares the account's state.
    pub async fn changes(&self, args: Object, kind: kernoid_mail::ObjectType, name: &str) -> MethodResult {
        let account = self.access(&args).await?.owner;
        let since = Since::new(&args)?;
        let changes = self.jmap.mail.changes(account, kind, since.state, since.max).await?;
        match kind {
            kernoid_mail::ObjectType::Mailbox => method::container_changes(name, account, changes),
            _ => method::changes(name, account, changes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_moves_contents_is_told_from_the_rest() {
        let request = |name: &str| format!(r#"{{ "using": [], "methodCalls": [["{name}", {{}}, "0"]] }}"#);
        for (name, moves) in [
            ("Blob/copy", true),
            ("Blob\\/copy", true),
            ("Blob/upload", true),
            ("UploadSession/finish", true),
            ("UploadSession/set", false),
            ("Blob/get", false),
            ("Task/copy", false),
        ] {
            assert_eq!(moves_contents(request(name).as_bytes()), moves, "{name}");
        }
        assert!(!moves_contents(b""));
    }

    #[test]
    fn pointers_map_over_arrays() {
        let result = json!({ "ids": ["a", "b"], "list": [{ "threadId": "t1", "emailIds": ["e1", "e2"] }, { "threadId": "t2", "emailIds": ["e3"] }] });
        let found = |path: &str| pointer(&result, path).map(|found| found.copy(&Budget::new(0)).unwrap());
        assert_eq!(found("/ids"), Some(json!(["a", "b"])));
        assert_eq!(found("/ids/*"), Some(json!(["a", "b"])));
        assert_eq!(found("/list/*/threadId"), Some(json!(["t1", "t2"])));
        assert_eq!(found("/list/*/emailIds"), Some(json!(["e1", "e2", "e3"])));
        assert_eq!(found("/list/*/emailIds/*"), Some(json!(["e1", "e2", "e3"])));
        assert_eq!(found("/list/1/threadId"), Some(json!("t2")));
        assert_eq!(found(""), Some(result.clone()));
        assert_eq!(found("ids"), None);
        assert_eq!(found("/missing"), None);
    }
}
