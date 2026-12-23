// SPDX-License-Identifier: AGPL-3.0-or-later
//! Upload sessions over JMAP (KPR 0005, 5.1), kernoid's own extension: `UploadSession/set` opens one for a large upload
//! after looking whether there is room for all of it, its parts come by `PUT`, and `UploadSession/finish` makes them an
//! upload without storing them again. The sessions themselves are `kernoid-mail`'s, like uploads.

use bytes::Bytes;
use kernoid_mail::{MAX_UPLOAD_SESSIONS, MailError, SessionError, UploadSession};
use kernoid_store::parts::PART_SIZE;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    Caller, Jmap,
    blob::{BlobError, BlobId},
    method::{Get, Object, Set, SetError, account_id, account_not_found, ids, or_null, respond},
    request::{Context, MethodError, MethodResult},
};

/// The longest media type kept.
const MAX_TYPE: usize = 255;

/// The capability in the session object; `base` is the instance's origin.
pub(crate) fn capability(base: &str) -> Value {
    json!({
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/{{sessionId}}/{{part}}"),
        "partSize": PART_SIZE,
        "maxSessions": MAX_UPLOAD_SESSIONS,
    })
}

fn object(session: &UploadSession) -> Value {
    json!({
        "id": session.id.to_string(),
        "type": session.content_type,
        "size": session.size,
        "partSize": PART_SIZE,
        "received": session.received,
        "expires": session.expires.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
    })
}

fn refused(error: SessionError) -> SetError {
    match error {
        SessionError::NotFound => SetError::not_found(),
        SessionError::TooLarge { .. } => SetError::new("tooLarge", error.to_string()),
        SessionError::NoRoom => SetError::new("noUploadRoom", error.to_string()),
        SessionError::TooMany => SetError::new("tooManyUploadSessions", error.to_string()),
        SessionError::Incomplete { .. } => SetError::new("incomplete", error.to_string()),
        SessionError::Refused(refused) => BlobError::Refused(refused).into(),
        other => {
            tracing::warn!(error = %other, "an upload session");
            SetError::of("serverFail")
        }
    }
}

impl Jmap {
    /// The account the caller names, if they may upload to it.
    async fn upload_account(&self, caller: &Caller, account: &str) -> Result<Uuid, BlobError> {
        let owner = Uuid::parse_str(account).map_err(|_| BlobError::Forbidden)?;
        if self.takes_uploads(caller, owner).await? { Ok(owner) } else { Err(BlobError::Forbidden) }
    }

    /// How many bytes part `number` of the caller's session has: asked before they are read.
    pub async fn upload_part_size(
        &self,
        caller: &Caller,
        account: &str,
        session: Uuid,
        number: u32,
    ) -> Result<u64, SessionError> {
        let account = self.upload_account(caller, account).await.map_err(unreached)?;
        self.mail().upload_session_part(account, caller.account, session, number).await
    }

    /// Stores a part of the caller's session.
    pub async fn upload_part(
        &self,
        caller: &Caller,
        account: &str,
        session: Uuid,
        number: u32,
        content: Bytes,
    ) -> Result<(), SessionError> {
        let account = self.upload_account(caller, account).await.map_err(unreached)?;
        self.mail().put_upload_session_part(account, caller.account, session, number, content).await
    }
}

/// A session in an account the caller may not upload to (any more) is answered like one that is not there.
fn unreached(error: BlobError) -> SessionError {
    match error {
        BlobError::Mail(error) => error.into(),
        BlobError::Blob(error) => MailError::from(error).into(),
        BlobError::Files(error) => {
            tracing::warn!(%error, "an upload session");
            SessionError::NotFound
        }
        _ => SessionError::NotFound,
    }
}

impl Context<'_> {
    /// The account of a call, and whether the caller may upload to it.
    async fn session_account(&self, args: &Object) -> Result<(Uuid, bool), MethodError> {
        let account = account_id(args)?;
        match self.jmap.takes_uploads(self.caller, account).await {
            Ok(writes) => Ok((account, writes)),
            Err(BlobError::Forbidden) => Err(account_not_found()),
            Err(error) => {
                tracing::warn!(%error, "an upload session");
                Err(MethodError::new("serverFail", "the account could not be read"))
            }
        }
    }

    /// `UploadSession/get`: the caller's own.
    pub async fn upload_session_get(&self, args: Object) -> MethodResult {
        let (account, _) = self.session_account(&args).await?;
        let get: Get = self.get(&args)?;
        let sessions = self.jmap.mail().upload_sessions(account, self.caller.account).await.map_err(failed)?;
        let wanted = get.properties.clone();
        let object = |session: &UploadSession| {
            let mut object = object(session);
            if let (Some(wanted), Some(object)) = (&wanted, object.as_object_mut()) {
                object.retain(|name, _| name == "id" || wanted.contains(name));
            }
            object
        };
        get.choose(sessions, |session| session.id.to_string(), object).stateless("UploadSession/get", account)
    }

    /// `UploadSession/set`: opens and ends sessions.
    pub async fn upload_session_set(&mut self, args: Object) -> MethodResult {
        let (account, writes) = self.session_account(&args).await?;
        if !writes {
            return Err(MethodError::new("accountReadOnly", "nothing may be uploaded to this account"));
        }
        let mut set = Set::stateless(&args, account)?;
        for id in set.destroys() {
            let result = match Uuid::parse_str(&id) {
                Ok(session) => self.jmap.mail().close_upload_session(account, self.caller.account, session).await,
                Err(_) => Ok(false),
            };
            let result = match result {
                Ok(true) => Ok(()),
                Ok(false) => Err(SetError::not_found()),
                Err(error) => Err(refused(error)),
            };
            set.destroyed(id, result);
        }
        set.refuse_updates(&SetError::forbidden("an upload session does not change"));
        for (creation, wanted) in set.creates() {
            let result = self.open_session(account, &wanted).await;
            set.created(&mut self.created, creation, result);
        }
        set.finish_stateless("UploadSession/set")
    }

    async fn open_session(&self, account: Uuid, wanted: &Object) -> Result<Value, SetError> {
        if let Some(unknown) = wanted.keys().find(|key| !matches!(key.as_str(), "size" | "type")) {
            return Err(SetError::invalid(format!("{unknown} is not set by the client")));
        }
        let size = wanted.get("size").and_then(Value::as_u64).ok_or_else(|| SetError::invalid("size is a number"))?;
        let kind = match wanted.get("type") {
            None | Some(Value::Null) => "application/octet-stream",
            Some(Value::String(kind)) if kind.len() <= MAX_TYPE && !kind.chars().any(char::is_control) => kind,
            Some(_) => return Err(SetError::invalid("type is a media type")),
        };
        let max = self.jmap.max_size();
        // Too large in any case comes before a quota that could be raised.
        if size <= max && size > self.jmap.room(account).await? {
            return Err(SetError::of("overQuota"));
        }
        let opened = self.jmap.mail().open_upload_session(account, self.caller.account, kind, size, max).await;
        opened.map(|session| object(&session)).map_err(refused)
    }

    /// `UploadSession/finish`: makes uploads of sessions that have all their parts.
    pub async fn upload_session_finish(&self, args: Object) -> MethodResult {
        let (account, writes) = self.session_account(&args).await?;
        if !writes {
            return Err(MethodError::new("accountReadOnly", "nothing may be uploaded to this account"));
        }
        let (mut finished, mut not_finished) = (Map::new(), Map::new());
        for id in ids(&args, "ids")? {
            let id = self.created_or(&id);
            let max = self.jmap.max_size();
            let result = match Uuid::parse_str(&id) {
                Ok(session) => self.jmap.mail().finish_upload_session(account, self.caller.account, session, max).await,
                Err(_) => Err(SessionError::NotFound),
            };
            match result {
                Ok((upload, kind, size)) => {
                    let blob = BlobId::Upload(upload).to_string();
                    finished.insert(id, json!({ "blobId": blob, "type": kind, "size": size }));
                }
                Err(error) => {
                    not_finished.insert(id, refused(error).into());
                }
            }
        }
        let response = json!({
            "accountId": account.to_string(),
            "finished": or_null(finished),
            "notFinished": or_null(not_finished),
        });
        respond("UploadSession/finish", response)
    }
}

fn failed(error: SessionError) -> MethodError {
    tracing::warn!(%error, "upload sessions");
    MethodError::new("serverFail", "the upload sessions could not be read")
}
