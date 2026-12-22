// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP's vacation response (RFC 8621, 8): one object, `singleton`, of the caller's own mail account – read and
//! changed by its owner; delivery answers with it (`kernoid_mail::VacationResponse`).

use std::hash::{DefaultHasher, Hash, Hasher};

use jiff::Timestamp;

use kernoid_mail::{MailError, VacationResponse};
use serde_json::{Value, json};

use crate::{
    method::{Object, SINGLETON, Set, SetError},
    request::{Context, MethodError, MethodResult},
};

pub const VACATION: &str = "urn:ietf:params:jmap:vacationresponse";

fn date(value: Option<Timestamp>) -> Value {
    value.map_or(Value::Null, |date| json!(format!("{:.0}", date)))
}

fn object(vacation: &VacationResponse) -> Value {
    json!({
        "id": SINGLETON,
        "isEnabled": vacation.enabled,
        "fromDate": date(vacation.from_date),
        "toDate": date(vacation.to_date),
        "subject": vacation.subject,
        "textBody": vacation.text_body,
        "htmlBody": vacation.html_body,
    })
}

/// The state: what the object is – it changes with it.
fn state(vacation: &VacationResponse) -> String {
    let mut hasher = DefaultHasher::new();
    object(vacation).to_string().hash(&mut hasher);
    format!("{:x}", hasher.finish())
}

/// The patch of `/set` applied (RFC 8620, 5.3: properties of the object, `null` for none).
fn apply(vacation: &mut VacationResponse, patch: &Object) -> Result<(), SetError> {
    let text = |value: &Value| match value {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text.clone())),
        _ => Err(SetError::invalid("a string or null")),
    };
    let when = |value: &Value| match value {
        Value::Null => Ok(None),
        Value::String(text) => {
            text.parse::<jiff::Timestamp>().map(Some).map_err(|_| SetError::invalid(format!("{text} is not a UTCDate")))
        }
        _ => Err(SetError::invalid("a UTCDate or null")),
    };
    for (property, value) in patch {
        match property.as_str() {
            "isEnabled" => vacation.enabled = value.as_bool().ok_or_else(|| SetError::invalid("isEnabled"))?,
            "fromDate" => vacation.from_date = when(value)?,
            "toDate" => vacation.to_date = when(value)?,
            "subject" => vacation.subject = text(value)?,
            "textBody" => vacation.text_body = text(value)?,
            "htmlBody" => vacation.html_body = text(value)?,
            "id" if value == SINGLETON => {}
            other => return Err(SetError::invalid(format!("{other} cannot be set"))),
        }
    }
    Ok(())
}

impl Context<'_> {
    /// The caller's own mail account, the only one with a vacation response.
    async fn own_mail(&self, args: &Object) -> Result<uuid::Uuid, MethodError> {
        let access = self.access(args).await?;
        if !access.owned {
            return Err(MethodError::new(
                "accountNotSupportedByMethod",
                "only the own account has a vacation response",
            ));
        }
        Ok(access.owner)
    }

    pub async fn vacation_get(&self, args: Object) -> MethodResult {
        let account = self.own_mail(&args).await?;
        let vacation = self.jmap.mail().vacation_response(account).await?;
        self.get(&args)?.singleton(object(&vacation)).answer("VacationResponse/get", account, state(&vacation))
    }

    pub async fn vacation_set(&self, args: Object) -> MethodResult {
        let account = self.own_mail(&args).await?;
        let mail = self.jmap.mail();
        let mut vacation = mail.vacation_response(account).await?;
        let mut set = Set::new(&args, account, state(&vacation))?;
        let singleton = SetError::new("singleton", "there is one vacation response");
        set.refuse_creates(&singleton);
        set.refuse_destroys(&singleton);
        for (id, patch) in set.updates() {
            let result = async {
                if id != SINGLETON {
                    return Err(SetError::not_found());
                }
                let mut changed = vacation.clone();
                apply(&mut changed, &patch)?;
                mail.set_vacation_response(account, &changed).await.map_err(|error| match error {
                    MailError::Invalid(text) => SetError::invalid(text),
                    other => SetError::internal(&other),
                })?;
                vacation = changed;
                Ok(())
            };
            let result = result.await;
            set.updated(id, result);
        }
        set.finish("VacationResponse/set", state(&vacation))
    }
}
