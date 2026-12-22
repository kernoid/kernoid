// SPDX-License-Identifier: AGPL-3.0-or-later
//! A new password through the confirmed contact address, over HTTP (KPR 0003, 14; the rules are in
//! `kernoid_accounts::reset`): whether it is offered, asking for a link, and setting the password with it. Then the
//! account is told, at every address it has.

use std::{net::IpAddr, time::Duration};

use axum::{
    Json,
    extract::{Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use kernoid_accounts::{IdentityError, InstanceInfo};
use kernoid_platform::notify::Mailer;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AppState, Client, CurrentInstance, Problem,
    errors::{Answer, Code, Failure},
    notify::PASSWORD_RESET,
};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct PasswordResetOption {
    /// Some of the instance's accounts may set a new password by themselves. Whether one may, nobody is told.
    offered: bool,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct PasswordResetRequest {
    /// An address or a username.
    login: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub(crate) struct PasswordResetConfirmation {
    /// The token of the link: what follows `#reset=`.
    token: String,
    password: String,
}

/// Whether the login page offers a new password.
pub(crate) async fn offered(state: &AppState, instance: Uuid) -> Answer<bool> {
    Ok(state.sends_mail() && state.identity.reset_offered(instance).await?)
}

/// Counts the request and has the link sent, if there is one to send, after answering: neither the answer nor its time
/// says whether the account exists.
pub(crate) async fn request(
    state: &AppState,
    instance: &InstanceInfo,
    login: String,
    client: Option<IpAddr>,
) -> Answer<()> {
    if !offered(state, instance.id).await? {
        return Err(Failure::new(Code::BadRequest, "a new password by email is not possible here"));
    }
    state.identity.count_reset(instance.id, client).await?;
    let (state, instance) = (state.clone(), instance.clone());
    tokio::spawn(async move {
        let reset = match state.identity.start_reset(instance.id, &login).await {
            Ok(Some(reset)) => reset,
            Ok(None) => return,
            Err(error) => return tracing::error!(%error, "a link for a new password"),
        };
        let link = format!("{}#reset={}", state.oidc.login_url(&instance), reset.token);
        let host = &instance.primary_domain;
        let (subject, text) = if german(&reset.language) {
            (
                "Neues Passwort festlegen",
                format!(
                    "Für Ihr Konto bei {host} wurde ein neues Passwort angefordert. Mit diesem Link legen Sie es fest; er \
                     gilt einmal und 30 Minuten:\r\n\r\n{link}\r\n\r\nWenn Sie das nicht waren, ignorieren Sie diese \
                     Nachricht: Ihr Passwort bleibt, wie es ist.\r\n"
                ),
            )
        } else {
            (
                "Set a new password",
                format!(
                    "A new password was requested for your account at {host}. Set it with this link, which is good \
                     once and for 30 minutes:\r\n\r\n{link}\r\n\r\nIf this was not you, ignore this message: your \
                     password stays as it is.\r\n"
                ),
            )
        };
        send(&state, reset.tenant, &reset.email, subject, &text).await;
    });
    Ok(())
}

/// Sets the password with the link's token – no session comes of it – and tells the account.
pub(crate) async fn confirm(
    state: &AppState,
    instance: &InstanceInfo,
    token: &str,
    password: &str,
    client: Option<IpAddr>,
) -> Answer<()> {
    let account = state.identity.finish_reset(instance.id, token, password, client).await?;
    let (state, host) = (state.clone(), instance.primary_domain.clone());
    tokio::spawn(async move {
        if let Err(error) = tell(&state, account, &host).await {
            tracing::error!(%error, %account, "the notice of a new password");
        }
    });
    Ok(())
}

fn german(language: &str) -> bool {
    language == "de"
}

/// What the account is told, in German or English: subject and text.
fn notice_texts(german: bool, host: &str) -> (&'static str, String) {
    if german {
        (
            "Ihr Passwort wurde geändert",
            format!(
                "Das Passwort Ihres Kontos bei {host} wurde über einen Link an Ihre Kontaktadresse neu festgelegt. Alle \
                 Sitzungen sind beendet. Wenn Sie das nicht waren, wenden Sie sich sofort an Ihre Administration."
            ),
        )
    } else {
        (
            "Your password was changed",
            format!(
                "The password of your account at {host} was set anew through a link to your contact address. Every \
                 session has ended. If this was not you, contact your administrator at once."
            ),
        )
    }
}

/// Tells the account at its contact address and, in case somebody else reads that one, in its inbox of notices and at
/// its own address.
async fn tell(state: &AppState, account: Uuid, host: &str) -> Result<(), IdentityError> {
    use kernoid_platform::notify::{KERNOID, NewContent, NewNotice, Texts};
    let info = state.identity.account(account).await?;
    let (_, language) = state.identity.account_language(account).await?;
    let mut addresses: Vec<String> = state.identity.contact_email(account).await?.into_iter().collect();
    match &state.notify {
        Some(notify) => {
            let texts = [("en", false), ("de", true)].map(|(language, german)| {
                let (title, text) = notice_texts(german, host);
                (language.to_owned(), Texts { title: title.to_owned(), text, actions: Vec::new() })
            });
            let notice = NewNotice {
                recipient: account.to_string(),
                program: KERNOID.to_owned(),
                kind: PASSWORD_RESET.to_owned(),
                subject: format!("password:{}", Uuid::now_v7()),
                urgency: None,
                content: NewContent::Texts { texts: texts.into(), link: None },
                expires: None,
            };
            let sent = async { notify.send(&mut *notify.pool().acquire().await?, notice).await }.await;
            if let Err(error) = sent {
                tracing::error!(%error, %account, "the notice of a new password");
            }
        }
        None if info.native => addresses.push(info.address.clone()),
        None => {}
    }
    let (subject, text) = notice_texts(german(&language), host);
    for address in addresses {
        send(state, info.tenant, &address, subject, &format!("{text}\r\n")).await;
    }
    Ok(())
}

/// Sends one of kernoid's own messages; a failure is for the log, the caller has answered already.
async fn send(state: &AppState, tenant: Uuid, to: &str, subject: &str, text: &str) {
    let from = state.notification_from.clone().unwrap_or_default();
    let raw = message(&from, to, subject, text);
    let sent = tokio::time::timeout(Duration::from_secs(60), state.mailer().send(Some(tenant), &from, to, raw)).await;
    match sent {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(error = error.text, "sending a message about a password"),
        Err(_) => tracing::error!("sending a message about a password took too long"),
    }
}

/// A message of plain text; `subject` may be any text (RFC 2047).
pub(crate) fn message(from: &str, to: &str, subject: &str, text: &str) -> Vec<u8> {
    let date =
        jiff::fmt::rfc2822::to_string(&Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC)).unwrap_or_default();
    let host = from.rsplit_once('@').map_or("kernoid", |(_, domain)| domain);
    let subject = if subject.is_ascii() {
        subject.to_owned()
    } else {
        format!("=?utf-8?B?{}?=", kernoid_codec::base64::STANDARD.encode(subject))
    };
    format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {date}\r\nMessage-ID: <{id}@{host}>\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\
         Auto-Submitted: auto-generated\r\n\r\n{text}",
        id = Uuid::now_v7(),
    )
    .into_bytes()
}

/// Whether the instance offers a new password through the contact address.
#[utoipa::path(get, path = "/v1/password-resets", tag = "login", responses((status = 200, body = PasswordResetOption)))]
pub(crate) async fn get(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
) -> Answer<Json<PasswordResetOption>> {
    Ok(Json(PasswordResetOption { offered: offered(&state, instance.id).await? }))
}

/// Asks for a link to set a new password. The answer is the same whether or not the account exists; the link goes to
/// its confirmed contact address, if it has one and its tenant allows this.
#[utoipa::path(post, path = "/v1/password-resets", tag = "login", request_body = PasswordResetRequest, responses(
    (status = 202, description = "a link is on its way, if the account may have one"),
    (status = 400, description = "not offered here", body = Problem),
    (status = 429, description = "too many requests from this address", body = Problem),
))]
pub(crate) async fn start(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Json(body): Json<PasswordResetRequest>,
) -> Response {
    let client = client.map(|client| client.0.address);
    match request(&state, &instance, body.login, client).await {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(failure) => failure.into_response(),
    }
}

/// Sets a new password with the token of a link, which is used up. Every session of the account ends; log in with the
/// new password – and the second factor, if the account has one.
#[utoipa::path(post, path = "/v1/password-resets/confirm", tag = "login", request_body = PasswordResetConfirmation, responses(
    (status = 204, description = "the password is set"),
    (status = 400, description = "the password is not good enough; the link stays good", body = Problem),
    (status = 401, description = "the link is wrong, used or expired", body = Problem),
    (status = 429, description = "too many wrong links from this address", body = Problem),
))]
pub(crate) async fn finish(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Json(body): Json<PasswordResetConfirmation>,
) -> Response {
    let client = client.map(|client| client.0.address);
    match confirm(&state, &instance, &body.token, &body.password, client).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_has_its_headers() {
        let text = String::from_utf8(message("no-reply@firma.de", "bob@firma.de", "Schlüssel", "Hallo\r\n")).unwrap();
        assert!(text.contains("\r\nSubject: =?utf-8?B?U2NobMO8c3NlbA==?=\r\n"), "{text}");
        assert!(text.contains("\r\nAuto-Submitted: auto-generated\r\n\r\nHallo\r\n"), "{text}");
    }
}
