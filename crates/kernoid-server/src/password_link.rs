// SPDX-License-Identifier: AGPL-3.0-or-later
//! One-time links to set a password, over HTTP (KPR 0001, 3.1 and 0003, 14; the rules are in
//! `kernoid_accounts::password_link`): whether one may ask for one, asking, an administrator having one sent, and
//! setting the password with it. Then the account is told, at every address it has.

use std::{net::IpAddr, time::Duration};

use axum::{
    Json,
    extract::{Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use kernoid_accounts::{
    IdentityError, InstanceInfo,
    password_link::{self, LinkToSend},
    role::Admin,
};
use kernoid_platform::notify::Mailer;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AppState, Client, CurrentInstance, Problem,
    errors::{Answer, Code, Failure},
    notify::PASSWORD_SET,
};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct PasswordLinkOption {
    /// Some of the instance's accounts may ask for a link by themselves. Whether one may, nobody is told.
    offered: bool,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasswordLinkRequest {
    /// An address or a username.
    login: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PasswordLinkBody {
    /// The token from the link's fragment (`kpl1.…`).
    token: String,
    /// The password to log in with from now on.
    password: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct PasswordSet {
    /// What the account logs in with.
    address: String,
}

/// Whether the login page offers a link by mail.
pub(crate) async fn is_offered(state: &AppState, instance: Uuid) -> Answer<bool> {
    Ok(state.sends_mail() && state.identity.password_links_offered(instance).await?)
}

/// Counts the request and has the link sent, if there is one to send, after answering: neither the answer nor its time
/// says whether the account exists.
pub(crate) async fn ask(
    state: &AppState,
    instance: &InstanceInfo,
    login: String,
    client: Option<IpAddr>,
) -> Answer<()> {
    if !is_offered(state, instance.id).await? {
        return Err(Failure::new(Code::BadRequest, "a new password by email is not possible here"));
    }
    state.identity.count_password_link_request(instance.id, client).await?;
    let (state, instance) = (state.clone(), instance.clone());
    tokio::spawn(async move {
        match state.identity.request_password_link(instance.id, &login).await {
            Ok(Some(link)) => mail(&state, &instance, &link, true).await,
            Ok(None) => {}
            Err(error) => tracing::error!(%error, "a link for a new password"),
        }
    });
    Ok(())
}

/// Has a link sent to an account's contact address for an administrator, who gets to see neither.
pub(crate) async fn issue(state: &AppState, instance: &InstanceInfo, admin: &Admin, account: Uuid) -> Answer<()> {
    if !state.sends_mail() {
        return Err(Failure::new(Code::BadRequest, "this kernoid sends no mail"));
    }
    let link = state.identity.admin_password_link(admin, account).await?;
    let (state, instance) = (state.clone(), instance.clone());
    tokio::spawn(async move { mail(&state, &instance, &link, false).await });
    Ok(())
}

/// Sends a link; `requested` by somebody at the login page, or issued by an administrator.
async fn mail(state: &AppState, instance: &InstanceInfo, to: &LinkToSend, requested: bool) {
    let link = to.link.url(&state.oidc.login_url(instance));
    let place = state.place(&instance.primary_domain);
    let (subject, text) = link_texts(mail_language(&to.language), requested, &place, &link);
    send(state, to.tenant, &to.email, subject, &text).await;
}

fn link_texts(language: &str, requested: bool, host: &str, link: &str) -> (&'static str, String) {
    let subject = match language {
        "de" => "Neues Passwort festlegen",
        "pl" => "Ustaw nowe hasło",
        _ => "Set a new password",
    };
    let minutes = password_link::REQUESTED_LIFETIME.as_mins();
    let hours = password_link::LIFETIME.as_hours();
    let text = match (language, requested) {
        ("de", true) => format!(
            "Für Ihr Konto bei {host} wurde ein neues Passwort angefordert. Mit diesem Link legen Sie es fest; er gilt \
             einmal und {minutes} Minuten:\r\n\r\n{link}\r\n\r\nWenn Sie das nicht waren, ignorieren Sie diese \
             Nachricht: Ihr Passwort bleibt, wie es ist.\r\n"
        ),
        ("de", false) => format!(
            "Ihre Administration schickt Ihnen einen Link, mit dem Sie das Passwort Ihres Kontos bei {host} festlegen; \
             er gilt einmal und {hours} Stunden:\r\n\r\n{link}\r\n\r\nSolange Sie ihn nicht benutzen, bleibt alles, \
             wie es ist.\r\n"
        ),
        ("pl", true) => format!(
            "Dla Twojego konta w {host} poproszono o nowe hasło. Ustaw je za pomocą tego linku – działa raz i jest \
             ważny przez {minutes} minut:\r\n\r\n{link}\r\n\r\nJeśli to nie Ty, zignoruj tę wiadomość: Twoje hasło \
             pozostaje bez zmian.\r\n"
        ),
        ("pl", false) => {
            let hours_word = match (hours % 10, hours % 100) {
                (1, 1) if hours == 1 => "godzinę",
                (2..=4, m) if !(12..=14).contains(&m) => "godziny",
                _ => "godzin",
            };
            format!(
                "Administrator wysłał Ci link do ustawienia hasła dla Twojego konta w {host}. Działa raz i jest ważny \
                 przez {hours} {hours_word}:\r\n\r\n{link}\r\n\r\nDopóki z niego nie skorzystasz, nic się nie \
                 zmienia.\r\n"
            )
        }
        (_, true) => format!(
            "A new password was requested for your account at {host}. Set it with this link, which is good once and for \
             {minutes} minutes:\r\n\r\n{link}\r\n\r\nIf this was not you, ignore this message: your password stays as \
             it is.\r\n"
        ),
        (_, false) => format!(
            "Your administrator sends you a link to set the password of your account at {host}. It is good once and for \
             {hours} hours:\r\n\r\n{link}\r\n\r\nAs long as you do not use it, everything stays as it is.\r\n"
        ),
    };
    (subject, text)
}

/// Sets the password with a link's token – no session comes of it –, tells the account, and returns what it logs in
/// with.
pub(crate) async fn set(
    state: &AppState,
    instance: &InstanceInfo,
    token: &str,
    password: &str,
    client: Option<IpAddr>,
) -> Answer<String> {
    let account = state.identity.set_password_by_link(instance.id, token, password, client).await?;
    let (state, host, id) = (state.clone(), state.place(&instance.primary_domain), account.id);
    tokio::spawn(async move {
        if let Err(error) = tell(&state, id, &host).await {
            tracing::error!(%error, account = %id, "the notice of a new password");
        }
    });
    Ok(account.address)
}

pub(crate) fn mail_language(language: &str) -> &'static str {
    match language {
        "de" => "de",
        "pl" => "pl",
        _ => "en",
    }
}

/// What the account is told, in its language: subject and text.
fn notice_texts(language: &str, host: &str) -> (&'static str, String) {
    match language {
        "de" => (
            "Ihr Passwort wurde geändert",
            format!(
                "Das Passwort Ihres Kontos bei {host} wurde über einen einmaligen Link festgelegt. Alle Sitzungen sind \
                 beendet. Wenn Sie das nicht waren, wenden Sie sich sofort an Ihre Administration."
            ),
        ),
        "pl" => (
            "Twoje hasło zostało zmienione",
            format!(
                "Hasło do Twojego konta w {host} zostało ustawione za pomocą jednorazowego linku. Wszystkie sesje \
                 zostały zakończone. Jeśli to nie Ty, natychmiast skontaktuj się z administratorem."
            ),
        ),
        _ => (
            "Your password was changed",
            format!(
                "The password of your account at {host} was set with a one-time link. Every session has ended. If this was not you, contact your administrator at once."
            ),
        ),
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
            let texts = ["en", "de", "pl"].map(|language| {
                let (title, text) = notice_texts(language, host);
                (language.to_owned(), Texts { title: title.to_owned(), text, actions: Vec::new() })
            });
            let notice = NewNotice {
                recipient: account.to_string(),
                program: KERNOID.to_owned(),
                kind: PASSWORD_SET.to_owned(),
                subject: format!("password:{}", Uuid::now_v7()),
                urgency: None,
                content: NewContent::Texts { texts: texts.into(), link: None },
                expires: None,
            };
            if let Err(error) = notify.send_now(notice).await {
                tracing::error!(%error, %account, "the notice of a new password");
            }
        }
        None if info.native => addresses.push(info.address.clone()),
        None => {}
    }
    if !state.sends_mail() {
        return Ok(());
    }
    let (subject, text) = notice_texts(mail_language(&language), host);
    for address in addresses {
        send(state, info.tenant, &address, subject, &format!("{text}\r\n")).await;
    }
    Ok(())
}

/// Sends one of kernoid's own messages; a failure is for the log, the caller has answered already.
async fn send(state: &AppState, tenant: Uuid, to: &str, subject: &str, text: &str) {
    let from = state.notification_from.clone().unwrap_or_default();
    let raw = state.letter(&from, to, subject, text);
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

/// Whether the instance lets people ask for a link to set a new password.
#[utoipa::path(get, path = "/v1/password-links", tag = "login", security(()), responses((status = 200, body = PasswordLinkOption)))]
pub(crate) async fn offered(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
) -> Answer<Json<PasswordLinkOption>> {
    Ok(Json(PasswordLinkOption { offered: is_offered(&state, instance.id).await? }))
}

/// Asks for a link to set a new password. The answer is the same whether or not the account exists; the link goes to
/// its confirmed contact address, if it has one and its tenant allows this. Good once, within 30 minutes.
#[utoipa::path(post, path = "/v1/password-links", tag = "login", security(()), request_body = PasswordLinkRequest, responses(
    (status = 202, description = "a link is on its way, if the account may have one"),
    (status = 400, description = "not offered here", body = Problem),
    (status = 429, description = "too many requests from this address", body = Problem),
))]
pub(crate) async fn request(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Json(body): Json<PasswordLinkRequest>,
) -> Response {
    let client = client.map(|client| client.0.address);
    match ask(&state, &instance, body.login, client).await {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(failure) => failure.into_response(),
    }
}

/// Sets an account's password with a one-time link, which is used up. Every session of the account ends; log in with
/// the new password – and the second factor, if the account has one.
#[utoipa::path(post, path = "/v1/password-links/redeem", tag = "login", security(()), request_body = PasswordLinkBody, responses(
    (status = 200, body = PasswordSet),
    (status = 400, description = "the password is too short or too long; the link stays good", body = Problem),
    (status = 401, description = "wrong, expired or used link", body = Problem),
    (status = 429, description = "too many wrong links from this address", body = Problem),
))]
pub(crate) async fn redeem(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Json(body): Json<PasswordLinkBody>,
) -> Answer<Json<PasswordSet>> {
    let client = client.map(|client| client.0.address);
    let address = set(&state, &instance, &body.token, &body.password, client).await?;
    Ok(Json(PasswordSet { address }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_messages_carry_the_link_and_how_long_it_lasts() {
        for (language, requested, time) in [
            ("de", true, "30 Minuten"),
            ("de", false, "24 Stunden"),
            ("pl", true, "30 minut"),
            ("pl", false, "24 godziny"),
            ("en", true, "30 minutes"),
            ("en", false, "24 hours"),
        ] {
            let (_, text) =
                link_texts(language, requested, "login.firma.de", "https://login.firma.de/login/password#kpl1.x");
            assert!(
                text.contains(time) && text.contains("\r\nhttps://login.firma.de/login/password#kpl1.x\r\n"),
                "{text}"
            );
        }
    }

    #[test]
    fn a_message_has_its_headers() {
        let text = String::from_utf8(message("no-reply@firma.de", "bob@firma.de", "Schlüssel", "Hallo\r\n")).unwrap();
        assert!(text.contains("\r\nSubject: =?utf-8?B?U2NobMO8c3NlbA==?=\r\n"), "{text}");
        assert!(text.contains("\r\nAuto-Submitted: auto-generated\r\n\r\nHallo\r\n"), "{text}");
    }
}
