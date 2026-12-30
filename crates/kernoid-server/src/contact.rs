// SPDX-License-Identifier: AGPL-3.0-or-later
//! Confirming one's own contact address over HTTP (KPR 0003, 1; the rules are in `kernoid_accounts::contact`): what it
//! is, having a code sent to it – through the queue, from `mail.notification_from` –, and entering the code. With a
//! session only: a confirmed address is a login, and where a new password is sent.

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{IdentityError, InstanceInfo, contact};
use kernoid_platform::notify::Mailer;
use serde::{Deserialize, Serialize};

use crate::{
    AppState, CurrentInstance, Problem,
    password_link::mail_language,
    sessions::{SessionToken, problem},
};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct OwnContactView {
    /// The address, of any domain; null without one.
    email: Option<String>,
    /// Whether it was shown to be the person's: then it is a login where the tenant allows it, and kernoid writes to it.
    verified: bool,
    /// A code can be sent to confirm it.
    can_confirm: bool,
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactCode {
    /// From the message.
    code: String,
}

/// The contact address of one's own account, and whether it is confirmed.
#[utoipa::path(get, path = "/v1/account/contact", tag = "account", responses(
    (status = 200, body = OwnContactView),
    (status = 401, description = "no valid session", body = Problem),
))]
pub(crate) async fn own(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
) -> Response {
    match state.identity.own_contact(instance.id, &token).await {
        Ok(contact) => Json(OwnContactView {
            can_confirm: contact.email.is_some() && !contact.verified && state.sends_mail(),
            email: contact.email,
            verified: contact.verified,
        })
        .into_response(),
        Err(error) => problem(error),
    }
}

/// Has a code sent to the unconfirmed contact address of one's own account. It is good for an hour; one asked for
/// before is not good any more.
#[utoipa::path(post, path = "/v1/account/contact/code", tag = "account", responses(
    (status = 202, description = "sent"),
    (status = 400, description = "no address to confirm, or this kernoid sends no mail", body = Problem),
    (status = 401, description = "no valid session", body = Problem),
    (status = 429, description = "too many codes for the account or to the address", body = Problem),
))]
pub(crate) async fn send_code(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
) -> Response {
    match send(&state, &instance, &token).await {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(error) => problem(error),
    }
}

async fn send(state: &AppState, instance: &InstanceInfo, token: &str) -> Result<(), IdentityError> {
    if !state.sends_mail() {
        // Who may not ask is told that first.
        state.identity.own_session(instance.id, token).await?;
        return Err(IdentityError::Refused("this kernoid sends no mail".into()));
    }
    let to = state.identity.start_own_contact(instance.id, token).await?;
    let from = state.notification_from.clone().unwrap_or_default();
    let (subject, text) = code_texts(mail_language(&to.language), &state.place(&instance.primary_domain), &to.code);
    let message = state.letter(&from, &to.email, &subject, &text);
    if let Err(error) = state.mailer().send(Some(to.tenant), &from, &to.email, message).await {
        tracing::error!(error = error.text, "sending a code for a contact address");
        return Err(IdentityError::Refused("the code could not be sent; try again later".into()));
    }
    Ok(())
}

/// Says to whom it may come unasked – anybody can have a provider name any address – that there is nothing to do, and
/// not to pass the code on.
fn code_texts(language: &str, host: &str, code: &str) -> (String, String) {
    let minutes = contact::LIFETIME.as_mins();
    match language {
        "de" => (
            format!("{code} – Ihr Code"),
            format!(
                "Mit diesem Code bestätigen Sie auf Ihrer Kontoseite bei {host}, dass diese Adresse Ihnen gehört: \
                 {code}\r\n\r\nEr gilt {minutes} Minuten. Geben Sie ihn niemandem weiter. Wenn Sie ihn nicht angefordert \
                 haben, ignorieren Sie diese Nachricht: Dann ändert sich nichts.\r\n"
            ),
        ),
        "pl" => (
            format!("{code} – Twój kod"),
            format!(
                "Wpisz ten kod na stronie swojego konta w {host}, aby potwierdzić, że ten adres należy do Ciebie: \
                 {code}\r\n\r\nJest ważny przez {minutes} minut. Nikomu go nie przekazuj. Jeśli o niego nie prosiłeś, \
                 zignoruj tę wiadomość – nic się wtedy nie zmieni.\r\n"
            ),
        ),
        _ => (
            format!("{code} – your code"),
            format!(
                "Enter this code on your account page at {host} to confirm that this address is yours: \
                 {code}\r\n\r\nIt is good for {minutes} minutes. Pass it on to nobody. If you did not ask for it, ignore \
                 this message: then nothing changes.\r\n"
            ),
        ),
    }
}

/// Confirms the contact address of one's own account with the code: from now on it is verified. After five wrong codes
/// a new one is needed.
#[utoipa::path(post, path = "/v1/account/contact/confirm", tag = "account", request_body = ContactCode, responses(
    (status = 204),
    (status = 401, description = "wrong, expired or used code, or no valid session", body = Problem),
    (status = 409, description = "another account has the address: log in to that one instead", body = Problem),
))]
pub(crate) async fn confirm(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    SessionToken(token): SessionToken,
    Json(body): Json<ContactCode>,
) -> Response {
    match state.identity.confirm_own_contact(instance.id, &token, &body.code).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => problem(error),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_message_names_the_code_and_where_it_goes() {
        for language in ["en", "de", "pl"] {
            let (subject, text) = super::code_texts(language, "id.example.org", "01234567");
            assert!(subject.starts_with("01234567") && text.contains("01234567"), "{text}");
            assert!(text.contains("id.example.org") && text.contains(" 60 "), "{text}");
        }
    }
}
