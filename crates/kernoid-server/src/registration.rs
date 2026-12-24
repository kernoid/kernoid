// SPDX-License-Identifier: AGPL-3.0-or-later
//! Registering over HTTP (KPR 0003, 5): what an instance offers, starting a registration – which sends a code to the
//! email address through the queue, from `mail.notification_from` – and finishing it with the code.

use axum::{
    Json,
    extract::{Extension, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernoid_accounts::{IdentityError, registration::NewRegistration};
use kernoid_platform::notify::Mailer;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{AppState, Client, CurrentInstance, Problem, admin::id, sessions};

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct RegistrationOptionsView {
    /// People without an address of their own may register.
    open: bool,
    /// Domains on which new accounts may take an address – a mailbox.
    domains: Vec<String>,
    /// A username may be chosen.
    usernames: bool,
    /// kernoid can send the code; without it, registering works only with the providers.
    by_email: bool,
}

/// What registering offers at this instance; the providers to register with are at `/v1/login-providers`.
#[utoipa::path(get, path = "/v1/registration", tag = "login", security(()), responses((status = 200, body = RegistrationOptionsView)))]
pub(crate) async fn options(State(state): State<AppState>, CurrentInstance(instance): CurrentInstance) -> Response {
    match state.identity.registration_options(instance.id).await {
        Ok(options) => Json(RegistrationOptionsView {
            open: options.open,
            domains: options.domains,
            usernames: options.usernames,
            by_email: state.sends_mail(),
        })
        .into_response(),
        Err(error) => sessions::problem(error),
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewRegistrationBody {
    /// The code goes here; it becomes the verified contact address.
    email: String,
    password: String,
    display_name: String,
    /// An address of one's own on one of the offered domains: an account with a mailbox.
    native_address: Option<String>,
    /// Where usernames are offered.
    username: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct RegistrationStarted {
    /// Confirm with the code at `/v1/registrations/{id}/confirm`.
    id: String,
}

/// The message with the code.
fn code_message(from: &str, to: &str, code: &str) -> Vec<u8> {
    let subject = format!("{code} – your code / Ihr Code");
    let text = format!(
        "Your code to finish registering: {code}
It is good for a day. If you did not register, ignore this \
         message.

Ihr Code, um die Registrierung abzuschließen: {code}
Er gilt einen Tag. Wenn Sie sich nicht \
         registriert haben, ignorieren Sie diese Nachricht.
"
    );
    crate::password_link::message(from, to, &subject, &text)
}

/// Starts a registration: checks it, refuses what is taken (`409`: log in instead), and sends a code to the email
/// address. Nothing is stored as an account before the code is confirmed.
#[utoipa::path(post, path = "/v1/registrations", tag = "login", security(()), request_body = NewRegistrationBody, responses(
    (status = 202, body = RegistrationStarted),
    (status = 400, description = "not possible here, or not valid", body = Problem),
    (status = 409, description = "the address, username or email address is taken", body = Problem),
    (status = 429, description = "too many registrations from this address", body = Problem),
))]
pub(crate) async fn start(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    client: Option<Extension<Client>>,
    Json(body): Json<NewRegistrationBody>,
) -> Response {
    let new = NewRegistration {
        email: &body.email,
        password: &body.password,
        display_name: &body.display_name,
        native_address: body.native_address.as_deref(),
        username: body.username.as_deref(),
    };
    match begin(&state, instance.id, new, client.as_ref().map(|client| client.0.address)).await {
        Ok(id) => (StatusCode::ACCEPTED, Json(RegistrationStarted { id: id.to_string() })).into_response(),
        Err(error) => sessions::problem(error),
    }
}

/// Starts a registration and sends its code – for REST and GraphQL.
pub(crate) async fn begin(
    state: &AppState,
    instance: Uuid,
    new: NewRegistration<'_>,
    client: Option<std::net::IpAddr>,
) -> Result<Uuid, IdentityError> {
    if !state.sends_mail() {
        return Err(IdentityError::Refused("registering by email is not possible here".into()));
    }
    let from = state.notification_from.clone().unwrap_or_default();
    let started = state.identity.start_registration(instance, new, client).await?;
    let message = code_message(&from, &started.email, &started.code);
    if let Err(error) = state.mailer().send(Some(started.tenant), &from, &started.email, message).await {
        tracing::error!(error = error.text, "sending a registration code");
        return Err(IdentityError::Refused("the code could not be sent; try again later".into()));
    }
    Ok(started.id)
}

#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Confirmation {
    code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct Registered {
    /// The new account; log in with the address or username and the password.
    account: String,
}

/// Finishes a registration with the code from the message: the account is created.
#[utoipa::path(post, path = "/v1/registrations/{id}/confirm", tag = "login", security(()), request_body = Confirmation, responses(
    (status = 201, body = Registered),
    (status = 401, description = "wrong, expired or used code", body = Problem),
))]
pub(crate) async fn confirm(
    State(state): State<AppState>,
    CurrentInstance(instance): CurrentInstance,
    Path(registration): Path<String>,
    Json(body): Json<Confirmation>,
) -> Response {
    let result = async {
        let registration = id(&registration, "the registration").map_err(|_| IdentityError::InvalidCode)?;
        state.identity.finish_registration(instance.id, registration, &body.code).await
    }
    .await;
    match result {
        Ok(account) => (StatusCode::CREATED, Json(Registered { account: account.to_string() })).into_response(),
        Err(error) => sessions::problem(error),
    }
}
