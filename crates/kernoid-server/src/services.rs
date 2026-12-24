// SPDX-License-Identifier: AGPL-3.0-or-later
//! What this installation runs (KPR 0008, 4), for apps and other servers to ask before they offer something.

use axum::{Json, extract::State};
use serde::Serialize;

use crate::AppState;

/// Whether the installation runs what an account's service gives (KPR 0003, 4): `mail` brings mail and –
/// unless a tenant says otherwise – calendars.
pub(crate) fn runs(services: kernoid_config::Services, service: kernoid_accounts::services::Service) -> bool {
    match service {
        kernoid_accounts::services::Service::Mail => services.mail_store(),
        kernoid_accounts::services::Service::Calendars => services.calendars,
        kernoid_accounts::services::Service::Files => services.files,
    }
}

/// The services of this installation; identity is always there.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub(crate) struct ServicesView {
    /// Mail: JMAP Mail, SMTP, IMAP.
    mail: bool,
    /// Calendars and contacts: JMAP, CalDAV, CardDAV.
    calendars: bool,
    /// Files: JMAP FileNode, WebDAV, links.
    files: bool,
    /// The relay of end-to-end encrypted spaces, below `/relay/<program>/v2/`.
    relay: bool,
    /// Notifications: the inbox and its settings (KPR 0019), JMAP `Notification/*` and `/v1/account/notifications`.
    notifications: bool,
}

/// The services this installation runs; anyone may ask.
#[utoipa::path(get, path = "/v1/services", tag = "meta", security(()), responses((status = 200, body = ServicesView)))]
pub(crate) async fn list(State(state): State<AppState>) -> Json<ServicesView> {
    let services = state.services;
    Json(ServicesView {
        mail: services.mail,
        calendars: services.calendars,
        files: services.files,
        relay: services.relay,
        notifications: services.notifications,
    })
}
