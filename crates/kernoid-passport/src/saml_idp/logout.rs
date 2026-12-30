// SPDX-License-Identifier: AGPL-3.0-or-later
//! Single logout (KPR 0023, 7.5 and 8): a service asks for it, a person logs out at kernoid, or a session ends without a
//! browser. What needs the browser is a page of kernoid's that tells the services in frames and goes on; what does not
//! is a queue the worker sends from, in SOAP, for both of kernoid's roles.

use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use kernoid_accounts::{IdentityError, InstanceInfo};
use kernoid_jobs::Backoff;
use url::Url;
use uuid::Uuid;

use super::{Service, certificates};
use crate::{
    Oidc, OidcError, Result,
    federation::{LOGIN_LIFETIME, refused},
    internal,
    logout::{ATTEMPTS, Delivered},
    random_secret,
    saml::{
        self, LogoutRequestIn, SloMessage, SpKey,
        send::{self, LogoutRequestOut, Step},
    },
};

/// How far a service's clock may be behind kernoid's.
const LEEWAY: SignedDuration = SignedDuration::from_mins(2);
/// How long a browser waits for the services kernoid tells itself, before it hears that not all confirmed.
const PATIENCE: Duration = Duration::from_secs(5);
/// How many notices one round sends at most.
const BATCH: i64 = 20;
/// While one worker sends a notice, others leave it alone for this long.
const LEASE: Duration = Duration::from_secs(60);
const BACKOFF: Backoff =
    Backoff { base: Duration::from_secs(30), factor: 2.0, max: Duration::from_secs(6 * 60 * 60), jitter: 0.0 };

/// What the browser is shown of a logout under way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogoutPage {
    /// Tell these addresses in frames, then go on.
    Frames {
        frames: Vec<String>,
        next: String,
    },
    Step(Step),
}

/// What comes after everybody was told.
#[derive(Debug, Default)]
pub(crate) struct Afterwards {
    /// The browser goes here first, then comes back.
    pub(crate) next: Option<Step>,
    /// The service that asked, its request and its `RelayState`: it is answered.
    pub(crate) service: Option<(Uuid, String, Option<String>)>,
    /// Else the browser ends here; without it, at the login UI.
    pub(crate) return_to: Option<String>,
}

/// A session at an application that can only be told through the browser.
pub(crate) struct AppSession {
    application_id: Uuid,
    session_index: String,
    name_id: String,
    name_id_format: String,
}

impl Oidc {
    /// The logins of `sessions` at SAML applications that only the browser can tell of a logout.
    pub(crate) async fn browser_apps(&self, sessions: &[Uuid]) -> Result<Vec<AppSession>> {
        sqlx::query_as!(
            AppSession,
            "SELECT s.application_id, s.session_index, s.name_id, s.name_id_format
             FROM saml_app_sessions s JOIN applications a ON a.id = s.application_id
             WHERE s.session_id = ANY($1) AND a.active AND a.saml ->> 'slo_url' IS NOT NULL
               AND a.saml ->> 'slo_soap_url' IS NULL
             ORDER BY s.created_at",
            sessions,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)
    }

    fn logout_url(&self, instance: &InstanceInfo, logout: &str) -> String {
        format!("{}/saml/logout/{logout}", self.issuer(&instance.primary_domain))
    }

    /// Keeps a logout for the browser: returns its id, and the frames that tell `apps`, after `frames`.
    pub(crate) async fn keep_logout(
        &self,
        instance: &InstanceInfo,
        sessions: &[Uuid],
        apps: &[AppSession],
        mut frames: Vec<String>,
        then: &Afterwards,
    ) -> Result<(String, Vec<String>)> {
        let id = random_secret("")?;
        let mut requests = Vec::new();
        for app in apps {
            let request = random_secret("_")?;
            frames.push(format!("{}/{request}", self.logout_url(instance, &id)));
            requests.push((request, app));
        }
        let (application, request, relay_state) = match &then.service {
            Some((application, request, relay)) => (Some(*application), Some(request.as_str()), relay.as_deref()),
            None => (None, None, None),
        };
        let mut tx = self.pool().begin().await.map_err(internal)?;
        sqlx::query!(
            "INSERT INTO saml_app_logouts
                 (id, instance_id, sessions, frames, next, application_id, request_id, relay_state, return_to, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now() + make_interval(secs => $10))",
            id,
            instance.id,
            sessions,
            &frames,
            then.next.as_ref().map(Step::to_text),
            application,
            request,
            relay_state,
            then.return_to,
            LOGIN_LIFETIME.as_secs() as f64,
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        for (request, app) in requests {
            sqlx::query!(
                "INSERT INTO saml_app_logout_requests
                     (request_id, logout_id, application_id, session_index, name_id, name_id_format)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                request,
                id,
                app.application_id,
                app.session_index,
                app.name_id,
                app.name_id_format,
            )
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
        Ok((id, frames))
    }

    /// The address that takes the browser through `step` – itself, if it is one.
    pub(crate) async fn step_address(&self, instance: &InstanceInfo, step: Step) -> Result<String> {
        match step {
            Step::Redirect(url) => Ok(url),
            step @ Step::Post(_) => {
                let then = Afterwards { next: Some(step), ..Afterwards::default() };
                let (id, _) = self.keep_logout(instance, &[], &[], Vec::new(), &then).await?;
                Ok(self.logout_url(instance, &id))
            }
        }
    }

    /// Ends `sessions` and returns kernoid's page that tells everybody else: applications in frames and by SOAP, and the
    /// SAML provider a session came from.
    pub(crate) async fn log_out_everywhere(
        &self,
        instance: &InstanceInfo,
        sessions: &[Uuid],
        creator: &str,
        then: Afterwards,
    ) -> Result<String> {
        let apps = self.browser_apps(sessions).await?;
        let mut frames = Vec::new();
        let mut provider = None;
        for session in sessions {
            frames.extend(self.frontchannel(instance, *session).await?);
            // One browser, one provider: another session's hears of it by SOAP, if it can.
            if provider.is_none() && then.next.is_none() {
                provider = self.saml_session(*session).await?.map(|saml| (*session, saml));
            }
        }
        let (id, _) = self.keep_logout(instance, sessions, &apps, frames, &then).await?;
        let page = self.logout_url(instance, &id);
        for session in sessions {
            match self.identity.terminate_session_by_id(instance.id, *session, creator).await {
                // Ended already: nothing to do.
                Ok(()) | Err(IdentityError::NotFound(_) | IdentityError::InvalidSession) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if let Some((session, saml)) = provider {
            let back = format!("{page}/next");
            match self.saml_logout_step(instance, session, saml, Some(&back)).await {
                Ok(Some(step)) => {
                    sqlx::query!("UPDATE saml_app_logouts SET next = $2 WHERE id = $1", id, step.to_text())
                        .execute(self.pool())
                        .await
                        .map_err(internal)?;
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, "SAML single logout at the provider failed"),
            }
        }
        // Those kernoid tells itself are told now, so that the answer can say whether they confirmed; what fails or takes
        // longer the worker tries again.
        match tokio::time::timeout(PATIENCE, self.deliver_saml_logouts(Some(sessions))).await {
            Ok(Ok(_)) | Err(_) => {}
            Ok(Err(error)) => tracing::warn!(%error, "SAML logout by SOAP failed"),
        }
        Ok(page)
    }

    /// The single logout service of a tenant: a service's LogoutRequest, or its LogoutResponse in a frame of kernoid's.
    /// Returns where the browser goes – nowhere, for an answer.
    pub async fn saml_idp_slo(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        message: SloMessage,
    ) -> Result<Option<String>> {
        let slo_here = self.active_idp(instance, tenant).await?.slo_url;
        if !message.request {
            return self.saml_app_confirmed(instance, tenant, &slo_here, message).await.map(|()| None);
        }
        let now = Timestamp::now();
        let (message, request) = crate::aside(move || {
            let request = saml::read_logout_request(&message.xml, &slo_here, now);
            (message, request)
        })
        .await?;
        let request = request.map_err(|error| refused(error.to_string()))?;
        let service = self.service_by_entity(tenant, &request.issuer).await?;
        let message = verified(message, &service).await?;
        if message.relay_state.as_ref().is_some_and(|state| state.len() > super::MAX_RELAY_STATE) {
            return Err(refused(format!("a RelayState has at most {} bytes", super::MAX_RELAY_STATE)));
        }
        let issued = check_logout_request(&request, now)?;
        // Only sessions from before the request: sent again, it ends nothing begun since.
        let sessions = sqlx::query_scalar!(
            "DELETE FROM saml_app_sessions s USING sessions k
             WHERE k.id = s.session_id AND k.instance_id = $5 AND s.application_id = $1 AND s.name_id = $2
               AND (cardinality($3::text[]) = 0 OR s.session_index = ANY ($3)) AND s.created_at <= $4
             RETURNING s.session_id",
            service.info.id,
            request.name_id,
            &request.session_indexes,
            jiff_sqlx::ToSqlx::to_sqlx(issued + LEEWAY),
            instance.id,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let then =
            Afterwards { service: Some((service.info.id, request.id, message.relay_state)), ..Afterwards::default() };
        let creator = format!("application:{}", service.info.id);
        self.log_out_everywhere(instance, &sessions, &creator, then).await.map(Some)
    }

    /// A service's LogoutResponse to a request kernoid sent it in a frame.
    async fn saml_app_confirmed(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        slo_here: &str,
        message: SloMessage,
    ) -> Result<()> {
        let here = slo_here.to_owned();
        let (message, answer) = crate::aside(move || {
            let answer = saml::read_logout_response(&message.xml, &here);
            (message, answer)
        })
        .await?;
        let (request, issuer, done) = answer.map_err(|error| refused(error.to_string()))?;
        let service = self.service_by_entity(tenant, &issuer).await?;
        verified(message, &service).await?;
        let known = sqlx::query!(
            "UPDATE saml_app_logout_requests r SET confirmed_at = CASE WHEN $4 THEN now() END FROM saml_app_logouts l
             WHERE r.request_id = $1 AND r.application_id = $2 AND l.id = r.logout_id AND l.instance_id = $3
               AND l.expires_at > now()",
            request,
            service.info.id,
            instance.id,
            done,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        match known.rows_affected() {
            0 => Err(refused("this logout is unknown or has expired")),
            _ => Ok(()),
        }
    }

    /// What a frame of the logout page sends its service: kernoid's LogoutRequest, in the binding the service takes.
    pub async fn saml_logout_frame(&self, instance: &InstanceInfo, logout: &str, request: &str) -> Result<Step> {
        let row = sqlx::query!(
            "SELECT r.application_id, r.session_index, r.name_id, r.name_id_format
             FROM saml_app_logout_requests r JOIN saml_app_logouts l ON l.id = r.logout_id
             WHERE r.request_id = $1 AND l.id = $2 AND l.instance_id = $3 AND l.expires_at > now()",
            request,
            logout,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?;
        let row = row.ok_or_else(|| refused("this logout is unknown or has expired"))?;
        let service = Service::of(self.application(row.application_id).await?);
        let service = service.ok_or_else(|| refused("the application is switched off"))?;
        let url = service.saml.slo_url.clone().ok_or_else(|| refused("the application has no logout address"))?;
        let holder = self.idp_holder(instance, service.tenant);
        let key = self.active_key(&holder).await?;
        let request = request.to_owned();
        crate::aside(move || {
            let request = LogoutRequestOut {
                destination: &url,
                request_id: &request,
                issuer: &holder.entity,
                name_id: &row.name_id,
                name_id_format: Some(&row.name_id_format),
                session_index: Some(&row.session_index),
                by_person: true,
                now: Timestamp::now(),
            };
            send::logout_request(&request).step(&url, service.saml.slo_binding, None, Some(&key))
        })
        .await?
        .map_err(internal)
    }

    /// A logout under way, as the browser comes to it: the frames first, once; then on.
    pub async fn saml_logout_page(&self, instance: &InstanceInfo, logout: &str) -> Result<LogoutPage> {
        let frames = sqlx::query_scalar!(
            r#"WITH shown AS (SELECT id, frames FROM saml_app_logouts
                              WHERE id = $1 AND instance_id = $2 AND expires_at > now() FOR UPDATE)
               UPDATE saml_app_logouts l SET frames = '{}' FROM shown WHERE l.id = shown.id
               RETURNING shown.frames AS "frames!""#,
            logout,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?;
        match frames {
            Some(frames) if !frames.is_empty() => {
                Ok(LogoutPage::Frames { frames, next: format!("{}/next", self.logout_url(instance, logout)) })
            }
            Some(_) => self.saml_logout_next(instance, logout).await.map(LogoutPage::Step),
            None => Err(refused("this logout is unknown or has expired")),
        }
    }

    /// Where a logout goes on after its frames: to the provider, once, and at the end to the service that asked, with
    /// kernoid's answer, or where the browser came from.
    pub async fn saml_logout_next(&self, instance: &InstanceInfo, logout: &str) -> Result<Step> {
        let next = sqlx::query_scalar!(
            r#"WITH taken AS (SELECT id, next FROM saml_app_logouts
                              WHERE id = $1 AND instance_id = $2 AND expires_at > now() AND next IS NOT NULL FOR UPDATE)
               UPDATE saml_app_logouts l SET next = NULL FROM taken WHERE l.id = taken.id RETURNING taken.next AS "next!""#,
            logout,
            instance.id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?;
        if let Some(step) = next.as_deref().and_then(Step::from_text) {
            return Ok(step);
        }
        let mut tx = self.pool().begin().await.map_err(internal)?;
        let incomplete = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM saml_app_logout_requests WHERE logout_id = $1 AND confirmed_at IS NULL)
                   OR EXISTS (SELECT 1 FROM saml_logout_notices n JOIN saml_app_logouts l ON n.session_id = ANY (l.sessions)
                              WHERE l.id = $1) AS "incomplete!""#,
            logout,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(internal)?;
        let done = sqlx::query!(
            "DELETE FROM saml_app_logouts WHERE id = $1 AND instance_id = $2 AND expires_at > now()
             RETURNING application_id, request_id, relay_state, return_to",
            logout,
            instance.id,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let done = done.ok_or_else(|| refused("this logout is unknown or has expired"))?;
        if let (Some(application), Some(request)) = (done.application_id, done.request_id)
            && let Some(service) = Service::of(self.application(application).await?)
            && let Some(url) = service.saml.slo_response_url.clone().or(service.saml.slo_url.clone())
        {
            let holder = self.idp_holder(instance, service.tenant);
            let key = self.active_key(&holder).await?;
            let id = random_secret("_")?;
            return crate::aside(move || {
                let answer = send::logout_response(&url, &id, &request, &holder.entity, incomplete, Timestamp::now());
                answer.step(&url, service.saml.slo_binding, done.relay_state.as_deref(), Some(&key))
            })
            .await?
            .map_err(internal);
        }
        let end = done.return_to.unwrap_or_else(|| format!("{}/logged-out", self.login_url(instance)));
        Ok(Step::Redirect(end))
    }

    // Without a browser

    /// Queues LogoutRequests for sessions that ended – to the applications they logged in to and the provider they came
    /// from, where these take SOAP – and sends those that are due; with `only`, just those of these sessions.
    pub async fn deliver_saml_logouts(&self, only: Option<&[Uuid]>) -> Result<Delivered> {
        let mut tx = self.pool().begin().await.map_err(internal)?;
        let mut queued = sqlx::query!(
            "WITH ended AS (
                 DELETE FROM saml_app_sessions x USING sessions s
                 WHERE s.id = x.session_id AND s.terminated_at IS NOT NULL AND ($1::uuid[] IS NULL OR s.id = ANY ($1))
                 RETURNING x.application_id, x.session_id, x.name_id, x.name_id_format, x.session_index, s.instance_id)
             INSERT INTO saml_logout_notices
                 (id, instance_id, session_id, application_id, name_id, name_id_format, session_index)
             SELECT gen_random_uuid(), e.instance_id, e.session_id, e.application_id, e.name_id, e.name_id_format,
                    e.session_index
             FROM ended e JOIN applications a ON a.id = e.application_id
             WHERE a.active AND a.saml ->> 'slo_soap_url' IS NOT NULL",
            only,
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        queued += sqlx::query!(
            "WITH ended AS (
                 DELETE FROM idp_sessions x USING sessions s
                 WHERE s.id = x.session_id AND s.terminated_at IS NOT NULL AND ($1::uuid[] IS NULL OR s.id = ANY ($1))
                 RETURNING x.idp_id, x.session_id, x.name_id, x.name_id_format, x.session_index, s.instance_id)
             INSERT INTO saml_logout_notices
                 (id, instance_id, session_id, idp_id, name_id, name_id_format, session_index)
             SELECT gen_random_uuid(), e.instance_id, e.session_id, e.idp_id, e.name_id, e.name_id_format, e.session_index
             FROM ended e JOIN identity_providers p ON p.id = e.idp_id
             WHERE p.active AND p.saml_slo_soap_url IS NOT NULL",
            only,
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        // Taken for a while, so that no other worker sends them at the same time.
        let due = sqlx::query_as!(
            Notice,
            "UPDATE saml_logout_notices SET next_attempt_at = now() + make_interval(secs => $1), attempts = attempts + 1
             WHERE id IN (
                 SELECT id FROM saml_logout_notices
                 WHERE next_attempt_at <= now() AND attempts < $2 AND ($4::uuid[] IS NULL OR session_id = ANY ($4))
                 ORDER BY next_attempt_at LIMIT $3 FOR UPDATE SKIP LOCKED)
             RETURNING id, instance_id, idp_id, application_id, name_id, name_id_format, session_index, attempts",
            LEASE.as_secs() as f64,
            ATTEMPTS,
            BATCH,
            only,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;

        let outcomes = futures_util::future::join_all(due.iter().map(|notice| self.send_notice(notice))).await;
        let mut result = Delivered { queued, ..Delivered::default() };
        for (notice, outcome) in due.iter().zip(outcomes) {
            match outcome {
                Ok(()) => {
                    result.delivered += 1;
                    sqlx::query!("DELETE FROM saml_logout_notices WHERE id = $1", notice.id)
                        .execute(self.pool())
                        .await
                        .map_err(internal)?;
                }
                Err(error) => {
                    result.failed += 1;
                    tracing::warn!(
                        application = ?notice.application_id, provider = ?notice.idp_id, %error, "SAML logout by SOAP failed"
                    );
                    sqlx::query!(
                        "UPDATE saml_logout_notices SET last_error = $2, next_attempt_at = now() + make_interval(secs => $3)
                         WHERE id = $1",
                        notice.id,
                        error.chars().take(500).collect::<String>(),
                        BACKOFF.delay(notice.attempts as u32 + 1, 0.0).as_secs() as f64,
                    )
                    .execute(self.pool())
                    .await
                    .map_err(internal)?;
                }
            }
        }
        Ok(result)
    }

    /// Whom a notice goes to: address, entity ID and certificates there, and kernoid's own entity ID and key for it. None:
    /// switched off since.
    async fn receiver(&self, notice: &Notice) -> Result<Option<Receiver>> {
        let instances = self.identity.instances().await?;
        let Some(instance) = instances.into_iter().find(|instance| instance.id == notice.instance_id) else {
            return Ok(None);
        };
        if let Some(application) = notice.application_id {
            let service = match self.application(application).await {
                Ok(info) => Service::of(info),
                Err(OidcError::InvalidClient) => None,
                Err(error) => return Err(error),
            };
            let Some(service) = service else { return Ok(None) };
            let certificates = certificates(&service.saml);
            let holder = self.idp_holder(&instance, service.tenant);
            let Some(url) = service.saml.slo_soap_url else { return Ok(None) };
            let key = self.active_key(&holder).await?;
            return Ok(Some(Receiver { url, entity: service.saml.entity_id, certificates, own: holder.entity, key }));
        }
        let Some(idp) = notice.idp_id else { return Ok(None) };
        let info = self.identity_provider(idp).await?;
        let Some(saml) = info.settings.saml.filter(|_| info.active) else { return Ok(None) };
        let Some(url) = saml.slo_soap_url else { return Ok(None) };
        let certificates = saml.certificates.iter().filter_map(|given| saml::certificate(given).ok()).collect();
        let key = self.saml_sp_key(&instance).await?;
        let own = self.saml_entity_id(&instance.primary_domain);
        Ok(Some(Receiver { url, entity: info.settings.issuer, certificates, own, key }))
    }

    async fn send_notice(&self, notice: &Notice) -> std::result::Result<(), String> {
        let Some(receiver) = self.receiver(notice).await.map_err(|error| error.to_string())? else { return Ok(()) };
        let url = Url::parse(&receiver.url).map_err(|error| error.to_string())?;
        crate::outbound::check_url(&url, self.allow_private)?;
        let request_id = random_secret("_").map_err(|error| error.to_string())?;
        let request = LogoutRequestOut {
            destination: &receiver.url,
            request_id: &request_id,
            issuer: &receiver.own,
            name_id: &notice.name_id,
            name_id_format: notice.name_id_format.as_deref(),
            session_index: notice.session_index.as_deref(),
            by_person: false,
            now: Timestamp::now(),
        };
        let message = send::logout_request(&request);
        let key = receiver.key;
        let envelope = crate::aside(move || message.soap(&key)).await.map_err(|error| error.to_string())?;
        let response = self
            .outbound
            .post(url)
            .header("content-type", "text/xml; charset=utf-8")
            // SAML Bindings, 3.2.3.
            .header("soapaction", "\"http://www.oasis-open.org/committees/security\"")
            .body(envelope.map_err(|error| error.to_string())?)
            .send()
            .await
            .map_err(|error| error.to_string())?;
        if !response.status().is_success() {
            return Err(format!("the answer was {}", response.status()));
        }
        let body = response.text(send::MAX_SOAP).await.map_err(|error| error.to_string())?;
        crate::aside(move || send::read_soap_answer(&body, &request_id, &receiver.entity, &receiver.certificates))
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())
    }
}

struct Notice {
    id: Uuid,
    instance_id: Uuid,
    idp_id: Option<Uuid>,
    application_id: Option<Uuid>,
    name_id: String,
    name_id_format: Option<String>,
    session_index: Option<String>,
    attempts: i32,
}

struct Receiver {
    url: String,
    entity: String,
    certificates: Vec<Vec<u8>>,
    own: String,
    key: SpKey,
}

/// A logout message, if the service signed it.
async fn verified(message: SloMessage, service: &Service) -> Result<SloMessage> {
    let keys = certificates(&service.saml);
    let (message, checked) = crate::aside(move || {
        let checked = message.is_signed().and_then(|_| message.verify(&keys));
        (message, checked)
    })
    .await?;
    checked.map_err(|error| refused(error.to_string()))?;
    Ok(message)
}

/// When a service's signed LogoutRequest was issued: it must say so, and whom it is for (SAML Bindings, 3.4.5.2).
fn check_logout_request(request: &LogoutRequestIn, now: Timestamp) -> Result<Timestamp> {
    if !request.destination {
        return Err(refused("a signed request must say which address it is meant for"));
    }
    match request.issued {
        Some(issued) if send::recent(issued, now) => Ok(issued),
        _ => Err(refused("the request was not issued just now, or a clock is wrong")),
    }
}
