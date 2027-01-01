// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logging in at a service: its AuthnRequest becomes an auth request, bound to the browser that brought it; what the login
//! UI finishes is answered with a Response that the same browser posts to the service.

use jiff::Timestamp;
use kernoid_accounts::InstanceInfo;
use uuid::Uuid;

use super::{MAX_RELAY_STATE, Service, certificates};
use crate::{
    Oidc, OidcError, Result,
    application::ApplicationInfo,
    federation::{is_secret, refused},
    flow::{ROLES_SCOPE, UI_ERRORS, with_query},
    internal, lifetime, lookup_hash, random_secret,
    saml::{
        SloMessage,
        idp::{self, AssertionOut, Refusal, ResponseOut},
        send::{Message, Step},
    },
    saml_app::{Binding, NameIdFormat},
};

/// A login has begun: where the browser goes, and the secret of the cookie its answer is bound to.
#[derive(Clone)]
pub struct SamlStart {
    pub url: String,
    pub secret: String,
}

impl std::fmt::Debug for SamlStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlStart").field("url", &self.url).finish_non_exhaustive()
    }
}

/// What an AuthnRequest leads to.
#[derive(Debug, Clone)]
pub enum SamlSso {
    Login(SamlStart),
    /// An answer at once: kernoid cannot do what the service asks for.
    Answer(Step),
}

/// What an auth request keeps of an AuthnRequest, or of a login that begins at kernoid.
#[derive(Default)]
struct Pending<'a> {
    acs_url: &'a str,
    relay_state: Option<&'a str>,
    request_id: Option<&'a str>,
    prompt: Vec<String>,
    contexts: Vec<String>,
    subject: Option<&'a str>,
}

const FINISHED: &str = "this login is unknown, over, or was begun in another browser; start again at the application";

impl Oidc {
    /// Where the login UI sends the browser once a SAML login is finished, or was declined.
    pub(crate) fn saml_respond_url(
        &self,
        instance: &InstanceInfo,
        application: &ApplicationInfo,
        pairs: &[(&str, &str)],
    ) -> Result<String> {
        let tenant = application.tenant.ok_or(OidcError::InvalidClient)?;
        with_query(&format!("{}/respond", self.saml_idp(instance, tenant).entity_id), pairs)
    }

    /// The single sign-on service of a tenant: an AuthnRequest in either binding. `known` is the secret of the browser's
    /// cookie, if it has one: several logins may be under way.
    pub async fn saml_sso(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        message: SloMessage,
        known: Option<&str>,
    ) -> Result<SamlSso> {
        let idp = self.active_idp(instance, tenant).await?;
        if !message.request {
            return Err(refused("this address takes AuthnRequests"));
        }
        let (message, request) = crate::aside(move || {
            let request = idp::read_authn_request(&message.xml);
            (message, request)
        })
        .await?;
        let request = request.map_err(|error| refused(error.to_string()))?;
        let service = self.service_by_entity(tenant, &request.issuer).await?;
        let keys = certificates(&service.saml);
        let (relay_state, signed) = crate::aside(move || {
            let signed = message.is_signed().and_then(|signed| match signed {
                true => message.verify(&keys).map(|()| true),
                false => Ok(false),
            });
            (message.relay_state, signed)
        })
        .await?;
        let signed = signed.map_err(|error| refused(error.to_string()))?;
        if relay_state.as_ref().is_some_and(|state| state.len() > MAX_RELAY_STATE) {
            return Err(refused(format!("a RelayState has at most {MAX_RELAY_STATE} bytes")));
        }
        let acs_url = idp::check_authn_request(&request, &service.saml, &idp.sso_url, signed, Timestamp::now())
            .map_err(|error| refused(error.to_string()))?;
        // From here on it is known where an answer belongs.
        let mut refusal = request.refused;
        if request.name_id_format.as_deref().is_some_and(|format| format != service.saml.name_id.uri()) {
            refusal = refusal.or(Some(Refusal::InvalidNameIdPolicy));
        }
        if let Some(refusal) = refusal {
            let answer = self.refusal(instance, &service, acs_url, Some(&request.id), refusal).await?;
            return Ok(SamlSso::Answer(posted(&answer, acs_url, relay_state.as_deref())?));
        }
        let mut prompt = Vec::new();
        match (request.passive, request.force) {
            // To log in again without asking the person anything cannot be.
            (true, true) => {
                let answer = self.refusal(instance, &service, acs_url, Some(&request.id), Refusal::NoPassive).await?;
                return Ok(SamlSso::Answer(posted(&answer, acs_url, relay_state.as_deref())?));
            }
            (true, false) => prompt.push("none".to_owned()),
            (false, true) => prompt.push("login".to_owned()),
            (false, false) => {}
        }
        let pending = Pending {
            acs_url,
            relay_state: relay_state.as_deref(),
            request_id: Some(&request.id),
            prompt,
            contexts: request.contexts,
            subject: request.subject.as_deref(),
        };
        self.park(instance, &service, pending, known).await.map(SamlSso::Login)
    }

    /// A login that begins at kernoid, for an application that allows it. Nothing of it comes from the address but which
    /// application is meant.
    pub async fn saml_start(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        application: Uuid,
        known: Option<&str>,
    ) -> Result<SamlStart> {
        self.active_idp(instance, tenant).await?;
        let unknown = || refused("a login to this application does not begin here");
        let service = match self.application(application).await {
            Ok(info) if info.tenant == Some(tenant) => Service::of(info).ok_or_else(unknown)?,
            Ok(_) | Err(OidcError::InvalidClient) => return Err(unknown()),
            Err(error) => return Err(error),
        };
        if !service.saml.idp_initiated {
            return Err(unknown());
        }
        let acs = service.saml.acs_urls.first().ok_or_else(unknown)?;
        let pending = Pending {
            acs_url: &acs.url,
            relay_state: service.saml.default_relay_state.as_deref(),
            ..Pending::default()
        };
        self.park(instance, &service, pending, known).await
    }

    /// Keeps a login for the login UI.
    async fn park(
        &self,
        instance: &InstanceInfo,
        service: &Service,
        pending: Pending<'_>,
        known: Option<&str>,
    ) -> Result<SamlStart> {
        let secret = match known.filter(|known| is_secret(known)) {
            Some(known) => known.to_owned(),
            None => random_secret("")?,
        };
        // What the login UI shows, and what a consent covers.
        let mut scopes = vec!["openid".to_owned(), "profile".to_owned(), "email".to_owned()];
        if service.saml.attributes.iter().any(|attribute| attribute.source.is_list()) {
            scopes.push(ROLES_SCOPE.to_owned());
        }
        let id = random_secret("ar1.")?;
        sqlx::query!(
            "INSERT INTO auth_requests
                 (id, instance_id, application_id, redirect_uri, scopes, state, prompt, browser_hash, saml_request_id,
                  saml_contexts, saml_subject, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now() + make_interval(secs => $12))",
            id,
            instance.id,
            service.info.id,
            pending.acs_url,
            &scopes,
            pending.relay_state,
            &pending.prompt,
            &lookup_hash(&secret)[..],
            pending.request_id,
            &pending.contexts,
            pending.subject,
            lifetime::AUTH_REQUEST.as_secs() as f64,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        let url = with_query(&self.login_url(instance), &[("authRequest", id.as_str())])?;
        Ok(SamlStart { url, secret })
    }

    async fn refusal(
        &self,
        instance: &InstanceInfo,
        service: &Service,
        acs_url: &str,
        request: Option<&str>,
        why: Refusal,
    ) -> Result<Message> {
        let holder = self.idp_holder(instance, service.tenant);
        let key = self.active_key(&holder).await?;
        let (response_id, acs_url, request) = (random_secret("_")?, acs_url.to_owned(), request.map(str::to_owned));
        crate::aside(move || {
            let response = ResponseOut {
                response_id: &response_id,
                idp_entity_id: &holder.entity,
                acs_url: &acs_url,
                in_response_to: request.as_deref(),
                now: Timestamp::now(),
            };
            response.refuse(why, &key)
        })
        .await?
        .map_err(internal)
    }

    /// The browser comes back from the login UI, with the one-time code of a finished login: the Response it posts to the
    /// service. Only in the browser that began it.
    pub async fn saml_respond(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        code: &str,
        browser: Option<&str>,
    ) -> Result<Step> {
        self.active_idp(instance, tenant).await?;
        let over = || refused(FINISHED);
        let browser = browser.ok_or_else(over)?;
        let login = sqlx::query!(
            r#"DELETE FROM authorization_codes c
               USING auth_requests r, sessions s LEFT JOIN live_sessions l ON l.id = s.id, accounts a, applications p, tenants t
               WHERE c.code_hash = $1 AND c.expires_at > now() AND r.id = c.auth_request_id AND r.browser_hash = $2
                 AND r.instance_id = $3 AND p.id = r.application_id AND p.tenant_id = $4 AND s.id = c.session_id
                 AND a.id = c.account_id AND t.id = a.tenant_id
               RETURNING r.application_id, r.redirect_uri, r.state, r.saml_request_id, r.saml_contexts, r.saml_subject,
                         s.id AS session, s.checks, s.created_at, coalesce(l.expires_at, s.expires_at) AS "expires_at!", a.id AS account, a.tenant_id,
                         (l.ends_at > now() AND a.active AND t.active) IS TRUE AS "lives!""#,
            &lookup_hash(code)[..],
            &lookup_hash(browser)[..],
            instance.id,
            tenant,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(over)?;
        let service = Service::of(self.application(login.application_id).await?).ok_or_else(over)?;
        // The settings may have changed meanwhile.
        if !service.saml.acs_urls.iter().any(|acs| acs.url == login.redirect_uri) {
            return Err(over());
        }
        let (acs_url, request) = (login.redirect_uri.as_str(), login.saml_request_id.as_deref());
        let refuse = async |why: Refusal| {
            posted(&self.refusal(instance, &service, acs_url, request, why).await?, acs_url, login.state.as_deref())
        };
        if !login.lives || !self.may_use(&service.info, login.account, login.tenant_id).await? {
            return refuse(Refusal::RequestDenied).await;
        }
        let person = self.identity.person(login.account).await?;
        let roles: Vec<String> = match service.info.project {
            Some(project) => self.identity.account_project_roles(project, login.account).await?.into_iter().collect(),
            None => Vec::new(),
        };
        let name_id = match service.saml.name_id {
            NameIdFormat::Persistent => Some(self.persistent_name(login.application_id, login.account).await?),
            NameIdFormat::Transient => Some(random_secret("_")?),
            NameIdFormat::Email => person.email.clone(),
            NameIdFormat::Unspecified => {
                service.saml.name_id_source.as_ref().and_then(|source| person.values(source, &roles).into_iter().next())
            }
        };
        let Some(name_id) = name_id.filter(|name| !name.trim().is_empty()) else {
            tracing::info!(application = %login.application_id, "SAML login refused: the account has no such identifier");
            return refuse(Refusal::InvalidNameIdPolicy).await;
        };
        if login.saml_subject.as_ref().is_some_and(|wanted| *wanted != name_id) {
            return refuse(Refusal::UnknownPrincipal).await;
        }
        let multi_factor = kernoid_accounts::session::is_multi_factor(&login.checks);
        let password = login.checks.iter().any(|check| check == "password");
        let Some(context) = idp::context_of(&login.saml_contexts, password, multi_factor) else {
            return refuse(Refusal::NoAuthnContext).await;
        };
        let session_index = random_secret("_")?;
        sqlx::query!(
            "INSERT INTO saml_app_sessions (session_index, session_id, application_id, name_id, name_id_format)
             VALUES ($1, $2, $3, $4, $5)",
            session_index,
            login.session,
            login.application_id,
            name_id,
            service.saml.name_id.uri(),
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        let holder = self.idp_holder(instance, service.tenant);
        let key = self.active_key(&holder).await?;
        let (response_id, assertion_id) = (random_secret("_")?, random_secret("_")?);
        let (acs, request) = (acs_url.to_owned(), login.saml_request_id.clone());
        let (logged_in, session_ends) = (login.created_at.to_jiff(), login.expires_at.to_jiff());
        let saml = service.saml;
        let response = crate::aside(move || {
            let encrypt_for = saml.encryption_certificate.as_deref().map(crate::saml::certificate).transpose()?;
            let response = ResponseOut {
                response_id: &response_id,
                idp_entity_id: &holder.entity,
                acs_url: &acs,
                in_response_to: request.as_deref(),
                now: Timestamp::now(),
            };
            let assertion = AssertionOut {
                assertion_id: &assertion_id,
                sp_entity_id: &saml.entity_id,
                name_id: &name_id,
                name_id_format: saml.name_id,
                session_index: &session_index,
                logged_in,
                session_ends,
                context: &context,
                attributes: saml
                    .attributes
                    .iter()
                    .map(|attribute| (attribute, person.values(&attribute.source, &roles)))
                    .collect(),
                encrypt_for: encrypt_for.as_deref(),
            };
            response.assert(&assertion, &key)
        })
        .await?
        .map_err(internal)?;
        posted(&response, acs_url, login.state.as_deref())
    }

    /// The same for a login that ended without one: declined, or impossible without asking (`IsPassive`). `error` is one of
    /// [`UI_ERRORS`].
    pub async fn saml_respond_declined(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        request: &str,
        error: &str,
        browser: Option<&str>,
    ) -> Result<Step> {
        self.active_idp(instance, tenant).await?;
        let over = || refused(FINISHED);
        let browser = browser.ok_or_else(over)?;
        if !UI_ERRORS.contains(&error) {
            return Err(over());
        }
        let login = sqlx::query!(
            "UPDATE auth_requests r SET denied_at = now() FROM applications p
             WHERE r.id = $1 AND r.browser_hash = $2 AND r.instance_id = $3 AND p.id = r.application_id
               AND p.tenant_id = $4 AND r.session_id IS NULL AND r.denied_at IS NULL AND r.expires_at > now()
             RETURNING r.application_id, r.redirect_uri, r.state, r.saml_request_id, r.prompt",
            request,
            &lookup_hash(browser)[..],
            instance.id,
            tenant,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(over)?;
        let service = Service::of(self.application(login.application_id).await?).ok_or_else(over)?;
        if !service.saml.acs_urls.iter().any(|acs| acs.url == login.redirect_uri) {
            return Err(over());
        }
        let passive = login.prompt.iter().any(|prompt| prompt == "none");
        let why = match (passive, error) {
            (true, _) => Refusal::NoPassive,
            (false, "access_denied" | "consent_required") => Refusal::RequestDenied,
            (false, _) => Refusal::AuthnFailed,
        };
        let acs_url = login.redirect_uri.as_str();
        let answer = self.refusal(instance, &service, acs_url, login.saml_request_id.as_deref(), why).await?;
        posted(&answer, acs_url, login.state.as_deref())
    }

    /// The identifier an application knows an account by: random, made at the first login, the same ever after.
    async fn persistent_name(&self, application: Uuid, account: Uuid) -> Result<String> {
        sqlx::query!(
            "INSERT INTO saml_name_ids (application_id, account_id, name_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            application,
            account,
            random_secret("")?,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        sqlx::query_scalar!(
            "SELECT name_id FROM saml_name_ids WHERE application_id = $1 AND account_id = $2",
            application,
            account,
        )
        .fetch_one(self.pool())
        .await
        .map_err(internal)
    }
}

/// A Response on its way: always posted (SAML Profiles, 4.1.2), signed already.
fn posted(response: &Message, acs_url: &str, relay_state: Option<&str>) -> Result<Step> {
    response.step(acs_url, Binding::Post, relay_state, None).map_err(internal)
}
