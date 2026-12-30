// SPDX-License-Identifier: AGPL-3.0-or-later
//! The login at a provider: from the login page there and back, to the one-time code the page exchanges for a session.

use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use kernoid_accounts::{
    Address, IdentityError, InstanceInfo,
    session::{ClientMeta, NewSession},
};
use url::Url;
use uuid::Uuid;

#[cfg(not(feature = "saml"))]
use super::settings::NO_SAML;
use super::{Callback, IdpInfo, IdpSummary, LOGIN_LIFETIME, refused};
use crate::{
    Oidc, OidcError, Result,
    external::{self, Expected, ProviderMetadata},
    internal, lookup_hash, random_secret,
};

const EXPIRED: &str = "This login was not started in this browser, or it has expired. Please start again.";

/// A login waiting for a provider's answer.
struct PendingLogin {
    id: Uuid,
    idp: Uuid,
    verifier: String,
    nonce: String,
    auth_request: Option<String>,
    /// The ID of the AuthnRequest a SAML login answers.
    #[cfg_attr(not(feature = "saml"), allow(dead_code))]
    saml_request: Option<String>,
    /// Started from an account's page: the provider's identity is linked to this account.
    link_account: Option<Uuid>,
}

/// What a provider login found.
#[derive(Debug, Clone)]
pub(crate) enum Resolved {
    /// The account it logs in as, and the session's checks.
    Account(Uuid, Vec<String>),
    /// No linked account, but one with the provider's verified address: linking it is proposed (KPR 0003, 3).
    Proposal { existing: Uuid, subject: String, email: String, name: Option<String>, checks: Vec<String> },
}

/// Who logged in at a SAML provider – kept with the session for single logout.
#[derive(Debug, Clone, Default)]
struct SamlSubject {
    name_id: String,
    format: Option<String>,
    session_index: Option<String>,
    /// When the session at the provider ends, if it says so.
    session_ends: Option<Timestamp>,
}

/// The answer of [`Oidc::exchange_idp_login`].
#[derive(Debug, Clone)]
pub struct IdpLoginResult {
    pub session: NewSession,
    /// The auth request the login was for, to finish next.
    pub auth_request: Option<String>,
}

/// The browser that finishes a login at a provider: the login belongs to the one that started it (KPR 0023, 2).
/// Without that, whoever starts a login – or a link – could have someone else finish it.
#[derive(Clone, Default)]
pub struct Browser {
    /// What its cookie holds ([`Oidc::idp_start`]).
    pub secret: Option<String>,
    /// A browser that would have sent the cookie: the page is on one of the instance's domains. Without the cookie, a
    /// login UI elsewhere – or its server – is taken at its word; the provider's answer itself always needs it.
    pub own_page: bool,
}

impl std::fmt::Debug for Browser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Browser").field("own_page", &self.own_page).finish_non_exhaustive()
    }
}

impl Browser {
    pub(super) fn hash(&self) -> Option<Vec<u8>> {
        self.secret.as_deref().map(|secret| lookup_hash(secret).to_vec())
    }
}

/// Where to send a browser that starts a login at a provider, and what its cookie holds from then on.
#[derive(Clone)]
pub struct IdpStart {
    /// The provider's address; for a SAML provider with `sso_binding` `post` a form, as `saml::send::Step::from_text` reads it.
    pub url: String,
    pub secret: String,
}

impl std::fmt::Debug for IdpStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdpStart").field("url", &self.url).finish_non_exhaustive()
    }
}

fn unreachable(idp: Uuid, error: &external::ExternalError) -> OidcError {
    tracing::warn!(%idp, %error, "identity provider");
    refused("The identity provider could not be reached or answered unexpectedly.")
}

/// A cookie's value kernoid may have made: what [`random_secret`] returns.
pub(crate) fn is_secret(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

impl Oidc {
    // The login

    /// Where logins of an address go: the active provider its domain is routed to, if any. Says nothing about
    /// whether the account exists.
    pub async fn login_options(&self, instance: Uuid, address: &str) -> Result<Option<IdpSummary>> {
        let Ok(address) = Address::parse(address) else { return Ok(None) };
        let Some(tenant) = self.identity.tenant_by_domain(&address.domain()).await? else { return Ok(None) };
        if tenant.instance != instance || !tenant.active {
            return Ok(None);
        }
        let domain = address.domain();
        let row = sqlx::query!(
            "SELECT id, name FROM identity_providers WHERE instance_id = $1 AND active AND $2 = ANY (domains)",
            instance,
            domain.as_str(),
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?;
        Ok(row.map(|row| IdpSummary { id: row.id, name: row.name }))
    }

    /// The providers offered to everyone on the instance's login page.
    pub async fn open_providers(&self, instance: Uuid) -> Result<Vec<IdpSummary>> {
        Ok(sqlx::query!(
            "SELECT id, name FROM identity_providers WHERE instance_id = $1 AND active AND register ORDER BY name",
            instance,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?
        .into_iter()
        .map(|row| IdpSummary { id: row.id, name: row.name })
        .collect())
    }

    /// Starts a login at a provider of a tenant of `instance`; returns the URL to send the browser to – kernoid's own,
    /// which sends it on ([`Self::idp_start`]).
    pub async fn start_idp_login(
        &self,
        instance: &InstanceInfo,
        idp: Uuid,
        auth_request: Option<&str>,
        login_hint: Option<&str>,
    ) -> Result<String> {
        self.start_login(instance, idp, auth_request, login_hint, None).await
    }

    /// Starts a login at a provider that links it to the account of `token` (from the account page, KPR 0003, 3).
    pub async fn start_idp_link(&self, instance: &InstanceInfo, token: &str, idp: Uuid) -> Result<String> {
        // A link is another way into the account, as a passkey is: only after a recent login, with the
        // second factor if the account has one.
        let session = self.identity.factor_session(instance.id, token).await?;
        let info = self.identity_provider(idp).await?;
        if info.tenant.is_some_and(|tenant| tenant != session.account.tenant) {
            return Err(IdentityError::NotFound("the identity provider").into());
        }
        self.start_login(instance, idp, None, None, Some(session.account.id)).await
    }

    /// The browser arrives at `/idp/start?login=<login id>.<code>`: from now on the login is this browser's, by the
    /// secret in its cookie – the one it had (`known`; several logins may be under way) or a new one. An address
    /// opened in another browser as well starts nothing. Fails with the login UI's address that shows why.
    pub async fn idp_start(
        &self,
        instance: &InstanceInfo,
        login: &str,
        known: Option<&str>,
    ) -> std::result::Result<IdpStart, String> {
        let expired = || self.fail_to_ui(instance, EXPIRED, None);
        let (id, code) = login.split_once('.').ok_or_else(expired)?;
        let id = Uuid::parse_str(id).map_err(|_| expired())?;
        let failed = |error: OidcError| {
            tracing::error!(%error, "starting an identity provider login");
            self.fail_to_ui(instance, "The login could not be completed.", None)
        };
        let secret = match known.filter(|known| is_secret(known)) {
            Some(known) => known.to_owned(),
            None => random_secret("").map_err(failed)?,
        };
        let url = sqlx::query_scalar!(
            r#"UPDATE idp_logins SET browser_hash = $4
               WHERE id = $1 AND instance_id = $2 AND start_hash = $3 AND expires_at > now() AND handoff_hash IS NULL
                 AND (browser_hash IS NULL OR browser_hash = $4)
               RETURNING start_url AS "start_url!""#,
            id,
            instance.id,
            &lookup_hash(code)[..],
            &lookup_hash(&secret)[..],
        )
        .fetch_optional(self.pool())
        .await
        .map_err(|error| failed(internal(error)))?
        .ok_or_else(expired)?;
        Ok(IdpStart { url, secret })
    }

    /// Keeps where the login goes on at the provider, and returns kernoid's address that leads there.
    async fn started(&self, instance: &InstanceInfo, id: Uuid, url: &str) -> Result<String> {
        let code = random_secret("")?;
        sqlx::query!(
            "UPDATE idp_logins SET start_hash = $2, start_url = $3 WHERE id = $1",
            id,
            &lookup_hash(&code)[..],
            url,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(format!("{}/idp/start?login={id}.{code}", self.issuer(&instance.primary_domain)))
    }

    async fn start_login(
        &self,
        instance: &InstanceInfo,
        idp: Uuid,
        auth_request: Option<&str>,
        login_hint: Option<&str>,
        link_account: Option<Uuid>,
    ) -> Result<String> {
        let info = self.identity_provider(idp).await?;
        if info.instance != instance.id || !info.active {
            return Err(IdentityError::NotFound("the identity provider").into());
        }
        if let Some(request) = auth_request {
            self.auth_request(instance, request).await?;
        }
        #[cfg(not(feature = "saml"))]
        if info.settings.saml.is_some() {
            return Err(refused(NO_SAML));
        }
        #[cfg(feature = "saml")]
        if let Some(saml) = &info.settings.saml {
            // An xs:ID: `_` and base64url characters.
            let (id, state, request_id) = (Uuid::now_v7(), random_secret("")?, random_secret("_")?);
            sqlx::query!(
                "INSERT INTO idp_logins
                     (id, instance_id, idp_id, state_hash, verifier, nonce, auth_request_id, saml_request_id, expires_at,
                      link_account)
                 VALUES ($1, $2, $3, $4, '', '', $5, $6, now() + make_interval(secs => $7), $8)",
                id,
                instance.id,
                idp,
                &lookup_hash(&state)[..],
                auth_request,
                request_id,
                LOGIN_LIFETIME.as_secs() as f64,
                link_account,
            )
            .execute(self.pool())
            .await
            .map_err(internal)?;
            let (sp, acs) =
                (self.saml_entity_id(&instance.primary_domain), self.saml_acs_url(&instance.primary_domain));
            let key = if saml.sign_requests { Some(self.saml_sp_key(instance).await?) } else { None };
            let request = crate::saml::send::authn_request(&saml.sso_url, &request_id, &sp, &acs, Timestamp::now());
            let step = request
                .step(&saml.sso_url, saml.sso_binding, Some(&state), key.as_ref())
                .map_err(|e| refused(e.to_string()))?;
            return self.started(instance, id, &step.to_text()).await;
        }
        let metadata = external::discover(&self.outbound, &info.settings.issuer, self.allow_private)
            .await
            .map_err(|e| refused(e.to_string()))?;
        let (id, state, verifier, nonce) =
            (Uuid::now_v7(), random_secret("")?, kernoid_crypt::pkce::verifier()?, random_secret("")?);
        sqlx::query!(
            "INSERT INTO idp_logins
                 (id, instance_id, idp_id, state_hash, verifier, nonce, auth_request_id, expires_at, link_account)
             VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(secs => $8), $9)",
            id,
            instance.id,
            idp,
            &lookup_hash(&state)[..],
            verifier,
            nonce,
            auth_request,
            LOGIN_LIFETIME.as_secs() as f64,
            link_account,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        let mut url = Url::parse(&metadata.authorization_endpoint).map_err(internal)?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &info.settings.client_id)
                .append_pair("redirect_uri", &self.idp_redirect_uri(&instance.primary_domain))
                .append_pair("scope", &info.settings.scopes.join(" "))
                .append_pair("state", &state)
                .append_pair("nonce", &nonce)
                .append_pair("code_challenge", &kernoid_crypt::pkce::challenge(&verifier))
                .append_pair("code_challenge_method", "S256");
            if let Some(hint) = login_hint.filter(|hint| hint.len() <= 320) {
                query.append_pair("login_hint", hint);
            }
        }
        self.started(instance, id, url.as_str()).await
    }

    /// The login UI's address after a login at a provider – with a one-time code or with an error.
    fn ui_fragment(&self, instance: &InstanceInfo, pairs: &[(&str, &str)]) -> String {
        format!("{}/idp#{}", self.login_url(instance), kernoid_codec::percent::form::encode(pairs.iter().copied()))
    }

    fn fail_to_ui(&self, instance: &InstanceInfo, message: &str, auth_request: Option<&str>) -> String {
        match auth_request {
            Some(request) => self.ui_fragment(instance, &[("error", message), ("authRequest", request)]),
            None => self.ui_fragment(instance, &[("error", message)]),
        }
    }

    /// Finds the login a provider answers by its `state` (OpenID Connect) or `RelayState` (SAML) – in the browser that
    /// started it, by the secret of its cookie.
    async fn pending_login(
        &self,
        instance: &InstanceInfo,
        state: &str,
        browser: Option<&str>,
    ) -> std::result::Result<PendingLogin, String> {
        let Some(browser) = browser else { return Err(self.fail_to_ui(instance, EXPIRED, None)) };
        let row = sqlx::query!(
            "SELECT id, idp_id, verifier, nonce, auth_request_id, saml_request_id, link_account FROM idp_logins
             WHERE state_hash = $1 AND instance_id = $2 AND expires_at > now() AND handoff_hash IS NULL
               AND browser_hash = $3",
            &lookup_hash(state)[..],
            instance.id,
            &lookup_hash(browser)[..],
        )
        .fetch_optional(self.pool())
        .await;
        match row {
            Ok(Some(row)) => Ok(PendingLogin {
                id: row.id,
                idp: row.idp_id,
                verifier: row.verifier,
                nonce: row.nonce,
                auth_request: row.auth_request_id,
                saml_request: row.saml_request_id,
                link_account: row.link_account,
            }),
            Ok(None) => Err(self.fail_to_ui(instance, EXPIRED, None)),
            Err(error) => {
                tracing::error!(%error, "reading an identity provider login");
                Err(self.fail_to_ui(instance, "The login could not be completed.", None))
            }
        }
    }

    /// Records who logged in and returns the login UI's address with the one-time code – or with the error.
    async fn hand_over(
        &self,
        instance: &InstanceInfo,
        login: &PendingLogin,
        outcome: Result<Resolved>,
        subject: Option<SamlSubject>,
    ) -> String {
        let request = login.auth_request.as_deref();
        let subject = subject.unwrap_or_default();
        let (account, checks) = match outcome {
            Ok(Resolved::Account(account, checks)) => (account, checks),
            Ok(Resolved::Proposal { existing, subject: external, email, name, checks }) => {
                return self
                    .hand_over_proposal(
                        instance,
                        login,
                        existing,
                        &external,
                        &email,
                        name.as_deref(),
                        &checks,
                        subject.session_ends,
                    )
                    .await;
            }
            Err(error) => {
                tracing::info!(idp = %login.idp, %error, "login at an identity provider refused");
                let message = match &error {
                    OidcError::Identity(error) => match error.cause() {
                        IdentityError::Refused(message) => message.clone(),
                        IdentityError::AccountDeactivated => "The account is deactivated.".into(),
                        _ => "The login could not be completed.".into(),
                    },
                    _ => "The login could not be completed.".into(),
                };
                return self.fail_to_ui(instance, &message, request);
            }
        };
        let Ok(handoff) = random_secret("") else {
            return self.fail_to_ui(instance, "The login could not be completed.", request);
        };
        let stored = sqlx::query!(
            "UPDATE idp_logins SET account_id = $2, checks = $3, handoff_hash = $4, saml_name_id = $5,
                 saml_name_id_format = $6, saml_session_index = $7, session_ends_at = $8
             WHERE id = $1 AND handoff_hash IS NULL",
            login.id,
            account,
            &checks,
            &lookup_hash(&handoff)[..],
            (!subject.name_id.is_empty()).then_some(subject.name_id.as_str()),
            subject.format,
            subject.session_index,
            subject.session_ends.map(|end| end.to_sqlx()) as _,
        )
        .execute(self.pool())
        .await;
        match stored {
            Ok(result) if result.rows_affected() == 1 => {
                self.ui_fragment(instance, &[("login", &format!("{}.{handoff}", login.id))])
            }
            _ => self.fail_to_ui(instance, "The login could not be completed.", request),
        }
    }

    /// Keeps a provider login that proposes linking an existing account, and returns the login UI's address with
    /// the one-time code for the proposal.
    #[allow(clippy::too_many_arguments, reason = "what the proposal keeps")]
    async fn hand_over_proposal(
        &self,
        instance: &InstanceInfo,
        login: &PendingLogin,
        existing: Uuid,
        subject: &str,
        email: &str,
        name: Option<&str>,
        checks: &[String],
        session_ends: Option<Timestamp>,
    ) -> String {
        let request = login.auth_request.as_deref();
        let Ok(handoff) = random_secret("") else {
            return self.fail_to_ui(instance, "The login could not be completed.", request);
        };
        let stored = sqlx::query!(
            "UPDATE idp_logins SET proposal_account = $2, subject = $3, email = $4, display_name = $5, checks = $6,
                 handoff_hash = $7, session_ends_at = $8
             WHERE id = $1 AND handoff_hash IS NULL",
            login.id,
            existing,
            subject,
            email,
            name,
            checks,
            &lookup_hash(&handoff)[..],
            session_ends.map(|end| end.to_sqlx()) as _,
        )
        .execute(self.pool())
        .await;
        match stored {
            Ok(result) if result.rows_affected() == 1 => {
                let link = format!("{}.{handoff}", login.id);
                match request {
                    Some(request) => self.ui_fragment(instance, &[("link", &link), ("authRequest", request)]),
                    None => self.ui_fragment(instance, &[("link", &link)]),
                }
            }
            _ => self.fail_to_ui(instance, "The login could not be completed.", request),
        }
    }

    /// An OpenID provider's answer at `/idp/callback`; returns where to send the browser: the login UI, with a
    /// one-time code for the session or with an error to show.
    pub async fn idp_callback(&self, instance: &InstanceInfo, callback: &Callback, browser: Option<&str>) -> String {
        let Some(state) = callback.state.as_deref() else {
            return self.fail_to_ui(instance, "The identity provider's answer is incomplete.", None);
        };
        let login = match self.pending_login(instance, state, browser).await {
            Ok(login) => login,
            Err(redirect) => return redirect,
        };
        let request = login.auth_request.as_deref();
        let (info, metadata) = match self.answering_provider(login.idp, callback).await {
            Ok(provider) => provider,
            Err(error) => return self.hand_over(instance, &login, Err(error), None).await,
        };
        if let Some(error) = callback.error.as_deref() {
            let message = if error == "access_denied" {
                "The login was cancelled."
            } else {
                "The identity provider refused the login."
            };
            return self.fail_to_ui(instance, message, request);
        }
        let Some(code) = callback.code.as_deref() else {
            return self.fail_to_ui(instance, "The identity provider's answer is incomplete.", request);
        };
        let outcome = self.complete_oidc_login(instance, &info, &metadata, code, &login).await;
        self.hand_over(instance, &login, outcome, None).await
    }

    #[cfg(feature = "saml")]
    /// A SAML provider's Response at `/idp/saml/acs` (HTTP-POST binding); returns where to send the browser.
    pub async fn saml_acs(
        &self,
        instance: &InstanceInfo,
        relay_state: Option<&str>,
        response: Option<&str>,
        browser: Option<&str>,
    ) -> String {
        let (Some(relay_state), Some(response)) = (relay_state, response) else {
            return self.fail_to_ui(instance, "The identity provider's answer is incomplete.", None);
        };
        let login = match self.pending_login(instance, relay_state, browser).await {
            Ok(login) => login,
            Err(redirect) => return redirect,
        };
        let (outcome, subject) = match self.complete_saml_login(instance, &login, response).await {
            Ok((found, subject)) => (Ok(found), Some(subject)),
            Err(error) => (Err(error), None),
        };
        self.hand_over(instance, &login, outcome, subject).await
    }

    #[cfg(feature = "saml")]
    async fn complete_saml_login(
        &self,
        instance: &InstanceInfo,
        login: &PendingLogin,
        response: &str,
    ) -> Result<(Resolved, SamlSubject)> {
        let mut info = self.identity_provider(login.idp).await?;
        let (Some(saml), Some(request)) = (&info.settings.saml, &login.saml_request) else {
            return Err(refused("The login could not be completed."));
        };
        if !info.active {
            return Err(refused("The identity provider is switched off."));
        }
        let certificates: Vec<Vec<u8>> =
            saml.certificates.iter().filter_map(|certificate| crate::saml::certificate(certificate).ok()).collect();
        let (sp, acs) = (self.saml_entity_id(&instance.primary_domain), self.saml_acs_url(&instance.primary_domain));
        self.saml_sp_key(instance).await?;
        let keys: Vec<crate::saml::SpKey> =
            self.saml_sp_keys(instance.id).await?.into_iter().map(|(_, key)| key).collect();
        let (response, issuer, request) = (response.to_owned(), info.settings.issuer.clone(), request.clone());
        let verified = crate::aside(move || {
            let expected = crate::saml::Expected {
                idp_entity_id: &issuer,
                certificates: &certificates,
                sp_entity_id: &sp,
                acs_url: &acs,
                request_id: &request,
                now: Timestamp::now(),
                decryption_keys: &keys,
            };
            crate::saml::verify_response(&response, expected)
        })
        .await?
        .map_err(|error| {
            tracing::warn!(idp = %login.idp, %error, "SAML response refused");
            refused("The identity provider's answer was not accepted.")
        })?;
        // The provider is the tenant's own: an address it asserts on a verified domain of the tenant counts as verified.
        let email = verified.email(saml.email_attribute.as_deref()).map(str::to_owned);
        let name = verified.name(saml.name_attribute.as_deref()).map(str::to_owned);
        if verified.transient() && info.settings.register {
            // A new account at each login is no registration. Whoever has one is found, or known by the address.
            tracing::warn!(idp = %login.idp, "transient NameIDs register nobody: have the provider send persistent ones");
            info.settings.register = false;
        }
        let found = self
            .resolve_account(
                &info,
                &verified.subject,
                email.as_deref(),
                name.as_deref(),
                verified.multi_factor,
                login.link_account,
            )
            .await?;
        let subject = SamlSubject {
            name_id: verified.subject,
            format: verified.name_id_format,
            session_index: verified.session_index,
            session_ends: verified.session_ends,
        };
        Ok((found, subject))
    }

    /// The provider a login was started at, once `callback` is known to be its answer (RFC 9207, 2.4).
    async fn answering_provider(&self, idp: Uuid, callback: &Callback) -> Result<(IdpInfo, ProviderMetadata)> {
        let info = self.identity_provider(idp).await?;
        if !info.active {
            return Err(refused("The identity provider is switched off."));
        }
        let metadata = external::discover(&self.outbound, &info.settings.issuer, self.allow_private)
            .await
            .map_err(|error| unreachable(idp, &error))?;
        callback.comes_from(&metadata).map_err(|error| {
            tracing::warn!(%idp, %error, "identity provider");
            refused(match callback.iss {
                Some(_) => "The identity provider's answer was not accepted.",
                // A setting at the provider: whoever administers it reads here what to change.
                None => {
                    "The identity provider's answer does not name its issuer (iss, RFC 9207), although the provider \
                     announces that it does. An administrator can correct this at the provider – in Keycloak by switching \
                     off “Exclude Issuer From Authentication Response” for this client."
                }
            })
        })?;
        Ok((info, metadata))
    }

    /// Exchanges the code, verifies the ID token and finds – or links, or creates – the account.
    async fn complete_oidc_login(
        &self,
        instance: &InstanceInfo,
        info: &IdpInfo,
        metadata: &ProviderMetadata,
        code: &str,
        login: &PendingLogin,
    ) -> Result<Resolved> {
        let secret = self.idp_secret(login.idp).await?;
        let unreachable = |error: external::ExternalError| unreachable(login.idp, &error);
        let tokens = external::exchange_code(
            &self.outbound,
            metadata,
            code,
            &self.idp_redirect_uri(&instance.primary_domain),
            &login.verifier,
            &info.settings.client_id,
            secret.as_ref().map(|secret| secret.as_str()),
            self.allow_private,
        )
        .await
        .map_err(unreachable)?;
        let keys = external::keys(&self.outbound, metadata, self.allow_private).await.map_err(unreachable)?;
        let expected = Expected {
            issuer: &metadata.issuer,
            client_id: &info.settings.client_id,
            nonce: &login.nonce,
            now: Timestamp::now().as_second(),
        };
        let mut claims = external::verify_id_token(&tokens.id_token, &keys, expected).map_err(unreachable)?;
        external::add_profile(
            &self.outbound,
            metadata,
            &mut claims,
            tokens.access_token.as_deref(),
            &info.settings.scopes,
            self.allow_private,
        )
        .await;
        let subject = claims["sub"].as_str().unwrap_or_default().to_owned();
        let multi_factor = claims["amr"].as_array().is_some_and(|amr| amr.iter().any(|method| method == "mfa"));
        // Linking and creating need an email address the provider vouches for.
        let email = claims["email"].as_str().filter(|_| claims["email_verified"].as_bool() == Some(true));
        let name = claims["name"].as_str();
        self.resolve_account(info, &subject, email, name, multi_factor, login.link_account).await
    }

    /// Exchanges the one-time code from `/idp/callback` (`<login id>.<code>`) for a session – once, in the browser the
    /// login was started in.
    pub async fn exchange_idp_login(
        &self,
        instance: Uuid,
        handoff: &str,
        browser: &Browser,
        lifetime: Option<Duration>,
        client: &ClientMeta,
    ) -> Result<IdpLoginResult> {
        let invalid = || OidcError::Identity(IdentityError::InvalidSession);
        let (id, code) = handoff.split_once('.').ok_or_else(invalid)?;
        let id = Uuid::parse_str(id).map_err(|_| invalid())?;
        let row = sqlx::query!(
            "UPDATE idp_logins SET used_at = now()
             WHERE id = $1 AND instance_id = $2 AND handoff_hash = $3 AND used_at IS NULL AND expires_at > now()
                 AND account_id IS NOT NULL AND (browser_hash = $4 OR ($4::bytea IS NULL AND NOT $5))
             RETURNING account_id, checks, auth_request_id, idp_id, saml_name_id, saml_name_id_format,
                       saml_session_index, session_ends_at",
            id,
            instance,
            &lookup_hash(code)[..],
            browser.hash(),
            browser.own_page,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(invalid)?;
        let account = row.account_id.ok_or_else(invalid)?;
        let multi_factor =
            row.checks.unwrap_or_default().iter().any(|check| check == kernoid_accounts::session::CHECK_IDP_MFA);
        let ends = row.session_ends_at.map(|end| end.to_jiff());
        let session =
            self.identity.create_external_session(instance, account, multi_factor, lifetime, ends, client).await?;
        if let Some(name_id) = row.saml_name_id {
            sqlx::query!(
                "INSERT INTO idp_sessions (session_id, idp_id, name_id, name_id_format, session_index)
                 VALUES ($1, $2, $3, $4, $5)",
                session.id,
                row.idp_id,
                name_id,
                row.saml_name_id_format,
                row.saml_session_index,
            )
            .execute(self.pool())
            .await
            .map_err(internal)?;
        }
        Ok(IdpLoginResult { session, auth_request: row.auth_request_id })
    }
}
