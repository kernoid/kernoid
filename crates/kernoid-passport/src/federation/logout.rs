// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logging out at a SAML provider too, and being logged out by one.

use kernoid_accounts::InstanceInfo;
#[cfg(feature = "saml")]
use {
    super::{LOGIN_LIFETIME, refused},
    crate::{
        internal, random_secret,
        saml::send::{self, LogoutRequestOut, Step},
        saml_idp::Afterwards,
    },
    jiff::Timestamp,
    kernoid_accounts::IdentityError,
    uuid::Uuid,
};

use crate::{Oidc, Result};

/// The SAML login a session came from (`idp_sessions`).
#[cfg(feature = "saml")]
#[derive(Debug, Clone)]
pub(crate) struct SamlSession {
    idp_id: Uuid,
    name_id: String,
    name_id_format: Option<String>,
    session_index: Option<String>,
}

impl Oidc {
    // Single logout (SAML)

    /// Logs out the session of `token`. If it came from a SAML provider with single logout, the answer is where to
    /// send the browser – the provider, with kernoid's signed LogoutRequest – so that the person is logged out there,
    /// too.
    pub async fn logout(&self, instance: &InstanceInfo, token: &str) -> Result<Option<String>> {
        #[cfg(feature = "saml")]
        {
            let session = self.identity.session(instance.id, token).await?;
            let saml = self.saml_session(session.id).await?;
            if !self.browser_apps(&[session.id]).await?.is_empty() {
                let creator = format!("account:{}", session.account.id);
                let return_to = format!("{}/logged-out", self.login_url(instance));
                let then = Afterwards { return_to: Some(return_to), ..Afterwards::default() };
                return self.log_out_everywhere(instance, &[session.id], &creator, then).await.map(Some);
            }
            self.identity.terminate_session(instance.id, token).await?;
            if let Some(saml) = saml
                && let Some(step) = self.saml_logout_step(instance, session.id, saml, None).await?
            {
                return self.step_address(instance, step).await.map(Some);
            }
        }
        #[cfg(not(feature = "saml"))]
        self.identity.terminate_session(instance.id, token).await?;
        Ok(None)
    }

    #[cfg(feature = "saml")]
    /// The SAML login a session came from, if any – read before the session ends.
    pub(crate) async fn saml_session(&self, session: Uuid) -> Result<Option<SamlSession>> {
        sqlx::query_as!(
            SamlSession,
            "SELECT idp_id, name_id, name_id_format, session_index FROM idp_sessions WHERE session_id = $1",
            session,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)
    }

    #[cfg(feature = "saml")]
    /// Where to send the browser so that the person logs out at the SAML provider of an ended session, too: the
    /// provider's single logout service with kernoid's signed LogoutRequest – if the provider has one and is on.
    /// Once it answers, the browser goes on to `return_to`, else to the login UI.
    pub(crate) async fn saml_logout_step(
        &self,
        instance: &InstanceInfo,
        session: Uuid,
        saml: SamlSession,
        return_to: Option<&str>,
    ) -> Result<Option<Step>> {
        let info = self.identity_provider(saml.idp_id).await?;
        let settings = info.settings.saml.as_ref().filter(|_| info.active);
        let Some((slo_url, binding)) =
            settings.and_then(|settings| Some((settings.slo_url.clone()?, settings.slo_binding)))
        else {
            return Ok(None);
        };
        // Told through the browser, so not by the worker as well.
        self.forget_saml_session(session).await?;
        let key = self.saml_sp_key(instance).await?;
        let request_id = random_secret("_")?;
        sqlx::query!(
            "INSERT INTO saml_logouts (request_id, instance_id, idp_id, expires_at, return_to)
             VALUES ($1, $2, $3, now() + make_interval(secs => $4), $5)",
            request_id,
            instance.id,
            info.id,
            LOGIN_LIFETIME.as_secs() as f64,
            return_to,
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        let sp = self.saml_entity_id(&instance.primary_domain);
        let request = LogoutRequestOut {
            destination: &slo_url,
            request_id: &request_id,
            issuer: &sp,
            name_id: &saml.name_id,
            name_id_format: saml.name_id_format.as_deref(),
            session_index: saml.session_index.as_deref(),
            by_person: true,
            now: Timestamp::now(),
        };
        send::logout_request(&request)
            .step(&slo_url, binding, Some("logout"), Some(&key))
            .map(Some)
            .map_err(|e| refused(e.to_string()))
    }

    #[cfg(feature = "saml")]
    /// The provider knows that this session has ended, or is being told in another way.
    async fn forget_saml_session(&self, session: Uuid) -> Result<()> {
        sqlx::query!("DELETE FROM idp_sessions WHERE session_id = $1", session)
            .execute(self.pool())
            .await
            .map(drop)
            .map_err(internal)
    }

    #[cfg(feature = "saml")]
    /// kernoid's single logout service at `/idp/saml/slo` in the HTTP-Redirect binding, given the raw query; see
    /// [`Oidc::saml_slo_message`].
    pub async fn saml_slo(&self, instance: &InstanceInfo, raw_query: &str) -> Result<Option<Step>> {
        let message = crate::saml::read_redirect(raw_query).map_err(|e| refused(e.to_string()))?;
        self.saml_slo_message(instance, message).await
    }

    #[cfg(feature = "saml")]
    /// kernoid's single logout service, for a message in either binding:
    /// - a provider's **LogoutRequest** – signed, or refused – ends the sessions of that NameID (and SessionIndex),
    ///   and kernoid answers with its signed LogoutResponse;
    /// - a provider's **LogoutResponse** to kernoid's request – signed, or refused – sends the browser on: to the application that asked to
    ///   log out (OpenID Connect), else to the login UI.
    ///
    /// Returns where to send the browser, or – with no address to answer – `None`.
    pub async fn saml_slo_message(
        &self,
        instance: &InstanceInfo,
        message: crate::saml::SloMessage,
    ) -> Result<Option<Step>> {
        let slo_here = self.saml_slo_url(&instance.primary_domain);
        if !message.request {
            let (message, answer) = crate::aside(move || {
                let answer = crate::saml::read_logout_response(&message.xml, &slo_here);
                (message, answer)
            })
            .await?;
            let (in_response_to, issuer, _) = answer.map_err(|e| refused(e.to_string()))?;
            let logout = sqlx::query!(
                "SELECT idp_id, return_to FROM saml_logouts
                 WHERE request_id = $1 AND instance_id = $2 AND expires_at > now()",
                in_response_to,
                instance.id,
            )
            .fetch_optional(self.pool())
            .await
            .map_err(internal)?
            .ok_or_else(|| refused("this logout is unknown or has expired"))?;
            let info = self.identity_provider(logout.idp_id).await?;
            if info.settings.issuer != issuer {
                return Err(refused("the logout response comes from another provider"));
            }
            let certificates = provider_certificates(&info);
            crate::aside(move || message.is_signed().and_then(|_| message.verify(&certificates)))
                .await?
                .map_err(|_| refused("the logout response is not signed by the provider"))?;
            sqlx::query!("DELETE FROM saml_logouts WHERE request_id = $1", in_response_to)
                .execute(self.pool())
                .await
                .map_err(internal)?;
            let end = logout.return_to.unwrap_or_else(|| format!("{}/account", self.login_url(instance)));
            return Ok(Some(Step::Redirect(end)));
        }
        let (message, request) = crate::aside(move || {
            let request = crate::saml::read_logout_request(&message.xml, &slo_here, Timestamp::now());
            (message, request)
        })
        .await?;
        let request = request.map_err(|e| refused(e.to_string()))?;
        let candidates = sqlx::query_scalar!(
            "SELECT id FROM identity_providers
             WHERE instance_id = $1 AND kind = 'saml' AND issuer = $2 AND active ORDER BY id",
            instance.id,
            request.issuer,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let mut providers = Vec::new();
        for id in candidates {
            let info = self.identity_provider(id).await?;
            let certificates = provider_certificates(&info);
            providers.push((info, certificates));
        }
        let (message, provider) = crate::aside(move || {
            let provider = providers.into_iter().find(|(_, certificates)| message.verify(certificates).is_ok());
            (message, provider)
        })
        .await?;
        let (info, _) = provider.ok_or_else(|| refused("the logout request is not signed by a known provider"))?;
        let sessions = sqlx::query_scalar!(
            "SELECT session_id FROM idp_sessions
             WHERE idp_id = $1 AND name_id = $2 AND (cardinality($3::text[]) = 0 OR session_index = ANY ($3))",
            info.id,
            request.name_id,
            &request.session_indexes,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let creator = format!("identity_provider:{}", info.id);
        for session in &sessions {
            self.forget_saml_session(*session).await?;
        }
        let answer = match info.settings.saml.as_ref().and_then(|saml| Some((saml.slo_url.clone()?, saml.slo_binding)))
        {
            Some((slo_url, binding)) => {
                let key = self.saml_sp_key(instance).await?;
                let sp = self.saml_entity_id(&instance.primary_domain);
                let id = random_secret("_")?;
                let answer = send::logout_response(&slo_url, &id, &request.id, &sp, false, Timestamp::now());
                let relay_state = message.relay_state.as_deref();
                Some(answer.step(&slo_url, binding, relay_state, Some(&key)).map_err(|e| refused(e.to_string()))?)
            }
            None => None,
        };
        // Applications that only the browser can tell are told on the way back to the provider.
        if !self.browser_apps(&sessions).await?.is_empty() {
            let then = Afterwards { next: answer, ..Afterwards::default() };
            return self.log_out_everywhere(instance, &sessions, &creator, then).await.map(Step::Redirect).map(Some);
        }
        for session in sessions {
            match self.identity.terminate_session_by_id(instance.id, session, &creator).await {
                // Ended already: nothing to do.
                Ok(()) | Err(IdentityError::NotFound(_) | IdentityError::InvalidSession) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(answer)
    }
}

/// The certificates a provider signs with.
#[cfg(feature = "saml")]
fn provider_certificates(info: &super::IdpInfo) -> Vec<Vec<u8>> {
    let given = info.settings.saml.iter().flat_map(|saml| saml.certificates.iter());
    given.filter_map(|certificate| crate::saml::certificate(certificate).ok()).collect()
}
