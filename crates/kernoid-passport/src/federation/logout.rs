// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logging out at a SAML provider too, and being logged out by one.

use kernoid_accounts::InstanceInfo;
#[cfg(feature = "saml")]
use {
    super::{LOGIN_LIFETIME, refused},
    crate::{internal, random_secret},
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
        let saml = {
            let session = self.identity.session(instance.id, token).await?;
            self.saml_session(session.id).await?
        };
        self.identity.terminate_session(instance.id, token).await?;
        #[cfg(feature = "saml")]
        if let Some(saml) = saml {
            return self.saml_logout_url(instance, saml, None).await;
        }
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
    pub(crate) async fn saml_logout_url(
        &self,
        instance: &InstanceInfo,
        saml: SamlSession,
        return_to: Option<&str>,
    ) -> Result<Option<String>> {
        let info = self.identity_provider(saml.idp_id).await?;
        let Some(slo_url) = info.settings.saml.as_ref().and_then(|settings| settings.slo_url.clone()) else {
            return Ok(None);
        };
        if !info.active {
            return Ok(None);
        }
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
        let request = crate::saml::LogoutRequestOut {
            slo_url: &slo_url,
            request_id: &request_id,
            sp_entity_id: &sp,
            name_id: &saml.name_id,
            name_id_format: saml.name_id_format.as_deref(),
            session_index: saml.session_index.as_deref(),
            relay_state: "logout",
            now: Timestamp::now(),
        };
        crate::saml::logout_request_url(&request, &key).map(Some).map_err(|e| refused(e.to_string()))
    }

    #[cfg(feature = "saml")]
    /// kernoid's single logout service at `/idp/saml/slo` in the HTTP-Redirect binding, given the raw query; see
    /// [`Oidc::saml_slo_message`].
    pub async fn saml_slo(&self, instance: &InstanceInfo, raw_query: &str) -> Result<Option<String>> {
        let message = crate::saml::read_redirect(raw_query).map_err(|e| refused(e.to_string()))?;
        self.saml_slo_message(instance, message).await
    }

    #[cfg(feature = "saml")]
    /// kernoid's single logout service, for a message in either binding:
    /// - a provider's **LogoutRequest** – signed, or refused – ends the sessions of that NameID (and SessionIndex),
    ///   and kernoid answers with its signed LogoutResponse (HTTP-Redirect binding);
    /// - a provider's **LogoutResponse** to kernoid's request sends the browser on: to the application that asked to
    ///   log out (OpenID Connect), else to the login UI.
    ///
    /// Returns where to send the browser, or – with no address to answer – `None`.
    pub async fn saml_slo_message(
        &self,
        instance: &InstanceInfo,
        message: crate::saml::SloMessage,
    ) -> Result<Option<String>> {
        let slo_here = self.saml_slo_url(&instance.primary_domain);
        if !message.request {
            let (in_response_to, issuer, _) = crate::aside(move || crate::saml::read_logout_response(&message.xml))
                .await?
                .map_err(|e| refused(e.to_string()))?;
            let logout = sqlx::query!(
                "DELETE FROM saml_logouts WHERE request_id = $1 AND instance_id = $2 AND expires_at > now()
                 RETURNING idp_id, return_to",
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
            return Ok(Some(logout.return_to.unwrap_or_else(|| format!("{}/account", self.login_url(instance)))));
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
            let certificates: Vec<Vec<u8>> = info
                .settings
                .saml
                .iter()
                .flat_map(|saml| saml.certificates.iter())
                .filter_map(|certificate| crate::saml::certificate(certificate).ok())
                .collect();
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
        for session in sessions {
            match self.identity.terminate_session_by_id(instance.id, session, &creator).await {
                // Ended already: nothing to do.
                Ok(()) | Err(IdentityError::NotFound(_) | IdentityError::InvalidSession) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let Some(slo_url) = info.settings.saml.as_ref().and_then(|saml| saml.slo_url.clone()) else { return Ok(None) };
        let key = self.saml_sp_key(instance).await?;
        let sp = self.saml_entity_id(&instance.primary_domain);
        let response = crate::saml::logout_response_url(
            &slo_url,
            &random_secret("_")?,
            &request.id,
            &sp,
            message.relay_state.as_deref(),
            Timestamp::now(),
            &key,
        )
        .map_err(|e| refused(e.to_string()))?;
        Ok(Some(response))
    }
}
