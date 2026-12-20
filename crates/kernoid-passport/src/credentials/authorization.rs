// SPDX-License-Identifier: AGPL-3.0-or-later
//! The authorization code flow of kernoid as issuer (KPR 0022, 10.2) and wallet attestation (10.3).
//!
//! A wallet pushes its authorization request (RFC 9126) – PKCE with `S256` only, the credential type by `scope` or
//! `authorization_details` – and sends the person's browser to `authorize` with the `request_uri` it got; kernoid's
//! login UI shows what is asked, the person logs in and agrees (or declines), and the browser goes back to the
//! wallet with a code (and `iss`, RFC 9207). The code, its verifier, the redirect URI and a DPoP proof give a
//! DPoP-bound access token at the token endpoint, as the pre-authorized code does.
//!
//! **Wallet attestation** (draft-ietf-oauth-attestation-based-client-auth-12) is a tenant's setting: `off` ignores
//! attestations, `optional` checks those presented, `required` refuses wallets without one – at the pushed
//! authorization request and at the token endpoint, for both flows. An attestation must chain to the tenant's
//! attesters; its proof of possession is the PoP JWT, or the DPoP proof of the same request (combined mode). A PoP JWT
//! carries a challenge of the tenant's challenge endpoint (draft-12, 6.3), used once: without one, or with one that is
//! unknown, used or expired, the request is refused with `use_attestation_challenge` and a fresh challenge in the
//! header `OAuth-Client-Attestation-Challenge` (6.1). In the combined mode the DPoP nonce gives the freshness (5.2).
//! An authorization pushed by an attested wallet is redeemed only by the same attested key.

use std::collections::BTreeMap;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use kernoid_accounts::InstanceInfo;
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kernoid_credentials::{
    attestation::{self, AttestationCheck, Attested, PopCheck},
    openid4vci::{self, REQUEST_URI_PREFIX},
    trust::Anchors,
};
use kernoid_crypt::{jose::Algorithm, pkce, secret};
use kernoid_store::events::{
    Error, Event, InlineFuture,
    aggregate::{Aggregate, DomainEvent},
    inline,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    command_error,
    issuer::{WalletError, WalletResult, configuration_id},
    not_found, now, refused,
};
use crate::{Oidc, Result, internal};

/// How long a pushed request may wait for the person, from the push to the decision.
const REQUEST_LIFETIME: i64 = 10 * 60;
/// How long a code is valid after the person agreed.
const CODE_LIFETIME: i64 = 2 * 60;
/// Leeway and largest age of attestations' proofs of possession, in seconds.
const LEEWAY: i64 = 60;
const POP_MAX_AGE: i64 = 5 * 60;
/// How old an attestation may be: wallets renew them about daily.
const ATTESTATION_MAX_AGE: i64 = 31 * 24 * 3600;
/// How long an attestation challenge may wait for its proof.
const CHALLENGE_LIFETIME: i64 = 5 * 60;

fn hash(text: &str) -> Vec<u8> {
    secret::lookup_hash(text).to_vec()
}

// ---- A tenant's issuer settings, as events ----

/// Whether wallets must attest themselves (KPR 0022, 10.3).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WalletAttestation {
    /// Attestations are ignored.
    #[default]
    Off,
    /// Attestations presented are checked; wallets without one are served.
    Optional,
    /// Wallets without a valid attestation are refused.
    Required,
}

impl WalletAttestation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }

    fn parse(text: &str) -> Self {
        match text {
            "optional" => Self::Optional,
            "required" => Self::Required,
            _ => Self::Off,
        }
    }
}

/// A tenant's settings as credential issuer.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerSettings {
    pub wallet_attestation: WalletAttestation,
    /// The certification authorities of the wallet providers whose attestations are taken (PEM).
    #[serde(default)]
    pub attesters: Vec<String>,
}

impl IssuerSettings {
    fn attester_ders(&self) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for text in &self.attesters {
            let ders = kernoid_codec::x509::pem::decode_all(text.as_bytes(), "CERTIFICATE")
                .filter(|d| !d.is_empty())
                .ok_or_else(|| refused("an attester is not a PEM certificate"))?;
            out.extend(ders);
        }
        Ok(out)
    }

    fn check(&self) -> Result<()> {
        let ders = self.attester_ders()?;
        if self.wallet_attestation != WalletAttestation::Off && ders.is_empty() {
            return Err(refused("wallet attestation needs the attesters' certificates"));
        }
        if !ders.is_empty() {
            Anchors::new(&ders).map_err(|e| refused(format!("an attester: {e}")))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum IssuerEvent {
    #[serde(rename = "credential_issuer.changed")]
    Changed { settings: IssuerSettings },
}

impl DomainEvent for IssuerEvent {}

/// A tenant as credential issuer – its id is the tenant's.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CredentialIssuer {
    pub settings: Option<IssuerSettings>,
}

impl Aggregate for CredentialIssuer {
    const TYPE: &'static str = "credential_issuer";
    type Event = IssuerEvent;

    fn apply(&mut self, event: IssuerEvent) {
        match event {
            IssuerEvent::Changed { settings } => self.settings = Some(settings),
        }
    }
}

async fn project_issuer(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let IssuerEvent::Changed { settings } =
            IssuerEvent::decode(&event.event_type, event.revision, event.payload.clone())?;
        let ders: Vec<Vec<u8>> = settings
            .attesters
            .iter()
            .filter_map(|a| kernoid_codec::x509::pem::decode_all(a.as_bytes(), "CERTIFICATE"))
            .flatten()
            .collect();
        sqlx::query!(
            "INSERT INTO credential_issuer_settings (tenant_id, instance_id, wallet_attestation, attesters)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id) DO UPDATE SET wallet_attestation = $3, attesters = $4",
            event.owner,
            event.aggregate.instance_id,
            settings.wallet_attestation.as_str(),
            &ders,
        )
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// The headers of attestation-based client authentication a wallet sent.
#[derive(Debug, Default, Clone, Copy)]
pub struct WalletHeaders<'a> {
    pub attestation: Option<&'a str>,
    pub pop: Option<&'a str>,
}

/// An authorization waiting for the person, as the login UI shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthorizationView {
    pub tenant: Uuid,
    pub tenant_name: String,
    pub credential_type: Uuid,
    pub type_name: String,
    pub title: String,
    /// What the wallet calls itself – unchecked unless `attested`.
    pub client_id: String,
    pub attested: bool,
    pub expires_at: Timestamp,
}

impl Oidc {
    // ---- Settings ----

    /// A tenant's issuer settings; wallet attestation is off until set.
    pub async fn credential_issuer_settings(&self, tenant: Uuid) -> Result<IssuerSettings> {
        let row = sqlx::query!(
            "SELECT wallet_attestation, attesters FROM credential_issuer_settings WHERE tenant_id = $1",
            tenant,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?;
        Ok(row
            .map(|r| IssuerSettings {
                wallet_attestation: WalletAttestation::parse(&r.wallet_attestation),
                attesters: r.attesters.iter().map(|d| kernoid_codec::x509::pem::encode("CERTIFICATE", d)).collect(),
            })
            .unwrap_or_default())
    }

    pub async fn set_credential_issuer_settings(
        &self,
        tenant: Uuid,
        settings: &IssuerSettings,
        creator: &str,
    ) -> Result<()> {
        settings.check()?;
        let instance = self.identity.tenant_instance(tenant).await?;
        let settings = settings.clone();
        self.events
            .execute_with(
                instance,
                tenant,
                &tenant.to_string(),
                creator,
                |state: &CredentialIssuer| {
                    let unchanged = match &state.settings {
                        Some(s) => *s == settings,
                        None => settings == IssuerSettings::default(),
                    };
                    Ok(if unchanged { Vec::new() } else { vec![IssuerEvent::Changed { settings: settings.clone() }] })
                },
                inline(|c, e| Box::pin(project_issuer(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    // ---- Wallet attestation ----

    /// A fresh challenge for a wallet's next PoP JWT, kept as SHA-256 until used or expired.
    async fn new_attestation_challenge(&self, instance: Uuid, tenant: Uuid) -> WalletResult<String> {
        let challenge = secret::token_of(32).map_err(crate::OidcError::from)?;
        let expires = Timestamp::from_second(now() + CHALLENGE_LIFETIME).map_err(internal)?;
        sqlx::query!(
            "INSERT INTO credential_attestation_challenges (challenge_hash, instance_id, tenant_id, expires_at)
             VALUES ($1, $2, $3, $4)",
            hash(&challenge),
            instance,
            tenant,
            expires.to_sqlx(),
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(challenge)
    }

    /// The challenge endpoint (draft-12, 6.3): a fresh challenge for a tenant whose issuer takes attestations.
    pub async fn attestation_challenge(&self, instance: &InstanceInfo, tenant: Uuid) -> WalletResult<Value> {
        self.tenant_of_instance(instance, tenant).await.map_err(|_| WalletError::new(404, "not_found", "no issuer"))?;
        if self.credential_issuer_settings(tenant).await?.wallet_attestation == WalletAttestation::Off {
            return Err(WalletError::new(404, "not_found", "the issuer takes no client attestations"));
        }
        let challenge = self.new_attestation_challenge(instance.id, tenant).await?;
        Ok(attestation::challenge_response(&challenge))
    }

    /// Takes a challenge a PoP JWT carried: one of this tenant's, unused and unexpired – else the error of draft-12,
    /// 6.1 with a fresh one.
    async fn take_attestation_challenge(
        &self,
        instance: Uuid,
        tenant: Uuid,
        challenge: Option<&str>,
    ) -> WalletResult<()> {
        if let Some(challenge) = challenge {
            let taken = sqlx::query_scalar!(
                "DELETE FROM credential_attestation_challenges
                 WHERE challenge_hash = $1 AND instance_id = $2 AND tenant_id = $3 AND expires_at > now()
                 RETURNING tenant_id",
                hash(challenge),
                instance,
                tenant,
            )
            .fetch_optional(self.pool())
            .await
            .map_err(internal)?;
            if taken.is_some() {
                return Ok(());
            }
        }
        let fresh = self.new_attestation_challenge(instance, tenant).await?;
        let mut error = WalletError::new(
            400,
            "use_attestation_challenge",
            "the proof needs a challenge of the challenge endpoint, used once",
        );
        error.challenge = Some(fresh);
        Err(error)
    }

    /// Authenticates a wallet by its attestation, as the tenant's setting says: `None` when it presented none (and
    /// none is required) or the setting is off. `dpop` is the thumbprint of the request's DPoP key – with it and
    /// without a PoP JWT, the combined mode.
    pub(crate) async fn attested_wallet(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        headers: WalletHeaders<'_>,
        dpop: Option<&[u8]>,
        client_id: Option<&str>,
    ) -> WalletResult<Option<Attested>> {
        let settings = self.credential_issuer_settings(tenant).await?;
        let refused = |e: attestation::AttestationError| WalletError::new(401, e.code(), e.to_string());
        let Some(token) = headers.attestation.filter(|_| settings.wallet_attestation != WalletAttestation::Off) else {
            return match settings.wallet_attestation {
                WalletAttestation::Required => {
                    Err(WalletError::new(401, "invalid_client", "a client attestation is required"))
                }
                _ => Ok(None),
            };
        };
        let anchors = Anchors::new(&settings.attester_ders()?).map_err(crate::internal)?;
        let attested = attestation::check_attestation(
            token,
            &AttestationCheck {
                anchors: &anchors,
                algorithms: Algorithm::DEFAULT,
                now: now(),
                leeway: LEEWAY,
                max_age: ATTESTATION_MAX_AGE,
            },
        )
        .map_err(refused)?;
        attested.check_client_id(client_id).map_err(refused)?;
        match (headers.pop, dpop) {
            (Some(pop), _) => {
                let audience = self.credential_issuer(instance, tenant);
                let proof = attestation::check_pop(
                    pop,
                    &attested,
                    &PopCheck {
                        audience: &audience,
                        challenge: None,
                        algorithms: Algorithm::DEFAULT,
                        now: now(),
                        leeway: LEEWAY,
                        max_age: POP_MAX_AGE,
                    },
                )
                .map_err(refused)?;
                let jti = proof.jti;
                let expires = Timestamp::from_second(now() + POP_MAX_AGE + LEEWAY).map_err(internal)?;
                let fresh = sqlx::query!(
                    "INSERT INTO credential_dpop_proofs (jti_hash, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    hash(&format!("pop\0{}\0{jti}", URL_SAFE_NO_PAD.encode(attested.key.thumbprint()))),
                    expires.to_sqlx(),
                )
                .execute(self.pool())
                .await
                .map_err(internal)?;
                if fresh.rows_affected() == 0 {
                    return Err(WalletError::new(401, "invalid_client_attestation", "the proof was used before"));
                }
                self.take_attestation_challenge(instance.id, tenant, proof.challenge.as_deref()).await?;
            }
            (None, Some(thumbprint)) => attested.check_dpop_key(thumbprint).map_err(refused)?,
            (None, None) => {
                return Err(WalletError::new(401, "invalid_client_attestation", "the attestation's proof is missing"));
            }
        }
        Ok(Some(attested))
    }

    // ---- The authorization code flow ----

    /// The pushed authorization request endpoint: checks the request and keeps it; gives its `request_uri`.
    pub async fn push_credential_authorization(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        form: &BTreeMap<String, String>,
        headers: WalletHeaders<'_>,
    ) -> WalletResult<Value> {
        self.tenant_of_instance(instance, tenant).await.map_err(|_| WalletError::new(404, "not_found", "no issuer"))?;
        let request = openid4vci::read_authorization_request(form)
            .map_err(|e| WalletError::new(400, "invalid_request", e.to_string()))?;
        let attested = self.attested_wallet(instance, tenant, headers, None, Some(&request.client_id)).await?;
        // The credential type: every scope and configuration must name the same one.
        let types = self.credential_types(tenant).await?;
        let mut chosen = None;
        for scope in &request.scopes {
            let t = types.iter().find(|t| t.settings.name == *scope);
            let t = t.ok_or_else(|| WalletError::new(400, "invalid_scope", format!("unknown scope {scope}")))?;
            chosen.get_or_insert(t.id);
            if chosen != Some(t.id) {
                return Err(WalletError::new(400, "invalid_scope", "one credential type per authorization"));
            }
        }
        for id in &request.configuration_ids {
            let t = types
                .iter()
                .find(|t| t.settings.formats.iter().any(|f| configuration_id(&t.settings.name, f) == *id))
                .ok_or_else(|| WalletError::new(400, "invalid_authorization_details", format!("unknown {id}")))?;
            chosen.get_or_insert(t.id);
            if chosen != Some(t.id) {
                return Err(WalletError::new(400, "invalid_authorization_details", "one credential type at a time"));
            }
        }
        let type_id = chosen.ok_or_else(|| WalletError::new(400, "invalid_scope", "no credential type"))?;
        let token = secret::token_of(32).map_err(crate::OidcError::from)?;
        let expires = Timestamp::from_second(now() + REQUEST_LIFETIME).map_err(internal)?;
        sqlx::query!(
            "INSERT INTO credential_authorizations (id, instance_id, tenant_id, type_id, request_hash, client_id,
                 redirect_uri, code_challenge, state, attested_key, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            Uuid::now_v7(),
            instance.id,
            tenant,
            type_id,
            hash(&token),
            request.client_id,
            request.redirect_uri,
            request.code_challenge,
            request.state,
            attested.map(|a| a.key.thumbprint()),
            expires.to_sqlx(),
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(json!({"request_uri": format!("{REQUEST_URI_PREFIX}{token}"), "expires_in": REQUEST_LIFETIME}))
    }

    /// The authorization endpoint: a pushed request by its `request_uri`, once – gives where the browser goes: the
    /// login UI, with a handle of its own for the request.
    pub async fn credential_authorize(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        client_id: Option<&str>,
        request_uri: Option<&str>,
    ) -> WalletResult<String> {
        let token = request_uri
            .and_then(|r| r.strip_prefix(REQUEST_URI_PREFIX))
            .ok_or_else(|| WalletError::new(400, "invalid_request", "a pushed request_uri is required"))?;
        let handle = secret::token_of(32).map_err(crate::OidcError::from)?;
        let row = sqlx::query!(
            "UPDATE credential_authorizations SET handle_hash = $4
             WHERE request_hash = $1 AND instance_id = $2 AND tenant_id = $3 AND handle_hash IS NULL
                 AND expires_at > now()
             RETURNING client_id",
            hash(token),
            instance.id,
            tenant,
            hash(&handle),
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| WalletError::new(400, "invalid_request_uri", "the request is unknown, used or expired"))?;
        if client_id.is_some_and(|c| c != row.client_id) {
            return Err(WalletError::new(400, "invalid_request", "client_id is not the pushed one"));
        }
        Ok(format!("{}/wallet#request={handle}", self.login_url(instance)))
    }

    /// An authorization waiting for the person, by the handle the login UI got.
    pub async fn credential_authorization(&self, instance: Uuid, handle: &str) -> Result<AuthorizationView> {
        let row = sqlx::query!(
            "SELECT a.tenant_id, a.type_id, a.client_id, a.attested_key, a.expires_at, t.name, t.title
             FROM credential_authorizations a JOIN credential_types t ON t.id = a.type_id
             WHERE a.handle_hash = $1 AND a.instance_id = $2 AND a.account_id IS NULL AND NOT a.declined
                 AND a.expires_at > now()",
            hash(handle),
            instance,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the authorization"))?;
        let tenant = self.identity.tenant(instance, row.tenant_id).await?;
        Ok(AuthorizationView {
            tenant: row.tenant_id,
            tenant_name: tenant.state.name,
            credential_type: row.type_id,
            type_name: row.name,
            title: row.title,
            client_id: row.client_id,
            attested: row.attested_key.is_some(),
            expires_at: row.expires_at.to_jiff(),
        })
    }

    /// The person's decision: `account` agrees (it must be an active person of the tenant), `None` declines. Gives
    /// the wallet's redirect URI with the code – or `error=access_denied` – `state` and `iss`.
    pub async fn decide_credential_authorization(
        &self,
        instance: &InstanceInfo,
        handle: &str,
        account: Option<Uuid>,
    ) -> Result<String> {
        let view = self.credential_authorization(instance.id, handle).await?;
        if let Some(account) = account {
            let info = self.identity.account(account).await?;
            if info.tenant != view.tenant || !info.active || info.shared || info.drive || info.service {
                return Err(refused("credentials are issued to active people of the tenant"));
            }
        }
        let code = account.map(|_| secret::token_of(32)).transpose()?;
        let expires = Timestamp::from_second(now() + CODE_LIFETIME).map_err(internal)?;
        let row = sqlx::query!(
            "UPDATE credential_authorizations SET account_id = $3, code_hash = $4, declined = $5,
                 handle_hash = NULL, expires_at = least(expires_at, $6)
             WHERE handle_hash = $1 AND instance_id = $2 AND account_id IS NULL AND NOT declined AND expires_at > now()
             RETURNING redirect_uri, state",
            hash(handle),
            instance.id,
            account,
            code.as_deref().map(hash),
            account.is_none(),
            expires.to_sqlx(),
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| not_found("the authorization"))?;
        let mut url = url::Url::parse(&row.redirect_uri).map_err(|_| refused("the redirect URI"))?;
        {
            let mut pairs = url.query_pairs_mut();
            match &code {
                Some(code) => pairs.append_pair("code", code),
                None => pairs.append_pair("error", "access_denied"),
            };
            if let Some(state) = &row.state {
                pairs.append_pair("state", state);
            }
            pairs.append_pair("iss", &self.credential_issuer(instance, view.tenant));
        }
        Ok(url.to_string())
    }

    /// The token request of the authorization code flow: the code, once, with its verifier and redirect URI. Gives
    /// the account and credential type the access token is for.
    pub(crate) async fn redeem_credential_code(
        &self,
        instance: &InstanceInfo,
        tenant: Uuid,
        request: &openid4vci::TokenRequest,
        attested: Option<&Attested>,
    ) -> WalletResult<(Uuid, Uuid)> {
        let openid4vci::TokenRequest::AuthorizationCode { code, code_verifier, redirect_uri, client_id } = request
        else {
            return Err(WalletError::new(400, "unsupported_grant_type", "not the authorization code flow"));
        };
        // The code is used up whatever follows: no second try with another verifier.
        let row = sqlx::query!(
            r#"UPDATE credential_authorizations SET redeemed_at = now(), code_hash = NULL
               WHERE code_hash = $1 AND instance_id = $2 AND tenant_id = $3 AND redeemed_at IS NULL
                   AND expires_at > now()
               RETURNING account_id AS "account_id!", type_id, client_id, redirect_uri, code_challenge, attested_key"#,
            hash(code),
            instance.id,
            tenant,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?
        .ok_or_else(|| WalletError::new(400, "invalid_grant", "the code is unknown, used or expired"))?;
        if !pkce::verify(code_verifier, &row.code_challenge) {
            return Err(WalletError::new(400, "invalid_grant", "the code verifier does not match"));
        }
        if *redirect_uri != row.redirect_uri || client_id.as_ref().is_some_and(|c| *c != row.client_id) {
            return Err(WalletError::new(400, "invalid_grant", "the code was given to another client"));
        }
        if let Some(expected) = &row.attested_key
            && !attested.is_some_and(|a| secret::eq(expected, &a.key.thumbprint()))
        {
            return Err(WalletError::new(401, "invalid_client", "the code was given to another attested wallet"));
        }
        Ok((row.account_id, row.type_id))
    }

    /// Removes authorizations that ended.
    pub async fn clean_up_authorizations(&self) -> Result<u64> {
        let removed =
            sqlx::query!("DELETE FROM credential_authorizations WHERE expires_at < now() - interval '1 hour'")
                .execute(self.pool())
                .await
                .map_err(internal)?;
        Ok(removed.rows_affected())
    }
}
