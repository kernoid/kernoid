// SPDX-License-Identifier: AGPL-3.0-or-later
//! What is configured, as events (KPR 0001): **trust configurations** of an instance – whom it trusts to issue a
//! credential type (KPR 0022, 9.1) –, **purposes** of a tenant – what it asks wallets for and why (6.2) – and
//! **credential types** a tenant issues (10.1). Each is an aggregate of its own with a read model of the same name.

use jiff::Timestamp;
use kernoid_accounts::IdentityError;
use kernoid_credentials::{
    dcql::{Element, Query},
    mdoc,
    registration::{self, RegistrationCertificate},
    trust::Anchors,
    vc,
};
use kernoid_store::events::{
    Error, Event, InlineFuture,
    aggregate::{Aggregate, DomainEvent},
    inline,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{command_error, not_found, refused};
use crate::{Oidc, Result, internal};

// ---- Trust ----

/// Whom an instance trusts to issue one credential type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustSettings {
    pub name: String,
    /// `dc+sd-jwt` or `mso_mdoc`.
    pub format: String,
    /// `vct` or `docType`.
    pub credential_type: String,
    /// The anchors (PEM certificates): an issuer's chain must lead to one of them.
    pub anchors: Vec<String>,
    /// The claims that make a subject key (KPR 0022, 5.6), each a path of member names – for mdoc `[namespace,
    /// element]`; empty: credentials of this type are no login.
    #[serde(default)]
    pub subject_claims: Vec<Vec<String>>,
    /// A trusted list (ETSI TS 119 612) the anchors are read from besides `anchors` (KPR 0022, 9.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_list: Option<TrustedListSource>,
}

/// Where a trust configuration's trusted list is and whose signature it must carry (KPR 0022, 9.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedListSource {
    /// The list's HTTPS address: a list of lists or a scheme operator's list.
    pub url: String,
    /// The certificates (PEM) the list must be signed with – for a list of lists, those its operator publishes.
    pub signers: Vec<String>,
    /// The list is a list of lists: the anchors come from the lists it points to, each verified with the pointer's
    /// certificates.
    #[serde(default)]
    pub list_of_lists: bool,
    /// Of a list of lists, the territories whose lists are read (all when empty).
    #[serde(default)]
    pub territories: Vec<String>,
    /// The service types whose certificates are anchors (all when empty), e.g.
    /// `http://uri.etsi.org/Svc/Svctype/Provider/PID`.
    #[serde(default)]
    pub service_types: Vec<String>,
}

impl TrustedListSource {
    /// The signers' DER.
    pub fn signer_ders(&self) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for text in &self.signers {
            let ders = kernoid_codec::x509::pem::decode_all(text.as_bytes(), "CERTIFICATE")
                .filter(|d| !d.is_empty())
                .ok_or_else(|| refused("a trusted list's signer is not a PEM certificate"))?;
            out.extend(ders);
        }
        if out.is_empty() {
            return Err(refused("a trusted list needs the certificates it is signed with"));
        }
        Ok(out)
    }

    fn check(&self) -> Result<()> {
        if url::Url::parse(&self.url).is_err() || !kernoid_credentials::secure_url(&self.url) {
            return Err(refused("the trusted list's address must be an HTTPS URL"));
        }
        for der in self.signer_ders()? {
            crate::xml::keys::PublicKey::from_certificate(&der)
                .map_err(|e| refused(format!("a trusted list's signer: {e}")))?;
        }
        Ok(())
    }
}

impl TrustSettings {
    fn check(&self) -> Result<Vec<Vec<u8>>> {
        if self.name.trim().is_empty() || self.credential_type.trim().is_empty() {
            return Err(refused("a trust configuration needs a name and a credential type"));
        }
        if self.format != vc::FORMAT && self.format != mdoc::FORMAT {
            return Err(refused(format!("the format {} is not one kernoid reads", self.format)));
        }
        let mut anchors = Vec::new();
        for text in &self.anchors {
            let ders = kernoid_codec::x509::pem::decode_all(text.as_bytes(), "CERTIFICATE")
                .filter(|d| !d.is_empty())
                .ok_or_else(|| refused("an anchor is not a PEM certificate"))?;
            anchors.extend(ders);
        }
        if let Some(list) = &self.trusted_list {
            list.check()?;
        } else if anchors.is_empty() {
            return Err(refused("a trust configuration needs an anchor or a trusted list"));
        }
        if !anchors.is_empty() {
            Anchors::new(&anchors).map_err(|e| refused(format!("an anchor: {e}")))?;
        }
        for path in &self.subject_claims {
            let fits = if self.format == mdoc::FORMAT { path.len() == 2 } else { !path.is_empty() };
            if !fits || path.iter().any(String::is_empty) {
                return Err(refused("a subject claim's path does not fit the format"));
            }
        }
        Ok(anchors)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum TrustEvent {
    #[serde(rename = "credential_trust.added")]
    Added { settings: TrustSettings },
    #[serde(rename = "credential_trust.changed")]
    Changed { settings: TrustSettings },
    #[serde(rename = "credential_trust.removed")]
    Removed,
}

impl DomainEvent for TrustEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CredentialTrust {
    pub settings: Option<TrustSettings>,
}

impl Aggregate for CredentialTrust {
    const TYPE: &'static str = "credential_trust";
    type Event = TrustEvent;

    fn apply(&mut self, event: TrustEvent) {
        match event {
            TrustEvent::Added { settings } | TrustEvent::Changed { settings } => self.settings = Some(settings),
            TrustEvent::Removed => self.settings = None,
        }
    }
}

/// A trust configuration as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInfo {
    pub id: Uuid,
    pub instance: Uuid,
    pub settings: TrustSettings,
    /// What the trusted list gave when it was read last.
    pub list: Option<ListState>,
}

/// The state of a trust configuration's trusted list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListState {
    /// The anchors read from the list (and the lists it points to) – DER.
    pub anchors: Vec<Vec<u8>>,
    /// How many lists were read.
    pub lists: i32,
    pub next_update: Option<jiff::Timestamp>,
    pub fetched_at: Option<jiff::Timestamp>,
    pub checked_at: jiff::Timestamp,
    /// Why the last attempt failed; the anchors read before stay until the list's `NextUpdate`.
    pub error: Option<String>,
}

impl TrustInfo {
    /// The anchors: the configured ones and, while it is current, what the trusted list gave.
    pub fn anchor_ders(&self, now: jiff::Timestamp) -> Vec<Vec<u8>> {
        let mut out = ders(&self.settings.anchors);
        if let Some(list) = &self.list
            && list.next_update.is_some_and(|next| next > now)
        {
            out.extend(list.anchors.iter().cloned());
        }
        out
    }

    pub fn anchors(&self) -> Result<Anchors> {
        Anchors::new(&self.anchor_ders(jiff::Timestamp::now())).map_err(internal)
    }
}

// ---- Purposes ----

/// What a presentation is used for (KPR 0022, 5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Use {
    /// The credential logs in to the account it is linked with, or is linked to the account logged in.
    Login,
    /// The claims asked for are handed to the caller once; nothing is kept.
    Check,
}

impl Use {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Check => "check",
        }
    }
}

/// What a tenant asks wallets for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PurposeSettings {
    pub name: String,
    #[serde(rename = "use")]
    pub use_: Use,
    /// The DCQL query.
    pub query: Value,
    /// The trust configurations whose issuers it takes.
    pub trust: Vec<Uuid>,
    /// The registration certificate the operator obtained for this purpose – a JWT of `typ` `rc-wrp+jwt` (KPR 0022,
    /// 9.3) –, sent in `verifier_info`; the query must ask for nothing beyond it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_certificate: Option<String>,
    /// The registrar's dataset of this purpose, sent in `verifier_info` as `registrar_dataset` (KPR 0022, 9.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrar_dataset: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum PurposeEvent {
    #[serde(rename = "credential_purpose.added")]
    Added { settings: PurposeSettings },
    #[serde(rename = "credential_purpose.changed")]
    Changed { settings: PurposeSettings },
    #[serde(rename = "credential_purpose.removed")]
    Removed,
}

impl DomainEvent for PurposeEvent {}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct CredentialPurpose {
    pub settings: Option<PurposeSettings>,
}

impl Aggregate for CredentialPurpose {
    const TYPE: &'static str = "credential_purpose";
    type Event = PurposeEvent;

    fn apply(&mut self, event: PurposeEvent) {
        match event {
            PurposeEvent::Added { settings } | PurposeEvent::Changed { settings } => self.settings = Some(settings),
            PurposeEvent::Removed => self.settings = None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PurposeInfo {
    pub id: Uuid,
    pub instance: Uuid,
    pub tenant: Uuid,
    pub settings: PurposeSettings,
}

/// Whether a trust configuration answers a credential query of this format and type.
pub(crate) fn trust_fits(trust: &TrustSettings, query: &kernoid_credentials::dcql::CredentialQuery) -> bool {
    trust.format == query.format
        && if trust.format == mdoc::FORMAT {
            query.doctype_value.as_deref() == Some(trust.credential_type.as_str())
        } else {
            query.vct_values.contains(&trust.credential_type)
        }
}

// ---- Credential types ----

/// What kernoid can put into a credential it issues (KPR 0022, 10.1).
pub const ISSUABLE_CLAIMS: [&str; 4] = ["tenant", "name", "email", "roles"];

/// A credential type a tenant issues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeSettings {
    /// Its name in URLs: lower-case letters, digits and `-`.
    pub name: String,
    /// What wallets show.
    pub title: String,
    /// Of [`ISSUABLE_CLAIMS`].
    pub claims: Vec<String>,
    /// `dc+sd-jwt` and/or `mso_mdoc`.
    pub formats: Vec<String>,
    /// How long an issued credential is valid, in seconds.
    pub lifetime_secs: u32,
    /// Whether an administrator approves each credential request first: the wallet waits at the deferred credential
    /// endpoint (KPR 0022, 10.2).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub approval: bool,
}

impl TypeSettings {
    fn check(&self) -> Result<()> {
        let slug = !self.name.is_empty()
            && self.name.len() <= 64
            && self.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !slug {
            return Err(refused("a credential type's name is lower-case letters, digits and -"));
        }
        if self.title.trim().is_empty() {
            return Err(refused("a credential type needs a title"));
        }
        if self.claims.is_empty() || self.claims.iter().any(|c| !ISSUABLE_CLAIMS.contains(&c.as_str())) {
            return Err(refused(format!("claims are some of {}", ISSUABLE_CLAIMS.join(", "))));
        }
        if self.formats.is_empty() || self.formats.iter().any(|f| f != vc::FORMAT && f != mdoc::FORMAT) {
            return Err(refused("formats are dc+sd-jwt and mso_mdoc"));
        }
        if !(60..=366 * 24 * 3600).contains(&self.lifetime_secs) {
            return Err(refused("a lifetime is between a minute and a year"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum TypeEvent {
    #[serde(rename = "credential_type.added")]
    Added { settings: TypeSettings },
    #[serde(rename = "credential_type.changed")]
    Changed { settings: TypeSettings },
    #[serde(rename = "credential_type.removed")]
    Removed,
}

impl DomainEvent for TypeEvent {}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CredentialType {
    pub settings: Option<TypeSettings>,
}

impl Aggregate for CredentialType {
    const TYPE: &'static str = "credential_type";
    type Event = TypeEvent;

    fn apply(&mut self, event: TypeEvent) {
        match event {
            TypeEvent::Added { settings } | TypeEvent::Changed { settings } => self.settings = Some(settings),
            TypeEvent::Removed => self.settings = None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeInfo {
    pub id: Uuid,
    pub instance: Uuid,
    pub tenant: Uuid,
    pub settings: TypeSettings,
}

// ---- Projections ----

fn aggregate_id(event: &Event) -> std::result::Result<Uuid, Error> {
    Uuid::parse_str(&event.aggregate.aggregate_id).map_err(|error| Error::Decode {
        event_type: event.event_type.clone(),
        revision: event.revision,
        message: format!("id: {error}"),
    })
}

fn ders(anchors: &[String]) -> Vec<Vec<u8>> {
    anchors.iter().filter_map(|a| kernoid_codec::x509::pem::decode_all(a.as_bytes(), "CERTIFICATE")).flatten().collect()
}

async fn project_trust(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let id = aggregate_id(event)?;
        match TrustEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            TrustEvent::Added { settings } | TrustEvent::Changed { settings } => {
                let source = settings.trusted_list.as_ref().map(|l| serde_json::to_value(l).unwrap_or_default());
                // What another source gave is forgotten: the list is read again.
                sqlx::query!(
                    "DELETE FROM credential_trusted_lists l USING credential_trust t
                     WHERE l.trust_id = t.id AND t.id = $1 AND t.trusted_list IS DISTINCT FROM $2",
                    id,
                    source.clone(),
                )
                .execute(&mut *connection)
                .await?;
                sqlx::query!(
                    "INSERT INTO credential_trust (id, instance_id, name, format, credential_type, anchors, subject_claims,
                         trusted_list)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                     ON CONFLICT (id) DO UPDATE SET name = $3, format = $4, credential_type = $5, anchors = $6,
                         subject_claims = $7, trusted_list = $8",
                    id,
                    event.aggregate.instance_id,
                    settings.name,
                    settings.format,
                    settings.credential_type,
                    &ders(&settings.anchors),
                    serde_json::to_value(&settings.subject_claims).unwrap_or_default(),
                    source,
                )
                .execute(&mut *connection)
                .await?;
            }
            TrustEvent::Removed => {
                sqlx::query!("DELETE FROM credential_trust WHERE id = $1", id).execute(&mut *connection).await?;
            }
        }
    }
    Ok(())
}

async fn project_purpose(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let id = aggregate_id(event)?;
        match PurposeEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            PurposeEvent::Added { settings } | PurposeEvent::Changed { settings } => {
                sqlx::query!(
                    "INSERT INTO credential_purposes (id, instance_id, tenant_id, name, use, query, trust,
                         registration_certificate, registrar_dataset)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                     ON CONFLICT (id) DO UPDATE SET name = $4, use = $5, query = $6, trust = $7,
                         registration_certificate = $8, registrar_dataset = $9",
                    id,
                    event.aggregate.instance_id,
                    event.owner,
                    settings.name,
                    settings.use_.as_str(),
                    settings.query,
                    &settings.trust,
                    settings.registration_certificate,
                    settings.registrar_dataset,
                )
                .execute(&mut *connection)
                .await?;
            }
            PurposeEvent::Removed => {
                sqlx::query!("DELETE FROM credential_purposes WHERE id = $1", id).execute(&mut *connection).await?;
            }
        }
    }
    Ok(())
}

async fn project_type(connection: &mut PgConnection, events: &[Event]) -> std::result::Result<(), Error> {
    for event in events {
        let id = aggregate_id(event)?;
        match TypeEvent::decode(&event.event_type, event.revision, event.payload.clone())? {
            TypeEvent::Added { settings } | TypeEvent::Changed { settings } => {
                sqlx::query!(
                    "INSERT INTO credential_types (id, instance_id, tenant_id, name, title, claims, formats, lifetime_secs,
                         approval)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                     ON CONFLICT (id) DO UPDATE SET name = $4, title = $5, claims = $6, formats = $7,
                         lifetime_secs = $8, approval = $9",
                    id,
                    event.aggregate.instance_id,
                    event.owner,
                    settings.name,
                    settings.title,
                    &settings.claims,
                    &settings.formats,
                    settings.lifetime_secs as i32,
                    settings.approval,
                )
                .execute(&mut *connection)
                .await?;
            }
            TypeEvent::Removed => {
                sqlx::query!("DELETE FROM credential_types WHERE id = $1", id).execute(&mut *connection).await?;
            }
        }
    }
    Ok(())
}

fn exists_already() -> crate::OidcError {
    refused("it exists already")
}

impl Oidc {
    // ---- Trust ----

    pub async fn add_credential_trust(&self, instance: Uuid, settings: &TrustSettings, creator: &str) -> Result<Uuid> {
        settings.check()?;
        let id = Uuid::now_v7();
        let settings = settings.clone();
        self.events
            .execute_with(
                instance,
                instance,
                &id.to_string(),
                creator,
                |state: &CredentialTrust| {
                    if state.settings.is_some() {
                        return Err(exists_already());
                    }
                    Ok(vec![TrustEvent::Added { settings: settings.clone() }])
                },
                inline(|c, e| Box::pin(project_trust(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)?;
        Ok(id)
    }

    pub async fn change_credential_trust(
        &self,
        instance: Uuid,
        id: Uuid,
        settings: &TrustSettings,
        creator: &str,
    ) -> Result<()> {
        settings.check()?;
        self.credential_trust(instance, id).await?;
        let settings = settings.clone();
        self.events
            .execute_with(
                instance,
                instance,
                &id.to_string(),
                creator,
                |state: &CredentialTrust| match &state.settings {
                    None => Err(not_found("the trust configuration")),
                    Some(s) if *s == settings => Ok(Vec::new()),
                    Some(_) => Ok(vec![TrustEvent::Changed { settings: settings.clone() }]),
                },
                inline(|c, e| Box::pin(project_trust(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    pub async fn remove_credential_trust(&self, instance: Uuid, id: Uuid, creator: &str) -> Result<()> {
        self.credential_trust(instance, id).await?;
        let used =
            sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM credential_purposes WHERE $1 = ANY (trust)"#, id)
                .fetch_one(self.pool())
                .await
                .map_err(internal)?;
        if used > 0 {
            return Err(refused("purposes still take this trust configuration"));
        }
        self.events
            .execute_with(
                instance,
                instance,
                &id.to_string(),
                creator,
                |state: &CredentialTrust| match state.settings {
                    None => Err(not_found("the trust configuration")),
                    Some(_) => Ok(vec![TrustEvent::Removed]),
                },
                inline(|c, e| Box::pin(project_trust(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    /// A trust configuration of the instance; one of another instance is unknown.
    pub async fn credential_trust(&self, instance: Uuid, id: Uuid) -> Result<TrustInfo> {
        self.credential_trusts(instance)
            .await?
            .into_iter()
            .find(|t| t.id == id)
            .ok_or_else(|| not_found("the trust configuration"))
    }

    pub async fn credential_trusts(&self, instance: Uuid) -> Result<Vec<TrustInfo>> {
        let rows = sqlx::query!(
            r#"SELECT t.id, t.name, t.format, t.credential_type, t.anchors, t.subject_claims, t.trusted_list,
                   l.anchors AS "list_anchors?", l.lists AS "lists?", l.next_update, l.fetched_at,
                   l.checked_at AS "checked_at?", l.error
               FROM credential_trust t LEFT JOIN credential_trusted_lists l ON l.trust_id = t.id
               WHERE t.instance_id = $1 ORDER BY t.name, t.id"#,
            instance,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(|row| TrustInfo {
                id: row.id,
                instance,
                settings: TrustSettings {
                    name: row.name,
                    format: row.format,
                    credential_type: row.credential_type,
                    anchors: row.anchors.iter().map(|d| kernoid_codec::x509::pem::encode("CERTIFICATE", d)).collect(),
                    subject_claims: serde_json::from_value(row.subject_claims).unwrap_or_default(),
                    trusted_list: row.trusted_list.and_then(|v| serde_json::from_value(v).ok()),
                },
                list: row.checked_at.map(|checked_at| ListState {
                    anchors: row.list_anchors.unwrap_or_default(),
                    lists: row.lists.unwrap_or_default(),
                    next_update: row.next_update.map(|t| t.to_jiff()),
                    fetched_at: row.fetched_at.map(|t| t.to_jiff()),
                    checked_at: checked_at.to_jiff(),
                    error: row.error,
                }),
            })
            .collect())
    }

    // ---- Purposes ----

    async fn check_purpose(&self, instance: Uuid, settings: &PurposeSettings) -> Result<()> {
        if settings.name.trim().is_empty() {
            return Err(refused("a purpose needs a name"));
        }
        let query = Query::parse(&settings.query).map_err(|e| refused(format!("the query: {e}")))?;
        let trusts = self.credential_trusts(instance).await?;
        let mut chosen = Vec::new();
        for id in &settings.trust {
            chosen.push(trusts.iter().find(|t| t.id == *id).ok_or_else(|| not_found("the trust configuration"))?);
        }
        for q in &query.credentials {
            let fitting: Vec<_> = chosen.iter().filter(|t| trust_fits(&t.settings, q)).collect();
            if fitting.is_empty() {
                return Err(refused(format!("no trust configuration of the purpose answers {}", q.id)));
            }
            if settings.use_ == Use::Login {
                // The subject key names the trust configuration's claims: one configuration per query, so that a
                // presentation's key is never ambiguous.
                if fitting.len() > 1 {
                    return Err(refused(format!("a login takes one trust configuration for {}", q.id)));
                }
                for t in fitting {
                    if t.settings.subject_claims.is_empty() {
                        return Err(refused(format!(
                            "{} names no subject claims – it can not log in",
                            t.settings.name
                        )));
                    }
                    for path in &t.settings.subject_claims {
                        let asked = q.claims.iter().any(|c| {
                            c.path.len() == path.len()
                                && c.path.iter().zip(path).all(|(e, p)| matches!(e, Element::Name(n) if n == p))
                        });
                        if !asked {
                            return Err(refused(format!("a login asks for the subject claim {}", path.join("."))));
                        }
                    }
                }
            }
        }
        if settings.use_ == Use::Login && query.credentials.len() != 1 {
            return Err(refused("a login asks for one credential"));
        }
        // What is registered bounds what is asked (KPR 0022, 6.2): a certificate that reads, is not expired and
        // registers every credential and claim of the query.
        if let Some(text) = &settings.registration_certificate {
            let certificate = RegistrationCertificate::read(text)
                .map_err(|e| refused(format!("the registration certificate: {e}")))?;
            if certificate.expires.is_some_and(|exp| exp <= Timestamp::now().as_second()) {
                return Err(refused("the registration certificate has expired"));
            }
            let beyond = certificate.beyond(&query);
            if !beyond.is_empty() {
                return Err(refused(format!(
                    "the query asks for more than the registration certificate registers: {}",
                    beyond.join(", ")
                )));
            }
        }
        if let Some(data) = &settings.registrar_dataset {
            registration::dataset_info(data).map_err(|e| refused(format!("the registrar's dataset: {e}")))?;
        }
        Ok(())
    }

    pub async fn add_credential_purpose(
        &self,
        tenant: Uuid,
        settings: &PurposeSettings,
        creator: &str,
    ) -> Result<Uuid> {
        let instance = self.identity.tenant_instance(tenant).await?;
        self.check_purpose(instance, settings).await?;
        let id = Uuid::now_v7();
        let settings = settings.clone();
        self.events
            .execute_with(
                instance,
                tenant,
                &id.to_string(),
                creator,
                |state: &CredentialPurpose| {
                    if state.settings.is_some() {
                        return Err(exists_already());
                    }
                    Ok(vec![PurposeEvent::Added { settings: settings.clone() }])
                },
                inline(|c, e| Box::pin(project_purpose(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)?;
        Ok(id)
    }

    pub async fn change_credential_purpose(
        &self,
        tenant: Uuid,
        id: Uuid,
        settings: &PurposeSettings,
        creator: &str,
    ) -> Result<()> {
        let info = self.credential_purpose(tenant, id).await?;
        self.check_purpose(info.instance, settings).await?;
        let settings = settings.clone();
        self.events
            .execute_with(
                info.instance,
                tenant,
                &id.to_string(),
                creator,
                |state: &CredentialPurpose| match &state.settings {
                    None => Err(not_found("the purpose")),
                    Some(s) if *s == settings => Ok(Vec::new()),
                    Some(_) => Ok(vec![PurposeEvent::Changed { settings: settings.clone() }]),
                },
                inline(|c, e| Box::pin(project_purpose(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    pub async fn remove_credential_purpose(&self, tenant: Uuid, id: Uuid, creator: &str) -> Result<()> {
        let info = self.credential_purpose(tenant, id).await?;
        self.events
            .execute_with(
                info.instance,
                tenant,
                &id.to_string(),
                creator,
                |state: &CredentialPurpose| match state.settings {
                    None => Err(not_found("the purpose")),
                    Some(_) => Ok(vec![PurposeEvent::Removed]),
                },
                inline(|c, e| Box::pin(project_purpose(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    /// A purpose of the tenant; one of another tenant is unknown.
    pub async fn credential_purpose(&self, tenant: Uuid, id: Uuid) -> Result<PurposeInfo> {
        self.credential_purpose_any(id).await?.filter(|p| p.tenant == tenant).ok_or_else(|| not_found("the purpose"))
    }

    pub(crate) async fn credential_purpose_any(&self, id: Uuid) -> Result<Option<PurposeInfo>> {
        let row = sqlx::query!(
            r#"SELECT id, instance_id, tenant_id, name, use AS kind, query, trust, registration_certificate,
                   registrar_dataset
               FROM credential_purposes WHERE id = $1"#,
            id,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(internal)?;
        Ok(row.map(|row| PurposeInfo {
            id: row.id,
            instance: row.instance_id,
            tenant: row.tenant_id,
            settings: PurposeSettings {
                name: row.name,
                use_: if row.kind == "login" { Use::Login } else { Use::Check },
                query: row.query,
                trust: row.trust,
                registration_certificate: row.registration_certificate,
                registrar_dataset: row.registrar_dataset,
            },
        }))
    }

    pub async fn credential_purposes(&self, tenant: Uuid) -> Result<Vec<PurposeInfo>> {
        let ids =
            sqlx::query_scalar!("SELECT id FROM credential_purposes WHERE tenant_id = $1 ORDER BY name, id", tenant)
                .fetch_all(self.pool())
                .await
                .map_err(internal)?;
        let mut out = Vec::new();
        for id in ids {
            out.extend(self.credential_purpose_any(id).await?);
        }
        Ok(out)
    }

    /// The purposes of every tenant of `instance` that log in – what the login UI offers: id and name.
    pub async fn login_purposes(&self, instance: Uuid) -> Result<Vec<(Uuid, String)>> {
        let rows = sqlx::query!(
            r#"SELECT p.id, p.name FROM credential_purposes p JOIN tenants t ON t.id = p.tenant_id
               WHERE p.instance_id = $1 AND p.use = 'login' AND t.active ORDER BY p.name, p.id"#,
            instance,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows.into_iter().map(|row| (row.id, row.name)).collect())
    }

    // ---- Credential types ----

    pub async fn add_credential_type(&self, tenant: Uuid, settings: &TypeSettings, creator: &str) -> Result<Uuid> {
        settings.check()?;
        let instance = self.identity.tenant_instance(tenant).await?;
        if self.credential_types(tenant).await?.iter().any(|t| t.settings.name == settings.name) {
            return Err(refused("the tenant has a credential type of this name"));
        }
        let id = Uuid::now_v7();
        let settings = settings.clone();
        self.events
            .execute_with(
                instance,
                tenant,
                &id.to_string(),
                creator,
                |state: &CredentialType| {
                    if state.settings.is_some() {
                        return Err(exists_already());
                    }
                    Ok(vec![TypeEvent::Added { settings: settings.clone() }])
                },
                inline(|c, e| Box::pin(project_type(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(|e| match command_error(e) {
                crate::OidcError::Internal(m) if m.contains("credential_types_tenant_id_name_key") => {
                    refused("the tenant has a credential type of this name")
                }
                other => other,
            })?;
        Ok(id)
    }

    pub async fn change_credential_type(
        &self,
        tenant: Uuid,
        id: Uuid,
        settings: &TypeSettings,
        creator: &str,
    ) -> Result<()> {
        settings.check()?;
        let info = self.credential_type(tenant, id).await?;
        if info.settings.name != settings.name {
            return Err(refused("a credential type keeps its name – its credentials name it"));
        }
        let settings = settings.clone();
        self.events
            .execute_with(
                info.instance,
                tenant,
                &id.to_string(),
                creator,
                |state: &CredentialType| match &state.settings {
                    None => Err(not_found("the credential type")),
                    Some(s) if *s == settings => Ok(Vec::new()),
                    Some(_) => Ok(vec![TypeEvent::Changed { settings: settings.clone() }]),
                },
                inline(|c, e| Box::pin(project_type(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    pub async fn remove_credential_type(&self, tenant: Uuid, id: Uuid, creator: &str) -> Result<()> {
        let info = self.credential_type(tenant, id).await?;
        self.events
            .execute_with(
                info.instance,
                tenant,
                &id.to_string(),
                creator,
                |state: &CredentialType| match state.settings {
                    None => Err(not_found("the credential type")),
                    Some(_) => Ok(vec![TypeEvent::Removed]),
                },
                inline(|c, e| Box::pin(project_type(c, e)) as InlineFuture<'_>),
            )
            .await
            .map_err(command_error)
            .map(drop)
    }

    pub async fn credential_type(&self, tenant: Uuid, id: Uuid) -> Result<TypeInfo> {
        self.credential_types(tenant)
            .await?
            .into_iter()
            .find(|t| t.id == id)
            .ok_or_else(|| IdentityError::NotFound("the credential type").into())
    }

    pub async fn credential_types(&self, tenant: Uuid) -> Result<Vec<TypeInfo>> {
        let rows = sqlx::query!(
            "SELECT id, instance_id, name, title, claims, formats, lifetime_secs, approval FROM credential_types
             WHERE tenant_id = $1 ORDER BY name",
            tenant,
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        Ok(rows
            .into_iter()
            .map(|row| TypeInfo {
                id: row.id,
                instance: row.instance_id,
                tenant,
                settings: TypeSettings {
                    name: row.name,
                    title: row.title,
                    claims: row.claims,
                    formats: row.formats,
                    lifetime_secs: row.lifetime_secs as u32,
                    approval: row.approval,
                },
            })
            .collect())
    }
}
