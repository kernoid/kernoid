// SPDX-License-Identifier: AGPL-3.0-or-later
//! Trusted lists (ETSI TS 119 612 v2) as sources of trust anchors (KPR 0022, 9.2): a list of lists or one scheme
//! operator's list, signed with an enveloped XAdES signature – verified here in a strict profile written from
//! W3C XML Signature 1.1, Exclusive XML Canonicalization 1.0 and ETSI EN 319 132-1 (XAdES), on kernoid's own XML
//! (`crate::xml`, the SAML rule of `CLAUDE.md`). Everything else is refused:
//!
//! - exactly one `ds:Signature`, a child of the list's root `TrustServiceStatusList`;
//! - its `SignedInfo` holds exactly two references: `URI=""` – the whole list – with the transforms enveloped-signature
//!   and Exclusive XML Canonicalization, and one of `Type` `http://uri.etsi.org/01903#SignedProperties` naming by its
//!   `Id` the `xades:SignedProperties` inside this very signature's `ds:Object`, transformed by Exclusive XML
//!   Canonicalization alone; SignedInfo is canonicalized exclusively too (lists canonicalized inclusively are refused –
//!   OPEN whether any EU list is);
//! - digests SHA-256/384/512, signatures RSA PKCS #1 v1.5 or ECDSA with SHA-2 (no SHA-1, no RSA-PSS – OPEN);
//! - the key is one of the certificates the caller gives – the operator's for a list of lists, the pointer's for a
//!   list it names (TS 119 612, 5.3.13) – never one from `KeyInfo`; and `SigningCertificateV2` (or
//!   `SigningCertificate`) in the signed properties must name that very certificate by a SHA-2 digest.
//!
//! What is read comes from the verified root, never found again by name or `Id`. A list whose `NextUpdate` has passed
//! gives no anchors (`TrustedList::current`).

use aws_lc_rs::{constant_time, digest};
use jiff::Timestamp;
use kernoid_codec::base64::STANDARD;

use crate::xml::{
    XmlError,
    c14n::{canonicalize, prefix_list},
    dom::{Bounds, Document, NodeId},
    keys::{PublicKey, SignatureAlgorithm},
};

pub const TSL: &str = "http://uri.etsi.org/02231/v2#";
pub const TSL_ADDITIONAL: &str = "http://uri.etsi.org/02231/v2/additionaltypes#";
pub const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
pub const SIGNED_PROPERTIES: &str = "http://uri.etsi.org/01903#SignedProperties";
pub const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
/// The status of a service that is trusted (TS 119 612, 5.5.4).
pub const GRANTED: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted";
/// The MIME type of a list in XML (TS 119 612, 5.3.13 – PDF lists are not read).
pub const XML_MIME: &str = "application/vnd.etsi.tsl+xml";

/// Why a list is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("trusted list refused: {0}")]
pub struct ListError(pub String);

impl From<XmlError> for ListError {
    fn from(e: XmlError) -> Self {
        Self(e.to_string())
    }
}

type Result<T> = std::result::Result<T, ListError>;

fn refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(ListError(message.into()))
}

/// A verified list – what kernoid reads of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedList {
    pub territory: Option<String>,
    pub sequence: Option<u64>,
    pub issued: Option<Timestamp>,
    pub next_update: Option<Timestamp>,
    pub services: Vec<Service>,
    /// The lists a list of lists points to.
    pub pointers: Vec<Pointer>,
}

/// A trust service of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub service_type: String,
    pub status: String,
    pub name: Option<String>,
    /// The DER of its `X509Certificate` identities.
    pub certificates: Vec<Vec<u8>>,
}

/// A pointer to another list (`OtherTSLPointer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer {
    pub location: String,
    pub territory: Option<String>,
    pub mime_type: Option<String>,
    /// The certificates the pointed-to list must be signed with.
    pub certificates: Vec<Vec<u8>>,
}

impl TrustedList {
    /// Whether the list is still current at `now` – a list without `NextUpdate` (a closed list) is not.
    pub fn current(&self, now: Timestamp) -> bool {
        self.next_update.is_some_and(|next| next > now)
    }

    /// The certificates of the services of `types` (all when empty) whose status is granted – the anchors.
    pub fn anchors(&self, types: &[String]) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for service in &self.services {
            if service.status != GRANTED || !(types.is_empty() || types.contains(&service.service_type)) {
                continue;
            }
            for c in &service.certificates {
                if !out.contains(c) {
                    out.push(c.clone());
                }
            }
        }
        out
    }

    /// The pointers to XML lists, of `territories` (all when empty).
    pub fn xml_pointers(&self, territories: &[String]) -> impl Iterator<Item = &Pointer> {
        self.pointers.iter().filter(move |p| {
            p.mime_type.as_deref() == Some(XML_MIME)
                && (territories.is_empty() || p.territory.as_ref().is_some_and(|t| territories.contains(t)))
        })
    }
}

/// Verifies a list with `signers` (DER) and reads it.
pub fn read(xml: &str, signers: &[Vec<u8>]) -> Result<TrustedList> {
    let doc = Document::parse_with(xml, Bounds::TRUSTED_LIST)?;
    let root = doc.root();
    if !doc.is(root, TSL, "TrustServiceStatusList") {
        return refuse("this is not a TrustServiceStatusList");
    }
    verify(&doc, root, signers)?;
    read_list(&doc, root)
}

fn digest_algorithm(uri: &str) -> Option<&'static digest::Algorithm> {
    match uri {
        SHA256 => Some(&digest::SHA256),
        SHA384 => Some(&digest::SHA384),
        SHA512 => Some(&digest::SHA512),
        _ => None,
    }
}

fn base64(doc: &Document, id: NodeId, what: &str) -> Result<Vec<u8>> {
    if doc.child_elements(id).next().is_some() {
        return refuse(format!("{what} holds elements"));
    }
    let compact: String = doc.text(id).chars().filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r')).collect();
    STANDARD.decode(compact).map_err(|_| ListError(format!("{what} is not base64")))
}

fn elements(doc: &Document, id: NodeId, what: &str) -> Result<Vec<NodeId>> {
    if !doc.has_only_space_text(id) {
        return refuse(format!("{what} holds text"));
    }
    Ok(doc.child_elements(id).collect())
}

fn algorithm(doc: &Document, id: NodeId, what: &str) -> Result<String> {
    doc.attribute(id, "Algorithm").map(str::to_owned).ok_or_else(|| ListError(format!("{what} names no algorithm")))
}

/// An Exclusive XML Canonicalization method or transform, with its optional InclusiveNamespaces.
fn exclusive(doc: &Document, id: NodeId, what: &str) -> Result<Vec<String>> {
    if algorithm(doc, id, what)? != EXC_C14N {
        return refuse(format!("{what} is not Exclusive XML Canonicalization without comments"));
    }
    match elements(doc, id, what)?.as_slice() {
        [] => Ok(Vec::new()),
        [inclusive] if doc.is(*inclusive, EXC_C14N, "InclusiveNamespaces") => {
            if doc.child_elements(*inclusive).next().is_some() {
                return refuse("InclusiveNamespaces holds elements");
            }
            Ok(doc.attribute(*inclusive, "PrefixList").map(prefix_list).unwrap_or_default())
        }
        _ => refuse(format!("{what} holds more than InclusiveNamespaces")),
    }
}

/// A reference's transforms, digest method and value: the InclusiveNamespaces of its exc-c14n, the digest, the value.
fn reference(
    doc: &Document,
    reference: NodeId,
    enveloped: bool,
) -> Result<(Vec<String>, &'static digest::Algorithm, Vec<u8>)> {
    let parts = elements(doc, reference, "Reference")?;
    let [transforms, digest_method, digest_value] = parts.as_slice() else {
        return refuse("a Reference must hold Transforms, DigestMethod and DigestValue");
    };
    if !doc.is(*transforms, DSIG, "Transforms")
        || !doc.is(*digest_method, DSIG, "DigestMethod")
        || !doc.is(*digest_value, DSIG, "DigestValue")
    {
        return refuse("a Reference must hold Transforms, DigestMethod and DigestValue");
    }
    let steps = elements(doc, *transforms, "Transforms")?;
    let exc = match (enveloped, steps.as_slice()) {
        (true, [first, exc]) => {
            if !doc.is(*first, DSIG, "Transform")
                || algorithm(doc, *first, "Transform")? != ENVELOPED
                || doc.child_elements(*first).next().is_some()
            {
                return refuse("the list's transforms must be enveloped-signature and Exclusive XML Canonicalization");
            }
            *exc
        }
        (false, [exc]) => *exc,
        _ => return refuse("a reference's transforms are not the profile's"),
    };
    if !doc.is(exc, DSIG, "Transform") {
        return refuse("a reference's transforms are not the profile's");
    }
    let prefixes = exclusive(doc, exc, "a Transform")?;
    let uri = algorithm(doc, *digest_method, "DigestMethod")?;
    let Some(digest) = digest_algorithm(&uri) else {
        return refuse(format!("the digest algorithm {uri} is not accepted"));
    };
    if doc.child_elements(*digest_method).next().is_some() {
        return refuse("DigestMethod holds elements");
    }
    Ok((prefixes, digest, base64(doc, *digest_value, "DigestValue")?))
}

fn digest_matches(algorithm: &'static digest::Algorithm, octets: &[u8], expected: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(digest::digest(algorithm, octets).as_ref(), expected).is_ok()
}

/// Checks the list's enveloped XAdES signature with `signers`.
fn verify(doc: &Document, root: NodeId, signers: &[Vec<u8>]) -> Result<()> {
    if signers.is_empty() {
        return refuse("no certificate to verify it with");
    }
    let signatures: Vec<NodeId> = doc.children_named(root, DSIG, "Signature").collect();
    let [signature] = signatures.as_slice() else {
        return refuse("the list must carry exactly one signature");
    };
    let signature = *signature;
    let parts = elements(doc, signature, "Signature")?;
    let (signed_info, value) = match parts.as_slice() {
        [info, value, ..] if doc.is(*info, DSIG, "SignedInfo") && doc.is(*value, DSIG, "SignatureValue") => {
            (*info, *value)
        }
        _ => return refuse("Signature must begin with SignedInfo and SignatureValue"),
    };
    let mut objects = Vec::new();
    for (n, part) in parts.iter().enumerate().skip(2) {
        if doc.is(*part, DSIG, "KeyInfo") && n == 2 {
            continue;
        }
        if !doc.is(*part, DSIG, "Object") {
            return refuse("Signature holds more than KeyInfo and Object");
        }
        objects.push(*part);
    }

    let info = elements(doc, signed_info, "SignedInfo")?;
    let [canonicalization, signature_method, first, second] = info.as_slice() else {
        return refuse("SignedInfo must hold a canonicalization, a signature method and two references");
    };
    if !doc.is(*canonicalization, DSIG, "CanonicalizationMethod")
        || !doc.is(*signature_method, DSIG, "SignatureMethod")
        || !doc.is(*first, DSIG, "Reference")
        || !doc.is(*second, DSIG, "Reference")
    {
        return refuse("SignedInfo must hold a canonicalization, a signature method and two references");
    }
    let info_prefixes = exclusive(doc, *canonicalization, "CanonicalizationMethod")?;
    let method = algorithm(doc, *signature_method, "SignatureMethod")?;
    let Some(signature_algorithm) = SignatureAlgorithm::for_xml(&method) else {
        return refuse(format!("the signature algorithm {method} is not accepted"));
    };
    if doc.child_elements(*signature_method).next().is_some() {
        return refuse("SignatureMethod holds elements");
    }

    // Which reference is the list's and which the signed properties'.
    let is_list = |r: NodeId| doc.attribute(r, "URI") == Some("") && doc.attribute(r, "Type").is_none();
    let (list_reference, properties_reference) = match (is_list(*first), is_list(*second)) {
        (true, false) => (*first, *second),
        (false, true) => (*second, *first),
        _ => return refuse("one reference must name the whole list (URI=\"\") and one the signed properties"),
    };
    if doc.attribute(properties_reference, "Type") != Some(SIGNED_PROPERTIES) {
        return refuse("the second reference is not of the signed properties");
    }
    let Some(properties_id) = doc.attribute(properties_reference, "URI").and_then(|u| u.strip_prefix('#')) else {
        return refuse("the signed properties are not named by #Id");
    };

    // The signed properties: exactly in this signature's Object/QualifyingProperties.
    let mut found = Vec::new();
    for object in &objects {
        for qualifying in doc.children_named(*object, XADES, "QualifyingProperties") {
            for properties in doc.children_named(qualifying, XADES, "SignedProperties") {
                found.push(properties);
            }
        }
    }
    let [properties] = found.as_slice() else {
        return refuse("the signature must hold exactly one SignedProperties");
    };
    let properties = *properties;
    if doc.attribute(properties, "Id") != Some(properties_id) {
        return refuse("the reference does not name the signature's SignedProperties");
    }

    let (prefixes, algorithm, expected) = reference(doc, list_reference, true)?;
    if !digest_matches(algorithm, &canonicalize(doc, root, Some(signature), &prefixes), &expected) {
        return refuse("the digest does not match – the list was changed");
    }
    let (prefixes, algorithm, expected) = reference(doc, properties_reference, false)?;
    if !digest_matches(algorithm, &canonicalize(doc, properties, None, &prefixes), &expected) {
        return refuse("the digest of the signed properties does not match");
    }

    let octets = canonicalize(doc, signed_info, None, &info_prefixes);
    let signature_value = base64(doc, value, "SignatureValue")?;
    let named = signing_certificates(doc, properties)?;
    for signer in signers {
        let key = PublicKey::from_certificate(signer)?;
        if !key.verify(signature_algorithm, &octets, &signature_value) {
            continue;
        }
        // The signed properties must name the certificate that verified.
        if named.iter().any(|(algorithm, digest)| digest_matches(algorithm, signer, digest)) {
            return Ok(());
        }
        return refuse("the signed properties do not name the certificate that signed");
    }
    refuse("it does not verify with the given certificates")
}

/// The digests of `SigningCertificateV2` (or `SigningCertificate`) in the signed properties.
fn signing_certificates(doc: &Document, properties: NodeId) -> Result<Vec<(&'static digest::Algorithm, Vec<u8>)>> {
    let mut out = Vec::new();
    for signature_properties in doc.children_named(properties, XADES, "SignedSignatureProperties") {
        for name in ["SigningCertificateV2", "SigningCertificate"] {
            for signing in doc.children_named(signature_properties, XADES, name) {
                for cert in doc.children_named(signing, XADES, "Cert") {
                    for cert_digest in doc.children_named(cert, XADES, "CertDigest") {
                        let method = doc.children_named(cert_digest, DSIG, "DigestMethod").next();
                        let value = doc.children_named(cert_digest, DSIG, "DigestValue").next();
                        let (Some(method), Some(value)) = (method, value) else {
                            return refuse("a CertDigest is incomplete");
                        };
                        let uri = algorithm(doc, method, "DigestMethod")?;
                        let Some(algorithm) = digest_algorithm(&uri) else {
                            return refuse(format!("the certificate digest {uri} is not accepted"));
                        };
                        out.push((algorithm, base64(doc, value, "DigestValue")?));
                    }
                }
            }
        }
    }
    if out.is_empty() {
        return refuse("the signed properties name no signing certificate");
    }
    Ok(out)
}

fn child(doc: &Document, id: NodeId, local: &str) -> Option<NodeId> {
    doc.children_named(id, TSL, local).next()
}

fn path(doc: &Document, mut id: NodeId, locals: &[&str]) -> Option<NodeId> {
    for local in locals {
        id = child(doc, id, local)?;
    }
    Some(id)
}

fn text(doc: &Document, id: Option<NodeId>) -> Option<String> {
    id.map(|id| doc.text(id).trim().to_owned()).filter(|t| !t.is_empty())
}

fn time(doc: &Document, id: Option<NodeId>) -> Result<Option<Timestamp>> {
    text(doc, id)
        .map(|t| t.parse::<Timestamp>().map_err(|_| ListError(format!("{t:?} is not a date and time"))))
        .transpose()
}

/// The `X509Certificate`s of the `DigitalId`s below `identity`.
fn certificates(doc: &Document, identity: NodeId) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for digital_id in doc.children_named(identity, TSL, "DigitalId") {
        for cert in doc.children_named(digital_id, TSL, "X509Certificate") {
            out.push(base64(doc, cert, "X509Certificate")?);
        }
    }
    Ok(out)
}

fn read_list(doc: &Document, root: NodeId) -> Result<TrustedList> {
    let Some(scheme) = child(doc, root, "SchemeInformation") else {
        return refuse("the list has no SchemeInformation");
    };
    let sequence = text(doc, child(doc, scheme, "TSLSequenceNumber")).and_then(|s| s.parse().ok());
    let territory = text(doc, child(doc, scheme, "SchemeTerritory"));
    let issued = time(doc, child(doc, scheme, "ListIssueDateTime"))?;
    let next_update = time(doc, path(doc, scheme, &["NextUpdate", "dateTime"]))?;

    let mut pointers = Vec::new();
    if let Some(list) = child(doc, scheme, "PointersToOtherTSL") {
        for pointer in doc.children_named(list, TSL, "OtherTSLPointer") {
            let Some(location) = text(doc, child(doc, pointer, "TSLLocation")) else { continue };
            let mut certs = Vec::new();
            if let Some(identities) = child(doc, pointer, "ServiceDigitalIdentities") {
                for identity in doc.children_named(identities, TSL, "ServiceDigitalIdentity") {
                    certs.extend(certificates(doc, identity)?);
                }
            }
            let mut pointer_territory = None;
            let mut mime_type = None;
            if let Some(additional) = child(doc, pointer, "AdditionalInformation") {
                for other in doc.children_named(additional, TSL, "OtherInformation") {
                    if let Some(t) = child(doc, other, "SchemeTerritory") {
                        pointer_territory = text(doc, Some(t));
                    }
                    if let Some(m) = doc.children_named(other, TSL_ADDITIONAL, "MimeType").next() {
                        mime_type = text(doc, Some(m));
                    }
                }
            }
            pointers.push(Pointer { location, territory: pointer_territory, mime_type, certificates: certs });
        }
    }

    let mut services = Vec::new();
    if let Some(providers) = child(doc, root, "TrustServiceProviderList") {
        for provider in doc.children_named(providers, TSL, "TrustServiceProvider") {
            let Some(list) = child(doc, provider, "TSPServices") else { continue };
            for service in doc.children_named(list, TSL, "TSPService") {
                let Some(information) = child(doc, service, "ServiceInformation") else { continue };
                let service_type = text(doc, child(doc, information, "ServiceTypeIdentifier")).unwrap_or_default();
                let status = text(doc, child(doc, information, "ServiceStatus")).unwrap_or_default();
                let name = text(doc, path(doc, information, &["ServiceName", "Name"]));
                let certs = match child(doc, information, "ServiceDigitalIdentity") {
                    Some(identity) => certificates(doc, identity)?,
                    None => Vec::new(),
                };
                services.push(Service { service_type, status, name, certificates: certs });
            }
        }
    }
    Ok(TrustedList { territory, sequence, issued, next_update, services, pointers })
}

// ---- Reading a trust configuration's lists ----

/// How often a list is read again, at most, when its `NextUpdate` is further away.
const REFRESH: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
/// How long after a failure a list is tried again.
const RETRY: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// What reading a trust configuration's source gave.
struct Read {
    anchors: Vec<Vec<u8>>,
    lists: i32,
    next_update: Timestamp,
    /// Lists pointed to that were refused – the others still count.
    problems: Vec<String>,
}

impl crate::Oidc {
    async fn fetch_list(&self, location: &str) -> std::result::Result<String, String> {
        let url = url::Url::parse(location).map_err(|_| format!("{location}: not a URL"))?;
        crate::outbound::check_url(&url, self.allow_private)?;
        let response = self
            .outbound
            .get(url)
            .header("accept", XML_MIME)
            .send()
            .await
            .map_err(|_| format!("{location}: could not be fetched"))?;
        if !response.status().is_success() {
            return Err(format!("{location}: HTTP {}", response.status().as_u16()));
        }
        if response.content_length().is_some_and(|n| n > Bounds::TRUSTED_LIST.input as u64) {
            return Err(format!("{location}: too large"));
        }
        let body = response.bytes().await.map_err(|_| format!("{location}: could not be fetched"))?;
        if body.len() > Bounds::TRUSTED_LIST.input {
            return Err(format!("{location}: too large"));
        }
        String::from_utf8(body.to_vec()).map_err(|_| format!("{location}: not UTF-8"))
    }

    async fn read_source(&self, source: &super::config::TrustedListSource) -> std::result::Result<Read, String> {
        let signers = source.signer_ders().map_err(|e| e.to_string())?;
        let now = Timestamp::now();
        let first = read(&self.fetch_list(&source.url).await?, &signers).map_err(|e| format!("{}: {e}", source.url))?;
        if !first.current(now) {
            return Err(format!("{}: the list is not current (NextUpdate passed)", source.url));
        }
        let mut next_update = first.next_update.expect("current");
        let usable = |ders: Vec<Vec<u8>>| -> Vec<Vec<u8>> {
            ders.into_iter()
                .filter(|d| kernoid_credentials::trust::Anchors::new(std::slice::from_ref(d)).is_ok())
                .collect()
        };
        if !source.list_of_lists {
            return Ok(Read {
                anchors: usable(first.anchors(&source.service_types)),
                lists: 1,
                next_update,
                problems: Vec::new(),
            });
        }
        let (mut anchors, mut lists, mut problems) = (Vec::new(), 1, Vec::new());
        for pointer in first.xml_pointers(&source.territories) {
            let list = match self.fetch_list(&pointer.location).await {
                Ok(xml) => read(&xml, &pointer.certificates).map_err(|e| format!("{}: {e}", pointer.location)),
                Err(e) => Err(e),
            };
            match list {
                Ok(list) if list.current(now) => {
                    next_update = next_update.min(list.next_update.expect("current"));
                    for der in usable(list.anchors(&source.service_types)) {
                        if !anchors.contains(&der) {
                            anchors.push(der);
                        }
                    }
                    lists += 1;
                }
                Ok(_) => problems.push(format!("{}: the list is not current", pointer.location)),
                Err(e) => problems.push(e),
            }
        }
        if lists == 1 {
            return Err(format!("no list it points to could be read: {}", problems.join("; ")));
        }
        Ok(Read { anchors, lists, next_update, problems })
    }

    /// Reads the trusted lists of trust configurations that are due – never read, failed a while ago, read
    /// [`REFRESH`] ago, or past their `NextUpdate` (the worker's job). A failure keeps the anchors read before until
    /// their `NextUpdate`. Gives how many were read.
    pub async fn refresh_trusted_lists(&self) -> crate::Result<usize> {
        let refresh = i64::try_from(REFRESH.as_secs()).unwrap_or(i64::MAX);
        let retry = i64::try_from(RETRY.as_secs()).unwrap_or(i64::MAX);
        let due = sqlx::query!(
            r#"SELECT t.id AS "id!", t.trusted_list AS "trusted_list!" FROM credential_trust t
               LEFT JOIN credential_trusted_lists l ON l.trust_id = t.id
               WHERE t.trusted_list IS NOT NULL
                 AND (l.trust_id IS NULL
                      OR (l.error IS NOT NULL AND l.checked_at < now() - make_interval(secs => $2))
                      OR (l.error IS NULL AND (l.checked_at < now() - make_interval(secs => $1)
                                               OR l.next_update IS NULL OR l.next_update < now())))"#,
            refresh as f64,
            retry as f64,
        )
        .fetch_all(self.pool())
        .await
        .map_err(crate::internal)?;
        let mut read_count = 0;
        for row in due {
            let Ok(source) = serde_json::from_value::<super::config::TrustedListSource>(row.trusted_list) else {
                continue;
            };
            self.refresh_one(row.id, &source).await?;
            read_count += 1;
        }
        Ok(read_count)
    }

    /// Reads one trust configuration's trusted list now (also after its source changed).
    pub async fn refresh_trusted_list(&self, instance: uuid::Uuid, trust: uuid::Uuid) -> crate::Result<()> {
        let info = self.credential_trust(instance, trust).await?;
        let source =
            info.settings.trusted_list.ok_or_else(|| super::refused("the trust configuration has no trusted list"))?;
        self.refresh_one(trust, &source).await
    }

    async fn refresh_one(&self, trust: uuid::Uuid, source: &super::config::TrustedListSource) -> crate::Result<()> {
        use jiff_sqlx::ToSqlx as _;
        match self.read_source(source).await {
            Ok(read) => {
                let error = (!read.problems.is_empty()).then(|| read.problems.join("; "));
                sqlx::query!(
                    "INSERT INTO credential_trusted_lists (trust_id, anchors, lists, next_update, fetched_at, checked_at, error)
                     VALUES ($1, $2, $3, $4, now(), now(), $5)
                     ON CONFLICT (trust_id) DO UPDATE SET anchors = $2, lists = $3, next_update = $4, fetched_at = now(),
                         checked_at = now(), error = $5",
                    trust,
                    &read.anchors,
                    read.lists,
                    read.next_update.to_sqlx(),
                    error,
                )
                .execute(self.pool())
                .await
                .map_err(crate::internal)?;
            }
            Err(error) => {
                tracing::warn!(%trust, %error, "a trusted list could not be read");
                sqlx::query!(
                    "INSERT INTO credential_trusted_lists (trust_id, checked_at, error) VALUES ($1, now(), $2)
                     ON CONFLICT (trust_id) DO UPDATE SET checked_at = now(), error = $2",
                    trust,
                    error,
                )
                .execute(self.pool())
                .await
                .map_err(crate::internal)?;
            }
        }
        Ok(())
    }
}

/// Signs a list as a scheme operator does – for tests, here and in the server's.
#[doc(hidden)]
pub fn sign_for_tests(
    xml: &str,
    key: &crate::xml::keys::SigningKey,
    certificate: &[u8],
    named: &[u8],
) -> std::result::Result<String, XmlError> {
    let b64 = |b: &[u8]| STANDARD.encode(b);
    let doc = Document::parse_with(xml, Bounds::TRUSTED_LIST)?;
    let list_digest = digest::digest(&digest::SHA256, &canonicalize(&doc, doc.root(), None, &[]));
    let cert_digest = digest::digest(&digest::SHA256, named);
    let properties = format!(
        concat!(
            "<xades:QualifyingProperties xmlns:xades=\"{xades}\" Target=\"#sig\">",
            "<xades:SignedProperties Id=\"sp\"><xades:SignedSignatureProperties>",
            "<xades:SigningTime>2026-12-01T00:00:00Z</xades:SigningTime>",
            "<xades:SigningCertificateV2><xades:Cert><xades:CertDigest>",
            "<ds:DigestMethod Algorithm=\"{sha256}\"/><ds:DigestValue>{cert}</ds:DigestValue>",
            "</xades:CertDigest></xades:Cert></xades:SigningCertificateV2>",
            "</xades:SignedSignatureProperties></xades:SignedProperties></xades:QualifyingProperties>"
        ),
        xades = XADES,
        sha256 = SHA256,
        cert = b64(cert_digest.as_ref()),
    );
    let signed_info = |properties_digest: &str| {
        format!(
            concat!(
                "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{exc}\"/>",
                "<ds:SignatureMethod Algorithm=\"{alg}\"/>",
                "<ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"{env}\"/>",
                "<ds:Transform Algorithm=\"{exc}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{sha256}\"/>",
                "<ds:DigestValue>{list}</ds:DigestValue></ds:Reference>",
                "<ds:Reference Type=\"{sp}\" URI=\"#sp\"><ds:Transforms><ds:Transform Algorithm=\"{exc}\"/>",
                "</ds:Transforms><ds:DigestMethod Algorithm=\"{sha256}\"/>",
                "<ds:DigestValue>{props}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
            ),
            exc = EXC_C14N,
            env = ENVELOPED,
            alg = key.algorithm().uri(),
            sha256 = SHA256,
            sp = SIGNED_PROPERTIES,
            list = b64(list_digest.as_ref()),
            props = properties_digest,
        )
    };
    let assemble = |info: &str, value: &str| {
        let signature = format!(
            concat!(
                "<ds:Signature xmlns:ds=\"{dsig}\" Id=\"sig\">{info}<ds:SignatureValue>{value}</ds:SignatureValue>",
                "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
                "<ds:Object>{properties}</ds:Object></ds:Signature>"
            ),
            dsig = DSIG,
            info = info,
            value = value,
            cert = b64(certificate),
            properties = properties,
        );
        let end = xml.rfind("</").expect("a root element");
        format!("{}{signature}{}", &xml[..end], &xml[end..])
    };
    // The signed properties' digest, canonicalized in place.
    let draft = Document::parse_with(&assemble(&signed_info(""), ""), Bounds::TRUSTED_LIST)?;
    let sp = find(&draft, draft.root(), XADES, "SignedProperties").expect("written above");
    let properties_digest = b64(digest::digest(&digest::SHA256, &canonicalize(&draft, sp, None, &[])).as_ref());
    let info = signed_info(&properties_digest);
    let draft = Document::parse_with(&assemble(&info, ""), Bounds::TRUSTED_LIST)?;
    let info_node = find(&draft, draft.root(), DSIG, "SignedInfo").expect("written above");
    let value = key.sign(&canonicalize(&draft, info_node, None, &[]))?;
    Ok(assemble(&info, &b64(&value)))
}

fn find(doc: &Document, id: NodeId, namespace: &str, local: &str) -> Option<NodeId> {
    if doc.is(id, namespace, local) {
        return Some(id);
    }
    doc.child_elements(id).find_map(|c| find(doc, c, namespace, local))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::keys::SigningKey;
    use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};

    struct Operator {
        key: SigningKey,
        certificate: Vec<u8>,
    }

    fn operator(algorithm: Algorithm) -> Operator {
        let pair = KeyPair::generate(algorithm).unwrap();
        let certificate = Params::new(["tl.example"]).self_signed(&pair).unwrap().der().to_vec();
        Operator { key: SigningKey::from_pkcs8(pair.pkcs8_der()).unwrap(), certificate }
    }

    const PID: &str = "http://uri.etsi.org/Svc/Svctype/Provider/PID";

    fn list(service_cert: &[u8], next_update: &str, pointer_cert: &[u8]) -> String {
        format!(
            concat!(
                "<tsl:TrustServiceStatusList xmlns:tsl=\"{tsl}\" xmlns:tslx=\"{add}\" Id=\"tsl\" TSLTag=\"http://uri.etsi.org/19612/TSLTag\">",
                "<tsl:SchemeInformation><tsl:TSLVersionIdentifier>6</tsl:TSLVersionIdentifier>",
                "<tsl:TSLSequenceNumber>7</tsl:TSLSequenceNumber><tsl:SchemeTerritory>DE</tsl:SchemeTerritory>",
                "<tsl:ListIssueDateTime>2026-12-01T00:00:00Z</tsl:ListIssueDateTime>",
                "<tsl:NextUpdate><tsl:dateTime>{next}</tsl:dateTime></tsl:NextUpdate>",
                "<tsl:PointersToOtherTSL><tsl:OtherTSLPointer><tsl:ServiceDigitalIdentities><tsl:ServiceDigitalIdentity>",
                "<tsl:DigitalId><tsl:X509Certificate>{pointer}</tsl:X509Certificate></tsl:DigitalId>",
                "</tsl:ServiceDigitalIdentity></tsl:ServiceDigitalIdentities>",
                "<tsl:TSLLocation>https://tl.example/at.xml</tsl:TSLLocation><tsl:AdditionalInformation>",
                "<tsl:OtherInformation><tsl:SchemeTerritory>AT</tsl:SchemeTerritory></tsl:OtherInformation>",
                "<tsl:OtherInformation><tslx:MimeType>application/vnd.etsi.tsl+xml</tslx:MimeType></tsl:OtherInformation>",
                "</tsl:AdditionalInformation></tsl:OtherTSLPointer></tsl:PointersToOtherTSL></tsl:SchemeInformation>",
                "<tsl:TrustServiceProviderList><tsl:TrustServiceProvider><tsl:TSPServices>",
                "<tsl:TSPService><tsl:ServiceInformation><tsl:ServiceTypeIdentifier>{pid}</tsl:ServiceTypeIdentifier>",
                "<tsl:ServiceName><tsl:Name xml:lang=\"en\">PID provider</tsl:Name></tsl:ServiceName>",
                "<tsl:ServiceDigitalIdentity><tsl:DigitalId><tsl:X509Certificate>{cert}</tsl:X509Certificate>",
                "</tsl:DigitalId></tsl:ServiceDigitalIdentity><tsl:ServiceStatus>{granted}</tsl:ServiceStatus>",
                "</tsl:ServiceInformation></tsl:TSPService>",
                "<tsl:TSPService><tsl:ServiceInformation><tsl:ServiceTypeIdentifier>{pid}</tsl:ServiceTypeIdentifier>",
                "<tsl:ServiceDigitalIdentity><tsl:DigitalId><tsl:X509Certificate>{cert2}</tsl:X509Certificate>",
                "</tsl:DigitalId></tsl:ServiceDigitalIdentity>",
                "<tsl:ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn</tsl:ServiceStatus>",
                "</tsl:ServiceInformation></tsl:TSPService>",
                "</tsl:TSPServices></tsl:TrustServiceProvider></tsl:TrustServiceProviderList>",
                "</tsl:TrustServiceStatusList>"
            ),
            tsl = TSL,
            add = TSL_ADDITIONAL,
            next = next_update,
            pointer = STANDARD.encode(pointer_cert),
            pid = PID,
            cert = STANDARD.encode(service_cert),
            cert2 = STANDARD.encode(b"withdrawn"),
            granted = GRANTED,
        )
    }

    #[test]
    fn a_signed_list_gives_its_granted_services() {
        for algorithm in [Algorithm::EcdsaP256, Algorithm::Rsa2048] {
            let op = operator(algorithm);
            let service = operator(Algorithm::EcdsaP256).certificate;
            let xml = list(&service, "2027-06-01T00:00:00Z", &op.certificate);
            let signed = sign_for_tests(&xml, &op.key, &op.certificate, &op.certificate).unwrap();
            let read = read(&signed, std::slice::from_ref(&op.certificate)).unwrap();
            assert_eq!(read.territory.as_deref(), Some("DE"));
            assert_eq!(read.sequence, Some(7));
            assert!(read.current("2026-12-20T00:00:00Z".parse().unwrap()));
            assert!(!read.current("2027-07-01T00:00:00Z".parse().unwrap()));
            assert_eq!(read.anchors(&[PID.to_owned()]), vec![service.clone()]);
            assert_eq!(read.anchors(&[]), vec![service.clone()]);
            assert!(read.anchors(&["other".to_owned()]).is_empty());
            let pointers: Vec<_> = read.xml_pointers(&["AT".to_owned()]).collect();
            assert_eq!(pointers.len(), 1);
            assert_eq!(pointers[0].location, "https://tl.example/at.xml");
            assert_eq!(pointers[0].certificates, vec![op.certificate.clone()]);
            assert_eq!(read.xml_pointers(&["FR".to_owned()]).count(), 0);
        }
    }

    #[test]
    fn what_is_refused() {
        let op = operator(Algorithm::EcdsaP256);
        let service = operator(Algorithm::EcdsaP256).certificate;
        let xml = list(&service, "2027-06-01T00:00:00Z", &op.certificate);
        let signed = sign_for_tests(&xml, &op.key, &op.certificate, &op.certificate).unwrap();
        let signers = std::slice::from_ref(&op.certificate);
        read(&signed, signers).unwrap();

        // Another key, no key, a certificate from the list's own KeyInfo.
        let stranger = operator(Algorithm::EcdsaP256);
        assert!(read(&signed, std::slice::from_ref(&stranger.certificate)).is_err());
        assert!(read(&signed, &[]).is_err());
        // Signed by the stranger with its certificate in KeyInfo: still refused.
        let forged = sign_for_tests(&xml, &stranger.key, &stranger.certificate, &stranger.certificate).unwrap();
        assert!(read(&forged, signers).is_err());
        // The right key, but the signed properties name another certificate.
        let misnamed = sign_for_tests(&xml, &op.key, &op.certificate, &stranger.certificate).unwrap();
        assert!(read(&misnamed, signers).unwrap_err().0.contains("do not name"));
        // A changed list: another anchor, a later NextUpdate, a status changed.
        for (from, to) in [
            (STANDARD.encode(&service), STANDARD.encode(&stranger.certificate)),
            ("2027-06-01".to_owned(), "2037-06-01".to_owned()),
            ("withdrawn".to_owned(), "granted".to_owned()),
        ] {
            let changed = signed.replacen(&from, &to, 1);
            assert_ne!(changed, signed);
            assert!(read(&changed, signers).unwrap_err().0.contains("changed"), "{from}");
        }
        // Changed signed properties.
        let changed =
            signed.replace("2026-12-01T00:00:00Z</xades:SigningTime>", "2026-12-02T00:00:00Z</xades:SigningTime>");
        assert!(read(&changed, signers).is_err());
        // Unsigned, two signatures, a DTD, inclusive canonicalization, SHA-1, another root.
        assert!(read(&xml, signers).is_err());
        let start = signed.find("<ds:Signature").unwrap();
        let end = signed.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        let twice = format!("{}{}{}", &signed[..end], &signed[start..end], &signed[end..]);
        assert!(read(&twice, signers).is_err());
        assert!(read(&format!("<!DOCTYPE x>{signed}"), signers).is_err());
        let inclusive = signed.replace(
            &format!("<ds:CanonicalizationMethod Algorithm=\"{EXC_C14N}\"/>"),
            "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>",
        );
        assert!(read(&inclusive, signers).is_err());
        let sha1 = signed.replacen(SHA256, "http://www.w3.org/2000/09/xmldsig#sha1", 1);
        assert!(read(&sha1, signers).is_err());
        // The reference to the signed properties redirected to an element outside the signature.
        let redirected = signed.replace("URI=\"#sp\"", "URI=\"#tsl\"");
        assert!(read(&redirected, signers).is_err());
        // The list reference naming an element instead of the whole list.
        let partial = signed.replace("<ds:Reference URI=\"\">", "<ds:Reference URI=\"#tsl\">");
        assert!(read(&partial, signers).is_err());
        assert!(read(&signed.replace("TrustServiceStatusList", "Other"), signers).is_err());
    }
}
