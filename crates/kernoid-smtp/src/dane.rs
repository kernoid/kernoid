// SPDX-License-Identifier: AGPL-3.0-or-later
//! DANE for SMTP (RFC 7672, KPR 0002, 10.4). A receiving domain whose MX records are signed with DNSSEC may publish
//! TLSA records (RFC 6698) at `_25._tcp.<host>` for each of its hosts; when they are signed too, kernoid must use TLS
//! with that host and accept only a certificate the records describe.
//!
//! Only the two usages RFC 7672 allows for SMTP count (3.1): DANE-EE (3) names the server's own certificate or key –
//! its names and dates do not matter then (RFC 7671, 5.1) – and DANE-TA (2) names a certificate authority in the chain
//! the server sends, from which the chain must hold and name the host (RFC 7671, 5.2). PKIX-TA and PKIX-EE (0, 1) and
//! unknown selectors or matching types make a record unusable and are left out; of the digests of one usage and
//! selector, only the strongest counts (RFC 7671, 9). The resolver that validates DNSSEC is hickory's; the
//! certificates are checked by kernoid's own profile of TLS servers, `kernoid_crypt::pki::tls` – the anchor is what
//! the record vouches for, its name and key (with the constraints of its certificate), not a CA by its own
//! extensions. [`Verifier`] is the check as rustls asks it during the handshake.

use hickory_resolver::{
    TokioResolver,
    proto::{
        dnssec::Proof,
        rr::{
            RData, Record, RecordType,
            rdata::tlsa::{CertUsage, Matching, Selector},
        },
    },
};
use std::sync::Arc;

use kernoid_crypt::pki::{time::Time, tls};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, OtherError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256, Sha512};

/// How the data of a TLSA record is compared (RFC 6698, 2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsaMatching {
    /// The data is the certificate or key itself.
    Full,
    Sha256,
    Sha512,
}

/// One usable TLSA record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsaEntry {
    /// DANE-EE (3); otherwise DANE-TA (2).
    pub end_entity: bool,
    /// The public key (SubjectPublicKeyInfo) instead of the whole certificate.
    pub spki: bool,
    pub matching: TlsaMatching,
    pub data: Vec<u8>,
}

/// The usable TLSA records of a host; none usable still means TLS is required (RFC 7672, 2.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tlsa {
    pub entries: Vec<TlsaEntry>,
}

/// What the lookup of a host's TLSA records found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsaLookup {
    /// Signed records: TLS required, the certificate checked against them.
    Secure(Tlsa),
    /// No records, or not signed: DANE does not apply.
    None,
    /// The lookup failed or the signatures do not hold: the host must not be used now (RFC 7672, 2.2).
    Unusable(String),
}

/// The proof DNSSEC gives for a whole answer: the weakest of its records.
fn proof_of(records: &[Record]) -> Proof {
    if records.iter().any(|record| record.proof == Proof::Bogus) {
        Proof::Bogus
    } else if !records.is_empty() && records.iter().all(|record| record.proof == Proof::Secure) {
        Proof::Secure
    } else {
        Proof::Insecure
    }
}

/// `name` as an absolute DNS name.
fn absolute(name: &str) -> String {
    let name = name.trim_end_matches('.');
    format!("{name}.")
}

/// Whether the domain's MX records are signed: only then does DANE apply to its hosts (RFC 7672, 2.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MxSecurity {
    Signed,
    /// Not signed, or there are none: DANE does not apply.
    Unsigned,
    /// Nobody knows: the lookup failed, or the signatures do not hold. Delivering as if there was no DANE would let
    /// whoever disturbs DNS switch it off; the mail waits (RFC 7672, 2.1.1 and 2.2.1).
    Unknown(String),
}

/// Whether the resolver can validate at all: the root is signed, always.
pub async fn validates(resolver: &TokioResolver) -> bool {
    match resolver.lookup(".", RecordType::SOA).await {
        Ok(lookup) => proof_of(lookup.answers()) == Proof::Secure,
        Err(_) => false,
    }
}

pub async fn mx_security(resolver: &TokioResolver, domain: &str) -> MxSecurity {
    match resolver.lookup(absolute(domain), RecordType::MX).await {
        Ok(lookup) => {
            let answers: Vec<Record> =
                lookup.answers().iter().filter(|record| record.record_type() == RecordType::MX).cloned().collect();
            match proof_of(&answers) {
                Proof::Secure => MxSecurity::Signed,
                Proof::Bogus => MxSecurity::Unknown(format!("the signatures of the MX of {domain} do not hold")),
                _ => MxSecurity::Unsigned,
            }
        }
        Err(error) if error.is_no_records_found() || error.is_nx_domain() => MxSecurity::Unsigned,
        Err(error) => MxSecurity::Unknown(format!("whether the MX of {domain} is signed: {error}")),
    }
}

/// A TLSA record as kernoid uses it, or `None` if RFC 7672 makes it unusable for SMTP.
fn entry(usage: CertUsage, selector: Selector, matching: Matching, data: &[u8]) -> Option<TlsaEntry> {
    let end_entity = match usage {
        CertUsage::DaneEe => true,
        CertUsage::DaneTa => false,
        _ => return None,
    };
    let spki = match selector {
        Selector::Full => false,
        Selector::Spki => true,
        _ => return None,
    };
    let matching = match matching {
        Matching::Raw => TlsaMatching::Full,
        Matching::Sha256 => TlsaMatching::Sha256,
        Matching::Sha512 => TlsaMatching::Sha512,
        _ => return None,
    };
    let expected_length = match matching {
        TlsaMatching::Full => None,
        TlsaMatching::Sha256 => Some(32),
        TlsaMatching::Sha512 => Some(64),
    };
    if data.is_empty() || expected_length.is_some_and(|length| data.len() != length) {
        return None;
    }
    Some(TlsaEntry { end_entity, spki, matching, data: data.to_vec() })
}

/// The TLSA records of `host` on `port`, as far as DNSSEC vouches for them.
pub async fn lookup(resolver: &TokioResolver, host: &str, port: u16) -> TlsaLookup {
    let name = format!("_{port}._tcp.{}", absolute(host));
    let lookup = match resolver.lookup(name.as_str(), RecordType::TLSA).await {
        Ok(lookup) => lookup,
        // Denied – and with a validating resolver, a denial that does not hold is an error, not this.
        Err(error) if error.is_no_records_found() || error.is_nx_domain() => return TlsaLookup::None,
        Err(error) => return TlsaLookup::Unusable(format!("looking up {name}: {error}")),
    };
    let records: Vec<Record> =
        lookup.answers().iter().filter(|record| record.record_type() == RecordType::TLSA).cloned().collect();
    if records.is_empty() {
        return TlsaLookup::None;
    }
    match proof_of(&records) {
        Proof::Secure => {}
        Proof::Bogus => return TlsaLookup::Unusable(format!("the signatures of {name} do not hold")),
        _ => return TlsaLookup::None,
    }
    let entries = records
        .iter()
        .filter_map(|record| match &record.data {
            RData::TLSA(tlsa) => entry(tlsa.cert_usage, tlsa.selector, tlsa.matching, &tlsa.cert_data),
            _ => None,
        })
        .collect();
    TlsaLookup::Secure(Tlsa { entries })
}

/// The SubjectPublicKeyInfo of a certificate, DER-encoded.
fn public_key_info(certificate: &[u8]) -> Option<Vec<u8>> {
    let parsed = kernoid_codec::x509::Certificate::read(certificate).ok()?;
    Some(parsed.public_key().as_der().to_vec())
}

/// Whether `entry` describes `certificate` (DER).
fn describes(entry: &TlsaEntry, certificate: &[u8]) -> bool {
    if !entry.spki {
        return holds(entry, certificate);
    }
    public_key_info(certificate).is_some_and(|info| holds(entry, &info))
}

/// Whether `entry`'s data is `selected`, or its digest.
fn holds(entry: &TlsaEntry, selected: &[u8]) -> bool {
    match entry.matching {
        TlsaMatching::Full => selected == entry.data,
        TlsaMatching::Sha256 => Sha256::digest(selected).as_slice() == entry.data.as_slice(),
        TlsaMatching::Sha512 => Sha512::digest(selected).as_slice() == entry.data.as_slice(),
    }
}

/// The TLSA record for a server's own key (SubjectPublicKeyInfo, DER) as it is published: DANE-EE, the key, SHA-256 –
/// `3 1 1`, what RFC 7672, 3.1 recommends. It holds for as long as the server keeps the key.
pub fn record_of_key(public_key: &[u8]) -> String {
    format!("3 1 1 {}", kernoid_codec::base64::hex::encode(Sha256::digest(public_key)))
}

impl Tlsa {
    /// Whether a server with this key (SubjectPublicKeyInfo, DER) is accepted for the key alone, whatever certificate
    /// it has: one of the records that count names it (DANE-EE).
    pub fn accepts_key(&self, public_key: &[u8]) -> bool {
        strongest(&self.entries).iter().any(|entry| entry.end_entity && entry.spki && holds(entry, public_key))
    }
}

/// The TLSA records DNS shows for a host's port 25, whether or not DNSSEC vouches for them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Published {
    /// As they are written in a zone, all of them.
    pub records: Vec<String>,
    /// Those SMTP can use.
    pub usable: Tlsa,
}

/// Looks up the TLSA records of `host`'s port 25, for whoever publishes them; none is no error.
pub async fn published(dns: &crate::Dns, host: &str) -> Result<Published, crate::dns::DnsError> {
    let Some(resolver) = dns.resolver() else {
        return Err(crate::dns::DnsError::Temporary("no name servers".into()));
    };
    let lookup = match resolver.lookup(format!("_25._tcp.{}", absolute(host)), RecordType::TLSA).await {
        Ok(lookup) => lookup,
        Err(error) if error.is_no_records_found() || error.is_nx_domain() => return Ok(Published::default()),
        Err(error) => return Err(crate::dns::DnsError::Temporary(error.to_string())),
    };
    let mut published = Published::default();
    for record in lookup.answers() {
        if let RData::TLSA(tlsa) = &record.data {
            published.add(tlsa.cert_usage, tlsa.selector, tlsa.matching, &tlsa.cert_data);
        }
    }
    Ok(published)
}

impl Published {
    pub(crate) fn add(&mut self, usage: CertUsage, selector: Selector, matching: Matching, data: &[u8]) {
        let hex = kernoid_codec::base64::hex::encode(data);
        self.records.push(format!("{} {} {} {hex}", u8::from(usage), u8::from(selector), u8::from(matching)));
        self.usable.entries.extend(entry(usage, selector, matching, data));
    }
}

/// The records that count (RFC 7671, 9): of each usage and selector, those of matching type Full and those of the
/// strongest digest there is.
fn strongest(entries: &[TlsaEntry]) -> Vec<&TlsaEntry> {
    let rank = |matching: TlsaMatching| match matching {
        TlsaMatching::Full => 0,
        TlsaMatching::Sha256 => 1,
        TlsaMatching::Sha512 => 2,
    };
    entries
        .iter()
        .filter(|entry| {
            entry.matching == TlsaMatching::Full
                || entries
                    .iter()
                    .filter(|other| other.end_entity == entry.end_entity && other.spki == entry.spki)
                    .all(|other| rank(other.matching) <= rank(entry.matching))
        })
        .collect()
}

/// Checks the server's certificates against `tlsa` now. See [`verify_at`].
pub fn verify(tlsa: &Tlsa, names: &[&str], certificates: &[CertificateDer<'_>]) -> Result<(), String> {
    verify_at(tlsa, names, certificates, Time::now())
}

/// Checks the server's certificates (its own first) against `tlsa` at `at`. DANE-EE: the server's own certificate
/// matches, whatever its name and dates (RFC 7672, 3.1.1). DANE-TA: a certificate the server sent matches – or, for a
/// record of the full key (2 1 0), its key signed the topmost certificate (RFC 7671, 5.2.3) – and the chain up to it
/// holds, for one of `names` (RFC 7672, 3.1.2).
pub fn verify_at(tlsa: &Tlsa, names: &[&str], certificates: &[CertificateDer<'_>], at: Time) -> Result<(), String> {
    // Usable records, none of them: TLS is all they ask for.
    if tlsa.entries.is_empty() {
        return Ok(());
    }
    let entries = strongest(&tlsa.entries);
    let Some((leaf, chain)) = certificates.split_first() else {
        return Err("the server sent no certificate".into());
    };
    if entries.iter().any(|entry| entry.end_entity && describes(entry, leaf)) {
        return Ok(());
    }
    let authorities: Vec<&&TlsaEntry> = entries.iter().filter(|entry| !entry.end_entity).collect();
    if authorities.is_empty() {
        return Err("no TLSA record matches the server's certificate".into());
    }
    let leaf = tls::Certificate::read(leaf).map_err(|error| format!("the server's certificate: {error}"))?;
    // What else the server sent; what is not of the profile cannot be on the way.
    let pool: Vec<tls::Certificate> = chain.iter().filter_map(|certificate| tls::Certificate::read(certificate).ok()).collect();
    let mut anchors = Vec::new();
    for candidate in chain {
        for entry in authorities.iter().filter(|entry| describes(entry, candidate)) {
            anchors.push(tls::Anchor::certificate(candidate, !entry.spki));
        }
    }
    for entry in &authorities {
        if entry.spki && entry.matching == TlsaMatching::Full {
            anchors.push(tls::Anchor::key(&entry.data));
        }
    }
    let mut last = None;
    for anchor in anchors {
        let outcome = anchor
            .map_err(|error| format!("the anchor: {error}"))
            .and_then(|anchor| tls::verify_server(&leaf, &pool, &anchor, names, at).map_err(|error| error.to_string()));
        match outcome {
            Ok(_) => return Ok(()),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| "no TLSA record matches the server's certificate".into()))
}

/// Why DANE refused a server's certificate – as rustls carries it (and shows it by `Debug`).
#[derive(thiserror::Error)]
#[error("DANE: {0}")]
struct Refused(String);

impl std::fmt::Debug for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DANE: {}", self.0)
    }
}

/// The check of DANE as rustls asks it during the handshake: the certificates against the TLSA records
/// ([`verify_at`]), the handshake's signatures as rustls checks them – the server holds the key.
#[derive(Debug)]
pub struct Verifier {
    tlsa: Tlsa,
    names: Vec<String>,
    provider: Arc<CryptoProvider>,
}

impl Verifier {
    /// The check of `tlsa` for `names`.
    pub fn new(tlsa: Tlsa, names: Vec<String>) -> Self {
        Verifier { tlsa, names, provider: crate::client::provider() }
    }

    /// TLS with this check.
    pub fn config(self) -> Arc<ClientConfig> {
        let provider = self.provider.clone();
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("AWS-LC supports the default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(self))
            .with_no_client_auth();
        Arc::new(config)
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut certificates = Vec::with_capacity(intermediates.len() + 1);
        certificates.push(end_entity.clone());
        certificates.extend(intermediates.iter().cloned());
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        let at = Time::from_unix(i64::try_from(now.as_secs()).unwrap_or(i64::MAX));
        verify_at(&self.tlsa, &names, &certificates, at).map(|()| ServerCertVerified::assertion()).map_err(|error| {
            rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(Refused(error)))))
        })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests;
