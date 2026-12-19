// SPDX-License-Identifier: MIT
//! OCSP (RFC 6960) as revocation data of a time stamp's chain, beside CRLs: a request for one certificate, the
//! response read strictly – a `BasicOCSPResponse`, DER only, no unknown critical extension – and its status of a
//! certificate once the signature verified: by the certificate's issuer itself, or by a responder the issuer
//! delegated to with `id-kp-OCSPSigning` (4.2.2.2). [`fetch`] asks the responder a certificate names
//! (authorityInfoAccess) through the caller's [`Transport`] and keeps the response's DER for a package.
//!
//! A `CertID` identifies a certificate by hashes of its issuer's name and key and its serial number. Requests use
//! SHA-1 there, which RFC 5019 has every responder take; responses may use SHA-1 or SHA-2. These hashes only identify
//! – what makes a response true is its signature, and that is SHA-2 only, as everywhere in kernoid-proof.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::{
    der::{self, DerError, Oid, Tlv, tag, write},
    time::Time,
    tsp::{Transport, TransportError},
    x509::{self, CertError, Certificate, Hash, Name, Revoked, SignatureAlgorithm},
};

/// The media type of a request.
pub const REQUEST_MEDIA_TYPE: &str = "application/ocsp-request";

/// id-pkix-ocsp-basic.
const BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
/// id-pkix-ocsp-nonce (RFC 8954).
const NONCE: &str = "1.3.6.1.5.5.7.48.1.2";
/// SHA-1.
const SHA1: &str = "1.3.14.3.2.26";

/// Why bytes are not an OCSP response kernoid-proof takes, or why a fetch failed.
#[derive(Debug, thiserror::Error)]
pub enum OcspError {
    /// Not DER of a response.
    #[error("not DER: {0}")]
    Der(#[from] DerError),
    /// A certificate or algorithm in it that is not taken.
    #[error(transparent)]
    Cert(#[from] CertError),
    /// The responder answered, but not with a response (`responseStatus` other than successful).
    #[error("the responder refused: status {0}")]
    Status(u64),
    /// A response of another type than `id-pkix-ocsp-basic`.
    #[error("a response of type {0}")]
    Type(String),
    /// An extension marked critical that is not understood.
    #[error("an unknown critical extension {0}")]
    Critical(String),
    /// The certificate names no OCSP responder.
    #[error("the certificate names no OCSP responder")]
    NoResponder,
    /// The response is not signed by the issuer or a responder it delegated to.
    #[error("the response is not signed by the issuer or its responder")]
    Signature,
    /// The response says nothing of the certificate asked about.
    #[error("the response is not about the certificate")]
    NotAbout,
    /// The response echoes another nonce.
    #[error("the response's nonce is not the request's")]
    Nonce,
    /// The request could not be sent or answered.
    #[error(transparent)]
    Transport(#[from] TransportError),
}

/// The hash of a `CertID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdHash {
    Sha1,
    Sha2(Hash),
}

impl IdHash {
    fn read(algorithm: &Tlv<'_>) -> Result<Self, OcspError> {
        let (oid, params) = x509::algorithm_identifier(algorithm)?;
        if let Some(params) = params {
            params.null()?;
        }
        if oid.is(SHA1) {
            return Ok(IdHash::Sha1);
        }
        Ok(IdHash::Sha2(Hash::from_algorithm(algorithm)?))
    }

    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            IdHash::Sha1 => x509::sha1(bytes),
            IdHash::Sha2(hash) => hash.digest(bytes),
        }
    }
}

/// A `CertID` as a response carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CertId {
    hash: IdHash,
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
}

impl CertId {
    fn read(value: &Tlv<'_>) -> Result<Self, OcspError> {
        let mut fields = value.sequence()?;
        let hash = IdHash::read(&fields.read()?)?;
        let name_hash = fields.expect(tag::OCTET_STRING)?.octets()?.to_vec();
        let key_hash = fields.expect(tag::OCTET_STRING)?.octets()?.to_vec();
        let serial = fields.expect(tag::INTEGER)?.integer_bytes()?.to_vec();
        fields.finish()?;
        Ok(CertId { hash, name_hash, key_hash, serial })
    }

    /// Whether it names `certificate`, issued by `issuer`.
    fn names(&self, certificate: &Certificate, issuer: &Certificate) -> bool {
        self.serial == certificate.serial()
            && certificate.issuer() == issuer.subject()
            && self.name_hash == self.hash.digest(issuer.subject().as_der())
            && self.key_hash == self.hash.digest(issuer.key().bits())
    }
}

/// What a response says of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Not revoked when the response was made.
    Good,
    /// Revoked.
    Revoked(Revoked),
    /// The responder does not know it.
    Unknown,
}

/// One `SingleResponse`.
#[derive(Debug, Clone)]
struct Single {
    id: CertId,
    status: Status,
    this_update: Time,
}

/// Who signed, as the response names it.
#[derive(Debug, Clone)]
enum ResponderId {
    Name(Name),
    Key(Vec<u8>),
}

impl ResponderId {
    fn is(&self, certificate: &Certificate) -> bool {
        match self {
            ResponderId::Name(name) => name == certificate.subject(),
            ResponderId::Key(hash) => *hash == x509::sha1(certificate.key().bits()),
        }
    }
}

/// A request for the status of one certificate (RFC 6960, 4.1), with a nonce (RFC 8954).
#[derive(Debug, Clone)]
pub struct Request {
    der: Vec<u8>,
    nonce: Vec<u8>,
}

impl Request {
    /// A request for `certificate`, issued by `issuer`.
    pub fn new(certificate: &Certificate, issuer: &Certificate) -> Self {
        let mut nonce = vec![0u8; 16];
        SystemRandom::new().fill(&mut nonce).expect("the system's random numbers");
        let id = write::sequence(&[
            &write::sequence(&[&write::oid(&Oid::new(SHA1)), &write::null()]),
            &write::octets(&x509::sha1(issuer.subject().as_der())),
            &write::octets(&x509::sha1(issuer.key().bits())),
            &write::tlv(tag::INTEGER, certificate.serial()),
        ]);
        let single = write::sequence(&[&id]);
        let nonce_extension = write::sequence(&[&write::oid(&Oid::new(NONCE)), &write::octets(&write::octets(&nonce))]);
        let tbs = write::sequence(&[
            &write::sequence(&[&single]),
            &write::explicit(2, &write::sequence(&[&nonce_extension])),
        ]);
        Request { der: write::sequence(&[&tbs]), nonce }
    }

    /// The request's DER, to post as [`REQUEST_MEDIA_TYPE`].
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }
}

/// A `BasicOCSPResponse`, read but not yet believed.
#[derive(Debug, Clone)]
pub struct Response {
    tbs: Vec<u8>,
    algorithm: SignatureAlgorithm,
    signature: Vec<u8>,
    responder: ResponderId,
    produced_at: Time,
    responses: Vec<Single>,
    nonce: Option<Vec<u8>>,
    certificates: Vec<Certificate>,
}

/// Reads extensions, refusing unknown critical ones; returns the value of the one with `wanted`, if there.
fn read_extensions(list: Tlv<'_>, wanted: Option<&str>) -> Result<Option<Vec<u8>>, OcspError> {
    let mut found = None;
    let mut seen: Vec<Oid> = Vec::new();
    let mut extensions = list.sequence()?;
    while !extensions.is_empty() {
        let mut extension = extensions.read()?.sequence()?;
        let oid = extension.read()?.oid()?;
        let critical = match extension.optional(tag::BOOLEAN)? {
            Some(value) if !value.boolean()? => return Err(DerError::Invalid("critical FALSE written").into()),
            Some(_) => true,
            None => false,
        };
        let value = extension.read()?.octets()?;
        extension.finish()?;
        if seen.contains(&oid) {
            return Err(CertError::Duplicate(oid.to_string()).into());
        }
        seen.push(oid.clone());
        if wanted.is_some_and(|w| oid.is(w)) {
            found = Some(value.to_vec());
        } else if critical {
            return Err(OcspError::Critical(oid.to_string()));
        }
    }
    Ok(found)
}

/// One element of a constructed `[n] EXPLICIT`.
fn explicit_inner<'a>(explicit: &Tlv<'a>) -> Result<Tlv<'a>, DerError> {
    let mut inner = explicit.contents()?;
    let value = inner.read()?;
    inner.finish()?;
    Ok(value)
}

impl Response {
    /// Reads an `OCSPResponse` (RFC 6960, 4.2.1): successful, of type `id-pkix-ocsp-basic`.
    pub fn read(bytes: &[u8]) -> Result<Self, OcspError> {
        let response = der::parse(bytes)?;
        let mut outer = response.sequence()?;
        let status = outer.expect(tag::ENUMERATED)?.integer_bytes()?;
        let status = Tlv::unsigned(status)?;
        if status != 0 {
            return Err(OcspError::Status(status));
        }
        let response_bytes = outer.expect(tag::context_constructed(0))?;
        outer.finish()?;
        let mut response_bytes = explicit_inner(&response_bytes)?.sequence()?;
        let kind = response_bytes.read()?.oid()?;
        if !kind.is(BASIC) {
            return Err(OcspError::Type(kind.to_string()));
        }
        let basic = der::parse(response_bytes.expect(tag::OCTET_STRING)?.octets()?)?;
        response_bytes.finish()?;

        let mut basic = basic.sequence()?;
        let tbs = basic.read()?;
        let algorithm = SignatureAlgorithm::read(&basic.read()?)?;
        let signature = basic.read()?.bit_octets()?.to_vec();
        let certificates = match basic.optional(tag::context_constructed(0))? {
            Some(explicit) => explicit_inner(&explicit)?
                .sequence()?
                .all()?
                .iter()
                .map(|c| Certificate::read(c.raw))
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        basic.finish()?;

        let mut data = tbs.sequence()?;
        // version [0] EXPLICIT DEFAULT v1: DER leaves v1 out, and there is no other.
        if data.peek() == Some(tag::context_constructed(0)) {
            return Err(DerError::Invalid("a version written").into());
        }
        let responder = match data.read()? {
            id if id.tag == tag::context_constructed(1) => ResponderId::Name(Name::read(&explicit_inner(&id)?)?),
            id if id.tag == tag::context_constructed(2) => {
                ResponderId::Key(explicit_inner(&id)?.expect(tag::OCTET_STRING)?.octets()?.to_vec())
            }
            other => return Err(DerError::Tag { expected: tag::context_constructed(1), found: other.tag }.into()),
        };
        let produced_at = data.expect(tag::GENERALIZED_TIME)?.time()?;
        let mut responses = Vec::new();
        let mut list = data.read()?.sequence()?;
        while !list.is_empty() {
            responses.push(read_single(&list.read()?)?);
        }
        let nonce = match data.optional(tag::context_constructed(1))? {
            Some(explicit) => read_extensions(explicit_inner(&explicit)?, Some(NONCE))?
                .map(|value| der::parse(&value)?.expect(tag::OCTET_STRING)?.octets().map(<[u8]>::to_vec))
                .transpose()?,
            None => None,
        };
        data.finish()?;
        Ok(Response {
            tbs: tbs.raw.to_vec(),
            algorithm,
            signature,
            responder,
            produced_at,
            responses,
            nonce,
            certificates,
        })
    }

    /// When the responder made it.
    pub fn produced_at(&self) -> Time {
        self.produced_at
    }

    /// The certificates it carries.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Who signed it, if `issuer` did or a responder it delegated to – one of the response's certificates or
    /// `more`, issued by `issuer` directly, for OCSP signing, valid when the response was made, named by the
    /// response – and the signature verifies.
    fn signer<'a>(&'a self, issuer: &'a Certificate, more: &'a [Certificate]) -> Option<&'a Certificate> {
        let verifies = |c: &Certificate| c.key().verify(self.algorithm, &self.tbs, &self.signature);
        if self.responder.is(issuer) && verifies(issuer) {
            return Some(issuer);
        }
        self.certificates.iter().chain(more).find(|c| {
            self.responder.is(c)
                && c.is_ocsp_signing()
                && c.valid_at(self.produced_at)
                && c.issued_by(issuer)
                && verifies(c)
        })
    }

    /// What it says of `certificate`, issued by `issuer`, with the time its information is from (`thisUpdate`) –
    /// `None` when it is not signed by the issuer or its responder or says nothing of the certificate.
    pub fn status_of(
        &self,
        certificate: &Certificate,
        issuer: &Certificate,
        more: &[Certificate],
    ) -> Option<(Status, Time)> {
        self.signer(issuer, more)?;
        self.responses
            .iter()
            .find(|single| single.id.names(certificate, issuer))
            .map(|single| (single.status, single.this_update))
    }
}

fn read_single(value: &Tlv<'_>) -> Result<Single, OcspError> {
    let mut fields = value.sequence()?;
    let id = CertId::read(&fields.read()?)?;
    let status = fields.read()?;
    let status = match status.tag {
        t if t == tag::context(0) && status.value.is_empty() => Status::Good,
        t if t == tag::context(2) && status.value.is_empty() => Status::Unknown,
        t if t == tag::context_constructed(1) => {
            let mut info = status.contents()?;
            let date = info.expect(tag::GENERALIZED_TIME)?.time()?;
            let reason = match info.optional(tag::context_constructed(0))? {
                Some(explicit) => {
                    Some(Tlv::unsigned(explicit_inner(&explicit)?.expect(tag::ENUMERATED)?.integer_bytes()?)?)
                }
                None => None,
            };
            info.finish()?;
            Status::Revoked(Revoked { date, reason })
        }
        _ => return Err(DerError::Invalid("certStatus").into()),
    };
    let this_update = fields.expect(tag::GENERALIZED_TIME)?.time()?;
    if let Some(next) = fields.optional(tag::context_constructed(0))? {
        explicit_inner(&next)?.expect(tag::GENERALIZED_TIME)?.time()?;
    }
    if let Some(explicit) = fields.optional(tag::context_constructed(1))? {
        read_extensions(explicit_inner(&explicit)?, None)?;
    }
    fields.finish()?;
    Ok(Single { id, status, this_update })
}

/// Asks the OCSP responder `certificate` names for its status and returns the response's DER – to keep with a time
/// stamp. The response must be signed by `issuer` or its responder, be about the certificate and, if it echoes a
/// nonce, echo the request's; a responder that answers with a response made before (RFC 5019) echoes none.
pub fn fetch(certificate: &Certificate, issuer: &Certificate, transport: &dyn Transport) -> Result<Vec<u8>, OcspError> {
    let url = certificate.extensions().ocsp.first().ok_or(OcspError::NoResponder)?;
    let request = Request::new(certificate, issuer);
    let reply = transport.post(url, REQUEST_MEDIA_TYPE, request.to_der())?;
    let response = Response::read(&reply)?;
    if response.nonce.as_ref().is_some_and(|nonce| *nonce != request.nonce) {
        return Err(OcspError::Nonce);
    }
    if response.signer(issuer, &[]).is_none() {
        return Err(OcspError::Signature);
    }
    if response.status_of(certificate, issuer, &[]).is_none() {
        return Err(OcspError::NotAbout);
    }
    Ok(reply)
}

/// Whether `bytes` look like an OCSP response rather than a CRL: its first element is the `responseStatus`.
pub fn is_response(bytes: &[u8]) -> bool {
    der::parse(bytes).ok().and_then(|v| v.sequence().ok()).and_then(|r| r.peek()) == Some(tag::ENUMERATED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_of_another_status_or_type_is_refused() {
        // tryLater (3)
        let refused = write::sequence(&[&write::tlv(tag::ENUMERATED, &[3])]);
        assert!(matches!(Response::read(&refused), Err(OcspError::Status(3))));
        assert!(is_response(&refused));
        let other = write::sequence(&[
            &write::tlv(tag::ENUMERATED, &[0]),
            &write::explicit(0, &write::sequence(&[&write::oid(&Oid::new("1.2.3")), &write::octets(&[])])),
        ]);
        assert!(matches!(Response::read(&other), Err(OcspError::Type(_))));
    }
}
