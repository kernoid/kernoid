// SPDX-License-Identifier: MIT
//! X.509 certificates and CRLs (RFC 5280) checked: names, validity, keys, the extensions that decide whether a
//! certificate may sign time stamps, OCSP responses or certificates, and chains to trust anchors the caller gives –
//! what time stamps (kernoid-proof) and digital credentials (kernoid-credentials) need.
//!
//! Signatures are checked through aws-lc-rs, with RSA (PKCS #1 v1.5 or PSS, 2048 bits at least) or ECDSA (P-256,
//! P-384), each with SHA-256, -384 or -512 – nothing weaker, nothing else (KPR 0015, 1.3).
//!
//! Names are compared as their encodings – byte for byte, stricter than RFC 5280, 7.1, which also matches some
//! differently encoded names; a chain that needs that is refused (**OPEN**: whether a TSA's chain ever does).
//!
//! The structures – certificates, names, extensions, CRLs – are read by kernoid-codec ([`kernoid_codec::x509`]); this
//! module adds the checks on top: version 3 only, the algorithms above, the extensions it
//! understands (none twice, none critical it does not know, no DEFAULT written out), signatures and chains.

use std::fmt;

use aws_lc_rs::{digest, signature};
use kernoid_codec::x509 as base;

pub use kernoid_codec::x509::{Name, pem};

use super::{
    der::{DerError, Oid, Tlv, tag},
    time::Time,
};

/// The object identifiers this module knows – kernoid-codec's.
pub mod oid {
    pub use kernoid_codec::x509::oid::*;
}

/// Why a certificate or a CRL is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    /// Not DER of a certificate.
    #[error("not DER: {0}")]
    Der(#[from] DerError),
    /// Of a version other than 3 (or 2 for a CRL).
    #[error("of version {0}")]
    Version(u64),
    /// An algorithm kernoid does not take.
    #[error("an algorithm not taken: {0}")]
    Algorithm(String),
    /// The algorithm inside the signed part is not the one outside.
    #[error("the algorithm inside is not the one outside")]
    AlgorithmMismatch,
    /// An extension marked critical that is not understood.
    #[error("an unknown critical extension {0}")]
    Critical(String),
    /// An extension twice.
    #[error("the extension {0} twice")]
    Duplicate(String),
}

/// A hash function of SHA-2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl Hash {
    /// The hash of an AlgorithmIdentifier: SHA-2 only, its parameters absent or NULL.
    pub fn from_algorithm(algorithm: &Tlv<'_>) -> Result<Self, CertError> {
        let (oid, params) = algorithm_identifier(algorithm)?;
        if let Some(params) = params {
            params.null()?;
        }
        Hash::from_oid(&oid).ok_or_else(|| CertError::Algorithm(oid.to_string()))
    }

    fn from_oid(oid: &Oid) -> Option<Self> {
        [(oid::SHA256, Hash::Sha256), (oid::SHA384, Hash::Sha384), (oid::SHA512, Hash::Sha512)]
            .into_iter()
            .find_map(|(dotted, hash)| oid.is(dotted).then_some(hash))
    }

    /// Its object identifier.
    pub fn oid(&self) -> Oid {
        Oid::new(match self {
            Hash::Sha256 => oid::SHA256,
            Hash::Sha384 => oid::SHA384,
            Hash::Sha512 => oid::SHA512,
        })
    }

    /// The length of a digest in bytes.
    pub fn len(&self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    /// Always false: a digest has bytes.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The digest of `bytes`.
    pub fn digest(&self, bytes: &[u8]) -> Vec<u8> {
        let algorithm = match self {
            Hash::Sha256 => &digest::SHA256,
            Hash::Sha384 => &digest::SHA384,
            Hash::Sha512 => &digest::SHA512,
        };
        digest::digest(algorithm, bytes).as_ref().to_vec()
    }

    /// Its name, as in `sha256`.
    pub fn name(&self) -> &'static str {
        match self {
            Hash::Sha256 => "sha256",
            Hash::Sha384 => "sha384",
            Hash::Sha512 => "sha512",
        }
    }
}

/// SHA-1 of `bytes` – only to identify a certificate by `signingCertificate` (RFC 2634, 5.4).
pub fn sha1(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, bytes).as_ref().to_vec()
}

/// A signature algorithm kernoid takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5.
    RsaPkcs1(Hash),
    /// RSASSA-PSS with MGF1 of the same hash and a salt as long as the hash.
    RsaPss(Hash),
    /// ECDSA.
    Ecdsa(Hash),
}

impl SignatureAlgorithm {
    /// Reads a signature's AlgorithmIdentifier.
    pub fn read(algorithm: &Tlv<'_>) -> Result<Self, CertError> {
        let (oid, params) = algorithm_identifier(algorithm)?;
        let refused = || CertError::Algorithm(oid.to_string());
        let rsa = [(oid::RSA_SHA256, Hash::Sha256), (oid::RSA_SHA384, Hash::Sha384), (oid::RSA_SHA512, Hash::Sha512)];
        if let Some(hash) = rsa.iter().find_map(|(dotted, hash)| oid.is(dotted).then_some(*hash)) {
            if let Some(params) = params {
                params.null()?;
            }
            return Ok(SignatureAlgorithm::RsaPkcs1(hash));
        }
        let ecdsa =
            [(oid::ECDSA_SHA256, Hash::Sha256), (oid::ECDSA_SHA384, Hash::Sha384), (oid::ECDSA_SHA512, Hash::Sha512)];
        if let Some(hash) = ecdsa.iter().find_map(|(dotted, hash)| oid.is(dotted).then_some(*hash)) {
            if params.is_some() {
                return Err(refused());
            }
            return Ok(SignatureAlgorithm::Ecdsa(hash));
        }
        if oid.is(oid::RSA_PSS) {
            return pss(params.ok_or_else(refused)?).map(SignatureAlgorithm::RsaPss);
        }
        Err(refused())
    }

    /// The signature's hash.
    pub fn hash(&self) -> Hash {
        match self {
            SignatureAlgorithm::RsaPkcs1(hash) | SignatureAlgorithm::RsaPss(hash) | SignatureAlgorithm::Ecdsa(hash) => {
                *hash
            }
        }
    }
}

/// RSASSA-PSS-params (RFC 4055, 3.1) as kernoid takes them: a SHA-2 hash, MGF1 with the same, a salt as long
/// as the hash, the trailer 1. The defaults (SHA-1) are refused.
fn pss(params: Tlv<'_>) -> Result<Hash, CertError> {
    let refused = || CertError::Algorithm("RSASSA-PSS with these parameters".into());
    let mut reader = params.sequence()?;
    let hash = match reader.optional(tag::context_constructed(0))? {
        Some(explicit) => {
            let mut inner = explicit.contents()?;
            let hash = Hash::from_algorithm(&inner.read()?)?;
            inner.finish()?;
            hash
        }
        None => return Err(refused()),
    };
    let mgf = reader.expect(tag::context_constructed(1)).map_err(|_| refused())?;
    let mut inner = mgf.contents()?;
    let (mgf_oid, mgf_params) = algorithm_identifier(&inner.read()?)?;
    inner.finish()?;
    if !mgf_oid.is(oid::MGF1) || Hash::from_algorithm(&mgf_params.ok_or_else(refused)?)? != hash {
        return Err(refused());
    }
    let salt = reader.expect(tag::context_constructed(2)).map_err(|_| refused())?;
    let mut inner = salt.contents()?;
    let length = inner.read()?.u64()?;
    inner.finish()?;
    if length != hash.len() as u64 {
        return Err(refused());
    }
    if let Some(trailer) = reader.optional(tag::context_constructed(3))? {
        // DER leaves out a DEFAULT: a trailer written as 1 is not DER.
        let _ = trailer;
        return Err(refused());
    }
    reader.finish()?;
    Ok(hash)
}

/// An AlgorithmIdentifier: its object identifier and its parameters, if any.
pub fn algorithm_identifier<'a>(algorithm: &Tlv<'a>) -> Result<(Oid, Option<Tlv<'a>>), CertError> {
    let mut reader = algorithm.sequence()?;
    let oid = reader.read()?.oid()?;
    let params = if reader.is_empty() { None } else { Some(reader.read()?) };
    reader.finish()?;
    Ok((oid, params))
}

/// An elliptic curve kernoid takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// P-256.
    P256,
    /// P-384.
    P384,
}

/// A public key of a certificate.
#[derive(Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// RSA: the RSAPublicKey's DER (RFC 8017, A.1.1).
    Rsa(Vec<u8>),
    /// An EC point, uncompressed, on a curve.
    Ec {
        /// The curve.
        curve: Curve,
        /// The point.
        point: Vec<u8>,
    },
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublicKey::Rsa(key) => write!(f, "Rsa({} bytes)", key.len()),
            PublicKey::Ec { curve, .. } => write!(f, "Ec({curve:?})"),
        }
    }
}

impl PublicKey {
    /// Reads a SubjectPublicKeyInfo.
    pub fn read(spki: &base::SubjectPublicKeyInfo) -> Result<Self, CertError> {
        let oid = spki.algorithm().oid();
        let params = spki.algorithm().parameters();
        let key = spki.key();
        if oid.is(oid::RSA) {
            params.ok_or_else(|| CertError::Algorithm("RSA without NULL".into()))?.null()?;
            // The key must be an RSAPublicKey; aws-lc-rs checks its size when it verifies.
            let mut inner = super::der::parse(key)?.sequence()?;
            inner.read()?.expect(tag::INTEGER)?.integer_bytes()?;
            inner.read()?.expect(tag::INTEGER)?.integer_bytes()?;
            inner.finish()?;
            return Ok(PublicKey::Rsa(key.to_vec()));
        }
        if oid.is(oid::EC_PUBLIC_KEY) {
            let curve = params.ok_or_else(|| CertError::Algorithm("EC without a curve".into()))?.oid()?;
            let curve = if curve.is(oid::P256) {
                Curve::P256
            } else if curve.is(oid::P384) {
                Curve::P384
            } else {
                return Err(CertError::Algorithm(curve.to_string()));
            };
            return Ok(PublicKey::Ec { curve, point: key.to_vec() });
        }
        Err(CertError::Algorithm(oid.to_string()))
    }

    /// The key as subjectPublicKey's bits hold it – what OCSP's key hashes are over (RFC 6960, 4.1.1).
    pub fn bits(&self) -> &[u8] {
        match self {
            PublicKey::Rsa(key) => key,
            PublicKey::Ec { point, .. } => point,
        }
    }

    /// Whether `sig` is this key's signature over `message` with `algorithm`.
    pub fn verify(&self, algorithm: SignatureAlgorithm, message: &[u8], sig: &[u8]) -> bool {
        use signature::VerificationAlgorithm;
        let algorithm: &dyn VerificationAlgorithm = match (self, algorithm) {
            (PublicKey::Rsa(_), SignatureAlgorithm::RsaPkcs1(Hash::Sha256)) => &signature::RSA_PKCS1_2048_8192_SHA256,
            (PublicKey::Rsa(_), SignatureAlgorithm::RsaPkcs1(Hash::Sha384)) => &signature::RSA_PKCS1_2048_8192_SHA384,
            (PublicKey::Rsa(_), SignatureAlgorithm::RsaPkcs1(Hash::Sha512)) => &signature::RSA_PKCS1_2048_8192_SHA512,
            (PublicKey::Rsa(_), SignatureAlgorithm::RsaPss(Hash::Sha256)) => &signature::RSA_PSS_2048_8192_SHA256,
            (PublicKey::Rsa(_), SignatureAlgorithm::RsaPss(Hash::Sha384)) => &signature::RSA_PSS_2048_8192_SHA384,
            (PublicKey::Rsa(_), SignatureAlgorithm::RsaPss(Hash::Sha512)) => &signature::RSA_PSS_2048_8192_SHA512,
            (PublicKey::Ec { curve: Curve::P256, .. }, SignatureAlgorithm::Ecdsa(Hash::Sha256)) => {
                &signature::ECDSA_P256_SHA256_ASN1
            }
            (PublicKey::Ec { curve: Curve::P256, .. }, SignatureAlgorithm::Ecdsa(Hash::Sha384)) => {
                &signature::ECDSA_P256_SHA384_ASN1
            }
            (PublicKey::Ec { curve: Curve::P256, .. }, SignatureAlgorithm::Ecdsa(Hash::Sha512)) => {
                &signature::ECDSA_P256_SHA512_ASN1
            }
            (PublicKey::Ec { curve: Curve::P384, .. }, SignatureAlgorithm::Ecdsa(Hash::Sha256)) => {
                &signature::ECDSA_P384_SHA256_ASN1
            }
            (PublicKey::Ec { curve: Curve::P384, .. }, SignatureAlgorithm::Ecdsa(Hash::Sha384)) => {
                &signature::ECDSA_P384_SHA384_ASN1
            }
            (PublicKey::Ec { curve: Curve::P384, .. }, SignatureAlgorithm::Ecdsa(Hash::Sha512)) => {
                &signature::ECDSA_P384_SHA512_ASN1
            }
            _ => return false,
        };
        let key = match self {
            PublicKey::Rsa(key) => key,
            PublicKey::Ec { point, .. } => point,
        };
        signature::UnparsedPublicKey::new(algorithm, key).verify(message, sig).is_ok()
    }
}

/// The key usages of RFC 5280, 4.2.1.3, by bit.
pub mod key_usage {
    /// digitalSignature.
    pub const DIGITAL_SIGNATURE: u16 = 1 << 0;
    /// nonRepudiation (contentCommitment).
    pub const NON_REPUDIATION: u16 = 1 << 1;
    /// keyCertSign.
    pub const KEY_CERT_SIGN: u16 = 1 << 5;
    /// cRLSign.
    pub const CRL_SIGN: u16 = 1 << 6;
}

/// The extensions of a certificate kernoid reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extensions {
    /// basicConstraints: whether a CA, and its path length.
    pub basic_constraints: Option<(bool, Option<u64>)>,
    /// keyUsage, bit `n` of RFC 5280 at `1 << n`.
    pub key_usage: Option<u16>,
    /// extKeyUsage and whether it is critical.
    pub ext_key_usage: Option<(Vec<Oid>, bool)>,
    /// subjectKeyIdentifier.
    pub subject_key_id: Option<Vec<u8>>,
    /// The OCSP responders authorityInfoAccess names, as URIs.
    pub ocsp: Vec<String>,
}

/// An X.509 v3 certificate, read and checked as kernoid takes it.
#[derive(Clone)]
pub struct Certificate {
    inner: base::Certificate,
    algorithm: SignatureAlgorithm,
    key: PublicKey,
    extensions: Extensions,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for Certificate {}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Certificate({})", self.inner.subject())
    }
}

/// Whether an extension is critical – refused when `critical` FALSE, a DEFAULT, is written out.
fn critical(extension: &base::Extension) -> Result<bool, CertError> {
    match extension.critical {
        Some(false) => Err(DerError::Invalid("critical FALSE written").into()),
        Some(true) => Ok(true),
        None => Ok(false),
    }
}

fn extensions(list: &[base::Extension], crl: bool) -> Result<Extensions, CertError> {
    let mut out = Extensions::default();
    let mut seen: Vec<&Oid> = Vec::new();
    for extension in list {
        let critical = critical(extension)?;
        if seen.contains(&&extension.oid) {
            return Err(CertError::Duplicate(extension.oid.to_string()));
        }
        seen.push(&extension.oid);
        let value = extension.value.as_slice();
        let name = extension.oid.to_string();
        match name.as_str() {
            oid::BASIC_CONSTRAINTS if !crl => {
                let constraints = base::ext::BasicConstraints::read(value)?;
                if constraints.ca == Some(false) {
                    return Err(DerError::Invalid("cA FALSE written").into());
                }
                out.basic_constraints = Some((constraints.is_ca(), constraints.path_length));
            }
            oid::KEY_USAGE if !crl => out.key_usage = Some(base::ext::key_usage(value)?),
            oid::EXT_KEY_USAGE if !crl => out.ext_key_usage = Some((base::ext::ext_key_usage(value)?, critical)),
            oid::SUBJECT_KEY_ID if !crl => out.subject_key_id = Some(base::ext::subject_key_id(value)?),
            oid::AUTHORITY_INFO_ACCESS if !crl => out.ocsp = base::ext::access_uris(value, oid::OCSP)?,
            oid::AUTHORITY_KEY_ID
            | oid::CERTIFICATE_POLICIES
            | oid::SUBJECT_ALT_NAME
            | oid::CRL_DISTRIBUTION_POINTS
            | oid::OCSP_NO_CHECK
            | oid::AUTHORITY_INFO_ACCESS => {}
            oid::CRL_NUMBER if crl => {}
            _ if critical => return Err(CertError::Critical(name)),
            _ => {}
        }
    }
    Ok(out)
}

impl Certificate {
    /// Reads a certificate from DER: version 3, an algorithm kernoid takes – the same inside and outside –, a
    /// key it takes and the extensions it understands.
    pub fn read(bytes: &[u8]) -> Result<Self, CertError> {
        let inner = base::Certificate::read(bytes)?;
        if inner.version() != 3 {
            return Err(CertError::Version(u64::from(inner.version())));
        }
        let algorithm = SignatureAlgorithm::read(&inner.signature_algorithm().tlv())?;
        if SignatureAlgorithm::read(&inner.tbs_algorithm().tlv())? != algorithm {
            return Err(CertError::AlgorithmMismatch);
        }
        let key = PublicKey::read(inner.public_key())?;
        let extensions = self::extensions(inner.extensions(), false)?;
        Ok(Certificate { inner, algorithm, key, extensions })
    }

    /// Reads a certificate from PEM (`-----BEGIN CERTIFICATE-----`) or DER.
    pub fn read_pem_or_der(bytes: &[u8]) -> Result<Self, CertError> {
        match pem::decode(bytes, "CERTIFICATE") {
            Some(der) => Certificate::read(&der),
            None => Certificate::read(bytes),
        }
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        self.inner.as_der()
    }

    /// The serial number's content octets.
    pub fn serial(&self) -> &[u8] {
        self.inner.serial()
    }

    /// The issuer.
    pub fn issuer(&self) -> &Name {
        self.inner.issuer()
    }

    /// The subject.
    pub fn subject(&self) -> &Name {
        self.inner.subject()
    }

    /// The beginning of its validity.
    pub fn not_before(&self) -> Time {
        self.inner.not_before()
    }

    /// The end of its validity.
    pub fn not_after(&self) -> Time {
        self.inner.not_after()
    }

    /// The public key.
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The public key as the certificate carries it (`SubjectPublicKeyInfo`).
    pub fn public_key_info(&self) -> &base::SubjectPublicKeyInfo {
        self.inner.public_key()
    }

    /// The extensions read.
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Whether `at` lies within its validity.
    pub fn valid_at(&self, at: Time) -> bool {
        self.not_before() <= at && at <= self.not_after()
    }

    /// SHA-256 over the encoding, as a certificate's fingerprint.
    pub fn fingerprint(&self) -> Vec<u8> {
        Hash::Sha256.digest(self.as_der())
    }

    /// Whether `issuer` issued this certificate: the names match and its key verifies the signature.
    pub fn issued_by(&self, issuer: &Certificate) -> bool {
        self.issuer() == issuer.subject() && issuer.key.verify(self.algorithm, self.inner.tbs(), self.inner.signature())
    }

    /// Whether it may sign certificates: `basicConstraints` CA and `keyCertSign` (RFC 5280, 4.2.1.9 and 4.2.1.3).
    pub fn is_ca(&self) -> bool {
        matches!(self.extensions.basic_constraints, Some((true, _)))
            && self.extensions.key_usage.is_some_and(|bits| bits & key_usage::KEY_CERT_SIGN != 0)
    }

    /// Whether it may sign OCSP responses for the CA that issued it (RFC 6960, 4.2.2.2): the extended key usage
    /// `id-kp-OCSPSigning`; no CA; a key usage, if any, with `digitalSignature`.
    pub fn is_ocsp_signing(&self) -> bool {
        let purpose = matches!(&self.extensions.ext_key_usage,
            Some((purposes, _)) if purposes.iter().any(|p| p.is(oid::OCSP_SIGNING)));
        let usage = self.extensions.key_usage.is_none_or(|bits| bits & key_usage::DIGITAL_SIGNATURE != 0);
        purpose && usage && !matches!(self.extensions.basic_constraints, Some((true, _)))
    }

    /// Whether it may sign time stamps (RFC 3161, 2.3): the extended key usage `id-kp-timeStamping` alone, critical;
    /// no CA; a key usage, if any, with `digitalSignature` or `nonRepudiation`.
    pub fn is_time_stamping(&self) -> bool {
        let purpose = matches!(&self.extensions.ext_key_usage,
            Some((purposes, true)) if purposes.len() == 1 && purposes[0].is(oid::TIME_STAMPING));
        let usage = self
            .extensions
            .key_usage
            .is_none_or(|bits| bits & (key_usage::DIGITAL_SIGNATURE | key_usage::NON_REPUDIATION) != 0);
        purpose && usage && !matches!(self.extensions.basic_constraints, Some((true, _)))
    }
}

/// Why no chain leads from a certificate to a trust anchor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// No certificate issued it that leads to an anchor.
    #[error("no chain to a trust anchor")]
    NoPath,
    /// A certificate of the only way to an anchor was not valid at the time.
    #[error("{0} was not valid at {1}")]
    NotValid(String, Time),
    /// A certificate of the only way to an anchor may not sign certificates.
    #[error("{0} may not sign certificates")]
    NotCa(String),
    /// A path length constraint is exceeded.
    #[error("{0} allows a shorter path")]
    PathLength(String),
}

/// The longest chain looked for, anchor not counted.
pub const MAX_CHAIN: usize = 8;

/// How many certificates of a pool are looked at: the pool comes from whoever the chain is to vouch for.
pub const MAX_POOL: usize = 64;

/// How many signatures a search for a chain checks at most: among certificates that all issued each other, the ways
/// are without number.
pub const MAX_CHECKS: usize = 100;

/// Takes one check of a signature from what is left; whether there was one.
pub(super) fn one_more(checks: &mut usize) -> bool {
    let left = *checks > 0;
    *checks = checks.saturating_sub(1);
    left
}

/// The chain from `leaf` to one of `anchors`, through certificates of `pool`, each valid at `at`: `leaf` first, the
/// anchor last. An anchor is a certificate the verifier trusts – its key and name; it must be a CA valid at `at` too.
/// Of several ways, the first that holds; when none does, the reason of the one that came furthest. The work is bounded
/// whatever the pool holds: [`MAX_POOL`] certificates of it are looked at, [`MAX_CHECKS`] signatures checked.
pub fn chain(
    leaf: &Certificate,
    pool: &[Certificate],
    anchors: &[Certificate],
    at: Time,
) -> Result<Vec<Certificate>, ChainError> {
    if !leaf.valid_at(at) {
        return Err(ChainError::NotValid(leaf.subject().to_string(), at));
    }
    let pool = &pool[..pool.len().min(MAX_POOL)];
    let mut search = Search { checks: MAX_CHECKS, best: ChainError::NoPath };
    let mut path = vec![leaf.clone()];
    if extend(&mut path, pool, anchors, at, &mut search) { Ok(path) } else { Err(search.best) }
}

fn check_ca(ca: &Certificate, below: usize, at: Time) -> Result<(), ChainError> {
    if !ca.valid_at(at) {
        return Err(ChainError::NotValid(ca.subject().to_string(), at));
    }
    if !ca.is_ca() {
        return Err(ChainError::NotCa(ca.subject().to_string()));
    }
    // `below` CA certificates lie between it and the leaf.
    if let Some((_, Some(limit))) = ca.extensions.basic_constraints
        && below as u64 > limit
    {
        return Err(ChainError::PathLength(ca.subject().to_string()));
    }
    Ok(())
}

/// What a search for a chain has left to spend, and why it failed so far.
struct Search {
    /// How many signatures may still be checked.
    checks: usize,
    best: ChainError,
}

impl Search {
    fn issued(&mut self, certificate: &Certificate, issuer: &Certificate) -> bool {
        certificate.issuer() == issuer.subject() && one_more(&mut self.checks) && certificate.issued_by(issuer)
    }
}

fn extend(
    path: &mut Vec<Certificate>,
    pool: &[Certificate],
    anchors: &[Certificate],
    at: Time,
    search: &mut Search,
) -> bool {
    let last = path.last().expect("the leaf at least").clone();
    let below = path.len() - 1;
    for anchor in anchors {
        if last == *anchor && path.len() > 1 {
            return true;
        }
        if search.issued(&last, anchor) {
            match check_ca(anchor, below, at) {
                Ok(()) => {
                    path.push(anchor.clone());
                    return true;
                }
                Err(e) => search.best = e,
            }
        }
    }
    if path.len() > MAX_CHAIN {
        return false;
    }
    for candidate in pool {
        // A CA is on a way once, whichever of its certificates: a way through two of them has a shorter one.
        let same_ca = |ca: &Certificate| {
            ca.subject() == candidate.subject()
                && ca.public_key_info().as_der() == candidate.public_key_info().as_der()
        };
        if path.contains(candidate) || path[1..].iter().any(same_ca) || !search.issued(&last, candidate) {
            continue;
        }
        if let Err(e) = check_ca(candidate, below, at) {
            search.best = e;
            continue;
        }
        path.push(candidate.clone());
        if extend(path, pool, anchors, at, search) {
            return true;
        }
        path.pop();
    }
    false
}

/// Why a certificate was revoked (RFC 5280, 5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revoked {
    /// When.
    pub date: Time,
    /// The reason code, if one is given.
    pub reason: Option<u64>,
}

impl Revoked {
    /// Whether the revocation leaves what the key signed before `date` standing: the reasons affiliationChanged (3),
    /// superseded (4) and cessationOfOperation (5) say the key was not compromised. Any other reason, or none, may mean
    /// it was – and a key that was compromised may have signed anything at any time.
    pub fn leaves_earlier_standing(&self) -> bool {
        matches!(self.reason, Some(3..=5))
    }
}

/// A certificate revocation list (RFC 5280, 5), read and checked as kernoid takes it.
#[derive(Clone)]
pub struct Crl {
    inner: base::Crl,
    algorithm: SignatureAlgorithm,
    revoked: Vec<(Vec<u8>, Revoked)>,
}

impl fmt::Debug for Crl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Crl({}, {})", self.inner.issuer(), self.inner.this_update())
    }
}

impl Crl {
    /// Reads a CRL from DER: version 2; a delta CRL or any unknown critical extension is refused.
    pub fn read(bytes: &[u8]) -> Result<Self, CertError> {
        let inner = base::Crl::read(bytes)?;
        if inner.version() != 2 {
            return Err(CertError::Version(u64::from(inner.version())));
        }
        let algorithm = SignatureAlgorithm::read(&inner.signature_algorithm().tlv())?;
        if SignatureAlgorithm::read(&inner.tbs_algorithm().tlv())? != algorithm {
            return Err(CertError::AlgorithmMismatch);
        }
        let mut revoked = Vec::new();
        for entry in inner.revoked() {
            let mut reason = None;
            for extension in &entry.extensions {
                if extension.is(oid::CRL_REASON) {
                    reason = Some(base::ext::crl_reason(&extension.value)?);
                } else if extension.is(oid::INVALIDITY_DATE) {
                } else if extension.is_critical() {
                    return Err(CertError::Critical(extension.oid.to_string()));
                }
            }
            revoked.push((entry.serial.clone(), Revoked { date: entry.date, reason }));
        }
        extensions(inner.extensions(), true)?;
        Ok(Crl { inner, algorithm, revoked })
    }

    /// Whether `issuer` issued it: names match, the key may sign CRLs and verifies the signature.
    pub fn issued_by(&self, issuer: &Certificate) -> bool {
        self.inner.issuer() == issuer.subject()
            && issuer.extensions.key_usage.is_none_or(|bits| bits & key_usage::CRL_SIGN != 0)
            && issuer.key.verify(self.algorithm, self.inner.tbs(), self.inner.signature())
    }

    /// When it was issued.
    pub fn this_update(&self) -> Time {
        self.inner.this_update()
    }

    /// When the next is due, if it says.
    pub fn next_update(&self) -> Option<Time> {
        self.inner.next_update()
    }

    /// The entry of a serial number, if it is revoked.
    pub fn revoked(&self, serial: &[u8]) -> Option<Revoked> {
        self.revoked.iter().find_map(|(s, revoked)| (s == serial).then_some(*revoked))
    }
}
