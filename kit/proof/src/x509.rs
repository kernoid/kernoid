// SPDX-License-Identifier: MIT
//! X.509 certificates and CRLs (RFC 5280) – what a time stamp needs: names, validity, keys, the extensions that
//! decide whether a certificate may sign time stamps or certificates, and chains to trust anchors the caller gives.
//!
//! Signatures are checked through aws-lc-rs, with RSA (PKCS #1 v1.5 or PSS, 2048 bits at least) or ECDSA (P-256,
//! P-384), each with SHA-256, -384 or -512 – nothing weaker, nothing else (KPR 0015, 1.3).
//!
//! Names are compared as their encodings – byte for byte, stricter than RFC 5280, 7.1, which also matches some
//! differently encoded names; a chain that needs that is refused (**OPEN**: whether a TSA's chain ever does).

use std::fmt;

use aws_lc_rs::{digest, signature};

use crate::{
    der::{self, DerError, Oid, Tlv, tag},
    time::Time,
};

/// The object identifiers this module knows.
pub mod oid {
    /// SHA-1, only to identify a certificate (`signingCertificate`), never to sign.
    pub const SHA1: &str = "1.3.14.3.2.26";
    /// SHA-256.
    pub const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    /// SHA-384.
    pub const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    /// SHA-512.
    pub const SHA512: &str = "2.16.840.1.101.3.4.2.3";
    /// rsaEncryption.
    pub const RSA: &str = "1.2.840.113549.1.1.1";
    /// RSASSA-PSS.
    pub const RSA_PSS: &str = "1.2.840.113549.1.1.10";
    /// MGF1.
    pub const MGF1: &str = "1.2.840.113549.1.1.8";
    /// sha256WithRSAEncryption.
    pub const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
    /// sha384WithRSAEncryption.
    pub const RSA_SHA384: &str = "1.2.840.113549.1.1.12";
    /// sha512WithRSAEncryption.
    pub const RSA_SHA512: &str = "1.2.840.113549.1.1.13";
    /// id-ecPublicKey.
    pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    /// prime256v1 (P-256).
    pub const P256: &str = "1.2.840.10045.3.1.7";
    /// secp384r1 (P-384).
    pub const P384: &str = "1.3.132.0.34";
    /// ecdsa-with-SHA256.
    pub const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
    /// ecdsa-with-SHA384.
    pub const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
    /// ecdsa-with-SHA512.
    pub const ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
    /// basicConstraints.
    pub const BASIC_CONSTRAINTS: &str = "2.5.29.19";
    /// keyUsage.
    pub const KEY_USAGE: &str = "2.5.29.15";
    /// extKeyUsage.
    pub const EXT_KEY_USAGE: &str = "2.5.29.37";
    /// subjectKeyIdentifier.
    pub const SUBJECT_KEY_ID: &str = "2.5.29.14";
    /// authorityKeyIdentifier.
    pub const AUTHORITY_KEY_ID: &str = "2.5.29.35";
    /// certificatePolicies – read as "any policy": kernoid-proof requires none.
    pub const CERTIFICATE_POLICIES: &str = "2.5.29.32";
    /// subjectAltName.
    pub const SUBJECT_ALT_NAME: &str = "2.5.29.17";
    /// cRLDistributionPoints.
    pub const CRL_DISTRIBUTION_POINTS: &str = "2.5.29.31";
    /// authorityInfoAccess.
    pub const AUTHORITY_INFO_ACCESS: &str = "1.3.6.1.5.5.7.1.1";
    /// id-kp-timeStamping.
    pub const TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
    /// id-kp-OCSPSigning.
    pub const OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
    /// id-ad-ocsp, the access method of an OCSP responder in authorityInfoAccess.
    pub const OCSP: &str = "1.3.6.1.5.5.7.48.1";
    /// id-pkix-ocsp-nocheck: a responder's certificate whose revocation is not checked (RFC 6960, 4.2.2.2.1).
    pub const OCSP_NO_CHECK: &str = "1.3.6.1.5.5.7.48.1.5";
    /// cRLNumber.
    pub const CRL_NUMBER: &str = "2.5.29.20";
    /// cRLReason.
    pub const CRL_REASON: &str = "2.5.29.21";
    /// invalidityDate.
    pub const INVALIDITY_DATE: &str = "2.5.29.24";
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
    /// An algorithm kernoid-proof does not take.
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

/// A signature algorithm kernoid-proof takes.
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

/// RSASSA-PSS-params (RFC 4055, 3.1) as kernoid-proof takes them: a SHA-2 hash, MGF1 with the same, a salt as long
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

/// An elliptic curve kernoid-proof takes.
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
    pub fn read(spki: &Tlv<'_>) -> Result<Self, CertError> {
        let mut reader = spki.sequence()?;
        let (oid, params) = algorithm_identifier(&reader.read()?)?;
        let key = reader.read()?.bit_octets()?;
        reader.finish()?;
        if oid.is(oid::RSA) {
            params.ok_or_else(|| CertError::Algorithm("RSA without NULL".into()))?.null()?;
            // The key must be an RSAPublicKey; aws-lc-rs checks its size when it verifies.
            let mut inner = der::parse(key)?.sequence()?;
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

/// A distinguished name, kept as its encoding.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Name(Vec<u8>);

impl Name {
    /// Reads a Name (RFC 5280, 4.1.2.4): a SEQUENCE of SETs of type and value.
    pub fn read(name: &Tlv<'_>) -> Result<Self, CertError> {
        let mut reader = name.sequence()?;
        while !reader.is_empty() {
            for attribute in reader.read()?.set_of()? {
                let mut inner = attribute.sequence()?;
                inner.read()?.oid()?;
                inner.read()?;
                inner.finish()?;
            }
        }
        Ok(Name(name.raw.to_vec()))
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// The value of the common name, if there is one.
    pub fn common_name(&self) -> Option<String> {
        self.attributes().into_iter().find_map(|(key, value)| (key == "CN").then_some(value))
    }

    fn attributes(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let Ok(tlv) = der::parse(&self.0) else { return out };
        let Ok(mut reader) = tlv.sequence() else { return out };
        while let Ok(set) = reader.read() {
            for attribute in set.set_of().unwrap_or_default() {
                let Ok(mut inner) = attribute.sequence() else { continue };
                let (Ok(oid), Ok(value)) = (inner.read().and_then(|t| t.oid()), inner.read()) else { continue };
                let key = match oid.to_string().as_str() {
                    "2.5.4.3" => "CN".to_owned(),
                    "2.5.4.6" => "C".to_owned(),
                    "2.5.4.7" => "L".to_owned(),
                    "2.5.4.8" => "ST".to_owned(),
                    "2.5.4.10" => "O".to_owned(),
                    "2.5.4.11" => "OU".to_owned(),
                    "2.5.4.5" => "serialNumber".to_owned(),
                    "2.5.4.97" => "organizationIdentifier".to_owned(),
                    other => other.to_owned(),
                };
                let value = value.text().unwrap_or_else(|_| format!("#{}", hex::encode(value.raw)));
                out.push((key, value));
            }
        }
        out
    }
}

impl fmt::Display for Name {
    /// The attributes in their order, as `O=…, CN=…`; values that are no text as `#` and their DER in hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.attributes().into_iter().map(|(k, v)| format!("{k}={v}")).collect();
        f.write_str(&parts.join(", "))
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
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

/// The extensions of a certificate kernoid-proof reads.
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

/// An X.509 v3 certificate.
#[derive(Clone)]
pub struct Certificate {
    der: Vec<u8>,
    tbs: std::ops::Range<usize>,
    serial: Vec<u8>,
    algorithm: SignatureAlgorithm,
    issuer: Name,
    subject: Name,
    not_before: Time,
    not_after: Time,
    key: PublicKey,
    extensions: Extensions,
    signature: Vec<u8>,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Eq for Certificate {}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Certificate({})", self.subject)
    }
}

fn extensions(list: Tlv<'_>, crl: bool) -> Result<Extensions, CertError> {
    let mut out = Extensions::default();
    let mut seen: Vec<Oid> = Vec::new();
    let mut reader = list.sequence()?;
    if reader.is_empty() {
        return Err(DerError::Invalid("Extensions without one").into());
    }
    while !reader.is_empty() {
        let mut extension = reader.read()?.sequence()?;
        let oid = extension.read()?.oid()?;
        let critical = match extension.optional(tag::BOOLEAN)? {
            // DER leaves out a DEFAULT FALSE.
            Some(value) if !value.boolean()? => return Err(DerError::Invalid("critical FALSE written").into()),
            Some(_) => true,
            None => false,
        };
        let value = extension.read()?.octets()?;
        extension.finish()?;
        if seen.contains(&oid) {
            return Err(CertError::Duplicate(oid.to_string()));
        }
        seen.push(oid.clone());
        let inner = der::parse(value)?;
        let name = oid.to_string();
        match name.as_str() {
            oid::BASIC_CONSTRAINTS if !crl => {
                let mut fields = inner.sequence()?;
                let ca = match fields.optional(tag::BOOLEAN)? {
                    Some(value) if !value.boolean()? => {
                        return Err(DerError::Invalid("cA FALSE written").into());
                    }
                    Some(_) => true,
                    None => false,
                };
                let path = fields.optional(tag::INTEGER)?.map(|t| t.u64()).transpose()?;
                fields.finish()?;
                out.basic_constraints = Some((ca, path));
            }
            oid::KEY_USAGE if !crl => {
                let (_, octets) = inner.bits()?;
                let mut bits = 0u16;
                for (i, byte) in octets.iter().take(2).enumerate() {
                    for bit in 0..8 {
                        if byte & (0x80 >> bit) != 0 {
                            bits |= 1 << (i * 8 + bit);
                        }
                    }
                }
                out.key_usage = Some(bits);
            }
            oid::EXT_KEY_USAGE if !crl => {
                let purposes = inner.sequence()?.all()?.iter().map(Tlv::oid).collect::<Result<Vec<_>, _>>()?;
                out.ext_key_usage = Some((purposes, critical));
            }
            oid::SUBJECT_KEY_ID if !crl => out.subject_key_id = Some(inner.octets()?.to_vec()),
            oid::AUTHORITY_INFO_ACCESS if !crl => {
                let mut descriptions = inner.sequence()?;
                while !descriptions.is_empty() {
                    let mut description = descriptions.read()?.sequence()?;
                    let method = description.read()?.oid()?;
                    let location = description.read()?;
                    description.finish()?;
                    // uniformResourceIdentifier [6] IA5String; other kinds of names are not followed.
                    if method.is(oid::OCSP) && location.tag == tag::context(6) {
                        let uri = std::str::from_utf8(location.value)
                            .ok()
                            .filter(|uri| uri.is_ascii())
                            .ok_or(DerError::Invalid("an URI that is not IA5"))?;
                        out.ocsp.push(uri.to_owned());
                    }
                }
            }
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
    /// Reads a certificate from DER.
    pub fn read(bytes: &[u8]) -> Result<Self, CertError> {
        let certificate = der::parse(bytes)?;
        let mut outer = certificate.sequence()?;
        let tbs = outer.read()?;
        let algorithm = SignatureAlgorithm::read(&outer.read()?)?;
        let signature = outer.read()?.bit_octets()?.to_vec();
        outer.finish()?;

        let mut fields = tbs.sequence()?;
        let version = fields.expect(tag::context_constructed(0))?;
        let mut inner = version.contents()?;
        let version = inner.read()?.u64()?;
        inner.finish()?;
        if version != 2 {
            return Err(CertError::Version(version + 1));
        }
        let serial = fields.expect(tag::INTEGER)?.integer_bytes()?.to_vec();
        if SignatureAlgorithm::read(&fields.read()?)? != algorithm {
            return Err(CertError::AlgorithmMismatch);
        }
        let issuer = Name::read(&fields.read()?)?;
        let mut validity = fields.read()?.sequence()?;
        let not_before = validity.read()?.time()?;
        let not_after = validity.read()?.time()?;
        validity.finish()?;
        let subject = Name::read(&fields.read()?)?;
        let key = PublicKey::read(&fields.read()?)?;
        fields.optional(tag::context(1))?;
        fields.optional(tag::context(2))?;
        let extensions = match fields.optional(tag::context_constructed(3))? {
            Some(explicit) => {
                let mut inner = explicit.contents()?;
                let extensions = self::extensions(inner.read()?, false)?;
                inner.finish()?;
                extensions
            }
            None => Extensions::default(),
        };
        fields.finish()?;

        let start = tbs.raw.as_ptr() as usize - bytes.as_ptr() as usize;
        Ok(Certificate {
            der: bytes.to_vec(),
            tbs: start..start + tbs.raw.len(),
            serial,
            algorithm,
            issuer,
            subject,
            not_before,
            not_after,
            key,
            extensions,
            signature,
        })
    }

    /// Reads a certificate from PEM (`-----BEGIN CERTIFICATE-----`) or DER.
    pub fn read_pem_or_der(bytes: &[u8]) -> Result<Self, CertError> {
        match pem(bytes) {
            Some(der) => Certificate::read(&der),
            None => Certificate::read(bytes),
        }
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The serial number's content octets.
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    /// The issuer.
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// The subject.
    pub fn subject(&self) -> &Name {
        &self.subject
    }

    /// The beginning of its validity.
    pub fn not_before(&self) -> Time {
        self.not_before
    }

    /// The end of its validity.
    pub fn not_after(&self) -> Time {
        self.not_after
    }

    /// The public key.
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The extensions read.
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Whether `at` lies within its validity.
    pub fn valid_at(&self, at: Time) -> bool {
        self.not_before <= at && at <= self.not_after
    }

    /// SHA-256 over the encoding, as a certificate's fingerprint.
    pub fn fingerprint(&self) -> Vec<u8> {
        Hash::Sha256.digest(&self.der)
    }

    /// Whether `issuer` issued this certificate: the names match and its key verifies the signature.
    pub fn issued_by(&self, issuer: &Certificate) -> bool {
        self.issuer == issuer.subject && issuer.key.verify(self.algorithm, &self.der[self.tbs.clone()], &self.signature)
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

/// The DER inside the first PEM block of a certificate, if `bytes` are PEM.
pub fn pem(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let start = text.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = start + text[start..].find("-----END CERTIFICATE-----")?;
    let body: String = text[start..end].chars().filter(|c| !c.is_whitespace()).collect();
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(body).ok()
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

/// The chain from `leaf` to one of `anchors`, through certificates of `pool`, each valid at `at`: `leaf` first, the
/// anchor last. An anchor is a certificate the verifier trusts – its key and name; it must be a CA valid at `at` too.
/// Of several ways, the first that holds; when none does, the reason of the one that came furthest.
pub fn chain(
    leaf: &Certificate,
    pool: &[Certificate],
    anchors: &[Certificate],
    at: Time,
) -> Result<Vec<Certificate>, ChainError> {
    if !leaf.valid_at(at) {
        return Err(ChainError::NotValid(leaf.subject.to_string(), at));
    }
    let mut best = ChainError::NoPath;
    let mut path = vec![leaf.clone()];
    if extend(&mut path, pool, anchors, at, &mut best) { Ok(path) } else { Err(best) }
}

fn check_ca(ca: &Certificate, below: usize, at: Time) -> Result<(), ChainError> {
    if !ca.valid_at(at) {
        return Err(ChainError::NotValid(ca.subject.to_string(), at));
    }
    if !ca.is_ca() {
        return Err(ChainError::NotCa(ca.subject.to_string()));
    }
    // `below` CA certificates lie between it and the leaf.
    if let Some((_, Some(limit))) = ca.extensions.basic_constraints
        && below as u64 > limit
    {
        return Err(ChainError::PathLength(ca.subject.to_string()));
    }
    Ok(())
}

fn extend(
    path: &mut Vec<Certificate>,
    pool: &[Certificate],
    anchors: &[Certificate],
    at: Time,
    best: &mut ChainError,
) -> bool {
    let last = path.last().expect("the leaf at least").clone();
    let below = path.len() - 1;
    for anchor in anchors {
        if last == *anchor && path.len() > 1 {
            return true;
        }
        if last.issued_by(anchor) {
            match check_ca(anchor, below, at) {
                Ok(()) => {
                    path.push(anchor.clone());
                    return true;
                }
                Err(e) => *best = e,
            }
        }
    }
    if path.len() > MAX_CHAIN {
        return false;
    }
    for candidate in pool {
        if path.contains(candidate) || !last.issued_by(candidate) {
            continue;
        }
        if let Err(e) = check_ca(candidate, below, at) {
            *best = e;
            continue;
        }
        path.push(candidate.clone());
        if extend(path, pool, anchors, at, best) {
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

/// A certificate revocation list (RFC 5280, 5).
#[derive(Clone)]
pub struct Crl {
    der: Vec<u8>,
    tbs: std::ops::Range<usize>,
    algorithm: SignatureAlgorithm,
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    revoked: Vec<(Vec<u8>, Revoked)>,
    signature: Vec<u8>,
}

impl fmt::Debug for Crl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Crl({}, {})", self.issuer, self.this_update)
    }
}

impl Crl {
    /// Reads a CRL from DER: version 2; a delta CRL or any unknown critical extension is refused.
    pub fn read(bytes: &[u8]) -> Result<Self, CertError> {
        let crl = der::parse(bytes)?;
        let mut outer = crl.sequence()?;
        let tbs = outer.read()?;
        let algorithm = SignatureAlgorithm::read(&outer.read()?)?;
        let signature = outer.read()?.bit_octets()?.to_vec();
        outer.finish()?;

        let mut fields = tbs.sequence()?;
        let version = fields.expect(tag::INTEGER)?.u64()?;
        if version != 1 {
            return Err(CertError::Version(version + 1));
        }
        if SignatureAlgorithm::read(&fields.read()?)? != algorithm {
            return Err(CertError::AlgorithmMismatch);
        }
        let issuer = Name::read(&fields.read()?)?;
        let this_update = fields.read()?.time()?;
        let next_update = match fields.peek() {
            Some(tag::UTC_TIME | tag::GENERALIZED_TIME) => Some(fields.read()?.time()?),
            _ => None,
        };
        let mut revoked = Vec::new();
        if let Some(list) = fields.optional(tag::SEQUENCE)? {
            let mut entries = list.contents()?;
            while !entries.is_empty() {
                let mut entry = entries.read()?.sequence()?;
                let serial = entry.expect(tag::INTEGER)?.integer_bytes()?.to_vec();
                let date = entry.read()?.time()?;
                let mut reason = None;
                if let Some(list) = entry.optional(tag::SEQUENCE)? {
                    let mut extensions = list.contents()?;
                    while !extensions.is_empty() {
                        let mut extension = extensions.read()?.sequence()?;
                        let oid = extension.read()?.oid()?;
                        let critical = extension.optional(tag::BOOLEAN)?.map(|t| t.boolean()).transpose()?;
                        let value = der::parse(extension.read()?.octets()?)?;
                        extension.finish()?;
                        if oid.is(oid::CRL_REASON) {
                            let code = value.expect(tag::ENUMERATED)?.integer_bytes()?;
                            reason = Some(Tlv::unsigned(code)?);
                        } else if oid.is(oid::INVALIDITY_DATE) {
                        } else if critical == Some(true) {
                            return Err(CertError::Critical(oid.to_string()));
                        }
                    }
                }
                entry.finish()?;
                revoked.push((serial, Revoked { date, reason }));
            }
        }
        if let Some(explicit) = fields.optional(tag::context_constructed(0))? {
            let mut inner = explicit.contents()?;
            extensions(inner.read()?, true)?;
            inner.finish()?;
        }
        fields.finish()?;
        let start = tbs.raw.as_ptr() as usize - bytes.as_ptr() as usize;
        Ok(Crl {
            der: bytes.to_vec(),
            tbs: start..start + tbs.raw.len(),
            algorithm,
            issuer,
            this_update,
            next_update,
            revoked,
            signature,
        })
    }

    /// Whether `issuer` issued it: names match, the key may sign CRLs and verifies the signature.
    pub fn issued_by(&self, issuer: &Certificate) -> bool {
        self.issuer == issuer.subject
            && issuer.extensions.key_usage.is_none_or(|bits| bits & key_usage::CRL_SIGN != 0)
            && issuer.key.verify(self.algorithm, &self.der[self.tbs.clone()], &self.signature)
    }

    /// When it was issued.
    pub fn this_update(&self) -> Time {
        self.this_update
    }

    /// When the next is due, if it says.
    pub fn next_update(&self) -> Option<Time> {
        self.next_update
    }

    /// The entry of a serial number, if it is revoked.
    pub fn revoked(&self, serial: &[u8]) -> Option<Revoked> {
        self.revoked.iter().find_map(|(s, revoked)| (s == serial).then_some(*revoked))
    }
}
