// SPDX-License-Identifier: MIT
//! Issuing X.509 certificates and certificate requests (RFC 5280, RFC 2986) – kernoid's own: the self-signed
//! certificate of an instance's SAML key, the requests of certificates from an ACME CA, the CAs and keys of digital
//! credentials kernoid certifies itself, and certificates for tests and development. The structures are
//! kernoid-codec's ([`kernoid_codec::x509`]), encoded in DER; keys and signatures are aws-lc-rs's – ECDSA P-256 with
//! SHA-256 or RSA (PKCS #1 v1.5) with SHA-256; for tests also ECDSA P-384 with SHA-384 and Ed25519. Keys are kept as
//! PKCS #8.
//!
//! This builds certificates; it does not check them – [`super::x509`] does, TLS through rustls. What it writes stays
//! byte for byte the same for the same key, serial and input (pinned in
//! `tests/data/certificate`).

use aws_lc_rs::{
    encoding::AsDer,
    rand::{SecureRandom, SystemRandom},
    rsa::KeySize,
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair},
};
use kernoid_codec::{
    der::{Oid, write},
    time::Time,
    x509::{
        self, AlgorithmIdentifier, CertificationRequest, Extension, Name, SubjectPublicKeyInfo, TbsCertificate, ext,
        oid,
    },
};
use zeroize::Zeroizing;

/// Why a key, a certificate or a request could not be made.
#[derive(Debug, thiserror::Error)]
#[error("certificate: {0}")]
pub struct IssueError(String);

fn failed(what: &str) -> impl Fn(&dyn std::fmt::Display) -> IssueError + '_ {
    move |error| IssueError(format!("{what}: {error}"))
}

/// The kinds of key kernoid makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// ECDSA on P-256 with SHA-256 – for TLS and digital credentials.
    EcdsaP256,
    /// RSA with 2048 bits, PKCS #1 v1.5 signatures with SHA-256 – for SAML, which every provider reads.
    Rsa2048,
    /// ECDSA on P-384 with SHA-384 – for tests (SAML providers sign with it).
    EcdsaP384,
    /// Ed25519 – for tests (a key SAML refuses).
    Ed25519,
}

/// A private key with its public part.
pub struct KeyPair {
    algorithm: Algorithm,
    pkcs8: Zeroizing<Vec<u8>>,
    /// `SubjectPublicKeyInfo`, DER.
    public: Vec<u8>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair").field("algorithm", &self.algorithm).finish_non_exhaustive()
    }
}

impl KeyPair {
    /// A new random key.
    pub fn generate(algorithm: Algorithm) -> Result<Self, IssueError> {
        let pkcs8 = match algorithm {
            Algorithm::EcdsaP256 => {
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                    .map_err(|e| failed("making a key")(&e))?
                    .as_ref()
                    .to_vec()
            }
            Algorithm::Rsa2048 => RsaKeyPair::generate(KeySize::Rsa2048)
                .and_then(|key| key.as_der())
                .map_err(|e| failed("making a key")(&e))?
                .as_ref()
                .to_vec(),
            Algorithm::EcdsaP384 => {
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &SystemRandom::new())
                    .map_err(|e| failed("making a key")(&e))?
                    .as_ref()
                    .to_vec()
            }
            Algorithm::Ed25519 => Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|e| failed("making a key")(&e))?
                .as_ref()
                .to_vec(),
        };
        Self::from_pkcs8(&pkcs8)
    }

    /// A key stored as PKCS #8 (DER), of any of the algorithms.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, IssueError> {
        let pkcs8 = Zeroizing::new(der.to_vec());
        for (signing, algorithm) in [
            (&signature::ECDSA_P256_SHA256_ASN1_SIGNING, Algorithm::EcdsaP256),
            (&signature::ECDSA_P384_SHA384_ASN1_SIGNING, Algorithm::EcdsaP384),
        ] {
            if let Ok(key) = EcdsaKeyPair::from_pkcs8(signing, der) {
                let public = key.public_key().as_der().map_err(|e| failed("the public key")(&e))?.as_ref().to_vec();
                return Ok(Self { algorithm, pkcs8, public });
            }
        }
        if let Ok(key) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
            let public = key.public_key().as_der().map_err(|e| failed("the public key")(&e))?.as_ref().to_vec();
            return Ok(Self { algorithm: Algorithm::Ed25519, pkcs8, public });
        }
        let key = RsaKeyPair::from_pkcs8(der).map_err(|e| failed("not a key kernoid uses")(&e))?;
        let public = key.public_key().as_der().map_err(|e| failed("the public key")(&e))?.as_ref().to_vec();
        Ok(Self { algorithm: Algorithm::Rsa2048, pkcs8, public })
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The private key as PKCS #8, DER.
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The private key as PKCS #8 in PEM (`PRIVATE KEY`).
    pub fn pkcs8_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(x509::pem::encode("PRIVATE KEY", &self.pkcs8))
    }

    /// The public key as `SubjectPublicKeyInfo`, DER.
    pub fn public_key_der(&self) -> &[u8] {
        &self.public
    }

    /// The `AlgorithmIdentifier` of this key's signatures.
    pub fn signature_algorithm(&self) -> AlgorithmIdentifier {
        match self.algorithm {
            // ecdsa-with-SHA256 and -SHA384 without parameters (RFC 5758, 3.2).
            Algorithm::EcdsaP256 => AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA256), None),
            Algorithm::EcdsaP384 => AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA384), None),
            // Ed25519's identifier has no parameters (RFC 8410, 3).
            Algorithm::Ed25519 => AlgorithmIdentifier::new(&Oid::new(oid::ED25519), None),
            // RSA's algorithm identifiers carry NULL parameters (RFC 4055, 5).
            Algorithm::Rsa2048 => AlgorithmIdentifier::new(&Oid::new(oid::RSA_SHA256), Some(&write::null())),
        }
    }

    /// Signs `message` as a certificate's or request's signature: ECDSA DER-encoded, RSA PKCS #1 v1.5 with SHA-256.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, IssueError> {
        let rng = SystemRandom::new();
        match self.algorithm {
            Algorithm::EcdsaP256 => {
                let key = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &self.pkcs8)
                    .map_err(|e| failed("the key")(&e))?;
                Ok(key.sign(&rng, message).map_err(|e| failed("signing")(&e))?.as_ref().to_vec())
            }
            Algorithm::EcdsaP384 => {
                let key = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &self.pkcs8)
                    .map_err(|e| failed("the key")(&e))?;
                Ok(key.sign(&rng, message).map_err(|e| failed("signing")(&e))?.as_ref().to_vec())
            }
            Algorithm::Ed25519 => {
                let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&self.pkcs8).map_err(|e| failed("the key")(&e))?;
                Ok(key.sign(message).as_ref().to_vec())
            }
            Algorithm::Rsa2048 => {
                let key = RsaKeyPair::from_pkcs8(&self.pkcs8).map_err(|e| failed("the key")(&e))?;
                let mut out = vec![0; key.public_modulus_len()];
                key.sign(&signature::RSA_PKCS1_SHA256, &rng, message, &mut out).map_err(|e| failed("signing")(&e))?;
                Ok(out)
            }
        }
    }
}

/// What a certificate says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    /// The subject's common name; without one, the first DNS name, or `kernoid`.
    pub common_name: Option<String>,
    /// The names it is for (`subjectAltName`, RFC 5280, 4.2.1.6).
    pub dns_names: Vec<String>,
    /// Whether it may sign certificates (`basicConstraints`, critical).
    pub ca: bool,
    /// For a CA: a `keyUsage` (critical) with `keyCertSign` and `cRLSign`, as RFC 5280, 4.2.1.3 asks of CAs and
    /// checks such as [`super::x509::chain`] require; off for the CAs kernoid's tests made before.
    pub ca_key_usage: bool,
    /// For an end entity that signs: a `basicConstraints` without `cA` and a `keyUsage` of `digitalSignature`, both
    /// critical – as the certificates of issuers and verifiers of digital credentials carry them.
    pub signer: bool,
    /// For a TLS server: an `extKeyUsage` of `serverAuth`, which the checks of some systems (Apple's) ask for.
    pub tls_server: bool,
    /// The beginning of its validity, to the second; before 1970 taken as 1970.
    pub not_before: Time,
    /// The end of its validity, to the second; before 1970 taken as 1970.
    pub not_after: Time,
}

impl Params {
    /// A certificate for `dns_names`, valid from an hour ago for a year.
    pub fn new<Names: IntoIterator<Item = impl Into<String>>>(dns_names: Names) -> Self {
        let now = Time::now().unix();
        Self {
            common_name: None,
            dns_names: dns_names.into_iter().map(Into::into).collect(),
            ca: false,
            ca_key_usage: false,
            signer: false,
            tls_server: false,
            not_before: Time::from_unix(now - 3600),
            not_after: Time::from_unix(now + 365 * 24 * 3600),
        }
    }

    /// A CA named `common_name`, for tests and development.
    pub fn ca(common_name: &str) -> Self {
        Self { common_name: Some(common_name.to_owned()), ca: true, ..Self::new(Vec::<String>::new()) }
    }

    /// A CA named `common_name` with its key usage – for chains checked by RFC 5280's rules (kernoid's own CAs of
    /// digital credentials, KPR 0022, 9.3).
    pub fn authority(common_name: &str) -> Self {
        Self { ca_key_usage: true, ..Self::ca(common_name) }
    }

    fn subject(&self) -> Name {
        let name = self.common_name.as_deref().or(self.dns_names.first().map(String::as_str)).unwrap_or("kernoid");
        common_name(name)
    }

    fn extensions(&self) -> Result<Vec<Extension>, IssueError> {
        let mut extensions = Vec::new();
        if self.ca {
            extensions.push(Extension::new(oid::BASIC_CONSTRAINTS, true, ext::BasicConstraints::write(true, None)));
            if self.ca_key_usage {
                // BIT STRING, one unused bit: keyCertSign (5) and cRLSign (6).
                extensions.push(Extension::new(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x01, 0x06]));
            }
        } else if self.signer {
            extensions.push(Extension::new(oid::BASIC_CONSTRAINTS, true, ext::BasicConstraints::write(false, None)));
            // BIT STRING, seven unused bits: digitalSignature (0).
            extensions.push(Extension::new(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x07, 0x80]));
        }
        if self.tls_server {
            // SEQUENCE of the one purpose id-kp-serverAuth (1.3.6.1.5.5.7.3.1).
            let purposes = vec![0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
            extensions.push(Extension::new(oid::EXT_KEY_USAGE, false, purposes));
        }
        if !self.dns_names.is_empty() {
            extensions.push(alt_names(&self.dns_names)?);
        }
        Ok(extensions)
    }

    /// The certificate of `key`, signed by itself.
    pub fn self_signed(&self, key: &KeyPair) -> Result<Certificate, IssueError> {
        self.signed(key.public_key_der(), self.subject(), key, &serial()?)
    }

    /// The certificate of `key`, signed by `issuer` with its key.
    pub fn signed_by(
        &self,
        key: &KeyPair,
        issuer: &Certificate,
        issuer_key: &KeyPair,
    ) -> Result<Certificate, IssueError> {
        self.signed_for(key.public_key_der(), issuer, issuer_key)
    }

    /// The certificate of a public key alone (`SubjectPublicKeyInfo`, DER) – one whose private key is elsewhere –,
    /// signed by `issuer` with its key.
    pub fn signed_for(
        &self,
        public_key_info: &[u8],
        issuer: &Certificate,
        issuer_key: &KeyPair,
    ) -> Result<Certificate, IssueError> {
        self.signed(public_key_info, issuer.subject.clone(), issuer_key, &serial()?)
    }

    fn signed(
        &self,
        public_key_info: &[u8],
        issuer: Name,
        issuer_key: &KeyPair,
        serial: &[u8],
    ) -> Result<Certificate, IssueError> {
        let subject = self.subject();
        let public_key = SubjectPublicKeyInfo::from_der(public_key_info).map_err(|e| failed("the public key")(&e))?;
        let tbs = TbsCertificate {
            serial: serial.to_vec(),
            signature: issuer_key.signature_algorithm(),
            issuer,
            not_before: time(self.not_before),
            not_after: time(self.not_after),
            subject: subject.clone(),
            public_key,
            extensions: self.extensions()?,
        }
        .to_der();
        let signature = issuer_key.sign(&tbs)?;
        let der = x509::signed(&tbs, &issuer_key.signature_algorithm(), &signature);
        Ok(Certificate { der, subject })
    }
}

/// A certificate kernoid made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    der: Vec<u8>,
    subject: Name,
}

impl Certificate {
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// PEM (`CERTIFICATE`).
    pub fn pem(&self) -> String {
        x509::pem::encode("CERTIFICATE", &self.der)
    }
}

/// A certificate request (PKCS #10, RFC 2986) for `dns_names` with `key`, signed with it, in DER – as ACME's
/// `finalize` takes it (RFC 8555, 7.4): the names in a `subjectAltName` of the requested extensions.
pub fn signing_request(dns_names: &[String], key: &KeyPair) -> Result<Vec<u8>, IssueError> {
    let first = dns_names.first().ok_or_else(|| IssueError("a request needs a name".into()))?;
    let public = SubjectPublicKeyInfo::from_der(key.public_key_der()).map_err(|e| failed("the public key")(&e))?;
    let info = CertificationRequest::info(&common_name(first), &public, &[alt_names(dns_names)?]);
    let signature = key.sign(&info)?;
    Ok(x509::signed(&info, &key.signature_algorithm(), &signature))
}

/// A name of one `commonName` in UTF-8, at most 64 characters (its upper bound, RFC 5280, appendix A.1).
fn common_name(name: &str) -> Name {
    let name: String = name.chars().take(64).collect();
    Name::with_common_name(&name)
}

/// A `subjectAltName` of DNS names – ASCII only (IA5String): A-labels.
fn alt_names(dns_names: &[String]) -> Result<Extension, IssueError> {
    let value = ext::write_dns_names(dns_names).map_err(|e| failed("a DNS name")(&e))?;
    Ok(Extension::new(oid::SUBJECT_ALT_NAME, false, value))
}

/// A random positive serial number of 16 bytes (RFC 5280, 4.1.2.2: at most 20).
fn serial() -> Result<[u8; 16], IssueError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).map_err(|e| failed("a serial number")(&e))?;
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    Ok(bytes)
}

/// A time of a certificate, to the second; before 1970 taken as 1970. kernoid-codec writes it as RFC 5280, 4.1.2.5
/// has it: UTCTime through 2049, GeneralizedTime from 2050 (x509-cert, before 2026-12-20, wrote GeneralizedTime
/// always).
fn time(at: Time) -> Time {
    Time::from_unix(at.unix().max(0))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest;
    use kernoid_codec::{
        der::{self, tag},
        x509::{Certificate as Parsed, CertificationRequest},
    };

    use super::*;

    fn verification(algorithm: Algorithm) -> &'static dyn signature::VerificationAlgorithm {
        match algorithm {
            Algorithm::EcdsaP256 => &signature::ECDSA_P256_SHA256_ASN1,
            Algorithm::Rsa2048 => &signature::RSA_PKCS1_2048_8192_SHA256,
            Algorithm::EcdsaP384 => &signature::ECDSA_P384_SHA384_ASN1,
            Algorithm::Ed25519 => &signature::ED25519,
        }
    }

    fn at(text: &str) -> Time {
        Time::parse_rfc3339(text).unwrap()
    }

    #[test]
    fn certificates_are_well_formed_and_signed() {
        for algorithm in [Algorithm::EcdsaP256, Algorithm::Rsa2048, Algorithm::EcdsaP384, Algorithm::Ed25519] {
            let key = KeyPair::generate(algorithm).unwrap();
            let again = KeyPair::from_pkcs8(key.pkcs8_der()).unwrap();
            assert_eq!((again.algorithm(), again.public_key_der()), (algorithm, key.public_key_der()));
            let params =
                Params { common_name: Some("https://login.firma.de/saml".into()), ..Params::new(["a.example"]) };
            let made = params.self_signed(&key).unwrap();
            let parsed = Parsed::read(made.der()).unwrap();
            assert_eq!(parsed.subject().to_string(), "CN=https://login.firma.de/saml");
            assert_eq!(parsed.issuer(), parsed.subject());
            assert_eq!(parsed.not_after().unix(), params.not_after.unix());
            assert_eq!(parsed.public_key().as_der(), key.public_key_der());
            // The signature checks with the public key.
            assert_eq!(parsed.signature_algorithm(), &key.signature_algorithm());
            signature::UnparsedPublicKey::new(verification(algorithm), parsed.public_key().key())
                .verify(parsed.tbs(), parsed.signature())
                .unwrap();
            assert!(made.pem().starts_with("-----BEGIN CERTIFICATE-----\n"));
        }
    }

    #[test]
    fn a_chain_of_an_authority_is_checked_by_x509() {
        use crate::pki::x509::{self as check, ChainError};
        let ca_key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
        let ca = Params::authority("kernoid test CA").self_signed(&ca_key).unwrap();
        let key = KeyPair::generate(Algorithm::EcdsaP384).unwrap();
        let leaf = Params { signer: true, ..Params::new(["verifier.example"]) }.signed_by(&key, &ca, &ca_key).unwrap();
        let anchor = check::Certificate::read(ca.der()).unwrap();
        let read = check::Certificate::read(leaf.der()).unwrap();
        assert_eq!(read.extensions().basic_constraints, Some((false, None)));
        assert_eq!(read.extensions().key_usage, Some(check::key_usage::DIGITAL_SIGNATURE));
        let chain = check::chain(&read, &[], std::slice::from_ref(&anchor), Time::now()).unwrap();
        assert_eq!(chain.len(), 2);
        // A CA without its key usage may not sign certificates.
        let bare = check::Certificate::read(Params::ca("bare").self_signed(&ca_key).unwrap().der()).unwrap();
        let read = check::Certificate::read(
            Params::new(["x.example"])
                .signed_for(key.public_key_der(), &Params::ca("bare").self_signed(&ca_key).unwrap(), &ca_key)
                .unwrap()
                .der(),
        )
        .unwrap();
        assert!(matches!(check::chain(&read, &[], &[bare], Time::now()), Err(ChainError::NotCa(_))));
        // Only a public key, not a key pair, for the leaf.
        assert!(Params::new(["x.example"]).signed_for(b"not a key", &ca, &ca_key).is_err());
    }

    #[test]
    fn a_signing_request_names_the_domains_and_is_signed() {
        let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
        let names = vec!["login.firma.de".to_owned(), "www.firma.de".to_owned()];
        let der = signing_request(&names, &key).unwrap();
        let request = CertificationRequest::read(&der).unwrap();
        assert_eq!(request.subject().to_string(), "CN=login.firma.de");
        assert_eq!(request.public_key().as_der(), key.public_key_der());
        let alt = ext::subject_alt_names(&request.extensions()[0].value).unwrap();
        assert_eq!(alt, [ext::GeneralName::Dns("login.firma.de".into()), ext::GeneralName::Dns("www.firma.de".into())]);
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, request.public_key().key())
            .verify(request.info_der(), request.signature())
            .unwrap();
        assert!(signing_request(&["bücher.example".to_owned()], &key).is_err(), "A-labels only");
        assert!(signing_request(&[], &key).is_err(), "a name at least");
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/data/certificate/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn sha256(bytes: &[u8]) -> String {
        digest::digest(&digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// `value` with every GeneralizedTime before 2050 as UTCTime: x509-cert wrote GeneralizedTime always, RFC 5280,
    /// 4.1.2.5 wants UTCTime through 2049 – the one difference from what kernoid wrote before.
    fn with_utc_times(value: &[u8]) -> Vec<u8> {
        let tlv = der::parse(value).unwrap();
        if tlv.tag == tag::GENERALIZED_TIME {
            return write::certificate_time(tlv.time().unwrap());
        }
        if tlv.is_constructed() && matches!(tlv.tag, tag::SEQUENCE | 0xa0..=0xa3) {
            let inner: Vec<Vec<u8>> =
                tlv.contents().unwrap().all().unwrap().iter().map(|t| with_utc_times(t.raw)).collect();
            return write::tlv(tlv.tag, &inner.concat());
        }
        tlv.raw.to_vec()
    }

    const SERIAL: [u8; 16] =
        [0x41, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10];

    /// The certificates and requests of `tests/data/certificate` were made with
    /// x509-cert 0.2.5 (keys, serials and times fixed); kernoid's own encoding gives the same bytes, but for the times.
    #[test]
    fn what_x509_cert_made_is_made_again() {
        let names = vec!["login.firma.de".to_owned(), "www.firma.de".to_owned()];
        for (name, algorithm) in [
            ("ed25519", Algorithm::Ed25519),
            ("rsa", Algorithm::Rsa2048),
            ("p256", Algorithm::EcdsaP256),
            ("p384", Algorithm::EcdsaP384),
        ] {
            let key = KeyPair::from_pkcs8(&fixture(&format!("{name}.pk8"))).unwrap();
            assert_eq!(key.algorithm(), algorithm);
            let params = Params {
                common_name: Some("https://login.firma.de/saml".into()),
                dns_names: vec!["a.example".into()],
                ca: false,
                ca_key_usage: false,
                signer: false,
                tls_server: false,
                not_before: at("2026-12-20T10:11:12Z"),
                not_after: at("2027-12-20T10:11:12Z"),
            };
            let made = params.signed(key.public_key_der(), params.subject(), &key, &SERIAL).unwrap();
            let old = Parsed::read(&fixture(&format!("{name}-self.der"))).unwrap();
            let new = Parsed::read(made.der()).unwrap();
            assert_eq!(new.tbs(), with_utc_times(old.tbs()), "{name}");
            // Requests carry no times: byte for byte – whole where the signature is deterministic.
            let request = signing_request(&names, &key).unwrap();
            let old = fixture(&format!("{name}-csr.der"));
            if matches!(algorithm, Algorithm::Ed25519 | Algorithm::Rsa2048) {
                assert_eq!(request, old, "{name}");
            } else {
                let info = |der: &[u8]| CertificationRequest::read(der).unwrap().info_der().to_vec();
                assert_eq!(info(&request), info(&old), "{name}");
            }
        }
        // A CA into 2050 and a leaf it signs.
        let ca_key = KeyPair::from_pkcs8(&fixture("ed25519.pk8")).unwrap();
        let ca_params = Params {
            not_before: at("2049-12-31T23:59:59Z"),
            not_after: at("2050-01-01T00:00:00Z"),
            ..Params::ca("kernoid test CA")
        };
        let ca = ca_params.signed(ca_key.public_key_der(), ca_params.subject(), &ca_key, &[0x01]).unwrap();
        assert_eq!(
            Parsed::read(ca.der()).unwrap().tbs(),
            with_utc_times(Parsed::read(&fixture("ca.der")).unwrap().tbs())
        );
        let leaf_key = KeyPair::from_pkcs8(&fixture("rsa.pk8")).unwrap();
        let mut leaf_params = Params::new(["mail.firma.example", "smtp.firma.example"]);
        leaf_params.not_before = at("2026-01-01T00:00:00Z");
        leaf_params.not_after = at("2026-04-01T00:00:00Z");
        let leaf =
            leaf_params.signed(leaf_key.public_key_der(), ca.subject.clone(), &ca_key, &[0xff, 0x00, 0x80]).unwrap();
        let old = fixture("leaf.der");
        assert_eq!(Parsed::read(leaf.der()).unwrap().tbs(), with_utc_times(Parsed::read(&old).unwrap().tbs()));
    }

    /// What `kernoid_accounts::certificate` wrote on 2026-12-20, before it moved here: the SHA-256 of the
    /// to-be-signed part and – where the signature is deterministic (Ed25519, RSA PKCS #1 v1.5) – of the whole.
    #[test]
    fn what_kernoid_accounts_made_is_made_again() {
        type Pins = [(&'static str, &'static str, &'static str); 3];
        let pins: [(&str, Pins, (&str, &str), &str); 4] = [
            (
                "ed25519",
                [
                    (
                        "leaf",
                        "9afe6fa7b33b435411e8e7d6a77ea3ad108dfd2d8385a366147fe3198d93c002",
                        "53cec7797cebd708437fb4f7f8c8bc61e09fcf1ec267067c835236524321ce10",
                    ),
                    (
                        "ca",
                        "15f8d46244926388a3e58b3fcd768323aa1295a2ccc9271e852d5944222a5b7d",
                        "d8058c3c7f9f4249ac3cc907a0a69af4d4e51682e205af1a84baceaf0147dbf4",
                    ),
                    (
                        "authority",
                        "f41e27aa13693ec4da9c15fcecfde1926dcdf61861ecafb04f5b0f8b876e0ddc",
                        "39969c48cd8000206ba6fdfce84dca31ad7bee8e3c84ec152a1bb44055f21248",
                    ),
                ],
                (
                    "ae04acd745b25a6b48a9a73d71872a2291bad6b037a43b3c9e9237c1fcfc8c70",
                    "bc5188e45ea7ebbb8dc153795d9f87755c38e9a65a7ce1a4e69983c7ff96419a",
                ),
                "01b72017570d7471a6c7430ba5bafb4fb2915c48a02af7b6fa4e4020d36c68e6",
            ),
            (
                "rsa",
                [
                    (
                        "leaf",
                        "a4e3b29b321b50c08d3794835a5230dadbce38ae6d6a110c8cac4872d934ce15",
                        "de044d1bf720fd90e1cd0c503e14cc394d8394e1b538894e7b36bf8776d61c27",
                    ),
                    (
                        "ca",
                        "b2c6b467118c576369796b57c141998a746f892cfa37629e82235e446c039223",
                        "7f08603807cf802dac0e6104c0da46b75e6bf9ef0f86d83b118506e34f7a05e9",
                    ),
                    (
                        "authority",
                        "03cdfec816cca088bb1c222902af083cd6955288321d46f0adf2823ff1d0e2e5",
                        "c170e9f516bd8c411910969ac112978cc4f43e9f19775a85204d97a2451aa5e2",
                    ),
                ],
                (
                    "aa9c60b18c8470098cae4568c197a06e55237d1068031d512a6ac64f5530f4cd",
                    "91043a96af120df8339b674255c2ad779e2eb6457e2ea99ccb8ca3078a0d5e79",
                ),
                "73d6b3f59b2920a2907c29f8f38bc2929d3a331ffcc55c4c4f6f828d2b597477",
            ),
            (
                "p256",
                [
                    ("leaf", "89ce688d13c07a1994d6165d015afea7c8821fe2670933fd0ea0fa4f05d09589", ""),
                    ("ca", "102e60b4be0281727714c8831f55ba68a587484db957d7956d8356dcd360bd97", ""),
                    ("authority", "a19c1bf92eef067c50598906c6dd48312c2d973d918294e0581c68532e7f28df", ""),
                ],
                ("6026166f4d7fd38d6eb7024cdfaf5d9350447e7e4f626401085167bf1a798a93", ""),
                "bdf84bac380ac64879367af0046ce9e2700c8a5132b4ff706ef8a9d602d21b5f",
            ),
            (
                "p384",
                [
                    ("leaf", "b78ab5337b2b9f147b029aba607bb016ae9d3d1d66d4e4feb0b160c076cef51a", ""),
                    ("ca", "00f412fc8f6867055d02d7bda0a128615fa833b83575a2534521c44f334601a2", ""),
                    ("authority", "cd9724f0ef95e8b16f3ca1374afb034894f04e13c5a45f194691f9536a7bf7b2", ""),
                ],
                ("33c34649c6dedfef451484e51c4185b626df43962d9604c0ff20bab8311c3f18", ""),
                "437fd63169e5b00d5b8d0d73ddebad63f6e6ff3e7dd9e6a60004e336d33a2e46",
            ),
        ];
        let names = vec!["login.firma.de".to_owned(), "www.firma.de".to_owned()];
        for (name, certificates, (request_info, request_der), spki) in pins {
            let key = KeyPair::from_pkcs8(&fixture(&format!("{name}.pk8"))).unwrap();
            assert_eq!(sha256(key.public_key_der()), spki, "{name}");
            for (label, tbs, whole) in certificates {
                let params = match label {
                    "leaf" => Params {
                        common_name: Some("https://login.firma.de/saml".into()),
                        dns_names: vec!["a.example".into(), "b.example".into()],
                        ca: false,
                        ca_key_usage: false,
                        signer: false,
                        tls_server: false,
                        not_before: at("2026-12-20T10:11:12Z"),
                        not_after: at("2051-12-20T10:11:12Z"),
                    },
                    "ca" => Params {
                        not_before: at("2026-12-20T10:11:12Z"),
                        not_after: at("2027-12-20T10:11:12Z"),
                        ..Params::ca("kernoid test CA")
                    },
                    _ => Params {
                        // Before 1970: taken as 1970.
                        not_before: at("1969-12-20T10:11:12Z"),
                        not_after: at("2027-12-20T10:11:12Z"),
                        ..Params::authority(
                            "a very long common name that goes on and on beyond sixty-four characters, cut",
                        )
                    },
                };
                let made = params.signed(key.public_key_der(), params.subject(), &key, &SERIAL).unwrap();
                assert_eq!(sha256(Parsed::read(made.der()).unwrap().tbs()), tbs, "{name} {label}");
                if !whole.is_empty() {
                    assert_eq!(sha256(made.der()), whole, "{name} {label}");
                }
            }
            let request = signing_request(&names, &key).unwrap();
            assert_eq!(sha256(CertificationRequest::read(&request).unwrap().info_der()), request_info, "{name}");
            if !request_der.is_empty() {
                assert_eq!(sha256(&request), request_der, "{name}");
            }
        }
        let ca_key = KeyPair::from_pkcs8(&fixture("p256.pk8")).unwrap();
        let ca = Params {
            not_before: at("2026-12-20T10:11:12Z"),
            not_after: at("2027-12-20T10:11:12Z"),
            ..Params::authority("CA")
        }
        .signed(ca_key.public_key_der(), common_name("CA"), &ca_key, &[1])
        .unwrap();
        let key = KeyPair::from_pkcs8(&fixture("rsa.pk8")).unwrap();
        let params = Params {
            not_before: at("2026-12-20T10:11:12Z"),
            not_after: at("2027-12-20T10:11:12Z"),
            ..Params::new(["mail.firma.example"])
        };
        let leaf = params.signed(key.public_key_der(), ca.subject.clone(), &ca_key, &[0xff, 0x00, 0x80]).unwrap();
        assert_eq!(
            sha256(Parsed::read(leaf.der()).unwrap().tbs()),
            "02904f37c1a16a78b6719f7d19c439484d03c05545899c8c8827ef2d58ef5023"
        );
    }

    /// The certificates of kernoid-credentials' test CA, as it wrote them itself before 2026-12-20 – the
    /// extensions of a CA with its key usage and of a signing leaf – are what `authority` and `signer` write.
    #[test]
    fn what_the_test_ca_of_credentials_made_is_made_again() {
        let ca_key = KeyPair::from_pkcs8(&fixture("p256.pk8")).unwrap();
        let leaf_key = KeyPair::from_pkcs8(&fixture("p384.pk8")).unwrap();
        let spki = SubjectPublicKeyInfo::from_der(leaf_key.public_key_der()).unwrap();
        let (not_before, not_after) = (Time::from_unix(1_577_836_800), Time::from_unix(3_786_912_000));
        let ecdsa = AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA256), None);
        let ca_name = Name::with_common_name("Access CA");
        // The old code, as it was.
        let old_ca = TbsCertificate {
            serial: vec![1],
            signature: ecdsa.clone(),
            issuer: ca_name.clone(),
            not_before,
            not_after,
            subject: ca_name.clone(),
            public_key: SubjectPublicKeyInfo::from_der(ca_key.public_key_der()).unwrap(),
            extensions: vec![
                Extension::new(oid::BASIC_CONSTRAINTS, true, x509::ext::BasicConstraints::write(true, None)),
                Extension::new(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x01, 0x06]),
            ],
        }
        .to_der();
        let old_leaf = TbsCertificate {
            serial: vec![2],
            signature: ecdsa,
            issuer: ca_name.clone(),
            not_before,
            not_after,
            subject: Name::with_common_name("Verifier"),
            public_key: spki,
            extensions: vec![
                Extension::new(oid::BASIC_CONSTRAINTS, true, write::sequence(&[])),
                Extension::new(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x07, 0x80]),
                Extension::new(
                    oid::SUBJECT_ALT_NAME,
                    false,
                    x509::ext::write_dns_names(&["verifier.example"]).unwrap(),
                ),
            ],
        }
        .to_der();
        // The same through `Params`.
        let ca_params = Params { not_before, not_after, ..Params::authority("Access CA") };
        let ca = ca_params.signed(ca_key.public_key_der(), ca_params.subject(), &ca_key, &[1]).unwrap();
        assert_eq!(Parsed::read(ca.der()).unwrap().tbs(), old_ca);
        let leaf_params = Params {
            common_name: Some("Verifier".into()),
            signer: true,
            not_before,
            not_after,
            ..Params::new(["verifier.example"])
        };
        let leaf = leaf_params.signed(leaf_key.public_key_der(), ca.subject.clone(), &ca_key, &[2]).unwrap();
        assert_eq!(Parsed::read(leaf.der()).unwrap().tbs(), old_leaf);
    }
}
