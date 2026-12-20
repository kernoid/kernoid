// SPDX-License-Identifier: AGPL-3.0-or-later
//! X.509 certificates and certificate requests that kernoid makes itself (RFC 5280, RFC 2986): the self-signed
//! certificate of an instance's SAML key, the requests of certificates from an ACME CA, and certificates for tests and
//! development. The structures are kernoid-codec's (`kernoid_codec::x509`), encoded in DER; keys and signatures are
//! aws-lc-rs's – ECDSA P-256 with SHA-256 or RSA (PKCS #1 v1.5) with SHA-256; for tests also ECDSA P-384 with SHA-384
//! and Ed25519. Keys are kept as PKCS #8.
//!
//! This builds certificates; it does not read or check them – TLS checks them through rustls, SAML through
//! `kernoid_passport::saml::keys`.

use aws_lc_rs::{
    encoding::AsDer,
    rand::SystemRandom,
    rsa::KeySize,
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair},
};
use jiff::{SignedDuration, Timestamp};
use kernoid_codec::{
    der::{Oid, write},
    time::Time,
    x509::{
        self, AlgorithmIdentifier, CertificationRequest, Extension, Name, SubjectPublicKeyInfo, TbsCertificate, ext,
        oid,
    },
};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error("certificate: {0}")]
pub struct CertificateError(String);

fn failed(what: &str) -> impl Fn(&dyn std::fmt::Display) -> CertificateError + '_ {
    move |error| CertificateError(format!("{what}: {error}"))
}

/// The kinds of key kernoid makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// ECDSA on P-256 with SHA-256 – for TLS.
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
    pub fn generate(algorithm: Algorithm) -> Result<Self, CertificateError> {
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
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, CertificateError> {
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

    fn signature_algorithm(&self) -> AlgorithmIdentifier {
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

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CertificateError> {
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

    fn subject_public_key_info(&self) -> Result<SubjectPublicKeyInfo, CertificateError> {
        SubjectPublicKeyInfo::from_der(&self.public).map_err(|e| failed("the public key")(&e))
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
    /// X.509 checks such as kernoid-proof's require; off for the CAs kernoid's tests made before.
    pub ca_key_usage: bool,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
}

impl Params {
    /// A certificate for `dns_names`, valid from an hour ago for a year.
    pub fn new<Names: IntoIterator<Item = impl Into<String>>>(dns_names: Names) -> Self {
        let now = Timestamp::now();
        Self {
            common_name: None,
            dns_names: dns_names.into_iter().map(Into::into).collect(),
            ca: false,
            ca_key_usage: false,
            not_before: now - SignedDuration::from_hours(1),
            not_after: now + SignedDuration::from_hours(24 * 365),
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

    fn extensions(&self) -> Result<Vec<Extension>, CertificateError> {
        let mut extensions = Vec::new();
        if self.ca {
            extensions.push(Extension::new(oid::BASIC_CONSTRAINTS, true, ext::BasicConstraints::write(true, None)));
            if self.ca_key_usage {
                // BIT STRING, one unused bit: keyCertSign (5) and cRLSign (6).
                extensions.push(Extension::new(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x01, 0x06]));
            }
        }
        if !self.dns_names.is_empty() {
            extensions.push(alt_names(&self.dns_names)?);
        }
        Ok(extensions)
    }

    /// The certificate of `key`, signed by itself.
    pub fn self_signed(&self, key: &KeyPair) -> Result<Certificate, CertificateError> {
        self.signed(key, self.subject(), key, &serial()?)
    }

    /// The certificate of `key`, signed by `issuer` with its key.
    pub fn signed_by(
        &self,
        key: &KeyPair,
        issuer: &Certificate,
        issuer_key: &KeyPair,
    ) -> Result<Certificate, CertificateError> {
        self.signed(key, issuer.subject.clone(), issuer_key, &serial()?)
    }

    fn signed(
        &self,
        key: &KeyPair,
        issuer: Name,
        issuer_key: &KeyPair,
        serial: &[u8],
    ) -> Result<Certificate, CertificateError> {
        let subject = self.subject();
        let tbs = TbsCertificate {
            serial: serial.to_vec(),
            signature: issuer_key.signature_algorithm(),
            issuer,
            not_before: time(self.not_before),
            not_after: time(self.not_after),
            subject: subject.clone(),
            public_key: key.subject_public_key_info()?,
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
pub fn signing_request(dns_names: &[String], key: &KeyPair) -> Result<Vec<u8>, CertificateError> {
    let first = dns_names.first().ok_or_else(|| CertificateError("a request needs a name".into()))?;
    let info =
        CertificationRequest::info(&common_name(first), &key.subject_public_key_info()?, &[alt_names(dns_names)?]);
    let signature = key.sign(&info)?;
    Ok(x509::signed(&info, &key.signature_algorithm(), &signature))
}

/// A name of one `commonName` in UTF-8, at most 64 characters (its upper bound, RFC 5280, appendix A.1).
fn common_name(name: &str) -> Name {
    let name: String = name.chars().take(64).collect();
    Name::with_common_name(&name)
}

/// A `subjectAltName` of DNS names – ASCII only (IA5String): A-labels.
fn alt_names(dns_names: &[String]) -> Result<Extension, CertificateError> {
    let value = ext::write_dns_names(dns_names).map_err(|e| failed("a DNS name")(&e))?;
    Ok(Extension::new(oid::SUBJECT_ALT_NAME, false, value))
}

/// A random positive serial number of 16 bytes (RFC 5280, 4.1.2.2: at most 20).
fn serial() -> Result<[u8; 16], CertificateError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| failed("a serial number")(&e))?;
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    Ok(bytes)
}

/// A time of a certificate, to the second; before 1970 taken as 1970. kernoid-codec writes it as RFC 5280, 4.1.2.5
/// has it: UTCTime through 2049, GeneralizedTime from 2050 (x509-cert, before 2026-12-20, wrote GeneralizedTime
/// always).
fn time(at: Timestamp) -> Time {
    Time::from_unix(at.as_second().max(0))
}

#[cfg(test)]
mod tests {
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
            assert_eq!(parsed.not_after().unix(), params.not_after.as_second());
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
    fn a_certificate_signed_by_a_ca_is_trusted_by_rustls() {
        let ca_key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
        let ca = Params::ca("kernoid test CA").self_signed(&ca_key).unwrap();
        let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
        let leaf = Params::new(["mail.firma.example"]).signed_by(&key, &ca, &ca_key).unwrap();
        let parsed = Parsed::read(leaf.der()).unwrap();
        assert_eq!(parsed.issuer().to_string(), "CN=kernoid test CA");
        // The chain as a TLS client checks it: rustls's verifier with the CA as the only root.
        use rustls::{client::danger::ServerCertVerifier, pki_types::CertificateDer};
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.der().to_vec())).unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            rustls::client::WebPkiServerVerifier::builder_with_provider(roots.into(), provider).build().unwrap();
        let name = rustls::pki_types::ServerName::try_from("mail.firma.example").unwrap();
        let now = rustls::pki_types::UnixTime::now();
        verifier.verify_server_cert(&CertificateDer::from(leaf.der().to_vec()), &[], &name, &[], now).unwrap();
        let other = rustls::pki_types::ServerName::try_from("other.example").unwrap();
        assert!(
            verifier.verify_server_cert(&CertificateDer::from(leaf.der().to_vec()), &[], &other, &[], now).is_err()
        );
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
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/data/certificate/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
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

    /// The certificates and requests of `tests/data/certificate` were made by this module with x509-cert 0.2.5 (keys,
    /// serials and times fixed); kernoid's own encoding gives the same bytes, but for the times.
    #[test]
    fn what_x509_cert_made_is_made_again() {
        let at = |s: &str| s.parse::<Timestamp>().unwrap();
        let serial = [0x41, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10];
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
                not_before: at("2026-12-20T10:11:12Z"),
                not_after: at("2027-12-20T10:11:12Z"),
            };
            let made = params.signed(&key, params.subject(), &key, &serial).unwrap();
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
        let ca = ca_params.signed(&ca_key, ca_params.subject(), &ca_key, &[0x01]).unwrap();
        assert_eq!(
            Parsed::read(ca.der()).unwrap().tbs(),
            with_utc_times(Parsed::read(&fixture("ca.der")).unwrap().tbs())
        );
        let leaf_key = KeyPair::from_pkcs8(&fixture("rsa.pk8")).unwrap();
        let mut leaf_params = Params::new(["mail.firma.example", "smtp.firma.example"]);
        leaf_params.not_before = at("2026-01-01T00:00:00Z");
        leaf_params.not_after = at("2026-04-01T00:00:00Z");
        let leaf = leaf_params.signed(&leaf_key, ca.subject.clone(), &ca_key, &[0xff, 0x00, 0x80]).unwrap();
        let old = fixture("leaf.der");
        assert_eq!(Parsed::read(leaf.der()).unwrap().tbs(), with_utc_times(Parsed::read(&old).unwrap().tbs()));
    }
}
