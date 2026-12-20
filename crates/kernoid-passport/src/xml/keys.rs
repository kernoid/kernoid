// SPDX-License-Identifier: AGPL-3.0-or-later
//! Keys of SAML signatures: a provider's certificate (X.509 through `kernoid_codec::x509`, only its public key is used – kernoid
//! trusts the certificates an administrator configured, not who issued them), the algorithms of the strict profile,
//! and signing with a PKCS #8 key. What is SAML's own here is the profile – the algorithm URIs and which keys it
//! takes; the keys, their checks and the signatures are kernoid-crypt's (`kernoid_crypt::jose`'s keys, through
//! aws-lc-rs): a certificate's key read by `PublicKey::from_spki`, signatures checked by `PublicKey::verify_fixed`.
//!
//! RSA keys must have 2048 to 8192 bits (PKCS #1 v1.5 signatures; RSASSA-PSS only for trusted lists); ECDSA keys are P-256, P-384 or P-521. XML
//! signatures carry ECDSA values as `r || s` (XML Signature 1.1, 6.4.3), which is what [`SigningKey`] writes and
//! [`PublicKey::verify`] reads – for the HTTP-Redirect binding too, whose signatures use the same algorithm URIs.

use kernoid_codec::x509::Certificate;
use kernoid_crypt::{
    jose::{self, Algorithm},
    pki::x509::{self as pki, Hash},
};

use super::XmlError;

/// A signature algorithm of the profile, by its XML Signature URI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    RsaSha256,
    RsaSha384,
    RsaSha512,
    EcdsaSha256,
    EcdsaSha384,
    /// Only in the HTTP-Redirect binding, as before.
    EcdsaSha512,
    /// RSASSA-PSS with MGF1 of the same hash and a salt as long as the hash (RFC 6931, 2.3.10) – only in trusted
    /// lists ([`SignatureAlgorithm::for_trusted_list`]); SAML's profile does not take it.
    RsaPssSha256,
    RsaPssSha384,
    RsaPssSha512,
}

impl SignatureAlgorithm {
    pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    pub const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    pub const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
    pub const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    pub const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
    pub const ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
    pub const RSA_PSS_SHA256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
    pub const RSA_PSS_SHA384: &str = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1";
    pub const RSA_PSS_SHA512: &str = "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1";

    /// The algorithm of a URI kernoid accepts in the HTTP-Redirect binding: RSA or ECDSA with SHA-256 or more.
    pub fn for_redirect(uri: &str) -> Option<Self> {
        Some(match uri {
            Self::RSA_SHA256 => Self::RsaSha256,
            Self::RSA_SHA384 => Self::RsaSha384,
            Self::RSA_SHA512 => Self::RsaSha512,
            Self::ECDSA_SHA256 => Self::EcdsaSha256,
            Self::ECDSA_SHA384 => Self::EcdsaSha384,
            Self::ECDSA_SHA512 => Self::EcdsaSha512,
            _ => return None,
        })
    }

    /// The algorithm of a URI kernoid accepts in an XML signature: RSA with SHA-256, -384 or -512, ECDSA with SHA-256
    /// or -384. SHA-1, DSA and HMAC are refused.
    pub fn for_xml(uri: &str) -> Option<Self> {
        Self::for_redirect(uri).filter(|algorithm| *algorithm != Self::EcdsaSha512)
    }

    /// The algorithm of a URI kernoid accepts in a trusted list's XAdES signature: those of [`Self::for_xml`] and
    /// RSASSA-PSS with SHA-256, -384 or -512 by RFC 6931's URIs, whose parameters are fixed – MGF1 with the same hash,
    /// a salt as long as the hash (ETSI TS 119 612, 5.7.1 asks for the algorithms of ETSI TS 119 312, which has
    /// RSA-PSS). The URI of RFC 9231 with explicit `RSAPSSParams` is refused.
    pub fn for_trusted_list(uri: &str) -> Option<Self> {
        Some(match uri {
            Self::RSA_PSS_SHA256 => Self::RsaPssSha256,
            Self::RSA_PSS_SHA384 => Self::RsaPssSha384,
            Self::RSA_PSS_SHA512 => Self::RsaPssSha512,
            _ => return Self::for_xml(uri),
        })
    }

    pub fn uri(self) -> &'static str {
        match self {
            Self::RsaSha256 => Self::RSA_SHA256,
            Self::RsaSha384 => Self::RSA_SHA384,
            Self::RsaSha512 => Self::RSA_SHA512,
            Self::EcdsaSha256 => Self::ECDSA_SHA256,
            Self::EcdsaSha384 => Self::ECDSA_SHA384,
            Self::EcdsaSha512 => Self::ECDSA_SHA512,
            Self::RsaPssSha256 => Self::RSA_PSS_SHA256,
            Self::RsaPssSha384 => Self::RSA_PSS_SHA384,
            Self::RsaPssSha512 => Self::RSA_PSS_SHA512,
        }
    }
}

/// The public key of a certificate.
#[derive(Debug, Clone)]
pub struct PublicKey {
    key: jose::PublicKey,
    /// SubjectPublicKeyInfo, DER.
    spki: Vec<u8>,
}

impl PublicKey {
    /// The public key of an X.509 certificate (DER): RSA or ECDSA on P-256, P-384 or P-521.
    pub fn from_certificate(der: &[u8]) -> Result<Self, XmlError> {
        let certificate = Certificate::read(der).map_err(|e| XmlError(format!("not an X.509 certificate: {e}")))?;
        let spki = certificate.public_key().as_der().to_vec();
        // Refuse at once what a signature would be refused for later (RSA outside 2048 to 8192 bits, points not on
        // the curve, other curves).
        let key = jose::PublicKey::from_spki(&spki)
            .map_err(|e| XmlError(format!("the certificate's key is not usable: {e}")))?;
        if matches!(key, jose::PublicKey::Ed25519(_)) {
            return Err(XmlError("the certificate's key is neither RSA nor ECDSA".into()));
        }
        Ok(Self { key, spki })
    }

    /// The SubjectPublicKeyInfo (DER).
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// Whether `signature` over `message` verifies with this key and `algorithm`; an algorithm of the other key type
    /// does not.
    pub fn verify(&self, algorithm: SignatureAlgorithm, message: &[u8], value: &[u8]) -> bool {
        use SignatureAlgorithm::*;
        let algorithm = match algorithm {
            RsaSha256 => pki::SignatureAlgorithm::RsaPkcs1(Hash::Sha256),
            RsaSha384 => pki::SignatureAlgorithm::RsaPkcs1(Hash::Sha384),
            RsaSha512 => pki::SignatureAlgorithm::RsaPkcs1(Hash::Sha512),
            EcdsaSha256 => pki::SignatureAlgorithm::Ecdsa(Hash::Sha256),
            EcdsaSha384 => pki::SignatureAlgorithm::Ecdsa(Hash::Sha384),
            EcdsaSha512 => pki::SignatureAlgorithm::Ecdsa(Hash::Sha512),
            RsaPssSha256 => pki::SignatureAlgorithm::RsaPss(Hash::Sha256),
            RsaPssSha384 => pki::SignatureAlgorithm::RsaPss(Hash::Sha384),
            RsaPssSha512 => pki::SignatureAlgorithm::RsaPss(Hash::Sha512),
        };
        self.key.verify_fixed(algorithm, message, value).is_ok()
    }
}

/// A private key that signs: RSA (RSA-SHA256) or ECDSA on P-256 (ECDSA-SHA256) or P-384 (ECDSA-SHA384), from PKCS #8.
pub struct SigningKey {
    key: jose::SigningKey,
    algorithm: SignatureAlgorithm,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey").field("algorithm", &self.algorithm()).finish_non_exhaustive()
    }
}

impl SigningKey {
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, XmlError> {
        let refused = || XmlError("not a usable PKCS #8 key (RSA, or ECDSA on P-256 or P-384)".into());
        let key = jose::SigningKey::from_pkcs8(der).map_err(|_| refused())?;
        let algorithm = match key.algorithm() {
            Algorithm::Rs256 => SignatureAlgorithm::RsaSha256,
            Algorithm::Es256 => SignatureAlgorithm::EcdsaSha256,
            Algorithm::Es384 => SignatureAlgorithm::EcdsaSha384,
            _ => return Err(refused()),
        };
        Ok(Self { key, algorithm })
    }

    /// The algorithm the key signs with.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Signs `message`: RSA PKCS #1 v1.5 with SHA-256, ECDSA as `r || s`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, XmlError> {
        Ok(self.key.sign(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};

    fn certificate(algorithm: Algorithm) -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate(algorithm).unwrap();
        let certificate = Params::new(["idp.example"]).self_signed(&key).unwrap();
        (certificate.der().to_vec(), key.pkcs8_der().to_vec())
    }

    #[test]
    fn rsa_and_ecdsa_round_trips() {
        for algorithm in [Algorithm::EcdsaP256, Algorithm::EcdsaP384] {
            let (certificate, private) = certificate(algorithm);
            let public = PublicKey::from_certificate(&certificate).unwrap();
            let signer = SigningKey::from_pkcs8(&private).unwrap();
            let value = signer.sign(b"message").unwrap();
            assert!(public.verify(signer.algorithm(), b"message", &value));
            assert!(!public.verify(signer.algorithm(), b"massage", &value));
            assert!(!public.verify(SignatureAlgorithm::RsaSha256, b"message", &value));
        }
        let (certificate, private) = certificate(Algorithm::Rsa2048);
        let public = PublicKey::from_certificate(&certificate).unwrap();
        let signer = SigningKey::from_pkcs8(&private).unwrap();
        let value = signer.sign(b"message").unwrap();
        assert_eq!(signer.algorithm(), SignatureAlgorithm::RsaSha256);
        assert!(public.verify(SignatureAlgorithm::RsaSha256, b"message", &value));
        assert!(!public.verify(SignatureAlgorithm::RsaSha384, b"message", &value));
        assert!(!public.verify(SignatureAlgorithm::EcdsaSha256, b"message", &value));
    }

    #[test]
    fn what_is_not_a_certificate_is_refused() {
        assert!(PublicKey::from_certificate(b"no").is_err());
        let (_, private) = certificate(Algorithm::Ed25519);
        assert!(SigningKey::from_pkcs8(&private).is_err());
        let (certificate, _) = certificate(Algorithm::Ed25519);
        assert!(PublicKey::from_certificate(&certificate).unwrap_err().to_string().contains("neither RSA nor ECDSA"));
    }

    #[test]
    fn only_strong_algorithms_are_accepted() {
        for refused in [
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
            "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1",
            "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
        ] {
            assert_eq!(SignatureAlgorithm::for_xml(refused), None);
            assert_eq!(SignatureAlgorithm::for_redirect(refused), None);
        }
        assert_eq!(SignatureAlgorithm::for_xml(SignatureAlgorithm::ECDSA_SHA512), None);
        // RSA-PSS only in trusted lists, only with RFC 6931's fixed parameters.
        assert_eq!(
            SignatureAlgorithm::for_trusted_list(SignatureAlgorithm::RSA_PSS_SHA256),
            Some(SignatureAlgorithm::RsaPssSha256)
        );
        for refused in [
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            "http://www.w3.org/2007/05/xmldsig-more#rsa-pss",
            "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1",
            "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1",
            SignatureAlgorithm::ECDSA_SHA512,
        ] {
            assert_eq!(SignatureAlgorithm::for_trusted_list(refused), None, "{refused}");
        }
        assert_eq!(
            SignatureAlgorithm::for_redirect(SignatureAlgorithm::ECDSA_SHA512),
            Some(SignatureAlgorithm::EcdsaSha512)
        );
    }

    #[test]
    fn rsa_pss_verifies_and_is_not_pkcs1() {
        use aws_lc_rs::{rand::SystemRandom, signature};
        let (certificate, private) = certificate(Algorithm::Rsa2048);
        let public = PublicKey::from_certificate(&certificate).unwrap();
        let pair = signature::RsaKeyPair::from_pkcs8(&private).unwrap();
        let mut value = vec![0; pair.public_modulus_len()];
        pair.sign(&signature::RSA_PSS_SHA256, &SystemRandom::new(), b"message", &mut value).unwrap();
        assert!(public.verify(SignatureAlgorithm::RsaPssSha256, b"message", &value));
        assert!(!public.verify(SignatureAlgorithm::RsaPssSha256, b"massage", &value));
        assert!(!public.verify(SignatureAlgorithm::RsaPssSha384, b"message", &value));
        assert!(!public.verify(SignatureAlgorithm::RsaSha256, b"message", &value));
        let pkcs1 = SigningKey::from_pkcs8(&private).unwrap().sign(b"message").unwrap();
        assert!(!public.verify(SignatureAlgorithm::RsaPssSha256, b"message", &pkcs1));
    }

    /// XML Signature names the hash apart from the key: a P-521 key's signature with SHA-256 verifies, as it did.
    #[test]
    fn hashes_apart_from_the_curve() {
        use aws_lc_rs::{rand::SystemRandom, signature};
        let key = jose::SigningKey::generate(jose::Algorithm::Es512).unwrap();
        let ca_key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
        let ca = Params::ca("CA").self_signed(&ca_key).unwrap();
        let certificate = Params::new(["idp.example"]).signed_for(&key.public_key().to_spki(), &ca, &ca_key).unwrap();
        let public = PublicKey::from_certificate(certificate.der()).unwrap();
        let pair =
            signature::EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P521_SHA256_FIXED_SIGNING, key.to_pkcs8()).unwrap();
        let value = pair.sign(&SystemRandom::new(), b"message").unwrap();
        assert!(public.verify(SignatureAlgorithm::EcdsaSha256, b"message", value.as_ref()));
        assert!(!public.verify(SignatureAlgorithm::EcdsaSha384, b"message", value.as_ref()));
        assert!(!public.verify(SignatureAlgorithm::EcdsaSha256, b"message", &value.as_ref()[1..]));
        assert!(public.verify(SignatureAlgorithm::EcdsaSha512, b"message", &key.sign(b"message")));
        // Not a key SAML's signatures use.
        assert!(SigningKey::from_pkcs8(key.to_pkcs8()).is_err());
    }
}
