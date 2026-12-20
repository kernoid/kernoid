// SPDX-License-Identifier: MIT
//! The keys of JOSE and COSE (features `jose`, `cose`): signature algorithms (RFC 7518, 3; RFC 8037; RFC 9053, 2),
//! public keys – elliptic-curve points checked to lie on their curve, Ed25519, RSA of 2048 to 8192 bits –, keys that
//! sign, and HMAC keys. Every signature, every check of one and every key goes through aws-lc-rs; nothing here
//! chooses an algorithm by itself – the caller says which it allows, and a key verifies only the algorithms it fits.

use aws_lc_rs::{
    agreement, hmac,
    rand::SystemRandom,
    rsa::KeySize,
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, RsaPublicKeyComponents, UnparsedPublicKey},
};

/// Why a key, a signature, a token or a message is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not base64url without padding.
    #[error("not base64url")]
    Base64,
    /// Not the structure expected.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// An algorithm that is not known or not allowed here.
    #[error("algorithm not allowed: {0}")]
    Algorithm(String),
    /// A key that does not fit (type, curve, length).
    #[error("unusable key: {0}")]
    Key(&'static str),
    /// The signature does not verify.
    #[error("bad signature")]
    Signature,
    /// The encrypted message does not decrypt.
    #[error("does not decrypt")]
    Decrypt,
    /// Critical header parameters: nothing here understands extensions.
    #[error("critical header parameters are not understood")]
    Critical,
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

/// A signature or MAC algorithm, named as JOSE names it (RFC 7518, 3; RFC 8037, 3.1). `none` is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Es256,
    Es384,
    Es512,
    EdDsa,
    Ps256,
    Ps384,
    Ps512,
    Rs256,
    Rs384,
    Rs512,
    Hs256,
    Hs384,
    Hs512,
}

impl Algorithm {
    /// The `alg` value.
    pub fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::EdDsa => "EdDSA",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
        }
    }

    /// The algorithm named `alg` (`Ed25519` of RFC 9864 is EdDSA with Ed25519); `none` and everything unknown are
    /// `None`.
    pub fn from_name(alg: &str) -> Option<Self> {
        Some(match alg {
            "ES256" => Self::Es256,
            "ES384" => Self::Es384,
            "ES512" => Self::Es512,
            "EdDSA" | "Ed25519" => Self::EdDsa,
            "PS256" => Self::Ps256,
            "PS384" => Self::Ps384,
            "PS512" => Self::Ps512,
            "RS256" => Self::Rs256,
            "RS384" => Self::Rs384,
            "RS512" => Self::Rs512,
            "HS256" => Self::Hs256,
            "HS384" => Self::Hs384,
            "HS512" => Self::Hs512,
            _ => return None,
        })
    }

    /// Whether this is a MAC with a shared secret rather than a signature.
    pub fn is_hmac(self) -> bool {
        matches!(self, Self::Hs256 | Self::Hs384 | Self::Hs512)
    }

    /// ECDSA and EdDSA: what high-assurance profiles of digital credentials use (KPR 0022, 3.1) – the set to pass
    /// where a caller has no reason to allow more.
    pub const DEFAULT: &'static [Algorithm] = &[Self::Es256, Self::Es384, Self::Es512, Self::EdDsa];

    /// The signature algorithms of OpenID providers' ID tokens kernoid accepts: RSA with PKCS #1 v1.5, PS256, and
    /// ECDSA on P-256 and P-384.
    pub const OPENID: &'static [Algorithm] =
        &[Self::Rs256, Self::Rs384, Self::Rs512, Self::Ps256, Self::Es256, Self::Es384];
}

/// An elliptic curve of JOSE and COSE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    /// The `crv` value of JWK.
    pub fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }

    /// The curve named `crv`.
    pub fn from_name(crv: &str) -> Option<Self> {
        Some(match crv {
            "P-256" => Self::P256,
            "P-384" => Self::P384,
            "P-521" => Self::P521,
            _ => return None,
        })
    }

    /// The length of a coordinate in bytes.
    pub fn coordinate_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// The signature algorithm that goes with the curve.
    pub fn algorithm(self) -> Algorithm {
        match self {
            Self::P256 => Algorithm::Es256,
            Self::P384 => Algorithm::Es384,
            Self::P521 => Algorithm::Es512,
        }
    }

    pub(crate) fn ecdh(self) -> &'static agreement::Algorithm {
        match self {
            Self::P256 => &agreement::ECDH_P256,
            Self::P384 => &agreement::ECDH_P384,
            Self::P521 => &agreement::ECDH_P521,
        }
    }

    fn signing(self) -> &'static signature::EcdsaSigningAlgorithm {
        match self {
            Self::P256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            Self::P384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            Self::P521 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        }
    }
}

/// A public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// An elliptic-curve key: the uncompressed point's coordinates, the point on its curve.
    Ec { curve: Curve, x: Vec<u8>, y: Vec<u8> },
    /// An Ed25519 key (RFC 8037).
    Ed25519(Vec<u8>),
    /// An RSA key of 2048 to 8192 bits: modulus and exponent, big-endian without leading zeros.
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

/// Big-endian bytes without leading zeros.
pub(crate) fn unsigned(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

impl PublicKey {
    /// An elliptic-curve key from its uncompressed point (`04 ‖ x ‖ y`); the point must lie on the curve.
    pub fn from_point(curve: Curve, point: &[u8]) -> Result<Self> {
        let n = curve.coordinate_len();
        if point.len() != 1 + 2 * n || point[0] != 4 {
            return Err(Error::Key("not an uncompressed point"));
        }
        // aws-lc-rs checks the point when it agrees on a secret with it.
        let probe = agreement::PrivateKey::generate(curve.ecdh()).map_err(|_| Error::Key("generate"))?;
        let peer = agreement::UnparsedPublicKey::new(curve.ecdh(), point);
        agreement::agree(&probe, peer, Error::Key("point not on the curve"), |_| Ok(()))?;
        Ok(Self::Ec { curve, x: point[1..=n].to_vec(), y: point[n + 1..].to_vec() })
    }

    /// An Ed25519 key from its 32 bytes, as aws-lc-rs takes it.
    pub fn ed25519(x: &[u8]) -> Result<Self> {
        if x.len() != 32 {
            return Err(Error::Key("Ed25519 key length"));
        }
        signature::ParsedPublicKey::new(&signature::ED25519, x).map_err(|_| Error::Key("not an Ed25519 key"))?;
        Ok(Self::Ed25519(x.to_vec()))
    }

    /// An RSA key from modulus and exponent (leading zeros are dropped): 2048 to 8192 bits, an odd exponent of at
    /// most four bytes.
    pub fn rsa(n: &[u8], e: &[u8]) -> Result<Self> {
        let (n, e) = (unsigned(n), unsigned(e));
        if !(2048..=8192).contains(&(n.len() * 8)) {
            return Err(Error::Key("RSA key not of 2048 to 8192 bits"));
        }
        if e.is_empty() || e.len() > 4 || e[e.len() - 1] & 1 == 0 {
            return Err(Error::Key("RSA exponent"));
        }
        Ok(Self::Rsa { n: n.to_vec(), e: e.to_vec() })
    }

    /// The uncompressed point of an elliptic-curve key (empty for other keys).
    pub fn point(&self) -> Vec<u8> {
        match self {
            Self::Ec { x, y, .. } => [&[4][..], x, y].concat(),
            _ => Vec::new(),
        }
    }

    /// Whether `algorithm` is one this key can verify.
    pub fn fits(&self, algorithm: Algorithm) -> bool {
        match (self, algorithm) {
            (Self::Ec { curve, .. }, alg) => curve.algorithm() == alg,
            (Self::Ed25519(_), Algorithm::EdDsa) => true,
            (
                Self::Rsa { .. },
                Algorithm::Ps256
                | Algorithm::Ps384
                | Algorithm::Ps512
                | Algorithm::Rs256
                | Algorithm::Rs384
                | Algorithm::Rs512,
            ) => true,
            _ => false,
        }
    }

    /// Checks `sig` over `message` with `algorithm`; ECDSA signatures in the fixed form `r ‖ s` of JWS and COSE.
    pub fn verify(&self, algorithm: Algorithm, message: &[u8], sig: &[u8]) -> Result<()> {
        self.check(algorithm, message, sig, false)
    }

    /// As [`PublicKey::verify`], but ECDSA signatures DER-encoded (`Ecdsa-Sig-Value`), as WebAuthn and X.509 have
    /// them.
    pub fn verify_asn1(&self, algorithm: Algorithm, message: &[u8], sig: &[u8]) -> Result<()> {
        self.check(algorithm, message, sig, true)
    }

    fn check(&self, algorithm: Algorithm, message: &[u8], sig: &[u8], asn1: bool) -> Result<()> {
        if !self.fits(algorithm) {
            return Err(Error::Algorithm(format!("{} with this key", algorithm.name())));
        }
        let ok = match self {
            Self::Ec { curve, .. } => {
                let verification: &'static signature::EcdsaVerificationAlgorithm = match (curve, asn1) {
                    (Curve::P256, false) => &signature::ECDSA_P256_SHA256_FIXED,
                    (Curve::P384, false) => &signature::ECDSA_P384_SHA384_FIXED,
                    (Curve::P521, false) => &signature::ECDSA_P521_SHA512_FIXED,
                    (Curve::P256, true) => &signature::ECDSA_P256_SHA256_ASN1,
                    (Curve::P384, true) => &signature::ECDSA_P384_SHA384_ASN1,
                    (Curve::P521, true) => &signature::ECDSA_P521_SHA512_ASN1,
                };
                UnparsedPublicKey::new(verification, self.point()).verify(message, sig).is_ok()
            }
            Self::Ed25519(x) => UnparsedPublicKey::new(&signature::ED25519, x).verify(message, sig).is_ok(),
            Self::Rsa { n, e } => {
                let params = match algorithm {
                    Algorithm::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                    Algorithm::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
                    Algorithm::Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
                    Algorithm::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    Algorithm::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    _ => &signature::RSA_PKCS1_2048_8192_SHA512,
                };
                RsaPublicKeyComponents { n, e }.verify(params, message, sig).is_ok()
            }
        };
        if ok { Ok(()) } else { Err(Error::Signature) }
    }
}

/// What signs a JWS or a COSE structure: a [`SigningKey`] or an [`HmacKey`].
pub trait Signer {
    /// The algorithm it signs with.
    fn algorithm(&self) -> Algorithm;
    /// The signature (or MAC) of `message`; ECDSA in the fixed form `r ‖ s`.
    fn sign(&self, message: &[u8]) -> Vec<u8>;
}

enum Pair {
    Ec(EcdsaKeyPair, Curve),
    Ed(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

/// A key that signs: ECDSA on P-256, P-384 or P-521, Ed25519, or RSA (RS256, PKCS #1 v1.5). Kept as PKCS #8.
pub struct SigningKey {
    pair: Pair,
    pkcs8: zeroize::Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey").field("algorithm", &self.algorithm()).finish_non_exhaustive()
    }
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        Self::from_pkcs8(&self.pkcs8).expect("a key read once reads again")
    }
}

impl SigningKey {
    /// A new random key for `algorithm`: ES256, ES384, ES512, EdDSA, or RS256 (2048 bits).
    pub fn generate(algorithm: Algorithm) -> Result<Self> {
        let failed = |_| Error::Key("generate");
        let pkcs8 = match algorithm {
            Algorithm::EdDsa => {
                Ed25519KeyPair::generate().and_then(|pair| pair.to_pkcs8()).map_err(failed)?.as_ref().to_vec()
            }
            Algorithm::Es256 | Algorithm::Es384 | Algorithm::Es512 => {
                let curve = match algorithm {
                    Algorithm::Es256 => Curve::P256,
                    Algorithm::Es384 => Curve::P384,
                    _ => Curve::P521,
                };
                EcdsaKeyPair::generate(curve.signing())
                    .and_then(|pair| pair.to_pkcs8v1())
                    .map_err(failed)?
                    .as_ref()
                    .to_vec()
            }
            Algorithm::Rs256 => {
                use aws_lc_rs::encoding::AsDer as _;
                let pair = RsaKeyPair::generate(KeySize::Rsa2048).map_err(failed)?;
                let der: aws_lc_rs::encoding::Pkcs8V1Der<'_> = pair.as_der().map_err(failed)?;
                der.as_ref().to_vec()
            }
            other => return Err(Error::Algorithm(other.name().into())),
        };
        Self::from_pkcs8(&pkcs8)
    }

    /// Reads a key from PKCS #8 (DER).
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self> {
        let keep = || zeroize::Zeroizing::new(pkcs8.to_vec());
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            if let Ok(pair) = EcdsaKeyPair::from_pkcs8(curve.signing(), pkcs8) {
                return Ok(Self { pair: Pair::Ec(pair, curve), pkcs8: keep() });
            }
        }
        if let Ok(pair) = RsaKeyPair::from_pkcs8(pkcs8) {
            return Ok(Self { pair: Pair::Rsa(pair), pkcs8: keep() });
        }
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8))
            .map_err(|_| Error::Key("not PKCS #8 of a supported key"))?;
        Ok(Self { pair: Pair::Ed(pair), pkcs8: keep() })
    }

    /// The key as PKCS #8 (DER) – secret.
    pub fn to_pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The algorithm this key signs with.
    pub fn algorithm(&self) -> Algorithm {
        match &self.pair {
            Pair::Ec(_, curve) => curve.algorithm(),
            Pair::Ed(_) => Algorithm::EdDsa,
            Pair::Rsa(_) => Algorithm::Rs256,
        }
    }

    /// The public half.
    pub fn public_key(&self) -> PublicKey {
        match &self.pair {
            Pair::Ec(pair, curve) => PublicKey::from_point(*curve, pair.public_key().as_ref())
                .expect("aws-lc-rs gives an uncompressed point"),
            Pair::Ed(pair) => PublicKey::Ed25519(pair.public_key().as_ref().to_vec()),
            Pair::Rsa(pair) => {
                let (n, e) = rsa_public_key(pair.public_key().as_ref()).expect("aws-lc-rs writes RSAPublicKey in DER");
                PublicKey::Rsa { n, e }
            }
        }
    }

    /// Signs `message`; ECDSA in the fixed form `r ‖ s`.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.pair {
            Pair::Ec(pair, _) => {
                pair.sign(&SystemRandom::new(), message).expect("signing with a valid key").as_ref().to_vec()
            }
            Pair::Ed(pair) => pair.sign(message).as_ref().to_vec(),
            Pair::Rsa(pair) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(&signature::RSA_PKCS1_SHA256, &SystemRandom::new(), message, &mut signature)
                    .expect("signing with a valid key");
                signature
            }
        }
    }
}

impl Signer for SigningKey {
    fn algorithm(&self) -> Algorithm {
        SigningKey::algorithm(self)
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        SigningKey::sign(self, message)
    }
}

/// A shared secret for HMAC (HS256, HS384, HS512; RFC 7518, 3.2).
#[derive(Clone)]
pub struct HmacKey {
    algorithm: Algorithm,
    key: hmac::Key,
}

impl std::fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HmacKey").field("algorithm", &self.algorithm).finish_non_exhaustive()
    }
}

impl HmacKey {
    /// A key for `algorithm` (one of the HMACs) from `secret`, which must be at least as long as the hash's output
    /// (RFC 7518, 3.2).
    pub fn new(algorithm: Algorithm, secret: &[u8]) -> Result<Self> {
        let (hash, len) = match algorithm {
            Algorithm::Hs256 => (hmac::HMAC_SHA256, 32),
            Algorithm::Hs384 => (hmac::HMAC_SHA384, 48),
            Algorithm::Hs512 => (hmac::HMAC_SHA512, 64),
            other => return Err(Error::Algorithm(other.name().into())),
        };
        if secret.len() < len {
            return Err(Error::Key("an HMAC secret shorter than the hash"));
        }
        Ok(Self { algorithm, key: hmac::Key::new(hash, secret) })
    }

    /// Checks `tag` over `message` in constant time.
    pub fn verify(&self, message: &[u8], tag: &[u8]) -> Result<()> {
        hmac::verify(&self.key, message, tag).map_err(|_| Error::Signature)
    }
}

impl Signer for HmacKey {
    fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        hmac::sign(&self.key, message).as_ref().to_vec()
    }
}

/// Keys of certificates (with the feature `pki`): a `SubjectPublicKeyInfo` read and written, a certificate's key, and
/// signatures whose hash is named apart from the key – where X.509 and JOSE or COSE meet (the keys of digital
/// credentials' certificates, SAML's certificates).
#[cfg(feature = "pki")]
mod certificates {
    use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
    use kernoid_codec::{
        der::{self, Oid, tag, write},
        x509::{SubjectPublicKeyInfo, oid},
    };

    use super::{Curve, Error, PublicKey, Result};
    use crate::pki::x509::{Certificate, Hash, SignatureAlgorithm};

    impl Curve {
        fn oid(self) -> &'static str {
            match self {
                Self::P256 => oid::P256,
                Self::P384 => oid::P384,
                Self::P521 => oid::P521,
            }
        }
    }

    impl PublicKey {
        /// The key of a `SubjectPublicKeyInfo` (DER, RFC 5280, 4.1.2.7): RSA (RFC 3279, 2.3.1; its parameters NULL
        /// or absent), ECDSA on the named curve P-256, P-384 or P-521 (RFC 5480) or Ed25519 (RFC 8410) – with the
        /// checks of [`PublicKey::rsa`], [`PublicKey::from_point`] and [`PublicKey::ed25519`].
        pub fn from_spki(der: &[u8]) -> Result<Self> {
            let info = SubjectPublicKeyInfo::from_der(der).map_err(|_| Error::Key("not a SubjectPublicKeyInfo"))?;
            let algorithm = info.algorithm();
            let parameters = algorithm.parameters();
            let key = info.key();
            if algorithm.oid().is(oid::RSA) {
                if let Some(parameters) = parameters {
                    parameters.null().map_err(|_| Error::Key("RSA parameters not NULL"))?;
                }
                let bad = |_| Error::Key("not an RSAPublicKey");
                let mut sequence = der::parse(key).map_err(bad)?.sequence().map_err(bad)?;
                let mut integer =
                    || sequence.read().map_err(bad)?.expect(tag::INTEGER).map_err(bad)?.integer_bytes().map_err(bad);
                let (n, e) = (integer()?, integer()?);
                sequence.finish().map_err(bad)?;
                return Self::rsa(n, e);
            }
            if algorithm.oid().is(oid::EC_PUBLIC_KEY) {
                let curve = parameters
                    .and_then(|parameters| parameters.oid().ok())
                    .ok_or(Error::Key("an EC key without a named curve"))?;
                let curve = [Curve::P256, Curve::P384, Curve::P521]
                    .into_iter()
                    .find(|c| curve.is(c.oid()))
                    .ok_or(Error::Key("an EC key on a curve not taken"))?;
                return Self::from_point(curve, key);
            }
            if algorithm.oid().is(oid::ED25519) {
                if parameters.is_some() {
                    return Err(Error::Key("Ed25519 with parameters"));
                }
                return Self::ed25519(key);
            }
            Err(Error::Key("neither RSA, ECDSA nor Ed25519"))
        }

        /// The key of a certificate checked by [`crate::pki::x509`].
        pub fn from_certificate(certificate: &Certificate) -> Result<Self> {
            Self::from_spki(certificate.public_key_info().as_der())
        }

        /// The key as a `SubjectPublicKeyInfo` (DER) – as aws-lc-rs writes it and certificates carry it.
        pub fn to_spki(&self) -> Vec<u8> {
            let (algorithm, key) = match self {
                Self::Ec { curve, .. } => (
                    write::sequence(&[&write::oid(&Oid::new(oid::EC_PUBLIC_KEY)), &write::oid(&Oid::new(curve.oid()))]),
                    self.point(),
                ),
                Self::Ed25519(x) => (write::sequence(&[&write::oid(&Oid::new(oid::ED25519))]), x.clone()),
                Self::Rsa { n, e } => (
                    write::sequence(&[&write::oid(&Oid::new(oid::RSA)), &write::null()]),
                    write::sequence(&[&write::unsigned(n), &write::unsigned(e)]),
                ),
            };
            write::sequence(&[&algorithm, &write::bits(&key)])
        }

        /// Checks `sig` over `message` with RSA (PKCS #1 v1.5 or PSS) or ECDSA and the hash `algorithm` names,
        /// whatever the curve – for protocols that name hash and key apart, as XML Signature does. ECDSA signatures
        /// in the fixed form `r ‖ s`, each as long as a coordinate of the key's curve (XML Signature 1.1, 6.4.3);
        /// Ed25519 keys verify none of these.
        pub fn verify_fixed(&self, algorithm: SignatureAlgorithm, message: &[u8], sig: &[u8]) -> Result<()> {
            let ok = match (self, algorithm) {
                (Self::Rsa { n, e }, SignatureAlgorithm::RsaPkcs1(hash) | SignatureAlgorithm::RsaPss(hash)) => {
                    let pss = matches!(algorithm, SignatureAlgorithm::RsaPss(_));
                    let params = match (pss, hash) {
                        (false, Hash::Sha256) => &signature::RSA_PKCS1_2048_8192_SHA256,
                        (false, Hash::Sha384) => &signature::RSA_PKCS1_2048_8192_SHA384,
                        (false, Hash::Sha512) => &signature::RSA_PKCS1_2048_8192_SHA512,
                        (true, Hash::Sha256) => &signature::RSA_PSS_2048_8192_SHA256,
                        (true, Hash::Sha384) => &signature::RSA_PSS_2048_8192_SHA384,
                        (true, Hash::Sha512) => &signature::RSA_PSS_2048_8192_SHA512,
                    };
                    RsaPublicKeyComponents { n, e }.verify(params, message, sig).is_ok()
                }
                (Self::Ec { curve, .. }, SignatureAlgorithm::Ecdsa(hash)) => {
                    let verification: &'static signature::EcdsaVerificationAlgorithm = match (curve, hash) {
                        (Curve::P256, Hash::Sha256) => &signature::ECDSA_P256_SHA256_ASN1,
                        (Curve::P256, Hash::Sha384) => &signature::ECDSA_P256_SHA384_ASN1,
                        (Curve::P256, Hash::Sha512) => &signature::ECDSA_P256_SHA512_ASN1,
                        (Curve::P384, Hash::Sha256) => &signature::ECDSA_P384_SHA256_ASN1,
                        (Curve::P384, Hash::Sha384) => &signature::ECDSA_P384_SHA384_ASN1,
                        (Curve::P384, Hash::Sha512) => &signature::ECDSA_P384_SHA512_ASN1,
                        (Curve::P521, Hash::Sha256) => &signature::ECDSA_P521_SHA256_ASN1,
                        (Curve::P521, Hash::Sha384) => &signature::ECDSA_P521_SHA384_ASN1,
                        (Curve::P521, Hash::Sha512) => &signature::ECDSA_P521_SHA512_ASN1,
                    };
                    let Some(der) = ecdsa_asn1(sig, curve.coordinate_len()) else { return Err(Error::Signature) };
                    UnparsedPublicKey::new(verification, self.point()).verify(message, &der).is_ok()
                }
                _ => return Err(Error::Algorithm(format!("{algorithm:?} with this key"))),
            };
            if ok { Ok(()) } else { Err(Error::Signature) }
        }
    }

    /// `r ‖ s` (each `len` bytes) as the DER `Ecdsa-Sig-Value` (RFC 3279, 2.2.3); `None` if it has another length.
    pub(super) fn ecdsa_asn1(value: &[u8], len: usize) -> Option<Vec<u8>> {
        if value.len() != 2 * len {
            return None;
        }
        let (r, s) = value.split_at(len);
        Some(write::sequence(&[&write::unsigned(r), &write::unsigned(s)]))
    }
}

/// `n` and `e` of an `RSAPublicKey` (RFC 8017, A.1.1) in DER – as aws-lc-rs gives an RSA key pair's public key –
/// without leading zeros; read by kernoid-codec's strict `der` (nothing may follow the SEQUENCE or its two INTEGERs).
fn rsa_public_key(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use kernoid_codec::der::{self, tag};
    let mut fields = der::parse(der).ok()?.sequence().ok()?;
    let n = fields.expect(tag::INTEGER).ok()?.integer_bytes().ok()?;
    let e = fields.expect(tag::INTEGER).ok()?.integer_bytes().ok()?;
    fields.finish().ok()?;
    let strip = |int: &[u8]| int.iter().skip_while(|&&b| b == 0).copied().collect::<Vec<u8>>();
    Some((strip(n), strip(e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_sign_and_verify_only_what_fits() {
        for algorithm in [Algorithm::Es256, Algorithm::Es384, Algorithm::Es512, Algorithm::EdDsa, Algorithm::Rs256] {
            let key = SigningKey::generate(algorithm).unwrap();
            assert_eq!(key.algorithm(), algorithm);
            let public = key.public_key();
            let signature = key.sign(b"message");
            public.verify(algorithm, b"message", &signature).unwrap();
            assert_eq!(public.verify(algorithm, b"messagE", &signature), Err(Error::Signature));
            let again = SigningKey::from_pkcs8(key.to_pkcs8()).unwrap();
            assert_eq!(again.public_key(), public);
            for other in [Algorithm::Es256, Algorithm::EdDsa, Algorithm::Ps256, Algorithm::Hs256] {
                if other == algorithm {
                    continue;
                }
                if public.fits(other) {
                    // An RSA key fits PSS as well: the PKCS #1 signature is no PSS signature.
                    assert_eq!(public.verify(other, b"message", &signature), Err(Error::Signature), "{other:?}");
                } else {
                    assert!(matches!(public.verify(other, b"message", &signature), Err(Error::Algorithm(_))));
                }
            }
        }
        assert!(SigningKey::generate(Algorithm::Hs256).is_err());
        assert!(SigningKey::from_pkcs8(b"not a key").is_err());
    }

    /// The hand-written reader `rsa_public_key` had until 0.8.6, to compare with.
    fn hand_written_rsa_public_key(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
            let (&first, rest) = input.split_first()?;
            if first != tag {
                return None;
            }
            let (&len, rest) = rest.split_first()?;
            let (len, rest) = match len {
                0..=0x7f => (usize::from(len), rest),
                0x81..=0x82 => {
                    let count = usize::from(len & 0x7f);
                    let bytes = rest.get(..count)?;
                    (bytes.iter().fold(0, |n, &b| (n << 8) | usize::from(b)), &rest[count..])
                }
                _ => return None,
            };
            Some((rest.get(..len)?, &rest[len..]))
        }
        let (sequence, rest) = element(der, 0x30)?;
        let (n, after) = element(sequence, 0x02)?;
        let (e, end) = element(after, 0x02)?;
        let strip = |int: &[u8]| int.iter().skip_while(|&&b| b == 0).copied().collect::<Vec<u8>>();
        (rest.is_empty() && end.is_empty()).then(|| (strip(n), strip(e)))
    }

    #[test]
    fn rsa_public_keys_read_as_before() {
        use aws_lc_rs::{
            rsa::{KeyPair, KeySize},
            signature::KeyPair as _,
        };
        // What aws-lc-rs writes, for every size kernoid takes: the same `n` and `e` as the hand-written reader.
        for (size, bits) in
            [(KeySize::Rsa2048, 2048), (KeySize::Rsa3072, 3072), (KeySize::Rsa4096, 4096), (KeySize::Rsa8192, 8192)]
        {
            let pair = KeyPair::generate(size).unwrap();
            let der = pair.public_key().as_ref();
            let read = rsa_public_key(der).unwrap();
            assert_eq!(Some(read.clone()), hand_written_rsa_public_key(der));
            assert_eq!(read.1, [1, 0, 1]);
            assert_eq!(read.0.len() * 8, bits);
            // Refused by both: something after the key, inside it or cut short, another outer tag, a third
            // INTEGER, an exponent that is no INTEGER, nothing.
            let mut after = der.to_vec();
            after.push(0);
            let cut = &der[..der.len() - 1];
            let mut tag = der.to_vec();
            tag[0] = 0x31;
            let n_and_e = &der[4..];
            let three = kernoid_codec::der::write::sequence(&[n_and_e, &kernoid_codec::der::write::integer(1)]);
            let mut octets = der.to_vec();
            let e_at = der.len() - 5;
            assert_eq!(octets[e_at], 0x02);
            octets[e_at] = 0x04;
            for bad in [&after[..], cut, &tag, &three, &octets, &[]] {
                assert_eq!(rsa_public_key(bad), None);
                assert_eq!(hand_written_rsa_public_key(bad), None);
            }
        }
        // Stricter than before – lengths and integers in their shortest form, as DER requires. aws-lc-rs never
        // writes these.
        let short = [0x30, 0x81, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03];
        assert!(hand_written_rsa_public_key(&short).is_some());
        assert_eq!(rsa_public_key(&short), None);
        let padded = [0x30, 0x07, 0x02, 0x02, 0x00, 0x05, 0x02, 0x01, 0x03];
        assert!(hand_written_rsa_public_key(&padded).is_some());
        assert_eq!(rsa_public_key(&padded), None);
        assert_eq!(rsa_public_key(&[0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03]), Some((vec![5], vec![3])));
    }

    #[test]
    fn rsa_keys_are_checked() {
        let key = SigningKey::generate(Algorithm::Rs256).unwrap().public_key();
        let PublicKey::Rsa { n, e } = &key else { unreachable!() };
        // Leading zeros are dropped; short moduli, even or long exponents refused.
        assert_eq!(PublicKey::rsa(&[&[0, 0][..], n].concat(), e).unwrap(), key);
        assert!(PublicKey::rsa(&n[..255], e).is_err());
        assert!(PublicKey::rsa(n, &[2]).is_err());
        assert!(PublicKey::rsa(n, &[1, 0, 0, 0, 1]).is_err());
        assert!(PublicKey::rsa(n, &[]).is_err());
    }

    #[test]
    fn hmac_keys_need_secrets_of_the_hash_length() {
        assert!(HmacKey::new(Algorithm::Hs256, &[1; 31]).is_err());
        assert!(HmacKey::new(Algorithm::Es256, &[1; 32]).is_err());
        let key = HmacKey::new(Algorithm::Hs256, &[1; 32]).unwrap();
        let tag = Signer::sign(&key, b"m");
        key.verify(b"m", &tag).unwrap();
        assert_eq!(key.verify(b"n", &tag), Err(Error::Signature));
        assert!(!format!("{key:?}").contains("1, 1"));
    }

    #[test]
    fn asn1_signatures_are_not_fixed_ones() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let fixed = key.sign(b"m");
        assert_eq!(key.public_key().verify_asn1(Algorithm::Es256, b"m", &fixed), Err(Error::Signature));
    }

    #[cfg(feature = "pki")]
    mod certificates {
        use kernoid_codec::{
            der::{Oid, write},
            x509::oid,
        };

        use super::super::{certificates::ecdsa_asn1, *};
        use crate::pki::{
            issue::{self, KeyPair, Params},
            x509::{Certificate, Hash, SignatureAlgorithm},
        };

        fn fixture(name: &str) -> Vec<u8> {
            std::fs::read(format!("{}/tests/data/certificate/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
        }

        /// A key's SubjectPublicKeyInfo is what aws-lc-rs writes for it, and reads back as the same key.
        #[test]
        fn keys_are_written_as_aws_lc_rs_writes_them() {
            for name in ["ed25519", "rsa", "p256", "p384"] {
                let pair = KeyPair::from_pkcs8(&fixture(&format!("{name}.pk8"))).unwrap();
                let key = SigningKey::from_pkcs8(pair.pkcs8_der()).unwrap().public_key();
                assert_eq!(key.to_spki(), pair.public_key_der(), "{name}");
                assert_eq!(PublicKey::from_spki(pair.public_key_der()).unwrap(), key, "{name}");
            }
            let p521 = SigningKey::generate(Algorithm::Es512).unwrap().public_key();
            assert_eq!(PublicKey::from_spki(&p521.to_spki()).unwrap(), p521);
        }

        #[test]
        fn certificates_give_their_keys() {
            let ca_key = KeyPair::generate(issue::Algorithm::EcdsaP256).unwrap();
            let ca = Params::authority("CA").self_signed(&ca_key).unwrap();
            for algorithm in [issue::Algorithm::EcdsaP256, issue::Algorithm::EcdsaP384, issue::Algorithm::Rsa2048] {
                let pair = KeyPair::generate(algorithm).unwrap();
                let leaf = Params::new(["a.example"]).signed_by(&pair, &ca, &ca_key).unwrap();
                let key = PublicKey::from_certificate(&Certificate::read(leaf.der()).unwrap()).unwrap();
                assert_eq!(key.to_spki(), pair.public_key_der());
            }
        }

        #[test]
        fn what_is_not_a_usable_key_is_refused() {
            assert!(PublicKey::from_spki(b"no").is_err());
            let p256 = SigningKey::generate(Algorithm::Es256).unwrap().public_key().to_spki();
            // A point off the curve.
            let mut off = p256;
            let last = off.len() - 1;
            off[last] ^= 1;
            assert!(PublicKey::from_spki(&off).is_err());
            // secp256k1 is no curve kernoid takes, DSA no key; an EC key needs its curve.
            let point = SigningKey::generate(Algorithm::Es256).unwrap().public_key().point();
            let info =
                |algorithm: &[&[u8]], key: &[u8]| write::sequence(&[&write::sequence(algorithm), &write::bits(key)]);
            let ec = write::oid(&Oid::new(oid::EC_PUBLIC_KEY));
            assert!(PublicKey::from_spki(&info(&[&ec, &write::oid(&Oid::new(oid::P256))], &point)).is_ok());
            assert!(PublicKey::from_spki(&info(&[&ec, &write::oid(&Oid::new("1.3.132.0.10"))], &point)).is_err());
            assert!(PublicKey::from_spki(&info(&[&ec], &point)).is_err());
            assert!(PublicKey::from_spki(&info(&[&write::oid(&Oid::new("1.2.840.10040.4.1"))], &[2, 1, 1])).is_err());
            // Ed25519 takes no parameters; RSA's are NULL or absent.
            let ed = SigningKey::generate(Algorithm::EdDsa).unwrap().public_key();
            let PublicKey::Ed25519(x) = &ed else { unreachable!() };
            let ed_oid = write::oid(&Oid::new(oid::ED25519));
            assert_eq!(PublicKey::from_spki(&info(&[&ed_oid], x)).unwrap(), ed);
            assert!(PublicKey::from_spki(&info(&[&ed_oid, &write::null()], x)).is_err());
            let rsa = SigningKey::generate(Algorithm::Rs256).unwrap().public_key();
            let PublicKey::Rsa { n, e } = &rsa else { unreachable!() };
            let rsa_key = write::sequence(&[&write::unsigned(n), &write::unsigned(e)]);
            let rsa_oid = write::oid(&Oid::new(oid::RSA));
            assert_eq!(PublicKey::from_spki(&info(&[&rsa_oid], &rsa_key)).unwrap(), rsa);
            assert!(PublicKey::from_spki(&info(&[&rsa_oid, &write::integer(0)], &rsa_key)).is_err());
            // An RSA key of 1024 bits.
            let short = PublicKey::Rsa { n: vec![0xc5; 128], e: vec![1, 0, 1] }.to_spki();
            assert!(PublicKey::from_spki(&short).is_err());
        }

        #[test]
        fn hashes_named_apart_from_the_key() {
            for (algorithm, hashes) in [
                (Algorithm::Es256, [Hash::Sha256, Hash::Sha384, Hash::Sha512]),
                (Algorithm::Es384, [Hash::Sha256, Hash::Sha384, Hash::Sha512]),
                (Algorithm::Es512, [Hash::Sha256, Hash::Sha384, Hash::Sha512]),
            ] {
                let key = SigningKey::generate(algorithm).unwrap();
                let public = key.public_key();
                let fixed = key.sign(b"message");
                // What the key signs (its own hash) verifies; another hash does not.
                let own = match algorithm {
                    Algorithm::Es256 => Hash::Sha256,
                    Algorithm::Es384 => Hash::Sha384,
                    _ => Hash::Sha512,
                };
                for hash in hashes {
                    let result = public.verify_fixed(SignatureAlgorithm::Ecdsa(hash), b"message", &fixed);
                    assert_eq!(result.is_ok(), hash == own, "{algorithm:?} {hash:?}");
                }
                assert_eq!(
                    public.verify_fixed(SignatureAlgorithm::Ecdsa(own), b"massage", &fixed),
                    Err(Error::Signature)
                );
                assert_eq!(
                    public.verify_fixed(SignatureAlgorithm::Ecdsa(own), b"message", &fixed[1..]),
                    Err(Error::Signature)
                );
                assert!(matches!(
                    public.verify_fixed(SignatureAlgorithm::RsaPkcs1(own), b"message", &fixed),
                    Err(Error::Algorithm(_))
                ));
            }
            // A curve with another hash than its own: P-521 with SHA-256.
            let p521 = SigningKey::generate(Algorithm::Es512).unwrap();
            let pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P521_SHA256_FIXED_SIGNING, p521.to_pkcs8()).unwrap();
            let fixed = pair.sign(&SystemRandom::new(), b"message").unwrap();
            let public = p521.public_key();
            public.verify_fixed(SignatureAlgorithm::Ecdsa(Hash::Sha256), b"message", fixed.as_ref()).unwrap();
            assert!(public.verify_fixed(SignatureAlgorithm::Ecdsa(Hash::Sha384), b"message", fixed.as_ref()).is_err());
            let rsa = SigningKey::generate(Algorithm::Rs256).unwrap();
            let sig = rsa.sign(b"message");
            let public = rsa.public_key();
            public.verify_fixed(SignatureAlgorithm::RsaPkcs1(Hash::Sha256), b"message", &sig).unwrap();
            assert!(public.verify_fixed(SignatureAlgorithm::RsaPkcs1(Hash::Sha384), b"message", &sig).is_err());
            assert!(public.verify_fixed(SignatureAlgorithm::RsaPss(Hash::Sha256), b"message", &sig).is_err());
            assert!(public.verify_fixed(SignatureAlgorithm::Ecdsa(Hash::Sha256), b"message", &sig).is_err());
            let ed = SigningKey::generate(Algorithm::EdDsa).unwrap();
            assert!(matches!(
                ed.public_key().verify_fixed(SignatureAlgorithm::Ecdsa(Hash::Sha256), b"m", &ed.sign(b"m")),
                Err(Error::Algorithm(_))
            ));
        }

        /// As kernoid-passport's SAML keys converted them before 2026-12-20.
        #[test]
        fn fixed_ecdsa_values_become_der() {
            let mut value = vec![0u8; 64];
            value[31] = 1;
            value[32] = 0x80;
            let der = ecdsa_asn1(&value, 32).unwrap();
            assert_eq!(&der[..5], &[0x30, 0x26, 0x02, 0x01, 0x01]);
            assert_eq!(&der[5..8], &[0x02, 0x21, 0x00]);
            assert_eq!(der.len(), 2 + 3 + 3 + 32);
            assert!(ecdsa_asn1(&value[1..], 32).is_none());
            assert_eq!(ecdsa_asn1(&[0; 64], 32).unwrap(), [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]);
            // P-521: a sequence longer than 127 bytes.
            let der = ecdsa_asn1(&[0xff; 132], 66).unwrap();
            assert_eq!(&der[..3], &[0x30, 0x81, 0x8a]);
        }
    }
}
