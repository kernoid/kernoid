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

/// `n` and `e` of an `RSAPublicKey` (RFC 8017, A.1.1) in DER – as aws-lc-rs gives an RSA key pair's public key –
/// without leading zeros.
fn rsa_public_key(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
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
}
