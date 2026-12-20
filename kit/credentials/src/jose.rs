// SPDX-License-Identifier: MIT
//! What credentials need of JOSE (KPR 0022, 3): JSON Web Keys (RFC 7517, 7518 section 6, RFC 8037) with their
//! thumbprints (RFC 7638), JSON Web Signatures in the compact form (RFC 7515) and JSON Web Encryption in the compact
//! form with ECDH-ES and AES-GCM (RFC 7516, RFC 7518 sections 4.6 and 5.3).
//!
//! It is strict: `none` and the HMAC algorithms are never accepted, every signature is checked against an algorithm
//! the caller allows, `crit` is refused (no extension is understood), and encodings are base64url without padding.
//! Signatures, key agreement and ciphers only through aws-lc-rs.

use aws_lc_rs::{
    aead, agreement, digest,
    rand::{SecureRandom, SystemRandom},
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use serde_json::{Map, Value, json};

/// Why a key, a signature or an encrypted message is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JoseError {
    /// Not base64url without padding.
    #[error("not base64url")]
    Base64,
    /// Not the JSON expected.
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
    /// A `crit` header: nothing here understands extensions.
    #[error("critical header parameters are not understood")]
    Critical,
}

type Result<T> = std::result::Result<T, JoseError>;

/// base64url without padding (RFC 7515, 2).
pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    kernoid_codec::base64::URL_SAFE_NO_PAD.encode(bytes)
}

/// Reads base64url without padding; anything else (padding, `+`, `/`, white space, stray bits) is refused.
pub fn unb64(text: &str) -> Result<Vec<u8>> {
    kernoid_codec::base64::URL_SAFE_NO_PAD.decode(text).map_err(|_| JoseError::Base64)
}

/// SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}

/// A signature algorithm of JWS (RFC 7518, 3; RFC 8037, 3.1).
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
        }
    }

    /// The algorithm named `alg`; `none`, the HMACs and everything unknown are `None`.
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
            _ => return None,
        })
    }

    /// The algorithms kernoid accepts unless told otherwise: ECDSA and EdDSA, the ones high-assurance profiles of
    /// digital credentials use (KPR 0022, 3.1).
    pub const DEFAULT: &'static [Algorithm] = &[Self::Es256, Self::Es384, Self::Es512, Self::EdDsa];
}

/// An elliptic curve of JWK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    /// The `crv` value.
    pub fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }

    fn from_name(crv: &str) -> Option<Self> {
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
}

/// A public key, read from a JWK or a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// An elliptic-curve key: the uncompressed point's coordinates.
    Ec { curve: Curve, x: Vec<u8>, y: Vec<u8> },
    /// An Ed25519 key (RFC 8037).
    Ed25519(Vec<u8>),
    /// An RSA key, 2048 bits at least.
    Rsa { n: Vec<u8>, e: Vec<u8> },
}

fn member<'a>(jwk: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    jwk.get(name).and_then(Value::as_str).ok_or(JoseError::Malformed("JWK member missing"))
}

fn unsigned(bytes: Vec<u8>) -> Vec<u8> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[start..].to_vec()
}

impl PublicKey {
    /// Reads a public JWK. A JWK with private members (`d`, `p`, …) is refused: a public key is expected.
    pub fn from_jwk(jwk: &Value) -> Result<Self> {
        let jwk = jwk.as_object().ok_or(JoseError::Malformed("JWK is not an object"))?;
        for private in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
            if jwk.contains_key(private) {
                return Err(JoseError::Key("private members in a public key"));
            }
        }
        match member(jwk, "kty")? {
            "EC" => {
                let curve = Curve::from_name(member(jwk, "crv")?).ok_or(JoseError::Key("curve"))?;
                let x = unb64(member(jwk, "x")?)?;
                let y = unb64(member(jwk, "y")?)?;
                if x.len() != curve.coordinate_len() || y.len() != curve.coordinate_len() {
                    return Err(JoseError::Key("coordinate length"));
                }
                let key = Self::Ec { curve, x, y };
                // The point must lie on the curve: aws-lc-rs checks it when it agrees on a secret with it.
                let probe = agreement::PrivateKey::generate(ecdh(curve)).map_err(|_| JoseError::Key("generate"))?;
                let peer = agreement::UnparsedPublicKey::new(ecdh(curve), key.point());
                agreement::agree(&probe, &peer, JoseError::Key("point not on the curve"), |_| Ok(()))?;
                Ok(key)
            }
            "OKP" => {
                if member(jwk, "crv")? != "Ed25519" {
                    return Err(JoseError::Key("curve"));
                }
                let x = unb64(member(jwk, "x")?)?;
                if x.len() != 32 {
                    return Err(JoseError::Key("Ed25519 key length"));
                }
                Ok(Self::Ed25519(x))
            }
            "RSA" => {
                let n = unb64(member(jwk, "n")?)?;
                let e = unb64(member(jwk, "e")?)?;
                if n.first() == Some(&0) || e.first() == Some(&0) {
                    return Err(JoseError::Key("leading zero"));
                }
                if n.len() < 256 {
                    return Err(JoseError::Key("RSA key shorter than 2048 bits"));
                }
                Ok(Self::Rsa { n, e })
            }
            _ => Err(JoseError::Key("key type")),
        }
    }

    /// Reads the key of a certificate's SubjectPublicKeyInfo.
    pub fn from_certificate(certificate: &kernoid_proof::x509::Certificate) -> Result<Self> {
        use kernoid_proof::{
            der::tag,
            x509::{Curve as C, PublicKey as P},
        };
        Ok(match certificate.key() {
            P::Ec { curve, point } => {
                let curve = match curve {
                    C::P256 => Curve::P256,
                    C::P384 => Curve::P384,
                };
                Self::from_point(curve, point)?
            }
            P::Rsa(der) => {
                let bad = |_| JoseError::Key("RSAPublicKey");
                let mut seq = kernoid_proof::der::parse(der).map_err(bad)?.sequence().map_err(bad)?;
                let n =
                    seq.read().map_err(bad)?.expect(tag::INTEGER).map_err(bad)?.integer_bytes().map_err(bad)?.to_vec();
                let e =
                    seq.read().map_err(bad)?.expect(tag::INTEGER).map_err(bad)?.integer_bytes().map_err(bad)?.to_vec();
                Self::Rsa { n: unsigned(n), e: unsigned(e) }
            }
        })
    }

    /// An elliptic-curve key from its uncompressed point (`04 ‖ x ‖ y`).
    pub fn from_point(curve: Curve, point: &[u8]) -> Result<Self> {
        let n = curve.coordinate_len();
        if point.len() != 1 + 2 * n || point[0] != 4 {
            return Err(JoseError::Key("not an uncompressed point"));
        }
        Ok(Self::Ec { curve, x: point[1..=n].to_vec(), y: point[n + 1..].to_vec() })
    }

    /// The uncompressed point of an elliptic-curve key (empty for other keys).
    pub fn point(&self) -> Vec<u8> {
        match self {
            Self::Ec { x, y, .. } => [&[4][..], x, y].concat(),
            _ => Vec::new(),
        }
    }

    /// The key as a public JWK, with only the required members.
    pub fn to_jwk(&self) -> Value {
        match self {
            Self::Ec { curve, x, y } => json!({"kty": "EC", "crv": curve.name(), "x": b64(x), "y": b64(y)}),
            Self::Ed25519(x) => json!({"kty": "OKP", "crv": "Ed25519", "x": b64(x)}),
            Self::Rsa { n, e } => json!({"kty": "RSA", "n": b64(n), "e": b64(e)}),
        }
    }

    /// The JWK thumbprint (RFC 7638) with SHA-256: the hash of the required members, sorted, without white space.
    pub fn thumbprint(&self) -> Vec<u8> {
        let canonical = match self {
            Self::Ec { curve, x, y } => {
                format!(r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#, curve.name(), b64(x), b64(y))
            }
            Self::Ed25519(x) => format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, b64(x)),
            Self::Rsa { n, e } => format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, b64(e), b64(n)),
        };
        sha256(canonical.as_bytes())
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

    /// Checks `signature` over `message` with `algorithm`; ECDSA signatures in the fixed form `r ‖ s` of JWS.
    pub fn verify(&self, algorithm: Algorithm, message: &[u8], sig: &[u8]) -> Result<()> {
        if !self.fits(algorithm) {
            return Err(JoseError::Algorithm(format!("{} with this key", algorithm.name())));
        }
        let ok = match self {
            Self::Ec { .. } => {
                UnparsedPublicKey::new(ecdsa_verification(algorithm)?, self.point()).verify(message, sig).is_ok()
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
                signature::RsaPublicKeyComponents { n, e }.verify(params, message, sig).is_ok()
            }
        };
        if ok { Ok(()) } else { Err(JoseError::Signature) }
    }
}

fn ecdsa_verification(algorithm: Algorithm) -> Result<&'static signature::EcdsaVerificationAlgorithm> {
    Ok(match algorithm {
        Algorithm::Es256 => &signature::ECDSA_P256_SHA256_FIXED,
        Algorithm::Es384 => &signature::ECDSA_P384_SHA384_FIXED,
        Algorithm::Es512 => &signature::ECDSA_P521_SHA512_FIXED,
        other => return Err(JoseError::Algorithm(other.name().into())),
    })
}

fn ecdh(curve: Curve) -> &'static agreement::Algorithm {
    match curve {
        Curve::P256 => &agreement::ECDH_P256,
        Curve::P384 => &agreement::ECDH_P384,
        Curve::P521 => &agreement::ECDH_P521,
    }
}

enum Pair {
    Ec(EcdsaKeyPair, Curve),
    Ed(Ed25519KeyPair),
}

/// A key that signs: ECDSA on P-256, P-384, P-521, or Ed25519. Kept as PKCS #8.
pub struct SigningKey {
    pair: Pair,
    pkcs8: Vec<u8>,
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

fn ecdsa_signing(curve: Curve) -> &'static signature::EcdsaSigningAlgorithm {
    match curve {
        Curve::P256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        Curve::P384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
        Curve::P521 => &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
    }
}

impl SigningKey {
    /// A new random key for `algorithm` (ES256, ES384, ES512 or EdDSA).
    pub fn generate(algorithm: Algorithm) -> Result<Self> {
        let pkcs8 = match algorithm {
            Algorithm::EdDsa => Ed25519KeyPair::generate()
                .map_err(|_| JoseError::Key("generate"))?
                .to_pkcs8()
                .map_err(|_| JoseError::Key("generate"))?
                .as_ref()
                .to_vec(),
            Algorithm::Es256 | Algorithm::Es384 | Algorithm::Es512 => {
                let curve = match algorithm {
                    Algorithm::Es256 => Curve::P256,
                    Algorithm::Es384 => Curve::P384,
                    _ => Curve::P521,
                };
                EcdsaKeyPair::generate(ecdsa_signing(curve))
                    .and_then(|pair| pair.to_pkcs8v1())
                    .map_err(|_| JoseError::Key("generate"))?
                    .as_ref()
                    .to_vec()
            }
            other => return Err(JoseError::Algorithm(other.name().into())),
        };
        Self::from_pkcs8(&pkcs8)
    }

    /// Reads a key from PKCS #8 (DER).
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self> {
        for curve in [Curve::P256, Curve::P384, Curve::P521] {
            if let Ok(pair) = EcdsaKeyPair::from_pkcs8(ecdsa_signing(curve), pkcs8) {
                return Ok(Self { pair: Pair::Ec(pair, curve), pkcs8: pkcs8.to_vec() });
            }
        }
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8))
            .map_err(|_| JoseError::Key("not PKCS #8 of a supported key"))?;
        Ok(Self { pair: Pair::Ed(pair), pkcs8: pkcs8.to_vec() })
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
        }
    }

    /// The public half.
    pub fn public_key(&self) -> PublicKey {
        match &self.pair {
            Pair::Ec(pair, curve) => PublicKey::from_point(*curve, pair.public_key().as_ref())
                .expect("aws-lc-rs gives an uncompressed point"),
            Pair::Ed(pair) => PublicKey::Ed25519(pair.public_key().as_ref().to_vec()),
        }
    }

    /// Signs `message`; ECDSA in the fixed form of JWS.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.pair {
            Pair::Ec(pair, _) => {
                pair.sign(&SystemRandom::new(), message).expect("signing with a valid key").as_ref().to_vec()
            }
            Pair::Ed(pair) => pair.sign(message).as_ref().to_vec(),
        }
    }
}

/// A JWS in the compact form, read but not yet verified.
#[derive(Debug, Clone)]
pub struct Jws {
    header: Map<String, Value>,
    payload: Vec<u8>,
    signing_input: String,
    signature: Vec<u8>,
    algorithm: Algorithm,
}

/// Signs `payload` (JSON) with `key`: the header is `header` with `alg` set from the key.
pub fn sign(key: &SigningKey, header: Map<String, Value>, payload: &Value) -> String {
    sign_bytes(key, header, serde_json::to_vec(payload).expect("JSON serialises").as_slice())
}

/// Signs arbitrary bytes as the payload.
pub fn sign_bytes(key: &SigningKey, mut header: Map<String, Value>, payload: &[u8]) -> String {
    header.insert("alg".into(), key.algorithm().name().into());
    let input = format!("{}.{}", b64(serde_json::to_vec(&header).expect("JSON serialises")), b64(payload));
    let signature = key.sign(input.as_bytes());
    format!("{input}.{}", b64(signature))
}

impl Jws {
    /// Reads a compact JWS: three parts, a JSON object as header with a known `alg` and no `crit`.
    pub fn decode(token: &str) -> Result<Self> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(JoseError::Malformed("not three parts"));
        };
        let header: Map<String, Value> =
            serde_json::from_slice(&unb64(h)?).map_err(|_| JoseError::Malformed("header is not a JSON object"))?;
        if header.contains_key("crit") {
            return Err(JoseError::Critical);
        }
        let alg = header.get("alg").and_then(Value::as_str).ok_or(JoseError::Malformed("no alg"))?;
        let algorithm = Algorithm::from_name(alg).ok_or_else(|| JoseError::Algorithm(alg.into()))?;
        Ok(Self { header, payload: unb64(p)?, signing_input: format!("{h}.{p}"), signature: unb64(s)?, algorithm })
    }

    /// The protected header.
    pub fn header(&self) -> &Map<String, Value> {
        &self.header
    }

    /// The header's `typ`.
    pub fn typ(&self) -> Option<&str> {
        self.header.get("typ").and_then(Value::as_str)
    }

    /// The header's `kid`.
    pub fn kid(&self) -> Option<&str> {
        self.header.get("kid").and_then(Value::as_str)
    }

    /// The algorithm the header names.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The payload's bytes – not to be trusted before [`Jws::verify`].
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The payload as a JSON object – not to be trusted before [`Jws::verify`].
    pub fn claims(&self) -> Result<Map<String, Value>> {
        serde_json::from_slice(&self.payload).map_err(|_| JoseError::Malformed("payload is not a JSON object"))
    }

    /// The certificates of `x5c` (RFC 7515, 4.1.6), DER, leaf first; empty without `x5c`.
    pub fn x5c(&self) -> Result<Vec<Vec<u8>>> {
        let Some(list) = self.header.get("x5c") else { return Ok(Vec::new()) };
        let list = list.as_array().filter(|l| !l.is_empty()).ok_or(JoseError::Malformed("x5c"))?;
        list.iter()
            .map(|c| {
                let text = c.as_str().ok_or(JoseError::Malformed("x5c"))?;
                // x5c is standard base64 with padding, not base64url.
                kernoid_codec::base64::STANDARD.decode(text).map_err(|_| JoseError::Base64)
            })
            .collect()
    }

    /// Checks the signature with `key`, if the header's algorithm is among `allowed`.
    pub fn verify(&self, key: &PublicKey, allowed: &[Algorithm]) -> Result<()> {
        if !allowed.contains(&self.algorithm) {
            return Err(JoseError::Algorithm(self.algorithm.name().into()));
        }
        key.verify(self.algorithm, self.signing_input.as_bytes(), &self.signature)
    }

    /// The input the signature covers (`header.payload`, as received).
    pub fn signing_input(&self) -> &str {
        &self.signing_input
    }
}

/// A content encryption algorithm of JWE: AES-GCM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    A128Gcm,
    A256Gcm,
}

impl Encryption {
    /// The `enc` value.
    pub fn name(self) -> &'static str {
        match self {
            Self::A128Gcm => "A128GCM",
            Self::A256Gcm => "A256GCM",
        }
    }

    /// The algorithm named `enc`.
    pub fn from_name(enc: &str) -> Option<Self> {
        match enc {
            "A128GCM" => Some(Self::A128Gcm),
            "A256GCM" => Some(Self::A256Gcm),
            _ => None,
        }
    }

    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Self::A128Gcm => &aead::AES_128_GCM,
            Self::A256Gcm => &aead::AES_256_GCM,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::A128Gcm => 16,
            Self::A256Gcm => 32,
        }
    }
}

/// The Concat KDF of NIST SP 800-56A as RFC 7518, 4.6.2 uses it for ECDH-ES in direct key agreement.
fn concat_kdf(z: &[u8], enc: Encryption, apu: &[u8], apv: &[u8]) -> Vec<u8> {
    let field = |bytes: &[u8]| [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat();
    let input = [
        &1u32.to_be_bytes()[..],
        z,
        &field(enc.name().as_bytes()),
        &field(apu),
        &field(apv),
        &((enc.key_len() * 8) as u32).to_be_bytes(),
    ]
    .concat();
    sha256(&input)[..enc.key_len()].to_vec()
}

/// A key that decrypts JWE with ECDH-ES (a verifier's response key, KPR 0022, 5.4).
pub struct AgreementKey {
    curve: Curve,
    private: agreement::PrivateKey,
}

impl std::fmt::Debug for AgreementKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgreementKey").field("curve", &self.curve).finish_non_exhaustive()
    }
}

impl AgreementKey {
    /// A new random key on `curve`.
    pub fn generate(curve: Curve) -> Result<Self> {
        let private = agreement::PrivateKey::generate(ecdh(curve)).map_err(|_| JoseError::Key("generate"))?;
        Ok(Self { curve, private })
    }

    /// Reads the private scalar (big-endian, the curve's length).
    pub fn from_scalar(curve: Curve, scalar: &[u8]) -> Result<Self> {
        let private =
            agreement::PrivateKey::from_private_key(ecdh(curve), scalar).map_err(|_| JoseError::Key("scalar"))?;
        Ok(Self { curve, private })
    }

    /// The private scalar – secret.
    pub fn scalar(&self) -> Vec<u8> {
        use aws_lc_rs::encoding::AsBigEndian as _;
        let bytes: aws_lc_rs::encoding::EcPrivateKeyBin<'_> = self.private.as_be_bytes().expect("an EC key");
        bytes.as_ref().to_vec()
    }

    /// The public key, to publish as JWK with `use: enc`.
    pub fn public_key(&self) -> PublicKey {
        let public = self.private.compute_public_key().expect("an EC key has a public key");
        PublicKey::from_point(self.curve, public.as_ref()).expect("uncompressed point")
    }
}

/// Encrypts `plaintext` to `recipient` with ECDH-ES (direct) and `enc`; `extra` goes into the protected header
/// (e.g. `kid`, `apu`, `apv` as base64url).
pub fn encrypt(
    recipient: &PublicKey,
    enc: Encryption,
    mut extra: Map<String, Value>,
    plaintext: &[u8],
) -> Result<String> {
    let PublicKey::Ec { curve, .. } = recipient else { return Err(JoseError::Key("ECDH-ES needs an EC key")) };
    let ephemeral = agreement::PrivateKey::generate(ecdh(*curve)).map_err(|_| JoseError::Key("generate"))?;
    let epk =
        PublicKey::from_point(*curve, ephemeral.compute_public_key().map_err(|_| JoseError::Key("epk"))?.as_ref())?;
    let peer = agreement::UnparsedPublicKey::new(ecdh(*curve), recipient.point());
    let z = agreement::agree(&ephemeral, &peer, JoseError::Key("agreement"), |z| Ok(z.to_vec()))?;
    let apu = extra.get("apu").and_then(Value::as_str).map(unb64).transpose()?.unwrap_or_default();
    let apv = extra.get("apv").and_then(Value::as_str).map(unb64).transpose()?.unwrap_or_default();
    let cek = concat_kdf(&z, enc, &apu, &apv);
    extra.insert("alg".into(), "ECDH-ES".into());
    extra.insert("enc".into(), enc.name().into());
    extra.insert("epk".into(), epk.to_jwk());
    let protected = b64(serde_json::to_vec(&extra).expect("JSON serialises"));
    let mut iv = [0u8; 12];
    SystemRandom::new().fill(&mut iv).map_err(|_| JoseError::Key("randomness"))?;
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(enc.aead(), &cek).map_err(|_| JoseError::Key("cek"))?);
    let mut data = plaintext.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(iv),
            aead::Aad::from(protected.as_bytes()),
            &mut data,
        )
        .map_err(|_| JoseError::Key("seal"))?;
    Ok(format!("{protected}..{}.{}.{}", b64(iv), b64(&data), b64(tag.as_ref())))
}

/// A decrypted JWE: its protected header and plaintext.
#[derive(Debug, Clone)]
pub struct Decrypted {
    pub header: Map<String, Value>,
    pub plaintext: Vec<u8>,
}

/// Decrypts a compact JWE with ECDH-ES (direct) and AES-GCM, `enc` among `allowed`.
pub fn decrypt(key: &AgreementKey, token: &str, allowed: &[Encryption]) -> Result<Decrypted> {
    let parts: Vec<&str> = token.split('.').collect();
    let [protected, encrypted_key, iv, ciphertext, tag] = parts[..] else {
        return Err(JoseError::Malformed("not five parts"));
    };
    if !encrypted_key.is_empty() {
        return Err(JoseError::Malformed("direct key agreement has no encrypted key"));
    }
    let header: Map<String, Value> =
        serde_json::from_slice(&unb64(protected)?).map_err(|_| JoseError::Malformed("header"))?;
    if header.contains_key("crit") || header.contains_key("zip") {
        return Err(JoseError::Critical);
    }
    if header.get("alg").and_then(Value::as_str) != Some("ECDH-ES") {
        return Err(JoseError::Algorithm(header.get("alg").map(|a| a.to_string()).unwrap_or_default()));
    }
    let enc_name = header.get("enc").and_then(Value::as_str).unwrap_or_default();
    let enc = Encryption::from_name(enc_name)
        .filter(|e| allowed.contains(e))
        .ok_or_else(|| JoseError::Algorithm(enc_name.into()))?;
    let epk = PublicKey::from_jwk(header.get("epk").ok_or(JoseError::Malformed("no epk"))?)?;
    let PublicKey::Ec { curve, .. } = &epk else { return Err(JoseError::Key("epk is not EC")) };
    if *curve != key.curve {
        return Err(JoseError::Key("epk on another curve"));
    }
    let peer = agreement::UnparsedPublicKey::new(ecdh(*curve), epk.point());
    let z = agreement::agree(&key.private, &peer, JoseError::Decrypt, |z| Ok(z.to_vec()))?;
    let apu = header.get("apu").and_then(Value::as_str).map(unb64).transpose()?.unwrap_or_default();
    let apv = header.get("apv").and_then(Value::as_str).map(unb64).transpose()?.unwrap_or_default();
    let cek = concat_kdf(&z, enc, &apu, &apv);
    let iv: [u8; 12] = unb64(iv)?.try_into().map_err(|_| JoseError::Malformed("iv length"))?;
    let mut data = unb64(ciphertext)?;
    let tag = unb64(tag)?;
    if tag.len() != 16 {
        return Err(JoseError::Malformed("tag length"));
    }
    data.extend_from_slice(&tag);
    let opening = aead::LessSafeKey::new(aead::UnboundKey::new(enc.aead(), &cek).map_err(|_| JoseError::Decrypt)?);
    let plaintext = opening
        .open_in_place(aead::Nonce::assume_unique_for_key(iv), aead::Aad::from(protected.as_bytes()), &mut data)
        .map_err(|_| JoseError::Decrypt)?
        .to_vec();
    Ok(Decrypted { header, plaintext })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7638_thumbprint_of_the_rsa_example() {
        // RFC 7638, 3.1.
        let jwk = json!({"kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"});
        let key = PublicKey::from_jwk(&jwk).unwrap();
        assert_eq!(b64(key.thumbprint()), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    }

    #[test]
    fn rfc7515_a3_es256_example_verifies() {
        // RFC 7515, A.3: ECDSA P-256 SHA-256.
        let jwk = json!({"kty":"EC","crv":"P-256",
            "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"});
        let token = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
        let key = PublicKey::from_jwk(&jwk).unwrap();
        let jws = Jws::decode(token).unwrap();
        jws.verify(&key, Algorithm::DEFAULT).unwrap();
        assert_eq!(jws.claims().unwrap()["iss"], "joe");
        // Changed by one character: refused.
        let bad = token.replacen("eyJpc3Mi", "eyJpc3Ni", 1);
        assert_eq!(Jws::decode(&bad).unwrap().verify(&key, Algorithm::DEFAULT), Err(JoseError::Signature));
    }

    #[test]
    fn rfc8037_ed25519_example_verifies() {
        // RFC 8037, A.4.
        let jwk = json!({"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        let token = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";
        let jws = Jws::decode(token).unwrap();
        jws.verify(&PublicKey::from_jwk(&jwk).unwrap(), Algorithm::DEFAULT).unwrap();
        assert_eq!(jws.payload(), b"Example of Ed25519 signing");
    }

    #[test]
    fn refuses_none_hmac_crit_and_algorithms_not_allowed() {
        let none = format!("{}.{}.", b64(br#"{"alg":"none"}"#), b64(b"{}"));
        assert!(matches!(Jws::decode(&none), Err(JoseError::Algorithm(_))));
        let hs = format!("{}.{}.{}", b64(br#"{"alg":"HS256"}"#), b64(b"{}"), b64(b"x"));
        assert!(matches!(Jws::decode(&hs), Err(JoseError::Algorithm(_))));
        let crit = format!("{}.{}.{}", b64(br#"{"alg":"ES256","crit":["b64"],"b64":false}"#), b64(b"{}"), b64(b"x"));
        assert!(matches!(Jws::decode(&crit), Err(JoseError::Critical)));
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let token = sign(&key, Map::new(), &json!({"a": 1}));
        let jws = Jws::decode(&token).unwrap();
        assert!(jws.verify(&key.public_key(), &[Algorithm::EdDsa]).is_err());
        jws.verify(&key.public_key(), Algorithm::DEFAULT).unwrap();
        // Padding is not base64url.
        assert_eq!(unb64("YQ=="), Err(JoseError::Base64));
    }

    #[test]
    fn a_key_of_another_type_does_not_verify() {
        let ec = SigningKey::generate(Algorithm::Es256).unwrap();
        let ed = SigningKey::generate(Algorithm::EdDsa).unwrap();
        let token = sign(&ed, Map::new(), &json!({}));
        assert!(Jws::decode(&token).unwrap().verify(&ec.public_key(), Algorithm::DEFAULT).is_err());
        let back = SigningKey::from_pkcs8(ed.to_pkcs8()).unwrap();
        assert_eq!(back.public_key(), ed.public_key());
    }

    #[test]
    fn public_jwks_with_private_members_or_off_curve_points_are_refused() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap().public_key();
        let mut jwk = key.to_jwk();
        assert_eq!(PublicKey::from_jwk(&jwk).unwrap(), key);
        jwk["d"] = "AAAA".into();
        assert!(PublicKey::from_jwk(&jwk).is_err());
        // A point off the curve: y changed by one bit.
        let PublicKey::Ec { curve, x, mut y } = key else { unreachable!() };
        y[31] ^= 1;
        let off = json!({"kty": "EC", "crv": curve.name(), "x": b64(&x), "y": b64(&y)});
        assert_eq!(PublicKey::from_jwk(&off), Err(JoseError::Key("point not on the curve")));
    }

    #[test]
    fn jwe_round_trip_and_refusals() {
        for enc in [Encryption::A128Gcm, Encryption::A256Gcm] {
            let key = AgreementKey::generate(Curve::P256).unwrap();
            let mut extra = Map::new();
            extra.insert("kid".into(), "k1".into());
            extra.insert("apv".into(), b64(b"nonce").into());
            let token = encrypt(&key.public_key(), enc, extra, b"hello").unwrap();
            let out = decrypt(&key, &token, &[enc]).unwrap();
            assert_eq!(out.plaintext, b"hello");
            assert_eq!(out.header["kid"], "k1");
            // Another key, another allowed set, a changed byte: refused.
            assert!(decrypt(&AgreementKey::generate(Curve::P256).unwrap(), &token, &[enc]).is_err());
            let other = if enc == Encryption::A128Gcm { Encryption::A256Gcm } else { Encryption::A128Gcm };
            assert!(decrypt(&key, &token, &[other]).is_err());
            let mut parts: Vec<String> = token.split('.').map(String::from).collect();
            parts[3] = b64(b"hellp");
            assert_eq!(decrypt(&key, &parts.join("."), &[enc]).unwrap_err(), JoseError::Decrypt);
            let again = AgreementKey::from_scalar(Curve::P256, &key.scalar()).unwrap();
            assert_eq!(decrypt(&again, &token, &[enc]).unwrap().plaintext, b"hello");
        }
    }

    #[test]
    fn rfc7518_c_concat_kdf_example() {
        // RFC 7518, Appendix C: ECDH-ES with A128GCM, apu "Alice", apv "Bob".
        let z = [
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128,
            106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
        ];
        let key = concat_kdf(&z, Encryption::A128Gcm, b"Alice", b"Bob");
        assert_eq!(b64(key), "VqqN6vgjbSBcIijNcacQGg");
    }
}
