// SPDX-License-Identifier: MIT
//! JOSE (feature `jose`), kernoid's one implementation, written from the RFCs: JSON Web Keys and JWK Sets (RFC 7517,
//! RFC 7518 section 6, RFC 8037) with their thumbprints (RFC 7638), JSON Web Signatures in the compact form and the
//! flattened JSON serialization (RFC 7515), the checks of a JSON Web Token's claims (RFC 7519, [`jwt`]) and JSON Web
//! Encryption in the compact form with ECDH-ES and AES-GCM (RFC 7516, RFC 7518 sections 4.6 and 5.3).
//!
//! It is strict: `none` is never an algorithm, a signature is checked only with an algorithm the caller allows and
//! the key fits – the header's `alg` alone decides nothing –, `crit` is refused (no extension is understood), and
//! encodings are base64url without padding. Signatures, MACs, key agreement and ciphers only through aws-lc-rs.
//!
//! What it writes is written as the caller gives it: headers and payloads are serialised by serde_json (members of a
//! map in its order), or taken as the exact bytes a caller passes ([`sign_raw`]) – so that tokens stay byte for byte
//! what they were.

use aws_lc_rs::{
    aead, agreement, digest,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Map, Value, json};

pub use crate::signing::{Algorithm, Curve, Error as JoseError, HmacKey, PublicKey, Signer, SigningKey};

use crate::signing::Result;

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

fn member<'a>(jwk: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    jwk.get(name).and_then(Value::as_str).ok_or(JoseError::Malformed("JWK member missing"))
}

impl PublicKey {
    /// Reads a public JWK. A JWK with private members (`d`, `p`, …, `k`) is refused: a public key is expected.
    /// Members beside the key's (`kid`, `use`, `alg`, …) are not read here.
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
                Self::from_point(curve, &[&[4][..], &x, &y].concat())
            }
            "OKP" => {
                if member(jwk, "crv")? != "Ed25519" {
                    return Err(JoseError::Key("curve"));
                }
                Self::ed25519(&unb64(member(jwk, "x")?)?)
            }
            "RSA" => {
                let n = unb64(member(jwk, "n")?)?;
                let e = unb64(member(jwk, "e")?)?;
                // RFC 7518, 6.3.1.1: the shortest encoding – no leading zero octets.
                if n.first() == Some(&0) || e.first() == Some(&0) {
                    return Err(JoseError::Key("leading zero"));
                }
                Self::rsa(&n, &e)
            }
            _ => Err(JoseError::Key("key type")),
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
}

/// The keys of a JWK Set (RFC 7517, 5) that may verify `jws`: those with its `kid` (any key when it names none),
/// for signatures (`use` absent or `sig`), with an `alg` absent or the header's, that read as public keys and fit
/// the algorithm. Keys that do not read are left out, not refused: a set may hold keys of other kinds.
pub fn candidates<'a>(jws: &'a Jws, set: &'a [Value]) -> impl Iterator<Item = PublicKey> + 'a {
    let kid = jws.kid();
    set.iter()
        .filter(move |key| kid.is_none() || key.get("kid").and_then(Value::as_str) == kid)
        .filter(|key| key.get("use").and_then(Value::as_str).is_none_or(|usage| usage == "sig"))
        // By what the name means: `EdDSA` and `Ed25519` (RFC 9864) are the same one.
        .filter(|key| {
            key.get("alg").and_then(Value::as_str).is_none_or(|alg| Algorithm::from_name(alg) == Some(jws.algorithm()))
        })
        .filter_map(|key| PublicKey::from_jwk(key).ok())
        .filter(|key| key.fits(jws.algorithm()))
}

/// The keys of a JWK Set (`{"keys": [...]}`), RFC 7517, 5.
pub fn set_keys(set: &Value) -> Result<&[Value]> {
    set.get("keys").and_then(Value::as_array).map(Vec::as_slice).ok_or(JoseError::Malformed("not a JWK Set"))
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
pub fn sign(key: &impl Signer, header: Map<String, Value>, payload: &Value) -> String {
    sign_bytes(key, header, serde_json::to_vec(payload).expect("JSON serialises").as_slice())
}

/// Signs arbitrary bytes as the payload; the header is `header` with `alg` set from the key.
pub fn sign_bytes(key: &impl Signer, mut header: Map<String, Value>, payload: &[u8]) -> String {
    header.insert("alg".into(), key.algorithm().name().into());
    let input = format!("{}.{}", b64(serde_json::to_vec(&header).expect("JSON serialises")), b64(payload));
    let signature = key.sign(input.as_bytes());
    format!("{input}.{}", b64(signature))
}

/// Signs with a header given as its exact JSON text – for tokens whose bytes are fixed (a header of members in an
/// order of its own). The header must be a JSON object naming the key's `alg`, without `crit`.
pub fn sign_raw(key: &impl Signer, header: &str, payload: &[u8]) -> Result<String> {
    let parsed: Map<String, Value> =
        serde_json::from_str(header).map_err(|_| JoseError::Malformed("header is not a JSON object"))?;
    if parsed.contains_key("crit") {
        return Err(JoseError::Critical);
    }
    if parsed.get("alg").and_then(Value::as_str) != Some(key.algorithm().name()) {
        return Err(JoseError::Algorithm("the header's alg is not the key's".into()));
    }
    let input = format!("{}.{}", b64(header), b64(payload));
    let signature = key.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64(signature)))
}

/// A JWS in the flattened JSON serialization (RFC 7515, 7.2.2) – `{"payload", "protected", "signature"}`, as ACME
/// sends its requests (RFC 8555, 6.2). The header is `header` with `alg` set from the key; an empty payload is the
/// empty string.
pub fn sign_flattened(key: &impl Signer, mut header: Map<String, Value>, payload: &[u8]) -> Value {
    header.insert("alg".into(), key.algorithm().name().into());
    let protected = b64(serde_json::to_vec(&header).expect("JSON serialises"));
    let payload = b64(payload);
    let signature = key.sign(format!("{protected}.{payload}").as_bytes());
    json!({ "protected": protected, "payload": payload, "signature": b64(signature) })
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

    /// Reads only the protected header of a compact JWS – to find its key (`kid`) before anything is checked.
    pub fn header_of(token: &str) -> Result<Map<String, Value>> {
        let h = token.split('.').next().unwrap_or_default();
        serde_json::from_slice(&unb64(h)?).map_err(|_| JoseError::Malformed("header is not a JSON object"))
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

    /// The algorithm the header names – a claim, not yet a fact: [`Jws::verify`] decides.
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

    /// Checks the signature with `key`, if the header's algorithm is among `allowed` and fits the key.
    pub fn verify(&self, key: &PublicKey, allowed: &[Algorithm]) -> Result<()> {
        if !allowed.contains(&self.algorithm) {
            return Err(JoseError::Algorithm(self.algorithm.name().into()));
        }
        key.verify(self.algorithm, self.signing_input.as_bytes(), &self.signature)
    }

    /// Checks a MAC with `key`, if the header's algorithm is the key's and among `allowed`.
    pub fn verify_hmac(&self, key: &HmacKey, allowed: &[Algorithm]) -> Result<()> {
        if !allowed.contains(&self.algorithm) || self.algorithm != key.algorithm() {
            return Err(JoseError::Algorithm(self.algorithm.name().into()));
        }
        key.verify(self.signing_input.as_bytes(), &self.signature)
    }

    /// Checks the signature with the keys of a JWK Set ([`candidates`]): verified if one of them verifies it.
    pub fn verify_with_set(&self, set: &[Value], allowed: &[Algorithm]) -> Result<()> {
        if !allowed.contains(&self.algorithm) {
            return Err(JoseError::Algorithm(self.algorithm.name().into()));
        }
        let mut found = false;
        for key in candidates(self, set) {
            found = true;
            if key.verify(self.algorithm, self.signing_input.as_bytes(), &self.signature).is_ok() {
                return Ok(());
            }
        }
        Err(if found { JoseError::Signature } else { JoseError::Key("no key of the set fits") })
    }

    /// The input the signature covers (`header.payload`, as received).
    pub fn signing_input(&self) -> &str {
        &self.signing_input
    }
}

/// The checks of a JSON Web Token's registered claims (RFC 7519, 4.1): issuer, audience, expiry, not-before and
/// issue time. The time is the caller's – this crate has no clock – and so is the clock skew it tolerates.
pub mod jwt {
    use serde_json::{Map, Value};

    /// What a token's claims must say.
    #[derive(Debug, Clone, Copy)]
    pub struct Expected<'a> {
        /// `iss` must be exactly this, if given.
        pub issuer: Option<&'a str>,
        /// `aud` – a string or an array of strings – must contain this, if given.
        pub audience: Option<&'a str>,
        /// Seconds since the epoch.
        pub now: i64,
        /// Seconds of clock skew accepted for `exp`, `nbf` and `iat`.
        pub leeway: i64,
        /// Whether a token without `exp` is refused.
        pub require_expiry: bool,
    }

    /// Why claims are refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
    pub enum ClaimError {
        #[error("comes from another issuer")]
        Issuer,
        #[error("is for another audience")]
        Audience,
        #[error("has expired")]
        Expired,
        #[error("is not valid yet")]
        NotYetValid,
        #[error("was issued in the future")]
        IssuedInFuture,
        #[error("has a claim of the wrong type: {0}")]
        Type(&'static str),
    }

    /// The audiences of `aud`: one string or an array of strings (RFC 7519, 4.1.3).
    pub fn audiences(claims: &Map<String, Value>) -> Vec<&str> {
        match claims.get("aud") {
            Some(Value::String(one)) => vec![one.as_str()],
            Some(Value::Array(many)) => many.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        }
    }

    fn time(claims: &Map<String, Value>, name: &'static str) -> Result<Option<i64>, ClaimError> {
        match claims.get(name) {
            None => Ok(None),
            Some(value) => value.as_i64().map(Some).ok_or(ClaimError::Type(name)),
        }
    }

    /// Checks `claims` against `expected`. A token expires once `exp + leeway` lies before `now`; it is not valid
    /// while `nbf - leeway` or `iat - leeway` lies after it. Times are integers (NumericDate without fractions).
    pub fn check(claims: &Map<String, Value>, expected: &Expected<'_>) -> Result<(), ClaimError> {
        if let Some(issuer) = expected.issuer
            && claims.get("iss").and_then(Value::as_str) != Some(issuer)
        {
            return Err(ClaimError::Issuer);
        }
        if let Some(audience) = expected.audience
            && !audiences(claims).contains(&audience)
        {
            return Err(ClaimError::Audience);
        }
        match time(claims, "exp")? {
            Some(exp) if exp.saturating_add(expected.leeway) < expected.now => return Err(ClaimError::Expired),
            None if expected.require_expiry => return Err(ClaimError::Expired),
            _ => {}
        }
        if time(claims, "nbf")?.is_some_and(|nbf| nbf.saturating_sub(expected.leeway) > expected.now) {
            return Err(ClaimError::NotYetValid);
        }
        if time(claims, "iat")?.is_some_and(|iat| iat.saturating_sub(expected.leeway) > expected.now) {
            return Err(ClaimError::IssuedInFuture);
        }
        Ok(())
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
        let private = agreement::PrivateKey::generate(curve.ecdh()).map_err(|_| JoseError::Key("generate"))?;
        Ok(Self { curve, private })
    }

    /// Reads the private scalar (big-endian, the curve's length).
    pub fn from_scalar(curve: Curve, scalar: &[u8]) -> Result<Self> {
        let private =
            agreement::PrivateKey::from_private_key(curve.ecdh(), scalar).map_err(|_| JoseError::Key("scalar"))?;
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
    let ephemeral = agreement::PrivateKey::generate(curve.ecdh()).map_err(|_| JoseError::Key("generate"))?;
    let epk =
        PublicKey::from_point(*curve, ephemeral.compute_public_key().map_err(|_| JoseError::Key("epk"))?.as_ref())?;
    let peer = agreement::UnparsedPublicKey::new(curve.ecdh(), recipient.point());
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
    let peer = agreement::UnparsedPublicKey::new(curve.ecdh(), epk.point());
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
    fn a_key_whose_alg_is_another_name_of_the_same_algorithm_verifies() {
        let key = SigningKey::generate(Algorithm::EdDsa).unwrap();
        let token = sign(&key, Map::new(), &json!({"a": 1}));
        let jws = Jws::decode(&token).unwrap();
        let named = |alg: &str| {
            let mut jwk = key.public_key().to_jwk();
            jwk["alg"] = alg.into();
            vec![jwk]
        };
        for alg in ["Ed25519", "EdDSA"] {
            assert_eq!(candidates(&jws, &named(alg)).count(), 1, "{alg}");
        }
        for alg in ["ES256", "none", ""] {
            assert_eq!(candidates(&jws, &named(alg)).count(), 0, "{alg}");
        }
    }

    #[test]
    fn refuses_none_crit_and_algorithms_not_allowed_or_not_fitting() {
        let none = format!("{}.{}.", b64(br#"{"alg":"none"}"#), b64(b"{}"));
        assert!(matches!(Jws::decode(&none), Err(JoseError::Algorithm(_))));
        let crit = format!("{}.{}.{}", b64(br#"{"alg":"ES256","crit":["b64"],"b64":false}"#), b64(b"{}"), b64(b"x"));
        assert!(matches!(Jws::decode(&crit), Err(JoseError::Critical)));
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let token = sign(&key, Map::new(), &json!({"a": 1}));
        let jws = Jws::decode(&token).unwrap();
        assert!(jws.verify(&key.public_key(), &[Algorithm::EdDsa]).is_err());
        jws.verify(&key.public_key(), Algorithm::DEFAULT).unwrap();
        // Padding is not base64url.
        assert_eq!(unb64("YQ=="), Err(JoseError::Base64));
        // The header claims HS256 for a token an ES256 key signed: an HMAC key of the public key's bytes (the old
        // confusion of algorithms) is refused – the key's algorithm decides, not the header.
        let point = key.public_key().point();
        let forged = sign(&HmacKey::new(Algorithm::Hs256, &point).unwrap(), Map::new(), &json!({"a": 2}));
        let forged = Jws::decode(&forged).unwrap();
        assert!(forged.verify(&key.public_key(), &[Algorithm::Es256, Algorithm::Hs256]).is_err());
        let wrong = HmacKey::new(Algorithm::Hs384, &[7; 48]).unwrap();
        assert!(forged.verify_hmac(&wrong, &[Algorithm::Hs256, Algorithm::Hs384]).is_err());
        assert!(forged.verify_hmac(&HmacKey::new(Algorithm::Hs256, &point).unwrap(), &[Algorithm::Es256]).is_err());
    }

    #[test]
    fn raw_headers_are_signed_as_given_and_checked() {
        let key = HmacKey::new(Algorithm::Hs256, &[1; 32]).unwrap();
        let token = sign_raw(&key, r#"{"typ":"JWT","alg":"HS256"}"#, b"{}").unwrap();
        assert!(token.starts_with(&b64(br#"{"typ":"JWT","alg":"HS256"}"#)));
        Jws::decode(&token).unwrap().verify_hmac(&key, &[Algorithm::Hs256]).unwrap();
        assert!(sign_raw(&key, r#"{"alg":"HS384"}"#, b"{}").is_err());
        assert!(sign_raw(&key, r#"{"alg":"HS256","crit":["x"]}"#, b"{}").is_err());
        assert!(sign_raw(&key, "not JSON", b"{}").is_err());
    }

    #[test]
    fn a_set_verifies_with_the_key_it_names() {
        let (a, b) = (SigningKey::generate(Algorithm::Es256).unwrap(), SigningKey::generate(Algorithm::Rs256).unwrap());
        let jwk = |key: &SigningKey, kid: &str, extra: Value| {
            let mut jwk = key.public_key().to_jwk();
            jwk["kid"] = kid.into();
            for (k, v) in extra.as_object().unwrap() {
                jwk[k] = v.clone();
            }
            jwk
        };
        let set = vec![
            json!({"kty": "oct", "k": "AAAA", "kid": "secret"}),
            jwk(&a, "a", json!({"use": "sig"})),
            jwk(&b, "b", json!({"alg": "RS256"})),
        ];
        let mut header = Map::new();
        header.insert("kid".into(), "b".into());
        let token = Jws::decode(&sign(&b, header, &json!({}))).unwrap();
        token.verify_with_set(&set, Algorithm::OPENID).unwrap();
        assert!(token.verify_with_set(&set, Algorithm::DEFAULT).is_err(), "RS256 not allowed");
        // Without a kid any fitting key is tried; with another kid none is.
        let token = Jws::decode(&sign(&a, Map::new(), &json!({}))).unwrap();
        token.verify_with_set(&set, Algorithm::OPENID).unwrap();
        let mut header = Map::new();
        header.insert("kid".into(), "b".into());
        let token = Jws::decode(&sign(&a, header, &json!({}))).unwrap();
        assert!(token.verify_with_set(&set, Algorithm::OPENID).is_err());
        // A key for encryption, or with another alg, does not verify.
        let set = vec![jwk(&a, "a", json!({"use": "enc"})), jwk(&a, "a2", json!({"alg": "ES384"}))];
        let token = Jws::decode(&sign(&a, Map::new(), &json!({}))).unwrap();
        assert!(token.verify_with_set(&set, Algorithm::OPENID).is_err());
        assert_eq!(set_keys(&json!({"keys": []})).unwrap().len(), 0);
        assert!(set_keys(&json!({"key": []})).is_err());
    }

    #[test]
    fn the_flattened_serialization_signs_protected_and_payload() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let mut header = Map::new();
        header.insert("nonce".into(), "n".into());
        let body = sign_flattened(&key, header, b"");
        assert_eq!(body["payload"], "");
        let input = format!("{}.{}", body["protected"].as_str().unwrap(), body["payload"].as_str().unwrap());
        let signature = unb64(body["signature"].as_str().unwrap()).unwrap();
        key.public_key().verify(Algorithm::Es256, input.as_bytes(), &signature).unwrap();
        let header: Value = serde_json::from_slice(&unb64(body["protected"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(header, json!({"alg": "ES256", "nonce": "n"}));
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
        // Leading zeros in RSA members, unknown key types and curves.
        let rsa = SigningKey::generate(Algorithm::Rs256).unwrap().public_key();
        let mut jwk = rsa.to_jwk();
        let PublicKey::Rsa { n, .. } = &rsa else { unreachable!() };
        jwk["n"] = b64([&[0][..], n].concat()).into();
        assert_eq!(PublicKey::from_jwk(&jwk), Err(JoseError::Key("leading zero")));
        assert!(PublicKey::from_jwk(&json!({"kty": "oct", "kid": "x"})).is_err());
        assert!(PublicKey::from_jwk(&json!({"kty": "OKP", "crv": "X25519", "x": b64([9; 32])})).is_err());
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

    #[test]
    fn claims_are_checked_with_the_callers_clock() {
        use jwt::{ClaimError, Expected, check};
        let claims = |value: Value| value.as_object().unwrap().clone();
        let now = 1_800_000_000;
        let expected =
            Expected { issuer: Some("https://i"), audience: Some("c"), now, leeway: 60, require_expiry: true };
        let good = claims(json!({"iss": "https://i", "aud": ["x", "c"], "exp": now, "nbf": now, "iat": now}));
        check(&good, &expected).unwrap();
        let with = |name: &str, value: Value| {
            let mut c = good.clone();
            c.insert(name.into(), value);
            check(&c, &expected)
        };
        assert_eq!(with("iss", json!("https://i/")), Err(ClaimError::Issuer));
        assert_eq!(with("aud", json!("x")), Err(ClaimError::Audience));
        assert_eq!(with("aud", json!(["x"])), Err(ClaimError::Audience));
        assert_eq!(with("exp", json!(now - 61)), Err(ClaimError::Expired));
        assert_eq!(with("exp", json!(now - 60)), Ok(()));
        assert_eq!(with("exp", json!(1.8e9)), Err(ClaimError::Type("exp")));
        assert_eq!(with("nbf", json!(now + 61)), Err(ClaimError::NotYetValid));
        assert_eq!(with("iat", json!(now + 61)), Err(ClaimError::IssuedInFuture));
        assert_eq!(with("iat", json!(now + 60)), Ok(()));
        let mut no_exp = good.clone();
        no_exp.remove("exp");
        assert_eq!(check(&no_exp, &expected), Err(ClaimError::Expired));
        check(&no_exp, &Expected { require_expiry: false, ..expected }).unwrap();
        check(&claims(json!({})), &Expected { issuer: None, audience: None, require_expiry: false, ..expected })
            .unwrap();
    }
}
