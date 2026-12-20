// SPDX-License-Identifier: MIT
//! Selective Disclosure for JWTs (KPR 0022, 4; IETF SD-JWT): issuing with disclosures and decoys, reading and
//! checking what a holder presents, key binding, and presenting a subset.
//!
//! The form is `<issuer JWT>~<disclosure>~…~<KB-JWT or nothing>`. A disclosure is base64url of the JSON array
//! `[salt, name, value]` (an object member) or `[salt, value]` (an array element); the issuer JWT carries the
//! base64url digests of the disclosures' ASCII in `_sd` arrays and in `{"...": digest}` array elements.
//!
//! Reading refuses (KPR 0022, 4.3): a digest that appears twice, a disclosure no digest refers to, a disclosure
//! that is not a JSON array of two or three elements, a salt that is not a string, a claim name `_sd` or `...`, a
//! name that is already there, `_sd` that is not an array of strings, `{"...": …}` with other members, an `_sd_alg`
//! other than SHA-256/384/512, and – where a key binding is required – a KB-JWT that is missing or does not verify.

use aws_lc_rs::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{Map, Value, json};

use kernoid_crypt::jose::{self, Algorithm, JoseError, Jws, PublicKey, SigningKey, b64, unb64};

/// Why an SD-JWT is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SdJwtError {
    /// Of the issuer JWT, a disclosure or the KB-JWT.
    #[error("JOSE: {0}")]
    Jose(#[from] JoseError),
    /// Not the form `<JWT>~…~`.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// A disclosure that is not `[salt, name, value]` or `[salt, value]`.
    #[error("malformed disclosure: {0}")]
    Disclosure(&'static str),
    /// A digest that appears twice in the payload or among the disclosures.
    #[error("digest appears twice")]
    DuplicateDigest,
    /// A disclosure that no digest refers to.
    #[error("disclosure not referred to")]
    Unreferenced,
    /// A disclosed name that is already a claim of its object, or `_sd`/`...`.
    #[error("claim name not allowed or already there: {0}")]
    Name(String),
    /// An `_sd_alg` that is not known.
    #[error("hash algorithm not supported: {0}")]
    HashAlgorithm(String),
    /// No key binding where one is required, or one that does not verify or fit.
    #[error("key binding: {0}")]
    KeyBinding(&'static str),
    /// A claim path that is not there.
    #[error("no such claim")]
    NoSuchClaim,
}

type Result<T> = std::result::Result<T, SdJwtError>;

/// The hash of the digests (`_sd_alg`, IANA "Named Information Hash Algorithm" names).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    /// The `_sd_alg` value.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
            Self::Sha384 => "sha-384",
            Self::Sha512 => "sha-512",
        }
    }

    fn from_name(name: &str) -> Result<Self> {
        match name {
            "sha-256" => Ok(Self::Sha256),
            "sha-384" => Ok(Self::Sha384),
            "sha-512" => Ok(Self::Sha512),
            other => Err(SdJwtError::HashAlgorithm(other.into())),
        }
    }

    /// base64url of the hash of `text`'s ASCII.
    pub fn digest(self, text: &str) -> String {
        let alg = match self {
            Self::Sha256 => &digest::SHA256,
            Self::Sha384 => &digest::SHA384,
            Self::Sha512 => &digest::SHA512,
        };
        b64(digest::digest(alg, text.as_bytes()))
    }

    fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// One step of a claim path: a member's name or an array's index (as DCQL's paths, KPR 0022, 6.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Step {
    Name(String),
    Index(usize),
}

impl From<&str> for Step {
    fn from(name: &str) -> Self {
        Self::Name(name.into())
    }
}

impl From<usize> for Step {
    fn from(index: usize) -> Self {
        Self::Index(index)
    }
}

/// A path of steps from the payload's top.
pub type Path = Vec<Step>;

/// Builds a [`Path`]: `path!["address", "street"]`, `path!["nationalities", 0]`.
#[macro_export]
macro_rules! path {
    ($($step:expr),* $(,)?) => { vec![$($crate::sdjwt::Step::from($step)),*] };
}

/// A disclosure as it was received or made: its encoding and what it says.
#[derive(Debug, Clone, PartialEq)]
pub struct Disclosure {
    encoded: String,
    salt: String,
    name: Option<String>,
    value: Value,
}

fn salt() -> String {
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).expect("randomness");
    b64(bytes)
}

impl Disclosure {
    /// A new disclosure with a random salt of 128 bits: of an object member when `name` is given, of an array
    /// element otherwise.
    pub fn new(name: Option<&str>, value: Value) -> Self {
        let salt = salt();
        let array = match name {
            Some(name) => json!([salt, name, value]),
            None => json!([salt, value]),
        };
        Self {
            encoded: b64(serde_json::to_vec(&array).expect("JSON serialises")),
            salt,
            name: name.map(String::from),
            value,
        }
    }

    /// Reads a disclosure.
    pub fn decode(encoded: &str) -> Result<Self> {
        let bytes = unb64(encoded)?;
        let array: Value = serde_json::from_slice(&bytes).map_err(|_| SdJwtError::Disclosure("not JSON"))?;
        let Value::Array(items) = array else { return Err(SdJwtError::Disclosure("not an array")) };
        let salt = items.first().and_then(Value::as_str).ok_or(SdJwtError::Disclosure("salt"))?.to_string();
        let (name, value) = match items.len() {
            2 => (None, items[1].clone()),
            3 => {
                let name = items[1].as_str().ok_or(SdJwtError::Disclosure("name is not a string"))?;
                if name == "_sd" || name == "..." {
                    return Err(SdJwtError::Name(name.into()));
                }
                (Some(name.to_string()), items[2].clone())
            }
            _ => return Err(SdJwtError::Disclosure("not two or three elements")),
        };
        Ok(Self { encoded: encoded.into(), salt, name, value })
    }

    /// The encoding, as it travels.
    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    /// The member's name; `None` for an array element.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The disclosed value.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// The digest the issuer JWT refers to it by.
    pub fn digest(&self, hash: Hash) -> String {
        hash.digest(&self.encoded)
    }
}

/// What an issuer puts into an SD-JWT: the claims, which of them are selectively disclosable, decoys.
#[derive(Debug, Clone)]
pub struct Builder {
    claims: Map<String, Value>,
    disclosable: Vec<Path>,
    decoys: usize,
    hash: Hash,
    header: Map<String, Value>,
}

impl Builder {
    /// Starts from the claims as they would be fully disclosed.
    pub fn new(claims: Map<String, Value>) -> Self {
        Self { claims, disclosable: Vec::new(), decoys: 0, hash: Hash::Sha256, header: Map::new() }
    }

    /// Makes the claim at `path` selectively disclosable. Paths inside one another make nested disclosures: the
    /// inner claim is hidden in the outer one's value.
    pub fn disclosable(mut self, path: Path) -> Self {
        self.disclosable.push(path);
        self
    }

    /// Adds up to `decoys` random digests to every `_sd` array – so that the number of claims does not show.
    pub fn decoys(mut self, decoys: usize) -> Self {
        self.decoys = decoys;
        self
    }

    /// A member of the protected header (`typ`, `kid`, `x5c`, …).
    pub fn header(mut self, name: &str, value: Value) -> Self {
        self.header.insert(name.into(), value);
        self
    }

    /// Signs: the issuer JWT with all disclosures, ending in `~` (no key binding).
    pub fn sign(self, key: &SigningKey) -> Result<Issued> {
        let mut disclosures = Vec::new();
        let mut claims = Value::Object(self.claims);
        // Deepest first, so that a claim hidden inside another is hidden before the outer one is.
        let mut paths = self.disclosable.clone();
        paths.sort_by_key(|p| std::cmp::Reverse(p.len()));
        // Array elements: remove from the highest index down, so indexes stay right.
        paths.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
        for path in &paths {
            let (last, parent_path) = path.split_last().ok_or(SdJwtError::NoSuchClaim)?;
            let parent = pointer_mut(&mut claims, parent_path)?;
            match (parent, last) {
                (Value::Object(object), Step::Name(name)) => {
                    let value = object.remove(name).ok_or(SdJwtError::NoSuchClaim)?;
                    let disclosure = Disclosure::new(Some(name), value);
                    let sd = object.entry("_sd").or_insert_with(|| Value::Array(Vec::new()));
                    sd.as_array_mut().ok_or(SdJwtError::Malformed("_sd"))?.push(disclosure.digest(self.hash).into());
                    disclosures.push(disclosure);
                }
                (Value::Array(array), Step::Index(index)) => {
                    let element = array.get_mut(*index).ok_or(SdJwtError::NoSuchClaim)?;
                    let disclosure = Disclosure::new(None, element.take());
                    *element = json!({"...": disclosure.digest(self.hash)});
                    disclosures.push(disclosure);
                }
                _ => return Err(SdJwtError::NoSuchClaim),
            }
        }
        add_decoys(&mut claims, self.decoys, self.hash);
        let Value::Object(mut payload) = claims else { unreachable!("started as an object") };
        if !disclosures.is_empty() {
            payload.insert("_sd_alg".into(), self.hash.name().into());
        }
        let jwt = jose::sign(key, self.header, &Value::Object(payload));
        Ok(Issued { jwt, disclosures })
    }
}

fn pointer_mut<'a>(mut value: &'a mut Value, path: &[Step]) -> Result<&'a mut Value> {
    for step in path {
        value = match (value, step) {
            (Value::Object(o), Step::Name(n)) => o.get_mut(n).ok_or(SdJwtError::NoSuchClaim)?,
            (Value::Array(a), Step::Index(i)) => a.get_mut(*i).ok_or(SdJwtError::NoSuchClaim)?,
            _ => return Err(SdJwtError::NoSuchClaim),
        };
    }
    Ok(value)
}

fn add_decoys(value: &mut Value, decoys: usize, hash: Hash) {
    match value {
        Value::Object(object) => {
            if let Some(Value::Array(sd)) = object.get_mut("_sd")
                && decoys > 0
            {
                let mut count = [0u8; 1];
                SystemRandom::new().fill(&mut count).expect("randomness");
                for _ in 0..=(count[0] as usize % decoys) {
                    sd.push(hash.digest(&salt()).into());
                }
                // Sorted, so that the order says nothing about which claim is which.
                sd.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
            for (name, v) in object.iter_mut() {
                if name != "_sd" {
                    add_decoys(v, decoys, hash);
                }
            }
        }
        Value::Array(array) => array.iter_mut().for_each(|v| add_decoys(v, decoys, hash)),
        _ => {}
    }
}

/// An SD-JWT as the issuer gives it to the holder.
#[derive(Debug, Clone)]
pub struct Issued {
    pub jwt: String,
    pub disclosures: Vec<Disclosure>,
}

impl Issued {
    /// The serialisation: `<JWT>~<D1>~…~<Dn>~`.
    pub fn serialize(&self) -> String {
        let mut out = self.jwt.clone();
        out.push('~');
        for d in &self.disclosures {
            out.push_str(d.encoded());
            out.push('~');
        }
        out
    }
}

/// An SD-JWT read from its serialisation, with or without a KB-JWT – not yet checked.
#[derive(Debug, Clone)]
pub struct SdJwt {
    jws: Jws,
    jwt: String,
    disclosures: Vec<Disclosure>,
    key_binding: Option<Jws>,
    /// What the KB-JWT's `sd_hash` covers: everything up to and including the last `~`.
    presented: String,
}

/// Claims read from an SD-JWT after its signature, digests and – if asked – key binding were checked.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The payload with the presented disclosures in their places, without `_sd`, `...` and `_sd_alg`.
    pub claims: Map<String, Value>,
    /// The path of each presented disclosure, in the order presented.
    pub disclosed: Vec<Path>,
    /// The KB-JWT's claims, when it had one.
    pub key_binding: Option<Map<String, Value>>,
}

/// What the KB-JWT must say (KPR 0022, 4.4).
#[derive(Debug, Clone)]
pub struct Binding<'a> {
    /// The verifier's identifier, as `aud`.
    pub audience: &'a str,
    /// The verifier's nonce.
    pub nonce: &'a str,
    /// `iat` must lie between `now - max_age` and `now + leeway` (Unix seconds).
    pub now: i64,
    pub max_age: i64,
    pub leeway: i64,
    /// The algorithms accepted for the holder's signature.
    pub algorithms: &'a [Algorithm],
}

impl SdJwt {
    /// Reads `<JWT>~<D1>~…~<Dn>~[<KB-JWT>]`.
    pub fn parse(text: &str) -> Result<Self> {
        let last = text.rfind('~').ok_or(SdJwtError::Malformed("no ~"))?;
        let presented = &text[..=last];
        let kb = &text[last + 1..];
        let mut parts = presented[..last].split('~');
        let jwt = parts.next().ok_or(SdJwtError::Malformed("no JWT"))?;
        let jws = Jws::decode(jwt)?;
        let disclosures = parts
            .map(|d| if d.is_empty() { Err(SdJwtError::Malformed("empty disclosure")) } else { Disclosure::decode(d) })
            .collect::<Result<Vec<_>>>()?;
        let key_binding = if kb.is_empty() { None } else { Some(Jws::decode(kb)?) };
        Ok(Self { jws, jwt: jwt.into(), disclosures, key_binding, presented: presented.into() })
    }

    /// The issuer JWT, read but not verified.
    pub fn issuer_jwt(&self) -> &Jws {
        &self.jws
    }

    /// The disclosures presented.
    pub fn disclosures(&self) -> &[Disclosure] {
        &self.disclosures
    }

    /// The KB-JWT, if any.
    pub fn key_binding(&self) -> Option<&Jws> {
        self.key_binding.as_ref()
    }

    /// Checks the issuer's signature with `issuer`, puts the disclosures in their places and – when `binding` is
    /// given – requires and checks the key binding against the key in `cnf.jwk`.
    pub fn verify(
        &self,
        issuer: &PublicKey,
        algorithms: &[Algorithm],
        binding: Option<&Binding<'_>>,
    ) -> Result<Verified> {
        self.jws.verify(issuer, algorithms)?;
        let (claims, disclosed) = self.reconstruct()?;
        let key_binding = match binding {
            None => None,
            Some(binding) => Some(self.check_binding(&claims, binding)?),
        };
        Ok(Verified { claims, disclosed, key_binding })
    }

    /// The claims with the disclosures in their places – without checking any signature.
    pub fn reconstruct(&self) -> Result<(Map<String, Value>, Vec<Path>)> {
        let mut payload = self.jws.claims()?;
        let hash = match payload.remove("_sd_alg") {
            None => Hash::Sha256,
            Some(Value::String(name)) => Hash::from_name(&name)?,
            Some(_) => return Err(SdJwtError::HashAlgorithm("not a string".into())),
        };
        let mut by_digest = std::collections::HashMap::new();
        for (i, d) in self.disclosures.iter().enumerate() {
            if by_digest.insert(d.digest(hash), i).is_some() {
                return Err(SdJwtError::DuplicateDigest);
            }
        }
        let mut state = Walk {
            hash,
            by_digest,
            seen: std::collections::HashSet::new(),
            paths: vec![None; self.disclosures.len()],
            disclosures: &self.disclosures,
        };
        let mut value = Value::Object(payload);
        state.walk(&mut value, &mut Vec::new())?;
        if state.paths.iter().any(Option::is_none) {
            return Err(SdJwtError::Unreferenced);
        }
        let Value::Object(claims) = value else { unreachable!() };
        Ok((claims, state.paths.into_iter().map(|p| p.expect("checked")).collect()))
    }

    fn check_binding(&self, claims: &Map<String, Value>, binding: &Binding<'_>) -> Result<Map<String, Value>> {
        let kb = self.key_binding.as_ref().ok_or(SdJwtError::KeyBinding("missing"))?;
        if kb.typ() != Some("kb+jwt") {
            return Err(SdJwtError::KeyBinding("typ is not kb+jwt"));
        }
        let jwk = claims.get("cnf").and_then(|c| c.get("jwk")).ok_or(SdJwtError::KeyBinding("no cnf.jwk"))?;
        let holder = PublicKey::from_jwk(jwk)?;
        kb.verify(&holder, binding.algorithms).map_err(|_| SdJwtError::KeyBinding("signature"))?;
        let kb_claims = kb.claims()?;
        if kb_claims.get("aud").and_then(Value::as_str) != Some(binding.audience) {
            return Err(SdJwtError::KeyBinding("aud"));
        }
        if kb_claims.get("nonce").and_then(Value::as_str) != Some(binding.nonce) {
            return Err(SdJwtError::KeyBinding("nonce"));
        }
        let iat = kb_claims.get("iat").and_then(Value::as_i64).ok_or(SdJwtError::KeyBinding("iat"))?;
        if iat > binding.now + binding.leeway || iat < binding.now - binding.max_age {
            return Err(SdJwtError::KeyBinding("iat out of range"));
        }
        let hash = match self.jws.claims()?.get("_sd_alg").and_then(Value::as_str) {
            Some(name) => Hash::from_name(name)?,
            None => Hash::Sha256,
        };
        if kb_claims.get("sd_hash").and_then(Value::as_str) != Some(hash.digest(&self.presented).as_str()) {
            return Err(SdJwtError::KeyBinding("sd_hash"));
        }
        Ok(kb_claims)
    }

    /// A presentation of this SD-JWT (the holder's): only the disclosures needed for the claims at `reveal` – each
    /// with everything inside it and the disclosures of every claim on its way –, with a KB-JWT when `holder` is given.
    pub fn present(&self, reveal: &[Path], holder: Option<(&SigningKey, &str, &str, i64)>) -> Result<String> {
        let (_, paths) = self.reconstruct()?;
        let mut out = format!("{}~", self.jwt);
        for (disclosure, path) in self.disclosures.iter().zip(&paths) {
            let wanted = reveal.iter().any(|r| r.starts_with(path) || path.starts_with(r));
            if wanted {
                out.push_str(disclosure.encoded());
                out.push('~');
            }
        }
        if let Some((key, audience, nonce, iat)) = holder {
            let hash = match self.jws.claims()?.get("_sd_alg").and_then(Value::as_str) {
                Some(name) => Hash::from_name(name)?,
                None => Hash::Sha256,
            };
            let mut header = Map::new();
            header.insert("typ".into(), "kb+jwt".into());
            let kb = jose::sign(
                key,
                header,
                &json!({"iat": iat, "aud": audience, "nonce": nonce, "sd_hash": hash.digest(&out)}),
            );
            out.push_str(&kb);
        }
        Ok(out)
    }
}

struct Walk<'a> {
    hash: Hash,
    by_digest: std::collections::HashMap<String, usize>,
    seen: std::collections::HashSet<String>,
    paths: Vec<Option<Path>>,
    disclosures: &'a [Disclosure],
}

impl Walk<'_> {
    /// The disclosure a digest refers to, if presented; every digest – presented or a decoy – may appear once only.
    fn take(&mut self, digest: &str, path: &Path) -> Result<Option<usize>> {
        if !self.seen.insert(digest.to_string()) {
            return Err(SdJwtError::DuplicateDigest);
        }
        if digest.len() != b64(vec![0; self.hash.len()]).len() {
            return Err(SdJwtError::Malformed("digest length"));
        }
        let Some(&i) = self.by_digest.get(digest) else { return Ok(None) };
        self.paths[i] = Some(path.clone());
        Ok(Some(i))
    }

    fn walk(&mut self, value: &mut Value, path: &mut Path) -> Result<()> {
        match value {
            Value::Object(object) => {
                if object.contains_key("...") {
                    return Err(SdJwtError::Malformed("... outside an array"));
                }
                let sd = match object.remove("_sd") {
                    None => Vec::new(),
                    Some(Value::Array(list)) => list,
                    Some(_) => return Err(SdJwtError::Malformed("_sd is not an array")),
                };
                for (name, v) in object.iter_mut() {
                    path.push(Step::Name(name.clone()));
                    self.walk(v, path)?;
                    path.pop();
                }
                for digest in sd {
                    let digest = digest.as_str().ok_or(SdJwtError::Malformed("_sd holds a non-string"))?;
                    let Some(i) = self.take(digest, path)? else { continue };
                    let disclosure = &self.disclosures[i];
                    let name = disclosure.name().ok_or(SdJwtError::Disclosure("array element in _sd"))?;
                    if object.contains_key(name) {
                        return Err(SdJwtError::Name(name.into()));
                    }
                    let mut v = disclosure.value().clone();
                    path.push(Step::Name(name.into()));
                    self.paths[i] = Some(path.clone());
                    self.walk(&mut v, path)?;
                    path.pop();
                    object.insert(name.into(), v);
                }
            }
            Value::Array(array) => {
                let mut out = Vec::with_capacity(array.len());
                for element in std::mem::take(array) {
                    let index = out.len();
                    let hidden = match &element {
                        Value::Object(o) if o.contains_key("...") => {
                            if o.len() != 1 {
                                return Err(SdJwtError::Malformed("... with other members"));
                            }
                            Some(o["..."].as_str().ok_or(SdJwtError::Malformed("... is not a string"))?.to_string())
                        }
                        _ => None,
                    };
                    path.push(Step::Index(index));
                    match hidden {
                        None => {
                            let mut element = element;
                            self.walk(&mut element, path)?;
                            out.push(element);
                        }
                        Some(digest) => {
                            if let Some(i) = self.take(&digest, path)? {
                                let disclosure = &self.disclosures[i];
                                if disclosure.name().is_some() {
                                    return Err(SdJwtError::Disclosure("object member in an array"));
                                }
                                let mut v = disclosure.value().clone();
                                self.walk(&mut v, path)?;
                                out.push(v);
                            }
                        }
                    }
                    path.pop();
                }
                *array = out;
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Map<String, Value> {
        json!({
            "iss": "https://issuer.example", "iat": 1_700_000_000,
            "given_name": "Erika", "family_name": "Mustermann",
            "address": {"street_address": "Heidestraße 17", "locality": "Köln", "country": "DE"},
            "nationalities": ["DE", "FR"],
        })
        .as_object()
        .unwrap()
        .clone()
    }

    fn issue(key: &SigningKey) -> Issued {
        Builder::new(claims())
            .disclosable(path!["given_name"])
            .disclosable(path!["family_name"])
            .disclosable(path!["address"])
            .disclosable(path!["address", "locality"])
            .disclosable(path!["nationalities", 0])
            .disclosable(path!["nationalities", 1])
            .decoys(3)
            .header("typ", "dc+sd-jwt".into())
            .sign(key)
            .unwrap()
    }

    #[test]
    fn rfc9901_disclosure_digests() {
        // RFC 9901, 4.2.1 and 4.2.4: the digest is over the disclosure as transmitted (with its white space).
        let d = Disclosure::decode("WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0").unwrap();
        assert_eq!((d.name(), d.value()), (Some("family_name"), &json!("Möbius")));
        assert_eq!(d.digest(Hash::Sha256), "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0");
        let e = Disclosure::decode("WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0").unwrap();
        assert_eq!((e.name(), e.value()), (None, &json!("FR")));
        assert_eq!(e.digest(Hash::Sha256), "w0I8EKcdCtUPkGCNUrfwVp2xEgNjtoIDlOxc9-PlOhs");
    }

    #[test]
    fn round_trip_with_everything_disclosed() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let issued = issue(&key);
        let sd = SdJwt::parse(&issued.serialize()).unwrap();
        let verified = sd.verify(&key.public_key(), Algorithm::DEFAULT, None).unwrap();
        let mut want = claims();
        // The disclosures come back – the payload's own claims keep their places, disclosed ones are added.
        assert_eq!(verified.claims.get("address"), want.get("address"));
        assert_eq!(verified.claims.get("nationalities"), want.get("nationalities"));
        assert_eq!(verified.claims["given_name"], "Erika");
        want.retain(|_, _| false);
        assert!(!verified.claims.contains_key("_sd_alg"));
        assert_eq!(verified.disclosed.len(), 6);
    }

    #[test]
    fn presenting_a_subset_with_key_binding() {
        let issuer = SigningKey::generate(Algorithm::Es256).unwrap();
        let holder = SigningKey::generate(Algorithm::Es256).unwrap();
        let mut c = claims();
        c.insert("cnf".into(), json!({"jwk": holder.public_key().to_jwk()}));
        let issued = Builder::new(c)
            .disclosable(path!["given_name"])
            .disclosable(path!["address"])
            .disclosable(path!["address", "locality"])
            .sign(&issuer)
            .unwrap();
        let sd = SdJwt::parse(&issued.serialize()).unwrap();
        let shown = sd
            .present(&[path!["address", "locality"]], Some((&holder, "https://verifier.example", "n-0S6", 1000)))
            .unwrap();
        let received = SdJwt::parse(&shown).unwrap();
        assert_eq!(received.disclosures().len(), 2, "address and its locality, not the given name");
        let binding = Binding {
            audience: "https://verifier.example",
            nonce: "n-0S6",
            now: 1010,
            max_age: 300,
            leeway: 60,
            algorithms: Algorithm::DEFAULT,
        };
        let verified = received.verify(&issuer.public_key(), Algorithm::DEFAULT, Some(&binding)).unwrap();
        assert_eq!(verified.claims["address"]["locality"], "Köln");
        assert!(!verified.claims.contains_key("given_name"));
        // Another nonce, another audience, a stale iat, a missing KB-JWT, a disclosure added afterwards: refused.
        for (aud, nonce, now) in [
            ("https://other", "n-0S6", 1010),
            ("https://verifier.example", "x", 1010),
            ("https://verifier.example", "n-0S6", 99_999),
        ] {
            let b = Binding { audience: aud, nonce, now, ..binding.clone() };
            assert!(matches!(
                received.verify(&issuer.public_key(), Algorithm::DEFAULT, Some(&b)),
                Err(SdJwtError::KeyBinding(_))
            ));
        }
        let without = sd.present(&[path!["address", "locality"]], None).unwrap();
        assert!(matches!(
            SdJwt::parse(&without).unwrap().verify(&issuer.public_key(), Algorithm::DEFAULT, Some(&binding)),
            Err(SdJwtError::KeyBinding("missing"))
        ));
        let given = issued.disclosures.iter().find(|d| d.name() == Some("given_name")).unwrap();
        let (head, kb) = shown.rsplit_once('~').unwrap();
        let tampered = format!("{head}~{}~{kb}", given.encoded());
        assert!(matches!(
            SdJwt::parse(&tampered).unwrap().verify(&issuer.public_key(), Algorithm::DEFAULT, Some(&binding)),
            Err(SdJwtError::KeyBinding("sd_hash"))
        ));
    }

    #[test]
    fn refusals() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let issued = issue(&key);
        let text = issued.serialize();
        // The same disclosure twice.
        let first = issued.disclosures[0].encoded();
        let twice = format!("{text}{first}~");
        assert_eq!(SdJwt::parse(&twice).unwrap().reconstruct().unwrap_err(), SdJwtError::DuplicateDigest);
        // A disclosure nobody refers to.
        let stray = Disclosure::new(Some("admin"), true.into());
        let extra = format!("{text}{}~", stray.encoded());
        assert_eq!(SdJwt::parse(&extra).unwrap().reconstruct().unwrap_err(), SdJwtError::Unreferenced);
        // Disclosures of the wrong shape or with forbidden names.
        for bad in [
            json!(["salt"]),
            json!([1, "a", 2]),
            json!(["s", "_sd", 1]),
            json!(["s", "...", 1]),
            json!(["s", "a", 1, 2]),
            json!({"a": 1}),
        ] {
            let encoded = b64(serde_json::to_vec(&bad).unwrap());
            assert!(Disclosure::decode(&encoded).is_err(), "{bad}");
        }
        // An issuer JWT whose payload names a claim that a disclosure also names.
        let d = Disclosure::new(Some("given_name"), "Max".into());
        let mut header = Map::new();
        header.insert("typ".into(), "dc+sd-jwt".into());
        let jwt = jose::sign(
            &key,
            header.clone(),
            &json!({"given_name": "Erika", "_sd": [d.digest(Hash::Sha256)], "_sd_alg": "sha-256"}),
        );
        let clash = format!("{jwt}~{}~", d.encoded());
        assert!(matches!(SdJwt::parse(&clash).unwrap().reconstruct(), Err(SdJwtError::Name(_))));
        // A digest twice in the payload.
        let jwt = jose::sign(&key, header.clone(), &json!({"_sd": [d.digest(Hash::Sha256), d.digest(Hash::Sha256)]}));
        assert_eq!(SdJwt::parse(&format!("{jwt}~")).unwrap().reconstruct().unwrap_err(), SdJwtError::DuplicateDigest);
        // An unknown hash, `...` with siblings, `...` in an object.
        let jwt = jose::sign(&key, header.clone(), &json!({"_sd_alg": "md5"}));
        assert!(matches!(SdJwt::parse(&format!("{jwt}~")).unwrap().reconstruct(), Err(SdJwtError::HashAlgorithm(_))));
        let jwt = jose::sign(&key, header.clone(), &json!({"a": [{"...": d.digest(Hash::Sha256), "b": 1}]}));
        assert!(SdJwt::parse(&format!("{jwt}~")).unwrap().reconstruct().is_err());
        let jwt = jose::sign(&key, header, &json!({"a": {"...": d.digest(Hash::Sha256)}}));
        assert!(SdJwt::parse(&format!("{jwt}~")).unwrap().reconstruct().is_err());
        // Another issuer's key.
        let other = SigningKey::generate(Algorithm::Es256).unwrap();
        assert!(SdJwt::parse(&text).unwrap().verify(&other.public_key(), Algorithm::DEFAULT, None).is_err());
        // No trailing ~ is not an SD-JWT; an empty disclosure is refused.
        assert!(SdJwt::parse(&issued.jwt).is_err());
        assert!(SdJwt::parse(&format!("{}~~", issued.jwt)).is_err());
    }
}
