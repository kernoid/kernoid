// SPDX-License-Identifier: MIT
//! COSE (feature `cose`), kernoid's one implementation, written from RFC 9052 and RFC 9053: COSE_Key of EC2, OKP and
//! RSA keys (RFC 9053, 7; RFC 8230 for RSA), COSE_Sign1 made and read, and the algorithm identifiers of the
//! signatures kernoid knows (RFC 9053, 2; RFC 8812; RFC 9864's `Ed25519`). CBOR is kernoid-codec's.
//!
//! Strict as JOSE: an algorithm is protected or refused, critical headers are refused, a key verifies only the
//! algorithm it fits and only those the caller allows. Signatures through aws-lc-rs ([`crate::signing`]).

use kernoid_codec::cbor::{self, Options, Value};

pub use crate::signing::{Algorithm, Curve, Error as CoseError, PublicKey, Signer, SigningKey};

use crate::signing::Result;

/// The labels of the common header parameters (RFC 9052, 3.1) and of `x5chain` (RFC 9360).
pub mod label {
    pub const ALG: i128 = 1;
    pub const CRIT: i128 = 2;
    pub const CONTENT_TYPE: i128 = 3;
    pub const KID: i128 = 4;
    pub const X5CHAIN: i128 = 33;
}

/// The COSE identifier of an algorithm (RFC 9053, 2; RFC 8812 for RSA), if COSE has one kernoid uses.
pub fn algorithm_id(algorithm: Algorithm) -> Option<i128> {
    Some(match algorithm {
        Algorithm::Es256 => -7,
        Algorithm::Es384 => -35,
        Algorithm::Es512 => -36,
        Algorithm::EdDsa => -8,
        Algorithm::Ps256 => -37,
        Algorithm::Ps384 => -38,
        Algorithm::Ps512 => -39,
        Algorithm::Rs256 => -257,
        Algorithm::Rs384 => -258,
        Algorithm::Rs512 => -259,
        Algorithm::Hs256 | Algorithm::Hs384 | Algorithm::Hs512 => return None,
    })
}

/// The algorithm of a COSE identifier: [`algorithm_id`]'s, and the fully specified ones of RFC 9864 that are the
/// same – `ESP256`, `ESP384`, `ESP512` (-9, -51, -52) and `Ed25519` (-19).
pub fn algorithm_of(id: i128) -> Option<Algorithm> {
    Some(match id {
        -7 | -9 => Algorithm::Es256,
        -35 | -51 => Algorithm::Es384,
        -36 | -52 => Algorithm::Es512,
        -8 | -19 => Algorithm::EdDsa,
        -37 => Algorithm::Ps256,
        -38 => Algorithm::Ps384,
        -39 => Algorithm::Ps512,
        -257 => Algorithm::Rs256,
        -258 => Algorithm::Rs384,
        -259 => Algorithm::Rs512,
        _ => return None,
    })
}

fn curve_id(curve: Curve) -> i128 {
    match curve {
        Curve::P256 => 1,
        Curve::P384 => 2,
        Curve::P521 => 3,
    }
}

/// A COSE_Key: the key, and the algorithm it names (`alg`, label 3), if it names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub key: PublicKey,
    pub algorithm: Option<Algorithm>,
}

impl Key {
    /// Reads a COSE_Key: EC2 on P-256, P-384 or P-521 (the point checked to lie on its curve), OKP with Ed25519, or
    /// RSA. An `alg` must be known and fit the key; private members (`d`, label -4 of EC2 and OKP) are refused.
    pub fn read(value: &Value) -> Result<Self> {
        if !matches!(value, Value::Map(_)) {
            return Err(CoseError::Malformed("COSE_Key is not a map"));
        }
        let int = |label| value.int_key(label).and_then(Value::as_int);
        let bytes = |label| value.int_key(label).and_then(Value::as_bytes);
        let algorithm = match value.int_key(3) {
            None => None,
            Some(alg) => Some(
                alg.as_int()
                    .and_then(algorithm_of)
                    .ok_or_else(|| CoseError::Algorithm(format!("COSE algorithm {alg:?}")))?,
            ),
        };
        let key = match int(1) {
            // EC2
            Some(2) => {
                if value.int_key(-4).is_some() {
                    return Err(CoseError::Key("private members in a public key"));
                }
                let curve = match int(-1) {
                    Some(1) => Curve::P256,
                    Some(2) => Curve::P384,
                    Some(3) => Curve::P521,
                    _ => return Err(CoseError::Key("curve")),
                };
                let n = curve.coordinate_len();
                let x = bytes(-2).filter(|x| x.len() == n).ok_or(CoseError::Key("the key's x"))?;
                let y = bytes(-3).filter(|y| y.len() == n).ok_or(CoseError::Key("the key's y"))?;
                PublicKey::from_point(curve, &[&[4][..], x, y].concat())?
            }
            // OKP: Ed25519 only.
            Some(1) => {
                if value.int_key(-4).is_some() {
                    return Err(CoseError::Key("private members in a public key"));
                }
                if int(-1) != Some(6) {
                    return Err(CoseError::Key("curve"));
                }
                PublicKey::ed25519(bytes(-2).ok_or(CoseError::Key("the key's x"))?)?
            }
            // RSA (RFC 8230, 4): n and e.
            Some(3) => {
                if value.int_key(-3).is_some() {
                    return Err(CoseError::Key("private members in a public key"));
                }
                PublicKey::rsa(
                    bytes(-1).ok_or(CoseError::Key("the key's n"))?,
                    bytes(-2).ok_or(CoseError::Key("the key's e"))?,
                )?
            }
            _ => return Err(CoseError::Key("key type")),
        };
        if let Some(algorithm) = algorithm
            && !key.fits(algorithm)
        {
            return Err(CoseError::Algorithm(format!("{} with this key", algorithm.name())));
        }
        Ok(Self { key, algorithm })
    }

    /// The COSE_Key: `kty`, `alg` if named, then the key's parameters – for EC2 `crv`, `x`, `y`; for OKP `crv`,
    /// `x`; for RSA `n`, `e`.
    pub fn to_value(&self) -> Value {
        let mut pairs = Vec::new();
        let kty = match &self.key {
            PublicKey::Ec { .. } => 2,
            PublicKey::Ed25519(_) => 1,
            PublicKey::Rsa { .. } => 3,
        };
        pairs.push((Value::Int(1), Value::Int(kty)));
        if let Some(id) = self.algorithm.and_then(algorithm_id) {
            pairs.push((Value::Int(3), Value::Int(id)));
        }
        match &self.key {
            PublicKey::Ec { curve, x, y } => pairs.extend([
                (Value::Int(-1), Value::Int(curve_id(*curve))),
                (Value::Int(-2), Value::Bytes(x.clone())),
                (Value::Int(-3), Value::Bytes(y.clone())),
            ]),
            PublicKey::Ed25519(x) => {
                pairs.extend([(Value::Int(-1), Value::Int(6)), (Value::Int(-2), Value::Bytes(x.clone()))])
            }
            PublicKey::Rsa { n, e } => {
                pairs.extend([(Value::Int(-1), Value::Bytes(n.clone())), (Value::Int(-2), Value::Bytes(e.clone()))])
            }
        }
        Value::Map(pairs)
    }
}

fn encode(value: &Value) -> Result<Vec<u8>> {
    cbor::encode(value).map_err(|_| CoseError::Malformed("CBOR"))
}

/// The `Sig_structure` of COSE_Sign1 (RFC 9052, 4.4), without external data.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    encode(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// A COSE_Sign1 (untagged) of `payload` – detached when `detached` – with `x5chain` in the unprotected header when
/// given: one certificate as a byte string, several as an array.
pub fn sign1(key: &impl Signer, payload: &[u8], detached: bool, x5chain: &[Vec<u8>]) -> Result<Value> {
    sign1_with(key, Vec::new(), payload, detached, x5chain)
}

/// [`sign1`] with further protected headers after `alg`.
pub fn sign1_with(
    key: &impl Signer,
    protected: Vec<(Value, Value)>,
    payload: &[u8],
    detached: bool,
    x5chain: &[Vec<u8>],
) -> Result<Value> {
    let alg = algorithm_id(key.algorithm()).ok_or(CoseError::Algorithm(key.algorithm().name().into()))?;
    let mut headers = vec![(Value::Int(label::ALG), Value::Int(alg))];
    headers.extend(protected);
    let protected = encode(&Value::Map(headers))?;
    let signature = key.sign(&sig_structure(&protected, payload)?);
    let unprotected = match x5chain {
        [] => Value::Map(Vec::new()),
        [one] => Value::Map(vec![(Value::Int(label::X5CHAIN), Value::Bytes(one.clone()))]),
        many => Value::Map(vec![(
            Value::Int(label::X5CHAIN),
            Value::Array(many.iter().cloned().map(Value::Bytes).collect()),
        )]),
    };
    Ok(Value::Array(vec![
        Value::Bytes(protected),
        unprotected,
        if detached { Value::Null } else { Value::Bytes(payload.to_vec()) },
        Value::Bytes(signature),
    ]))
}

/// A COSE_Sign1 as read: its algorithm, `x5chain`, payload (if not detached), and what it signs over.
#[derive(Debug, Clone)]
pub struct Sign1 {
    pub algorithm: Algorithm,
    pub x5chain: Vec<Vec<u8>>,
    pub payload: Option<Vec<u8>>,
    /// The protected header, read.
    pub headers: Value,
    protected: Vec<u8>,
    signature: Vec<u8>,
}

impl Sign1 {
    /// Reads a COSE_Sign1, tagged (18) or not: the algorithm in the protected header, no critical headers.
    pub fn read(value: &Value) -> Result<Self> {
        let value = match value {
            Value::Tag(18, inner) => inner,
            v => v,
        };
        let Value::Array(parts) = value else { return Err(CoseError::Malformed("COSE_Sign1")) };
        let [protected, unprotected, payload, signature] = parts.as_slice() else {
            return Err(CoseError::Malformed("COSE_Sign1: four parts"));
        };
        let protected = protected.as_bytes().ok_or(CoseError::Malformed("COSE_Sign1: protected"))?.to_vec();
        let headers = if protected.is_empty() {
            Value::Map(Vec::new())
        } else {
            cbor::decode_with(&protected, &Options::ALL).map_err(|_| CoseError::Malformed("COSE_Sign1: protected"))?
        };
        if !matches!(headers, Value::Map(_)) || !matches!(unprotected, Value::Map(_)) {
            return Err(CoseError::Malformed("COSE_Sign1: headers"));
        }
        if headers.int_key(label::CRIT).is_some() || unprotected.int_key(label::CRIT).is_some() {
            return Err(CoseError::Critical);
        }
        if unprotected.int_key(label::ALG).is_some() {
            return Err(CoseError::Malformed("COSE_Sign1: the algorithm must be protected"));
        }
        let algorithm = headers
            .int_key(label::ALG)
            .and_then(Value::as_int)
            .and_then(algorithm_of)
            .ok_or(CoseError::Malformed("COSE_Sign1: algorithm"))?;
        let chain = headers.int_key(label::X5CHAIN).or_else(|| unprotected.int_key(label::X5CHAIN));
        let x5chain = match chain {
            None => Vec::new(),
            Some(Value::Bytes(one)) => vec![one.clone()],
            Some(Value::Array(many)) if many.len() >= 2 => many
                .iter()
                .map(|c| c.as_bytes().map(<[u8]>::to_vec).ok_or(CoseError::Malformed("x5chain")))
                .collect::<Result<_>>()?,
            Some(_) => return Err(CoseError::Malformed("x5chain")),
        };
        let payload = match payload {
            Value::Null => None,
            Value::Bytes(b) => Some(b.clone()),
            _ => return Err(CoseError::Malformed("COSE_Sign1: payload")),
        };
        let signature = signature.as_bytes().ok_or(CoseError::Malformed("COSE_Sign1: signature"))?.to_vec();
        Ok(Self { algorithm, x5chain, payload, headers, protected, signature })
    }

    /// The protected header as it was signed (its bytes, not encoded again).
    pub fn protected(&self) -> &[u8] {
        &self.protected
    }

    /// The signature.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// Checks the signature with `key` over the payload – or over `detached` when it is detached – if the algorithm
    /// is among `allowed` and fits the key.
    pub fn verify(&self, key: &PublicKey, allowed: &[Algorithm], detached: Option<&[u8]>) -> Result<()> {
        if !allowed.contains(&self.algorithm) {
            return Err(CoseError::Algorithm(self.algorithm.name().into()));
        }
        let payload = match (&self.payload, detached) {
            (Some(p), None) => p.as_slice(),
            (None, Some(d)) => d,
            _ => return Err(CoseError::Malformed("COSE_Sign1: payload attached and detached")),
        };
        key.verify(self.algorithm, &sig_structure(&self.protected, payload)?, &self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign1_refusals() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let signed = sign1(&key, b"payload", false, &[]).unwrap();
        let read = Sign1::read(&signed).unwrap();
        read.verify(&key.public_key(), Algorithm::DEFAULT, None).unwrap();
        assert!(read.verify(&key.public_key(), &[Algorithm::EdDsa], None).is_err(), "an algorithm not allowed");
        let other = SigningKey::generate(Algorithm::Es256).unwrap();
        assert!(read.verify(&other.public_key(), Algorithm::DEFAULT, None).is_err());
        assert!(read.verify(&key.public_key(), Algorithm::DEFAULT, Some(b"x")).is_err(), "attached and detached");
        let Value::Array(parts) = signed.clone() else { panic!() };
        // The algorithm in the unprotected header, critical headers, three parts, a payload of the wrong type.
        let mut moved = parts.clone();
        moved[1] = Value::Map(vec![(Value::Int(1), Value::Int(-7))]);
        assert!(Sign1::read(&Value::Array(moved)).is_err());
        let mut crit = parts.clone();
        crit[1] = Value::Map(vec![(Value::Int(2), Value::Array(vec![Value::Int(33)]))]);
        assert_eq!(Sign1::read(&Value::Array(crit)).unwrap_err(), CoseError::Critical);
        assert!(Sign1::read(&Value::Array(parts[..3].to_vec())).is_err());
        let mut text = parts.clone();
        text[2] = Value::Text("payload".into());
        assert!(Sign1::read(&Value::Array(text)).is_err());
        // An unknown algorithm in the protected header.
        let mut unknown = parts.clone();
        unknown[0] = Value::Bytes(cbor::encode(&Value::Map(vec![(Value::Int(1), Value::Int(-65535))])).unwrap());
        assert!(Sign1::read(&Value::Array(unknown)).is_err());
        // Tagged reads the same; a payload changed does not verify.
        let tagged = Value::Tag(18, Box::new(signed));
        Sign1::read(&tagged).unwrap().verify(&key.public_key(), Algorithm::DEFAULT, None).unwrap();
        let mut changed = parts;
        changed[2] = Value::Bytes(b"payloaD".to_vec());
        let read = Sign1::read(&Value::Array(changed)).unwrap();
        assert_eq!(read.verify(&key.public_key(), Algorithm::DEFAULT, None), Err(CoseError::Signature));
    }

    #[test]
    fn keys_round_trip_and_bad_ones_are_refused() {
        for algorithm in [Algorithm::Es256, Algorithm::Es384, Algorithm::Es512, Algorithm::EdDsa, Algorithm::Rs256] {
            let public = SigningKey::generate(algorithm).unwrap().public_key();
            for named in [None, Some(algorithm)] {
                let key = Key { key: public.clone(), algorithm: named };
                assert_eq!(Key::read(&key.to_value()).unwrap(), key);
            }
        }
        let key = |pairs: Vec<(i128, Value)>| {
            Key::read(&Value::Map(pairs.into_iter().map(|(k, v)| (Value::Int(k), v)).collect()))
        };
        // Off the curve; a curve not known; an algorithm that does not fit; one not known; a private member.
        assert!(
            key(vec![
                (1, Value::Int(2)),
                (-1, Value::Int(1)),
                (-2, Value::Bytes(vec![1; 32])),
                (-3, Value::Bytes(vec![2; 32]))
            ])
            .is_err()
        );
        let ec = SigningKey::generate(Algorithm::Es256).unwrap().public_key();
        let PublicKey::Ec { x, y, .. } = &ec else { unreachable!() };
        let good = |extra: Vec<(i128, Value)>| {
            let mut pairs = vec![
                (1, Value::Int(2)),
                (-1, Value::Int(1)),
                (-2, Value::Bytes(x.clone())),
                (-3, Value::Bytes(y.clone())),
            ];
            pairs.extend(extra);
            key(pairs)
        };
        good(vec![]).unwrap();
        assert!(good(vec![(3, Value::Int(-35))]).is_err(), "ES384 on P-256");
        assert!(good(vec![(3, Value::Int(-8))]).is_err(), "EdDSA on P-256");
        assert!(good(vec![(3, Value::Int(-65535))]).is_err(), "unknown");
        assert!(good(vec![(-4, Value::Bytes(vec![1; 32]))]).is_err(), "private");
        assert!(
            key(vec![
                (1, Value::Int(2)),
                (-1, Value::Int(4)),
                (-2, Value::Bytes(x.clone())),
                (-3, Value::Bytes(y.clone()))
            ])
            .is_err()
        );
        assert!(key(vec![(1, Value::Int(1)), (-1, Value::Int(4)), (-2, Value::Bytes(vec![9; 32]))]).is_err(), "X25519");
        assert!(key(vec![(1, Value::Int(1)), (-1, Value::Int(6)), (-2, Value::Bytes(vec![9; 31]))]).is_err());
        assert!(key(vec![(1, Value::Int(4)), (-1, Value::Bytes(vec![9; 32]))]).is_err(), "symmetric");
        assert!(Key::read(&Value::Array(vec![])).is_err());
        // Ed25519 named as RFC 9864's -19 reads as EdDSA.
        let ed = SigningKey::generate(Algorithm::EdDsa).unwrap().public_key();
        let PublicKey::Ed25519(x) = &ed else { unreachable!() };
        let read =
            key(vec![(1, Value::Int(1)), (3, Value::Int(-19)), (-1, Value::Int(6)), (-2, Value::Bytes(x.clone()))])
                .unwrap();
        assert_eq!(read, Key { key: ed, algorithm: Some(Algorithm::EdDsa) });
    }
}
