// SPDX-License-Identifier: MIT
//! COSE against the examples of RFC 9052 (`tests/data/cose.json`: the COSE_Sign1 of Appendix C.2.1 and the keys of
//! C.7) – and what is refused.

use kernoid_codec::cbor::{self, Value};
use kernoid_crypt::cose::{self, Algorithm, CoseError, Key, PublicKey, Sign1, SigningKey};

fn data() -> serde_json::Value {
    serde_json::from_str(include_str!("data/cose.json")).unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// A key of C.7.1 as its COSE_Key, with `kid` (label 2) as the RFC has it.
fn cose_key(key: &serde_json::Value) -> Value {
    Value::Map(vec![
        (Value::Int(-1), Value::Int(key["crv"].as_i64().unwrap().into())),
        (Value::Int(-2), Value::Bytes(hex(key["x"].as_str().unwrap()))),
        (Value::Int(-3), Value::Bytes(hex(key["y"].as_str().unwrap()))),
        (Value::Int(1), Value::Int(2)),
        (Value::Int(2), Value::Bytes(key["kid"].as_str().unwrap().as_bytes().to_vec())),
    ])
}

#[test]
fn rfc9052_c71_keys_read() {
    let data = data();
    for key in data["rfc9052_c71_keys"].as_array().unwrap() {
        let read = Key::read(&cose_key(key)).unwrap();
        assert_eq!(read.algorithm, None);
        let PublicKey::Ec { x, .. } = &read.key else { panic!() };
        assert_eq!(x, &hex(key["x"].as_str().unwrap()));
    }
    // C.7.2: the key "11" with its private part is refused as a public key.
    let mut private = cose_key(&data["rfc9052_c71_keys"][1]);
    let Value::Map(pairs) = &mut private else { unreachable!() };
    pairs.push((Value::Int(-4), Value::Bytes(hex(data["rfc9052_c72_d_11"].as_str().unwrap()))));
    assert_eq!(Key::read(&private), Err(CoseError::Key("private members in a public key")));
}

#[test]
fn rfc9052_c21_sign1_verifies() {
    let data = data();
    let message = cbor::decode_with(&hex(data["rfc9052_c21_sign1"].as_str().unwrap()), &cbor::Options::ALL).unwrap();
    let key = Key::read(&cose_key(&data["rfc9052_c71_keys"][1])).unwrap().key;
    let read = Sign1::read(&message).unwrap();
    assert_eq!(read.algorithm, Algorithm::Es256);
    assert_eq!(read.payload.as_deref(), Some(&b"This is the content."[..]));
    read.verify(&key, Algorithm::DEFAULT, None).unwrap();
    // Another key of C.7.1, an algorithm not allowed, the payload detached as well: refused.
    let other = Key::read(&cose_key(&data["rfc9052_c71_keys"][0])).unwrap().key;
    assert_eq!(read.verify(&other, Algorithm::DEFAULT, None), Err(CoseError::Signature));
    assert!(read.verify(&key, &[Algorithm::EdDsa], None).is_err());
    assert!(read.verify(&key, Algorithm::DEFAULT, Some(b"This is the content.")).is_err());
    // The content changed by one letter.
    let Value::Tag(18, inner) = &message else { panic!() };
    let Value::Array(mut parts) = (**inner).clone() else { panic!() };
    parts[2] = Value::Bytes(b"This is the content!".to_vec());
    assert_eq!(
        Sign1::read(&Value::Array(parts)).unwrap().verify(&key, Algorithm::DEFAULT, None),
        Err(CoseError::Signature)
    );
}

#[test]
fn signed_with_the_key_of_c72_and_read_again() {
    let data = data();
    let public = Key::read(&cose_key(&data["rfc9052_c71_keys"][1])).unwrap().key;
    let pair = aws_lc_rs::signature::EcdsaKeyPair::from_private_key_and_public_key(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &hex(data["rfc9052_c72_d_11"].as_str().unwrap()),
        &public.point(),
    )
    .unwrap();
    let key = SigningKey::from_pkcs8(pair.to_pkcs8v1().unwrap().as_ref()).unwrap();
    let signed = cose::sign1(&key, b"This is the content.", false, &[]).unwrap();
    // The protected header is the RFC's: h'a10126'.
    let Value::Array(parts) = &signed else { panic!() };
    assert_eq!(parts[0], Value::Bytes(vec![0xa1, 0x01, 0x26]));
    Sign1::read(&signed).unwrap().verify(&public, &[Algorithm::Es256], None).unwrap();
    let detached = cose::sign1(&key, b"elsewhere", true, &[vec![1], vec![2]]).unwrap();
    let read = Sign1::read(&detached).unwrap();
    assert_eq!(read.x5chain, vec![vec![1], vec![2]]);
    read.verify(&public, &[Algorithm::Es256], Some(b"elsewhere")).unwrap();
    assert!(read.verify(&public, &[Algorithm::Es256], None).is_err());
}

#[test]
fn rfc9052_c13_criticality_is_refused() {
    // C.1.3 marks a header critical: kernoid understands none, so a COSE_Sign1 with `crit` is refused.
    let key = SigningKey::generate(Algorithm::Es256).unwrap();
    let crit = (Value::Int(2), Value::Array(vec![Value::Text("reserved".into())]));
    let signed =
        cose::sign1_with(&key, vec![(Value::Text("reserved".into()), Value::Bool(false)), crit], b"x", false, &[])
            .unwrap();
    assert_eq!(Sign1::read(&signed).unwrap_err(), CoseError::Critical);
}
