// SPDX-License-Identifier: MIT
//! JOSE against the examples of the RFCs (`tests/data/jose.json`, taken from RFC 7515 Appendix A, RFC 7517
//! Appendices A and B, RFC 7638 section 3.1 and RFC 8037 Appendix A; the key of RFC 7515 A.2 also as PKCS #8, written
//! from its JWK) – and what is refused.

use kernoid_crypt::jose::{self, Algorithm, HmacKey, JoseError, Jws, PublicKey, SigningKey, b64, jwt, sign_raw, unb64};
use serde_json::{Value, json};

fn data() -> Value {
    serde_json::from_str(include_str!("data/jose.json")).unwrap()
}

fn text<'a>(data: &'a Value, name: &str) -> &'a str {
    data[name].as_str().unwrap()
}

/// The public members of a JWK with private ones.
fn public(jwk: &Value) -> Value {
    let mut jwk = jwk.clone();
    for private in ["d", "p", "q", "dp", "dq", "qi"] {
        jwk.as_object_mut().unwrap().remove(private);
    }
    jwk
}

#[test]
fn rfc7515_a1_hs256_is_made_and_verified() {
    let data = data();
    let key = HmacKey::new(Algorithm::Hs256, &unb64(text(&data["rfc7515_a1_key"], "k")).unwrap()).unwrap();
    let made = sign_raw(&key, text(&data, "rfc7515_a1_header"), text(&data, "payload").as_bytes()).unwrap();
    assert_eq!(made, text(&data, "rfc7515_a1_jws"));
    let jws = Jws::decode(&made).unwrap();
    jws.verify_hmac(&key, &[Algorithm::Hs256]).unwrap();
    // The MAC is refused where HS256 is not allowed, with another key, and with a public key.
    assert!(jws.verify_hmac(&key, Algorithm::DEFAULT).is_err());
    assert_eq!(
        jws.verify_hmac(&HmacKey::new(Algorithm::Hs256, &[0; 32]).unwrap(), &[Algorithm::Hs256]),
        Err(JoseError::Signature)
    );
    let ec = PublicKey::from_jwk(&public(&data["rfc7515_a3_key"])).unwrap();
    assert!(jws.verify(&ec, &[Algorithm::Hs256, Algorithm::Es256]).is_err());
    // RFC 7519, 3.1 is this token: its claims, checked at a time before and after `exp`.
    let claims = jws.claims().unwrap();
    let expected =
        jwt::Expected { issuer: Some("joe"), audience: None, now: 1_300_819_380, leeway: 0, require_expiry: true };
    jwt::check(&claims, &expected).unwrap();
    assert_eq!(jwt::check(&claims, &jwt::Expected { now: 1_300_819_381, ..expected }), Err(jwt::ClaimError::Expired));
    assert_eq!(
        jwt::check(&claims, &jwt::Expected { audience: Some("joe"), ..expected }),
        Err(jwt::ClaimError::Audience)
    );
}

#[test]
fn rfc7515_a2_rs256_is_made_and_verified() {
    let data = data();
    let pkcs8 = kernoid_codec::base64::STANDARD.decode(text(&data, "rfc7515_a2_pkcs8")).unwrap();
    let key = SigningKey::from_pkcs8(&pkcs8).unwrap();
    assert_eq!(key.algorithm(), Algorithm::Rs256);
    // RSASSA-PKCS1-v1_5 is deterministic: the very signature of the RFC.
    let made = sign_raw(&key, r#"{"alg":"RS256"}"#, text(&data, "payload").as_bytes()).unwrap();
    assert_eq!(made, text(&data, "rfc7515_a2_jws"));
    let public = PublicKey::from_jwk(&public(&data["rfc7515_a2_key"])).unwrap();
    assert_eq!(key.public_key(), public);
    let jws = Jws::decode(&made).unwrap();
    jws.verify(&public, Algorithm::OPENID).unwrap();
    assert!(jws.verify(&public, Algorithm::DEFAULT).is_err(), "RS256 not allowed");
    // The private JWK is not a public key.
    assert_eq!(PublicKey::from_jwk(&data["rfc7515_a2_key"]), Err(JoseError::Key("private members in a public key")));
}

#[test]
fn rfc7515_a3_and_a4_ecdsa_verify() {
    let data = data();
    for (key, token, algorithm) in
        [("rfc7515_a3_key", "rfc7515_a3_jws", Algorithm::Es256), ("rfc7515_a4_key", "rfc7515_a4_jws", Algorithm::Es512)]
    {
        let public = PublicKey::from_jwk(&public(&data[key])).unwrap();
        let jws = Jws::decode(text(&data, token)).unwrap();
        assert_eq!(jws.algorithm(), algorithm);
        jws.verify(&public, Algorithm::DEFAULT).unwrap();
        // One character of the payload changed.
        let (head, rest) = text(&data, token).split_once('.').unwrap();
        let changed = format!("{head}.{}{}", if rest.starts_with('e') { "f" } else { "V" }, &rest[1..]);
        assert!(Jws::decode(&changed).is_ok_and(|jws| jws.verify(&public, Algorithm::DEFAULT).is_err()));
    }
    // A signature made here with the key of A.3 verifies with its public key.
    let a3 = &data["rfc7515_a3_key"];
    let point = PublicKey::from_jwk(&public(a3)).unwrap().point();
    let pair = aws_lc_rs::signature::EcdsaKeyPair::from_private_key_and_public_key(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &unb64(text(a3, "d")).unwrap(),
        &point,
    )
    .unwrap();
    let key = SigningKey::from_pkcs8(pair.to_pkcs8v1().unwrap().as_ref()).unwrap();
    let made = sign_raw(&key, r#"{"alg":"ES256"}"#, text(&data, "payload").as_bytes()).unwrap();
    assert!(made.starts_with(text(&data, "rfc7515_a3_jws").rsplit_once('.').unwrap().0));
    Jws::decode(&made).unwrap().verify(&key.public_key(), &[Algorithm::Es256]).unwrap();
}

#[test]
fn rfc7515_a5_unsecured_is_refused() {
    let data = data();
    assert_eq!(Jws::decode(text(&data, "rfc7515_a5_jws")).unwrap_err(), JoseError::Algorithm("none".into()));
}

#[test]
fn rfc7517_sets() {
    let data = data();
    // A.1: an EC key for encryption and an RSA key for RS256 – both read; the set's keys are found by kid.
    let set = jose::set_keys(&data["rfc7517_a1_set"]).unwrap();
    for key in set {
        PublicKey::from_jwk(key).unwrap();
    }
    // A.2: private keys are refused as public ones; A.3: symmetric keys are not public keys.
    for key in jose::set_keys(&data["rfc7517_a2_set"]).unwrap() {
        assert!(PublicKey::from_jwk(key).is_err());
    }
    for key in jose::set_keys(&data["rfc7517_a3_set"]).unwrap() {
        assert!(PublicKey::from_jwk(key).is_err());
    }
    // B: x5c beside the key; the key reads, its thumbprint is the members', not the certificate's.
    let b = &data["rfc7517_b_key"];
    let key = PublicKey::from_jwk(b).unwrap();
    let PublicKey::Rsa { n, e } = &key else { panic!() };
    assert_eq!((b64(n), b64(e)), (text(b, "n").to_owned(), "AQAB".to_owned()));
    // The RS256 token of RFC 7515 A.2 checked against a set: the A.1 set does not hold its key.
    let token = Jws::decode(text(&data, "rfc7515_a2_jws")).unwrap();
    assert!(token.verify_with_set(set, Algorithm::OPENID).is_err());
    let mut with_a2 = public(&data["rfc7515_a2_key"]);
    with_a2["kid"] = "a2".into();
    with_a2["use"] = "sig".into();
    token.verify_with_set(&[set[0].clone(), set[1].clone(), with_a2], Algorithm::OPENID).unwrap();
}

#[test]
fn rfc7638_and_rfc8037_thumbprints() {
    let data = data();
    let rsa = PublicKey::from_jwk(&data["rfc7517_a1_set"]["keys"][1]).unwrap();
    assert_eq!(b64(rsa.thumbprint()), text(&data, "rfc7638_thumbprint"));
    let ed = PublicKey::from_jwk(&data["rfc8037_a2_key"]).unwrap();
    assert_eq!(b64(ed.thumbprint()), text(&data, "rfc8037_a3_thumbprint"));
}

#[test]
fn rfc8037_a4_ed25519_is_made_and_verified() {
    let data = data();
    let seed = unb64(text(&data["rfc8037_a1_key"], "d")).unwrap();
    let pair = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let key = SigningKey::from_pkcs8(pair.to_pkcs8v1().unwrap().as_ref()).unwrap();
    assert_eq!(key.public_key(), PublicKey::from_jwk(&data["rfc8037_a2_key"]).unwrap());
    // Ed25519 is deterministic: the very token of A.4.
    let made = sign_raw(&key, r#"{"alg":"EdDSA"}"#, b"Example of Ed25519 signing").unwrap();
    assert_eq!(made, text(&data, "rfc8037_a4_jws"));
    let jws = Jws::decode(&made).unwrap();
    jws.verify(&key.public_key(), Algorithm::DEFAULT).unwrap();
    assert_eq!(jws.payload(), b"Example of Ed25519 signing");
    // The private JWK of A.1 is refused as a public key.
    assert!(PublicKey::from_jwk(&data["rfc8037_a1_key"]).is_err());
}

#[test]
fn what_is_refused_when_read() {
    let parts = |header: &[u8]| format!("{}.{}.{}", b64(header), b64(b"{}"), b64(b"sig"));
    assert!(matches!(Jws::decode(&parts(br#"{"alg":"none"}"#)), Err(JoseError::Algorithm(_))));
    assert!(matches!(Jws::decode(&parts(br#"{"alg":"ES999"}"#)), Err(JoseError::Algorithm(_))));
    assert!(matches!(Jws::decode(&parts(br#"{"typ":"JWT"}"#)), Err(JoseError::Malformed(_))));
    assert!(matches!(Jws::decode(&parts(br#"["alg"]"#)), Err(JoseError::Malformed(_))));
    assert_eq!(Jws::decode(&parts(br#"{"alg":"ES256","crit":["exp"],"exp":1}"#)).unwrap_err(), JoseError::Critical);
    assert!(Jws::decode("a.b").is_err());
    assert!(Jws::decode(&format!("{}.x.y.z", b64(br#"{"alg":"ES256"}"#))).is_err());
    assert_eq!(Jws::decode(&format!("{}.e30=.c2ln", b64(br#"{"alg":"ES256"}"#))).unwrap_err(), JoseError::Base64);
    assert!(PublicKey::from_jwk(&json!({"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA"})).is_err());
    assert!(PublicKey::from_jwk(&json!("not an object")).is_err());
}
