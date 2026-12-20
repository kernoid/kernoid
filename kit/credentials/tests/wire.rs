// SPDX-License-Identifier: MIT
//! What credentials put on the wire – pinned before JOSE and COSE moved to kernoid-crypt (2026-12-20); keep. Ed25519
//! signs deterministically: the key of RFC 8037, A.1 gives the same bytes every time.

use kernoid_crypt::jose::{self, PublicKey, SigningKey};
use serde_json::{Map, json};

fn ed25519() -> SigningKey {
    let seed = jose::unb64("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A").unwrap();
    let pair = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    SigningKey::from_pkcs8(pair.to_pkcs8v1().unwrap().as_ref()).unwrap()
}

/// The P-256 key of RFC 7515, A.3.
fn p256() -> PublicKey {
    PublicKey::from_jwk(&json!({"kty": "EC", "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}))
    .unwrap()
}

#[test]
fn a_jws_stays_as_it_was() {
    let mut header = Map::new();
    header.insert("typ".into(), "dc+sd-jwt".into());
    header.insert("kid".into(), "k1".into());
    let token = jose::sign(&ed25519(), header, &json!({"iss": "https://issuer.example", "iat": 1_800_000_000}));
    assert_eq!(token, JWS);
    assert_eq!(
        ed25519().public_key().to_jwk().to_string(),
        r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#
    );
    assert_eq!(jose::b64(p256().thumbprint()), THUMBPRINT);
}

#[cfg(feature = "mdoc")]
#[test]
fn cose_stays_as_it_was() {
    use kernoid_codec::cbor::{self, Value};
    use kernoid_crypt::cose;
    let cose_key = |key: &PublicKey| cose::Key { key: key.clone(), algorithm: None }.to_value();
    let hex = |value: &Value| cbor::encode(value).unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>();
    let key = ed25519();
    assert_eq!(hex(&cose::sign1(&key, b"payload", false, &[vec![1, 2, 3]]).unwrap()), SIGN1);
    assert_eq!(hex(&cose::sign1(&key, b"payload", true, &[vec![1], vec![2]]).unwrap()), SIGN1_DETACHED);
    let typed = cose::sign1_with(
        &key,
        vec![(Value::Int(16), Value::Text("application/statuslist+cwt".into()))],
        b"p",
        false,
        &[],
    )
    .unwrap();
    assert_eq!(hex(&typed), SIGN1_TYPED);
    assert_eq!(hex(&cose_key(&key.public_key())), COSE_KEY_OKP);
    assert_eq!(hex(&cose_key(&p256())), COSE_KEY_EC2);
}

const JWS: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6ImsxIiwidHlwIjoiZGMrc2Qtand0In0.eyJpYXQiOjE4MDAwMDAwMDAsImlzcyI6Imh0dHBzOi8vaXNzdWVyLmV4YW1wbGUifQ.R9pYBJj5WoSv3gfPSbaqOjCLH70GwcbzxajEDhSCJXEWeLF7732yowpv7-drGKR9PyHVi8RKld1qGn7rCZ4NBQ";
const THUMBPRINT: &str = "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U";
#[cfg(feature = "mdoc")]
const SIGN1: &str = "8443a10127a1182143010203477061796c6f61645840ef1607b49f8c6d252a9cbfefb83fd9daeb5d7406898865d5b09e828d4f0021c9dac35ec7cb11f0bb9e2519ad2ffb72cd636b147ee82b4e39199ed923036eef0f";
#[cfg(feature = "mdoc")]
const SIGN1_DETACHED: &str = "8443a10127a118218241014102f65840ef1607b49f8c6d252a9cbfefb83fd9daeb5d7406898865d5b09e828d4f0021c9dac35ec7cb11f0bb9e2519ad2ffb72cd636b147ee82b4e39199ed923036eef0f";
#[cfg(feature = "mdoc")]
const SIGN1_TYPED: &str = "845820a2012710781a6170706c69636174696f6e2f7374617475736c6973742b637774a0417058406f44eaee0150832338424ba3ba6b5010bf85505c75c6e40c93e44c5e3562591291dc27a1e8327e7142f20e7281c9bcc155dda671bcc86f0633c11a3e7ac62808";
#[cfg(feature = "mdoc")]
const COSE_KEY_OKP: &str = "a301012006215820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
#[cfg(feature = "mdoc")]
const COSE_KEY_EC2: &str = "a4010220012158207fcdce2770f6c45d4183cbee6fdb4b7b580733357be9ef13bacf6e3c7bd15445225820c7f144cd1bbd9b7e872cdfedb9eeb9f4b3695d6ea90b24ad8a4623288588e5ad";
