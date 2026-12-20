// SPDX-License-Identifier: MIT
//! Requests and replies: the request as OpenSSL writes it (`data/request.tsq`, written by `openssl ts -query` for
//! `data/object.txt`), what a reply must answer, tokens signed with RSA, accuracy, and no byte of a token that may
//! change unnoticed – all against the TSA of the tests (`support`); no data of a public TSA is kept here.

mod support;

use kernoid_crypt::pki::{der::Oid, time::Time};
use kernoid_proof::tsp::{Request, Revocation, Timestamp, TokenError, Tsa, accept};
use support::*;

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn at() -> Time {
    time("2026-12-19T12:00:00Z")
}

fn now() -> Time {
    time("2026-12-20T00:00:00Z")
}

/// The request of `data/request.tsq`: SHA-256 of the object, the nonce `B609D0B1C627EE94`, `certReq`.
fn request() -> Request {
    Request {
        hash: kernoid_crypt::pki::x509::Hash::Sha256,
        imprint: kernoid_crypt::pki::x509::Hash::Sha256.digest(&data("object.txt")),
        policy: None,
        nonce: 0xB609_D0B1_C627_EE94,
    }
}

#[test]
fn the_request_is_written_as_openssl_wrote_it() {
    assert_eq!(request().to_der(), data("request.tsq"));
}

#[test]
fn a_reply_must_answer_its_request() {
    let tsa = TestTsa::new();
    let object = data("object.txt");
    let spec = TokenSpec { nonce: Some(request().nonce), ..TokenSpec::new(at()) };
    let reply = TestTsa::reply(&tsa.token(&object, &spec));
    let configured = Tsa { url: String::new(), anchors: vec![tsa.root.clone()], policy: Some(Oid::new(spec.policy)) };
    assert!(accept(&request(), &reply, &configured, &object).is_ok());
    let mut other = request();
    other.nonce += 1;
    assert_eq!(accept(&other, &reply, &configured, &object), Err(TokenError::Nonce));
    let another_policy = Tsa { policy: Some(Oid::new("1.2.3.4.2")), ..configured.clone() };
    assert_eq!(accept(&request(), &reply, &another_policy, &object), Err(TokenError::Policy));
    assert_eq!(accept(&request(), &reply, &configured, b"another object"), Err(TokenError::Imprint));
}

#[test]
fn tokens_signed_with_rsa_check() {
    for pss in [false, true] {
        let tsa = TestTsa::with_key(root_spec(), tsa_spec(), TsaKey::rsa(pss));
        let token = Timestamp::read(&tsa.token(b"object", &TokenSpec::new(at()))).unwrap();
        let stamped = token.check(b"object", std::slice::from_ref(&tsa.root), &[], &[], now()).unwrap();
        assert_eq!((stamped.time, stamped.revocation), (at(), Revocation::Unknown), "pss {pss}");
        let broken = TokenSpec { wrong_signature: true, ..TokenSpec::new(at()) };
        let token = Timestamp::read(&tsa.token(b"object", &broken)).unwrap();
        assert!(token.check(b"object", std::slice::from_ref(&tsa.root), &[], &[], now()).is_err(), "pss {pss}");
    }
}

#[test]
fn the_accuracy_moves_the_latest_time() {
    let tsa = TestTsa::new();
    let token = tsa.token(b"object", &TokenSpec { accuracy_millis: Some(500), ..TokenSpec::new(at()) });
    let token = Timestamp::read(&token).unwrap();
    assert_eq!(token.info().latest(), time("2026-12-19T12:00:00.5Z"));
    let stamped = token.check(b"object", std::slice::from_ref(&tsa.root), &[], &[], now()).unwrap();
    assert_eq!((stamped.time, stamped.latest), (at(), time("2026-12-19T12:00:00.5Z")));
}

#[test]
fn every_changed_byte_of_a_token_is_refused() {
    // Flipping a bit anywhere in the token either breaks its DER or its check – never a token that checks with
    // other content.
    for key in [TsaKey::Ecdsa(key()), TsaKey::rsa(false), TsaKey::rsa(true)] {
        let tsa = TestTsa::with_key(root_spec(), tsa_spec(), key);
        let spec = TokenSpec { nonce: Some(7), accuracy_millis: Some(10), ..TokenSpec::new(at()) };
        let token = tsa.token(b"object", &spec);
        let anchors = std::slice::from_ref(&tsa.root);
        assert!(Timestamp::read(&token).unwrap().check(b"object", anchors, &[], &[], now()).is_ok());
        let passed: Vec<usize> = (0..token.len())
            .filter(|&i| {
                let mut changed = token.clone();
                changed[i] ^= 0x01;
                Timestamp::read(&changed).is_ok_and(|t| t.check(b"object", anchors, &[], &[], now()).is_ok())
            })
            .collect();
        assert_eq!(passed, Vec::<usize>::new(), "bytes that may change unnoticed");
    }
}
