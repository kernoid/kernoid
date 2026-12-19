// SPDX-License-Identifier: MIT
//! Real time stamps of three public TSAs (fetched on 2026-12-19 for `data/object.txt` with the request
//! `data/request.tsq`; the tokens and the roots of their chains are public data) – read and checked as they are, and
//! refused once changed.

use kernoid_proof::{
    der::Oid,
    time::Time,
    tsp::{Request, Revocation, Timestamp, TokenError, Tsa, accept},
    x509::{Certificate, ChainError},
};

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn anchor(name: &str) -> Certificate {
    Certificate::read(&data(name)).unwrap()
}

/// A day after the stamps.
fn now() -> Time {
    Time::parse_rfc3339("2026-12-20T00:00:00Z").unwrap()
}

/// The request the replies answer: SHA-256 of the object, the nonce `B609D0B1C627EE94`, `certReq`.
fn request() -> Request {
    Request {
        hash: kernoid_proof::x509::Hash::Sha256,
        imprint: kernoid_proof::x509::Hash::Sha256.digest(&data("object.txt")),
        policy: None,
        nonce: 0xB609_D0B1_C627_EE94,
    }
}

#[test]
fn the_request_is_written_as_openssl_wrote_it() {
    assert_eq!(request().to_der(), data("request.tsq"));
}

const CASES: [(&str, &str, &str, &str); 3] = [
    ("freetsa.tsr", "freetsa-root.der", "1.2.3.4.1", "2026-12-19T19:15:50.431Z"),
    ("digicert.tsr", "digicert-root-g4.der", "2.16.840.1.114412.7.1", "2026-12-19T19:15:50Z"),
    ("sectigo.tsr", "sectigo-root-r46.der", "1.3.6.1.4.1.6449.2.1.1", "2026-12-19T19:15:51Z"),
];

#[test]
fn real_tokens_are_read_and_checked() {
    for (reply, root, policy, time) in CASES {
        let tsa = Tsa { url: String::new(), anchors: vec![anchor(root)], policy: Some(Oid::new(policy)) };
        let timestamp =
            accept(&request(), &data(reply), &tsa, &data("object.txt")).unwrap_or_else(|e| panic!("{reply}: {e}"));
        assert_eq!(timestamp.info().gen_time.to_string(), time, "{reply}");
        let stamped = timestamp.check(&data("object.txt"), &tsa.anchors, &[], &[], now()).unwrap();
        assert_eq!(stamped.time.to_string(), time);
        assert_eq!(stamped.revocation, Revocation::Unknown);
        assert!(!stamped.tsa.is_empty() && !stamped.anchor.is_empty(), "{stamped:?}");
        // The token alone reads the same.
        assert_eq!(Timestamp::read(timestamp.token()).unwrap(), timestamp);
    }
    // FreeTSA states an accuracy of 500 ms.
    let freetsa = Timestamp::from_reply(&data("freetsa.tsr")).unwrap();
    assert_eq!(freetsa.info().latest().to_string(), "2026-12-19T19:15:50.931Z");
}

#[test]
fn sectigo_chains_to_its_cross_signed_root_too() {
    let timestamp = Timestamp::from_reply(&data("sectigo.tsr")).unwrap();
    let stamped = timestamp.check(&data("object.txt"), &[anchor("usertrust-rsa.der")], &[], &[], now()).unwrap();
    assert!(stamped.anchor.contains("USERTrust"), "{}", stamped.anchor);
}

#[test]
fn what_does_not_fit_is_refused() {
    let object = data("object.txt");
    let freetsa = Timestamp::from_reply(&data("freetsa.tsr")).unwrap();
    let anchors = [anchor("freetsa-root.der")];
    // Another object.
    assert_eq!(freetsa.check(b"another object", &anchors, &[], &[], now()), Err(TokenError::Imprint));
    // An anchor of another TSA.
    assert_eq!(
        freetsa.check(&object, &[anchor("digicert-root-g4.der")], &[], &[], now()),
        Err(TokenError::Chain(ChainError::NoPath))
    );
    // Checked before the stamp was made.
    let before = Time::parse_rfc3339("2026-12-19T19:00:00Z").unwrap();
    assert!(matches!(freetsa.check(&object, &anchors, &[], &[], before), Err(TokenError::Future(_))));
    // Another nonce, another policy.
    let tsa = Tsa { url: String::new(), anchors: anchors.to_vec(), policy: None };
    let mut other = request();
    other.nonce += 1;
    assert_eq!(accept(&other, &data("freetsa.tsr"), &tsa, &object), Err(TokenError::Nonce));
    let tsa = Tsa { policy: Some(Oid::new("1.2.3.4.2")), ..tsa };
    assert_eq!(accept(&request(), &data("freetsa.tsr"), &tsa, &object), Err(TokenError::Policy));
}

#[test]
fn every_changed_byte_of_a_token_is_refused_or_harmless() {
    // Flipping a bit anywhere in the token either breaks its DER, or its check – never a token that checks with
    // other content.
    let object = data("object.txt");
    let anchors = [anchor("digicert-root-g4.der")];
    let token = Timestamp::from_reply(&data("digicert.tsr")).unwrap().token().to_vec();
    // The token carries a cross-signed root its chain to the anchor does not need: its bytes may change.
    let timestamp = Timestamp::read(&token).unwrap();
    let unused = timestamp.certificates().iter().find(|c| c.issuer().to_string().contains("Assured ID")).unwrap();
    let start = token.windows(unused.as_der().len()).position(|w| w == unused.as_der()).unwrap();
    let unused = start..start + unused.as_der().len();
    let passed: Vec<usize> = (0..token.len())
        .filter(|i| !unused.contains(i))
        .filter(|&i| {
            let mut changed = token.clone();
            changed[i] ^= 0x01;
            Timestamp::read(&changed).is_ok_and(|t| t.check(&object, &anchors, &[], &[], now()).is_ok())
        })
        .collect();
    assert_eq!(passed, Vec::<usize>::new(), "bytes that may change unnoticed");
}
