// SPDX-License-Identifier: MIT
//! Every step of RFC 0015, 2 with a token that fails exactly that step – made by the tests' own TSA.

mod support;

use kernoid_proof::{
    cms::CmsError,
    tsp::{Revocation, Timestamp, TokenError},
    x509::ChainError,
};
use support::*;

const TARGET: &[u8] = b"a signed checkpoint";

fn now() -> kernoid_proof::Time {
    time("2026-12-20T00:00:00Z")
}

fn at() -> kernoid_proof::Time {
    time("2026-12-19T12:00:00Z")
}

fn check(tsa: &TestTsa, spec: &TokenSpec) -> Result<kernoid_proof::tsp::Stamped, TokenError> {
    Timestamp::read(&tsa.token(TARGET, spec))
        .and_then(|t| t.check(TARGET, std::slice::from_ref(&tsa.root), &[], &[], now()))
}

#[test]
fn a_good_token_checks() {
    let tsa = TestTsa::new();
    let stamped = check(&tsa, &TokenSpec::new(at())).unwrap();
    assert_eq!(stamped.time, at());
    assert_eq!(stamped.tsa, "CN=Test TSA");
    assert_eq!(stamped.anchor, "CN=Test Root");
    assert_eq!(stamped.revocation, Revocation::Unknown);
    // With the old signingCertificate (SHA-1 only names the certificate).
    check(&tsa, &TokenSpec { signing_certificate: 1, ..TokenSpec::new(at()) }).unwrap();
}

#[test]
fn step_1_a_refused_status() {
    let reply = kernoid_proof::der::write::sequence(&[&kernoid_proof::der::write::sequence(&[
        &kernoid_proof::der::write::integer(2),
    ])]);
    assert_eq!(Timestamp::from_reply(&reply), Err(TokenError::Status { code: 2, text: None }));
    let granted_without_token = kernoid_proof::der::write::sequence(&[&kernoid_proof::der::write::sequence(&[
        &kernoid_proof::der::write::integer(0),
    ])]);
    assert_eq!(Timestamp::from_reply(&granted_without_token), Err(TokenError::NoToken));
}

#[test]
fn step_2_one_signer_of_a_tstinfo() {
    let tsa = TestTsa::new();
    assert_eq!(
        check(&tsa, &TokenSpec { two_signers: true, ..TokenSpec::new(at()) }),
        Err(TokenError::Cms(CmsError::Signers(2)))
    );
}

#[test]
fn step_3_the_imprint() {
    let tsa = TestTsa::new();
    assert_eq!(
        check(&tsa, &TokenSpec { imprint: Some(vec![7; 32]), ..TokenSpec::new(at()) }),
        Err(TokenError::Imprint)
    );
    // An imprint of the wrong length for its hash is no TSTInfo.
    assert!(check(&tsa, &TokenSpec { imprint: Some(vec![7; 20]), ..TokenSpec::new(at()) }).is_err());
}

#[test]
fn step_4_the_signed_attributes() {
    let tsa = TestTsa::new();
    let refused = |spec: TokenSpec| check(&tsa, &spec).unwrap_err();
    assert_eq!(
        refused(TokenSpec { content_type_attribute: "1.2.840.113549.1.7.1", ..TokenSpec::new(at()) }),
        TokenError::Cms(CmsError::ContentType)
    );
    assert_eq!(
        refused(TokenSpec { wrong_message_digest: true, ..TokenSpec::new(at()) }),
        TokenError::Cms(CmsError::MessageDigest)
    );
    assert_eq!(
        refused(TokenSpec { signing_certificate: 0, ..TokenSpec::new(at()) }),
        TokenError::Cms(CmsError::Attribute("signingCertificate"))
    );
    assert_eq!(
        refused(TokenSpec { wrong_certificate_hash: true, ..TokenSpec::new(at()) }),
        TokenError::Cms(CmsError::NoCertificate)
    );
    // A token without the certificate needs it from elsewhere.
    let token =
        Timestamp::read(&tsa.token(TARGET, &TokenSpec { carry_certificate: false, ..TokenSpec::new(at()) })).unwrap();
    assert_eq!(
        token.check(TARGET, std::slice::from_ref(&tsa.root), &[], &[], now()),
        Err(TokenError::Cms(CmsError::NoCertificate))
    );
    token.check(TARGET, std::slice::from_ref(&tsa.root), std::slice::from_ref(&tsa.certificate), &[], now()).unwrap();
}

#[test]
fn step_5_the_signature() {
    let tsa = TestTsa::new();
    assert_eq!(
        check(&tsa, &TokenSpec { wrong_signature: true, ..TokenSpec::new(at()) }),
        Err(TokenError::Cms(CmsError::Signature))
    );
}

#[test]
fn step_6_the_signers_certificate() {
    let refused = |tsa_spec: CertSpec| check(&TestTsa::with(root_spec(), tsa_spec), &TokenSpec::new(at()));
    // Not critical, another purpose besides, another purpose only, none at all.
    assert_eq!(refused(CertSpec { eku: Some((vec![TIME_STAMPING], false)), ..tsa_spec() }), Err(TokenError::Usage));
    assert_eq!(
        refused(CertSpec { eku: Some((vec![TIME_STAMPING, "1.3.6.1.5.5.7.3.3"], true)), ..tsa_spec() }),
        Err(TokenError::Usage)
    );
    assert_eq!(
        refused(CertSpec { eku: Some((vec!["1.3.6.1.5.5.7.3.3"], true)), ..tsa_spec() }),
        Err(TokenError::Usage)
    );
    assert_eq!(refused(CertSpec { eku: None, ..tsa_spec() }), Err(TokenError::Usage));
    // A CA may not stamp.
    assert_eq!(refused(CertSpec { ca: true, ..tsa_spec() }), Err(TokenError::Usage));
    // Expired at genTime, not yet valid at genTime.
    assert_eq!(
        refused(CertSpec { not_after: time("2026-12-01T00:00:00Z"), ..tsa_spec() }),
        Err(TokenError::Expired(at()))
    );
    assert_eq!(
        refused(CertSpec { not_before: time("2026-12-19T13:00:00Z"), ..tsa_spec() }),
        Err(TokenError::Expired(at()))
    );
}

#[test]
fn step_7_the_chain() {
    // Another anchor.
    let tsa = TestTsa::new();
    let other = TestTsa::new();
    let token = Timestamp::read(&tsa.token(TARGET, &TokenSpec::new(at()))).unwrap();
    assert_eq!(
        token.check(TARGET, std::slice::from_ref(&other.root), &[], &[], now()),
        Err(TokenError::Chain(ChainError::NoPath))
    );
    // The anchor no CA, without keyCertSign, expired at genTime.
    let refused = |root: CertSpec| check(&TestTsa::with(root, tsa_spec()), &TokenSpec::new(at()));
    assert!(matches!(refused(CertSpec { ca: false, ..root_spec() }), Err(TokenError::Chain(ChainError::NotCa(_)))));
    assert!(matches!(
        refused(CertSpec { key_usage: false, ..root_spec() }),
        Err(TokenError::Chain(ChainError::NotCa(_)))
    ));
    assert!(matches!(
        refused(CertSpec { not_after: time("2026-01-01T00:00:00Z"), ..root_spec() }),
        Err(TokenError::Chain(ChainError::NotValid(..)))
    ));
}

#[test]
fn a_stamp_after_the_time_of_the_check_is_refused() {
    let tsa = TestTsa::new();
    let token = Timestamp::read(&tsa.token(TARGET, &TokenSpec::new(at()))).unwrap();
    let before = time("2026-12-19T11:00:00Z");
    assert_eq!(token.check(TARGET, std::slice::from_ref(&tsa.root), &[], &[], before), Err(TokenError::Future(at())));
}

#[test]
fn revocation_data_is_read() {
    let tsa = TestTsa::new();
    let token = Timestamp::read(&tsa.token(TARGET, &TokenSpec::new(at()))).unwrap();
    let anchors = std::slice::from_ref(&tsa.root);
    let issued = time("2026-12-19T13:00:00Z");
    // Not revoked.
    let clean = crl("Test Root", &tsa.root_key, issued, &[]);
    let stamped = token.check(TARGET, anchors, &[], &[clean], now()).unwrap();
    assert_eq!(stamped.revocation, Revocation::NotRevoked(vec![issued]));
    // Revoked before the stamp.
    let crl_before = crl("Test Root", &tsa.root_key, issued, &[(2, time("2026-12-01T00:00:00Z"), Some(4))]);
    assert!(matches!(token.check(TARGET, anchors, &[], &[crl_before], now()), Err(TokenError::Revoked(..))));
    // Revoked after the stamp: superseded leaves it standing, a compromised key does not.
    let later = time("2026-12-19T12:30:00Z");
    let superseded = crl("Test Root", &tsa.root_key, issued, &[(2, later, Some(4))]);
    assert_eq!(
        token.check(TARGET, anchors, &[], &[superseded], now()).unwrap().revocation,
        Revocation::RevokedLater(later)
    );
    let compromised = crl("Test Root", &tsa.root_key, issued, &[(2, later, Some(1))]);
    assert!(matches!(token.check(TARGET, anchors, &[], &[compromised], now()), Err(TokenError::Revoked(..))));
    let no_reason = crl("Test Root", &tsa.root_key, issued, &[(2, later, None)]);
    assert!(matches!(token.check(TARGET, anchors, &[], &[no_reason], now()), Err(TokenError::Revoked(..))));
    // A CRL of someone else counts for nothing.
    let forged = crl("Test Root", &key(), issued, &[]);
    assert_eq!(token.check(TARGET, anchors, &[], &[forged], now()).unwrap().revocation, Revocation::Unknown);
    // Data that is no CRL is refused.
    assert!(matches!(token.check(TARGET, anchors, &[], &[vec![1, 2, 3]], now()), Err(TokenError::Revocation(_))));
}

#[test]
fn extra_data_is_refused() {
    let tsa = TestTsa::new();
    let mut token = tsa.token(TARGET, &TokenSpec::new(at()));
    token.push(0);
    assert!(matches!(Timestamp::read(&token), Err(TokenError::Cms(CmsError::Der(_)))));
    let mut reply = TestTsa::reply(&tsa.token(TARGET, &TokenSpec::new(at())));
    reply.extend_from_slice(&[0x05, 0x00]);
    assert!(Timestamp::from_reply(&reply).is_err());
}

#[test]
fn certificates_kernoid_proof_does_not_take() {
    use kernoid_proof::x509::{CertError, Certificate};
    let key = key();
    // An unknown extension marked critical.
    let der = certificate_der(&CertSpec { critical: Some("1.2.3.4"), ..tsa_spec() }, &key, &key);
    assert_eq!(Certificate::read(&der).unwrap_err(), CertError::Critical("1.2.3.4".into()));
    // Name constraints are not processed, so a critical one is refused too.
    let der = certificate_der(&CertSpec { critical: Some("2.5.29.30"), ..tsa_spec() }, &key, &key);
    assert!(matches!(Certificate::read(&der), Err(CertError::Critical(_))));
    // An extension twice.
    let der = certificate_der(&CertSpec { critical: Some("2.5.29.19"), ..tsa_spec() }, &key, &key);
    assert!(matches!(Certificate::read(&der), Err(CertError::Duplicate(_))));

    // A real certificate with its signature algorithm changed to sha1WithRSAEncryption, in and outside the signed
    // part: refused as an algorithm, before any signature is looked at.
    let token = kernoid_proof::Timestamp::from_reply(
        &std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/digicert.tsr")).unwrap(),
    )
    .unwrap();
    let real = token.certificates()[0].as_der().to_vec();
    let sha256_rsa = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let mut sha1 = real.clone();
    let mut found = 0;
    for i in 0..sha1.len() - sha256_rsa.len() {
        if sha1[i..i + sha256_rsa.len()] == sha256_rsa {
            sha1[i + sha256_rsa.len() - 1] = 0x05;
            found += 1;
        }
    }
    assert_eq!(found, 2);
    assert!(matches!(Certificate::read(&sha1), Err(CertError::Algorithm(_))));
    // Outside only: the algorithms differ.
    let mut outside = real.clone();
    let last = outside.windows(sha256_rsa.len()).rposition(|w| w == sha256_rsa).unwrap();
    outside[last + sha256_rsa.len() - 1] = 0x0c;
    assert_eq!(Certificate::read(&outside).unwrap_err(), CertError::AlgorithmMismatch);
    // Truncated, and with a byte after it.
    assert!(Certificate::read(&real[..real.len() - 1]).is_err());
    assert!(Certificate::read(&[real.as_slice(), &[0]].concat()).is_err());
    // PEM reads as DER does.
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &real)
    );
    assert_eq!(Certificate::read_pem_or_der(pem.as_bytes()).unwrap().as_der(), real);
}
