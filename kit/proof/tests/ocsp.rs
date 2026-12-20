// SPDX-License-Identifier: MIT
//! OCSP responses as revocation data (RFC 6960): who may sign them, what they must be about, and fetching them.

mod support;

use std::cell::RefCell;

use kernoid_crypt::pki::{
    ocsp::{self, OcspError},
    x509::Certificate,
};
use kernoid_proof::{
    Timestamp,
    tsp::{Revocation, TokenError},
};
use support::*;

const TARGET: &[u8] = b"a signed checkpoint";

fn at() -> kernoid_crypt::pki::time::Time {
    time("2026-12-19T12:00:00Z")
}

fn now() -> kernoid_crypt::pki::time::Time {
    time("2026-12-20T00:00:00Z")
}

fn issued() -> kernoid_crypt::pki::time::Time {
    time("2026-12-19T13:00:00Z")
}

struct World {
    tsa: TestTsa,
    token: Timestamp,
}

fn world() -> World {
    let tsa = TestTsa::new();
    let token = Timestamp::read(&tsa.token(TARGET, &TokenSpec::new(at()))).unwrap();
    World { tsa, token }
}

impl World {
    fn check(&self, data: Vec<Vec<u8>>) -> Result<Revocation, TokenError> {
        self.token.check(TARGET, std::slice::from_ref(&self.tsa.root), &[], &data, now()).map(|s| s.revocation)
    }

    /// A response the root signs itself.
    fn by_root(&self, spec: &OcspSpec) -> Vec<u8> {
        ocsp_response(spec, &self.tsa.root, &self.tsa.root_key, &self.tsa.root)
    }

    /// A responder certificate the root issues.
    fn responder(&self, spec: CertSpec) -> (aws_lc_rs::signature::EcdsaKeyPair, Certificate) {
        let key = key();
        let certificate = certificate(&spec, &key, &self.tsa.root_key);
        (key, certificate)
    }
}

fn responder_spec() -> CertSpec {
    CertSpec {
        subject: "Test OCSP".into(),
        serial: 3,
        eku: Some((vec![OCSP_SIGNING], false)),
        ocsp: None,
        ..tsa_spec()
    }
}

#[test]
fn a_response_of_the_issuer_says_not_revoked() {
    let w = world();
    let good = w.by_root(&OcspSpec::new(2, issued()));
    assert!(ocsp::is_response(&good));
    assert_eq!(w.check(vec![good]), Ok(Revocation::NotRevoked(vec![issued()])));
    // By the key's hash, with a CertID over SHA-256.
    let by_key = w.by_root(&OcspSpec { by_key: true, sha256_id: true, ..OcspSpec::new(2, issued()) });
    assert_eq!(w.check(vec![by_key]), Ok(Revocation::NotRevoked(vec![issued()])));
}

#[test]
fn a_responder_the_issuer_delegated_to_may_sign() {
    let w = world();
    let (key, responder) = w.responder(responder_spec());
    let good = ocsp_response(&OcspSpec::new(2, issued()), &w.tsa.root, &key, &responder);
    assert_eq!(w.check(vec![good]), Ok(Revocation::NotRevoked(vec![issued()])));
    let by_key = ocsp_response(&OcspSpec { by_key: true, ..OcspSpec::new(2, issued()) }, &w.tsa.root, &key, &responder);
    assert_eq!(w.check(vec![by_key]), Ok(Revocation::NotRevoked(vec![issued()])));
}

#[test]
fn others_may_not_sign() {
    let w = world();
    let spec = OcspSpec::new(2, issued());
    // Without id-kp-OCSPSigning.
    let (plain_key, plain) =
        w.responder(CertSpec { eku: Some((vec!["1.3.6.1.5.5.7.3.3"], false)), ..responder_spec() });
    assert_eq!(w.check(vec![ocsp_response(&spec, &w.tsa.root, &plain_key, &plain)]), Ok(Revocation::Unknown));
    // A CA.
    let (ca_key, ca) = w.responder(CertSpec { ca: true, key_usage: true, ..responder_spec() });
    assert_eq!(w.check(vec![ocsp_response(&spec, &w.tsa.root, &ca_key, &ca)]), Ok(Revocation::Unknown));
    // Not valid when it signed.
    let (expired_key, expired) = w.responder(CertSpec { not_after: time("2026-01-01T00:00:00Z"), ..responder_spec() });
    assert_eq!(w.check(vec![ocsp_response(&spec, &w.tsa.root, &expired_key, &expired)]), Ok(Revocation::Unknown));
    // Issued by another than the issuer, under the same name.
    let other = key();
    let stranger_key = key();
    let stranger = certificate(&responder_spec(), &stranger_key, &other);
    assert_eq!(w.check(vec![ocsp_response(&spec, &w.tsa.root, &stranger_key, &stranger)]), Ok(Revocation::Unknown));
    // The issuer's name with another key.
    let forged = ocsp_response(&spec, &w.tsa.root, &key(), &w.tsa.root);
    assert_eq!(w.check(vec![forged]), Ok(Revocation::Unknown));
}

#[test]
fn a_response_about_another_certificate_counts_for_nothing() {
    let w = world();
    assert_eq!(w.check(vec![w.by_root(&OcspSpec::new(7, issued()))]), Ok(Revocation::Unknown));
    let other_issuer = OcspSpec { issuer_name: Some("Other Root".into()), ..OcspSpec::new(2, issued()) };
    assert_eq!(w.check(vec![w.by_root(&other_issuer)]), Ok(Revocation::Unknown));
    // A responder that does not know it.
    let unknown = OcspSpec { status: OcspStatus::Unknown, ..OcspSpec::new(2, issued()) };
    assert_eq!(w.check(vec![w.by_root(&unknown)]), Ok(Revocation::Unknown));
}

#[test]
fn a_revocation_is_judged_as_a_crls() {
    let w = world();
    let revoked =
        |date, reason| w.by_root(&OcspSpec { status: OcspStatus::Revoked(date, reason), ..OcspSpec::new(2, issued()) });
    assert!(matches!(w.check(vec![revoked(time("2026-12-01T00:00:00Z"), Some(4))]), Err(TokenError::Revoked(..))));
    let later = time("2026-12-19T12:30:00Z");
    assert_eq!(w.check(vec![revoked(later, Some(4))]), Ok(Revocation::RevokedLater(later)));
    assert!(matches!(w.check(vec![revoked(later, Some(1))]), Err(TokenError::Revoked(..))));
    assert!(matches!(w.check(vec![revoked(later, None)]), Err(TokenError::Revoked(..))));
    // A clean CRL does not outweigh a response that says revoked.
    let clean = crl("Test Root", &w.tsa.root_key, issued(), &[]);
    assert!(matches!(w.check(vec![clean.clone(), revoked(later, Some(1))]), Err(TokenError::Revoked(..))));
    // With both clean, the latest information counts.
    let earlier = time("2026-12-19T12:10:00Z");
    let good = w.by_root(&OcspSpec::new(2, earlier));
    assert_eq!(w.check(vec![good, clean]), Ok(Revocation::NotRevoked(vec![issued()])));
}

#[test]
fn a_response_is_read_strictly() {
    let w = world();
    let critical = w.by_root(&OcspSpec { critical: true, ..OcspSpec::new(2, issued()) });
    assert!(matches!(w.check(vec![critical]), Err(TokenError::Revocation(_))));
    let mut trailing = w.by_root(&OcspSpec::new(2, issued()));
    trailing.push(0);
    assert!(matches!(w.check(vec![trailing]), Err(TokenError::Revocation(_))));
    assert!(matches!(ocsp::Response::read(&[0x30, 0x03, 0x0a, 0x01, 0x03]), Err(OcspError::Status(3))));
}

#[test]
fn a_certificate_names_its_responder() {
    let w = world();
    assert_eq!(w.tsa.certificate.extensions().ocsp, ["http://ocsp.test/"]);
    assert!(w.tsa.root.extensions().ocsp.is_empty());
}

fn responder<'a>(w: &'a World, spec: OcspSpec, echo: bool) -> Responder<'a> {
    Responder {
        spec,
        echo,
        issuer: &w.tsa.root,
        signer: &w.tsa.root_key,
        signer_certificate: &w.tsa.root,
        requests: RefCell::new(Vec::new()),
    }
}

#[test]
fn a_response_is_fetched_from_the_responder_the_certificate_names() {
    let w = world();
    let transport = responder(&w, OcspSpec::new(2, issued()), true);
    let response = ocsp::fetch(&w.tsa.certificate, &w.tsa.root, &transport).unwrap();
    let requests = transport.requests.borrow();
    assert_eq!(requests.len(), 1);
    assert_eq!((requests[0].0.as_str(), requests[0].1.as_str()), ("http://ocsp.test/", ocsp::REQUEST_MEDIA_TYPE));
    assert_eq!(w.check(vec![response]), Ok(Revocation::NotRevoked(vec![issued()])));
    // A responder that answers with a response made before echoes no nonce.
    let prepared = responder(&w, OcspSpec::new(2, issued()), false);
    assert!(ocsp::fetch(&w.tsa.certificate, &w.tsa.root, &prepared).is_ok());
}

#[test]
fn a_fetched_response_must_answer_the_request() {
    let w = world();
    let replayed = responder(&w, OcspSpec { nonce: Some(vec![1; 16]), ..OcspSpec::new(2, issued()) }, false);
    assert!(matches!(ocsp::fetch(&w.tsa.certificate, &w.tsa.root, &replayed), Err(OcspError::Nonce)));
    let about_another = responder(&w, OcspSpec::new(9, issued()), true);
    assert!(matches!(ocsp::fetch(&w.tsa.certificate, &w.tsa.root, &about_another), Err(OcspError::NotAbout)));
    let stranger = key();
    let forged = Responder { signer: &stranger, ..responder(&w, OcspSpec::new(2, issued()), true) };
    assert!(matches!(ocsp::fetch(&w.tsa.certificate, &w.tsa.root, &forged), Err(OcspError::Signature)));
    // The root names no responder.
    let transport = responder(&w, OcspSpec::new(1, issued()), true);
    assert!(matches!(ocsp::fetch(&w.tsa.root, &w.tsa.root, &transport), Err(OcspError::NoResponder)));
}
