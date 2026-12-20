// SPDX-License-Identifier: MIT
//! Certificates for tests (feature `testing`): a CA on P-256 and the leaves it issues – issuers' and verifiers'
//! certificates, so that tests of this crate, of the server and of apps can build chains without outside files.
//! Never for anything but tests: the keys are made on the spot and nothing about them is checked.

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
};
use kernoid_codec::{
    der::{Oid, write},
    time::Time,
    x509::{self, AlgorithmIdentifier, Extension, Name, SubjectPublicKeyInfo, TbsCertificate, oid},
};

use kernoid_crypt::jose::{Algorithm, PublicKey, SigningKey};

fn spki(key: &PublicKey) -> SubjectPublicKeyInfo {
    let algorithm = write::sequence(&[&write::oid(&Oid::new(oid::EC_PUBLIC_KEY)), &write::oid(&Oid::new(oid::P256))]);
    let der = write::sequence(&[&algorithm, &write::bits(&key.point())]);
    SubjectPublicKeyInfo::from_der(&der).expect("a key written here reads")
}

fn sign(key: &SigningKey, tbs: &TbsCertificate) -> Vec<u8> {
    let der = tbs.to_der();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key.to_pkcs8()).expect("a P-256 key");
    let sig = pair.sign(&SystemRandom::new(), &der).expect("signs");
    x509::signed(&der, &tbs.signature, sig.as_ref())
}

/// A certification authority for tests.
#[derive(Debug)]
pub struct TestCa {
    name: Name,
    key: SigningKey,
    der: Vec<u8>,
    serial: std::cell::Cell<u8>,
}

/// From 2020 to 2090: valid at any time a test runs.
fn validity() -> (Time, Time) {
    (Time::from_unix(1_577_836_800), Time::from_unix(3_786_912_000))
}

impl TestCa {
    /// A self-signed root named `common_name`.
    pub fn new(common_name: &str) -> Self {
        let key = SigningKey::generate(Algorithm::Es256).expect("generates");
        let name = Name::with_common_name(common_name);
        let (not_before, not_after) = validity();
        let tbs = TbsCertificate {
            serial: vec![1],
            signature: AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA256), None),
            issuer: name.clone(),
            not_before,
            not_after,
            subject: name.clone(),
            public_key: spki(&key.public_key()),
            extensions: vec![
                Extension::new(oid::BASIC_CONSTRAINTS, true, x509::ext::BasicConstraints::write(true, None)),
                // keyCertSign and cRLSign.
                Extension::new(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x01, 0x06]),
            ],
        };
        let der = sign(&key, &tbs);
        Self { name, key, der, serial: std::cell::Cell::new(1) }
    }

    /// The root's DER – the anchor.
    pub fn certificate(&self) -> &[u8] {
        &self.der
    }

    /// A leaf for `key` (P-256) named `common_name`, with `dns` as subjectAltName when given.
    pub fn issue(&self, common_name: &str, key: &PublicKey, dns: &[&str]) -> Vec<u8> {
        self.serial.set(self.serial.get() + 1);
        let (not_before, not_after) = validity();
        let mut extensions = vec![
            Extension::new(oid::BASIC_CONSTRAINTS, true, write::sequence(&[])),
            // digitalSignature.
            Extension::new(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x07, 0x80]),
        ];
        if !dns.is_empty() {
            extensions.push(Extension::new(
                oid::SUBJECT_ALT_NAME,
                false,
                x509::ext::write_dns_names(dns).expect("ASCII"),
            ));
        }
        let tbs = TbsCertificate {
            serial: vec![self.serial.get()],
            signature: AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA256), None),
            issuer: self.name.clone(),
            not_before,
            not_after,
            subject: Name::with_common_name(common_name),
            public_key: spki(key),
            extensions,
        };
        sign(&self.key, &tbs)
    }
}
