// SPDX-License-Identifier: MIT
//! Certificates for tests (feature `testing`): a CA on P-256 and the leaves it issues – issuers' and verifiers'
//! certificates, so that tests of this crate, of the server and of apps can build chains without outside files.
//! Issued by kernoid-crypt's `pki::issue`. Never for anything but tests: the keys are made on the spot and nothing
//! about them is checked.

use kernoid_codec::time::Time;
use kernoid_crypt::{
    jose::PublicKey,
    pki::issue::{Algorithm, Certificate, KeyPair, Params},
};

/// A certification authority for tests.
#[derive(Debug)]
pub struct TestCa {
    key: KeyPair,
    certificate: Certificate,
}

/// From 2020 to 2090: valid at any time a test runs.
fn validity(params: Params) -> Params {
    Params { not_before: Time::from_unix(1_577_836_800), not_after: Time::from_unix(3_786_912_000), ..params }
}

impl TestCa {
    /// A self-signed root named `common_name`.
    pub fn new(common_name: &str) -> Self {
        let key = KeyPair::generate(Algorithm::EcdsaP256).expect("generates");
        let certificate = validity(Params::authority(common_name)).self_signed(&key).expect("issues");
        Self { key, certificate }
    }

    /// The root's DER – the anchor.
    pub fn certificate(&self) -> &[u8] {
        self.certificate.der()
    }

    /// A leaf for `key` named `common_name`, with `dns` as subjectAltName when given.
    pub fn issue(&self, common_name: &str, key: &PublicKey, dns: &[&str]) -> Vec<u8> {
        let params = Params {
            common_name: Some(common_name.to_owned()),
            signer: true,
            ..validity(Params::new(dns.iter().copied()))
        };
        params.signed_for(&key.to_spki(), &self.certificate, &self.key).expect("issues").der().to_vec()
    }
}
