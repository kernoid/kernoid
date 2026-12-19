// SPDX-License-Identifier: MIT
//! A TSA of the tests: a root, a TSA certificate and tokens, written with kernoid-proof's own DER writer and signed
//! with aws-lc-rs – with a knob for every step of RFC 0015, 2, so that a token can fail exactly that step.
#![allow(dead_code)]

use std::cell::RefCell;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, KeyPair},
};
use kernoid_proof::{
    der::{self, Oid, tag, write},
    time::Time,
    tsp::{Transport, TransportError},
    x509::{Certificate, Hash},
};

pub fn time(text: &str) -> Time {
    Time::parse_rfc3339(text).unwrap()
}

pub fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

fn sign(key: &EcdsaKeyPair, message: &[u8]) -> Vec<u8> {
    key.sign(&SystemRandom::new(), message).unwrap().as_ref().to_vec()
}

fn ecdsa_sha256() -> Vec<u8> {
    write::sequence(&[&write::oid(&Oid::new("1.2.840.10045.4.3.2"))])
}

fn sha256_algorithm() -> Vec<u8> {
    write::sequence(&[&write::oid(&Oid::new("2.16.840.1.101.3.4.2.1"))])
}

pub fn name(cn: &str) -> Vec<u8> {
    let attribute = write::sequence(&[&write::oid(&Oid::new("2.5.4.3")), &write::utf8(cn)]);
    write::sequence(&[&write::set_of(&[&attribute])])
}

fn extension(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![write::oid(&Oid::new(oid))];
    if critical {
        parts.push(write::boolean(true));
    }
    parts.push(write::octets(value));
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    write::sequence(&parts)
}

/// What a certificate of the tests is.
#[derive(Clone)]
pub struct CertSpec {
    pub subject: String,
    pub issuer: String,
    pub serial: u64,
    pub not_before: Time,
    pub not_after: Time,
    /// basicConstraints cA.
    pub ca: bool,
    /// keyUsage: keyCertSign and cRLSign for a CA, digitalSignature otherwise; none if false.
    pub key_usage: bool,
    /// extKeyUsage: the purposes and whether critical.
    pub eku: Option<(Vec<&'static str>, bool)>,
    /// One more extension, by object identifier, critical.
    pub critical: Option<&'static str>,
}

pub const TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";

pub fn certificate(spec: &CertSpec, subject_key: &EcdsaKeyPair, issuer_key: &EcdsaKeyPair) -> Certificate {
    Certificate::read(&certificate_der(spec, subject_key, issuer_key)).unwrap()
}

pub fn certificate_der(spec: &CertSpec, subject_key: &EcdsaKeyPair, issuer_key: &EcdsaKeyPair) -> Vec<u8> {
    let spki = write::sequence(&[
        &write::sequence(&[&write::oid(&Oid::new("1.2.840.10045.2.1")), &write::oid(&Oid::new("1.2.840.10045.3.1.7"))]),
        &write::bits(subject_key.public_key().as_ref()),
    ]);
    let mut extensions = Vec::new();
    let basic = if spec.ca { write::sequence(&[&write::boolean(true)]) } else { write::sequence(&[]) };
    extensions.push(extension("2.5.29.19", true, &basic));
    if spec.key_usage {
        let bits =
            if spec.ca { write::tlv(tag::BIT_STRING, &[1, 0x06]) } else { write::tlv(tag::BIT_STRING, &[7, 0x80]) };
        extensions.push(extension("2.5.29.15", true, &bits));
    }
    if let Some((purposes, critical)) = &spec.eku {
        let oids: Vec<Vec<u8>> = purposes.iter().map(|p| write::oid(&Oid::new(p))).collect();
        let oids: Vec<&[u8]> = oids.iter().map(Vec::as_slice).collect();
        extensions.push(extension("2.5.29.37", *critical, &write::sequence(&oids)));
    }
    if let Some(oid) = spec.critical {
        extensions.push(extension(oid, true, &write::null()));
    }
    let extensions: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
    let tbs = write::sequence(&[
        &write::explicit(0, &write::integer(2)),
        &write::integer(spec.serial),
        &ecdsa_sha256(),
        &name(&spec.issuer),
        &write::sequence(&[&write::utc_time(spec.not_before), &write::utc_time(spec.not_after)]),
        &name(&spec.subject),
        &spki,
        &write::explicit(3, &write::sequence(&extensions)),
    ]);
    let signature = sign(issuer_key, &tbs);
    write::sequence(&[&tbs, &ecdsa_sha256(), &write::bits(&signature)])
}

/// A CRL of `issuer` revoking `serial` at `date` for `reason`.
pub fn crl(issuer: &str, issuer_key: &EcdsaKeyPair, this_update: Time, revoked: &[(u64, Time, Option<u8>)]) -> Vec<u8> {
    let entries: Vec<Vec<u8>> = revoked
        .iter()
        .map(|(serial, date, reason)| {
            let mut parts = vec![write::integer(*serial), write::utc_time(*date)];
            if let Some(code) = reason {
                let value = write::tlv(tag::ENUMERATED, &[*code]);
                let ext = write::sequence(&[&write::oid(&Oid::new("2.5.29.21")), &write::octets(&value)]);
                parts.push(write::sequence(&[&ext]));
            }
            let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            write::sequence(&parts)
        })
        .collect();
    let entries: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    let mut tbs = vec![write::integer(1), ecdsa_sha256(), name(issuer), write::utc_time(this_update)];
    if !entries.is_empty() {
        tbs.push(write::sequence(&entries));
    }
    let tbs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    let tbs = write::sequence(&tbs);
    let signature = sign(issuer_key, &tbs);
    write::sequence(&[&tbs, &ecdsa_sha256(), &write::bits(&signature)])
}

/// How a token of the tests is made: each knob breaks one step.
#[derive(Clone)]
pub struct TokenSpec {
    pub gen_time: Time,
    pub policy: &'static str,
    pub nonce: Option<u64>,
    /// The imprint's digest, if not the target's.
    pub imprint: Option<Vec<u8>>,
    /// The content type attribute: id-ct-TSTInfo or another.
    pub content_type_attribute: &'static str,
    /// Break the message digest attribute.
    pub wrong_message_digest: bool,
    /// Which signing-certificate attribute: 2, 1, or none.
    pub signing_certificate: u8,
    /// Name another certificate in it.
    pub wrong_certificate_hash: bool,
    /// Break the signature.
    pub wrong_signature: bool,
    /// Two signers.
    pub two_signers: bool,
    /// Carry the TSA certificate in the token.
    pub carry_certificate: bool,
}

impl TokenSpec {
    pub fn new(gen_time: Time) -> Self {
        TokenSpec {
            gen_time,
            policy: "1.2.3.4.5",
            nonce: None,
            imprint: None,
            content_type_attribute: "1.2.840.113549.1.9.16.1.4",
            wrong_message_digest: false,
            signing_certificate: 2,
            wrong_certificate_hash: false,
            wrong_signature: false,
            two_signers: false,
            carry_certificate: true,
        }
    }
}

fn attribute(oid: &str, value: &[u8]) -> Vec<u8> {
    write::sequence(&[&write::oid(&Oid::new(oid)), &write::set_of(&[value])])
}

/// A test TSA: a root and a TSA certificate.
pub struct TestTsa {
    pub root_key: EcdsaKeyPair,
    pub root: Certificate,
    pub key: EcdsaKeyPair,
    pub certificate: Certificate,
}

pub fn root_spec() -> CertSpec {
    CertSpec {
        subject: "Test Root".into(),
        issuer: "Test Root".into(),
        serial: 1,
        not_before: time("2020-01-01T00:00:00Z"),
        not_after: time("2040-01-01T00:00:00Z"),
        ca: true,
        key_usage: true,
        eku: None,
        critical: None,
    }
}

pub fn tsa_spec() -> CertSpec {
    CertSpec {
        subject: "Test TSA".into(),
        issuer: "Test Root".into(),
        serial: 2,
        not_before: time("2025-01-01T00:00:00Z"),
        not_after: time("2030-01-01T00:00:00Z"),
        ca: false,
        key_usage: true,
        eku: Some((vec![TIME_STAMPING], true)),
        critical: None,
    }
}

impl TestTsa {
    pub fn new() -> Self {
        TestTsa::with(root_spec(), tsa_spec())
    }

    pub fn with(root: CertSpec, tsa: CertSpec) -> Self {
        let root_key = key();
        let key = key();
        let root_certificate = certificate(&root, &root_key, &root_key);
        let certificate = certificate(&tsa, &key, &root_key);
        TestTsa { root_key, root: root_certificate, key, certificate }
    }

    /// A token over `target` (SHA-256).
    pub fn token(&self, target: &[u8], spec: &TokenSpec) -> Vec<u8> {
        let digest = spec.imprint.clone().unwrap_or_else(|| Hash::Sha256.digest(target));
        let imprint = write::sequence(&[
            &write::sequence(&[&write::oid(&Oid::new("2.16.840.1.101.3.4.2.1")), &write::null()]),
            &write::octets(&digest),
        ]);
        let mut info = vec![
            write::integer(1),
            write::oid(&Oid::new(spec.policy)),
            imprint,
            write::integer(42),
            write::generalized_time(spec.gen_time),
        ];
        if let Some(nonce) = spec.nonce {
            info.push(write::integer(nonce));
        }
        let info: Vec<&[u8]> = info.iter().map(Vec::as_slice).collect();
        let info = write::sequence(&info);

        let mut message_digest = Hash::Sha256.digest(&info);
        if spec.wrong_message_digest {
            message_digest[0] ^= 1;
        }
        let mut cert_hash = Hash::Sha256.digest(self.certificate.as_der());
        if spec.wrong_certificate_hash {
            cert_hash[0] ^= 1;
        }
        let mut attributes = vec![
            attribute("1.2.840.113549.1.9.3", &write::oid(&Oid::new(spec.content_type_attribute))),
            attribute("1.2.840.113549.1.9.4", &write::octets(&message_digest)),
        ];
        match spec.signing_certificate {
            2 => {
                let id = write::sequence(&[&write::octets(&cert_hash)]);
                attributes.push(attribute("1.2.840.113549.1.9.16.2.47", &write::sequence(&[&write::sequence(&[&id])])));
            }
            1 => {
                let mut sha1 = kernoid_proof::x509::sha1(self.certificate.as_der());
                if spec.wrong_certificate_hash {
                    sha1[0] ^= 1;
                }
                let id = write::sequence(&[&write::octets(&sha1)]);
                attributes.push(attribute("1.2.840.113549.1.9.16.2.12", &write::sequence(&[&write::sequence(&[&id])])));
            }
            _ => {}
        }
        let attributes: Vec<&[u8]> = attributes.iter().map(Vec::as_slice).collect();
        let signed_attributes = write::set_of(&attributes);
        let mut signature = sign(&self.key, &signed_attributes);
        if spec.wrong_signature {
            let last = signature.len() - 1;
            signature[last] ^= 1;
        }
        let mut implicit = signed_attributes.clone();
        implicit[0] = tag::context_constructed(0);
        let sid = write::sequence(&[self.certificate.issuer().as_der(), &write::unsigned(self.certificate.serial())]);
        let signer = write::sequence(&[
            &write::integer(1),
            &sid,
            &sha256_algorithm(),
            &implicit,
            &ecdsa_sha256(),
            &write::octets(&signature),
        ]);
        let signers = if spec.two_signers { write::set_of(&[&signer, &signer[..]]) } else { write::set_of(&[&signer]) };
        let encapsulated = write::sequence(&[
            &write::oid(&Oid::new("1.2.840.113549.1.9.16.1.4")),
            &write::explicit(0, &write::octets(&info)),
        ]);
        let mut fields = vec![write::integer(3), write::set_of(&[&sha256_algorithm()]), encapsulated];
        if spec.carry_certificate {
            fields.push(write::tlv(tag::context_constructed(0), self.certificate.as_der()));
        }
        fields.push(signers);
        let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
        let signed = write::sequence(&fields);
        write::sequence(&[&write::oid(&Oid::new("1.2.840.113549.1.7.2")), &write::explicit(0, &signed)])
    }

    /// A reply granting `token`.
    pub fn reply(token: &[u8]) -> Vec<u8> {
        write::sequence(&[&write::sequence(&[&write::integer(0)]), token])
    }
}

/// A transport that answers as the test TSA, at a fixed time, and records the requests.
pub struct Recording {
    pub tsa: TestTsa,
    pub at: Time,
    pub requests: RefCell<Vec<(String, String, Vec<u8>)>>,
}

impl Transport for Recording {
    fn post(&self, url: &str, media_type: &str, body: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.requests.borrow_mut().push((url.into(), media_type.into(), body.to_vec()));
        // The request's imprint and nonce.
        let request = der::parse(body).unwrap();
        let mut fields = request.sequence().unwrap();
        fields.read().unwrap();
        let mut imprint = fields.read().unwrap().sequence().unwrap();
        imprint.read().unwrap();
        let digest = imprint.read().unwrap().octets().unwrap().to_vec();
        let mut nonce = None;
        while let Ok(field) = fields.read() {
            if field.tag == tag::INTEGER {
                nonce = Some(field.u64().unwrap());
            }
        }
        let spec = TokenSpec { nonce, imprint: Some(digest), ..TokenSpec::new(self.at) };
        Ok(TestTsa::reply(&self.tsa.token(b"", &spec)))
    }
}
