// SPDX-License-Identifier: AGPL-3.0-or-later
//! DANE's tests: what RFC 6698, 7671 and 7672 ask, and the shapes of chains mail servers on the Internet send – pinned
//! first against the check through rustls-webpki that came before kernoid's own (2026-12-20), so that what was
//! delivered then is delivered now. One case is decided otherwise, on purpose: an intermediate whose key usage lacks
//! `keyCertSign` (RFC 5280, 4.2.1.3).

use aws_lc_rs::{
    encoding::AsDer,
    rand::SystemRandom,
    rsa::KeySize,
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair},
};
use kernoid_codec::{
    der::{Oid, tag, write},
    time::Time,
    x509::{AlgorithmIdentifier, Extension, Name, SubjectPublicKeyInfo, TbsCertificate, oid, signed},
};
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256, Sha512};

use super::*;

const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const ANY_PURPOSE: &str = "2.5.29.37.0";
const NAME_CONSTRAINTS: &str = "2.5.29.30";
const DAY: i64 = 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    P256,
    P384,
    P521,
    Ed25519,
    Rsa2048,
}

/// A key of the tests and how it signs certificates.
struct Key {
    kind: Kind,
    pkcs8: Vec<u8>,
    spki: Vec<u8>,
}

impl Key {
    fn new(kind: Kind) -> Self {
        let rng = SystemRandom::new();
        let ecdsa = |algorithm: &'static signature::EcdsaSigningAlgorithm| {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap().as_ref().to_vec();
            let spki = EcdsaKeyPair::from_pkcs8(algorithm, &pkcs8).unwrap().public_key().as_der().unwrap().as_ref().to_vec();
            (pkcs8, spki)
        };
        let (pkcs8, spki) = match kind {
            Kind::P256 => ecdsa(&signature::ECDSA_P256_SHA256_ASN1_SIGNING),
            Kind::P384 => ecdsa(&signature::ECDSA_P384_SHA384_ASN1_SIGNING),
            Kind::P521 => ecdsa(&signature::ECDSA_P521_SHA512_ASN1_SIGNING),
            Kind::Ed25519 => {
                let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref().to_vec();
                let key = Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
                (pkcs8, key.public_key().as_der().unwrap().as_ref().to_vec())
            }
            Kind::Rsa2048 => {
                let key = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
                let pkcs8 = key.as_der().unwrap().as_ref().to_vec();
                (pkcs8, key.public_key().as_der().unwrap().as_ref().to_vec())
            }
        };
        Key { kind, pkcs8, spki }
    }

    fn algorithm(&self) -> AlgorithmIdentifier {
        match self.kind {
            Kind::P256 => AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA256), None),
            Kind::P384 => AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA384), None),
            Kind::P521 => AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA512), None),
            Kind::Ed25519 => AlgorithmIdentifier::new(&Oid::new(oid::ED25519), None),
            Kind::Rsa2048 => AlgorithmIdentifier::new(&Oid::new(oid::RSA_SHA256), Some(&write::null())),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        let ecdsa = |algorithm| {
            EcdsaKeyPair::from_pkcs8(algorithm, &self.pkcs8).unwrap().sign(&rng, message).unwrap().as_ref().to_vec()
        };
        match self.kind {
            Kind::P256 => ecdsa(&signature::ECDSA_P256_SHA256_ASN1_SIGNING),
            Kind::P384 => ecdsa(&signature::ECDSA_P384_SHA384_ASN1_SIGNING),
            Kind::P521 => ecdsa(&signature::ECDSA_P521_SHA512_ASN1_SIGNING),
            Kind::Ed25519 => Ed25519KeyPair::from_pkcs8(&self.pkcs8).unwrap().sign(message).as_ref().to_vec(),
            Kind::Rsa2048 => {
                let key = RsaKeyPair::from_pkcs8(&self.pkcs8).unwrap();
                let mut out = vec![0; key.public_modulus_len()];
                key.sign(&signature::RSA_PKCS1_SHA256, &rng, message, &mut out).unwrap();
                out
            }
        }
    }
}

/// What a certificate of the tests says.
#[derive(Clone)]
struct Spec {
    name: String,
    dns: Vec<String>,
    /// basicConstraints: `Some(path length)` for a CA.
    ca: Option<Option<u64>>,
    /// keyUsage's BIT STRING, DER.
    key_usage: Option<Vec<u8>>,
    eku: Option<Vec<&'static str>>,
    name_constraints: Option<Vec<u8>>,
    /// Validity from and to, relative to now.
    valid: (i64, i64),
    extra: Vec<Extension>,
}

/// keyCertSign and cRLSign.
const KU_CA: [u8; 4] = [0x03, 0x02, 0x01, 0x06];
/// digitalSignature and keyEncipherment.
const KU_SERVER: [u8; 4] = [0x03, 0x02, 0x05, 0xa0];

fn authority(name: &str) -> Spec {
    Spec {
        name: name.into(),
        dns: Vec::new(),
        ca: Some(None),
        key_usage: Some(KU_CA.to_vec()),
        eku: None,
        name_constraints: None,
        valid: (-30 * DAY, 3650 * DAY),
        extra: Vec::new(),
    }
}

/// An intermediate as Let's Encrypt's: path length 0, the server and client purposes.
fn intermediate(name: &str) -> Spec {
    Spec { ca: Some(Some(0)), eku: Some(vec![SERVER_AUTH, CLIENT_AUTH]), ..authority(name) }
}

/// A server's certificate as Let's Encrypt's: names, digitalSignature and keyEncipherment, both purposes.
fn server(names: &[&str]) -> Spec {
    Spec {
        name: names.first().copied().unwrap_or("server").into(),
        dns: names.iter().map(|name| (*name).to_owned()).collect(),
        ca: None,
        key_usage: Some(KU_SERVER.to_vec()),
        eku: Some(vec![SERVER_AUTH, CLIENT_AUTH]),
        name_constraints: None,
        valid: (-DAY, 89 * DAY),
        extra: Vec::new(),
    }
}

fn serial() -> Vec<u8> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes().to_vec()
}

/// Name constraints of DNS names: permitted and excluded subtrees.
fn dns_constraints(permitted: &[&str], excluded: &[&str]) -> Vec<u8> {
    let subtrees = |names: &[&str]| -> Vec<u8> {
        names.iter().flat_map(|name| write::sequence(&[&write::tlv(tag::context(2), name.as_bytes())])).collect()
    };
    let mut parts = Vec::new();
    if !permitted.is_empty() {
        parts.push(write::tlv(tag::context_constructed(0), &subtrees(permitted)));
    }
    if !excluded.is_empty() {
        parts.push(write::tlv(tag::context_constructed(1), &subtrees(excluded)));
    }
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    write::sequence(&parts)
}

/// The certificate `spec` describes for `key`, signed by `issuer` (its name and key) or by itself.
fn make(spec: &Spec, key: &Key, issuer: Option<(&Spec, &Key)>) -> CertificateDer<'static> {
    let mut extensions = Vec::new();
    if let Some(path) = spec.ca {
        extensions.push(Extension::new(oid::BASIC_CONSTRAINTS, true, kernoid_codec::x509::ext::BasicConstraints::write(true, path)));
    }
    if let Some(bits) = &spec.key_usage {
        extensions.push(Extension::new(oid::KEY_USAGE, true, bits.clone()));
    }
    if let Some(purposes) = &spec.eku {
        let encoded: Vec<Vec<u8>> = purposes.iter().map(|p| write::oid(&Oid::new(p))).collect();
        let parts: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        extensions.push(Extension::new(oid::EXT_KEY_USAGE, false, write::sequence(&parts)));
    }
    if !spec.dns.is_empty() {
        let value = kernoid_codec::x509::ext::write_dns_names(&spec.dns).unwrap();
        extensions.push(Extension::new(oid::SUBJECT_ALT_NAME, false, value));
    }
    if let Some(constraints) = &spec.name_constraints {
        extensions.push(Extension::new(NAME_CONSTRAINTS, true, constraints.clone()));
    }
    extensions.extend(spec.extra.iter().cloned());
    let (issuer_spec, signer) = issuer.unwrap_or((spec, key));
    let now = Time::now().unix();
    let tbs = TbsCertificate {
        serial: serial(),
        signature: signer.algorithm(),
        issuer: Name::with_common_name(&issuer_spec.name),
        not_before: Time::from_unix(now + spec.valid.0),
        not_after: Time::from_unix(now + spec.valid.1),
        subject: Name::with_common_name(&spec.name),
        public_key: SubjectPublicKeyInfo::from_der(&key.spki).unwrap(),
        extensions,
    }
    .to_der();
    CertificateDer::from(signed(&tbs, &signer.algorithm(), &signer.sign(&tbs)))
}

fn record(end_entity: bool, spki: bool, matching: TlsaMatching, certificate: &[u8]) -> TlsaEntry {
    let selected = if spki { public_key_info(certificate).unwrap() } else { certificate.to_vec() };
    let data = match matching {
        TlsaMatching::Full => selected,
        TlsaMatching::Sha256 => Sha256::digest(&selected).to_vec(),
        TlsaMatching::Sha512 => Sha512::digest(&selected).to_vec(),
    };
    TlsaEntry { end_entity, spki, matching, data }
}

/// A DANE-TA record "2 0 1" of `certificate`.
fn ta(certificate: &[u8]) -> Tlsa {
    Tlsa { entries: vec![record(false, false, TlsaMatching::Sha256, certificate)] }
}

/// A root, an intermediate below it and a server's certificate for `names` below that: (leaf, intermediate, root).
struct Chain {
    leaf: CertificateDer<'static>,
    intermediate: CertificateDer<'static>,
    root: CertificateDer<'static>,
}

fn chain_of(root: (Kind, Spec), middle: (Kind, Spec), leaf: (Kind, Spec)) -> Chain {
    let (root_key, middle_key, leaf_key) = (Key::new(root.0), Key::new(middle.0), Key::new(leaf.0));
    Chain {
        root: make(&root.1, &root_key, None),
        intermediate: make(&middle.1, &middle_key, Some((&root.1, &root_key))),
        leaf: make(&leaf.1, &leaf_key, Some((&middle.1, &middle_key))),
    }
}

const HOST: &str = "mx.example.org";
const NAMES: [&str; 2] = [HOST, "example.org"];

fn standard(root: Kind, middle: Kind, leaf: Kind) -> Chain {
    chain_of((root, authority("Root X1")), (middle, intermediate("R11")), (leaf, server(&[HOST])))
}

#[test]
fn dane_ee_names_the_servers_own_certificate_or_key() {
    let chain = standard(Kind::P256, Kind::P256, Kind::P256);
    let (leaf, ca) = (chain.leaf.clone(), chain.intermediate.clone());
    let sent = [leaf.clone(), ca.clone()];
    for spki in [false, true] {
        for matching in [TlsaMatching::Full, TlsaMatching::Sha256, TlsaMatching::Sha512] {
            let tlsa = Tlsa { entries: vec![record(true, spki, matching, &leaf)] };
            // Names do not matter for DANE-EE.
            assert_eq!(verify(&tlsa, &["somewhere.else.example"], &sent), Ok(()), "{spki} {matching:?}");
        }
    }
    // A DANE-EE record of the CA does not make the leaf acceptable.
    let tlsa = Tlsa { entries: vec![record(true, false, TlsaMatching::Sha256, &ca)] };
    assert!(verify(&tlsa, &NAMES, &sent).is_err());
    // Another server's certificate does not match.
    let other = standard(Kind::P256, Kind::P256, Kind::P256);
    let tlsa = Tlsa { entries: vec![record(true, true, TlsaMatching::Sha256, &other.leaf)] };
    assert!(verify(&tlsa, &NAMES, &sent).is_err());
    assert!(verify(&tlsa, &NAMES, &[]).is_err());
}

#[test]
fn dane_ee_ignores_names_and_dates() {
    // RFC 7671, 5.1: the certificate's names and its expiry do not matter.
    let key = Key::new(Kind::P256);
    let expired = make(&Spec { valid: (-400 * DAY, -10 * DAY), ..server(&["elsewhere.example"]) }, &key, None);
    let tlsa = Tlsa { entries: vec![record(true, true, TlsaMatching::Sha256, &expired)] };
    assert_eq!(verify(&tlsa, &NAMES, &[expired]), Ok(()));
}

#[test]
fn dane_ta_needs_the_authority_in_the_chain_and_the_name() {
    let chain = standard(Kind::P256, Kind::P256, Kind::P256);
    let (leaf, ca) = (chain.leaf.clone(), chain.intermediate.clone());
    let tlsa = ta(&ca);
    assert_eq!(verify(&tlsa, &[HOST], &[leaf.clone(), ca.clone()]), Ok(()));
    assert_eq!(verify(&tlsa, &["example.org", HOST], &[leaf.clone(), ca.clone()]), Ok(()));
    assert!(verify(&tlsa, &["mx.evil.example"], &[leaf.clone(), ca.clone()]).is_err(), "the name");
    assert!(verify(&tlsa, &[HOST], std::slice::from_ref(&leaf)).is_err(), "the CA not sent");
    // The key of the authority works as well as its certificate.
    let tlsa = Tlsa { entries: vec![record(false, true, TlsaMatching::Sha256, &ca)] };
    assert_eq!(verify(&tlsa, &[HOST], &[leaf.clone(), ca.clone()]), Ok(()));
    // A leaf of another authority, sent with this one: the chain does not hold.
    let foreign = standard(Kind::P256, Kind::P256, Kind::P256);
    assert!(verify(&tlsa, &[HOST], &[foreign.leaf, ca]).is_err());
    // A DANE-TA record of the leaf itself is no authority.
    let tlsa = ta(&leaf);
    assert!(verify(&tlsa, &[HOST], std::slice::from_ref(&leaf)).is_err());
}

#[test]
fn chains_as_public_authorities_send_them() {
    // Let's Encrypt-like: RSA root, RSA intermediate, RSA server; ECDSA root P-384, intermediate P-384, server P-256.
    for (root, middle, leaf) in [
        (Kind::Rsa2048, Kind::Rsa2048, Kind::Rsa2048),
        (Kind::P384, Kind::P384, Kind::P256),
        (Kind::Rsa2048, Kind::P384, Kind::P256),
        (Kind::P521, Kind::P521, Kind::P521),
        (Kind::P384, Kind::P256, Kind::Ed25519),
    ] {
        let chain = standard(root, middle, leaf);
        let sent = [chain.leaf.clone(), chain.intermediate.clone(), chain.root.clone()];
        let shape = format!("{root:?} {middle:?} {leaf:?}");
        // The usual record: the intermediate's key or certificate.
        assert_eq!(verify(&ta(&chain.intermediate), &NAMES, &sent), Ok(()), "{shape}: 2 0 1 intermediate");
        let key = Tlsa { entries: vec![record(false, true, TlsaMatching::Sha256, &chain.intermediate)] };
        assert_eq!(verify(&key, &NAMES, &sent), Ok(()), "{shape}: 2 1 1 intermediate");
        // The root, sent along.
        assert_eq!(verify(&ta(&chain.root), &NAMES, &sent), Ok(()), "{shape}: 2 0 1 root");
        // The root, not sent.
        let short = [chain.leaf.clone(), chain.intermediate.clone()];
        assert!(verify(&ta(&chain.root), &NAMES, &short).is_err(), "{shape}: the root not sent");
        // Wrong host, records of others.
        assert!(verify(&ta(&chain.intermediate), &["mx.example.net"], &sent).is_err(), "{shape}: wrong host");
        let other = standard(root, middle, leaf);
        assert!(verify(&ta(&other.intermediate), &NAMES, &sent).is_err(), "{shape}: mismatch");
        assert!(verify(&ta(&other.root), &NAMES, &sent).is_err(), "{shape}: mismatch at the root");
    }
}

#[test]
fn names_as_rfc_6125_has_them() {
    let check = |presented: &[&str], reference: &str| {
        let chain = chain_of((Kind::P256, authority("Root")), (Kind::P256, intermediate("CA")), (Kind::P256, server(presented)));
        verify(&ta(&chain.intermediate), &[reference], &[chain.leaf, chain.intermediate]).is_ok()
    };
    assert!(check(&["MX.Example.ORG"], "mx.example.org"), "case");
    assert!(check(&["mx.example.org"], "MX.EXAMPLE.org"), "case of the reference");
    assert!(check(&["other.example", "mx.example.org"], HOST), "any of the names");
    assert!(check(&["*.example.org"], HOST), "a wildcard");
    assert!(!check(&["*.example.org"], "a.mx.example.org"), "a wildcard is one label");
    assert!(!check(&["*.example.org"], "example.org"), "a wildcard is not none");
    assert!(!check(&["mx*.example.org"], HOST), "a wildcard is a whole label");
    assert!(!check(&["mx.*.org"], HOST), "a wildcard only on the left");
    assert!(!check(&["mx.example.org.evil"], HOST));
    assert!(!check(&["example.org"], HOST));
    // The common name is not a name for TLS (RFC 9525, 6.3).
    let key = Key::new(Kind::P256);
    let ca_key = Key::new(Kind::P256);
    let ca_spec = authority("CA");
    let ca = make(&ca_spec, &ca_key, None);
    let leaf = make(&Spec { name: HOST.into(), dns: Vec::new(), ..server(&[]) }, &key, Some((&ca_spec, &ca_key)));
    assert!(verify(&ta(&ca), &[HOST], &[leaf, ca]).is_err(), "the common name");
}

#[test]
fn dates_of_the_chain() {
    let expired = (-400 * DAY, -DAY);
    let future = (DAY, 400 * DAY);
    for (which, valid, holds) in [
        ("leaf", expired, false),
        ("leaf", future, false),
        ("intermediate", expired, false),
        ("intermediate", future, false),
        // The anchor is its name and key: its dates are not its (RFC 7671, 5.2.2).
        ("root", expired, true),
    ] {
        let mut specs = (authority("Root"), intermediate("CA"), server(&[HOST]));
        match which {
            "leaf" => specs.2.valid = valid,
            "intermediate" => specs.1.valid = valid,
            _ => specs.0.valid = valid,
        }
        let chain = chain_of((Kind::P256, specs.0), (Kind::P256, specs.1), (Kind::P256, specs.2));
        let sent = [chain.leaf.clone(), chain.intermediate.clone(), chain.root.clone()];
        assert_eq!(verify(&ta(&chain.root), &NAMES, &sent).is_ok(), holds, "{which} {valid:?}");
    }
}

#[test]
fn purposes_and_kinds_of_certificates() {
    let leaf_spec = server(&[HOST]);
    let cases: Vec<(&str, Spec, Spec, bool)> = vec![
        ("no purposes at all", intermediate("CA"), Spec { eku: None, ..leaf_spec.clone() }, true),
        ("server alone", intermediate("CA"), Spec { eku: Some(vec![SERVER_AUTH]), ..leaf_spec.clone() }, true),
        ("client alone", intermediate("CA"), Spec { eku: Some(vec![CLIENT_AUTH]), ..leaf_spec.clone() }, false),
        ("any purpose alone", intermediate("CA"), Spec { eku: Some(vec![ANY_PURPOSE]), ..leaf_spec.clone() }, false),
        ("intermediate for any purpose", Spec { eku: Some(vec![ANY_PURPOSE]), ..intermediate("CA") }, leaf_spec.clone(), false),
        ("no key usage", intermediate("CA"), Spec { key_usage: None, ..leaf_spec.clone() }, true),
        ("a CA as the server", intermediate("CA"), Spec { ca: Some(None), ..leaf_spec.clone() }, false),
        ("intermediate for clients", Spec { eku: Some(vec![CLIENT_AUTH]), ..intermediate("CA") }, leaf_spec.clone(), false),
        ("intermediate without purposes", Spec { eku: None, ..intermediate("CA") }, leaf_spec.clone(), true),
        ("intermediate no CA", Spec { ca: None, ..intermediate("CA") }, leaf_spec.clone(), false),
        // rustls-webpki took it; RFC 5280, 4.2.1.3 does not – a CA whose key usage lacks keyCertSign signs no
        // certificate. The one case decided otherwise than before.
        ("intermediate without keyCertSign", Spec { key_usage: Some(KU_SERVER.to_vec()), ..intermediate("CA") }, leaf_spec.clone(), false),
        ("intermediate without key usage", Spec { key_usage: None, ..intermediate("CA") }, leaf_spec.clone(), true),
        (
            "an unknown critical extension",
            intermediate("CA"),
            Spec { extra: vec![Extension::new("1.3.6.1.4.1.99999.1", true, write::null())], ..leaf_spec.clone() },
            false,
        ),
        (
            "an unknown extension, not critical",
            intermediate("CA"),
            Spec { extra: vec![Extension::new("1.3.6.1.4.1.99999.1", false, write::null())], ..leaf_spec.clone() },
            true,
        ),
    ];
    for (case, middle, leaf, holds) in cases {
        let chain = chain_of((Kind::P256, authority("Root")), (Kind::P256, middle), (Kind::P256, leaf));
        let sent = [chain.leaf.clone(), chain.intermediate.clone(), chain.root.clone()];
        assert_eq!(verify(&ta(&chain.root), &NAMES, &sent).is_ok(), holds, "{case}");
    }
}

#[test]
fn path_lengths() {
    // Root → CA (path length 0) → CA → server: one CA too many below the first.
    let (root_key, a_key, b_key, leaf_key) =
        (Key::new(Kind::P256), Key::new(Kind::P256), Key::new(Kind::P256), Key::new(Kind::P256));
    let (root_spec, b_spec, leaf_spec) = (authority("Root"), authority("B"), server(&[HOST]));
    let root = make(&root_spec, &root_key, None);
    for (a_spec, holds) in [(intermediate("A"), false), (Spec { ca: Some(Some(1)), ..intermediate("A") }, true)] {
        let a = make(&a_spec, &a_key, Some((&root_spec, &root_key)));
        let b = make(&b_spec, &b_key, Some((&a_spec, &a_key)));
        let leaf = make(&leaf_spec, &leaf_key, Some((&b_spec, &b_key)));
        let sent = [leaf, b, a, root.clone()];
        assert_eq!(verify(&ta(&root), &NAMES, &sent).is_ok(), holds, "{:?}", a_spec.ca);
    }
}

#[test]
fn name_constraints() {
    let constrained = |permitted: &[&str], excluded: &[&str], names: &[&str], on_root: bool| {
        let constraints = Some(dns_constraints(permitted, excluded));
        let (root, middle) = if on_root {
            (Spec { name_constraints: constraints, ..authority("Root") }, intermediate("CA"))
        } else {
            (authority("Root"), Spec { name_constraints: constraints, ..intermediate("CA") })
        };
        let chain = chain_of((Kind::P256, root), (Kind::P256, middle), (Kind::P256, server(names)));
        let sent = [chain.leaf.clone(), chain.intermediate.clone(), chain.root.clone()];
        verify(&ta(&chain.root), &NAMES, &sent).is_ok()
    };
    for on_root in [false, true] {
        assert!(constrained(&["example.org"], &[], &[HOST], on_root), "permitted {on_root}");
        assert!(!constrained(&["example.net"], &[], &[HOST], on_root), "not permitted {on_root}");
        assert!(!constrained(&["example.org"], &[], &[HOST, "mx.example.net"], on_root), "one not permitted {on_root}");
        assert!(!constrained(&["ample.org"], &[], &[HOST], on_root), "a label, not a suffix {on_root}");
        assert!(!constrained(&[], &["example.org"], &[HOST], on_root), "excluded {on_root}");
        assert!(constrained(&[], &["other.example.org"], &[HOST], on_root), "another excluded {on_root}");
        assert!(constrained(&["example.org"], &["other.example.org"], &[HOST], on_root), "both {on_root}");
    }
}

#[test]
fn records_smtp_cannot_use_are_left_out() {
    let digest = vec![7u8; 32];
    assert!(entry(CertUsage::PkixTa, Selector::Full, Matching::Sha256, &digest).is_none());
    assert!(entry(CertUsage::PkixEe, Selector::Full, Matching::Sha256, &digest).is_none());
    assert!(entry(CertUsage::DaneEe, Selector::Unassigned(7), Matching::Sha256, &digest).is_none());
    assert!(entry(CertUsage::DaneEe, Selector::Spki, Matching::Unassigned(9), &digest).is_none());
    assert!(entry(CertUsage::DaneEe, Selector::Spki, Matching::Sha512, &digest).is_none(), "wrong length");
    let usable = entry(CertUsage::DaneTa, Selector::Spki, Matching::Sha256, &digest).unwrap();
    assert!(!usable.end_entity && usable.spki && usable.matching == TlsaMatching::Sha256);
    // Records, none usable: TLS without a check of the certificate.
    assert_eq!(verify(&Tlsa::default(), &NAMES, &[]), Ok(()));
}

#[test]
fn only_the_strongest_digest_of_a_usage_and_selector_counts() {
    // RFC 7671, 9: a weaker digest that matches does not help when a stronger one of the same usage and selector does
    // not; records of matching type Full count always.
    let chain = standard(Kind::P256, Kind::P256, Kind::P256);
    let sent = [chain.leaf.clone(), chain.intermediate.clone()];
    let other = standard(Kind::P256, Kind::P256, Kind::P256);
    let weak = record(true, true, TlsaMatching::Sha256, &chain.leaf);
    let strong_other = record(true, true, TlsaMatching::Sha512, &other.leaf);
    assert!(verify(&Tlsa { entries: vec![weak.clone(), strong_other.clone()] }, &NAMES, &sent).is_err());
    // Of another selector, the weaker one counts.
    let weak_cert = record(true, false, TlsaMatching::Sha256, &chain.leaf);
    assert_eq!(verify(&Tlsa { entries: vec![weak_cert, strong_other.clone()] }, &NAMES, &sent), Ok(()));
    let full = record(true, true, TlsaMatching::Full, &chain.leaf);
    assert_eq!(verify(&Tlsa { entries: vec![full, strong_other.clone()] }, &NAMES, &sent), Ok(()));
    let strong = record(true, true, TlsaMatching::Sha512, &chain.leaf);
    assert_eq!(verify(&Tlsa { entries: vec![weak, strong_other, strong] }, &NAMES, &sent), Ok(()));
    // The same for DANE-TA.
    let ta_weak = record(false, false, TlsaMatching::Sha256, &chain.intermediate);
    let ta_other = record(false, false, TlsaMatching::Sha512, &other.intermediate);
    assert!(verify(&Tlsa { entries: vec![ta_weak, ta_other] }, &NAMES, &sent).is_err());
}

#[test]
fn a_full_key_vouches_for_what_it_signed() {
    // RFC 7671, 5.2.3: a "2 1 0" record whose certificate the server did not send – its key signed the topmost.
    let chain = standard(Kind::P384, Kind::P384, Kind::P256);
    let key = Tlsa { entries: vec![record(false, true, TlsaMatching::Full, &chain.root)] };
    assert_eq!(verify(&key, &NAMES, &[chain.leaf.clone(), chain.intermediate.clone()]), Ok(()));
    assert!(verify(&key, &["mx.example.net"], &[chain.leaf.clone(), chain.intermediate.clone()]).is_err(), "the name");
    // A digest of the key is not the key: without the certificate, nothing to check it against.
    let digest = Tlsa { entries: vec![record(false, true, TlsaMatching::Sha256, &chain.root)] };
    assert!(verify(&digest, &NAMES, &[chain.leaf.clone(), chain.intermediate.clone()]).is_err());
    // The key of another authority.
    let other = standard(Kind::P384, Kind::P384, Kind::P256);
    let key = Tlsa { entries: vec![record(false, true, TlsaMatching::Full, &other.root)] };
    assert!(verify(&key, &NAMES, &[chain.leaf, chain.intermediate]).is_err());
}

#[test]
fn the_time_is_the_callers() {
    let chain = standard(Kind::P256, Kind::P256, Kind::P256);
    let sent = [chain.leaf.clone(), chain.intermediate.clone()];
    let now = Time::now().unix();
    assert_eq!(verify_at(&ta(&chain.intermediate), &NAMES, &sent, Time::from_unix(now + 30 * DAY)), Ok(()));
    assert!(verify_at(&ta(&chain.intermediate), &NAMES, &sent, Time::from_unix(now + 120 * DAY)).is_err());
    assert!(verify_at(&ta(&chain.intermediate), &NAMES, &sent, Time::from_unix(now - 2 * DAY)).is_err());
}

/// A TLS handshake with the chain `sent` (the leaf's key `key`) through rustls, the client checking with
/// [`Verifier`].
async fn handshake(tlsa: Tlsa, names: &[&str], sent: Vec<CertificateDer<'static>>, key: &Key) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let private = rustls::pki_types::PrivateKeyDer::Pkcs8(key.pkcs8.clone().into());
    let server = rustls::ServerConfig::builder_with_provider(crate::client::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(sent, private)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let (client_io, server_io) = tokio::io::duplex(1 << 16);
    let serving = tokio::spawn(async move {
        if let Ok(mut stream) = acceptor.accept(server_io).await {
            let _ = stream.write_all(b"220").await;
            let _ = stream.shutdown().await;
        }
    });
    let config = Verifier::new(tlsa, names.iter().map(|name| (*name).to_owned()).collect()).config();
    let connector = tokio_rustls::TlsConnector::from(config);
    let outcome = match connector.connect(ServerName::try_from(names[0].to_owned()).unwrap(), client_io).await {
        Ok(mut stream) => {
            let mut greeting = Vec::new();
            stream.read_to_end(&mut greeting).await.map_err(|error| error.to_string())?;
            assert_eq!(greeting, b"220");
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    };
    let _ = serving.await;
    outcome
}

#[tokio::test]
async fn the_check_runs_in_the_handshake() {
    for kind in [Kind::P256, Kind::P384, Kind::P521, Kind::Ed25519, Kind::Rsa2048] {
        let (root_key, ca_key, leaf_key) = (Key::new(Kind::P384), Key::new(kind), Key::new(kind));
        let (root_spec, ca_spec, leaf_spec) = (authority("Root"), intermediate("CA"), server(&[HOST]));
        let ca = make(&ca_spec, &ca_key, Some((&root_spec, &root_key)));
        let leaf = make(&leaf_spec, &leaf_key, Some((&ca_spec, &ca_key)));
        let sent = vec![leaf.clone(), ca.clone()];
        assert_eq!(handshake(ta(&ca), &NAMES, sent.clone(), &leaf_key).await, Ok(()), "{kind:?}");
        let ee = Tlsa { entries: vec![record(true, true, TlsaMatching::Sha256, &leaf)] };
        assert_eq!(handshake(ee, &["elsewhere.example"], sent.clone(), &leaf_key).await, Ok(()), "{kind:?} EE");
        let refused = handshake(ta(&ca), &["mx.example.net"], sent.clone(), &leaf_key).await.unwrap_err();
        assert!(refused.contains("DANE"), "{kind:?}: {refused}");
        let other = standard(Kind::P256, Kind::P256, Kind::P256);
        assert!(handshake(ta(&other.intermediate), &NAMES, sent, &leaf_key).await.is_err(), "{kind:?} mismatch");
    }
}
