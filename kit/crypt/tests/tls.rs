// SPDX-License-Identifier: MIT
//! The profile of TLS servers' certificates (`pki::tls`): what it takes beside the strict profile, and what it
//! refuses. Chains as DANE checks them are tested with it in `kernoid-smtp` (`src/dane/tests.rs`).
#![cfg(feature = "pki")]

use aws_lc_rs::{
    encoding::AsDer,
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, KeyPair as _},
};
use kernoid_codec::{
    der::{Oid, write},
    time::Time,
    x509::{AlgorithmIdentifier, Extension, Name, SubjectPublicKeyInfo, TbsCertificate, ext, oid, signed},
};
use kernoid_crypt::pki::{
    issue::{Algorithm, KeyPair, Params},
    tls::{self, Anchor, TlsError},
    x509,
};

const HOST: &str = "mx.example.org";

/// A P-521 key: (PKCS #8, SubjectPublicKeyInfo).
fn p521() -> (Vec<u8>, Vec<u8>) {
    let alg = &signature::ECDSA_P521_SHA512_ASN1_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &SystemRandom::new()).unwrap().as_ref().to_vec();
    let spki = EcdsaKeyPair::from_pkcs8(alg, &pkcs8).unwrap().public_key().as_der().unwrap().as_ref().to_vec();
    (pkcs8, spki)
}

/// A certificate signed by `signer` (`kernoid`'s issuing key) for the key `spki`, with `extensions` and an algorithm
/// written as `algorithm`.
fn certificate(
    subject: &str,
    issuer: &str,
    spki: &[u8],
    extensions: Vec<Extension>,
    algorithm: AlgorithmIdentifier,
    sign: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let now = Time::now().unix();
    let tbs = TbsCertificate {
        serial: vec![1],
        signature: algorithm.clone(),
        issuer: Name::with_common_name(issuer),
        not_before: Time::from_unix(now - 3600),
        not_after: Time::from_unix(now + 86_400),
        subject: Name::with_common_name(subject),
        public_key: SubjectPublicKeyInfo::from_der(spki).unwrap(),
        extensions,
    }
    .to_der();
    signed(&tbs, &algorithm, &sign(&tbs))
}

fn names(hosts: &[&str]) -> Extension {
    Extension::new(oid::SUBJECT_ALT_NAME, false, ext::write_dns_names(hosts).unwrap())
}

fn ca_extensions() -> Vec<Extension> {
    vec![
        Extension::new(oid::BASIC_CONSTRAINTS, true, ext::BasicConstraints::write(true, None)),
        Extension::new(oid::KEY_USAGE, true, vec![0x03, 0x02, 0x01, 0x06]),
    ]
}

#[test]
fn keys_tls_takes_and_the_strict_profile_does_not() {
    // P-521 signing P-521, and Ed25519.
    let (pkcs8, spki) = p521();
    let key = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P521_SHA512_ASN1_SIGNING, &pkcs8).unwrap();
    let sign = |tbs: &[u8]| key.sign(&SystemRandom::new(), tbs).unwrap().as_ref().to_vec();
    let algorithm = AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA512), None);
    let ca = certificate("CA", "CA", &spki, ca_extensions(), algorithm.clone(), sign);
    let (_, leaf_spki) = p521();
    let leaf = certificate("leaf", "CA", &leaf_spki, vec![names(&[HOST])], algorithm, sign);
    assert!(x509::Certificate::read(&ca).is_err(), "the strict profile stays without P-521");
    let parsed = tls::Certificate::read(&leaf).unwrap();
    assert!(matches!(parsed.key(), tls::PublicKey::Ec { curve: tls::Curve::P521, .. }));
    let anchor = Anchor::certificate(&ca, true).unwrap();
    assert_eq!(tls::verify_server(&parsed, &[], &anchor, &[HOST], Time::now()).unwrap().len(), 1);

    let ed = KeyPair::generate(Algorithm::Ed25519).unwrap();
    let ed_ca = Params::authority("Ed CA").self_signed(&ed).unwrap();
    let ed_leaf = Params::new([HOST]).signed_by(&KeyPair::generate(Algorithm::Ed25519).unwrap(), &ed_ca, &ed).unwrap();
    assert!(x509::Certificate::read(ed_leaf.der()).is_err(), "the strict profile stays without Ed25519");
    let parsed = tls::Certificate::read(ed_leaf.der()).unwrap();
    let anchor = Anchor::certificate(ed_ca.der(), true).unwrap();
    assert!(tls::verify_server(&parsed, &[], &anchor, &[HOST], Time::now()).is_ok());
}

#[test]
fn defaults_written_out_are_taken_and_the_strict_profile_refuses_them() {
    let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let sign = |tbs: &[u8]| key.sign(tbs).unwrap();
    // critical FALSE written out, and cA FALSE.
    let extensions = vec![
        Extension {
            oid: Oid::new(oid::SUBJECT_ALT_NAME),
            critical: Some(false),
            value: ext::write_dns_names(&[HOST]).unwrap(),
        },
        Extension::new(oid::BASIC_CONSTRAINTS, false, write::sequence(&[&write::boolean(false)])),
    ];
    let leaf = certificate(HOST, HOST, key.public_key_der(), extensions, key.signature_algorithm(), sign);
    assert!(x509::Certificate::read(&leaf).is_err());
    let parsed = tls::Certificate::read(&leaf).unwrap();
    assert!(!parsed.is_ca() && parsed.names_host(HOST));
}

#[test]
fn what_the_profile_refuses() {
    let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let sign = |tbs: &[u8]| key.sign(tbs).unwrap();
    let spki = key.public_key_der().to_vec();
    let read = |extensions: Vec<Extension>| {
        tls::Certificate::read(&certificate(HOST, HOST, &spki, extensions, key.signature_algorithm(), sign))
    };
    assert!(read(vec![names(&[HOST])]).is_ok());
    let unknown = Extension::new("1.3.6.1.4.1.99999.1", true, write::null());
    assert!(matches!(read(vec![names(&[HOST]), unknown]), Err(x509::CertError::Critical(_))), "unknown, critical");
    // Certificate policies are not checked: critical, they are refused (as rustls-webpki did).
    let policies = Extension::new(
        oid::CERTIFICATE_POLICIES,
        true,
        write::sequence(&[&write::sequence(&[&write::oid(&Oid::new("2.23.140.1.2.1"))])]),
    );
    assert!(read(vec![names(&[HOST]), policies]).is_err(), "critical policies");
    assert!(matches!(read(vec![names(&[HOST]), names(&[HOST])]), Err(x509::CertError::Duplicate(_))), "twice");
    // A name constraint with a maximum.
    let maximum = vec![0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x82, 0x01, b'a', 0x81, 0x01, 0x03];
    assert!(read(vec![Extension::new(tls::NAME_CONSTRAINTS, true, maximum)]).is_err(), "a maximum");
    // SHA-1 with RSA: not an algorithm of the profile.
    let sha1 = AlgorithmIdentifier::new(&Oid::new("1.2.840.113549.1.1.5"), Some(&write::null()));
    let rsa = KeyPair::generate(Algorithm::Rsa2048).unwrap();
    let with_sha1 =
        certificate(HOST, HOST, rsa.public_key_der(), vec![names(&[HOST])], sha1, |tbs| rsa.sign(tbs).unwrap());
    assert!(matches!(tls::Certificate::read(&with_sha1), Err(x509::CertError::Algorithm(_))), "SHA-1");
    // The algorithm inside not the one outside.
    let inside = AlgorithmIdentifier::new(&Oid::new(oid::ECDSA_SHA384), None);
    let mut tbs_algorithm_differs = certificate(HOST, HOST, &spki, vec![], inside, sign);
    let outside = key.signature_algorithm();
    let parsed = kernoid_codec::x509::Certificate::read(&tbs_algorithm_differs).unwrap();
    tbs_algorithm_differs = signed(parsed.tbs(), &outside, parsed.signature());
    assert_eq!(tls::Certificate::read(&tbs_algorithm_differs).unwrap_err(), x509::CertError::AlgorithmMismatch);
}

#[test]
fn chains_refused() {
    let ca_key = KeyPair::generate(Algorithm::EcdsaP384).unwrap();
    let ca = Params::authority("CA").self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let leaf = tls::Certificate::read(Params::new([HOST]).signed_by(&leaf_key, &ca, &ca_key).unwrap().der()).unwrap();
    let anchor = Anchor::certificate(ca.der(), true).unwrap();
    assert!(tls::verify_server(&leaf, &[], &anchor, &[HOST], Time::now()).is_ok());
    assert!(matches!(
        tls::verify_server(&leaf, &[], &anchor, &["mx.example.net"], Time::now()),
        Err(TlsError::Name(_))
    ));
    let later = Time::from_unix(Time::now().unix() + 400 * 86_400);
    assert!(matches!(tls::verify_server(&leaf, &[], &anchor, &[HOST], later), Err(TlsError::NotValid(..))));
    // Another anchor's key.
    let other = Params::authority("CA").self_signed(&KeyPair::generate(Algorithm::EcdsaP384).unwrap()).unwrap();
    let wrong = Anchor::certificate(other.der(), true).unwrap();
    assert_eq!(tls::verify_server(&leaf, &[], &wrong, &[HOST], Time::now()), Err(TlsError::NoPath));
    // The anchor as a key alone: its name does not matter, its signature does.
    let by_key = Anchor::key(ca_key.public_key_der()).unwrap();
    assert!(tls::verify_server(&leaf, &[], &by_key, &[HOST], Time::now()).is_ok());
    // A CA as the server.
    let as_server = tls::Certificate::read(ca.der()).unwrap();
    assert_eq!(tls::verify_server(&as_server, &[], &anchor, &[HOST], Time::now()), Err(TlsError::CaAsServer));
}

/// Real DANE-TA chains of mail servers, as they sent them on 2026-12-20 (`openssl s_client -starttls smtp
/// -showcerts`) with their TLSA records of that day (`tests/data/dane/<host>/`): Exchange Online's (`2 0 1` – the
/// whole certificate of Microsoft's RSA intermediate), the Dutch government's (`2 1 1`, DigiCert's G5 EU RSA CA),
/// systemli.org's (`2 1 1` – ISRG Root X2 as sent, cross-signed, three CAs up, ECDSA throughout) and runbox.com's (`2 1
/// 1`, Let's Encrypt's RSA intermediate). Each is read by kernoid-codec's strict DER and passes `verify_server` at the
/// moment it was fetched; every certificate they hold reads as a certificate of the profile and as an anchor. (A
/// survey of 75 certificates of 25 mail servers and the 148 roots of macOS found nothing refused for its encoding –
/// only 22 roots signed with SHA-1, which an anchor's own signature never needs.)
#[test]
fn real_dane_ta_chains_pass() {
    let fetched = Time::from_unix(1_797_794_655);
    let sha256 = |bytes: &[u8]| aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref().to_vec();
    let hex = |text: &str| {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect::<Vec<u8>>()
    };
    let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/dane");
    let mut checked = 0;
    for host in ["kpn-com.i-v1.mx.microsoft", "mail.ssonet.nl", "mail.systemli.org", "mx.runbox.com"] {
        let dir = data.join(host);
        let chain: Vec<Vec<u8>> = (0..).map_while(|i| std::fs::read(dir.join(format!("{i}.der"))).ok()).collect();
        for (i, der) in chain.iter().enumerate() {
            tls::Certificate::read(der).unwrap_or_else(|e| panic!("{host}: certificate {i}: {e}"));
            for whole in [true, false] {
                Anchor::certificate(der, whole).unwrap_or_else(|e| panic!("{host}: anchor {i}: {e}"));
            }
        }
        let leaf = tls::Certificate::read(&chain[0]).unwrap();
        let pool: Vec<tls::Certificate> = chain[1..].iter().map(|der| tls::Certificate::read(der).unwrap()).collect();
        let mut passed = 0;
        for line in std::fs::read_to_string(dir.join("tlsa.txt")).unwrap().lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            if fields[..3] != ["2", "0", "1"] && fields[..3] != ["2", "1", "1"] {
                continue;
            }
            let whole = fields[1] == "0";
            let wanted = hex(fields[3]);
            let Some(anchor) = chain.iter().find(|der| {
                let selected = if whole {
                    der.to_vec()
                } else {
                    kernoid_codec::x509::Certificate::read(der).unwrap().public_key().as_der().to_vec()
                };
                sha256(&selected) == wanted
            }) else {
                // A record of a CA this chain does not lead through (another issuer, the next key).
                continue;
            };
            let anchor = Anchor::certificate(anchor, whole).unwrap();
            tls::verify_server(&leaf, &pool, &anchor, &[host], fetched)
                .unwrap_or_else(|e| panic!("{host}: {line}: {e}"));
            passed += 1;
        }
        assert!(passed > 0, "{host}: no DANE-TA record leads through its chain");
        checked += passed;
        // Under another name, or ten years later, it does not pass.
        let top = kernoid_codec::x509::Certificate::read(chain.last().unwrap()).unwrap();
        let anchor = Anchor::key(top.public_key().as_der()).unwrap();
        assert!(matches!(
            tls::verify_server(&leaf, &pool, &anchor, &["mx.example.org"], fetched),
            Err(TlsError::Name(_))
        ));
        let later = Time::from_unix(1_797_794_655 + 10 * 365 * 86_400);
        assert!(matches!(tls::verify_server(&leaf, &pool, &anchor, &[host], later), Err(TlsError::NotValid(..))));
    }
    assert_eq!(checked, 4);
}

/// A search for a chain among certificates that all issued each other ends after a bounded number of checks, in both
/// profiles, and still finds the way where there is one.
#[test]
fn a_search_for_a_chain_is_bounded() {
    let new_key = || KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let elsewhere = Params::authority("elsewhere").self_signed(&new_key()).unwrap();
    let search = |leaf: &[u8], pool: &[Vec<u8>], anchor: &[u8]| {
        let began = std::time::Instant::now();
        let read = |der: &Vec<u8>| tls::Certificate::read(der).unwrap();
        let tls = tls::verify_server(
            &tls::Certificate::read(leaf).unwrap(),
            &pool.iter().map(read).collect::<Vec<_>>(),
            &Anchor::certificate(anchor, true).unwrap(),
            &[HOST],
            Time::now(),
        );
        let read = |der: &Vec<u8>| x509::Certificate::read(der).unwrap();
        let strict = x509::chain(
            &x509::Certificate::read(leaf).unwrap(),
            &pool.iter().map(read).collect::<Vec<_>>(),
            &[x509::Certificate::read(anchor).unwrap()],
            Time::now(),
        );
        assert!(began.elapsed() < std::time::Duration::from_secs(20), "{:?}", began.elapsed());
        (tls.map(|chain| chain.len()), strict.map(|chain| chain.len()))
    };

    // Many certificates of one CA, which differ in their serial numbers alone.
    let key = new_key();
    let ca = Params::authority("one").self_signed(&key).unwrap();
    let leaf = Params::new([HOST]).signed_by(&new_key(), &ca, &key).unwrap();
    let one: Vec<Vec<u8>> =
        (0..12).map(|_| Params::authority("one").self_signed(&key).unwrap().der().to_vec()).collect();
    assert_eq!(search(leaf.der(), &one, elsewhere.der()), (Err(TlsError::NoPath), Err(x509::ChainError::NoPath)));
    assert_eq!(search(leaf.der(), &one, ca.der()), (Ok(1), Ok(2)));

    // Nine CAs, each with a certificate of every other one.
    let keys: Vec<KeyPair> = (0..9).map(|_| new_key()).collect();
    let name = |n: usize| format!("CA {n}");
    let roots: Vec<_> = (0..9).map(|n| Params::authority(&name(n)).self_signed(&keys[n]).unwrap()).collect();
    let mut all = Vec::new();
    for subject in 0..9 {
        for issuer in (0..9).filter(|issuer| *issuer != subject) {
            let crossed = Params::authority(&name(subject)).signed_by(&keys[subject], &roots[issuer], &keys[issuer]);
            all.push(crossed.unwrap().der().to_vec());
        }
    }
    let leaf = Params::new([HOST]).signed_by(&new_key(), &roots[0], &keys[0]).unwrap();
    assert_eq!(search(leaf.der(), &all, elsewhere.der()), (Err(TlsError::NoPath), Err(x509::ChainError::NoPath)));
    assert_eq!(search(leaf.der(), &all, roots[0].der()), (Ok(1), Ok(2)));
}

/// The longest chain, its certificates in the wrong order and others among them; and a CA that changed its key, whose
/// new key's certificate its old key signed.
#[test]
fn long_chains_and_changed_keys_pass() {
    let new_key = || KeyPair::generate(Algorithm::EcdsaP256).unwrap();
    let mut key = new_key();
    let root = Params::authority("root").self_signed(&key).unwrap();
    let mut above = Params::authority("root").self_signed(&key).unwrap();
    let mut pool = Vec::new();
    for n in 0..tls::MAX_CHAIN {
        // Every second one keeps the name and changes the key.
        let next = new_key();
        let ca = Params::authority(&format!("CA {}", n / 2)).signed_by(&next, &above, &key).unwrap();
        pool.push(ca.der().to_vec());
        pool.insert(0, Params::authority(&format!("other {n}")).self_signed(&new_key()).unwrap().der().to_vec());
        (above, key) = (ca, next);
    }
    let leaf = Params::new([HOST]).signed_by(&new_key(), &above, &key).unwrap();
    let certificates: Vec<_> = pool.iter().map(|der| tls::Certificate::read(der).unwrap()).collect();
    let anchor = Anchor::certificate(root.der(), true).unwrap();
    let leaf_read = tls::Certificate::read(leaf.der()).unwrap();
    let chain = tls::verify_server(&leaf_read, &certificates, &anchor, &[HOST], Time::now()).unwrap();
    assert_eq!(chain.len(), tls::MAX_CHAIN + 1);
    let certificates: Vec<_> = pool.iter().map(|der| x509::Certificate::read(der).unwrap()).collect();
    let anchor = x509::Certificate::read(root.der()).unwrap();
    let leaf = x509::Certificate::read(leaf.der()).unwrap();
    assert_eq!(x509::chain(&leaf, &certificates, &[anchor], Time::now()).unwrap().len(), x509::MAX_CHAIN + 2);
}
