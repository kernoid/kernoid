// SPDX-License-Identifier: MIT
//! X.509 against what x509-cert 0.2.5 wrote and read (the certificates and requests in `data/x509`, made by kernoid
//! before 2026-12-20, and what x509-cert read from them in `x509-cert.txt`), and what the reader refuses.

use kernoid_base::{
    der::{self, DerError, Oid, tag, write},
    time::Time,
    x509::{
        self, AlgorithmIdentifier, Certificate, CertificationRequest, Crl, Extension, Name, SubjectPublicKeyInfo,
        TbsCertificate, ext,
    },
};

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/x509/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const CERTIFICATES: [&str; 6] = ["ed25519-self", "rsa-self", "p256-self", "p384-self", "ca", "leaf"];

#[test]
fn certificates_are_read_as_x509_cert_read_them() {
    let facts = String::from_utf8(data("x509-cert.txt")).unwrap();
    for line in facts.lines() {
        let (file, rest) = line.split_once(' ').unwrap();
        let (subject, rest) = rest.strip_prefix("subject=").unwrap().split_once(" issuer=").unwrap();
        let (issuer, rest) = rest.split_once(" not_after=").unwrap();
        let (not_after, spki) = rest.split_once(" spki=").unwrap();
        let field = |name: &str| match name {
            "subject" => subject.to_owned(),
            "issuer" => issuer.to_owned(),
            "not_after" => not_after.to_owned(),
            _ => spki.to_owned(),
        };
        let certificate = Certificate::read(&data(&format!("{file}.der"))).unwrap();
        assert_eq!(certificate.version(), 3);
        assert_eq!(certificate.subject().to_string(), field("subject"), "{file}");
        assert_eq!(certificate.issuer().to_string(), field("issuer"), "{file}");
        assert_eq!(certificate.not_after().unix().to_string(), field("not_after"), "{file}");
        assert_eq!(hex(certificate.public_key().as_der()), field("spki"), "{file}");
        assert_eq!(certificate.tbs_algorithm(), certificate.signature_algorithm());
        assert_eq!(x509::signed(certificate.tbs(), certificate.signature_algorithm(), certificate.signature()), {
            data(&format!("{file}.der"))
        });
    }
}

#[test]
fn extensions_and_names() {
    let ca = Certificate::read(&data("ca.der")).unwrap();
    assert_eq!(ca.subject().common_name().as_deref(), Some("kernoid test CA"));
    let constraints = x509::find(ca.extensions(), x509::oid::BASIC_CONSTRAINTS).unwrap();
    assert!(constraints.is_critical());
    assert!(ext::BasicConstraints::read(&constraints.value).unwrap().is_ca());
    assert_eq!(ca.not_before().to_string(), "2049-12-31T23:59:59Z");

    let leaf = Certificate::read(&data("leaf.der")).unwrap();
    assert_eq!(leaf.serial(), [0x00, 0xff, 0x00, 0x80]);
    assert_eq!(leaf.issuer(), ca.subject());
    let alt = x509::find(leaf.extensions(), x509::oid::SUBJECT_ALT_NAME).unwrap();
    assert!(!alt.is_critical() && alt.critical.is_none());
    assert_eq!(
        ext::subject_alt_names(&alt.value).unwrap(),
        [ext::GeneralName::Dns("mail.firma.example".into()), ext::GeneralName::Dns("smtp.firma.example".into())]
    );
    assert_eq!(leaf.public_key().algorithm().oid(), &Oid::new(x509::oid::RSA));
    assert_eq!(leaf.public_key().algorithm().parameters().map(|p| p.raw.to_vec()), Some(write::null()));

    let name = Name::with_common_name("https://login.firma.de/saml");
    assert_eq!(&name, Certificate::read(&data("rsa-self.der")).unwrap().subject());
}

/// The encoding of `value` with every GeneralizedTime before 2050 written as UTCTime – as RFC 5280, 4.1.2.5 wants
/// and kernoid writes now; x509-cert wrote GeneralizedTime always.
fn with_utc_times(value: &[u8]) -> Vec<u8> {
    let tlv = der::parse(value).unwrap();
    if tlv.tag == tag::GENERALIZED_TIME {
        let time = tlv.time().unwrap();
        return write::certificate_time(time);
    }
    if tlv.is_constructed() && matches!(tlv.tag, tag::SEQUENCE | 0xa0..=0xa3) {
        let inner: Vec<Vec<u8>> =
            tlv.contents().unwrap().all().unwrap().iter().map(|t| with_utc_times(t.raw)).collect();
        return write::tlv(tlv.tag, &inner.concat());
    }
    tlv.raw.to_vec()
}

#[test]
fn certificates_are_written_as_x509_cert_wrote_them() {
    for file in CERTIFICATES {
        let old = Certificate::read(&data(&format!("{file}.der"))).unwrap();
        let tbs = TbsCertificate {
            serial: old.serial().to_vec(),
            signature: old.tbs_algorithm().clone(),
            issuer: old.issuer().clone(),
            not_before: old.not_before(),
            not_after: old.not_after(),
            subject: old.subject().clone(),
            public_key: old.public_key().clone(),
            extensions: old.extensions().to_vec(),
        };
        assert_eq!(hex(&tbs.to_der()), hex(&with_utc_times(old.tbs())), "{file}");
    }
    // The extensions as kernoid makes them.
    let ca = Certificate::read(&data("ca.der")).unwrap();
    let made = Extension::new(x509::oid::BASIC_CONSTRAINTS, true, ext::BasicConstraints::write(true, None));
    assert_eq!(ca.extensions(), [made]);
    let leaf = Certificate::read(&data("leaf.der")).unwrap();
    let made = Extension::new(
        x509::oid::SUBJECT_ALT_NAME,
        false,
        ext::write_dns_names(&["mail.firma.example", "smtp.firma.example"]).unwrap(),
    );
    assert_eq!(leaf.extensions(), [made]);
}

#[test]
fn requests_are_read_and_written_as_x509_cert_did() {
    for algorithm in ["ed25519", "rsa", "p256"] {
        let bytes = data(&format!("{algorithm}-csr.der"));
        let request = CertificationRequest::read(&bytes).unwrap();
        assert_eq!(request.subject().to_string(), "CN=login.firma.de");
        let certificate = Certificate::read(&data(&format!("{algorithm}-self.der"))).unwrap();
        assert_eq!(request.public_key(), certificate.public_key());
        let names = ext::subject_alt_names(&request.extensions()[0].value).unwrap();
        assert_eq!(
            names,
            [ext::GeneralName::Dns("login.firma.de".into()), ext::GeneralName::Dns("www.firma.de".into())]
        );
        let info = CertificationRequest::info(request.subject(), request.public_key(), request.extensions());
        assert_eq!(hex(&info), hex(request.info_der()), "{algorithm}");
        assert_eq!(x509::signed(&info, request.signature_algorithm(), request.signature()), bytes);
    }
}

#[test]
fn algorithm_identifiers_and_keys() {
    let rsa = AlgorithmIdentifier::new(&Oid::new(x509::oid::RSA_SHA256), Some(&write::null()));
    assert_eq!(rsa.as_der(), hex_bytes("300d06092a864886f70d01010b0500"));
    assert_eq!(rsa.parameters().unwrap().raw, write::null());
    assert_eq!(AlgorithmIdentifier::read(&rsa.tlv()).unwrap(), rsa);
    let ed25519 = AlgorithmIdentifier::new(&Oid::new(x509::oid::ED25519), None);
    assert_eq!(ed25519.as_der(), hex_bytes("300506032b6570"));
    assert!(ed25519.parameters().is_none());
    let spki = Certificate::read(&data("ed25519-self.der")).unwrap().public_key().clone();
    assert_eq!(spki.algorithm(), &ed25519);
    assert_eq!(spki.key().len(), 32);
    assert_eq!(SubjectPublicKeyInfo::from_der(spki.as_der()).unwrap(), spki);
    let with_trailing = [spki.as_der(), &[0]].concat();
    assert_eq!(SubjectPublicKeyInfo::from_der(&with_trailing), Err(DerError::Trailing));
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// The parts of a certificate's tbsCertificate, to break one at a time.
struct Parts {
    version: Vec<u8>,
    serial: Vec<u8>,
    algorithm: Vec<u8>,
    issuer: Vec<u8>,
    validity: Vec<u8>,
    subject: Vec<u8>,
    key: Vec<u8>,
    extensions: Vec<u8>,
}

impl Parts {
    fn new() -> Self {
        let time = write::utc_time(Time::from_unix(1_800_000_000));
        Parts {
            version: write::explicit(0, &write::integer(2)),
            serial: write::integer(7),
            algorithm: AlgorithmIdentifier::new(&Oid::new(x509::oid::ED25519), None).as_der().to_vec(),
            issuer: Name::with_common_name("issuer").as_der().to_vec(),
            validity: write::sequence(&[&time, &time]),
            subject: Name::with_common_name("subject").as_der().to_vec(),
            key: write::sequence(&[
                &write::sequence(&[&write::oid(&Oid::new(x509::oid::ED25519))]),
                &write::bits(&[7; 32]),
            ]),
            extensions: write::explicit(
                3,
                &Extension::list_to_der(&[Extension::new(
                    x509::oid::SUBJECT_ALT_NAME,
                    false,
                    ext::write_dns_names(&["a.example"]).unwrap(),
                )]),
            ),
        }
    }

    fn tbs(&self) -> Vec<u8> {
        write::sequence(&[
            &self.version,
            &self.serial,
            &self.algorithm,
            &self.issuer,
            &self.validity,
            &self.subject,
            &self.key,
            &self.extensions,
        ])
    }

    fn certificate(&self) -> Vec<u8> {
        x509::signed(&self.tbs(), &AlgorithmIdentifier::new(&Oid::new(x509::oid::ED25519), None), &[1; 64])
    }

    fn read(&self) -> Result<Certificate, DerError> {
        Certificate::read(&self.certificate())
    }
}

#[test]
fn what_is_not_der_is_refused() {
    let good = Parts::new().certificate();
    assert!(Certificate::read(&good).is_ok());
    // Bytes after the certificate, and a certificate cut short.
    assert_eq!(Certificate::read(&[&good[..], &[0]].concat()).unwrap_err(), DerError::Trailing);
    assert_eq!(Certificate::read(&good[..good.len() - 1]).unwrap_err(), DerError::Truncated);
    // The outer length in a longer form than needed, and indefinite.
    assert!(good.len() > 0x80 && good[1] == 0x81);
    let long = [&[0x30, 0x82, 0x00][..], &good[2..]].concat();
    assert_eq!(Certificate::read(&long).unwrap_err(), DerError::Length);
    let indefinite = [&[0x30, 0x80][..], &good[3..], &[0, 0]].concat();
    assert_eq!(Certificate::read(&indefinite).unwrap_err(), DerError::Indefinite);
    // A serial number with a needless leading zero.
    let mut parts = Parts::new();
    parts.serial = write::tlv(tag::INTEGER, &[0x00, 0x07]);
    assert_eq!(parts.read().unwrap_err(), DerError::Invalid("INTEGER"));
    // A time that is not DER's: UTCTime without seconds.
    let mut parts = Parts::new();
    let short = write::tlv(tag::UTC_TIME, b"2701150800Z");
    parts.validity = write::sequence(&[&short, &short]);
    assert_eq!(parts.read().unwrap_err(), DerError::Invalid("UTCTime"));
    // A key and a signature that are not whole octets.
    let mut parts = Parts::new();
    parts.key = write::sequence(&[
        &write::sequence(&[&write::oid(&Oid::new(x509::oid::ED25519))]),
        &write::tlv(tag::BIT_STRING, &[1, 0xfe]),
    ]);
    assert_eq!(parts.read().unwrap_err(), DerError::Invalid("BIT STRING of whole octets"));
    let tbs = Parts::new().tbs();
    let algorithm = AlgorithmIdentifier::new(&Oid::new(x509::oid::ED25519), None);
    let odd = write::sequence(&[&tbs, algorithm.as_der(), &write::tlv(tag::BIT_STRING, &[4, 0xf0])]);
    assert_eq!(Certificate::read(&odd).unwrap_err(), DerError::Invalid("BIT STRING of whole octets"));
    // A field more at the end of tbsCertificate, and one less.
    let mut parts = Parts::new();
    parts.extensions = [parts.extensions.clone(), write::null()].concat();
    assert_eq!(parts.read().unwrap_err(), DerError::Trailing);
    let mut parts = Parts::new();
    parts.key = Vec::new();
    parts.extensions = Vec::new();
    assert!(parts.read().is_err());
}

#[test]
fn versions_names_and_extensions_are_checked() {
    // Version 1 written out is a DEFAULT written; extensions belong to version 3.
    let mut parts = Parts::new();
    parts.version = write::explicit(0, &write::integer(0));
    assert_eq!(parts.read().unwrap_err(), DerError::Invalid("version v1 written out"));
    parts.version = write::explicit(0, &write::integer(3));
    assert_eq!(parts.read().unwrap_err(), DerError::Invalid("certificate version"));
    parts.version = Vec::new();
    assert_eq!(parts.read().unwrap_err(), DerError::Invalid("extensions before version 3"));
    parts.extensions = Vec::new();
    assert_eq!(parts.read().unwrap().version(), 1);
    // An empty list of extensions, and an extension whose value has bytes after it.
    let mut parts = Parts::new();
    parts.extensions = write::explicit(3, &write::sequence(&[]));
    assert_eq!(parts.read().unwrap_err(), DerError::Invalid("Extensions without one"));
    let value = [ext::write_dns_names(&["a.example"]).unwrap(), vec![0]].concat();
    let extension = write::sequence(&[&write::oid(&Oid::new(x509::oid::SUBJECT_ALT_NAME)), &write::octets(&value)]);
    parts.extensions = write::explicit(3, &write::sequence(&[&extension]));
    assert_eq!(parts.read().unwrap_err(), DerError::Trailing);
    // critical FALSE written out is read as written, for a strict caller to refuse.
    let extension = write::sequence(&[
        &write::oid(&Oid::new(x509::oid::SUBJECT_ALT_NAME)),
        &write::boolean(false),
        &write::octets(&ext::write_dns_names(&["a.example"]).unwrap()),
    ]);
    parts.extensions = write::explicit(3, &write::sequence(&[&extension]));
    assert_eq!(parts.read().unwrap().extensions()[0].critical, Some(false));
    // A relative distinguished name not in DER's order, and an empty one.
    let mut parts = Parts::new();
    let a = write::sequence(&[&write::oid(&Oid::new("2.5.4.3")), &write::utf8("a")]);
    let b = write::sequence(&[&write::oid(&Oid::new("2.5.4.3")), &write::utf8("b")]);
    parts.issuer = write::sequence(&[&write::tlv(tag::SET, &[b.clone(), a.clone()].concat())]);
    assert_eq!(parts.read().unwrap_err(), DerError::Order);
    parts.issuer = write::sequence(&[&write::tlv(tag::SET, &[])]);
    assert!(parts.read().is_err());
    parts.issuer = write::sequence(&[&write::set_of(&[&b, &a])]);
    assert_eq!(parts.read().unwrap().issuer().to_string(), "CN=a, CN=b");
}

#[test]
fn extension_values_are_checked() {
    assert_eq!(ext::BasicConstraints::read(&ext::BasicConstraints::write(false, None)).unwrap().ca, None);
    let written = write::sequence(&[&write::boolean(false)]);
    assert_eq!(ext::BasicConstraints::read(&written).unwrap().ca, Some(false));
    assert_eq!(
        ext::BasicConstraints::read(&ext::BasicConstraints::write(true, Some(2))).unwrap(),
        ext::BasicConstraints { ca: Some(true), path_length: Some(2) }
    );
    assert!(ext::write_dns_names(&["bücher.example"]).is_err(), "IA5String is ASCII");
    assert!(ext::write_dns_names(&[] as &[&str]).is_err());
    assert!(ext::subject_alt_names(&write::sequence(&[])).is_err());
    let ip = write::sequence(&[&write::tlv(tag::context(7), &[127, 0, 0])]);
    assert_eq!(ext::subject_alt_names(&ip).unwrap_err(), DerError::Invalid("iPAddress"));
    // digitalSignature and keyCertSign; more than nine bits are refused.
    assert_eq!(ext::key_usage(&write::tlv(tag::BIT_STRING, &[2, 0x84])).unwrap(), 1 | 1 << 5);
    assert!(ext::key_usage(&write::tlv(tag::BIT_STRING, &[0, 0x80, 0, 1])).is_err());
    assert!(ext::ext_key_usage(&write::sequence(&[])).is_err());
}

#[test]
fn deep_nesting_is_held_by_its_encoding_not_followed() {
    // Parameters nested far deeper than DER's bound are kept as their bytes; following them stops at the bound.
    let mut nested = write::null();
    for _ in 0..200 {
        nested = write::sequence(&[&nested]);
    }
    let algorithm = AlgorithmIdentifier::new(&Oid::new("1.2.3.4"), Some(&nested));
    let mut parts = Parts::new();
    parts.algorithm = algorithm.as_der().to_vec();
    let certificate = parts.read().unwrap();
    let mut value = certificate.tbs_algorithm().parameters().unwrap();
    let mut depth = 0;
    let stopped = loop {
        match value.contents() {
            Ok(mut inner) => value = inner.read().unwrap(),
            Err(error) => break error,
        }
        depth += 1;
    };
    assert_eq!((stopped, depth), (DerError::Depth, der::MAX_DEPTH));
}

#[test]
fn requests_and_crls_are_checked() {
    let bytes = data("p256-csr.der");
    let request = CertificationRequest::read(&bytes).unwrap();
    // Version 2 is no PKCS #10 request.
    let info = der::parse(request.info_der()).unwrap();
    let mut fields = info.sequence().unwrap().all().unwrap();
    let version = write::integer(1);
    fields[0] = der::parse(&version).unwrap();
    let raw: Vec<&[u8]> = fields.iter().map(|t| t.raw).collect();
    let changed = x509::signed(&write::sequence(&raw), request.signature_algorithm(), request.signature());
    assert_eq!(CertificationRequest::read(&changed).unwrap_err(), DerError::Invalid("certification request version"));
    assert_eq!(CertificationRequest::read(&[&bytes[..], &[0]].concat()).unwrap_err(), DerError::Trailing);

    // A CRL of version 2 with one entry and its reason.
    let algorithm = AlgorithmIdentifier::new(&Oid::new(x509::oid::ED25519), None);
    let time = write::utc_time(Time::from_unix(1_800_000_000));
    let reason = Extension::new(x509::oid::CRL_REASON, false, write::tlv(tag::ENUMERATED, &[1]));
    let entry = write::sequence(&[&write::integer(5), &time, &Extension::list_to_der(&[reason])]);
    let crl_number = Extension::new(x509::oid::CRL_NUMBER, false, write::integer(1));
    let tbs = write::sequence(&[
        &write::integer(1),
        algorithm.as_der(),
        Name::with_common_name("CA").as_der(),
        &time,
        &time,
        &write::sequence(&[&entry]),
        &write::explicit(0, &Extension::list_to_der(&[crl_number])),
    ]);
    let crl = Crl::read(&x509::signed(&tbs, &algorithm, &[1; 64])).unwrap();
    assert_eq!((crl.version(), crl.revoked().len()), (2, 1));
    assert_eq!(crl.revoked()[0].serial, [5]);
    assert_eq!(ext::crl_reason(&crl.revoked()[0].extensions[0].value), Ok(1));
    assert_eq!(crl.next_update(), Some(Time::from_unix(1_800_000_000)));
    // Version 1 has no extensions.
    let v1 = write::sequence(&[
        algorithm.as_der(),
        Name::with_common_name("CA").as_der(),
        &time,
        &write::explicit(
            0,
            &Extension::list_to_der(&[Extension::new(x509::oid::CRL_NUMBER, false, write::integer(1))]),
        ),
    ]);
    assert_eq!(
        Crl::read(&x509::signed(&v1, &algorithm, &[1; 64])).unwrap_err(),
        DerError::Invalid("extensions before version 2")
    );
}

#[test]
fn pem_is_read() {
    let der = data("ca.der");
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(&der);
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|line| std::str::from_utf8(line).unwrap()).collect();
    let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"));
    assert_eq!(Certificate::read_pem_or_der(pem.as_bytes()).unwrap().as_der(), der);
    assert_eq!(Certificate::read_pem_or_der(&der).unwrap().as_der(), der);
}
