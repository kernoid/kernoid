// SPDX-License-Identifier: MIT
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

#[cfg(feature = "der")]
/// DER values in one another, each read as everything it may be.
pub fn der(data: &[u8]) {
    use crate::der::{Tlv, parse};
    fn read(value: &Tlv<'_>, depth: usize) {
        let _ = (value.integer_bytes(), value.u64(), value.boolean(), value.null(), value.octets(), value.bits());
        let _ = (value.oid().map(|oid| oid.to_string()), value.time(), value.text(), value.set_of());
        if depth < 64
            && let Ok(mut inner) = value.contents()
        {
            while let Ok(value) = inner.read() {
                read(&value, depth + 1);
                if inner.is_empty() {
                    break;
                }
            }
        }
    }
    if let Ok(value) = parse(data) {
        read(&value, 0);
    }
}

#[cfg(feature = "ber")]
/// BER elements in one another, of definite and indefinite length.
pub fn ber(data: &[u8]) {
    use crate::ber::{Reader, boolean, header, integer};
    fn read(mut reader: Reader<'_>, depth: usize) {
        while let Ok(element) = reader.read() {
            let _ = (integer(element.content), boolean(element.content));
            if depth < 64 && element.is_constructed() {
                read(reader.inner(&element), depth + 1);
            }
            if reader.is_empty() {
                break;
            }
        }
    }
    let _ = header(data);
    read(Reader::definite(data), 0);
    read(Reader::any(data), 0);
}

#[cfg(feature = "x509")]
/// Certificates, requests, CRLs and extensions; PEM.
pub fn x509(data: &[u8]) {
    use crate::x509::{Certificate, CertificationRequest, Crl, SubjectPublicKeyInfo, ext, pem};
    let _ = (Certificate::read(data), Certificate::read_pem_or_der(data));
    let _ = (CertificationRequest::read(data), Crl::read(data), SubjectPublicKeyInfo::from_der(data));
    let _ = (ext::BasicConstraints::read(data), ext::key_usage(data), ext::ext_key_usage(data));
    let _ = (ext::subject_alt_names(data), ext::subject_key_id(data), ext::access_uris(data, "1.3.6.1.5.5.7.48.1"));
    let _ = (pem::decode(data, "CERTIFICATE"), pem::decode_all(data, "CERTIFICATE"));
}

#[cfg(feature = "cbor")]
/// CBOR; what is read is written and read again.
pub fn cbor(data: &[u8]) {
    use crate::cbor::{Options, decode_prefix_with, decode_with, encode};
    for options in [Options::WEBAUTHN, Options::ALL, Options::DETERMINISTIC] {
        let _ = decode_prefix_with(data, &options);
    }
    if let Ok(value) = decode_with(data, &Options::DETERMINISTIC) {
        assert!(encode(&value).expect("a value that was read") == data, "one encoding only");
    }
}

#[cfg(feature = "deflate")]
/// Inflating, and deflating and back.
pub fn deflate(data: &[u8]) {
    use crate::deflate::{deflate, inflate_at_most};
    const LIMIT: usize = 1 << 20;
    if let Ok(out) = inflate_at_most(data, LIMIT) {
        assert!(out.len() <= LIMIT);
    }
    assert!(inflate_at_most(&deflate(data), data.len()).expect("its own stream") == data, "deflated and back");
}

#[cfg(feature = "zip")]
/// The entries of an archive.
pub fn zip(data: &[u8]) {
    let _ = crate::zip::read::entries(data);
}

#[cfg(feature = "protobuf")]
/// Fields of a message, and of the messages in it.
pub fn protobuf(data: &[u8]) {
    use crate::protobuf::{Field, fields, read_varint};
    fn read(data: &[u8], depth: usize) {
        for (_, field) in fields(data).into_iter().flatten() {
            if let Field::Len(inner) = field
                && depth < 16
            {
                read(inner, depth + 1);
            }
        }
    }
    let _ = read_varint(&mut &data[..]);
    read(data, 0);
}

#[cfg(feature = "qr")]
/// A QR code of any bytes.
pub fn qr(data: &[u8]) {
    if let Ok(code) = crate::qr::QrCode::encode(&data[..data.len().min(3000)]) {
        assert!(!code.svg(200).is_empty());
    }
}

#[cfg(feature = "base64")]
/// The textual encodings: base64, base32 and hex, percent-encoding, quoted-printable, times.
pub fn text(data: &[u8]) {
    use crate::{base64, hex};
    let _ = base64::STANDARD.decode(data);
    let _ = hex::decode(data);
    #[cfg(feature = "percent")]
    {
        use crate::percent;
        let _ = (percent::decode(data), percent::decode_strict(data));
        let _ = percent::form::parse(data).count();
    }
    #[cfg(feature = "quoted-printable")]
    {
        use crate::quoted_printable as qp;
        let _ = (qp::decode(data), qp::decode_strict(data), qp::decode_q(data));
        let back = qp::decode_strict(qp::encode(data).as_bytes()).expect("its own");
        // Line breaks come back as CRLF.
        let lines = |bytes: &[u8]| bytes.iter().filter(|&&b| b != b'\r').copied().collect::<Vec<_>>();
        assert!(lines(&back) == lines(data), "quoted-printable and back");
    }
}

#[cfg(feature = "idna")]
/// Domain names of any text.
pub fn idna(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = crate::idna::domain_to_ascii(&text);
    let _ = crate::idna::to_unicode(&text, &Default::default());
}

#[allow(dead_code, reason = "without the features there is nothing to run")]
#[cfg(test)]
#[path = "../../smoke.rs"]
mod smoke;

#[allow(unused_imports, reason = "without the features there is nothing to run")]
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "der", feature = "ber", feature = "x509"))]
    const ASN1: &[&[u8]] = &[
        b"\x30\x80",
        b"\x30\x00",
        b"\x30\x82\xff\xff",
        b"\x30\x84\xff\xff\xff\xff",
        b"\x30\x03\x02\x01\x01",
        b"\x31\x00",
        b"\x02\x01\x00",
        b"\x06\x03\x55\x1d\x1e",
        b"\x06\x01\x80",
        b"\xa0\x80",
        b"\xa0\x02\x05\x00",
        b"\x00\x00",
        b"\x04\x00",
        b"\x03\x02\x07\x80",
        b"\x0c\x01a",
        b"\x17\x0d991231235959Z",
        b"\x18\x0f99991231235959Z",
        b"\x1f\x81",
        b"\x88\x01",
        b"\x00",
    ];
    #[cfg(any(feature = "der", feature = "ber", feature = "x509"))]
    const CERTIFICATES: &[&[u8]] = &[
        include_bytes!("../tests/data/x509/leaf.der"),
        include_bytes!("../tests/data/x509/ca.der"),
        include_bytes!("../tests/data/x509/p256-csr.der"),
        include_bytes!("../tests/data/x509/ed25519-self.der"),
    ];

    #[cfg(feature = "der")]
    #[test]
    fn der_smoke() {
        smoke::run(CERTIFICATES, ASN1, der);
    }

    #[cfg(feature = "ber")]
    #[test]
    fn ber_smoke() {
        smoke::run(CERTIFICATES, ASN1, ber);
    }

    #[cfg(feature = "x509")]
    #[test]
    fn x509_smoke() {
        let pem = crate::x509::pem::encode("CERTIFICATE", CERTIFICATES[3]);
        let corpus = [CERTIFICATES, &[pem.as_bytes()]].concat();
        let tokens = [ASN1, &[b"-----BEGIN CERTIFICATE-----\n", b"-----END CERTIFICATE-----\n", b"-----"]].concat();
        smoke::run(&corpus, &tokens, x509);
    }

    #[cfg(feature = "cbor")]
    #[test]
    fn cbor_smoke() {
        smoke::run(
            &[
                b"\xa3\x01\x02\x03\x26\x20\x82\x41\x00\x63abc",
                b"\x82\xc1\x1a\x6b\x49\xd2\x00\xf9\x3c\x00",
                b"\xa2\x61a\x01\x61b\xfb\x3f\xf1\x99\x99\x99\x99\x99\x9a",
            ],
            &[
                b"\x81",
                b"\xa1\x00",
                b"\xc0",
                b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
                b"\x5b\x7f\xff\xff\xff\xff\xff\xff\xff",
                b"\xbb\x00\x00\x00\x00\xff\xff\xff\xff",
                b"\x9a\x00\x10\x00\x00",
                b"\xba\x00\x10\x00\x00",
                b"\xba\x00\x02\x00\x00",
                b"\x9f",
                b"\xff",
                b"\x00",
                b"\x7a",
                b"\xf4",
                b"\x40",
                b"\xf9\x7e\x00",
            ],
            cbor,
        );
    }

    #[cfg(feature = "deflate")]
    #[test]
    fn deflate_smoke() {
        let long = crate::deflate::deflate(&b"The quick brown fox jumps over the lazy dog. ".repeat(20));
        let bomb = crate::deflate::deflate(&vec![0; 4 << 20]);
        smoke::run(
            &[&long, &bomb, b"\x01\x03\x00\xfc\xffabc", b"\x4b\x4c\x4a\x06\x00"],
            &[b"\x00\x00\x00\xff\xff", b"\x02\x00", b"\xff", b"\x00", b"\x04\xc1", b"a", b"abc"],
            deflate,
        );
    }

    #[cfg(feature = "zip")]
    #[test]
    fn zip_smoke() {
        // An archive of one stored entry, by hand.
        let mut archive = b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0".to_vec();
        archive.extend(crate::zip::crc32::crc32(b"abc").to_le_bytes());
        archive.extend(b"\x03\0\0\0\x03\0\0\0\x01\0\0\0aabc");
        let directory = u32::try_from(archive.len()).unwrap();
        archive.extend(b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\0\0");
        archive.extend(crate::zip::crc32::crc32(b"abc").to_le_bytes());
        archive.extend(b"\x03\0\0\0\x03\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0a");
        let size = u32::try_from(archive.len()).unwrap() - directory;
        archive.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        archive.extend(size.to_le_bytes());
        archive.extend(directory.to_le_bytes());
        archive.extend(b"\0\0");
        assert_eq!(crate::zip::read::entries(&archive).unwrap().len(), 1);
        smoke::run(
            &[&archive],
            &[
                b"PK\x05\x06",
                b"PK\x06\x06",
                b"PK\x06\x07",
                b"PK\x01\x02",
                b"PK\x03\x04",
                b"\xff\xff\xff\xff",
                b"\x01\0",
                b"\0",
                b"\x08\0",
            ],
            zip,
        );
    }

    #[cfg(feature = "protobuf")]
    #[test]
    fn protobuf_smoke() {
        smoke::run(
            &[b"\x08\x96\x01\x12\x07testing\x1a\x03\x08\x96\x01\x25\0\0\0\0\x29\0\0\0\0\0\0\0\0"],
            &[
                b"\x0a\x02",
                b"\x0a",
                b"\xff",
                b"\x80",
                b"\x0a\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
                b"\x0b",
                b"\x0c",
                b"\0",
                b"\x08\x01",
            ],
            protobuf,
        );
    }

    #[cfg(feature = "qr")]
    #[test]
    fn qr_smoke() {
        smoke::run(
            &[b"otpauth://totp/kernoid:alice?secret=JBSWY3DPEHPK3PXP&issuer=kernoid"],
            &[b"\0", b"\xff", b"a"],
            qr,
        );
    }

    #[cfg(feature = "base64")]
    #[test]
    fn text_smoke() {
        smoke::run(
            &[b"SMOkbGxv", b"a%20b+c=d&e=%C3%A4&&f", b"H=C3=A4llo=\r\n you =20\r\n", b"00ffAB"],
            &[
                b"%", b"%2", b"%ff", b"&", b"=", b"+", b"=\r\n", b" ", b"\t", b"\r\n", b"\n", b"_", b"=C3", b"A",
                b"\xff",
            ],
            text,
        );
    }

    #[cfg(feature = "idna")]
    #[test]
    fn idna_smoke() {
        smoke::run(
            &[
                "bücher.example".as_bytes(),
                b"xn--bcher-kva.example",
                "ＡＢＣ。例え.テスト".as_bytes(),
                "עברית.example".as_bytes(),
            ],
            &[
                b".",
                b"xn--",
                b"-",
                b"a",
                b"\xc3\xbc",
                b"\xcc\x88",
                b"a\xcc\x88\xcc\xa3",
                b"\xe2\x80\x8d",
                b"\xe2\x80\x8c",
                b"\xd7\x90",
                b"\xd9\xa1",
                b"\xf0\x9f\x98\x80",
                b"xn--a",
                b"9",
                b"xn--99999999",
                b"\xef\xb7\xba",
                b"\xe1\x84\x80\xe1\x85\xa1",
            ],
            idna,
        );
    }
}
