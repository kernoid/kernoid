// SPDX-License-Identifier: MIT
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

#[cfg(feature = "pki")]
/// Certificates, CRLs, OCSP responses and CMS as the checks read them.
pub fn pki(data: &[u8]) {
    use crate::pki::{cms, ocsp, tls, x509};
    let _ = (x509::Certificate::read(data), x509::Certificate::read_pem_or_der(data), x509::Crl::read(data));
    let _ = (cms::SignedData::read(data), ocsp::Response::read(data), ocsp::is_response(data));
    let _ = (tls::NameConstraints::read(data), tls::PublicKey::from_der(data));
    if let Ok(certificate) = tls::Certificate::read(data) {
        let _ = (certificate.names_host("mail.example.org"), certificate.serves_tls(), certificate.is_ca());
    }
}

#[cfg(feature = "spaces")]
/// Records of a roster and of a stream, links, and the header of a request to a relay, as a relay or a member sends
/// them. Records are applied without their signatures being right – so what comes before the signature is what is run.
pub fn stream(data: &[u8]) {
    use kernoid_base::from_root;

    use crate::{
        Domain,
        stream::{Joining, LinkBody, Request, Roster, RosterRecord, StreamRecord, verify_request},
    };
    if let Ok(record) = from_root::<RosterRecord>(data) {
        let space = record.space.clone();
        let _ = Roster::from_records(Domain::KERNOID, space, &[record]);
    }
    if let Ok(record) = from_root::<StreamRecord>(data) {
        let _ = kernoid_base::to_root(&record);
    }
    let _ = (from_root::<LinkBody>(data), from_root::<Joining>(data));
    let space = "0191f3a0-0000-7000-8000-000000000000".parse();
    if let (Ok(header), Ok(space)) = (std::str::from_utf8(data), space) {
        let request = Request { method: "GET", path: "/", body: &[], read: None, write: None };
        let _ = verify_request(&Roster::new(Domain::KERNOID, space), header, &request, 0);
    }
}

#[allow(dead_code, reason = "without the features there is nothing to run")]
#[cfg(test)]
#[path = "../../smoke.rs"]
mod smoke;

#[allow(unused_imports, reason = "without the features there is nothing to run")]
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "pki")]
    #[test]
    fn pki_smoke() {
        smoke::run(
            &[
                include_bytes!("../tests/data/certificate/leaf.der"),
                include_bytes!("../tests/data/certificate/ca.der"),
                include_bytes!("../tests/data/certificate/p256-self.der"),
            ],
            &[
                b"\x30\x80",
                b"\x30\x00",
                b"\x30\x03\x02\x01\x01",
                b"\x31\x00",
                b"\xa0\x02\x05\x00",
                b"\x30\x82\xff\xff",
                b"\x30\x84\xff\xff\xff\xff",
                b"\x06\x03\x55\x1d\x1e",
                b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02",
                b"\x04\x00",
                b"\x03\x01\x00",
                b"\x0c\x01a",
                b"\x00",
            ],
            pki,
        );
    }

    #[cfg(feature = "spaces")]
    #[test]
    fn stream_smoke() {
        use kernoid_base::{SpaceId, log::DeviceId, to_root};

        use crate::{Domain, pq::HybridKeys, stream::found};
        let space = SpaceId::generate(1_800_000_000_000);
        let device: DeviceId = "phone".parse().unwrap();
        let keys = HybridKeys::generate(Domain::KERNOID);
        let founding = found(Domain::KERNOID, &space, &keys, device, None, Some("Alice".into())).unwrap();
        let roster = to_root(&founding.record).unwrap();
        smoke::run(
            &[
                &roster,
                br#"{"type":"stream_record","space":"0191f3a0-0000-7000-8000-000000000000","stream":"s-0","generation":0,"at":0}"#,
                b"kernoid-pq2 00000000000000000000000000000000000000000000000000000000000000ff 1800000000 AAAA",
            ],
            &[b"{", b"}", b"[", b"]", b"\"", b",", b":", b"-1", b"4294967296", b"1.5", b"null", b"\"a\":", b"\\ud800", b"[]", b"A", b" "],
            stream,
        );
    }
}
