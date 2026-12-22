// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

#[cfg(feature = "ldap")]
/// An LDAP message, framed as a session reads it; what is read is written again. Names of entries.
pub fn ldap(data: &[u8]) {
    use bytes::BytesMut;
    use tokio_util::codec::Decoder;

    use crate::ldap::{proto, tree};
    let mut buffer = BytesMut::from(data);
    while let Ok(Some(message)) = proto::Codec.decode(&mut buffer) {
        proto::encode_message(&message, &mut Vec::new());
    }
    if let Ok(message) = proto::decode_message(data) {
        proto::encode_message(&message, &mut Vec::new());
    }
    let text = String::from_utf8_lossy(data);
    let _ = (tree::normalize(&text), tree::bind_login(&text), tree::escape(&text));
}

#[allow(dead_code, reason = "without the features there is nothing to run")]
#[cfg(test)]
#[path = "../../../kit/smoke.rs"]
mod smoke;

#[cfg(all(test, feature = "ldap"))]
mod tests {
    use super::*;

    #[test]
    fn ldap_smoke() {
        smoke::run(
            &[
                // A bind, and a search with a filter.
                b"\x30\x1a\x02\x01\x01\x60\x15\x02\x01\x03\x04\x09cn=alice,\x80\x05secre",
                b"\x30\x36\x02\x01\x02\x63\x31\x04\x03o=x\x0a\x01\x02\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\x00\
                  \xa0\x15\xa3\x07\x04\x02cn\x04\x01a\xa2\x0a\x87\x08mail1234\x30\x04\x04\x02cn",
                b"uid=alice\\2c x,ou=People , o=0191",
            ],
            &[
                b"\x30\x80",
                b"\x30\x84\xff\xff\xff\xff",
                b"\x30\x84\x7f\xff\xff\xff",
                b"\xa2\x80",
                b"\xa0\x00",
                b"\xa2\x02",
                b"\xa1\x04",
                b"\x04\x00",
                b"\x02\x01\x00",
                b"\x87\x01a",
                b"\x00",
                b",",
                b"\\",
                b"\\2c",
                b"=",
                b"+",
                b" ",
                b"\xc3\xa4",
            ],
            ldap,
        );
    }
}
