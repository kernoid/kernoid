// SPDX-License-Identifier: MIT
//! PEM, the textual encoding of DER (RFC 7468): `-----BEGIN <label>-----`, base64 in lines of 64 characters,
//! `-----END <label>-----`.
//!
//! Written in RFC 7468's strict form (section 3, `stricttextualmsg`), with a line feed after every line. Read as its
//! lax form allows: text before and after the block and white space inside the base64 are ignored; the base64 itself
//! must be canonical, and the block must end with the label it began with.

use crate::base64::STANDARD;

/// `der` as a PEM block with `label` (`CERTIFICATE`, `PRIVATE KEY`, `CERTIFICATE REQUEST` …).
///
/// No copy of `der` in base64 is left behind but the result – a private key's caller keeps only that to wipe.
pub fn encode(label: &str, der: &[u8]) -> String {
    let mut out = String::with_capacity(der.len().div_ceil(3) * 4 * 65 / 64 + 2 * label.len() + 34);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    // 48 bytes are 64 characters of base64: one line each.
    for line in der.chunks(48) {
        STANDARD.encode_into(line, &mut out);
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// The DER of the first PEM block with `label` in `text`, if there is one whose base64 is valid.
pub fn decode(text: &[u8], label: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(text).ok()?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = start + text[start..].find(&end)?;
    let body: Vec<u8> = text[start..stop].bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    STANDARD.decode(body).ok()
}

/// The DER of every PEM block with `label` in `text`, in order – a chain of certificates.
pub fn decode_all(text: &[u8], label: &str) -> Option<Vec<Vec<u8>>> {
    let end = format!("-----END {label}-----");
    let mut rest = text;
    let mut blocks = Vec::new();
    while let Some(der) = decode(rest, label) {
        blocks.push(der);
        let text = std::str::from_utf8(rest).ok()?;
        rest = &rest[text.find(&end)? + end.len()..];
    }
    Some(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_are_written_in_lines_of_64_characters() {
        let der: Vec<u8> = (0..100).collect();
        let pem = encode("CERTIFICATE", &der);
        let lines: Vec<&str> = pem.lines().collect();
        assert_eq!(lines[0], "-----BEGIN CERTIFICATE-----");
        assert_eq!(lines[1].len(), 64);
        assert_eq!(lines[2].len(), 64);
        assert_eq!(lines[3], "YGFiYw==");
        assert_eq!(lines[4], "-----END CERTIFICATE-----");
        assert!(pem.ends_with("-----\n"));
        assert_eq!(decode(pem.as_bytes(), "CERTIFICATE").unwrap(), der);
        assert_eq!(encode("X", &[]), "-----BEGIN X-----\n-----END X-----\n");
        assert_eq!(encode("X", &[0; 48]).lines().nth(1).unwrap().len(), 64);
    }

    #[test]
    fn text_around_and_white_space_inside_are_read() {
        let pem =
            "Subject: x\r\n-----BEGIN CERTIFICATE-----\r\n  AAEC\r\n\tAw==\r\n-----END CERTIFICATE-----\r\ntrailer";
        assert_eq!(decode(pem.as_bytes(), "CERTIFICATE").unwrap(), [0, 1, 2, 3]);
        let chain = format!("{}{}", encode("CERTIFICATE", &[1]), encode("CERTIFICATE", &[2, 3]));
        assert_eq!(decode_all(chain.as_bytes(), "CERTIFICATE").unwrap(), [vec![1], vec![2, 3]]);
        assert_eq!(decode_all(b"", "CERTIFICATE").unwrap(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn other_labels_and_bad_base64_are_refused() {
        let pem = encode("PRIVATE KEY", &[1, 2, 3]);
        assert_eq!(decode(pem.as_bytes(), "CERTIFICATE"), None);
        assert_eq!(decode(b"-----BEGIN CERTIFICATE-----\nAAE\n-----END CERTIFICATE-----\n", "CERTIFICATE"), None);
        assert_eq!(decode(b"-----BEGIN CERTIFICATE-----\nAAF=\n-----END CERTIFICATE-----\n", "CERTIFICATE"), None);
        assert_eq!(decode(b"-----BEGIN CERTIFICATE-----\nAAE=\n", "CERTIFICATE"), None);
        assert_eq!(decode(b"-----BEGIN CERTIFICATE-----\nAAE=\n-----END X-----\n", "CERTIFICATE"), None);
        assert_eq!(decode(&[0xff, 0xfe], "CERTIFICATE"), None);
    }
}
