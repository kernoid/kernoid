// SPDX-License-Identifier: MIT
//! Content transfer encodings (RFC 2045, 6): base64 and quoted-printable both ways, read leniently – characters
//! outside the alphabet are skipped, padding may be missing, broken `=` sequences stay as written. Quoted-printable is
//! kernoid-codec's (`quoted_printable`).

/// A `Content-Transfer-Encoding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    SevenBit,
    EightBit,
    Binary,
    Base64,
    QuotedPrintable,
    /// One kernoid cannot undo (`x-uuencode`, a typo …): the content is kept as it is.
    Unknown,
}

impl Encoding {
    /// The encoding a header value names; `7bit` without one.
    pub fn parse(value: Option<&str>) -> Self {
        let Some(value) = value else { return Self::SevenBit };
        let value = value.trim().trim_matches('"').trim();
        let value = value.split([';', ' ', '\t', '(']).next().unwrap_or_default();
        match value.to_ascii_lowercase().as_str() {
            "" | "7bit" | "7-bit" => Self::SevenBit,
            "8bit" | "8-bit" => Self::EightBit,
            "binary" => Self::Binary,
            "base64" => Self::Base64,
            "quoted-printable" => Self::QuotedPrintable,
            _ => Self::Unknown,
        }
    }

    /// Whether the content is the data as it is.
    pub fn is_identity(self) -> bool {
        matches!(self, Self::SevenBit | Self::EightBit | Self::Binary)
    }

    /// `content` without this encoding.
    pub fn decode(self, content: &[u8]) -> std::borrow::Cow<'_, [u8]> {
        match self {
            Self::Base64 => std::borrow::Cow::Owned(base64_decode(content)),
            Self::QuotedPrintable => std::borrow::Cow::Owned(kernoid_codec::quoted_printable::decode(content)),
            _ => std::borrow::Cow::Borrowed(content),
        }
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn sextet(b: u8) -> Option<u8> {
    Some(match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

/// Base64 (RFC 2045, 6.8; the URL alphabet too): what is not in the alphabet is skipped, `=` ends the data.
pub fn base64_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let (mut bits, mut count) = (0u32, 0u32);
    for &b in input {
        if b == b'=' {
            // Padding; another quantum may follow in concatenated data.
            bits = 0;
            count = 0;
            continue;
        }
        let Some(value) = sextet(b) else { continue };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    out
}

/// Base64 in one line.
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Base64 in lines of 76 characters, each ending in CRLF.
pub fn base64_lines(input: &[u8]) -> String {
    let encoded = base64_encode(input);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 38 + 2);
    for line in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_both_ways() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base64_decode(base64_encode(data).as_bytes()), data);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_decode(b"Zm9v\r\nYmFy"), b"foobar");
        assert_eq!(base64_decode(b"Zm8"), b"fo", "without padding");
        assert_eq!(base64_decode(b"Zm8=\r\nYg=="), b"fob", "concatenated");
        assert_eq!(base64_decode(b"Z m 9 v !"), b"foo");
        let long = vec![7u8; 200];
        let lines = base64_lines(&long);
        assert!(lines.lines().all(|line| line.len() <= 76));
        assert_eq!(base64_decode(lines.as_bytes()), long);
    }

    #[test]
    fn encodings_by_name() {
        assert_eq!(Encoding::parse(Some(" Base64 ")), Encoding::Base64);
        assert_eq!(Encoding::parse(Some("QUOTED-PRINTABLE")), Encoding::QuotedPrintable);
        assert_eq!(Encoding::parse(Some("8bit")), Encoding::EightBit);
        assert_eq!(Encoding::parse(None), Encoding::SevenBit);
        assert_eq!(Encoding::parse(Some("x-uuencode")), Encoding::Unknown);
    }
}
