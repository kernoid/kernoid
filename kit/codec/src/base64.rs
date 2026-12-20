// SPDX-License-Identifier: MIT
//! Bytes as text (RFC 4648): base16 ([`hex`]), base32 ([`base32`]), base64 and base64url ([`STANDARD`],
//! [`URL_SAFE_NO_PAD`] and the others here), kernoid's own.
//!
//! Decoding is strict: a character outside the alphabet, a length no encoding gives, padding where the encoding has
//! none – or missing where it needs it, or of the wrong length, or followed by data – and non-zero bits after the last
//! byte (RFC 4648, 3.5: non-canonical) are refused. Line breaks and white space are characters outside the alphabet.
//! Encoding writes the canonical form: base16 in lower case, base32 and base64 with padding where the encoding has it.

use std::fmt;

/// Why text is not what an [`Encoding`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// A byte outside the alphabet, at this index.
    InvalidByte {
        /// Its index in the text.
        index: usize,
        /// The byte.
        byte: u8,
    },
    /// A length that no input gives.
    InvalidLength,
    /// Padding where none may be, missing where it must be, or of the wrong length.
    InvalidPadding,
    /// Bits after the last byte that are not zero: not the canonical encoding.
    TrailingBits,
    /// Bytes of another length than the destination's ([`hex::decode_to_slice`]).
    WrongSize,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::InvalidByte { index, byte } => write!(f, "invalid byte {byte:#04x} at {index}"),
            DecodeError::InvalidLength => f.write_str("invalid length"),
            DecodeError::InvalidPadding => f.write_str("invalid padding"),
            DecodeError::TrailingBits => f.write_str("non-zero bits after the last byte"),
            DecodeError::WrongSize => f.write_str("not the size expected"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// What an encoding does with padding (`=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Padding {
    /// Written, and required when reading.
    Required,
    /// Neither written nor accepted.
    None,
    /// Not written; read with or without, or with part of it – never more than the canonical padding.
    Optional,
}

/// One of RFC 4648's encodings, with what it does with padding.
#[derive(Debug, Clone, Copy)]
pub struct Encoding {
    alphabet: &'static [u8],
    bits: u32,
    padding: Padding,
    /// Whether lower and upper case are the same when reading (base16).
    any_case: bool,
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE16: &[u8; 16] = b"0123456789abcdef";
const ZBASE32: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// base64 (RFC 4648, 4), with padding.
pub const STANDARD: Encoding = Encoding { alphabet: BASE64, bits: 6, padding: Padding::Required, any_case: false };
/// base64 (RFC 4648, 4), without padding.
pub const STANDARD_NO_PAD: Encoding = Encoding { padding: Padding::None, ..STANDARD };
/// base64url (RFC 4648, 5), with padding.
pub const URL_SAFE: Encoding = Encoding { alphabet: BASE64URL, ..STANDARD };
/// base64url (RFC 4648, 5), without padding.
pub const URL_SAFE_NO_PAD: Encoding = Encoding { padding: Padding::None, ..URL_SAFE };
/// base64url written without padding, read with or without (WebAuthn's clients differ).
pub const URL_SAFE_ANY_PAD: Encoding = Encoding { padding: Padding::Optional, ..URL_SAFE };

impl Encoding {
    /// Characters in a group that padding completes: 4 for base64, 8 for base32, 2 for base16.
    const fn group(&self) -> usize {
        match self.bits {
            6 => 4,
            5 => 8,
            _ => 2,
        }
    }

    /// `bytes` as text.
    pub fn encode(&self, bytes: impl AsRef<[u8]>) -> String {
        let bytes = bytes.as_ref();
        let mut out = String::with_capacity((bytes.len() * 8).div_ceil(self.bits as usize) + self.group());
        self.encode_into(bytes, &mut out);
        out
    }

    /// `bytes` as text, appended to `out`.
    pub fn encode_into(&self, bytes: &[u8], out: &mut String) {
        let start = out.len();
        let mask = (1u32 << self.bits) - 1;
        let (mut acc, mut have) = (0u32, 0u32);
        for &byte in bytes {
            acc = (acc << 8) | u32::from(byte);
            have += 8;
            while have >= self.bits {
                have -= self.bits;
                out.push(self.alphabet[((acc >> have) & mask) as usize] as char);
            }
            acc &= (1 << have) - 1;
        }
        if have > 0 {
            out.push(self.alphabet[((acc << (self.bits - have)) & mask) as usize] as char);
        }
        if self.padding == Padding::Required {
            while !(out.len() - start).is_multiple_of(self.group()) {
                out.push('=');
            }
        }
    }

    /// The bytes of `text`, or why it is not what this encoding writes.
    pub fn decode(&self, text: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
        let text = text.as_ref();
        let data = text.len() - text.iter().rev().take_while(|&&b| b == b'=').count();
        let padding = text.len() - data;
        let remainder = data % self.group();
        // The characters of a group's remainder carry whole bytes and fewer spare bits than one character.
        if (remainder * self.bits as usize) % 8 >= self.bits as usize {
            return Err(DecodeError::InvalidLength);
        }
        let expected = if remainder == 0 { 0 } else { self.group() - remainder };
        match (self.padding, padding) {
            (_, 0) if self.padding != Padding::Required || expected == 0 => {}
            (Padding::Required, n) if n == expected => {}
            (Padding::Optional, n) if n <= expected => {}
            _ => return Err(DecodeError::InvalidPadding),
        }
        let mut out = Vec::with_capacity(data * self.bits as usize / 8);
        let (mut acc, mut have) = (0u32, 0u32);
        for (index, &byte) in text[..data].iter().enumerate() {
            let value = self.value(byte).ok_or(if byte == b'=' {
                DecodeError::InvalidPadding
            } else {
                DecodeError::InvalidByte { index, byte }
            })?;
            acc = (acc << self.bits) | value;
            have += self.bits;
            if have >= 8 {
                have -= 8;
                out.push((acc >> have) as u8);
                acc &= (1 << have) - 1;
            }
        }
        if acc != 0 {
            return Err(DecodeError::TrailingBits);
        }
        Ok(out)
    }

    fn value(&self, byte: u8) -> Option<u32> {
        let byte = if self.any_case { byte.to_ascii_lowercase() } else { byte };
        self.alphabet.iter().position(|&c| c == byte).map(|i| i as u32)
    }
}

/// base16 (RFC 4648, 8): written in lower case, read in either case.
pub mod hex {
    use super::{BASE16, DecodeError, Encoding, Padding};

    /// base16.
    pub const HEX: Encoding = Encoding { alphabet: BASE16, bits: 4, padding: Padding::None, any_case: true };

    /// `bytes` in lower-case hexadecimal digits.
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        HEX.encode(bytes)
    }

    /// The bytes of hexadecimal digits in either case.
    pub fn decode(text: impl AsRef<[u8]>) -> Result<Vec<u8>, DecodeError> {
        HEX.decode(text)
    }

    /// The bytes of hexadecimal digits, exactly as many as `out` holds.
    pub fn decode_to_slice(text: impl AsRef<[u8]>, out: &mut [u8]) -> Result<(), DecodeError> {
        let text = text.as_ref();
        if text.len() != out.len() * 2 {
            return Err(DecodeError::WrongSize);
        }
        out.copy_from_slice(&HEX.decode(text)?);
        Ok(())
    }
}

/// base32 (RFC 4648, 6), its alphabet in upper case – and z-base-32.
pub mod base32 {
    use super::{BASE32, Encoding, Padding, ZBASE32};

    /// base32, with padding.
    pub const STANDARD: Encoding = Encoding { alphabet: BASE32, bits: 5, padding: Padding::Required, any_case: false };
    /// base32, without padding (as `otpauth:` secrets).
    pub const STANDARD_NO_PAD: Encoding = Encoding { padding: Padding::None, ..STANDARD };
    /// z-base-32 (Zooko O'Whielacronx, "human-oriented base-32 encoding", 2002): base32's bits in the same order, with
    /// its own lower-case alphabet and without padding – what the Web Key Directory names local parts with.
    pub const Z_BASE_32: Encoding = Encoding { alphabet: ZBASE32, padding: Padding::None, ..STANDARD };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648, 10.
    const VECTORS: [(&str, &str, &str, &str); 7] = [
        ("", "", "", ""),
        ("f", "Zg==", "MY======", "66"),
        ("fo", "Zm8=", "MZXQ====", "666f"),
        ("foo", "Zm9v", "MZXW6===", "666f6f"),
        ("foob", "Zm9vYg==", "MZXW6YQ=", "666f6f62"),
        ("fooba", "Zm9vYmE=", "MZXW6YTB", "666f6f6261"),
        ("foobar", "Zm9vYmFy", "MZXW6YTBOI======", "666f6f626172"),
    ];

    #[test]
    fn z_base_32_is_base32_in_another_alphabet() {
        let translate = |text: &str| -> String {
            text.bytes()
                .filter(|b| *b != b'=')
                .map(|b| char::from(ZBASE32[BASE32.iter().position(|c| *c == b).unwrap()]))
                .collect()
        };
        for (plain, _, b32, _) in VECTORS {
            let z = base32::Z_BASE_32.encode(plain);
            assert_eq!(z, translate(b32));
            assert_eq!(base32::Z_BASE_32.decode(&z).unwrap(), plain.as_bytes());
        }
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(base32::Z_BASE_32.encode(&bytes), translate(&base32::STANDARD.encode(&bytes)));
        // No padding, no upper case, nothing outside its alphabet.
        assert!(base32::Z_BASE_32.decode("ca======").is_err());
        assert!(base32::Z_BASE_32.decode("CA").is_err());
        assert!(base32::Z_BASE_32.decode("c0").is_err());
    }

    #[test]
    fn the_test_vectors_of_rfc_4648() {
        for (plain, b64, b32, b16) in VECTORS {
            assert_eq!(STANDARD.encode(plain), b64);
            assert_eq!(STANDARD.decode(b64).unwrap(), plain.as_bytes());
            assert_eq!(base32::STANDARD.encode(plain), b32);
            assert_eq!(base32::STANDARD.decode(b32).unwrap(), plain.as_bytes());
            assert_eq!(hex::encode(plain), b16);
            assert_eq!(hex::decode(b16).unwrap(), plain.as_bytes());
            assert_eq!(hex::decode(b16.to_uppercase()).unwrap(), plain.as_bytes());
            let b64 = b64.trim_end_matches('=');
            assert_eq!(STANDARD_NO_PAD.encode(plain), b64);
            assert_eq!(STANDARD_NO_PAD.decode(b64).unwrap(), plain.as_bytes());
            assert_eq!(URL_SAFE_ANY_PAD.decode(b64).unwrap(), plain.as_bytes());
            let b32 = b32.trim_end_matches('=');
            assert_eq!(base32::STANDARD_NO_PAD.encode(plain), b32);
            assert_eq!(base32::STANDARD_NO_PAD.decode(b32).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn the_alphabets_differ_only_in_two_characters() {
        let bytes = [0xfb, 0xff, 0xbf];
        assert_eq!(STANDARD.encode(bytes), "+/+/");
        assert_eq!(URL_SAFE.encode(bytes), "-_-_");
        assert_eq!(URL_SAFE_NO_PAD.encode([0xfb, 0xff]), "-_8");
        assert_eq!(URL_SAFE.encode([0xfb, 0xff]), "-_8=");
        assert!(STANDARD.decode("-_-_").is_err());
        assert!(URL_SAFE.decode("+/+/").is_err());
        let all: Vec<u8> = (0..=255).collect();
        for encoding in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD, URL_SAFE_ANY_PAD, hex::HEX] {
            assert_eq!(encoding.decode(encoding.encode(&all)).unwrap(), all);
        }
        for encoding in [base32::STANDARD, base32::STANDARD_NO_PAD] {
            for n in 0..20 {
                assert_eq!(encoding.decode(encoding.encode(&all[..n])).unwrap(), &all[..n]);
            }
        }
    }

    #[test]
    fn what_is_not_canonical_is_refused() {
        use DecodeError::*;
        // Padding: missing, of the wrong length, where there is none, in the middle.
        assert_eq!(STANDARD.decode("Zg"), Err(InvalidPadding));
        assert_eq!(STANDARD.decode("Zg="), Err(InvalidPadding));
        assert_eq!(STANDARD.decode("Zg==="), Err(InvalidPadding));
        assert_eq!(STANDARD.decode("Zm9v="), Err(InvalidPadding));
        assert_eq!(STANDARD.decode("Zg==Zg=="), Err(InvalidPadding));
        assert_eq!(URL_SAFE_NO_PAD.decode("Zg=="), Err(InvalidPadding));
        assert_eq!(URL_SAFE_ANY_PAD.decode("Zg==="), Err(InvalidPadding));
        assert_eq!(URL_SAFE_ANY_PAD.decode("Zm9v="), Err(InvalidPadding));
        assert_eq!(URL_SAFE_ANY_PAD.decode("Zg="), Ok(b"f".to_vec()));
        assert_eq!(URL_SAFE_ANY_PAD.decode("Zg=="), Ok(b"f".to_vec()));
        assert_eq!(base32::STANDARD.decode("MY"), Err(InvalidPadding));
        assert_eq!(base32::STANDARD.decode("MY====="), Err(InvalidPadding));
        assert_eq!(base32::STANDARD_NO_PAD.decode("MY======"), Err(InvalidPadding));
        // Lengths no input gives.
        assert_eq!(STANDARD.decode("Z==="), Err(InvalidLength));
        assert_eq!(STANDARD_NO_PAD.decode("Zm9vY"), Err(InvalidLength));
        assert_eq!(base32::STANDARD_NO_PAD.decode("MZX"), Err(InvalidLength));
        assert_eq!(base32::STANDARD_NO_PAD.decode("MZXW6Y"), Err(InvalidLength));
        assert_eq!(hex::decode("666"), Err(InvalidLength));
        // Bits after the last byte.
        assert_eq!(STANDARD.decode("Zh=="), Err(TrailingBits));
        assert_eq!(STANDARD.decode("Zm9="), Err(TrailingBits));
        assert_eq!(URL_SAFE_NO_PAD.decode("-_9"), Err(TrailingBits));
        assert_eq!(base32::STANDARD.decode("MZ======"), Err(TrailingBits));
        // Characters outside the alphabet: white space, line breaks, the other case of base32.
        assert_eq!(STANDARD.decode("Zm9v\nYmF"), Err(InvalidByte { index: 4, byte: b'\n' }));
        assert_eq!(STANDARD.decode(" Zm9vYmF"), Err(InvalidByte { index: 0, byte: b' ' }));
        assert_eq!(base32::STANDARD.decode("mzxw6==="), Err(InvalidByte { index: 0, byte: b'm' }));
        assert_eq!(hex::decode("0g"), Err(InvalidByte { index: 1, byte: b'g' }));
        assert_eq!(hex::decode("0x00"), Err(InvalidByte { index: 1, byte: b'x' }));
        // A destination of another size.
        let mut out = [0u8; 2];
        assert_eq!(hex::decode_to_slice("666f6f", &mut out), Err(WrongSize));
        assert_eq!(hex::decode_to_slice("666F", &mut out), Ok(()));
        assert_eq!(out, *b"fo");
    }
}
