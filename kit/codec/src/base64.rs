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
    /// What each byte stands for when reading: its place in the alphabet, or [`NONE`].
    values: &'static [u8; 256],
}

/// A byte outside the alphabet.
const NONE: u8 = 0xff;

/// The places of an alphabet's characters, by character. `any_case`: lower and upper case are the same (base16).
const fn values(alphabet: &[u8], any_case: bool) -> [u8; 256] {
    let mut values = [NONE; 256];
    let mut place = 0;
    while place < alphabet.len() {
        values[alphabet[place] as usize] = place as u8;
        if any_case {
            values[alphabet[place].to_ascii_uppercase() as usize] = place as u8;
        }
        place += 1;
    }
    values
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE16: &[u8; 16] = b"0123456789abcdef";
const ZBASE32: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

static BASE64_VALUES: [u8; 256] = values(BASE64, false);
static BASE64URL_VALUES: [u8; 256] = values(BASE64URL, false);
static BASE32_VALUES: [u8; 256] = values(BASE32, false);
static BASE16_VALUES: [u8; 256] = values(BASE16, true);
static ZBASE32_VALUES: [u8; 256] = values(ZBASE32, false);

/// base64 (RFC 4648, 4), with padding.
pub const STANDARD: Encoding =
    Encoding { alphabet: BASE64, bits: 6, padding: Padding::Required, values: &BASE64_VALUES };
/// base64 (RFC 4648, 4), without padding.
pub const STANDARD_NO_PAD: Encoding = Encoding { padding: Padding::None, ..STANDARD };
/// base64url (RFC 4648, 5), with padding.
pub const URL_SAFE: Encoding = Encoding { alphabet: BASE64URL, values: &BASE64URL_VALUES, ..STANDARD };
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
        match self.values[usize::from(byte)] {
            NONE => None,
            value => Some(u32::from(value)),
        }
    }
}

/// base16 (RFC 4648, 8): written in lower case, read in either case.
pub mod hex {
    use super::{BASE16, BASE16_VALUES, DecodeError, Encoding, Padding};

    /// base16.
    pub const HEX: Encoding = Encoding { alphabet: BASE16, bits: 4, padding: Padding::None, values: &BASE16_VALUES };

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
    use super::{BASE32, BASE32_VALUES, Encoding, Padding, ZBASE32, ZBASE32_VALUES};

    /// base32, with padding.
    pub const STANDARD: Encoding =
        Encoding { alphabet: BASE32, bits: 5, padding: Padding::Required, values: &BASE32_VALUES };
    /// base32, without padding (as `otpauth:` secrets).
    pub const STANDARD_NO_PAD: Encoding = Encoding { padding: Padding::None, ..STANDARD };
    /// z-base-32 (Zooko O'Whielacronx, "human-oriented base-32 encoding", 2002): base32's bits in the same order, with
    /// its own lower-case alphabet and without padding – what the Web Key Directory names local parts with.
    pub const Z_BASE_32: Encoding =
        Encoding { alphabet: ZBASE32, values: &ZBASE32_VALUES, padding: Padding::None, ..STANDARD };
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

    const ALL: [Encoding; 9] = [
        STANDARD,
        STANDARD_NO_PAD,
        URL_SAFE,
        URL_SAFE_NO_PAD,
        URL_SAFE_ANY_PAD,
        base32::STANDARD,
        base32::STANDARD_NO_PAD,
        base32::Z_BASE_32,
        hex::HEX,
    ];

    /// The value of a character as the alphabet itself says it, found by searching: how it was read up to 0.13.2.
    fn searched(encoding: &Encoding, byte: u8) -> Option<u32> {
        let byte = if encoding.bits == 4 { byte.to_ascii_lowercase() } else { byte };
        encoding.alphabet.iter().position(|&c| c == byte).map(|i| i as u32)
    }

    /// Decoding as it was up to 0.13.2, to compare with.
    fn decoded_by_searching(encoding: &Encoding, text: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let data = text.len() - text.iter().rev().take_while(|&&b| b == b'=').count();
        let padding = text.len() - data;
        let remainder = data % encoding.group();
        if (remainder * encoding.bits as usize) % 8 >= encoding.bits as usize {
            return Err(DecodeError::InvalidLength);
        }
        let expected = if remainder == 0 { 0 } else { encoding.group() - remainder };
        match (encoding.padding, padding) {
            (_, 0) if encoding.padding != Padding::Required || expected == 0 => {}
            (Padding::Required, n) if n == expected => {}
            (Padding::Optional, n) if n <= expected => {}
            _ => return Err(DecodeError::InvalidPadding),
        }
        let mut out = Vec::with_capacity(data * encoding.bits as usize / 8);
        let (mut acc, mut have) = (0u32, 0u32);
        for (index, &byte) in text[..data].iter().enumerate() {
            let value = searched(encoding, byte).ok_or(if byte == b'=' {
                DecodeError::InvalidPadding
            } else {
                DecodeError::InvalidByte { index, byte }
            })?;
            acc = (acc << encoding.bits) | value;
            have += encoding.bits;
            if have >= 8 {
                have -= 8;
                out.push((acc >> have) as u8);
                acc &= (1 << have) - 1;
            }
        }
        if acc != 0 { Err(DecodeError::TrailingBits) } else { Ok(out) }
    }

    #[test]
    fn the_tables_say_what_the_alphabets_say() {
        for encoding in ALL {
            for byte in 0..=255 {
                assert_eq!(encoding.value(byte), searched(&encoding, byte), "{byte:#04x} in {encoding:?}");
            }
        }
    }

    #[test]
    fn decoding_is_what_it_was() {
        // xorshift64: the same texts in every run.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let (mut good, mut bad) = (0, 0);
        for encoding in ALL {
            for _ in 0..4000 {
                let bytes: Vec<u8> = (0..next() % 40).map(|_| next() as u8).collect();
                let mut text = encoding.encode(&bytes).into_bytes();
                // Left as it is, or with some bytes changed, taken away or added: any byte, or padding.
                for _ in 0..next() % 3 {
                    let at = next() as usize % (text.len() + 1);
                    let byte = if next() % 4 == 0 { b'=' } else { next() as u8 };
                    match next() % 3 {
                        0 if at < text.len() => text[at] = byte,
                        1 if at < text.len() => drop(text.remove(at)),
                        _ => text.insert(at, byte),
                    }
                }
                let decoded = encoding.decode(&text);
                assert_eq!(decoded, decoded_by_searching(&encoding, &text), "{text:?} in {encoding:?}");
                if decoded.is_ok() { good += 1 } else { bad += 1 }
            }
        }
        assert!(good > 5000 && bad > 5000, "both were compared: {good}, {bad}");
    }

    type Decode<'a> = dyn Fn(&[u8]) -> Result<Vec<u8>, DecodeError> + 'a;

    /// `cargo test --release -p kernoid-codec --features base64 -- --ignored --nocapture how_fast`, for what the table is worth
    #[test]
    #[ignore = "measures"]
    fn how_fast_decoding_is() {
        let bytes: Vec<u8> = (0..3_000_000u32).map(|n| (n.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
        for (name, encoding) in
            [("base64", STANDARD), ("base64url", URL_SAFE_NO_PAD), ("base32", base32::STANDARD), ("base16", hex::HEX)]
        {
            let text = encoding.encode(&bytes).into_bytes();
            let speed = |decode: &Decode| {
                let best = (0..15).map(|_| {
                    let start = std::time::Instant::now();
                    assert_eq!(decode(std::hint::black_box(&text)).unwrap().len(), bytes.len());
                    start.elapsed()
                });
                text.len() as f64 / best.min().unwrap().as_secs_f64() / 1e6
            };
            let (before, now) =
                (speed(&|text| decoded_by_searching(&encoding, text)), speed(&|text| encoding.decode(text)));
            println!("{name}: {before:.0} MB/s by searching, {now:.0} MB/s by table, {:.1} times", now / before);
        }
    }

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
