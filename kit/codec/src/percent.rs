// SPDX-License-Identifier: MIT
//! Percent-encoding (RFC 3986, 2.1) and `application/x-www-form-urlencoded` (WHATWG URL Standard, 5) – kernoid's
//! one implementation, for URLs, query strings, form bodies, path segments, RFC 2231's parameter values and the
//! escapes of D-Bus addresses.
//!
//! - [`encode`] writes every byte of an [`AsciiSet`] and every byte above ASCII as `%XX` (upper-case hex, RFC 3986,
//!   2.1); the sets are [`CONTROLS`], [`NON_ALPHANUMERIC`], [`NOT_UNRESERVED`], [`FORM`], [`ATTRIBUTE`], or a set of
//!   the caller's made with [`AsciiSet::add`] and [`AsciiSet::remove`].
//! - [`decode`] reads leniently, as the URL Standard's percent-decode does: a `%` not followed by two hex digits stays
//!   as it is. It never fails. [`decode_strict`] refuses such a `%`.
//! - [`form`] is `application/x-www-form-urlencoded`: the byte serializer and the parser of the URL Standard, and a
//!   strict reader that refuses what the lenient one passes over.
//!
//! URLs, tokens and form bodies kernoid sends depend on these functions byte for byte – change them only with a test
//! of what needed it.

use std::fmt;

/// ASCII bytes to percent-encode. Bytes above ASCII are always encoded, whatever the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsciiSet {
    bits: u128,
}

impl AsciiSet {
    /// No ASCII byte: only bytes above ASCII are encoded.
    pub const EMPTY: AsciiSet = AsciiSet { bits: 0 };

    /// The set with `byte` (ASCII) in it as well.
    pub const fn add(self, byte: u8) -> AsciiSet {
        assert!(byte.is_ascii(), "an ASCII set holds ASCII bytes");
        AsciiSet { bits: self.bits | 1 << byte }
    }

    /// The set without `byte` (ASCII).
    pub const fn remove(self, byte: u8) -> AsciiSet {
        assert!(byte.is_ascii(), "an ASCII set holds ASCII bytes");
        AsciiSet { bits: self.bits & !(1 << byte) }
    }

    /// Every byte of either set.
    pub const fn union(self, other: AsciiSet) -> AsciiSet {
        AsciiSet { bits: self.bits | other.bits }
    }

    /// Whether `byte` is written as `%XX` with this set.
    pub const fn contains(&self, byte: u8) -> bool {
        !byte.is_ascii() || self.bits & 1 << byte != 0
    }

    /// The set with every byte of `bytes` (ASCII) removed.
    const fn remove_all(self, bytes: &[u8]) -> AsciiSet {
        let mut set = self;
        let mut i = 0;
        while i < bytes.len() {
            set = set.remove(bytes[i]);
            i += 1;
        }
        set
    }
}

/// The C0 controls and DEL (U+0000 to U+001F, U+007F).
pub const CONTROLS: AsciiSet = AsciiSet { bits: 0xFFFF_FFFF | 1 << 0x7F };

/// Every ASCII byte but letters and digits.
pub const NON_ALPHANUMERIC: AsciiSet =
    AsciiSet { bits: u128::MAX }.remove_all(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

/// Everything but RFC 3986's unreserved characters (2.3): letters, digits, `-`, `.`, `_`, `~` stay. What a component
/// of a URI takes whatever its place – Signature Version 4, SPF's macros, Sieve's `:encodeurl`, URL templates.
pub const NOT_UNRESERVED: AsciiSet = NON_ALPHANUMERIC.remove_all(b"-._~");

/// The URL Standard's `application/x-www-form-urlencoded` percent-encode set: letters, digits, `*`, `-`, `.`, `_`
/// stay. [`form::encode_component`] writes a space as `+` instead.
pub const FORM: AsciiSet = NON_ALPHANUMERIC.remove_all(b"*-._");

/// Everything but RFC 8187's `attr-char` (3.2.1): letters, digits and `!#$&+-.^_`|~` stay – the extended values of
/// MIME parameters (RFC 2231, `filename*=utf-8''…`) and of HTTP's (`Content-Disposition`), RFC 2231's
/// `attribute-char` without what HTTP's tokens refuse.
pub const ATTRIBUTE: AsciiSet = NON_ALPHANUMERIC.remove_all(b"!#$&+-.^_`|~");

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// `input` with every byte of `set` (and every byte above ASCII) written as `%XX`.
pub fn encode(input: impl AsRef<[u8]>, set: &AsciiSet) -> String {
    let input = input.as_ref();
    let mut out = String::with_capacity(input.len());
    encode_into(&mut out, input, set);
    out
}

/// [`encode`], appended to `out`.
pub fn encode_into(out: &mut String, input: impl AsRef<[u8]>, set: &AsciiSet) {
    for &byte in input.as_ref() {
        if set.contains(byte) {
            out.push('%');
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 15)] as char);
        } else {
            out.push(byte as char);
        }
    }
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn escape(input: &[u8], at: usize) -> Option<u8> {
    Some(hex(*input.get(at + 1)?)? << 4 | hex(*input.get(at + 2)?)?)
}

/// Percent-decoded leniently (the URL Standard's percent-decode): `%XX` in either case; a `%` not followed by two hex
/// digits stays as it is.
pub fn decode(input: impl AsRef<[u8]>) -> Vec<u8> {
    let input = input.as_ref();
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && let Some(byte) = escape(input, i)
        {
            out.push(byte);
            i += 3;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

/// Percent-decoded strictly: every `%` starts `%XX`.
pub fn decode_strict(input: impl AsRef<[u8]>) -> Result<Vec<u8>, Error> {
    let input = input.as_ref();
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' {
            out.push(escape(input, i).ok_or(Error::Escape(i))?);
            i += 3;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Why strict reading refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A `%` at this offset is not followed by two hex digits.
    Escape(usize),
    /// What the escapes give is not UTF-8.
    NotUtf8,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Escape(at) => write!(f, "a % at {at} not followed by two hex digits"),
            Error::NotUtf8 => f.write_str("percent-encoded bytes that are not UTF-8"),
        }
    }
}

impl std::error::Error for Error {}

/// `application/x-www-form-urlencoded` (WHATWG URL Standard, 5): names and values in UTF-8.
pub mod form {
    use super::{Error, FORM, decode, decode_strict, encode_into};

    /// The URL Standard's byte serializer: [`FORM`](super::FORM) percent-encoded, a space as `+`.
    pub fn encode_component(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        encode_component_into(&mut out, text);
        out
    }

    fn encode_component_into(out: &mut String, text: &str) {
        for piece in text.split(' ').enumerate() {
            if piece.0 > 0 {
                out.push('+');
            }
            encode_into(out, piece.1, &FORM);
        }
    }

    /// `name=value` appended to `out`, after a `&` unless `out` is empty.
    pub fn append(out: &mut String, name: &str, value: &str) {
        if !out.is_empty() {
            out.push('&');
        }
        encode_component_into(out, name);
        out.push('=');
        encode_component_into(out, value);
    }

    /// The URL Standard's serializer: `name=value` pairs joined by `&`.
    pub fn encode<K: AsRef<str>, V: AsRef<str>>(pairs: impl IntoIterator<Item = (K, V)>) -> String {
        let mut out = String::new();
        for (name, value) in pairs {
            append(&mut out, name.as_ref(), value.as_ref());
        }
        out
    }

    fn plus_as_space(input: &[u8]) -> Vec<u8> {
        input.iter().map(|&b| if b == b'+' { b' ' } else { b }).collect()
    }

    /// A name or value read as the URL Standard's parser reads it: `+` as a space, then percent-decoded leniently,
    /// then UTF-8 with U+FFFD for what is not.
    pub fn decode_component(input: impl AsRef<[u8]>) -> String {
        String::from_utf8_lossy(&decode(plus_as_space(input.as_ref()))).into_owned()
    }

    /// A name or value read strictly: `+` as a space, every `%` starting `%XX`, UTF-8.
    pub fn decode_component_strict(input: impl AsRef<[u8]>) -> Result<String, Error> {
        String::from_utf8(decode_strict(plus_as_space(input.as_ref()))?).map_err(|_| Error::NotUtf8)
    }

    /// The URL Standard's parser: sequences split at `&`, empty ones skipped, each split at its first `=` (a missing
    /// value is empty), names and values read by [`decode_component`].
    pub fn parse(input: &(impl AsRef<[u8]> + ?Sized)) -> impl Iterator<Item = (String, String)> + '_ {
        input.as_ref().split(|&b| b == b'&').filter(|sequence| !sequence.is_empty()).map(|sequence| {
            let (name, value) = match sequence.iter().position(|&b| b == b'=') {
                Some(at) => (&sequence[..at], &sequence[at + 1..]),
                None => (sequence, &[][..]),
            };
            (decode_component(name), decode_component(value))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_hold_what_their_standards_name() {
        for byte in 0..=0x7F_u8 {
            assert_eq!(CONTROLS.contains(byte), byte < 0x20 || byte == 0x7F, "{byte}");
            assert_eq!(NON_ALPHANUMERIC.contains(byte), !byte.is_ascii_alphanumeric(), "{byte}");
            assert_eq!(
                NOT_UNRESERVED.contains(byte),
                !(byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)),
                "{byte}"
            );
            assert_eq!(FORM.contains(byte), !(byte.is_ascii_alphanumeric() || b"*-._".contains(&byte)), "{byte}");
            // RFC 8187, 3.2.1: attr-char = ALPHA / DIGIT / "!" / "#" / "$" / "&" / "+" / "-" / "." / "^" / "_" / "`"
            // / "|" / "~"
            let attribute = byte.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&byte);
            assert_eq!(ATTRIBUTE.contains(byte), !attribute, "{byte}");
            assert!(!AsciiSet::EMPTY.contains(byte));
        }
        for byte in 0x80..=0xFF_u8 {
            assert!(AsciiSet::EMPTY.contains(byte) && CONTROLS.contains(byte));
        }
        let set = CONTROLS.add(b' ').add(b'/');
        assert!(set.contains(b' ') && set.contains(b'/') && !set.remove(b'/').contains(b'/'));
        assert_eq!(CONTROLS.union(AsciiSet::EMPTY.add(b'a')), CONTROLS.add(b'a'));
    }

    #[test]
    fn encoding_writes_upper_case_escapes() {
        assert_eq!(encode("a b/ü~", &NOT_UNRESERVED), "a%20b%2F%C3%BC~");
        assert_eq!(encode("a b/ü~", &CONTROLS), "a b/%C3%BC~");
        assert_eq!(encode([0x00, 0x7F, 0xFF], &AsciiSet::EMPTY), "\0\x7F%FF");
        assert_eq!(encode("x*y'z%", &ATTRIBUTE), "x%2Ay%27z%25");
        let mut out = String::from("/");
        encode_into(&mut out, "a?b", &NON_ALPHANUMERIC);
        assert_eq!(out, "/a%3Fb");
    }

    #[test]
    fn decoding_is_lenient_or_strict() {
        assert_eq!(decode("%41%4a%4A%c3%bc"), b"AJJ\xC3\xBC");
        assert_eq!(decode("%zz%4%%41%"), b"%zz%4%A%");
        assert_eq!(decode("%+f"), b"%+f");
        assert_eq!(decode_strict("a%2Fb").unwrap(), b"a/b");
        assert_eq!(decode_strict("%zz"), Err(Error::Escape(0)));
        assert_eq!(decode_strict("ab%4"), Err(Error::Escape(2)));
        assert_eq!(decode_strict("%+f"), Err(Error::Escape(0)));
        assert_eq!(decode_strict("%"), Err(Error::Escape(0)));
    }

    #[test]
    fn every_byte_goes_there_and_back() {
        let all: Vec<u8> = (0..=255).collect();
        for set in [CONTROLS, NON_ALPHANUMERIC, NOT_UNRESERVED, FORM, ATTRIBUTE] {
            let written = encode(&all, &set);
            assert!(written.is_ascii());
            assert_eq!(decode(&written), all);
            assert_eq!(decode_strict(encode(&all, &NON_ALPHANUMERIC)).unwrap(), all);
        }
    }

    #[test]
    fn forms_are_written_as_the_url_standard_writes_them() {
        assert_eq!(form::encode_component("a b+c&d=e*-._~ü"), "a+b%2Bc%26d%3De*-._%7E%C3%BC");
        assert_eq!(form::encode([("a b", "1"), ("", ""), ("c", "x y")]), "a+b=1&=&c=x+y");
        let mut out = String::from("x=1");
        form::append(&mut out, "y", "2");
        assert_eq!(out, "x=1&y=2");
        assert_eq!(form::encode(Vec::<(&str, &str)>::new()), "");
    }

    #[test]
    fn forms_are_parsed_as_the_url_standard_parses_them() {
        let parsed: Vec<_> = form::parse("&&a=b&c&=d&e=f=g&h+i=j+k%20l&m=%zz%2B&&n=%FF&").collect();
        let want = [("a", "b"), ("c", ""), ("", "d"), ("e", "f=g"), ("h i", "j k l"), ("m", "%zz+"), ("n", "\u{FFFD}")];
        assert_eq!(parsed, want.map(|(k, v)| (k.to_owned(), v.to_owned())));
        assert_eq!(form::parse("").count(), 0);
        assert_eq!(form::parse(b"a=%C3%BC".as_slice()).next(), Some(("a".into(), "ü".into())));
        let pairs = [("a b", "x&y=z~ä"), ("c", ""), ("+", "%")];
        let parsed: Vec<_> = form::parse(&form::encode(pairs)).collect();
        assert_eq!(parsed, pairs.map(|(k, v)| (k.to_owned(), v.to_owned())));
    }

    #[test]
    fn strict_form_components_refuse_what_lenient_ones_pass() {
        assert_eq!(form::decode_component_strict("a+b%2B%C3%BC").unwrap(), "a b+ü");
        assert_eq!(form::decode_component_strict("a%zz"), Err(Error::Escape(1)));
        assert_eq!(form::decode_component_strict("%FF"), Err(Error::NotUtf8));
        assert_eq!(form::decode_component("%FF+%zz"), "\u{FFFD} %zz");
    }
}
