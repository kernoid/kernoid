// SPDX-License-Identifier: MIT
//! DER (ITU-T X.690, 10 and 11) – reading and writing the subset X.509, PKCS #10, CMS, OCSP and RFC 3161 need,
//! written from X.690. kernoid's one implementation: kernoid-proof, the server's certificates, SAML and DANE use it.
//!
//! The reader is strict, so that one value has one encoding: definite lengths only, in their shortest form; tags of
//! the low-tag-number form only (X.509, CMS and RFC 3161 use no other); integers in their shortest form; booleans
//! `00` or `FF`; bit strings with their unused bits zero; object identifiers without padding; times in DER's forms
//! (`YYMMDDHHMMSSZ`, `YYYYMMDDHHMMSS[.f]Z` without trailing zeros in the fraction); no bytes after a value; nesting
//! at most [`MAX_DEPTH`] deep. What DER does not allow is refused, not repaired.

use std::fmt;

use crate::time::{Civil, Time};

/// How deep constructed values may nest before reading stops.
pub const MAX_DEPTH: usize = 32;

/// The largest content of one value: 16 MiB – a certificate or a time stamp with its chain is some kilobytes.
pub const MAX_LENGTH: usize = 16 << 20;

/// Why bytes are not DER of what was expected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DerError {
    /// The bytes end inside a value.
    #[error("truncated")]
    Truncated,
    /// An indefinite length (BER, not DER).
    #[error("an indefinite length")]
    Indefinite,
    /// A length not in its shortest form.
    #[error("a length not in its shortest form")]
    Length,
    /// A length beyond [`MAX_LENGTH`].
    #[error("a length beyond the limit")]
    TooLong,
    /// A tag of the high-tag-number form.
    #[error("a tag number of the high form")]
    HighTag,
    /// Bytes after the value.
    #[error("bytes after the value")]
    Trailing,
    /// Nesting beyond [`MAX_DEPTH`].
    #[error("nested too deep")]
    Depth,
    /// Another tag than expected.
    #[error("expected tag {expected:#04x}, found {found:#04x}")]
    Tag {
        /// The tag expected.
        expected: u8,
        /// The tag found.
        found: u8,
    },
    /// A value missing at the end of a constructed value.
    #[error("expected tag {0:#04x}, found the end")]
    Missing(u8),
    /// Content that is not a valid value of its type, with the type's name.
    #[error("not a valid {0}")]
    Invalid(&'static str),
    /// The elements of a SET OF not in DER's order.
    #[error("a SET OF not in DER's order")]
    Order,
}

/// Tags of the low-tag-number form: class, constructed bit and number in one byte.
pub mod tag {
    /// BOOLEAN.
    pub const BOOLEAN: u8 = 0x01;
    /// INTEGER.
    pub const INTEGER: u8 = 0x02;
    /// BIT STRING.
    pub const BIT_STRING: u8 = 0x03;
    /// OCTET STRING.
    pub const OCTET_STRING: u8 = 0x04;
    /// NULL.
    pub const NULL: u8 = 0x05;
    /// OBJECT IDENTIFIER.
    pub const OID: u8 = 0x06;
    /// ENUMERATED.
    pub const ENUMERATED: u8 = 0x0a;
    /// UTF8String.
    pub const UTF8_STRING: u8 = 0x0c;
    /// PrintableString.
    pub const PRINTABLE_STRING: u8 = 0x13;
    /// TeletexString (T61String).
    pub const TELETEX_STRING: u8 = 0x14;
    /// IA5String.
    pub const IA5_STRING: u8 = 0x16;
    /// UTCTime.
    pub const UTC_TIME: u8 = 0x17;
    /// GeneralizedTime.
    pub const GENERALIZED_TIME: u8 = 0x18;
    /// UniversalString.
    pub const UNIVERSAL_STRING: u8 = 0x1c;
    /// BMPString.
    pub const BMP_STRING: u8 = 0x1e;
    /// SEQUENCE and SEQUENCE OF.
    pub const SEQUENCE: u8 = 0x30;
    /// SET and SET OF.
    pub const SET: u8 = 0x31;

    /// A context-specific tag of a primitive value, `[n] IMPLICIT`.
    pub const fn context(n: u8) -> u8 {
        0x80 | n
    }

    /// A context-specific tag of a constructed value, `[n] EXPLICIT` or `[n] IMPLICIT` of a constructed type.
    pub const fn context_constructed(n: u8) -> u8 {
        0xa0 | n
    }
}

/// One value: its tag, its content and all its bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// The tag.
    pub tag: u8,
    /// The content octets.
    pub value: &'a [u8],
    /// Tag, length and content – the value's encoding.
    pub raw: &'a [u8],
    depth: usize,
}

impl fmt::Debug for Tlv<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tlv({:#04x}, {} bytes)", self.tag, self.value.len())
    }
}

/// Reads exactly one value from `bytes`: nothing may follow it.
pub fn parse(bytes: &[u8]) -> Result<Tlv<'_>, DerError> {
    let mut reader = Reader { rest: bytes, depth: 0 };
    let tlv = reader.read()?;
    reader.finish()?;
    Ok(tlv)
}

/// Reads the values inside a constructed value, one after the other.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
    depth: usize,
}

impl<'a> Reader<'a> {
    /// Whether all values have been read.
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The tag of the next value, if there is one.
    pub fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next value.
    pub fn read(&mut self) -> Result<Tlv<'a>, DerError> {
        let bytes = self.rest;
        let (&tag, rest) = bytes.split_first().ok_or(DerError::Truncated)?;
        if tag & 0x1f == 0x1f {
            return Err(DerError::HighTag);
        }
        let (&first, mut rest) = rest.split_first().ok_or(DerError::Truncated)?;
        let length = match first {
            0x00..=0x7f => usize::from(first),
            0x80 => return Err(DerError::Indefinite),
            0x81..=0x84 => {
                let count = usize::from(first & 0x7f);
                if rest.len() < count {
                    return Err(DerError::Truncated);
                }
                let (octets, after) = rest.split_at(count);
                rest = after;
                if octets[0] == 0 {
                    return Err(DerError::Length);
                }
                let length = octets.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b));
                if length < 0x80 {
                    return Err(DerError::Length);
                }
                length
            }
            _ => return Err(DerError::TooLong),
        };
        if length > MAX_LENGTH {
            return Err(DerError::TooLong);
        }
        if rest.len() < length {
            return Err(DerError::Truncated);
        }
        let header = bytes.len() - rest.len();
        let (value, after) = rest.split_at(length);
        self.rest = after;
        Ok(Tlv { tag, value, raw: &bytes[..header + length], depth: self.depth })
    }

    /// The next value, which must have `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, DerError> {
        match self.peek() {
            None => Err(DerError::Missing(tag)),
            Some(found) if found != tag => Err(DerError::Tag { expected: tag, found }),
            Some(_) => self.read(),
        }
    }

    /// The next value if it has `tag` – an OPTIONAL or DEFAULT component.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, DerError> {
        if self.peek() == Some(tag) { self.read().map(Some) } else { Ok(None) }
    }

    /// Ends reading: nothing may be left.
    pub fn finish(self) -> Result<(), DerError> {
        if self.rest.is_empty() { Ok(()) } else { Err(DerError::Trailing) }
    }

    /// All remaining values.
    pub fn all(mut self) -> Result<Vec<Tlv<'a>>, DerError> {
        let mut values = Vec::new();
        while !self.is_empty() {
            values.push(self.read()?);
        }
        Ok(values)
    }
}

/// The shortest encoding of an unsigned integer's content: no leading zero but before a high bit, never empty.
fn check_integer(value: &[u8]) -> Result<(), DerError> {
    match value {
        [] => Err(DerError::Invalid("INTEGER")),
        [0x00, next, ..] if next & 0x80 == 0 => Err(DerError::Invalid("INTEGER")),
        [0xff, next, ..] if next & 0x80 != 0 => Err(DerError::Invalid("INTEGER")),
        _ => Ok(()),
    }
}

impl<'a> Tlv<'a> {
    /// Whether the value is constructed.
    pub fn is_constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }

    /// The values inside a constructed value.
    pub fn contents(&self) -> Result<Reader<'a>, DerError> {
        if !self.is_constructed() {
            return Err(DerError::Invalid("constructed value"));
        }
        if self.depth + 1 > MAX_DEPTH {
            return Err(DerError::Depth);
        }
        Ok(Reader { rest: self.value, depth: self.depth + 1 })
    }

    /// Checks the tag.
    pub fn expect(self, tag: u8) -> Result<Self, DerError> {
        if self.tag == tag { Ok(self) } else { Err(DerError::Tag { expected: tag, found: self.tag }) }
    }

    /// The values of a SEQUENCE.
    pub fn sequence(&self) -> Result<Reader<'a>, DerError> {
        self.expect(tag::SEQUENCE)?.contents()
    }

    /// The elements of a SET OF, checked to be in DER's order (X.690, 11.6: ascending as octet strings).
    pub fn set_of(&self) -> Result<Vec<Tlv<'a>>, DerError> {
        if self.tag != tag::SET && self.tag & 0xe0 != 0xa0 {
            return Err(DerError::Tag { expected: tag::SET, found: self.tag });
        }
        let elements = self.contents()?.all()?;
        if elements.windows(2).any(|pair| pair[0].raw > pair[1].raw) {
            return Err(DerError::Order);
        }
        Ok(elements)
    }

    /// The content of an INTEGER (or of an implicitly tagged one), checked to be in its shortest form – two's
    /// complement, big-endian.
    pub fn integer_bytes(&self) -> Result<&'a [u8], DerError> {
        if self.is_constructed() {
            return Err(DerError::Invalid("INTEGER"));
        }
        check_integer(self.value)?;
        Ok(self.value)
    }

    /// An INTEGER that is not negative and fits 64 bits.
    pub fn u64(&self) -> Result<u64, DerError> {
        let value = self.expect(tag::INTEGER)?.integer_bytes()?;
        Self::unsigned(value)
    }

    /// The content of a non-negative integer as a `u64`.
    pub fn unsigned(value: &[u8]) -> Result<u64, DerError> {
        if value[0] & 0x80 != 0 {
            return Err(DerError::Invalid("non-negative INTEGER"));
        }
        let value = if value[0] == 0 { &value[1..] } else { value };
        if value.len() > 8 {
            return Err(DerError::Invalid("INTEGER of 64 bits"));
        }
        Ok(value.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b)))
    }

    /// A BOOLEAN: `00` or `FF`.
    pub fn boolean(&self) -> Result<bool, DerError> {
        match self.expect(tag::BOOLEAN)?.value {
            [0x00] => Ok(false),
            [0xff] => Ok(true),
            _ => Err(DerError::Invalid("BOOLEAN")),
        }
    }

    /// A NULL.
    pub fn null(&self) -> Result<(), DerError> {
        if self.expect(tag::NULL)?.value.is_empty() { Ok(()) } else { Err(DerError::Invalid("NULL")) }
    }

    /// The content of an OCTET STRING.
    pub fn octets(&self) -> Result<&'a [u8], DerError> {
        Ok(self.expect(tag::OCTET_STRING)?.value)
    }

    /// A BIT STRING: the number of unused bits (0–7) and the octets, the unused bits zero.
    pub fn bits(&self) -> Result<(u8, &'a [u8]), DerError> {
        let value = self.expect(tag::BIT_STRING)?.value;
        let invalid = DerError::Invalid("BIT STRING");
        let (&unused, octets) = value.split_first().ok_or(invalid.clone())?;
        if unused > 7 || (octets.is_empty() && unused != 0) {
            return Err(invalid);
        }
        if let Some(last) = octets.last()
            && last & ((1u8 << unused) - 1) != 0
        {
            return Err(invalid);
        }
        Ok((unused, octets))
    }

    /// The octets of a BIT STRING without unused bits – a key or a signature.
    pub fn bit_octets(&self) -> Result<&'a [u8], DerError> {
        match self.bits()? {
            (0, octets) => Ok(octets),
            _ => Err(DerError::Invalid("BIT STRING of whole octets")),
        }
    }

    /// An OBJECT IDENTIFIER.
    pub fn oid(&self) -> Result<Oid, DerError> {
        Oid::from_der(self.expect(tag::OID)?.value)
    }

    /// A UTCTime or GeneralizedTime in DER's form.
    pub fn time(&self) -> Result<Time, DerError> {
        match self.tag {
            tag::UTC_TIME => utc_time(self.value),
            tag::GENERALIZED_TIME => generalized_time(self.value),
            found => Err(DerError::Tag { expected: tag::GENERALIZED_TIME, found }),
        }
    }

    /// A character string of the types names use, as text.
    pub fn text(&self) -> Result<String, DerError> {
        let invalid = || DerError::Invalid("character string");
        match self.tag {
            tag::UTF8_STRING => String::from_utf8(self.value.to_vec()).map_err(|_| invalid()),
            tag::PRINTABLE_STRING | tag::IA5_STRING => {
                if self.value.is_ascii() {
                    Ok(String::from_utf8(self.value.to_vec()).expect("ASCII"))
                } else {
                    Err(invalid())
                }
            }
            // Read as Latin-1, as in practice it is.
            tag::TELETEX_STRING => Ok(self.value.iter().map(|&b| char::from(b)).collect()),
            tag::BMP_STRING => {
                if !self.value.len().is_multiple_of(2) {
                    return Err(invalid());
                }
                let units: Vec<u16> = self.value.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                String::from_utf16(&units).map_err(|_| invalid())
            }
            tag::UNIVERSAL_STRING => {
                if !self.value.len().is_multiple_of(4) {
                    return Err(invalid());
                }
                self.value
                    .chunks(4)
                    .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])).ok_or_else(invalid))
                    .collect()
            }
            _ => Err(invalid()),
        }
    }
}

fn digits(bytes: &[u8]) -> Option<u32> {
    bytes.iter().try_fold(0u32, |n, &b| b.is_ascii_digit().then(|| n * 10 + u32::from(b - b'0')))
}

/// UTCTime as RFC 5280, 4.1.2.5.1 has it: `YYMMDDHHMMSSZ`, years 50–99 in the 1900s.
fn utc_time(value: &[u8]) -> Result<Time, DerError> {
    let invalid = DerError::Invalid("UTCTime");
    if value.len() != 13 || value[12] != b'Z' {
        return Err(invalid);
    }
    let yy = digits(&value[0..2]).ok_or(invalid.clone())?;
    let year = i64::from(if yy >= 50 { 1900 + yy } else { 2000 + yy });
    civil(year, &value[2..12], 0).ok_or(invalid)
}

/// GeneralizedTime in DER's form: `YYYYMMDDHHMMSS[.f]Z`, the fraction without trailing zeros.
fn generalized_time(value: &[u8]) -> Result<Time, DerError> {
    let invalid = DerError::Invalid("GeneralizedTime");
    if value.len() < 15 || value.last() != Some(&b'Z') {
        return Err(invalid);
    }
    let year = i64::from(digits(&value[0..4]).ok_or(invalid.clone())?);
    let fraction = &value[14..value.len() - 1];
    let nanos = match fraction {
        [] => 0,
        [b'.', digits_ @ ..] => {
            if digits_.is_empty() || digits_.len() > 9 || digits_.last() == Some(&b'0') {
                return Err(invalid);
            }
            let n = digits(digits_).ok_or(invalid.clone())?;
            n * 10u32.pow(9 - digits_.len() as u32)
        }
        _ => return Err(invalid),
    };
    civil(year, &value[4..14], nanos).ok_or(invalid)
}

fn civil(year: i64, mmddhhmmss: &[u8], nanos: u32) -> Option<Time> {
    let two = |i: usize| digits(&mmddhhmmss[i..i + 2]);
    Time::from_civil(Civil {
        year,
        month: two(0)?,
        day: two(2)?,
        hour: two(4)?,
        minute: two(6)?,
        second: two(8)?,
        nanos,
    })
}

/// An object identifier: its content octets, written in dotted form.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Oid(Vec<u8>);

impl Oid {
    /// Reads the content octets of an OBJECT IDENTIFIER: at least two arcs, each in its shortest form and of at most 128
    /// bits (a UUID's, the longest in use) – a longer one could not be written in dotted form, and so not compared in it.
    pub fn from_der(value: &[u8]) -> Result<Self, DerError> {
        let invalid = DerError::Invalid("OBJECT IDENTIFIER");
        if value.is_empty() || value.last().is_some_and(|b| b & 0x80 != 0) || value.len() > 128 {
            return Err(invalid);
        }
        let mut start = true;
        let mut arc: u128 = 0;
        for &b in value {
            if (start && b == 0x80) || arc > u128::MAX >> 7 {
                return Err(invalid);
            }
            start = b & 0x80 == 0;
            arc = if start { 0 } else { (arc << 7) | u128::from(b & 0x7f) };
        }
        Ok(Oid(value.to_vec()))
    }

    /// The object identifier of dotted text, as `2.16.840.1.101.3.4.2.1`.
    ///
    /// # Panics
    ///
    /// If the text is not one – it is meant for constants.
    pub fn new(dotted: &str) -> Self {
        dotted.parse().expect("an object identifier in dotted form")
    }

    /// Whether this is the object identifier of `dotted`.
    pub fn is(&self, dotted: &str) -> bool {
        self.to_string() == dotted
    }

    /// The content octets.
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    fn arcs(&self) -> Vec<u128> {
        let mut arcs = Vec::new();
        let mut n: u128 = 0;
        for &b in &self.0 {
            n = (n << 7) | u128::from(b & 0x7f);
            if b & 0x80 == 0 {
                if arcs.is_empty() {
                    let first = (n / 40).min(2);
                    arcs.push(first);
                    arcs.push(n - first * 40);
                } else {
                    arcs.push(n);
                }
                n = 0;
            }
        }
        arcs
    }
}

impl std::str::FromStr for Oid {
    type Err = DerError;

    fn from_str(text: &str) -> Result<Self, DerError> {
        let invalid = DerError::Invalid("OBJECT IDENTIFIER");
        let arcs: Vec<u128> = text
            .split('.')
            .map(|arc| if arc.is_empty() || (arc.len() > 1 && arc.starts_with('0')) { None } else { arc.parse().ok() })
            .collect::<Option<_>>()
            .ok_or(invalid.clone())?;
        if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
            return Err(invalid);
        }
        let mut out = Vec::new();
        let first = arcs[0].checked_mul(40).and_then(|n| n.checked_add(arcs[1])).ok_or(invalid.clone())?;
        for arc in std::iter::once(first).chain(arcs[2..].iter().copied()) {
            let mut groups = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                groups.push((rest & 0x7f) as u8 | 0x80);
                rest >>= 7;
            }
            out.extend(groups.iter().rev());
        }
        Oid::from_der(&out)
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let arcs: Vec<String> = self.arcs().iter().map(u128::to_string).collect();
        f.write_str(&arcs.join("."))
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({self})")
    }
}

/// Writing DER.
pub mod write {
    use super::{Oid, tag};
    use crate::time::Time;

    /// A value of `tag` with `content`.
    pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let length = content.len();
        if length < 0x80 {
            out.push(length as u8);
        } else {
            let octets: Vec<u8> = length.to_be_bytes().into_iter().skip_while(|&b| b == 0).collect();
            out.push(0x80 | octets.len() as u8);
            out.extend(octets);
        }
        out.extend_from_slice(content);
        out
    }

    /// A SEQUENCE of encoded values.
    pub fn sequence(values: &[&[u8]]) -> Vec<u8> {
        tlv(tag::SEQUENCE, &values.concat())
    }

    /// A SET OF encoded values, sorted as DER requires.
    pub fn set_of(values: &[&[u8]]) -> Vec<u8> {
        let mut sorted = values.to_vec();
        sorted.sort();
        tlv(tag::SET, &sorted.concat())
    }

    /// `[n] EXPLICIT` around an encoded value.
    pub fn explicit(n: u8, value: &[u8]) -> Vec<u8> {
        tlv(tag::context_constructed(n), value)
    }

    /// An INTEGER of an unsigned big-endian magnitude.
    pub fn unsigned(magnitude: &[u8]) -> Vec<u8> {
        let trimmed: &[u8] = {
            let start = magnitude.iter().position(|&b| b != 0).unwrap_or(magnitude.len());
            &magnitude[start..]
        };
        let mut content = Vec::with_capacity(trimmed.len() + 1);
        if trimmed.first().is_none_or(|&b| b & 0x80 != 0) {
            content.push(0);
        }
        content.extend_from_slice(trimmed);
        tlv(tag::INTEGER, &content)
    }

    /// An INTEGER.
    pub fn integer(n: u64) -> Vec<u8> {
        unsigned(&n.to_be_bytes())
    }

    /// A BOOLEAN.
    pub fn boolean(value: bool) -> Vec<u8> {
        tlv(tag::BOOLEAN, &[if value { 0xff } else { 0x00 }])
    }

    /// A NULL.
    pub fn null() -> Vec<u8> {
        tlv(tag::NULL, &[])
    }

    /// An OBJECT IDENTIFIER.
    pub fn oid(oid: &Oid) -> Vec<u8> {
        tlv(tag::OID, oid.as_der())
    }

    /// An OCTET STRING.
    pub fn octets(content: &[u8]) -> Vec<u8> {
        tlv(tag::OCTET_STRING, content)
    }

    /// A BIT STRING of whole octets.
    pub fn bits(octets: &[u8]) -> Vec<u8> {
        tlv(tag::BIT_STRING, &[&[0u8][..], octets].concat())
    }

    /// A UTF8String.
    pub fn utf8(text: &str) -> Vec<u8> {
        tlv(tag::UTF8_STRING, text.as_bytes())
    }

    /// A GeneralizedTime in DER's form.
    pub fn generalized_time(time: Time) -> Vec<u8> {
        let c = time.civil();
        let mut text = format!("{:04}{:02}{:02}{:02}{:02}{:02}", c.year, c.month, c.day, c.hour, c.minute, c.second);
        if c.nanos != 0 {
            text.push('.');
            text.push_str(format!("{:09}", c.nanos).trim_end_matches('0'));
        }
        text.push('Z');
        tlv(tag::GENERALIZED_TIME, text.as_bytes())
    }

    /// A UTCTime (years 1950–2049), as certificates carry dates before 2050 (RFC 5280, 4.1.2.5).
    pub fn utc_time(time: Time) -> Vec<u8> {
        debug_assert!((1950..2050).contains(&time.civil().year), "UTCTime holds the years 1950–2049");
        let c = time.civil();
        let text = format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", c.year % 100, c.month, c.day, c.hour, c.minute, c.second);
        tlv(tag::UTC_TIME, text.as_bytes())
    }

    /// A time as RFC 5280, 4.1.2.5 writes a certificate's: UTCTime through 2049, GeneralizedTime from 2050 – to the
    /// second, a fraction dropped.
    pub fn certificate_time(time: Time) -> Vec<u8> {
        let whole = Time::from_unix(time.unix());
        if (1950..2050).contains(&whole.civil().year) { utc_time(whole) } else { generalized_time(whole) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_read_with_their_bytes() {
        let bytes = [0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xff];
        let tlv = parse(&bytes).unwrap();
        assert_eq!(tlv.raw, &bytes);
        let mut inner = tlv.sequence().unwrap();
        assert_eq!(inner.read().unwrap().u64().unwrap(), 5);
        assert!(inner.read().unwrap().boolean().unwrap());
        inner.finish().unwrap();
    }

    #[test]
    fn lengths_only_in_their_shortest_definite_form() {
        assert_eq!(parse(&[0x04, 0x80, 0x00, 0x00]), Err(DerError::Indefinite));
        assert_eq!(parse(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]), Err(DerError::Length));
        assert_eq!(parse(&[0x04, 0x82, 0x00, 0x80]), Err(DerError::Length));
        assert_eq!(parse(&[0x04, 0x85, 1, 0, 0, 0, 0]), Err(DerError::TooLong));
        assert_eq!(parse(&[0x04, 0x84, 0x7f, 0xff, 0xff, 0xff]), Err(DerError::TooLong));
        assert_eq!(parse(&[0x04, 0x05, 1, 2]), Err(DerError::Truncated));
        assert_eq!(parse(&[0x04]), Err(DerError::Truncated));
        assert_eq!(parse(&[]), Err(DerError::Truncated));
        assert_eq!(parse(&[0x04, 0x01, 1, 0x00]), Err(DerError::Trailing));
        assert_eq!(parse(&[0x1f, 0x22, 0x00]), Err(DerError::HighTag));
        let long = [&[0x04, 0x81, 0x80][..], &[7u8; 0x80]].concat();
        assert_eq!(parse(&long).unwrap().value.len(), 0x80);
        assert_eq!(write::tlv(0x04, &[7u8; 0x80]), long);
    }

    #[test]
    fn integers_booleans_and_bits_only_in_der() {
        let int = |bytes: &[u8]| parse(bytes).unwrap().u64();
        assert_eq!(int(&[0x02, 0x02, 0x00, 0x80]), Ok(128));
        assert!(int(&[0x02, 0x02, 0x00, 0x7f]).is_err());
        assert!(int(&[0x02, 0x00]).is_err());
        assert!(parse(&[0x02, 0x02, 0xff, 0x80]).unwrap().integer_bytes().is_err());
        assert!(int(&[0x02, 0x01, 0x80]).is_err(), "negative");
        assert_eq!(write::integer(128), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(write::integer(0), [0x02, 0x01, 0x00]);
        assert!(parse(&[0x01, 0x01, 0x01]).unwrap().boolean().is_err());
        assert!(parse(&[0x01, 0x02, 0xff, 0xff]).unwrap().boolean().is_err());
        assert_eq!(parse(&[0x03, 0x02, 0x01, 0x86]).unwrap().bits(), Ok((1, &[0x86][..])));
        assert!(parse(&[0x03, 0x02, 0x01, 0x87]).unwrap().bits().is_err(), "an unused bit set");
        assert!(parse(&[0x03, 0x02, 0x08, 0x00]).unwrap().bits().is_err());
        assert!(parse(&[0x03, 0x01, 0x01]).unwrap().bits().is_err());
        assert!(parse(&[0x05, 0x01, 0x00]).unwrap().null().is_err());
    }

    #[test]
    fn object_identifiers() {
        let sha256 = Oid::new("2.16.840.1.101.3.4.2.1");
        assert_eq!(sha256.as_der(), [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
        assert_eq!(sha256.to_string(), "2.16.840.1.101.3.4.2.1");
        assert!(Oid::from_der(&[0x2a, 0x86]).is_err(), "unterminated");
        assert_eq!(Oid::from_der(&[0x2a, 0x86, 0x48]).unwrap().to_string(), "1.2.840");
        assert!(Oid::from_der(&[0x2a, 0x80, 0x01]).is_err(), "padded");
        // An arc of more than 128 bits: its low bits are those of 2.5.29.19, basic constraints.
        let mut long = vec![0x55, 0x1d, 0x81];
        long.extend([0x80; 18]);
        long.push(0x13);
        assert!(Oid::from_der(&long).is_err(), "an arc nobody can write down");
        let uuid = Oid::new("2.25.340282366920938463463374607431768211455");
        assert_eq!(uuid.to_string(), "2.25.340282366920938463463374607431768211455", "128 bits are read");
        assert_eq!(Oid::from_der(uuid.as_der()).unwrap(), uuid);
        assert!(Oid::from_der(&[]).is_err());
        assert_eq!(Oid::from_der(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d]).unwrap().to_string(), "1.2.840.113549");
        assert_eq!(Oid::new("2.999.3").to_string(), "2.999.3");
        for bad in ["1", "3.1", "1.40", "1.2.03", "1..2", ""] {
            assert!(bad.parse::<Oid>().is_err(), "{bad}");
        }
    }

    #[test]
    fn times_only_in_der() {
        let gt = |s: &str| parse(&write::tlv(tag::GENERALIZED_TIME, s.as_bytes())).unwrap().time();
        let ut = |s: &str| parse(&write::tlv(tag::UTC_TIME, s.as_bytes())).unwrap().time();
        assert_eq!(gt("20261219191550.431Z").unwrap().to_string(), "2026-12-19T19:15:50.431Z");
        assert_eq!(gt("20261219191550Z").unwrap().to_string(), "2026-12-19T19:15:50Z");
        assert_eq!(ut("261219191550Z").unwrap().to_string(), "2026-12-19T19:15:50Z");
        assert_eq!(ut("500101000000Z").unwrap().to_string(), "1950-01-01T00:00:00Z");
        for bad in [
            "20261219191550.430Z",
            "20261219191550.Z",
            "20261219191550",
            "202612191915Z",
            "20261219191550+0100",
            "20260230000000Z",
        ] {
            assert!(gt(bad).is_err(), "{bad}");
        }
        for bad in ["2612191915Z", "261219191550+0000", "261219191550"] {
            assert!(ut(bad).is_err(), "{bad}");
        }
        let time = Time::parse_rfc3339("2026-12-19T19:15:50.431Z").unwrap();
        assert_eq!(parse(&write::generalized_time(time)).unwrap().time(), Ok(time));
        assert_eq!(write::certificate_time(time), write::tlv(tag::UTC_TIME, b"261219191550Z"));
        let later = Time::parse_rfc3339("2050-01-01T00:00:00Z").unwrap();
        assert_eq!(write::certificate_time(later), write::tlv(tag::GENERALIZED_TIME, b"20500101000000Z"));
        let earlier = Time::parse_rfc3339("1949-12-31T23:59:59Z").unwrap();
        assert_eq!(write::certificate_time(earlier), write::tlv(tag::GENERALIZED_TIME, b"19491231235959Z"));
    }

    #[test]
    fn nesting_is_bounded() {
        let mut value = write::null();
        for _ in 0..MAX_DEPTH + 1 {
            value = write::sequence(&[&value]);
        }
        let mut tlv = parse(&value).unwrap();
        let mut result = Ok(());
        for _ in 0..=MAX_DEPTH {
            match tlv.contents() {
                Ok(mut reader) => tlv = reader.read().unwrap(),
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        assert_eq!(result, Err(DerError::Depth));
    }

    #[test]
    fn sets_of_in_der_order() {
        let a = write::integer(1);
        let b = write::integer(2);
        let sorted = write::set_of(&[&b, &a]);
        assert_eq!(parse(&sorted).unwrap().set_of().unwrap().len(), 2);
        let unsorted = write::tlv(tag::SET, &[b.as_slice(), &a].concat());
        assert_eq!(parse(&unsorted).unwrap().set_of(), Err(DerError::Order));
    }
}
