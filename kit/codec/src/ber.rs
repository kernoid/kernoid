// SPDX-License-Identifier: MIT
//! BER (ITU-T X.690, 8) – what protocols such as LDAP send, of which DER ([`der`](crate::der)) is the strict subset:
//! lengths in any of their forms, integers and booleans as BER allows them. Tags, errors and the writer are DER's;
//! what is written is DER, and so BER.
//!
//! What the reader takes:
//! - tags of the low-tag-number form only (one byte, as [`der`](crate::der) – LDAP needs no other, RFC 4511, 5.1);
//! - definite lengths in the short form or in a long form of at most four octets, leading zeros allowed;
//! - indefinite lengths of constructed values, ended by end-of-contents, only from a reader made with
//!   [`Reader::any`] – RFC 4511, 5.1 allows LDAP only the definite form ([`Reader::definite`]);
//! - integers of one to eight octets, not necessarily the shortest ([`integer`]); booleans of one octet, every
//!   non-zero value true ([`boolean`]).
//!
//! Nesting of indefinite lengths is bounded by [`MAX_DEPTH`](crate::der::MAX_DEPTH); definite lengths are checked
//! against what is there, not read ahead.

use crate::der::MAX_DEPTH;
pub use crate::der::{DerError as BerError, tag};

/// The length of a value: so many octets, or up to the end-of-contents octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Length {
    /// The definite form.
    Definite(usize),
    /// The indefinite form (X.690, 8.1.3.6): content up to `00 00`.
    Indefinite,
}

/// The tag, the length of the identifier and length octets, and the length at the start of `data`; `None` if `data`
/// does not hold all of them yet – so that a reader of a stream knows to wait.
pub fn header(data: &[u8]) -> Result<Option<(u8, usize, Length)>, BerError> {
    let Some(&tag) = data.first() else { return Ok(None) };
    if tag & 0x1f == 0x1f {
        return Err(BerError::HighTag);
    }
    let Some(&first) = data.get(1) else { return Ok(None) };
    if first < 0x80 {
        return Ok(Some((tag, 2, Length::Definite(usize::from(first)))));
    }
    let count = usize::from(first & 0x7f);
    match count {
        0 => return Ok(Some((tag, 2, Length::Indefinite))),
        // 0xff is reserved (8.1.3.5 c); more than four octets is more than any message kernoid reads.
        5.. => return Err(BerError::TooLong),
        _ => {}
    }
    let Some(octets) = data.get(2..2 + count) else { return Ok(None) };
    let length = octets.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b));
    Ok(Some((tag, 2 + count, Length::Definite(length))))
}

/// One value: its tag, its content and all its bytes (with the end-of-contents octets of an indefinite length).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Element<'a> {
    /// The tag.
    pub tag: u8,
    /// The content octets – of an indefinite length, those before the end-of-contents.
    pub content: &'a [u8],
    /// Tag, length, content and end-of-contents – the value's encoding.
    pub raw: &'a [u8],
    /// Whether its length was indefinite.
    pub indefinite: bool,
}

impl Element<'_> {
    /// Whether the value is constructed.
    pub fn is_constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }
}

/// Reads values one after the other.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
    indefinite: bool,
}

impl<'a> Reader<'a> {
    /// A reader that refuses indefinite lengths ([`BerError::Indefinite`]) – LDAP's (RFC 4511, 5.1).
    pub fn definite(data: &'a [u8]) -> Self {
        Reader { rest: data, indefinite: false }
    }

    /// A reader that takes indefinite lengths of constructed values too.
    pub fn any(data: &'a [u8]) -> Self {
        Reader { rest: data, indefinite: true }
    }

    /// A reader of the same kind over the content of `element`.
    pub fn inner(&self, element: &Element<'a>) -> Self {
        Reader { rest: element.content, indefinite: self.indefinite }
    }

    /// Whether all values have been read.
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The tag of the next value, if there is one.
    pub fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next value.
    pub fn read(&mut self) -> Result<Element<'a>, BerError> {
        let (element, used) = self.element(self.rest, 0)?;
        self.rest = &self.rest[used..];
        Ok(element)
    }

    fn element(&self, data: &'a [u8], depth: usize) -> Result<(Element<'a>, usize), BerError> {
        let (tag, header, length) = header(data)?.ok_or(BerError::Truncated)?;
        match length {
            Length::Definite(length) => {
                let end = header.checked_add(length).filter(|end| *end <= data.len()).ok_or(BerError::Truncated)?;
                let element = Element { tag, content: &data[header..end], raw: &data[..end], indefinite: false };
                Ok((element, end))
            }
            Length::Indefinite if !self.indefinite => Err(BerError::Indefinite),
            // Only a constructed value may have an indefinite length (8.1.3.2 a).
            Length::Indefinite if tag & 0x20 == 0 => Err(BerError::Invalid("indefinite length of a primitive value")),
            Length::Indefinite => {
                if depth >= MAX_DEPTH {
                    return Err(BerError::Depth);
                }
                let mut at = header;
                loop {
                    match data.get(at..at + 2) {
                        None => return Err(BerError::Truncated),
                        Some([0, 0]) => break,
                        Some(_) => at += self.element(&data[at..], depth + 1)?.1,
                    }
                }
                let element = Element { tag, content: &data[header..at], raw: &data[..at + 2], indefinite: true };
                Ok((element, at + 2))
            }
        }
    }

    /// The next value, which must have `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<Element<'a>, BerError> {
        match self.peek() {
            None => Err(BerError::Missing(tag)),
            Some(found) if found != tag => Err(BerError::Tag { expected: tag, found }),
            Some(_) => self.read(),
        }
    }

    /// The next value if it has `tag` – an OPTIONAL or DEFAULT component.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Element<'a>>, BerError> {
        if self.peek() == Some(tag) { self.read().map(Some) } else { Ok(None) }
    }

    /// Ends reading: nothing may be left.
    pub fn finish(&self) -> Result<(), BerError> {
        if self.rest.is_empty() { Ok(()) } else { Err(BerError::Trailing) }
    }
}

/// An INTEGER's content as BER has it: one to eight octets of two's complement, leading octets that repeat the sign
/// allowed.
pub fn integer(content: &[u8]) -> Result<i64, BerError> {
    if content.is_empty() || content.len() > 8 {
        return Err(BerError::Invalid("INTEGER"));
    }
    let start = if content[0] & 0x80 != 0 { -1i64 } else { 0 };
    Ok(content.iter().fold(start, |value, &byte| (value << 8) | i64::from(byte)))
}

/// A BOOLEAN's content as BER has it: one octet, every non-zero value true (8.2.2).
pub fn boolean(content: &[u8]) -> Result<bool, BerError> {
    match content {
        [value] => Ok(*value != 0),
        _ => Err(BerError::Invalid("BOOLEAN")),
    }
}

/// Writing: DER, and so BER – [`der::write`](crate::der::write)'s values, appended to a buffer here, and what DER's
/// writer has no need for.
pub mod write {
    pub use crate::der::write::*;

    /// Appends a value of `tag` with `content`, its length in the shortest form.
    pub fn element(tag: u8, content: &[u8], out: &mut Vec<u8>) {
        out.push(tag);
        let length = content.len();
        if length < 0x80 {
            out.push(length as u8);
        } else {
            let octets = length.to_be_bytes();
            let skip = octets.iter().take_while(|&&b| b == 0).count();
            out.push(0x80 | (octets.len() - skip) as u8);
            out.extend_from_slice(&octets[skip..]);
        }
        out.extend_from_slice(content);
    }

    /// Appends a constructed value of `tag` whose content `fill` writes.
    pub fn constructed(tag: u8, out: &mut Vec<u8>, fill: impl FnOnce(&mut Vec<u8>)) {
        let mut content = Vec::new();
        fill(&mut content);
        element(tag, &content, out);
    }

    /// Appends a constructed value of `tag` with an indefinite length – `fill` writes its values, then end-of-contents.
    pub fn indefinite(tag: u8, out: &mut Vec<u8>, fill: impl FnOnce(&mut Vec<u8>)) {
        out.extend_from_slice(&[tag | 0x20, 0x80]);
        fill(out);
        out.extend_from_slice(&[0, 0]);
    }

    /// Appends a signed INTEGER (or ENUMERATED, by `tag`) in its shortest two's complement.
    pub fn signed(tag: u8, value: i64, out: &mut Vec<u8>) {
        let bytes = value.to_be_bytes();
        let mut start = 0;
        while start < 7
            && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
                || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
        {
            start += 1;
        }
        element(tag, &bytes[start..], out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn lengths_in_every_form() {
        // Short, long, long with leading zeros (BER, not DER).
        for text in ["04 03 616263", "04 81 03 616263", "04 84 00000003 616263"] {
            let data = bytes(text);
            let mut reader = Reader::definite(&data);
            let element = reader.expect(tag::OCTET_STRING).unwrap();
            assert_eq!(element.content, b"abc");
            assert_eq!(element.raw, data);
            reader.finish().unwrap();
        }
        assert_eq!(header(&bytes("04")).unwrap(), None);
        assert_eq!(header(&bytes("04 82 01")).unwrap(), None);
        assert_eq!(header(&bytes("30 82 0100")).unwrap(), Some((0x30, 4, Length::Definite(256))));
        assert_eq!(header(&bytes("30 80")).unwrap(), Some((0x30, 2, Length::Indefinite)));
    }

    #[test]
    fn indefinite_lengths_only_where_allowed() {
        // SEQUENCE { OCTET STRING "a", SEQUENCE (indefinite) { INTEGER 5 } } – X.690, 8.1.3.6.
        let data = bytes("30 80 04 01 61 30 80 02 01 05 00 00 00 00 01 01 ff");
        let mut reader = Reader::any(&data);
        let outer = reader.expect(tag::SEQUENCE).unwrap();
        assert!(outer.indefinite && outer.is_constructed());
        assert_eq!(outer.raw.len(), 14);
        let mut inner = reader.inner(&outer);
        assert_eq!(inner.expect(tag::OCTET_STRING).unwrap().content, b"a");
        let nested = inner.expect(tag::SEQUENCE).unwrap();
        let mut nested = inner.inner(&nested);
        assert_eq!(integer(nested.expect(tag::INTEGER).unwrap().content).unwrap(), 5);
        nested.finish().unwrap();
        inner.finish().unwrap();
        assert!(boolean(reader.expect(tag::BOOLEAN).unwrap().content).unwrap());
        reader.finish().unwrap();

        assert_eq!(Reader::definite(&data).read(), Err(BerError::Indefinite));
        // A primitive value of indefinite length, no end-of-contents, nesting beyond the limit.
        assert!(matches!(Reader::any(&bytes("04 80 61 00 00")).read(), Err(BerError::Invalid(_))));
        assert_eq!(Reader::any(&bytes("30 80 04 01 61")).read(), Err(BerError::Truncated));
        let deep = [[0x30, 0x80].repeat(40), [0, 0].repeat(40)].concat();
        assert_eq!(Reader::any(&deep).read(), Err(BerError::Depth));
        let shallow = [[0x30, 0x80].repeat(8), [0, 0].repeat(8)].concat();
        assert_eq!(Reader::any(&shallow).read().unwrap().raw, shallow);
    }

    #[test]
    fn what_is_not_ber_is_refused() {
        assert_eq!(Reader::definite(&bytes("1f 01 00")).read(), Err(BerError::HighTag));
        assert_eq!(Reader::definite(&bytes("04 85 0000000001 00")).read(), Err(BerError::TooLong));
        assert_eq!(Reader::definite(&bytes("04 ff")).read(), Err(BerError::TooLong));
        assert_eq!(Reader::definite(&bytes("04 05 61")).read(), Err(BerError::Truncated));
        assert_eq!(Reader::definite(&bytes("04 84 ffffffff 61")).read(), Err(BerError::Truncated));
        assert_eq!(Reader::definite(&bytes("04 00 04 00")).finish(), Err(BerError::Trailing));
        assert_eq!(Reader::definite(&[]).expect(tag::INTEGER), Err(BerError::Missing(tag::INTEGER)));
        assert_eq!(
            Reader::definite(&bytes("04 00")).expect(tag::INTEGER),
            Err(BerError::Tag { expected: tag::INTEGER, found: tag::OCTET_STRING })
        );
        assert!(integer(&[]).is_err() && integer(&[0; 9]).is_err());
        assert!(boolean(&[]).is_err() && boolean(&[1, 1]).is_err());
    }

    #[test]
    fn integers_as_ber_has_them() {
        for (value, encoded) in [
            (0, "020100"),
            (127, "02017f"),
            (128, "02020080"),
            (256, "02020100"),
            (-1, "0201ff"),
            (-128, "020180"),
            (-129, "0202ff7f"),
            (i64::MAX, "02087fffffffffffffff"),
            (i64::MIN, "02088000000000000000"),
        ] {
            let mut out = Vec::new();
            write::signed(tag::INTEGER, value, &mut out);
            assert_eq!(out, bytes(encoded), "{value}");
            assert_eq!(integer(&out[2..]).unwrap(), value);
        }
        // Not the shortest: BER, not DER.
        assert_eq!(integer(&[0, 0, 5]).unwrap(), 5);
        assert_eq!(integer(&[0xff, 0xff]).unwrap(), -1);
        assert!(boolean(&[0x01]).unwrap() && !boolean(&[0]).unwrap());
    }

    #[test]
    fn written_values_are_read_back() {
        let mut out = Vec::new();
        write::constructed(tag::SEQUENCE, &mut out, |out| {
            write::element(tag::OCTET_STRING, &[7; 300], out);
            write::signed(tag::ENUMERATED, 3, out);
        });
        write::indefinite(tag::SET, &mut out, |out| write::element(tag::OCTET_STRING, b"x", out));
        assert_eq!(&out[..4], [0x30, 0x82, 0x01, 0x33]);
        let mut reader = Reader::any(&out);
        let sequence = reader.expect(tag::SEQUENCE).unwrap();
        let mut inner = reader.inner(&sequence);
        assert_eq!(inner.read().unwrap().content.len(), 300);
        assert_eq!(integer(inner.expect(tag::ENUMERATED).unwrap().content).unwrap(), 3);
        assert_eq!(reader.inner(&reader.clone().expect(tag::SET).unwrap()).read().unwrap().content, b"x");
    }
}
