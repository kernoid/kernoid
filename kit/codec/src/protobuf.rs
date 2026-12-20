// SPDX-License-Identifier: MIT
//! The wire format of protocol buffers (protobuf.dev, "Encoding"), kernoid's own and without schemas: a [`Writer`]
//! of fields – varints, signed varints, 32- and 64-bit fixed values, length-delimited bytes, strings and nested
//! messages – and a [`Reader`] that cuts a message into its fields. Groups (wire types 3 and 4) are neither written
//! nor read. The writer writes what it is given; leaving out fields with their default value (proto3) is the
//! caller's – kernoid's OTLP exporter does.

/// The wire type of a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    Len = 2,
    Fixed32 = 5,
}

/// The largest field number (2²⁹ - 1).
pub const MAX_FIELD: u32 = (1 << 29) - 1;

/// A message being written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// A bare varint (base 128, least significant group first).
    pub fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push((value as u8) | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }

    /// A field's key: its number and wire type.
    pub fn tag(&mut self, field: u32, wire_type: WireType) {
        assert!((1..=MAX_FIELD).contains(&field), "field numbers are 1 to 2^29 - 1");
        self.varint((u64::from(field) << 3) | wire_type as u64);
    }

    /// `uint64`, `uint32` and enums.
    pub fn uint(&mut self, field: u32, value: u64) {
        self.tag(field, WireType::Varint);
        self.varint(value);
    }

    /// `int64` and `int32`: two's complement, so negative values take ten bytes.
    pub fn int(&mut self, field: u32, value: i64) {
        self.uint(field, value as u64);
    }

    /// `sint64` and `sint32`: ZigZag.
    pub fn sint(&mut self, field: u32, value: i64) {
        self.uint(field, zigzag(value));
    }

    pub fn bool(&mut self, field: u32, value: bool) {
        self.uint(field, u64::from(value));
    }

    /// `fixed64` and `sfixed64` (as its bits), little-endian.
    pub fn fixed64(&mut self, field: u32, value: u64) {
        self.tag(field, WireType::Fixed64);
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    /// `fixed32` and `sfixed32` (as its bits), little-endian.
    pub fn fixed32(&mut self, field: u32, value: u32) {
        self.tag(field, WireType::Fixed32);
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    pub fn double(&mut self, field: u32, value: f64) {
        self.fixed64(field, value.to_bits());
    }

    pub fn float(&mut self, field: u32, value: f32) {
        self.fixed32(field, value.to_bits());
    }

    /// `bytes`, or an already encoded message.
    pub fn bytes(&mut self, field: u32, value: &[u8]) {
        self.tag(field, WireType::Len);
        self.varint(value.len() as u64);
        self.0.extend_from_slice(value);
    }

    pub fn string(&mut self, field: u32, value: &str) {
        self.bytes(field, value.as_bytes());
    }

    /// A nested message, written by `build`.
    pub fn message(&mut self, field: u32, build: impl FnOnce(&mut Writer)) {
        let mut inner = Writer::new();
        build(&mut inner);
        self.bytes(field, &inner.0);
    }
}

/// ZigZag: 0, -1, 1, -2 … as 0, 1, 2, 3 …
pub fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

/// The inverse of [`zigzag`].
pub fn unzigzag(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

/// A field's value as the wire has it; what it means is the schema's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field<'a> {
    Varint(u64),
    Fixed64(u64),
    /// Length-delimited: bytes, a string, a nested message or packed values.
    Len(&'a [u8]),
    Fixed32(u32),
}

impl Field<'_> {
    pub fn wire_type(&self) -> WireType {
        match self {
            Field::Varint(_) => WireType::Varint,
            Field::Fixed64(_) => WireType::Fixed64,
            Field::Len(_) => WireType::Len,
            Field::Fixed32(_) => WireType::Fixed32,
        }
    }
}

/// Why a message did not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid protocol buffer: {}", self.0)
    }
}

impl std::error::Error for Invalid {}

/// The fields of a message in the order they come, each with its number; it stops after the first error.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(message: &'a [u8]) -> Self {
        Self { rest: message }
    }

    fn varint(&mut self) -> Result<u64, Invalid> {
        read_varint(&mut self.rest)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], Invalid> {
        if self.rest.len() < count {
            return Err(Invalid("truncated"));
        }
        let (taken, rest) = self.rest.split_at(count);
        self.rest = rest;
        Ok(taken)
    }

    fn field(&mut self) -> Result<(u32, Field<'a>), Invalid> {
        let key = self.varint()?;
        let number = key >> 3;
        if number == 0 || number > u64::from(MAX_FIELD) {
            return Err(Invalid("a field number out of range"));
        }
        let field = match key & 7 {
            0 => Field::Varint(self.varint()?),
            1 => Field::Fixed64(u64::from_le_bytes(self.take(8)?.try_into().expect("eight bytes"))),
            2 => {
                let length = usize::try_from(self.varint()?).map_err(|_| Invalid("truncated"))?;
                Field::Len(self.take(length)?)
            }
            5 => Field::Fixed32(u32::from_le_bytes(self.take(4)?.try_into().expect("four bytes"))),
            3 | 4 => return Err(Invalid("groups are not read")),
            _ => return Err(Invalid("an unknown wire type")),
        };
        Ok((number as u32, field))
    }
}

impl<'a> Iterator for Reader<'a> {
    type Item = Result<(u32, Field<'a>), Invalid>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let field = self.field();
        if field.is_err() {
            self.rest = &[];
        }
        Some(field)
    }
}

/// All fields of `message`, or why it did not read.
pub fn fields(message: &[u8]) -> Result<Vec<(u32, Field<'_>)>, Invalid> {
    Reader::new(message).collect()
}

/// A varint from the start of `bytes`, which moves past it: at most ten bytes, no bits beyond 64.
pub fn read_varint(bytes: &mut &[u8]) -> Result<u64, Invalid> {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().enumerate() {
        if index == 9 && byte > 1 {
            return Err(Invalid("a varint beyond 64 bits"));
        }
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte < 0x80 {
            *bytes = &bytes[index + 1..];
            return Ok(value);
        }
    }
    Err(Invalid("truncated"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// The examples of protobuf.dev's "Encoding".
    #[test]
    fn writes_the_examples_of_the_encoding_guide() {
        let mut message = Writer::new();
        message.uint(1, 150);
        assert_eq!(message.as_bytes(), hex("08 96 01"));
        let mut message = Writer::new();
        message.string(2, "testing");
        assert_eq!(message.as_bytes(), hex("12 07 74 65 73 74 69 6e 67"));
        let mut message = Writer::new();
        message.message(3, |inner| inner.uint(1, 150));
        assert_eq!(message.as_bytes(), hex("1a 03 08 96 01"));
        let mut message = Writer::new();
        message.int(1, -2);
        assert_eq!(message.as_bytes(), hex("08 fe ff ff ff ff ff ff ff ff 01"));
        let mut message = Writer::new();
        message.sint(1, -2);
        message.bool(2, true);
        message.fixed32(3, 1);
        message.fixed64(4, 1);
        message.double(5, 1.0);
        assert_eq!(message.as_bytes(), hex("08 03 10 01 1d 01000000 21 0100000000000000 29 000000000000f03f"));
        let mut message = Writer::new();
        message.uint(MAX_FIELD, 0);
        assert_eq!(message.into_bytes(), hex("f8 ff ff ff 0f 00"));
    }

    #[test]
    fn zigzag_both_ways() {
        for (value, encoded) in [(0, 0), (-1, 1), (1, 2), (-2, 3), (i64::MAX, u64::MAX - 1), (i64::MIN, u64::MAX)] {
            assert_eq!(zigzag(value), encoded);
            assert_eq!(unzigzag(encoded), value);
        }
    }

    #[test]
    fn reads_what_it_writes() {
        let mut message = Writer::new();
        message.uint(1, u64::MAX);
        message.bytes(2, b"");
        message.fixed32(3, 7);
        message.message(4, |inner| inner.string(1, "a"));
        message.fixed64(536_870_911, 9);
        let bytes = message.into_bytes();
        let read = fields(&bytes).unwrap();
        assert_eq!(
            read,
            [
                (1, Field::Varint(u64::MAX)),
                (2, Field::Len(b"")),
                (3, Field::Fixed32(7)),
                (4, Field::Len(&hex("0a 01 61"))),
                (MAX_FIELD, Field::Fixed64(9)),
            ]
        );
        assert_eq!(read[3].1.wire_type(), WireType::Len);
        assert_eq!(fields(&[]).unwrap(), []);
    }

    #[test]
    fn refuses_what_is_malformed() {
        for (bytes, why) in [
            ("08", "truncated"),
            ("08 96", "truncated"),
            ("12 07 74 65", "truncated"),
            ("12 ff ff ff ff ff ff ff ff ff 01", "truncated"),
            ("09 01 02 03", "truncated"),
            ("0d 01", "truncated"),
            ("00 01", "a field number out of range"),
            ("80 80 80 80 10 00", "a field number out of range"),
            ("0b", "groups are not read"),
            ("0c", "groups are not read"),
            ("0e", "an unknown wire type"),
            ("0f", "an unknown wire type"),
            ("08 ff ff ff ff ff ff ff ff ff 02", "a varint beyond 64 bits"),
            ("08 ff ff ff ff ff ff ff ff ff ff 01", "a varint beyond 64 bits"),
        ] {
            assert_eq!(fields(&hex(bytes)), Err(Invalid(why)), "{bytes}");
        }
        // The first fields come before the error; then the reader stops.
        let bytes = hex("08 01 0b 08 02");
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.next(), Some(Ok((1, Field::Varint(1)))));
        assert_eq!(reader.next(), Some(Err(Invalid("groups are not read"))));
        assert_eq!(reader.next(), None);
    }
}
