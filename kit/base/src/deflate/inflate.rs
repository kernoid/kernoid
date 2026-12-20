// SPDX-License-Identifier: MIT
//! Inflate (RFC 1951): stored, fixed and dynamic blocks – written apart from the deflater, so that the tests read
//! back what it writes with a second implementation. It decodes bit by bit: correct, not fast. Its input may come from
//! anyone: the output is bounded by the caller's limit, and code lengths that describe no prefix code are refused.

use super::{canonical_codes, fixed_literal_lengths};

/// Why bytes are not a deflate stream, or one too large.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InflateError {
    /// Not a deflate stream: what is wrong.
    #[error("not a deflate stream: {0}")]
    Invalid(&'static str),
    /// The stream inflates to more than the limit.
    #[error("inflates to more than the limit")]
    TooLarge,
}

use InflateError::Invalid;

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
    bit: u32,
}

impl Reader<'_> {
    fn bit(&mut self) -> Result<u32, InflateError> {
        let byte = *self.data.get(self.position).ok_or(Invalid("unexpected end"))?;
        let value = u32::from(byte >> self.bit) & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.position += 1;
        }
        Ok(value)
    }

    fn bits(&mut self, count: u8) -> Result<u32, InflateError> {
        let mut value = 0;
        for i in 0..count {
            value |= self.bit()? << i;
        }
        Ok(value)
    }

    fn align(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.position += 1;
        }
    }
}

struct Huffman {
    /// (length, code) → symbol.
    codes: std::collections::HashMap<(u8, u16), u16>,
}

impl Huffman {
    /// The code of `lengths`, refused if they over-subscribe the code space (more codes of a length than fit, which
    /// RFC 1951, 3.2.2 cannot assign). An incomplete code is taken; a code it lacks is an error when read.
    fn new(lengths: &[u8]) -> Result<Self, InflateError> {
        let mut room: i64 = 1;
        for bits in 1..=15u8 {
            room = room * 2 - lengths.iter().filter(|&&length| length == bits).count() as i64;
            if room < 0 {
                return Err(Invalid("over-subscribed code lengths"));
            }
        }
        if lengths.iter().any(|&length| length > 15) {
            return Err(Invalid("a code length beyond 15"));
        }
        let codes = canonical_codes(lengths);
        Ok(Huffman {
            codes: lengths
                .iter()
                .zip(codes)
                .enumerate()
                .filter(|(_, (length, _))| **length > 0)
                .map(|(symbol, (length, code))| ((*length, code), symbol as u16))
                .collect(),
        })
    }

    fn decode(&self, reader: &mut Reader<'_>) -> Result<u16, InflateError> {
        let mut code = 0u16;
        for length in 1..=15u8 {
            code = (code << 1) | reader.bit()? as u16;
            if let Some(symbol) = self.codes.get(&(length, code)) {
                return Ok(*symbol);
            }
        }
        Err(Invalid("no such code"))
    }
}

const LENGTH_BASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

/// The inflated bytes of `data`, without a limit – only for input kernoid wrote itself.
pub fn inflate(data: &[u8]) -> Result<Vec<u8>, InflateError> {
    inflate_at_most(data, usize::MAX)
}

/// The inflated bytes of `data`; [`InflateError::TooLarge`] once there would be more than `limit` of them. Bytes after
/// the last block are ignored, as a raw deflate stream has no length of its own.
pub fn inflate_at_most(data: &[u8], limit: usize) -> Result<Vec<u8>, InflateError> {
    let mut reader = Reader { data, position: 0, bit: 0 };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = reader.bit()?;
        match reader.bits(2)? {
            0 => {
                reader.align();
                let at = reader.position;
                let header = data.get(at..at + 4).ok_or(Invalid("short stored block"))?;
                let length = u16::from_le_bytes([header[0], header[1]]);
                let check = u16::from_le_bytes([header[2], header[3]]);
                if length != !check {
                    return Err(Invalid("LEN and NLEN differ"));
                }
                if out.len() + length as usize > limit {
                    return Err(InflateError::TooLarge);
                }
                let bytes = data.get(at + 4..at + 4 + length as usize).ok_or(Invalid("short stored block"))?;
                out.extend_from_slice(bytes);
                reader.position = at + 4 + length as usize;
            }
            kind @ (1 | 2) => {
                let (literals, distances) = if kind == 1 {
                    (Huffman::new(&fixed_literal_lengths())?, Huffman::new(&[5; 30])?)
                } else {
                    dynamic(&mut reader)?
                };
                loop {
                    let symbol = literals.decode(&mut reader)?;
                    match symbol {
                        0..=255 if out.len() >= limit => return Err(InflateError::TooLarge),
                        0..=255 => out.push(symbol as u8),
                        256 => break,
                        257..=285 => {
                            let l = (symbol - 257) as usize;
                            let length = LENGTH_BASE[l] as usize + reader.bits(LENGTH_EXTRA[l])? as usize;
                            let d = distances.decode(&mut reader)? as usize;
                            let distance = *DISTANCE_BASE.get(d).ok_or(Invalid("bad distance"))? as usize
                                + reader.bits(DISTANCE_EXTRA[d])? as usize;
                            if distance > out.len() {
                                return Err(Invalid("distance too far back"));
                            }
                            if out.len() + length > limit {
                                return Err(InflateError::TooLarge);
                            }
                            for _ in 0..length {
                                out.push(out[out.len() - distance]);
                            }
                        }
                        _ => return Err(Invalid("bad symbol")),
                    }
                }
            }
            _ => return Err(Invalid("reserved block type")),
        }
        if out.len() > limit {
            return Err(InflateError::TooLarge);
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

fn dynamic(reader: &mut Reader<'_>) -> Result<(Huffman, Huffman), InflateError> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let literals = reader.bits(5)? as usize + 257;
    let distances = reader.bits(5)? as usize + 1;
    let code_lengths = reader.bits(4)? as usize + 4;
    let mut lengths = [0u8; 19];
    for &index in ORDER.iter().take(code_lengths) {
        lengths[index] = reader.bits(3)? as u8;
    }
    let code = Huffman::new(&lengths)?;
    let mut all = Vec::new();
    while all.len() < literals + distances {
        match code.decode(reader)? {
            symbol @ 0..=15 => all.push(symbol as u8),
            16 => {
                let previous = *all.last().ok_or(Invalid("repeat without a length"))?;
                for _ in 0..3 + reader.bits(2)? {
                    all.push(previous);
                }
            }
            17 => all.extend(std::iter::repeat_n(0, 3 + reader.bits(3)? as usize)),
            _ => all.extend(std::iter::repeat_n(0, 11 + reader.bits(7)? as usize)),
        }
    }
    if all.len() > literals + distances {
        return Err(Invalid("code lengths beyond their count"));
    }
    if literals > 286 || distances > 30 {
        return Err(Invalid("more codes than the alphabet has"));
    }
    if all[256] == 0 {
        return Err(Invalid("no code for the end of a block"));
    }
    Ok((Huffman::new(&all[..literals])?, Huffman::new(&all[literals..literals + distances])?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// zlib (level 9, raw) of [`TEXT`]: one block with dynamic codes.
    const DYNAMIC: &str = "cd8ed956c24010447fa51577435c70c5150d02222ee0bee18469a165d2839399e0feed264ffe826f55e7d4bda702345047\
        c3205c0ce57c4390f2a026912d5981161c4b680d903a3d343ef4d3a526090ec3345114599084d0d44a2143a21932418c2649b519fa678a\
        058784164d119018a1c44364e9b8eb651d026191232d51291f82ff780a46467363e3139353d333b35ede9f9b5f582c2c2dafacaead1737\
        36b7b677764b7bfb41f9a052ad1dd68f1ac727a767cdd6f9c5e5d5f5cdedddfdc363fb49841d89cfdd1ebdf455c47af06a62eb92e1dbfb\
        c7e7d7f7cf2f";

    fn text() -> Vec<u8> {
        let mut text =
            b"Der Kern aus E-Mail, Identitaet und Speicher. kernoid uebernimmt die Rollen von Mailserver und \
            Identitaetsanbieter: eine Anwendung, ein Datenmodell. "
                .repeat(2);
        text.extend(32u8..127);
        text
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    #[test]
    fn dynamic_blocks_of_zlib() {
        let stream = hex(DYNAMIC);
        assert_eq!((stream[0] >> 1) & 3, 2, "a dynamic block");
        assert_eq!(inflate(&stream).unwrap(), text());
        assert_eq!(inflate_at_most(&stream, text().len()).unwrap(), text());
        assert_eq!(inflate_at_most(&stream, text().len() - 1), Err(InflateError::TooLarge));
    }

    #[test]
    fn the_limit_holds_for_every_kind_of_block() {
        // A stored block of 5 bytes.
        let stored = [0x01, 0x05, 0x00, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(&stored).unwrap(), b"hello");
        assert_eq!(inflate_at_most(&stored, 4), Err(InflateError::TooLarge));
        // A bomb: a megabyte of zeros in some hundred bytes, read with a small limit.
        let bomb = super::super::deflate(&vec![0u8; 1 << 20]);
        assert!(bomb.len() < 20_000);
        assert_eq!(inflate_at_most(&bomb, 1000), Err(InflateError::TooLarge));
    }

    #[test]
    fn what_is_no_deflate_stream_is_refused() {
        let invalid = |data: &[u8]| matches!(inflate(data), Err(InflateError::Invalid(_)));
        assert!(invalid(&[]), "empty");
        assert!(invalid(&[0x07]), "the reserved block type");
        assert!(invalid(&[0x01, 0x05, 0x00, 0xfa, 0xfe, 1, 2, 3, 4, 5]), "LEN and NLEN differ");
        assert!(invalid(&[0x01, 0x05, 0x00, 0xfa, 0xff, 1, 2]), "a short stored block");
        assert!(invalid(&[0x00, 0x00, 0x00, 0xff, 0xff]), "no last block");
        // A fixed block that copies from before its start: length 3 (code 257), distance 1, as the first symbol.
        let mut bits = Bits::default();
        bits.put(1, 1);
        bits.put(1, 2);
        bits.code(0b000_0001, 7);
        bits.code(0, 5);
        bits.code(0, 7);
        assert_eq!(inflate(&bits.bytes), Err(InflateError::Invalid("distance too far back")));
        let mut stream = hex(DYNAMIC);
        stream.truncate(stream.len() - 20);
        assert!(invalid(&stream), "cut short");
    }

    #[test]
    fn over_subscribed_codes_are_refused() {
        assert!(Huffman::new(&[1, 1, 1]).is_err());
        assert!(Huffman::new(&[2, 2, 2, 2, 2]).is_err());
        assert!(Huffman::new(&[1, 2, 2]).is_ok(), "complete");
        assert!(Huffman::new(&[1, 2]).is_ok(), "incomplete");
        assert!(Huffman::new(&[16]).is_err());
        // A dynamic block whose code-length code gives three symbols a length of 1.
        let mut bits = Bits::default();
        bits.put(1, 1); // last
        bits.put(2, 2); // dynamic
        bits.put(0, 5); // 257 literal/length codes
        bits.put(0, 5); // 1 distance code
        bits.put(0, 4); // 4 code length codes: 16, 17, 18, 0
        for _ in 0..3 {
            bits.put(1, 3);
        }
        bits.put(0, 3);
        assert!(matches!(inflate(&bits.bytes), Err(InflateError::Invalid("over-subscribed code lengths"))));
    }

    #[derive(Default)]
    struct Bits {
        bytes: Vec<u8>,
        used: u32,
    }

    impl Bits {
        fn put(&mut self, value: u32, count: u32) {
            for i in 0..count {
                if self.used.is_multiple_of(8) {
                    self.bytes.push(0);
                }
                let last = self.bytes.last_mut().unwrap();
                *last |= (((value >> i) & 1) as u8) << (self.used % 8);
                self.used += 1;
            }
        }

        /// A Huffman code: its most significant bit first.
        fn code(&mut self, code: u32, length: u32) {
            for i in (0..length).rev() {
                self.put((code >> i) & 1, 1);
            }
        }
    }
}
