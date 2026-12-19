// SPDX-License-Identifier: MIT
//! Inflate (RFC 1951): stored, fixed and dynamic blocks – written apart from the deflater, so that the tests read
//! back what it writes with a second implementation, and [`read`](super::read) can check archives. It decodes bit by
//! bit: correct, not fast.

use super::deflate::{canonical_codes, fixed_literal_lengths};

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
    bit: u32,
}

impl Reader<'_> {
    fn bit(&mut self) -> Result<u32, String> {
        let byte = *self.data.get(self.position).ok_or("unexpected end")?;
        let value = u32::from(byte >> self.bit) & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.position += 1;
        }
        Ok(value)
    }

    fn bits(&mut self, count: u8) -> Result<u32, String> {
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
    fn new(lengths: &[u8]) -> Self {
        let codes = canonical_codes(lengths);
        Huffman {
            codes: lengths
                .iter()
                .zip(codes)
                .enumerate()
                .filter(|(_, (length, _))| **length > 0)
                .map(|(symbol, (length, code))| ((*length, code), symbol as u16))
                .collect(),
        }
    }

    fn decode(&self, reader: &mut Reader<'_>) -> Result<u16, String> {
        let mut code = 0u16;
        for length in 1..=15u8 {
            code = (code << 1) | reader.bit()? as u16;
            if let Some(symbol) = self.codes.get(&(length, code)) {
                return Ok(*symbol);
            }
        }
        Err("no such code".into())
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

#[cfg(test)]
pub fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    inflate_at_most(data, usize::MAX)
}

/// The inflated bytes of `data`; an error once there would be more than `limit` of them.
pub fn inflate_at_most(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut reader = Reader { data, position: 0, bit: 0 };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = reader.bit()?;
        match reader.bits(2)? {
            0 => {
                reader.align();
                let at = reader.position;
                let header = data.get(at..at + 4).ok_or("short stored block")?;
                let length = u16::from_le_bytes([header[0], header[1]]);
                let check = u16::from_le_bytes([header[2], header[3]]);
                if length != !check {
                    return Err("LEN and NLEN differ".into());
                }
                let bytes = data.get(at + 4..at + 4 + length as usize).ok_or("short stored block")?;
                out.extend_from_slice(bytes);
                reader.position = at + 4 + length as usize;
            }
            kind @ (1 | 2) => {
                let (literals, distances) = if kind == 1 {
                    (Huffman::new(&fixed_literal_lengths()), Huffman::new(&[5; 30]))
                } else {
                    dynamic(&mut reader)?
                };
                loop {
                    let symbol = literals.decode(&mut reader)?;
                    match symbol {
                        0..=255 if out.len() >= limit => return Err("more than the entry says it holds".into()),
                        0..=255 => out.push(symbol as u8),
                        256 => break,
                        257..=285 => {
                            let l = (symbol - 257) as usize;
                            let length = LENGTH_BASE[l] as usize + reader.bits(LENGTH_EXTRA[l])? as usize;
                            let d = distances.decode(&mut reader)? as usize;
                            let distance = *DISTANCE_BASE.get(d).ok_or("bad distance")? as usize
                                + reader.bits(DISTANCE_EXTRA[d])? as usize;
                            if distance > out.len() {
                                return Err("distance too far back".into());
                            }
                            if out.len() + length > limit {
                                return Err("more than the entry says it holds".into());
                            }
                            for _ in 0..length {
                                out.push(out[out.len() - distance]);
                            }
                        }
                        _ => return Err("bad symbol".into()),
                    }
                }
            }
            _ => return Err("reserved block type".into()),
        }
        if out.len() > limit {
            return Err("more than the entry says it holds".into());
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

fn dynamic(reader: &mut Reader<'_>) -> Result<(Huffman, Huffman), String> {
    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    let literals = reader.bits(5)? as usize + 257;
    let distances = reader.bits(5)? as usize + 1;
    let code_lengths = reader.bits(4)? as usize + 4;
    let mut lengths = [0u8; 19];
    for &index in ORDER.iter().take(code_lengths) {
        lengths[index] = reader.bits(3)? as u8;
    }
    let code = Huffman::new(&lengths);
    let mut all = Vec::new();
    while all.len() < literals + distances {
        match code.decode(reader)? {
            symbol @ 0..=15 => all.push(symbol as u8),
            16 => {
                let previous = *all.last().ok_or("repeat without a length")?;
                for _ in 0..3 + reader.bits(2)? {
                    all.push(previous);
                }
            }
            17 => all.extend(std::iter::repeat_n(0, 3 + reader.bits(3)? as usize)),
            _ => all.extend(std::iter::repeat_n(0, 11 + reader.bits(7)? as usize)),
        }
    }
    Ok((Huffman::new(&all[..literals]), Huffman::new(&all[literals..literals + distances])))
}
