// SPDX-License-Identifier: MIT
//! Raw deflate (RFC 1951), kernoid's own – for ZIP archives ([`zip`](crate::zip)), SAML's HTTP-Redirect binding and
//! whatever else needs it, without a header or checksum around the stream.
//!
//! Compressing: LZ77 over a window of 32 KiB with hash chains, written as blocks with the fixed Huffman codes (3.2.6) –
//! or as stored blocks (3.2.4) where that is shorter. No dynamic codes: smaller output would cost a good deal more
//! code, and what kernoid compresses is mostly text that the fixed codes already shrink well.
//!
//! Inflating ([`inflate_at_most`]): stored, fixed and dynamic blocks of any writer, with a limit of the output, since
//! the input may come from anyone – a few bytes can inflate to gigabytes.

use std::io::{self, Write};

mod inflate;

pub use inflate::{InflateError, inflate, inflate_at_most};

/// The window: how far back a match may reach.
const WINDOW: usize = 32 * 1024;
/// Input compressed as one block (a stored block holds at most 65 535 bytes).
const BLOCK: usize = 65_535;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
/// How many earlier positions with the same hash are tried.
const MAX_CHAIN: usize = 128;
const HASH_BITS: u32 = 15;

/// Base lengths of the length codes 257…285 (3.2.5) and their extra bits.
const LENGTH_BASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
/// Base distances of the distance codes 0…29 and their extra bits.
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

/// The codes of a canonical Huffman code from its code lengths (RFC 1951, 3.2.2); a length of 0 is no code.
pub(crate) fn canonical_codes(lengths: &[u8]) -> Vec<u16> {
    let max = lengths.iter().copied().max().unwrap_or(0) as usize;
    let mut count = vec![0u16; max + 1];
    for &length in lengths {
        count[length as usize] += 1;
    }
    count[0] = 0;
    let mut next = vec![0u16; max + 2];
    let mut code = 0u16;
    for bits in 1..=max {
        code = (code + count[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|&length| {
            if length == 0 {
                0
            } else {
                let code = next[length as usize];
                next[length as usize] += 1;
                code
            }
        })
        .collect()
}

/// The code lengths of the fixed literal/length code (3.2.6).
pub(crate) fn fixed_literal_lengths() -> [u8; 288] {
    let mut lengths = [0u8; 288];
    for (symbol, length) in lengths.iter_mut().enumerate() {
        *length = match symbol {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    lengths
}

struct FixedCodes {
    /// Literal/length symbol → (code reversed for writing least significant bit first, length).
    literal: [(u16, u8); 288],
}

impl FixedCodes {
    fn new() -> Self {
        let lengths = fixed_literal_lengths();
        let codes = canonical_codes(&lengths);
        let mut literal = [(0u16, 0u8); 288];
        for symbol in 0..288 {
            literal[symbol] = (reverse(codes[symbol], lengths[symbol]), lengths[symbol]);
        }
        FixedCodes { literal }
    }
}

/// `code` of `length` bits in reverse order: Huffman codes are packed starting with their most significant bit.
fn reverse(code: u16, length: u8) -> u16 {
    let mut reversed = 0;
    for bit in 0..length {
        if code & (1 << bit) != 0 {
            reversed |= 1 << (length - 1 - bit);
        }
    }
    reversed
}

/// Bits packed into bytes starting with the least significant bit (3.1.1).
#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    buffer: u64,
    count: u32,
}

impl Bits {
    fn put(&mut self, value: u32, bits: u8) {
        self.buffer |= u64::from(value) << self.count;
        self.count += u32::from(bits);
        while self.count >= 8 {
            self.out.push(self.buffer as u8);
            self.buffer >>= 8;
            self.count -= 8;
        }
    }

    fn align(&mut self) {
        if self.count > 0 {
            self.out.push(self.buffer as u8);
            self.buffer = 0;
            self.count = 0;
        }
    }

    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
}

#[derive(Debug, Clone, Copy)]
enum Token {
    Literal(u8),
    /// Length 3…258, distance 1…32768.
    Match(u16, u16),
}

fn length_code(length: u16) -> (usize, u16) {
    let index = LENGTH_BASE.iter().rposition(|&base| base <= length).unwrap_or(0);
    (index, length - LENGTH_BASE[index])
}

fn distance_code(distance: u16) -> (usize, u16) {
    let index = DISTANCE_BASE.iter().rposition(|&base| base <= distance).unwrap_or(0);
    (index, distance - DISTANCE_BASE[index])
}

fn hash(bytes: &[u8]) -> usize {
    let value = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
    (value.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

/// LZ77 of `data[start..]`, matches reaching back into `data[..start]` (the window kept from before).
fn tokens(data: &[u8], start: usize) -> Vec<Token> {
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut previous = vec![usize::MAX; data.len()];
    let insert = |head: &mut Vec<usize>, previous: &mut Vec<usize>, position: usize| {
        if position + MIN_MATCH <= data.len() {
            let h = hash(&data[position..]);
            previous[position] = head[h];
            head[h] = position;
        }
    };
    for position in start.saturating_sub(WINDOW)..start {
        insert(&mut head, &mut previous, position);
    }
    let mut out = Vec::new();
    let mut position = start;
    while position < data.len() {
        let mut best = (0usize, 0usize);
        if position + MIN_MATCH <= data.len() {
            let limit = (data.len() - position).min(MAX_MATCH);
            let mut candidate = head[hash(&data[position..])];
            let mut chain = 0;
            while candidate != usize::MAX && position - candidate <= WINDOW && chain < MAX_CHAIN {
                let length =
                    data[candidate..].iter().zip(&data[position..position + limit]).take_while(|(a, b)| a == b).count();
                if length > best.0 {
                    best = (length, position - candidate);
                    if length == limit {
                        break;
                    }
                }
                candidate = previous[candidate];
                chain += 1;
            }
        }
        if best.0 >= MIN_MATCH {
            out.push(Token::Match(best.0 as u16, best.1 as u16));
            for p in position..position + best.0 {
                insert(&mut head, &mut previous, p);
            }
            position += best.0;
        } else {
            out.push(Token::Literal(data[position]));
            insert(&mut head, &mut previous, position);
            position += 1;
        }
    }
    out
}

/// A deflate stream written to `W` as input arrives; [`finish`](Deflater::finish) ends it.
pub struct Deflater<W: Write> {
    out: W,
    codes: FixedCodes,
    bits: Bits,
    /// The window kept from earlier blocks, then the input not yet compressed.
    data: Vec<u8>,
    /// Where the input not yet compressed starts in `data`.
    pending: usize,
    /// Bytes written to `out`.
    written: u64,
}

impl<W: Write> std::fmt::Debug for Deflater<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deflater").field("written", &self.written).finish_non_exhaustive()
    }
}

impl<W: Write> Deflater<W> {
    /// A deflater writing to `out`.
    pub fn new(out: W) -> Self {
        Deflater { out, codes: FixedCodes::new(), bits: Bits::default(), data: Vec::new(), pending: 0, written: 0 }
    }

    /// Bytes of compressed output so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    fn block(&mut self, end: usize, last: bool) -> io::Result<()> {
        let input = &self.data[self.pending..end];
        let tokens = tokens(&self.data[..end], self.pending);
        let fixed_bits: u64 = 3
            + tokens
                .iter()
                .map(|token| match *token {
                    Token::Literal(byte) => u64::from(self.codes.literal[byte as usize].1),
                    Token::Match(length, distance) => {
                        let (l, _) = length_code(length);
                        let (d, _) = distance_code(distance);
                        u64::from(self.codes.literal[257 + l].1)
                            + u64::from(LENGTH_EXTRA[l])
                            + 5
                            + u64::from(DISTANCE_EXTRA[d])
                    }
                })
                .sum::<u64>()
            + 7;
        // A stored block: 3 bits, up to 7 of padding, LEN and NLEN, the bytes.
        let stored_bits = 3 + 7 + 32 + 8 * input.len() as u64;
        let last_bit = u32::from(last);
        if stored_bits < fixed_bits {
            self.bits.put(last_bit, 1);
            self.bits.put(0b00, 2);
            self.bits.align();
            let length = input.len() as u16;
            self.bits.out.extend_from_slice(&length.to_le_bytes());
            self.bits.out.extend_from_slice(&(!length).to_le_bytes());
            self.bits.out.extend_from_slice(input);
        } else {
            self.bits.put(last_bit, 1);
            self.bits.put(0b01, 2);
            for token in tokens {
                match token {
                    Token::Literal(byte) => {
                        let (code, length) = self.codes.literal[byte as usize];
                        self.bits.put(u32::from(code), length);
                    }
                    Token::Match(length, distance) => {
                        let (l, extra) = length_code(length);
                        let (code, bits) = self.codes.literal[257 + l];
                        self.bits.put(u32::from(code), bits);
                        self.bits.put(u32::from(extra), LENGTH_EXTRA[l]);
                        let (d, extra) = distance_code(distance);
                        self.bits.put(u32::from(reverse(d as u16, 5)), 5);
                        self.bits.put(u32::from(extra), DISTANCE_EXTRA[d]);
                    }
                }
            }
            let (code, length) = self.codes.literal[256];
            self.bits.put(u32::from(code), length);
        }
        if last {
            self.bits.align();
        }
        let bytes = self.bits.take();
        self.out.write_all(&bytes)?;
        self.written += bytes.len() as u64;
        // Keep the last window for the next block's matches.
        let keep_from = end.saturating_sub(WINDOW);
        self.data.drain(..keep_from);
        self.pending = end - keep_from;
        Ok(())
    }

    /// Compresses `bytes`; a block is written once more input follows it.
    pub fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let room = BLOCK + 1 - (self.data.len() - self.pending);
            let take = room.min(bytes.len());
            self.data.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.data.len() - self.pending > BLOCK {
                self.block(self.pending + BLOCK, false)?;
            }
        }
        Ok(())
    }

    /// Writes the last block and gives the writer back.
    pub fn finish(mut self) -> io::Result<W> {
        let end = self.data.len();
        self.block(end, true)?;
        Ok(self.out)
    }
}

#[cfg(feature = "zip")]
impl Deflater<Vec<u8>> {
    /// The output so far, taken out: for a writer that passes it on itself.
    pub(crate) fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
}

/// `bytes` compressed in one go.
pub fn deflate(bytes: &[u8]) -> Vec<u8> {
    let mut deflater = Deflater::new(Vec::new());
    deflater.write_all(bytes).and_then(|()| deflater.finish()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_codes_as_in_rfc_1951() {
        // RFC 1951, 3.2.2: lengths (3, 3, 3, 3, 3, 2, 4, 4) for A…H give these codes.
        let codes = canonical_codes(&[3, 3, 3, 3, 3, 2, 4, 4]);
        assert_eq!(codes, [0b010, 0b011, 0b100, 0b101, 0b110, 0b00, 0b1110, 0b1111]);
        // 3.2.6: the fixed literal/length code.
        let fixed = canonical_codes(&fixed_literal_lengths());
        assert_eq!((fixed[0], fixed[143]), (0b0011_0000, 0b1011_1111));
        assert_eq!((fixed[144], fixed[255]), (0b1_1001_0000, 0b1_1111_1111));
        assert_eq!((fixed[256], fixed[279]), (0b000_0000, 0b001_0111));
        assert_eq!((fixed[280], fixed[287]), (0b1100_0000, 0b1100_0111));
    }

    #[test]
    fn length_and_distance_codes() {
        assert_eq!(length_code(3), (0, 0));
        assert_eq!(length_code(12), (8, 1));
        assert_eq!(length_code(257), (27, 30));
        assert_eq!(length_code(258), (28, 0));
        assert_eq!(distance_code(1), (0, 0));
        assert_eq!(distance_code(6), (4, 1));
        assert_eq!(distance_code(32768), (29, 8191));
    }

    /// A little random generator (xorshift), so that the tests need no dependency.
    fn noise(seed: u64, length: usize) -> Vec<u8> {
        let mut state = seed | 1;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    #[test]
    fn round_trips() {
        let text = "Ein Konto, ein Postfach, ein Kalender. ".repeat(5000).into_bytes();
        let mut inputs = vec![Vec::new(), b"a".to_vec(), b"abcabcabcabcabc".to_vec(), text.clone()];
        for seed in 1..6 {
            inputs.push(noise(seed, 70_000 + seed as usize * 13));
        }
        // Random bytes from a small alphabet: many short matches across block borders.
        inputs.push(noise(9, 300_000).into_iter().map(|b| b'a' + b % 4).collect());
        for input in inputs {
            let compressed = deflate(&input);
            assert_eq!(inflate(&compressed).unwrap(), input, "length {}", input.len());
        }
        // Text shrinks; noise is stored and grows by a few bytes per block only.
        assert!(deflate(&text).len() < text.len() / 20);
        let random = noise(3, 200_000);
        assert!(deflate(&random).len() < random.len() + 100);
    }

    #[test]
    fn input_in_pieces_gives_the_same_stream() {
        let input = "Mail, Dateien, Termine – ".repeat(20_000).into_bytes();
        let mut deflater = Deflater::new(Vec::new());
        for piece in input.chunks(7_777) {
            deflater.write_all(piece).unwrap();
        }
        let pieces = deflater.finish().unwrap();
        assert_eq!(pieces, deflate(&input));
        assert_eq!(inflate(&pieces).unwrap(), input);
    }

    #[test]
    fn python_reads_it() {
        // zlib's inflate as a second reader, when Python is there.
        let Ok(python) = which("python3") else { return };
        let input = "kernoid erasable v1 ".repeat(3000).into_bytes();
        let mixed: Vec<u8> = input.iter().copied().chain(noise(4, 80_000)).collect();
        for data in [input, mixed] {
            let compressed = deflate(&data);
            let mut child = std::process::Command::new(&python)
                .args([
                    "-I",
                    "-c",
                    "import sys, zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read(), -15))",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            let writer = std::thread::spawn(move || stdin.write_all(&compressed));
            let output = child.wait_with_output().unwrap();
            writer.join().unwrap().unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, data);
        }
    }

    fn which(program: &str) -> Result<std::path::PathBuf, ()> {
        let path = std::env::var_os("PATH").ok_or(())?;
        std::env::split_paths(&path).map(|dir| dir.join(program)).find(|candidate| candidate.is_file()).ok_or(())
    }
}
