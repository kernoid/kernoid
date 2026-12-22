// SPDX-License-Identifier: MIT
//! CBOR (RFC 8949), kernoid's own: a strict decoder and an encoder in the deterministic form.
//!
//! **Decoding** takes only definite lengths, at most [`Options::depth`] levels deep and nothing longer than what is
//! left of the input; map keys are unique, text is UTF-8, nothing may follow the item ([`decode`]). By default –
//! WebAuthn's profile ([`Options::WEBAUTHN`]): what authenticators send, the attestation object, the COSE key and the
//! extensions in the authenticator data – tags and floats are refused, as WebAuthn's structures have none. Other
//! profiles ([`decode_with`]) allow tags and floats (ISO mdoc, COSE) and can require the deterministic encoding of
//! section 4.2.1: preferred (shortest) heads and floats, map keys in the bytewise order of their encodings.
//!
//! **Encoding** ([`encode`]) always writes the deterministic form of section 4.2.1: shortest heads, definite lengths,
//! map keys sorted by their encodings, floats in the shortest of half, single and double precision that keeps their
//! value (NaN as `f97e00`).

/// A decoded item.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// An integer, unsigned (major type 0) or negative (1): from -2⁶⁴ to 2⁶⁴ - 1.
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Pairs in the order they came; keys are unique.
    Map(Vec<(Value, Value)>),
    /// A tagged item (major type 6) – only where the profile allows tags.
    Tag(u64, Box<Value>),
    /// A floating-point number of half, single or double precision – only where the profile allows floats.
    Float(f64),
    Bool(bool),
    Null,
}

/// Why CBOR did not decode or encode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid CBOR: {}", self.0)
    }
}

impl std::error::Error for Invalid {}

/// What a decoder accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Tags (major type 6).
    pub tags: bool,
    /// Floats of half, single and double precision.
    pub floats: bool,
    /// Only the deterministic encoding (RFC 8949, 4.2.1): shortest heads and floats, map keys in order.
    pub deterministic: bool,
    /// How deep arrays, maps and tags may nest.
    pub depth: usize,
}

impl Options {
    /// WebAuthn's profile: no tags, no floats, encodings as authenticators write them, 16 levels.
    pub const WEBAUTHN: Options = Options { tags: false, floats: false, deterministic: false, depth: 16 };
    /// Everything this decoder knows, any (definite) encoding, 32 levels.
    pub const ALL: Options = Options { tags: true, floats: true, deterministic: false, depth: 32 };
    /// Everything this decoder knows, only in the deterministic encoding, 32 levels.
    pub const DETERMINISTIC: Options = Options { tags: true, floats: true, deterministic: true, depth: 32 };
}

impl Default for Options {
    fn default() -> Self {
        Self::WEBAUTHN
    }
}

impl Value {
    /// The value of `key` in a map.
    pub fn get(&self, key: &Value) -> Option<&Value> {
        match self {
            Value::Map(pairs) => pairs.iter().find(|(own, _)| own == key).map(|(_, value)| value),
            _ => None,
        }
    }

    /// The value of the text key `key` in a map.
    pub fn text_key(&self, key: &str) -> Option<&Value> {
        self.get(&Value::Text(key.to_owned()))
    }

    /// The value of the integer key `key` in a map (COSE's labels).
    pub fn int_key(&self, key: i128) -> Option<&Value> {
        self.get(&Value::Int(key))
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Value::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }
}

/// Decodes exactly one item filling `input`, in WebAuthn's profile.
pub fn decode(input: &[u8]) -> Result<Value, Invalid> {
    decode_with(input, &Options::WEBAUTHN)
}

/// Decodes the item at the start of `input` in WebAuthn's profile; returns it and how many bytes it took.
pub fn decode_prefix(input: &[u8]) -> Result<(Value, usize), Invalid> {
    decode_prefix_with(input, &Options::WEBAUTHN)
}

/// Decodes exactly one item filling `input`, as `options` allow.
pub fn decode_with(input: &[u8], options: &Options) -> Result<Value, Invalid> {
    let (value, used) = decode_prefix_with(input, options)?;
    if used != input.len() {
        return Err(Invalid("bytes after the item"));
    }
    Ok(value)
}

/// Decodes the item at the start of `input` as `options` allow; returns it and how many bytes it took.
pub fn decode_prefix_with(input: &[u8], options: &Options) -> Result<(Value, usize), Invalid> {
    let mut reader = Reader { input, at: 0, options };
    let value = reader.item(0)?;
    Ok((value, reader.at))
}

/// How many elements memory is set aside for before they are read: a head of a few bytes may announce as many as there
/// are bytes left, at every level anew.
const RESERVED: usize = 32;

struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    options: &'a Options,
}

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], Invalid> {
        let end = self.at.checked_add(count).filter(|end| *end <= self.input.len()).ok_or(Invalid("truncated"))?;
        let bytes = &self.input[self.at..end];
        self.at = end;
        Ok(bytes)
    }

    /// The argument of a head (RFC 8949, 3): the value, or a length.
    fn argument(&mut self, info: u8) -> Result<u64, Invalid> {
        let size = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            31 => return Err(Invalid("indefinite length")),
            _ => return Err(Invalid("reserved additional information")),
        };
        let bytes = self.take(size)?;
        let value = bytes.iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
        if self.options.deterministic && head_size(value) != size {
            return Err(Invalid("not the shortest head"));
        }
        Ok(value)
    }

    /// A length, which cannot exceed what is left of the input (each element takes at least a byte).
    fn length(&mut self, info: u8) -> Result<usize, Invalid> {
        let length = self.argument(info)?;
        usize::try_from(length)
            .ok()
            .filter(|length| *length <= self.input.len() - self.at)
            .ok_or(Invalid("longer than the input"))
    }

    fn item(&mut self, depth: usize) -> Result<Value, Invalid> {
        if depth > self.options.depth {
            return Err(Invalid("nested too deep"));
        }
        let start = self.at;
        let head = *self.take(1)?.first().expect("one byte");
        let (major, info) = (head >> 5, head & 0x1f);
        Ok(match major {
            0 => Value::Int(i128::from(self.argument(info)?)),
            1 => Value::Int(-1 - i128::from(self.argument(info)?)),
            2 => {
                let length = self.length(info)?;
                Value::Bytes(self.take(length)?.to_vec())
            }
            3 => {
                let length = self.length(info)?;
                let text = std::str::from_utf8(self.take(length)?).map_err(|_| Invalid("text is not UTF-8"))?;
                Value::Text(text.to_owned())
            }
            4 => {
                let length = self.length(info)?;
                let mut items = Vec::with_capacity(length.min(RESERVED));
                for _ in 0..length {
                    items.push(self.item(depth + 1)?);
                }
                Value::Array(items)
            }
            5 => {
                let length = self.length(info)?;
                let mut pairs: Vec<(Value, Value)> = Vec::with_capacity(length.min(RESERVED));
                // The keys as they are written deterministically, where there are many.
                let mut keys = std::collections::HashSet::new();
                let mut previous: Option<&[u8]> = None;
                for _ in 0..length {
                    let key_start = self.at;
                    let key = self.item(depth + 1)?;
                    let twice = if length <= RESERVED {
                        pairs.iter().any(|(own, _)| *own == key)
                    } else {
                        !keys.insert(encode(&key)?)
                    };
                    if twice {
                        return Err(Invalid("a key twice in a map"));
                    }
                    if self.options.deterministic {
                        let encoded = &self.input[key_start..self.at];
                        if previous.is_some_and(|previous| previous >= encoded) {
                            return Err(Invalid("map keys out of order"));
                        }
                        previous = Some(encoded);
                    }
                    let value = self.item(depth + 1)?;
                    pairs.push((key, value));
                }
                Value::Map(pairs)
            }
            6 if self.options.tags => {
                let tag = self.argument(info)?;
                Value::Tag(tag, Box::new(self.item(depth + 1)?))
            }
            6 => return Err(Invalid("tags are not used here")),
            _ => match info {
                20 => Value::Bool(false),
                21 => Value::Bool(true),
                22 => Value::Null,
                25..=27 if self.options.floats => {
                    let bytes = self.take(1 << (info - 24))?;
                    let float = match *bytes {
                        [a, b] => half_to_f64(u16::from_be_bytes([a, b])),
                        [a, b, c, d] => f64::from(f32::from_be_bytes([a, b, c, d])),
                        _ => f64::from_be_bytes(bytes.try_into().expect("eight bytes")),
                    };
                    let value = Value::Float(float);
                    if self.options.deterministic && encode(&value)? != self.input[start..self.at] {
                        return Err(Invalid("not the shortest float"));
                    }
                    value
                }
                25..=27 => return Err(Invalid("floats are not used here")),
                24 | 28..=31 => return Err(Invalid("reserved additional information")),
                _ => return Err(Invalid("simple values other than false, true and null are not used here")),
            },
        })
    }
}

/// How many bytes follow a head with `argument` in the shortest form.
fn head_size(argument: u64) -> usize {
    match argument {
        0..=23 => 0,
        24..=0xff => 1,
        0x100..=0xffff => 2,
        0x1_0000..=0xffff_ffff => 4,
        _ => 8,
    }
}

/// Encodes `value` deterministically (RFC 8949, 4.2.1). Fails for integers outside -2⁶⁴ … 2⁶⁴ - 1 and for a map
/// with a key twice.
pub fn encode(value: &Value) -> Result<Vec<u8>, Invalid> {
    let mut out = Vec::new();
    write(value, &mut out)?;
    Ok(out)
}

fn head(major: u8, argument: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    match head_size(argument) {
        0 => out.push(major | argument as u8),
        1 => out.extend([major | 24, argument as u8]),
        2 => {
            out.push(major | 25);
            out.extend((argument as u16).to_be_bytes());
        }
        4 => {
            out.push(major | 26);
            out.extend((argument as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend(argument.to_be_bytes());
        }
    }
}

fn write(value: &Value, out: &mut Vec<u8>) -> Result<(), Invalid> {
    match value {
        Value::Int(value) if *value >= 0 => {
            head(0, u64::try_from(*value).map_err(|_| Invalid("an integer beyond 64 bits"))?, out)
        }
        Value::Int(value) => {
            head(1, u64::try_from(-1 - *value).map_err(|_| Invalid("an integer beyond 64 bits"))?, out)
        }
        Value::Bytes(bytes) => {
            head(2, bytes.len() as u64, out);
            out.extend(bytes);
        }
        Value::Text(text) => {
            head(3, text.len() as u64, out);
            out.extend(text.as_bytes());
        }
        Value::Array(items) => {
            head(4, items.len() as u64, out);
            for item in items {
                write(item, out)?;
            }
        }
        Value::Map(pairs) => {
            let mut encoded = Vec::with_capacity(pairs.len());
            for (key, value) in pairs {
                encoded.push((encode(key)?, encode(value)?));
            }
            encoded.sort();
            if encoded.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err(Invalid("a key twice in a map"));
            }
            head(5, pairs.len() as u64, out);
            for (key, value) in encoded {
                out.extend(key);
                out.extend(value);
            }
        }
        Value::Tag(tag, item) => {
            head(6, *tag, out);
            write(item, out)?;
        }
        Value::Float(float) => write_float(*float, out),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
    Ok(())
}

/// A float in the shortest of the three precisions that holds it exactly; NaN as half precision `0x7e00`.
fn write_float(float: f64, out: &mut Vec<u8>) {
    if float.is_nan() {
        out.extend([0xf9, 0x7e, 0x00]);
        return;
    }
    let single = float as f32;
    if f64::from(single) != float {
        out.push(0xfb);
        out.extend(float.to_bits().to_be_bytes());
        return;
    }
    match f32_to_half(single) {
        Some(half) => {
            out.push(0xf9);
            out.extend(half.to_be_bytes());
        }
        None => {
            out.push(0xfa);
            out.extend(single.to_bits().to_be_bytes());
        }
    }
}

/// A half-precision float (IEEE 754 binary16) as `f64`.
fn half_to_f64(half: u16) -> f64 {
    let sign = if half & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exponent = i32::from((half >> 10) & 0x1f);
    let fraction = f64::from(half & 0x3ff);
    sign * match exponent {
        0 => fraction * 2f64.powi(-24),
        31 if fraction == 0.0 => f64::INFINITY,
        31 => f64::NAN,
        _ => (1.0 + fraction / 1024.0) * 2f64.powi(exponent - 15),
    }
}

/// `single` as half precision, if it holds it exactly.
fn f32_to_half(single: f32) -> Option<u16> {
    let bits = single.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exponent = ((bits >> 23) & 0xff) as i32;
    let fraction = bits & 0x7f_ffff;
    if exponent == 0xff {
        // Infinities (NaN is written before).
        return (fraction == 0).then_some(sign | 0x7c00);
    }
    if exponent == 0 && fraction == 0 {
        return Some(sign);
    }
    if exponent == 0 {
        return None; // subnormal singles are far below half precision's range
    }
    let unbiased = exponent - 127;
    if (-14..=15).contains(&unbiased) {
        // Normal in half precision: 10 bits of fraction must hold it.
        (fraction & 0x1fff == 0).then(|| sign | (((unbiased + 15) as u16) << 10) | (fraction >> 13) as u16)
    } else if (-24..-14).contains(&unbiased) {
        // Subnormal in half precision: the significand with its leading one, shifted.
        let significand = fraction | 0x80_0000;
        let shift = 13 + (-14 - unbiased) as u32;
        (significand & ((1 << shift) - 1) == 0).then(|| sign | (significand >> shift) as u16)
    } else {
        None
    }
}
