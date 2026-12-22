// SPDX-License-Identifier: MIT
//! Punycode (RFC 3492), kernoid's own: the bootstring parameters of section 5, decoding (6.2) and encoding (6.3) with
//! the overflow checks of 6.4. Digits are read in either case and written in lower case; basic code points keep
//! their case. Without the `xn--` prefix – that is IDNA's.

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

/// Why Punycode did not decode or encode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid Punycode: {}", self.0)
    }
}

impl std::error::Error for Invalid {}

fn adapt(mut delta: u32, points: u32, first: bool) -> u32 {
    delta /= if first { DAMP } else { 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (BASE - TMIN + 1) * delta / (delta + SKEW)
}

fn threshold(k: u32, bias: u32) -> u32 {
    if k <= bias {
        TMIN
    } else if k >= bias + TMAX {
        TMAX
    } else {
        k - bias
    }
}

fn digit_value(byte: u8) -> Option<u32> {
    match byte {
        b'a'..=b'z' => Some(u32::from(byte - b'a')),
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 26),
        _ => None,
    }
}

fn digit(value: u32) -> char {
    match value {
        0..=25 => char::from(b'a' + value as u8),
        _ => char::from(b'0' + (value - 26) as u8),
    }
}

/// The longest label read or written, in code points. Decoding inserts each code point at its place and encoding passes
/// over the label for every different one, so the work grows with the square; a label of DNS has 63 octets.
pub const MAX_LABEL: usize = 1000;

/// `input` decoded: the basic code points before the last `-`, then the others inserted where their deltas say.
pub fn decode(input: &str) -> Result<String, Invalid> {
    let bytes = input.as_bytes();
    if bytes.len() > MAX_LABEL {
        return Err(Invalid("too long"));
    }
    let (basic, digits) = match bytes.iter().rposition(|&b| b == b'-') {
        Some(at) if at > 0 => (&bytes[..at], &bytes[at + 1..]),
        _ => (&bytes[..0], bytes),
    };
    if !basic.is_ascii() {
        return Err(Invalid("a code point that is not basic"));
    }
    let mut output: Vec<char> = basic.iter().map(|&b| char::from(b)).collect();
    let (mut n, mut i, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
    let mut at = 0;
    while at < digits.len() {
        let old_i = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let byte = *digits.get(at).ok_or(Invalid("truncated"))?;
            at += 1;
            let value = digit_value(byte).ok_or(Invalid("a character that is no digit"))?;
            i = value.checked_mul(w).and_then(|step| i.checked_add(step)).ok_or(Invalid("overflow"))?;
            let t = threshold(k, bias);
            if value < t {
                break;
            }
            w = w.checked_mul(BASE - t).ok_or(Invalid("overflow"))?;
            k += BASE;
        }
        let points = output.len() as u32 + 1;
        bias = adapt(i - old_i, points, old_i == 0);
        n = n.checked_add(i / points).ok_or(Invalid("overflow"))?;
        i %= points;
        // At least U+0080: `n` starts there and only grows.
        let c = char::from_u32(n).ok_or(Invalid("not a character"))?;
        output.insert(i as usize, c);
        i += 1;
    }
    Ok(output.into_iter().collect())
}

/// `input` encoded: its basic code points, a `-` if there are any, then the deltas of the others.
pub fn encode(input: &str) -> Result<String, Invalid> {
    if input.chars().nth(MAX_LABEL).is_some() {
        return Err(Invalid("too long"));
    }
    let input: Vec<u32> = input.chars().map(u32::from).collect();
    let mut output: String = input.iter().filter(|&&c| c < 0x80).map(|&c| char::from(c as u8)).collect();
    let basic = output.len() as u32;
    let mut handled = basic;
    if basic > 0 {
        output.push('-');
    }
    let (mut n, mut delta, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
    let total = u32::try_from(input.len()).map_err(|_| Invalid("overflow"))?;
    while handled < total {
        let m = input.iter().copied().filter(|&c| c >= n).min().expect("a code point not yet handled");
        delta = (m - n).checked_mul(handled + 1).and_then(|step| delta.checked_add(step)).ok_or(Invalid("overflow"))?;
        n = m;
        for &c in &input {
            if c < n {
                delta = delta.checked_add(1).ok_or(Invalid("overflow"))?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = threshold(k, bias);
                    if q < t {
                        break;
                    }
                    output.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both directions take time that grows with the square: a label of a mebibyte would keep a processor busy.
    #[test]
    fn long_labels_are_refused() {
        let different: String = (0x4E00..0x4E00 + MAX_LABEL as u32).filter_map(char::from_u32).collect();
        assert!(encode(&different).is_ok());
        assert_eq!(encode(&format!("{different}ä")), Err(Invalid("too long")));
        assert_eq!(decode(&"a".repeat(MAX_LABEL + 1)), Err(Invalid("too long")));
    }
}
