// SPDX-License-Identifier: MIT
//! Quoted-printable (RFC 2045, 6.7) and the `Q` encoding of encoded words (RFC 2047, 4.2) – kernoid's one
//! implementation, which kernoid-mime (transfer encodings, encoded words) and kernoid-pim (vCard 2.1's values) use.
//!
//! - [`decode`] reads leniently, as mail and vCards are found: `=XX` in either case, soft line breaks with white space
//!   after the `=`, a `=` that starts neither kept as it is, a `=` at the very end dropped. It never fails.
//! - [`decode_strict`] reads only what RFC 2045 allows and says why it refuses the rest.
//! - [`encode`] writes text with lines of at most 76 characters and CRLF line breaks.
//! - [`decode_q`] and [`encode_q`] are the `Q` encoding: `_` for a space.
//!
//! What kernoid-mime stores and answers depends on these functions byte for byte – change them only with a test of
//! the message that needed it.

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Quoted-printable read leniently: `=XX` in either case, soft line breaks (`=` at the end of a line, white space
/// after it allowed); a `=` that starts neither stays as it is.
pub fn decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b != b'=' {
            out.push(b);
            i += 1;
            continue;
        }
        if let (Some(high), Some(low)) =
            (input.get(i + 1).and_then(|&b| hex(b)), input.get(i + 2).and_then(|&b| hex(b)))
        {
            out.push(high << 4 | low);
            i += 3;
            continue;
        }
        // A soft line break: `=`, optional white space, the line's end (or the end of the input).
        let mut j = i + 1;
        while matches!(input.get(j), Some(b' ' | b'\t')) {
            j += 1;
        }
        match input.get(j) {
            Some(b'\r') if input.get(j + 1) == Some(&b'\n') => i = j + 2,
            Some(b'\n') => i = j + 1,
            None => i = j,
            _ => {
                out.push(b'=');
                i += 1;
            }
        }
    }
    out
}

/// Why quoted-printable did not read strictly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid quoted-printable: {}", self.0)
    }
}

impl std::error::Error for Invalid {}

/// Quoted-printable read as RFC 2045, 6.7 writes it: `=XX` with upper-case digits, a soft line break as `=`, white
/// space the transport may have added, and the line's end; literally only printable ASCII but `=`, spaces and tabs
/// – not at a line's end –, lines of at most 76 characters. Line breaks are CRLF or LF and stay as written.
pub fn decode_strict(input: &[u8]) -> Result<Vec<u8>, Invalid> {
    let mut out = Vec::with_capacity(input.len());
    for (line, ending) in lines(input) {
        if line.len() > 76 {
            return Err(Invalid("a line longer than 76 characters"));
        }
        let mut soft = false;
        let mut i = 0;
        while i < line.len() {
            match line[i] {
                b'=' => {
                    let rest = &line[i + 1..];
                    if rest.iter().all(|b| matches!(b, b' ' | b'\t')) {
                        if ending.is_empty() {
                            return Err(Invalid("a soft line break at the end"));
                        }
                        soft = true;
                        break;
                    }
                    match rest {
                        [high @ (b'0'..=b'9' | b'A'..=b'F'), low @ (b'0'..=b'9' | b'A'..=b'F'), ..] => {
                            out.push(hex(*high).expect("a digit") << 4 | hex(*low).expect("a digit"));
                            i += 3;
                            continue;
                        }
                        [b'a'..=b'f', ..] | [_, b'a'..=b'f', ..] => return Err(Invalid("lower-case hexadecimal")),
                        _ => return Err(Invalid("a `=` that is neither a code nor a soft line break")),
                    }
                }
                b' ' | b'\t' if line[i..].iter().all(|b| matches!(b, b' ' | b'\t')) => {
                    return Err(Invalid("white space at the end of a line"));
                }
                b'\r' => return Err(Invalid("a carriage return without a line feed")),
                b'!'..=b'~' | b' ' | b'\t' => out.push(line[i]),
                _ => return Err(Invalid("a character that must be encoded")),
            }
            i += 1;
        }
        if !soft {
            out.extend_from_slice(ending);
        }
    }
    Ok(out)
}

/// The lines of `input` with their endings (CRLF, LF, or nothing at the end).
fn lines(input: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut rest = input;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (line, ending, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(at) if at > 0 && rest[at - 1] == b'\r' => (&rest[..at - 1], &rest[at - 1..=at], &rest[at + 1..]),
            Some(at) => (&rest[..at], &rest[at..=at], &rest[at + 1..]),
            None => (rest, &rest[rest.len()..], &rest[rest.len()..]),
        };
        rest = next;
        Some((line, ending))
    })
}

/// Text as quoted-printable with lines of at most 76 characters; line breaks (CRLF or LF) become CRLF.
pub fn encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 8);
    let mut lines = input.split(|&b| b == b'\n').peekable();
    while let Some(line) = lines.next() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let last_line = lines.peek().is_none();
        let mut length = 0;
        for (i, &b) in line.iter().enumerate() {
            let at_end = i + 1 == line.len();
            let plain = (b'!'..=b'~').contains(&b) && b != b'=' || (matches!(b, b' ' | b'\t') && !at_end);
            let piece = if plain { (b as char).to_string() } else { format!("={b:02X}") };
            if length + piece.len() > 75 {
                out.push_str("=\r\n");
                length = 0;
            }
            out.push_str(&piece);
            length += piece.len();
        }
        if !last_line {
            out.push_str("\r\n");
        }
    }
    out
}

/// The `Q` encoding of encoded words (RFC 2047, 4.2) read leniently: quoted-printable with `_` for a space; a `=`
/// that starts no code stays as it is.
pub fn decode_q(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'_' => out.push(b' '),
            b'=' => {
                if let (Some(high), Some(low)) =
                    (input.get(i + 1).and_then(|&b| hex(b)), input.get(i + 2).and_then(|&b| hex(b)))
                {
                    out.push(high << 4 | low);
                    i += 3;
                    continue;
                }
                out.push(b'=');
            }
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// `input` in the `Q` encoding, safe in any place of a header (RFC 2047, 5 (3)): letters, digits and `!*+-/` as
/// they are, `_` for a space, `=XX` for everything else. Without the `=?charset?Q?` around it.
pub fn encode_q(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        match b {
            b' ' => out.push('_'),
            b if b.is_ascii_alphanumeric() || b"!*+-/".contains(&b) => out.push(b as char),
            b => out.push_str(&format!("={b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_printable_both_ways() {
        assert_eq!(decode(b"Gr=C3=BC=c3=9fe"), "Grüße".as_bytes());
        assert_eq!(decode(b"soft=\r\nbreak= \r\nend=\nx"), b"softbreakendx");
        assert_eq!(decode(b"a=ZZb=3"), b"a=ZZb=3");
        assert_eq!(decode(b"end="), b"end");
        assert_eq!(decode_q(b"Gr=C3=BC=C3=9Fe_dich"), "Grüße dich".as_bytes());
        let text = "Grüße aus Köln, a = b \r\nnext line\r\n".repeat(5);
        let encoded = encode(text.as_bytes());
        assert!(encoded.lines().all(|line| line.len() <= 76), "{encoded}");
        assert!(encoded.contains("b=20\r\n"), "trailing space is encoded: {encoded}");
        assert_eq!(decode(encoded.as_bytes()), text.as_bytes());
        assert_eq!(decode_strict(encoded.as_bytes()).unwrap(), text.as_bytes());
        let long = b"x".repeat(300);
        assert_eq!(decode(encode(&long).as_bytes()), long);
        assert_eq!(decode_strict(encode(&long).as_bytes()).unwrap(), long);
        // Every octet but the line breaks, which `encode` writes as CRLF.
        let binary: Vec<u8> = (0..=255).filter(|b| !matches!(b, b'\r' | b'\n')).collect();
        assert_eq!(decode_strict(encode(&binary).as_bytes()).unwrap(), binary);
    }

    /// RFC 2045, 6.7, rule 5's example.
    #[test]
    fn the_rfcs_soft_line_breaks() {
        let encoded = b"Now's the time =\r\nfor all folk to come=\r\n to the aid of their country.";
        let text = b"Now's the time for all folk to come to the aid of their country.";
        assert_eq!(decode(encoded), text);
        assert_eq!(decode_strict(encoded).unwrap(), text);
        // Transport padding after the `=`, and hard line breaks kept as written.
        assert_eq!(decode_strict(b"a= \t\r\nb\r\nc\nd").unwrap(), b"ab\r\nc\nd");
    }

    /// RFC 2045, 6.7, rule 3: white space at the end of an encoded line may have been added by a transport and must
    /// be ignored – so `=` followed by spaces or tabs before the line break is still a soft line break.
    #[test]
    fn white_space_after_a_soft_line_break_is_ignored() {
        for encoded in [&b"one= \r\ntwo"[..], b"one=\t\r\ntwo", b"one= \t \ntwo", b"one=\r\ntwo"] {
            assert_eq!(decode(encoded), b"onetwo", "{:?}", String::from_utf8_lossy(encoded));
            assert_eq!(decode_strict(encoded).unwrap(), b"onetwo", "{:?}", String::from_utf8_lossy(encoded));
        }
        // Lenient: padding after a `=` at the very end is dropped with it; strict: no soft line break at the end.
        assert_eq!(decode(b"end= \t"), b"end");
        assert_eq!(decode_strict(b"end= \t"), Err(Invalid("a soft line break at the end")));
        // White space inside a line is content, before the soft break too.
        assert_eq!(decode(b"a b =\r\nc"), b"a b c");
        assert_eq!(decode_strict(b"a b =\r\nc").unwrap(), b"a b c");
    }

    /// RFC 2045, 6.7, rule 3: an encoder never leaves white space at the end of an encoded line – neither after the
    /// `=` of a soft line break nor before a hard one; spaces where a line is cut stay before the `=`.
    #[test]
    fn encoding_leaves_no_white_space_at_a_line_end() {
        let mut inputs: Vec<Vec<u8>> = Vec::new();
        for at in 70..80 {
            // A space or tab exactly where `encode` cuts the line, and at a hard line's end.
            for blank in [b' ', b'\t'] {
                let mut text = b"x".repeat(at);
                text.push(blank);
                text.extend_from_slice(b"y\r\nz");
                text.push(blank);
                text.extend_from_slice(b"\r\n");
                text.extend(std::iter::repeat_n(blank, 200));
                inputs.push(text);
            }
        }
        inputs.push("Grüße aus Köln ".repeat(40).into_bytes());
        for text in inputs {
            let encoded = encode(&text);
            for line in encoded.split("\r\n") {
                assert!(!line.ends_with([' ', '\t']), "white space at a line's end: {line:?}");
                assert!(line.len() <= 76, "{line:?}");
            }
            let back: Vec<u8> = text
                .split(|&b| b == b'\n')
                .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
                .collect::<Vec<_>>()
                .join(&b"\r\n"[..]);
            assert_eq!(decode_strict(encoded.as_bytes()).unwrap(), back);
        }
    }

    #[test]
    fn the_q_encoding_both_ways() {
        assert_eq!(encode_q("Grüße dich!".as_bytes()), "Gr=C3=BC=C3=9Fe_dich!");
        assert_eq!(encode_q(b"a_b=c?d"), "a=5Fb=3Dc=3Fd");
        for text in ["Grüße dich", "a_b=c?d", "=?x?=", ""] {
            assert_eq!(decode_q(encode_q(text.as_bytes()).as_bytes()), text.as_bytes());
        }
    }

    #[test]
    fn strict_reading_refuses_what_rfc_2045_does_not_allow() {
        for (encoded, why) in [
            (&b"a=ZZ"[..], "a `=` that is neither a code nor a soft line break"),
            (b"a=3", "a `=` that is neither a code nor a soft line break"),
            (b"a=3=", "a `=` that is neither a code nor a soft line break"),
            (b"Gr=c3=bc", "lower-case hexadecimal"),
            (b"Gr=Cc", "lower-case hexadecimal"),
            (b"end=", "a soft line break at the end"),
            (b"end= ", "a soft line break at the end"),
            (b"trailing \r\nx", "white space at the end of a line"),
            (b"trailing\t", "white space at the end of a line"),
            (b"a\rb", "a carriage return without a line feed"),
            ("Grüße".as_bytes(), "a character that must be encoded"),
            (b"a\x00b", "a character that must be encoded"),
            (b"a\x7fb", "a character that must be encoded"),
        ] {
            assert_eq!(decode_strict(encoded), Err(Invalid(why)), "{}", String::from_utf8_lossy(encoded));
        }
        let long = "x".repeat(77);
        assert_eq!(decode_strict(long.as_bytes()), Err(Invalid("a line longer than 76 characters")));
        assert!(decode_strict("x".repeat(76).as_bytes()).is_ok());
    }
}
