// SPDX-License-Identifier: MIT
//! HTTP/1.1's syntax and framing (RFC 9112), apart from any connection: the head of an answer, where its body ends,
//! chunks. Strict, since a client and a proxy that disagree on where an answer ends is how answers are split and
//! smuggled: lines end in CR LF and nothing else, no folded lines, no space before a field's colon, no length beside
//! `Transfer-Encoding`, no two lengths that differ, no transfer coding but `chunked`, and bounds on everything.

use bytes::{Buf, Bytes, BytesMut};

use crate::message::{Headers, Method, Status, is_value};

/// The longest head (status line and fields) read.
pub(crate) const MAX_HEAD: usize = 64 * 1024;
/// The most fields in it.
const MAX_FIELDS: usize = 256;
/// The longest line before a chunk, its extensions included.
const MAX_CHUNK_LINE: usize = 4 * 1024;
/// The most bytes of fields after the last chunk.
const MAX_TRAILERS: usize = 16 * 1024;

type Result<T> = std::result::Result<T, String>;

/// The head of an answer.
#[derive(Debug)]
pub(crate) struct Head {
    pub status: Status,
    pub headers: Headers,
    /// HTTP/1.1 (or a later 1.x) – not 1.0.
    current: bool,
}

/// Finds and reads heads at the front of a buffer that grows.
#[derive(Debug, Default)]
pub(crate) struct HeadReader {
    /// How much of the buffer has been looked at.
    seen: usize,
}

impl HeadReader {
    /// The head, taken off the front of `buf`, or `None` while it is not complete.
    pub fn take(&mut self, buf: &mut BytesMut) -> Result<Option<Head>> {
        const START: &[u8] = b"HTTP/1.";
        let known = buf.len().min(START.len());
        if buf[..known] != START[..known] {
            return Err("the answer is not HTTP/1.1".into());
        }
        while let Some(at) = buf[self.seen..].iter().position(|&byte| byte == b'\n') {
            let end = self.seen + at;
            if end == 0 || buf[end - 1] != b'\r' {
                return Err("a line of the head ends without a carriage return".into());
            }
            self.seen = end + 1;
            if self.seen > MAX_HEAD {
                break;
            }
            if buf[..=end].ends_with(b"\r\n\r\n") {
                let head = buf.split_to(self.seen);
                self.seen = 0;
                return parse_head(&head[..head.len() - 4]).map(Some);
            }
        }
        if buf.len() > MAX_HEAD {
            return Err(format!("the head is longer than {MAX_HEAD} bytes"));
        }
        Ok(None)
    }
}

/// Reads a head without its last empty line; every line feed in it is known to follow a carriage return.
fn parse_head(head: &[u8]) -> Result<Head> {
    let mut lines = split_lines(head);
    let line = lines.next().unwrap_or_default();
    // HTTP/1.x SP 3DIGIT [ SP reason ] – the last space is often forgotten without a reason.
    let (minor, code, reason) = match line.strip_prefix(b"HTTP/1.") {
        Some([minor, b' ', a, b, c, reason @ ..]) => (*minor, [*a, *b, *c], reason),
        _ => return Err("the status line is malformed".into()),
    };
    if !minor.is_ascii_digit()
        || !code.iter().all(u8::is_ascii_digit)
        || !(b'1'..=b'9').contains(&code[0])
        || !(reason.is_empty() || (reason[0] == b' ' && is_value(reason)))
    {
        return Err("the status line is malformed".into());
    }
    let code = code.iter().fold(0, |code, digit| code * 10 + u16::from(digit - b'0'));
    let mut headers = Headers::default();
    for line in lines {
        if headers.len() == MAX_FIELDS {
            return Err(format!("the head has more than {MAX_FIELDS} fields"));
        }
        field(line, &mut headers)?;
    }
    Ok(Head { status: Status::new(code), headers, current: minor != b'0' })
}

fn split_lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let text = rest?;
        match text.windows(2).position(|pair| pair == b"\r\n") {
            Some(end) => {
                rest = Some(&text[end + 2..]);
                Some(&text[..end])
            }
            None => rest.take(),
        }
    })
}

/// `name: value`. A line that begins with white space (a folded one), a space before the colon, and a carriage return
/// or another control character inside fail: they are no token, or no value.
fn field(line: &[u8], headers: &mut Headers) -> Result<()> {
    let colon = line.iter().position(|&byte| byte == b':').ok_or("a header field has no colon")?;
    let value = trim(&line[colon + 1..]);
    if headers.append(&line[..colon], value) { Ok(()) } else { Err("a header field is malformed".into()) }
}

/// Without spaces and tabs around it.
fn trim(mut text: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = text {
        text = rest;
    }
    text
}

impl Head {
    /// Whether it only says something about an answer still to come (1xx; `101` is final, and never asked for).
    pub fn is_interim(&self) -> bool {
        self.status.as_u16() / 100 == 1 && self.status != 101
    }

    /// How the body after this head is read, for an answer to `method` (RFC 9112, 6.3), and whether the connection
    /// can carry another request after it.
    pub fn framing(&self, method: &Method) -> Result<(Decoder, bool)> {
        if self.status == 101 {
            return Err("the server switched protocols unasked".into());
        }
        let mut length: Option<u64> = None;
        for value in self.headers.get_all("content-length").flat_map(|value| value.split(|&byte| byte == b',')) {
            let value = trim(value);
            let number = match value {
                [] => None,
                digits if digits.iter().all(u8::is_ascii_digit) => {
                    std::str::from_utf8(digits).ok().and_then(|digits| digits.parse().ok())
                }
                _ => None,
            };
            let number = number.ok_or("Content-Length is not a length")?;
            if length.is_some_and(|length| length != number) {
                return Err("two lengths that differ".into());
            }
            length = Some(number);
        }
        let mut codings = self.headers.get_all("transfer-encoding");
        let chunked = match (codings.next(), codings.next()) {
            (None, _) => false,
            (Some(coding), None) if coding.eq_ignore_ascii_case(b"chunked") => true,
            _ => return Err("a transfer coding other than chunked".into()),
        };
        if chunked && length.is_some() {
            return Err("both Content-Length and Transfer-Encoding".into());
        }
        if chunked && !self.current {
            return Err("Transfer-Encoding in HTTP/1.0".into());
        }
        let closes = self
            .headers
            .get_all("connection")
            .flat_map(|value| value.split(|&byte| byte == b','))
            .any(|option| trim(option).eq_ignore_ascii_case(b"close"));
        let keep = self.current && !closes;
        if *method == Method::HEAD || self.status == 304 {
            // What a GET would have sent; nothing follows.
            return Ok((Decoder::Done, keep));
        }
        if self.status == 204 {
            // A server that names a body here may send one: not on a connection used again.
            return Ok((Decoder::Done, keep && !chunked && length.unwrap_or(0) == 0));
        }
        Ok(match (chunked, length) {
            (true, _) => (Decoder::Chunked(Chunk::Size), keep),
            (false, Some(0)) => (Decoder::Done, keep),
            (false, Some(length)) => (Decoder::Length(length), keep),
            (false, None) => (Decoder::UntilClose, false),
        })
    }
}

/// Reads a body off the front of a buffer that grows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Decoder {
    /// So many bytes still to come – never 0.
    Length(u64),
    Chunked(Chunk),
    /// Until the server closes the connection.
    UntilClose,
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Chunk {
    /// Before the line with a chunk's size.
    Size,
    /// So many bytes of a chunk still to come – never 0.
    Data(u64),
    /// Before the line end after a chunk.
    End,
    /// In the fields after the last chunk, so many bytes of them read.
    Trailers(usize),
}

/// What a step of a [`Decoder`] gives.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Data(Bytes),
    /// The buffer must grow.
    More,
    End,
}

impl Decoder {
    pub fn step(&mut self, buf: &mut BytesMut) -> Result<Step> {
        loop {
            match self {
                Decoder::Done => return Ok(Step::End),
                _ if buf.is_empty() => return Ok(Step::More),
                Decoder::UntilClose => return Ok(Step::Data(buf.split().freeze())),
                Decoder::Length(left) => {
                    let data = take(buf, left);
                    if *left == 0 {
                        *self = Decoder::Done;
                    }
                    return Ok(Step::Data(data));
                }
                Decoder::Chunked(Chunk::Data(left)) => {
                    let data = take(buf, left);
                    if *left == 0 {
                        *self = Decoder::Chunked(Chunk::End);
                    }
                    return Ok(Step::Data(data));
                }
                Decoder::Chunked(Chunk::Size) => {
                    let Some(line) = line(buf, MAX_CHUNK_LINE)? else { return Ok(Step::More) };
                    *self = Decoder::Chunked(match chunk_size(&line)? {
                        0 => Chunk::Trailers(0),
                        size => Chunk::Data(size),
                    });
                }
                Decoder::Chunked(Chunk::End) => {
                    if buf[0] != b'\r' || buf.get(1).is_some_and(|&byte| byte != b'\n') {
                        return Err("a chunk is longer than its size".into());
                    }
                    if buf.len() < 2 {
                        return Ok(Step::More);
                    }
                    buf.advance(2);
                    *self = Decoder::Chunked(Chunk::Size);
                }
                Decoder::Chunked(Chunk::Trailers(read)) => {
                    let Some(line) = line(buf, MAX_TRAILERS - *read)? else { return Ok(Step::More) };
                    if line.is_empty() {
                        *self = Decoder::Done;
                    } else {
                        // Checked, and left out: nothing kernoid asks for comes there.
                        field(&line, &mut Headers::default())?;
                        *read = (*read + line.len() + 2).min(MAX_TRAILERS);
                    }
                }
            }
        }
    }

    /// The connection was closed: the end of the body, or a body that broke off.
    pub fn closed(&mut self) -> Result<()> {
        match self {
            Decoder::Done => Ok(()),
            Decoder::UntilClose => {
                *self = Decoder::Done;
                Ok(())
            }
            _ => Err("the answer broke off".into()),
        }
    }
}

fn take(buf: &mut BytesMut, left: &mut u64) -> Bytes {
    let size = usize::try_from(*left).unwrap_or(usize::MAX).min(buf.len());
    *left -= size as u64;
    buf.split_to(size).freeze()
}

/// A line without its CR LF, taken off the front of `buf`, or `None` while it is not complete.
fn line(buf: &mut BytesMut, longest: usize) -> Result<Option<Bytes>> {
    let end = buf.iter().take(longest + 2).position(|&byte| byte == b'\n');
    match end {
        None if buf.len() >= longest + 2 => Err("a line of the chunked body is too long".into()),
        None => Ok(None),
        Some(end) if end == 0 || buf[end - 1] != b'\r' => {
            Err("a line of the chunked body ends without a carriage return".into())
        }
        Some(end) => {
            let line = buf.split_to(end + 1).freeze().slice(..end - 1);
            if is_value(&line) { Ok(Some(line)) } else { Err("a control character in the chunked body".into()) }
        }
    }
}

/// `1*HEXDIG [ chunk-ext ]`; extensions are left out.
fn chunk_size(line: &[u8]) -> Result<u64> {
    let digits = line.iter().take_while(|byte| byte.is_ascii_hexdigit()).count();
    let rest = trim(&line[digits..]);
    if !(1..=16).contains(&digits) || !(rest.is_empty() || rest[0] == b';') {
        return Err("a chunk without a size".into());
    }
    let digits = std::str::from_utf8(&line[..digits]).expect("hexadecimal digits");
    u64::from_str_radix(digits, 16).map_err(|_| "a chunk without a size".into())
}

/// The head of a request. The target and the fields have been checked: no spaces or control characters in the one, no
/// line breaks in the others.
pub(crate) fn request_head<'a>(
    method: &str,
    target: &str,
    host: &str,
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Vec<u8> {
    let mut head = format!("{method} {target} HTTP/1.1\r\nhost: {host}\r\n").into_bytes();
    for (name, value) in fields {
        head.extend_from_slice(name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value);
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    head
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a head and body given whole and byte by byte – both must say the same. The data, what is left after the
    /// end, and whether the connection may be used again.
    fn read(method: &Method, answer: &[u8]) -> Result<(u16, Vec<u8>, Vec<u8>, bool)> {
        let whole = read_in(method, answer, answer.len().max(1));
        let bytewise = read_in(method, answer, 1);
        assert_eq!(whole.is_ok(), bytewise.is_ok(), "{whole:?} – {bytewise:?}");
        if let (Ok(whole), Ok(bytewise)) = (&whole, &bytewise) {
            assert_eq!((whole.0, &whole.1, whole.3), (bytewise.0, &bytewise.1, bytewise.3));
        }
        whole
    }

    fn read_in(method: &Method, answer: &[u8], step: usize) -> Result<(u16, Vec<u8>, Vec<u8>, bool)> {
        let (mut parts, mut buf, mut reader) = (answer.chunks(step), BytesMut::new(), HeadReader::default());
        let head = loop {
            if let Some(head) = reader.take(&mut buf)? {
                if !head.is_interim() {
                    break head;
                }
                continue;
            }
            buf.extend_from_slice(parts.next().ok_or("the head broke off")?);
        };
        let (mut decoder, keep) = head.framing(method)?;
        let mut data = Vec::new();
        loop {
            match decoder.step(&mut buf)? {
                Step::Data(bytes) => data.extend_from_slice(&bytes),
                Step::End => break,
                Step::More => match parts.next() {
                    Some(part) => buf.extend_from_slice(part),
                    None => decoder.closed()?,
                },
            }
        }
        Ok((head.status.as_u16(), data, buf.to_vec(), keep))
    }

    fn get(answer: &str) -> Result<(u16, Vec<u8>, Vec<u8>, bool)> {
        read(&Method::GET, answer.as_bytes())
    }

    #[test]
    fn answers() {
        let ok = |answer: &str| get(answer).unwrap_or_else(|error| panic!("{answer:?}: {error}"));
        assert_eq!(
            ok("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npongNEXT"),
            (200, b"pong".to_vec(), b"NEXT".to_vec(), true)
        );
        // No reason, with and without its space; 1.0; obs-text in a reason and a value.
        assert_eq!(ok("HTTP/1.1 200 \r\ncontent-length:0\r\n\r\n").0, 200);
        assert_eq!(ok("HTTP/1.1 200\r\ncontent-length:\t0 \r\n\r\n").0, 200);
        assert_eq!(ok("HTTP/1.1 200 schön\r\nx: ä\r\ncontent-length: 0\r\n\r\n").0, 200);
        assert_eq!(ok("HTTP/1.0 200 OK\r\n\r\nall of it"), (200, b"all of it".to_vec(), vec![], false));
        assert_eq!(ok("HTTP/1.1 200 OK\r\n\r\nall of it"), (200, b"all of it".to_vec(), vec![], false));
        // Interim answers are passed over.
        let early = "HTTP/1.1 103 Early Hints\r\nlink: x\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n";
        assert_eq!(ok(&format!("{early}HTTP/1.1 201 Created\r\ncontent-length: 1\r\n\r\nx")).0, 201);
        // The same length twice is one (RFC 9110, 8.6).
        assert_eq!(ok("HTTP/1.1 200 OK\r\ncontent-length: 2, 2\r\ncontent-length: 2\r\n\r\nok").1, b"ok");
        // No body, whatever the head says.
        let head = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n";
        assert_eq!(read(&Method::HEAD, head).unwrap(), (200, vec![], vec![], true));
        assert!(ok("HTTP/1.1 304 Not Modified\r\ncontent-length: 10\r\n\r\n").3);
        assert!(ok("HTTP/1.1 204 No Content\r\n\r\n").3);
        assert!(!ok("HTTP/1.1 204 No Content\r\ncontent-length: 5\r\n\r\n").3);
        assert!(!ok("HTTP/1.1 200 OK\r\nconnection: x, Close\r\ncontent-length: 0\r\n\r\n").3);
    }

    #[test]
    fn chunks() {
        let chunked = |body: &str| get(&format!("HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n{body}"));
        let ok = |body: &str| chunked(body).unwrap_or_else(|error| panic!("{body:?}: {error}"));
        assert_eq!(ok("5\r\nhello\r\n00A\r\n, world!!!\r\n0\r\n\r\n").1, b"hello, world!!!");
        assert_eq!(ok("5;name=\"a;b\"\r\nhello\r\n0;last\r\nTrailer: x\r\n\r\nNEXT"), {
            (200, b"hello".to_vec(), b"NEXT".to_vec(), true)
        });
        assert_eq!(ok("5  \r\nhello\r\n0\r\n\r\n").1, b"hello");
        for refused in [
            "",
            "5\r\nhello\r\n",
            "5\r\nhello\r\n0\r\n",
            "5\r\nhel",
            "5\nhello\r\n0\r\n\r\n",
            "5\r\nhello\n0\r\n\r\n",
            "5\r\nhello!\r\n0\r\n\r\n",
            "6\r\nhello\r\n0\r\n\r\n",
            "\r\nhello\r\n0\r\n\r\n",
            "0x5\r\nhello\r\n0\r\n\r\n",
            "+5\r\nhello\r\n0\r\n\r\n",
            "-5\r\nhello\r\n0\r\n\r\n",
            " 5\r\nhello\r\n0\r\n\r\n",
            "5 5\r\nhello\r\n0\r\n\r\n",
            "5;a\rb\r\nhello\r\n0\r\n\r\n",
            "10000000000000005\r\nhello\r\n0\r\n\r\n",
            "0\r\nno colon\r\n\r\n",
            "0\r\n folded: x\r\n\r\n",
            "0\r\na: b\n\r\n",
        ] {
            assert!(chunked(refused).is_err(), "{refused:?}");
        }
        assert!(chunked(&format!("5;{}\r\nhello\r\n0\r\n\r\n", "x".repeat(MAX_CHUNK_LINE))).is_err());
        assert!(chunked(&format!("0\r\n{}\r\n", "a: b\r\n".repeat(MAX_TRAILERS / 6 + 2))).is_err());
        assert!(chunked(&format!("0\r\n{}\r\n", "a: b\r\n".repeat(MAX_TRAILERS / 6 - 1))).is_ok());
        // The longest size there is: the body breaks off, nothing overflows.
        assert_eq!(chunked("ffffffffffffffff\r\nhello").unwrap_err(), "the answer broke off");
    }

    #[test]
    fn what_splits_and_smuggles_is_refused() {
        for refused in [
            // Lengths.
            "content-length: 5\r\ncontent-length: 6",
            "content-length: 5, 6",
            "content-length: 5\r\ntransfer-encoding: chunked",
            "transfer-encoding: chunked\r\ncontent-length: 5",
            "content-length: +5",
            "content-length: -5",
            "content-length: 0x5",
            "content-length: 5 5",
            "content-length: ",
            "content-length: 5,",
            "content-length: 18446744073709551616",
            // Codings.
            "transfer-encoding: gzip, chunked",
            "transfer-encoding: chunked, chunked",
            "transfer-encoding: chunked\r\ntransfer-encoding: chunked",
            "transfer-encoding: xchunked",
            "transfer-encoding: identity",
            "transfer-encoding: \"chunked\"",
            // Fields.
            "content-length : 5",
            " content-length: 5",
            "x: a\r\n folded: b\r\ncontent-length: 5",
            "x: a\r\n\tfolded\r\ncontent-length: 5",
            "x: a\ncontent-length: 5",
            "x: a\rcontent-length: 5",
            "x: a\0b\r\ncontent-length: 5",
            "x: a\u{7f}b\r\ncontent-length: 5",
            "no colon\r\ncontent-length: 5",
            ": no name\r\ncontent-length: 5",
            "x(y): z\r\ncontent-length: 5",
        ] {
            let answer = format!("HTTP/1.1 200 OK\r\n{refused}\r\n\r\nhello");
            assert!(get(&answer).is_err(), "{refused:?}");
        }
        for refused in [
            "HTTP/1.1 200 OK\ncontent-length: 0\n\n",
            "\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
            "HTTP/2 200 OK\r\ncontent-length: 0\r\n\r\n",
            "HTTP/2.0 200 OK\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1  200 OK\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 20 OK\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 2000 OK\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 000 OK\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 200 O\rK\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nupgrade: x\r\n\r\n",
            "HTTP/1.0 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n",
            "SSH-2.0-OpenSSH_9.9\r\n",
            "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhell",
            "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n",
            "",
        ] {
            assert!(get(refused).is_err(), "{refused:?}");
        }
        let long = format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "x".repeat(MAX_HEAD));
        assert!(get(&long).unwrap_err().contains("longer than"));
        let many = format!("HTTP/1.1 200 OK\r\n{}\r\n", "x: y\r\n".repeat(MAX_FIELDS + 1));
        assert!(get(&many).unwrap_err().contains("more than"));
    }

    /// Whatever bytes come, reading ends and does not panic – and says the same however they are cut.
    #[test]
    fn arbitrary_bytes() {
        let seeds: [&[u8]; 3] = [
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5;x\r\nhello\r\n0\r\na: b\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 404 Not Found\r\n\r\nhello",
        ];
        let palette = b"\r\n\t :;,0159afHTP/.\0\x7f\xffx";
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below as u64) as usize
        };
        for round in 0..30_000 {
            let mut bytes = seeds[round % seeds.len()].to_vec();
            for _ in 0..=next(3) {
                let (at, byte) = (next(bytes.len()), palette[next(palette.len())]);
                match next(3) {
                    0 => bytes[at] = byte,
                    1 => bytes.insert(at, byte),
                    _ => drop(bytes.remove(at)),
                }
            }
            let _ = read(&Method::GET, &bytes);
        }
    }
}
