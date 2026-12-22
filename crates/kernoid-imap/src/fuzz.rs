// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

use crate::proto::{
    frame::{Framer, Next},
    parse, sequence, utf7,
};

/// What a client sends, framed as a session reads it and every command parsed.
pub fn commands(data: &[u8]) {
    for utf8 in [false, true] {
        let mut framer = Framer::new(1 << 20);
        for chunk in data.chunks(8 * 1024) {
            framer.push(chunk);
            loop {
                match framer.next() {
                    Next::More => break,
                    Next::Command(frame) => drop(parse::parse(&frame, utf8)),
                    Next::Fatal(_) => return,
                    _ => {}
                }
            }
        }
    }
}

/// Sequence sets and mailbox names in modified UTF-7.
pub fn names(data: &[u8]) {
    if let Some(set) = sequence::SequenceSet::parse(data) {
        let _ = set.contains(7, 100, false);
    }
    let text = String::from_utf8_lossy(data);
    assert!(utf7::decode(&utf7::encode(&text)).as_deref() == Some(&*text), "modified UTF-7 and back");
    let _ = utf7::decode(&text);
}

#[cfg(test)]
#[path = "../../../kit/smoke.rs"]
mod smoke;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_smoke() {
        smoke::run(
            &[
                b"a1 LOGIN {5+}\r\nalice \"secret\"\r\na2 SELECT \"INBOX\" (CONDSTORE)\r\na3 UID FETCH 1:*,5 (FLAGS ENVELOPE \
                  BODY.PEEK[1.2.HEADER.FIELDS (From \"To\")]<0.100> BODYSTRUCTURE) (CHANGEDSINCE 5 VANISHED)\r\n\
                  a4 SEARCH RETURN (MIN COUNT) CHARSET UTF-8 OR NOT SEEN (FROM \"x\" SINCE 1-Feb-2026) HEADER X \"y\"\r\n\
                  a5 STORE 1:3 (UNCHANGEDSINCE 7) +FLAGS.SILENT (\\Seen $Junk)\r\na6 APPEND \"&AOQ-\" (\\Seen) \
                  \" 1-Feb-2026 10:00:00 +0100\" {3+}\r\nabc\r\na7 LIST (SUBSCRIBED) \"\" (\"*\" \"%\") RETURN (STATUS (MESSAGES))\r\n\
                  a8 SORT (REVERSE DATE SUBJECT) UTF-8 ALL\r\na9 THREAD REFERENCES UTF-8 ALL\r\nb1 SETACL Shared alice +lrs\r\n",
            ],
            &[
                b"(", b")", b"NOT ", b"OR ", b"((", b"a SEARCH ", b"a SEARCH NOT ", b"a SEARCH (", b"\r\n", b"{3+}\r\n", b"{99999999999+}\r\n", b"~{1+}\r\n",
                b"\"", b"\\", b"\\Seen ", b"*", b":", b",", b"1,", b"1:*,", b"[", b"]", b"<", b".", b"1.", b" ", b"4294967295", b"4294967296", b"&", b"\xff",
                b"a FETCH 1 (", b"FLAGS ", b"a NOOP\r\n",
            ],
            commands,
        );
    }

    #[test]
    fn names_smoke() {
        smoke::run(
            &[b"1:*,5,7:9,$", b"&AOQ-Entw&APw-rfe/&2D3eAA-", b"Entw\xc3\xbcrfe & mehr"],
            &[
                b"&",
                b"-",
                b"&-",
                b"&AOQ-",
                b"&2D0-",
                b"1,",
                b"*",
                b":",
                b"4294967295",
                b"\xf0\x9f\x98\x80",
                b"\xc3\xa4",
                b"a\xc3\xa4",
            ],
            names,
        );
    }
}
