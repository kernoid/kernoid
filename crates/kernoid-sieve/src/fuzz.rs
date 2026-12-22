// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

use crate::{Context, Limits, Script};

/// A script, compiled and run on a message.
pub fn script(data: &[u8]) {
    const MESSAGE: &[u8] = b"From: a@b.example\r\nTo: me+x@c.example\r\nSubject: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b\r\n\
        Date: Mon, 21 Dec 2026 10:00:00 +0100\r\nX-Spam: yes\r\n\r\nHello aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
    run(&String::from_utf8_lossy(data), MESSAGE);
}

/// A message, run through a script that looks at all of it.
pub fn message(data: &[u8]) {
    run(ALL, data);
}

fn run(script: &str, message: &[u8]) {
    let limits = Limits { max_script_size: 1 << 20, ..Limits::default() };
    let Ok(script) = Script::compile(script, &limits) else { return };
    let mut context = Context::new("a@b.example", "me@c.example");
    context.now = 1_800_000_000;
    let _ = script.run(message, &context, &mut ());
}

const ALL: &str = r#"require ["fileinto", "envelope", "variables", "body", "date", "index", "relational", "imap4flags", "reject",
    "vacation", "copy", "subaddress", "comparator-i;ascii-numeric", "duplicate", "enotify", "mailbox"];
set "a" "x";
if header :matches "Subject" "*a*b*" { set :upper "a" "${1}-${2}"; }
if anyof (address :localpart :is ["From", "To"] "a", address :detail "To" "x", not exists "Date",
          size :over 1M, body :text :contains "aaab", body :raw :matches "*a*b*c*", body :content "text" :contains "x",
          date :zone "+0100" "Date" "hour" "10", header :index 1 :last :count "ge" "Received" "1",
          currentdate :value "ge" "year" "2026", envelope :domain "from" "b.example") {
    addflag "\\Flagged";
    fileinto :copy :flags "\\Seen" "Folder/${a}";
}
if duplicate :header "Message-ID" { discard; stop; }
vacation :days 3 :subject "Away" "Gone ${a}";
"#;

#[cfg(test)]
#[path = "../../../kit/smoke.rs"]
mod smoke;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_smoke() {
        smoke::run(
            &[ALL.as_bytes()],
            &[
                b"if true {",
                b"}",
                b"{",
                b"(",
                b")",
                b"not ",
                b"anyof (",
                b"[",
                b"]",
                b"\"",
                b"\"a\",",
                b"\\",
                b"text:\r\n",
                b"\r\n.\r\n",
                b"/*",
                b"*/",
                b"#",
                b"${a}",
                b"${",
                b"*",
                b"?",
                b"\"*a*a*a*a*b\"",
                b";",
                b"keep;",
                b"set \"a\" \"${a}${a}\";",
                b"stop;",
                b"99999999999G",
                b":",
                b":is ",
                b"elsif true {}",
                b"else {}",
                b"\n",
                b"\xc3\xa4",
                b"${hex: 41 }",
                b"${unicode: 110000}",
            ],
            script,
        );
    }

    #[test]
    fn message_smoke() {
        smoke::run(
            &[
                b"From: a@b.example\r\nTo: me+x@c.example\r\nSubject: aaaab\r\nDate: Mon, 21 Dec 2026 10:00:00 +0100\r\n\
                  Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--b--\r\n",
            ],
            &[
                b"\r\n", b"\r\n ", b"a", b"ab", b"To: a@b, ", b"A: b\r\n", b"--b\r\n", b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n", b"<",
                b"=", b"\xff",
            ],
            message,
        );
    }
}
