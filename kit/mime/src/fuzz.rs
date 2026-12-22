// SPDX-License-Identifier: MIT
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

/// A message with everything that is read from it.
pub fn message(data: &[u8]) {
    use crate::Message;
    fn read(message: crate::MessageRef<'_>, depth: usize) {
        let _ = (message.subject(), message.from(), message.to(), message.cc(), message.date(), message.base_subject());
        let _ = (message.message_id(), message.in_reply_to(), message.references(), message.reply_to());
        let _ = (message.body_text(0), message.body_html(0), message.body_preview(200), message.has_attachments());
        for part in message.parts() {
            let _ = (part.decoded_len(), part.text(), part.preview_text(), part.attachment_name(), part.content_id());
            let _ = (part.content_language(), part.raw_headers(), part.raw_body(), part.kind());
            if depth < 4
                && let Some(nested) = part.nested()
            {
                read(nested, depth + 1);
            }
        }
        for header in message.headers().iter() {
            let _ =
                (header.text(), header.addresses(), header.date(), header.message_ids(), header.urls(), header.list());
        }
    }
    if let Some(message) = Message::parse(data) {
        read(message.root(), 0);
    }
    let _ = Message::parse_headers(data);
}

/// The values of header fields: addresses, words, parameters, dates, subjects, ids.
pub fn header(data: &[u8]) {
    use crate::{address, date, header, params, subject, words};
    let text = String::from_utf8_lossy(data);
    let _ = (address::parse(&text), words::decode(&text), params::parse(&text, true), params::parse(&text, false));
    let _ = (date::parse(&text), subject::base_subject(&text), header::message_ids(&text), header::unfold(&text));
    let encoded = words::encode(&text);
    assert!(encoded.is_ascii());
}

/// Transfer encodings and charsets.
pub fn transfer(data: &[u8]) {
    use crate::{charset, transfer};
    let _ = transfer::base64_decode(data);
    assert!(transfer::base64_decode(transfer::base64_lines(data).as_bytes()) == data, "base64 and back");
    for label in ["utf-8", "iso-2022-jp", "gb18030", "utf-7", "utf-16", "windows-1252", "nothing"] {
        let _ = charset::decode(Some(label), data);
    }
}

#[cfg(test)]
#[path = "../../smoke.rs"]
mod smoke;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_smoke() {
        smoke::run(
            &[
                b"From: \"Jane Roe\" <jane@example.org>\r\nTo: Team: a@b.example, b@b.example;, c@d.example\r\n\
                  Subject: Re: [list] =?utf-8?B?SMOkbGxv?= =?iso-8859-1?Q?_W=F6rld?=\r\n\
                  Date: Mon, 21 Dec 2026 10:00:00 +0100 (CET)\r\nMessage-ID: <1@example.org>\r\nReferences: <0@x> <2@y>\r\n\
                  MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\npreamble\r\n--b1\r\n\
                  Content-Type: multipart/alternative; boundary=b2\r\n\r\n--b2\r\nContent-Type: text/plain; charset=utf-8\r\n\
                  Content-Transfer-Encoding: quoted-printable\r\n\r\nH=C3=A4llo=\r\n there\r\n--b2\r\nContent-Type: text/html\r\n\
                  \r\n<p>Hi</p>\r\n--b2--\r\n--b1\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\n\r\nbody\r\n--b1\r\n\
                  Content-Type: application/pdf; name*0*=utf-8''a%20; name*1=b.pdf\r\nContent-Transfer-Encoding: base64\r\n\
                  Content-Disposition: attachment; filename=\"b.pdf\"\r\n\r\nAAECAw==\r\n--b1--\r\n",
                b"Subject: plain\n\nbody\n",
            ],
            &[
                b"\r\n", b"\n", b"--b1\r\n", b"--b1", b"--b2--\r\n", b"-", b"Content-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\n",
                b"Content-Type: message/rfc822\r\n\r\n", b"Subject: a\r\n", b"A:\n", b"To: a@b, ", b" ", b"\t", b"=", b"=C3", b"=?utf-8?Q?a?=",
                b"=?", b"(", b"\"", b"<", b";a=b", b"\r\n ", b"\xff", b"\xc3\xa4",
            ],
            message,
        );
    }

    #[test]
    fn header_smoke() {
        smoke::run(
            &[
                b"\"Roe, Jane\" <jane@example.org>, Team: a@b.example, (c) b@b.example;, =?utf-8?B?SMOk?= <x@[1.2.3.4]>",
                b"text/plain; charset=\"utf-8\"; name*0*=utf-8''a%20; name*1=b.txt; format=flowed (comment)",
                b"Mon, 21 Dec 2026 10:00:00 +0100 (CET)",
                b"Re: [list] Fwd: (fwd) =?utf-8?Q?a_b?= =?utf-8?B?YQ==?= subject (fwd)",
                b"<1@example.org> <2@example.org> junk",
            ],
            &[
                b"(", b")", b"((", b"\"", b"\\", b"<", b">", b",", b";", b":", b"a:", b"@", b"a@b,", b"[", b"[a]", b"[a] ", b"Re: ", b"Fwd: ",
                b"(fwd)", b" (fwd)", b"[fwd:", b"]", b"=?utf-8?Q?a?=", b"=?utf-8?B?YQ==?= ", b"=?", b"?=", b"*0*=", b"; a*1=b", b"; a=b",
                b"%20", b" ", b"\r\n ", b"\t", b"a", b"a ", b".", b"\xc3\xa4", b"+", b"1",
            ],
            header,
        );
    }

    #[test]
    fn transfer_smoke() {
        smoke::run(
            &[b"SMOkbGxvIFdlbHQ=\r\nAAEC", b"\x1b$B$3$l\x1b(B", b"Hi +AOQ- +ZeVnLIqe-", b"=C3=A4 = \r\n=\r\n"],
            &[b"\r\n", b"=", b"+", b"-", b"\x1b$B", b"\x1b(B", b"\xff\xfe", b"\x81", b"A"],
            transfer,
        );
    }
}
