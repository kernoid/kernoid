// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

use crate::proto::{
    data::{BdatReceiver, DataReceiver},
    reply, request,
};

/// What a client says: command lines, and the data after `DATA` and `BDAT`.
pub fn commands(data: &[u8]) {
    let mut input = data;
    let mut receiver = request::RequestReceiver::default();
    while !input.is_empty() {
        let _ = receiver.ingest(&mut input);
    }
    let _ = request::parse(data);
    let mut message = Vec::new();
    let mut receiver = DataReceiver::new();
    for mut chunk in data.chunks(7) {
        if receiver.ingest(&mut chunk, &mut message) {
            break;
        }
    }
    assert!(message.len() <= data.len());
    let _ = BdatReceiver::new(usize::MAX, true).ingest(&mut &data[..], &mut message);
}

/// What a server answers: replies, and `EHLO`'s capabilities.
pub fn replies(data: &[u8]) {
    let mut input = data;
    while let Ok(Some((reply, used))) = reply::parse(input) {
        assert!(used > 0 && used <= input.len());
        let _ = reply::Ehlo::from_reply(&reply);
        input = &input[used..];
    }
}

#[cfg(feature = "server")]
/// A message as authentication reads it – header fields, addresses, canonical forms, signatures and the ARC chain –
/// and the records other domains publish: DKIM keys, DMARC, SPF, MTA-STS.
pub fn authentication(data: &[u8]) {
    use crate::auth::{arc, dkim, dmarc, message, spf, tags};
    let parsed = message::Message::parse(data);
    let _ = (parsed.from_domains(), parsed.first_from_address());
    for canonicalization in [message::Canonicalization::Simple, message::Canonicalization::Relaxed] {
        let _ = canonicalization.body(data);
        let mut out = Vec::new();
        for header in &parsed.headers {
            canonicalization.header(header.raw, &mut out);
        }
    }
    arc::fuzz(&parsed);
    let _ = tags::parse(data);
    let _ = dkim::Signature::parse(data, dkim::Kind::Dkim);
    let text = String::from_utf8_lossy(data);
    let _ = (message::addresses(&text), dkim::DomainKey::parse(&text), dmarc::Record::parse(&text));
    spf::fuzz(&text);
    let _ = crate::mta_sts::Policy::parse(&text, String::new());
}

#[allow(dead_code, reason = "without the features there is nothing to run")]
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
                b"EHLO mx.example.org\r\nMAIL FROM:<a@b.example> SIZE=1000 BODY=8BITMIME RET=HDRS ENVID=x+20 AUTH=<>\r\n\
                  RCPT TO:<\"a b\"@c.example> NOTIFY=SUCCESS,DELAY ORCPT=rfc822;a@b\r\nBDAT 10 LAST\r\nAUTH PLAIN AGEAYg==\r\n\
                  DATA\r\nSubject: x\r\n\r\n..dot\r\n.\r\nQUIT\r\n",
            ],
            &[
                b"\r\n", b"\n", b"\r", b".\r\n", b"\r\n.\r\n", b"<", b">", b"@", b"@a,", b"@a:", b"\"", b"\\", b" ", b"=", b" A=B", b" SIZE=", b"+", b"+4",
                b"99999999999999999999", b"[IPv6:", b"]", b".", b"a", b"\xc3\xa4", b"\x00",
            ],
            commands,
        );
    }

    #[test]
    fn replies_smoke() {
        smoke::run(
            &[
                b"220 mx.example.org ESMTP\r\n250-mx.example.org\r\n250-SIZE 1000\r\n250-AUTH PLAIN LOGIN\r\n250 STARTTLS\r\n\
                  550-5.1.1 no\r\n550 5.1.1 such user\r\n",
            ],
            &[b"250-", b"250 ", b"\r\n", b"\n", b"250-a\r\n", b"5.1.1 ", b"-", b"999", b"SIZE 99999999999999999999", b"AUTH ", b"\xff"],
            replies,
        );
    }

    #[cfg(feature = "server")]
    #[test]
    fn authentication_smoke() {
        smoke::run(
            &[
                b"ARC-Seal: i=1; a=rsa-sha256; t=1; cv=none; d=a.example; s=s; b=AAAA\r\n\
                  ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=a.example; s=s; h=from:to; bh=AAAA; b=AAAA\r\n\
                  ARC-Authentication-Results: i=1; mx.example; spf=pass\r\n\
                  DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/simple; d=a.example; s=s; i=@a.example; l=5;\r\n \
                  t=1; x=2; h=From : To; bh=AAAA; b=AA\r\n AA\r\nFrom: \"A, B\" <a@a.example>, (c) b@b.example\r\nTo: x@y.example\r\n\
                  \r\nHello  you \r\n\r\n\r\n",
                b"v=1; a=rsa-sha256; c=relaxed/relaxed; d=a.example; s=s; h=from:to; bh=AAAA; b=AAAA",
                b"v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a:%{d2r.-}.example/24//64 mx include:_spf.example exists:%{ir}.%{v} ~all",
                b"v=DMARC1; p=reject; sp=none; pct=50; adkim=s; aspf=r; rua=mailto:a@b.example!10m; fo=1",
                b"version: STSv1\r\nmode: enforce\r\nmx: mail.example\r\nmx: *.example\r\nmax_age: 604800\r\n",
                b"v=DKIM1; k=ed25519; h=sha256; p=AAAA; t=y:s; n=note",
            ],
            &[
                b"\r\n", b"\r\n ", b" ", b"\t", b";", b"a=b;", b"=", b"h=from:", b"b=", b":", b"(", b")", b"\"", b"\\", b"<", b">", b",", b"a@b,", b"%{", b"%{d}",
                b"%{l99999999999r}", b"%%", b"/", b"a:b ", b"mx ", b"mx: a\r\n", b"A: b\r\n", b"i=50; ", b"ARC-Seal: i=1\r\n", b"\xff", b"\xc3\xa4",
            ],
            authentication,
        );
    }
}
