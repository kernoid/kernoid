// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delivery status notifications (RFC 3464): what the sender of a message gets back when kernoid gives up on some of
//! its recipients (KPR 0002, 10.2). Built with kernoid-mime.

use kernoid_mail::Failure;
use kernoid_mime::{DateTime, Encoding, MessageBuilder, Part};

/// The headers of a message: everything before the first empty line.
fn headers_of(message: &[u8]) -> &[u8] {
    let end = message
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 2)
        .or_else(|| message.windows(2).position(|window| window == b"\n\n").map(|position| position + 1))
        .unwrap_or(message.len());
    &message[..end]
}

/// The enhanced status code (RFC 3463) of a failure: the one its reason starts with, after the reply code, if that says
/// the failure is permanent – as everything reported is.
fn status_of(failure: &Failure) -> &str {
    let mut words = failure.reason.split([' ', '-']).filter(|word| !word.is_empty());
    let first = words.next().unwrap_or_default();
    let code = if first.len() == 3 && first.bytes().all(|b| b.is_ascii_digit()) {
        words.next().unwrap_or_default()
    } else {
        first
    };
    let mut parts = code.split('.');
    let number = |part: Option<&str>| {
        part.is_some_and(|part| (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()))
    };
    let whole = parts.next() == Some("5") && number(parts.next()) && number(parts.next()) && parts.next().is_none();
    if whole { code } else { "5.0.0" }
}

/// The notification to `sender` about `failures` of `original`, from `hostname`; `id` is its Message-ID.
pub fn bounce(hostname: &str, id: &str, sender: &str, original: &[u8], failures: &[Failure]) -> Vec<u8> {
    let mut text = String::from(
        "This is the mail system at kernoid.\r\n\r\nYour message could not be delivered to these recipients:\r\n\r\n",
    );
    for failure in failures {
        text.push_str(&format!("  <{}>: {}\r\n", failure.recipient, failure.reason));
    }
    text.push_str("\r\nThe headers of your message are attached.\r\n");

    let mut status = format!("Reporting-MTA: dns; {hostname}\r\nArrival-Date: {}\r\n", DateTime::now().to_rfc822());
    for failure in failures {
        status.push_str(&format!("\r\nFinal-Recipient: rfc822; {}\r\nAction: failed\r\n", failure.recipient));
        status.push_str(&format!("Status: {}\r\n", status_of(failure)));
        if let Some(remote) = &failure.remote {
            status.push_str(&format!("Remote-MTA: dns; {remote}\r\n"));
        }
        let diagnostic = failure.reason.replace(['\r', '\n'], " ");
        match failure.code {
            Some(_) => status.push_str(&format!("Diagnostic-Code: smtp; {diagnostic}\r\n")),
            None => status.push_str(&format!("Diagnostic-Code: X-kernoid; {diagnostic}\r\n")),
        }
    }

    let report = Part::multipart(
        "report",
        vec![
            Part::text("text/plain", text),
            Part::binary("message/delivery-status", status.into_bytes()).transfer_encoding(Encoding::SevenBit),
            Part::binary("text/rfc822-headers", headers_of(original).to_vec()).transfer_encoding(Encoding::SevenBit),
        ],
    )
    .parameter("report-type", "delivery-status");
    MessageBuilder::new()
        .from(("Mail Delivery System".to_owned(), format!("mailer-daemon@{hostname}")))
        .to([sender])
        .message_id(id)
        .subject("Undelivered Mail Returned to Sender")
        .header("Auto-Submitted", "auto-replied")
        .body(report)
        .write()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bounce_names_the_failures_and_carries_the_headers() {
        let original = b"From: alice@firma.example\r\nSubject: Hello\r\n\r\nThe body stays out.\r\n";
        let failure = Failure {
            recipient: "bob@remote.example".into(),
            remote: Some("mx.remote.example".into()),
            reason: "550 5.1.1 no such user".into(),
            code: Some(550),
        };
        let bounce =
            String::from_utf8(bounce("mx.kernoid.example", "b1@mx.kernoid.example", "alice@firma.example", original, &[failure]))
                .unwrap();
        assert!(bounce.contains("Content-Type: multipart/report"), "{bounce}");
        assert!(bounce.contains("report-type=\"delivery-status\"") || bounce.contains("report-type=delivery-status"));
        assert!(bounce.contains("Final-Recipient: rfc822; bob@remote.example"));
        assert!(bounce.contains("Status: 5.1.1"));
        assert!(bounce.contains("Diagnostic-Code: smtp; 550 5.1.1 no such user"));
        assert!(bounce.contains("Subject: Hello"));
        assert!(!bounce.contains("The body stays out."));
        assert!(bounce.contains("Auto-Submitted: auto-replied"));
        assert!(bounce.contains("Message-ID: <b1@mx.kernoid.example>"));
    }

    #[test]
    fn a_failure_has_the_code_its_reason_names_or_a_permanent_one() {
        let status = |reason: &str| {
            let failure = Failure { recipient: "b@x.example".into(), remote: None, reason: reason.into(), code: None };
            status_of(&failure).to_owned()
        };
        assert_eq!(status("552 5.2.2 The mailbox is full"), "5.2.2");
        assert_eq!(status("550-5.7.26 unauthenticated"), "5.7.26");
        assert_eq!(status("5.1.10 null MX"), "5.1.10");
        for reason in ["450 4.2.1 later", "550 No", "", "gave up after 5.0 days", "550 5.1.1\r\nFinal-Recipient: x", "550 5.1.1.1"] {
            assert_eq!(status(reason), "5.0.0", "{reason}");
        }
    }
}
