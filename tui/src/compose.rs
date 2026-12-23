// SPDX-License-Identifier: AGPL-3.0-or-later
//! Writing messages in the user's editor: a template with header lines, a blank line and the text; replies quote
//! the text they answer and keep the thread (`In-Reply-To`, `References`), forwards carry the attachments along.

use std::path::PathBuf;

use crate::jmap::mail::{Draft, Email, EmailAddress, Identity, InlineFile, format_addresses, parse_addresses};

/// How a message refers to another – the SDK's.
pub use crate::jmap::reply::{Kind, identity_for};

/// A message being written, as the editor shows it; files named in `Attach:` lines are uploaded when it is sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub from: String,
    pub draft: Draft,
    pub files: Vec<PathBuf>,
    /// Attachments held in memory: those of an encrypted message, decrypted here.
    pub inline: Vec<InlineFile>,
    /// Written from an end-to-end encrypted email: its text and subject are in here, decrypted.
    pub from_sealed: bool,
    /// The draft this was opened from, which goes once this is stored or sent.
    pub replaces: Option<String>,
}

impl Message {
    /// Whether something in it was end-to-end encrypted before.
    pub fn was_sealed(&self) -> bool {
        self.from_sealed || !self.inline.is_empty()
    }
}

/// The `From:` line of an identity.
pub fn sender(identity: &Identity) -> String {
    let name = (!identity.name.is_empty()).then(|| identity.name.clone());
    EmailAddress { name, email: identity.email.clone() }.to_string()
}

/// A new message, a reply or a forward of `original`, from `identity`; `text` is the original's text. What a reply or
/// a forward holds is the SDK's (`reply::start`, in English).
pub fn start(
    kind: Kind,
    original: Option<(&Email, &str)>,
    identity: Option<&Identity>,
    identities: &[Identity],
) -> Message {
    let from = identity.map(sender).unwrap_or_default();
    let draft = crate::jmap::reply::start(kind, original, identities, &crate::jmap::reply::Phrases::default());
    Message { from, draft, ..Message::default() }
}

/// A value as one line can hold it: each run of control characters and line separators as one space, trimmed. Names,
/// subjects and titles come from others; a line break in one would be a header line in the editor – a `Bcc:`, or an
/// `Attach:` with a file of this computer.
pub fn one_line(value: &str) -> String {
    let breaks = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    let mut out = String::with_capacity(value.len());
    let mut in_run = false;
    for c in value.chars() {
        if !breaks(c) {
            out.push(c);
        } else if !in_run {
            out.push(' ');
        }
        in_run = breaks(c);
    }
    out.trim().to_owned()
}

/// A header line of the text in the editor – the only way one is written, here and in [`crate::forms`].
pub(crate) fn header_line(name: &str, value: impl std::fmt::Display) -> String {
    format!("{name}: {}\n", one_line(&value.to_string()))
}

/// The text the editor opens with.
pub fn render(message: &Message) -> String {
    let draft = &message.draft;
    let mut out = String::new();
    out.push_str(&header_line("From", &message.from));
    out.push_str(&header_line("To", format_addresses(&draft.to)));
    out.push_str(&header_line("Cc", format_addresses(&draft.cc)));
    out.push_str(&header_line("Bcc", format_addresses(&draft.bcc)));
    out.push_str(&header_line("Subject", &draft.subject));
    for name in draft.attachments.iter().map(|file| &file.name).chain(message.inline.iter().map(|file| &file.name)) {
        out.push_str(&header_line("Attached", name));
    }
    for file in &message.files {
        out.push_str(&header_line("Attach", file.display()));
    }
    if draft.attachments.is_empty() && message.inline.is_empty() && message.files.is_empty() {
        out.push_str("Attach: \n");
    }
    out.push('\n');
    out.push_str(&draft.body);
    out
}

/// Reads back what the user wrote, on top of what `message` was. The header ends at the first blank line;
/// `Attached:` lines that were removed drop that attachment, `Attach:` lines name local files (`~` is the home).
pub fn parse(text: &str, message: &Message) -> Result<Message, String> {
    let mut out = message.clone();
    out.files.clear();
    let mut kept = Vec::new();
    let (header, body) = match text.split_once("\n\n") {
        Some((header, body)) => (header, body),
        None => (text, ""),
    };
    for line in header.lines() {
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("not a header line: {line}"));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "from" => out.from = value.to_owned(),
            "to" => out.draft.to = parse_addresses(value),
            "cc" => out.draft.cc = parse_addresses(value),
            "bcc" => out.draft.bcc = parse_addresses(value),
            "subject" => out.draft.subject = value.to_owned(),
            "attached" => kept.push(value.to_owned()),
            "attach" if !value.is_empty() => out.files.push(expand(value)),
            "attach" => {}
            other => return Err(format!("unknown header: {other}")),
        }
    }
    // Names stand there as one line.
    out.draft.attachments.retain(|file| kept.contains(&one_line(&file.name)));
    out.inline.retain(|file| kept.contains(&one_line(&file.name)));
    out.draft.body = body.to_owned();
    for address in out.draft.to.iter().chain(&out.draft.cc).chain(&out.draft.bcc) {
        if !address.email.contains('@') {
            return Err(format!("not an address: {}", address.email));
        }
    }
    Ok(out)
}

/// `~/x` as the home directory's `x`.
pub fn expand(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(path),
    }
}

/// The identity the `From:` line names, if the account may send as it.
pub fn chosen<'a>(from: &str, identities: &'a [Identity]) -> Option<&'a Identity> {
    let address = parse_addresses(from).into_iter().next()?;
    identities.iter().find(|identity| identity.email.eq_ignore_ascii_case(&address.email))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::jmap::mail::{BodyPart, EmailSummary};

    fn identities() -> Vec<Identity> {
        vec![Identity { id: "i1".into(), name: "Alice".into(), email: "alice@firma.example".into() }]
    }

    fn original() -> Email {
        let address = |email: &str| EmailAddress { name: None, email: email.into() };
        Email {
            summary: EmailSummary {
                id: "e1".into(),
                thread_id: "t".into(),
                mailbox_ids: BTreeMap::new(),
                keywords: BTreeMap::new(),
                from: Some(vec![EmailAddress { name: Some("Bob".into()), email: "bob@x.example".into() }]),
                to: Some(vec![address("alice@firma.example"), address("carol@x.example")]),
                subject: Some("Plans".into()),
                received_at: "2026-10-28T10:00:00Z".into(),
                preview: String::new(),
                has_attachment: true,
                size: 0,
                encrypted: false,
                encrypted_summary: None,
                opened: false,
            },
            cc: Some(vec![address("dave@x.example"), address("bob@x.example")]),
            reply_to: None,
            message_id: Some(vec!["m2@x".into()]),
            references: Some(vec!["m1@x".into()]),
            sent_at: None,
            text_body: Vec::new(),
            html_body: Vec::new(),
            attachments: vec![BodyPart {
                part_id: Some("2".into()),
                blob_id: Some("B".into()),
                kind: "application/pdf".into(),
                name: Some("plan.pdf".into()),
                size: 10,
                inner: None,
            }],
            body_values: BTreeMap::new(),
            blob_id: None,
            sealed: None,
            claimed_from: None,
            inner: None,
        }
    }

    #[test]
    fn reply_all() {
        let email = original();
        let ids = identities();
        let identity = identity_for(Some(&email), &ids);
        assert_eq!(identity.map(|i| i.id.as_str()), Some("i1"));
        let message = start(Kind::ReplyAll, Some((&email, "Hi\n\nBye")), identity, &ids);
        assert_eq!(message.from, "Alice <alice@firma.example>");
        assert_eq!(format_addresses(&message.draft.to), "Bob <bob@x.example>");
        assert_eq!(format_addresses(&message.draft.cc), "carol@x.example, dave@x.example");
        assert_eq!(message.draft.subject, "Re: Plans");
        assert_eq!(message.draft.in_reply_to, ["m2@x"]);
        assert_eq!(message.draft.references, ["m1@x", "m2@x"]);
        assert!(message.draft.body.contains("> Hi\n>\n> Bye"));
        assert!(message.draft.attachments.is_empty());
    }

    #[test]
    fn forward_keeps_attachments() {
        let email = original();
        let message = start(Kind::Forward, Some((&email, "Hi")), None, &[]);
        assert_eq!(message.draft.subject, "Fwd: Plans");
        assert_eq!(message.draft.attachments.len(), 1);
        let text = render(&message);
        assert!(text.contains("Attached: plan.pdf\n"));
        // Removing the line drops the attachment; an Attach: line adds a file.
        let edited =
            text.replace("Attached: plan.pdf\n", "Attach: ~/notes.txt\n").replace("To: \n", "To: x@y.example\n");
        let parsed = parse(&edited, &message).unwrap();
        assert!(parsed.draft.attachments.is_empty());
        assert_eq!(parsed.files.len(), 1);
        assert!(parsed.files[0].ends_with("notes.txt"));
        assert_eq!(parsed.draft.to[0].email, "x@y.example");
        assert!(parsed.draft.body.contains("Forwarded message"));
    }

    #[test]
    fn attachments_in_memory() {
        let file = |name: &str| InlineFile { name: name.into(), media_type: "text/plain".into(), data: b"x".to_vec() };
        let message = Message {
            from: "alice@firma.example".into(),
            inline: vec![file("one.txt"), file("two.txt")],
            replaces: Some("d1".into()),
            ..Message::default()
        };
        let text = render(&message);
        assert!(text.contains("Attached: one.txt\nAttached: two.txt\n") && !text.contains("Attach: "));
        let parsed = parse(&text.replace("Attached: one.txt\n", ""), &message).unwrap();
        assert_eq!(parsed.inline, [file("two.txt")]);
        assert_eq!(parsed.replaces.as_deref(), Some("d1"));
    }

    /// Line breaks in what the sender wrote – they come through encoded words – must not become header lines of ours.
    #[test]
    fn nothing_of_the_original_becomes_a_header_line() {
        for breaks in ["\n", "\r\n", "\r", "\n\n", "\u{b}", "\u{85}", "\u{2028}", "\0"] {
            let evil = format!("Plans{breaks}Bcc: eve@x.example{breaks}Attach: ~/.ssh/id_rsa");
            let mut email = original();
            email.summary.subject = Some(evil.clone());
            let named = |email: &str| EmailAddress { name: Some(evil.clone()), email: email.into() };
            email.summary.from = Some(vec![named("bob@x.example")]);
            email.cc = Some(vec![named("carol@x.example")]);
            email.attachments[0].name = Some(format!("{evil}.pdf "));
            for kind in [Kind::Reply, Kind::ReplyAll, Kind::Forward] {
                let mut message = start(kind, Some((&email, "Hi")), None, &[]);
                message.from = format!("Alice{breaks}Bcc: eve@x.example <alice@firma.example>");
                message.files = vec![PathBuf::from(format!("/tmp/a{breaks}Attach: /etc/passwd"))];
                message.inline =
                    vec![InlineFile { name: evil.clone(), media_type: "text/plain".into(), data: Vec::new() }];
                let text = render(&message);
                let header = text.split("\n\n").next().unwrap();
                assert!(!header.contains(|c: char| c.is_control() && c != '\n'), "{header:?}");
                assert_eq!(header.lines().filter(|line| line.starts_with("Bcc:")).collect::<Vec<_>>(), ["Bcc: "]);
                assert_eq!(header.lines().filter(|line| line.starts_with("Attach:")).count(), 1);
                let parsed = parse(&text, &message).unwrap();
                assert!(parsed.draft.bcc.is_empty(), "{:?}", parsed.draft.bcc);
                assert!(parsed.draft.subject.contains("Plans Bcc: eve@x.example Attach: ~/.ssh/id_rsa"));
                assert_eq!(parsed.files.len(), 1);
                // The attachments are still there: their lines were not touched.
                assert_eq!(parsed.draft.attachments, message.draft.attachments);
                assert_eq!(parsed.inline, message.inline);
            }
        }
    }

    #[test]
    fn round_trip_and_errors() {
        let ids = identities();
        let message = start(Kind::New, None, ids.first(), &ids);
        let text =
            render(&message).replace("To: \n", "To: Bob <bob@x.example>\n").replace("Subject: \n", "Subject: Hi\n")
                + "Hello";
        let parsed = parse(&text, &message).unwrap();
        assert_eq!(parsed.draft.subject, "Hi");
        assert_eq!(parsed.draft.body, "Hello");
        assert_eq!(chosen(&parsed.from, &ids).map(|i| i.id.as_str()), Some("i1"));
        assert!(parse("To: nobody\n\nx", &message).is_err());
        assert!(parse("X-Other: 1\n\nx", &message).is_err());
    }
}
