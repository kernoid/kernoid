// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mail of notices (KPR 0019, 2), written with kernoid-mime: text and HTML – kernoid's own template, every text of a
//! program escaped –, `Auto-Submitted`, and for kinds that are not security kinds one-click unsubscribe (RFC 8058:
//! `List-Unsubscribe` with an https link and `List-Unsubscribe-Post`).

use kernoid_mime::build::{Address, MessageBuilder};

use crate::notify::Action;

/// Whose mail it is: the program people know, where kernoid is built into one. Its name is the sender's, its logo stands
/// above the text, its colour is that of the links.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Letterhead {
    pub name: String,
    /// The logo on a light ground, as PNG: mail programs do not show SVG. It is part of the message, nothing is loaded.
    /// Without it, the name stands there.
    pub logo: Option<Vec<u8>>,
    /// `#rrggbb`, to be read on white.
    pub accent: Option<String>,
}

impl Letterhead {
    fn sender(&self, from: &str) -> Address {
        Address::new(Some(self.name.as_str()), from)
    }

    /// Where the HTML refers to the logo.
    fn content_id(from: &str) -> String {
        format!("logo@{}", from.rsplit_once('@').map_or("kernoid.invalid", |(_, domain)| domain))
    }

    /// The HTML up to the text.
    fn opening(&self, from: &str) -> String {
        let name = escape(&self.name);
        let above = match &self.logo {
            Some(_) => {
                format!("<p><img src=\"cid:{}\" alt=\"{name}\" height=\"40\"></p>", escape(&Self::content_id(from)))
            }
            None => format!("<p style=\"font-size:larger;font-weight:bold\">{name}</p>"),
        };
        // A ground of its own: the logo and the colour are for a light one.
        format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head>\
             <body style=\"font-family:sans-serif;background:#ffffff;color:#1b2126\">{above}"
        )
    }

    /// The attribute of a link.
    fn link(&self) -> String {
        self.accent.as_ref().map(|accent| format!(" style=\"color:{}\"", escape(accent))).unwrap_or_default()
    }

    fn with_logo(&self, builder: MessageBuilder, from: &str) -> MessageBuilder {
        match &self.logo {
            Some(logo) => builder.inline("image/png", Self::content_id(from), logo.clone()),
            None => builder,
        }
    }

    /// A message of its own with this head: `text` as it is, and as HTML – its paragraphs, and a paragraph that is an
    /// address as a link.
    pub fn letter(&self, from: &str, to: &str, subject: &str, text: &str) -> Vec<u8> {
        let mut html = self.opening(from);
        for paragraph in text.replace("\r\n", "\n").split("\n\n").map(str::trim).filter(|text| !text.is_empty()) {
            let safe = escape(paragraph);
            let address = (paragraph.starts_with("https://") || paragraph.starts_with("http://"))
                && !paragraph.contains(char::is_whitespace);
            if address {
                html.push_str(&format!("<p><a href=\"{safe}\"{}>{safe}</a></p>", self.link()));
            } else {
                html.push_str(&format!("<p style=\"white-space:pre-wrap\">{safe}</p>"));
            }
        }
        html.push_str("</body></html>");
        let host = from.rsplit_once('@').map_or("kernoid.invalid", |(_, domain)| domain);
        let builder = MessageBuilder::new()
            .from(self.sender(from))
            .to([Address::from(to)])
            .subject(subject)
            .message_id(format!("{}@{host}", uuid::Uuid::now_v7()))
            .header("Auto-Submitted", "auto-generated")
            .text_body(text)
            .html_body(html);
        self.with_logo(builder, from).write()
    }
}

/// One entry of a mail: a notice, or a group of collected notices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Entry {
    pub heading: String,
    pub text: String,
    pub link: Option<String>,
    pub actions: Vec<Action>,
}

/// A mail to write.
#[derive(Debug, Clone, Default)]
pub(crate) struct Letter {
    /// Its `Message-ID`: the same if it has to be sent again.
    pub id: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub entries: Vec<Entry>,
    /// The one-click unsubscribe link, for a mail of one kind that is not a security kind.
    pub unsubscribe: Option<String>,
    /// BCP 47 primary tag (`"de"`, `"pl"`, else English).
    pub language: String,
    /// kernoid's own look without one.
    pub head: Option<Letterhead>,
}

/// `text` safe in HTML.
pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

impl Letter {
    pub fn write(self) -> Vec<u8> {
        let (open, settings, off) = match self.language.as_str() {
            "de" => (
                "Öffnen",
                "Diese Nachricht kommt nach Ihren Benachrichtigungs-Einstellungen.",
                "Mails dieser Art abbestellen",
            ),
            "pl" => (
                "Otwórz",
                "Otrzymujesz tę wiadomość zgodnie z Twoimi ustawieniami powiadomień.",
                "Zrezygnuj z e-maili tego typu",
            ),
            _ => ("Open", "You get this message because of your notification settings.", "Stop mail of this kind"),
        };
        let mut text = String::new();
        let mut html = match &self.head {
            Some(head) => head.opening(&self.from),
            None => String::from(
                "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body style=\"font-family:sans-serif\">",
            ),
        };
        let style = self.head.as_ref().map(Letterhead::link).unwrap_or_default();
        for entry in &self.entries {
            text.push_str(&entry.heading);
            text.push_str("\n\n");
            html.push_str(&format!("<h3>{}</h3>", escape(&entry.heading)));
            if !entry.text.is_empty() {
                text.push_str(&entry.text);
                text.push_str("\n\n");
                html.push_str(&format!("<p style=\"white-space:pre-wrap\">{}</p>", escape(&entry.text)));
            }
            if let Some(link) = &entry.link {
                text.push_str(&format!("{open}: {link}\n"));
                html.push_str(&format!("<p><a href=\"{}\"{style}>{open}</a></p>", escape(link)));
            }
            for action in &entry.actions {
                text.push_str(&format!("{}: {}\n", action.label, action.link));
                html.push_str(&format!(
                    "<p><a href=\"{}\"{style}>{}</a></p>",
                    escape(&action.link),
                    escape(&action.label)
                ));
            }
            text.push('\n');
        }
        text.push_str("-- \n");
        text.push_str(settings);
        text.push('\n');
        html.push_str(&format!("<hr><p style=\"color:#666;font-size:small\">{}", escape(settings)));
        if let Some(url) = &self.unsubscribe {
            text.push_str(&format!("{off}: {url}\n"));
            html.push_str(&format!(" <a href=\"{}\"{style}>{}</a>", escape(url), escape(off)));
        }
        html.push_str("</p></body></html>");
        let sender = match &self.head {
            Some(head) => head.sender(&self.from),
            None => Address::from(self.from.as_str()),
        };
        let mut builder = MessageBuilder::new()
            .from(sender)
            .to([Address::from(self.to.as_str())])
            .subject(self.subject)
            .message_id(self.id)
            .header("Auto-Submitted", "auto-generated")
            .text_body(text)
            .html_body(html);
        if let Some(url) = &self.unsubscribe {
            builder = builder
                .header("List-Unsubscribe", format!("<{url}>"))
                .header("List-Unsubscribe-Post", "List-Unsubscribe=One-Click");
        }
        if let Some(head) = &self.head {
            builder = head.with_logo(builder, &self.from);
        }
        builder.write()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_escaped_and_unsubscribe_is_one_click() {
        let letter = Letter {
            id: "abc@firma.example".into(),
            from: "kernoid@firma.example".into(),
            to: "alice@firma.example".into(),
            subject: "A <b>test</b>".into(),
            entries: vec![Entry {
                heading: "<script>alert(1)</script>".into(),
                text: "Tom & Jerry".into(),
                link: Some("https://app.example/x?a=1&b=2".into()),
                actions: vec![],
            }],
            unsubscribe: Some("https://login.firma.example/notify/unsubscribe/abc".into()),
            language: "en".into(),
            head: None,
        };
        let raw = String::from_utf8(letter.write()).unwrap();
        let message = kernoid_mime::message::Message::parse(raw.as_bytes()).unwrap();
        let root = message.root();
        let header = |name: &str| root.header(name).map(|value| value.unfolded().trim().to_owned());
        assert_eq!(header("List-Unsubscribe").as_deref(), Some("<https://login.firma.example/notify/unsubscribe/abc>"));
        assert_eq!(header("List-Unsubscribe-Post").as_deref(), Some("List-Unsubscribe=One-Click"));
        assert_eq!(header("Message-ID").as_deref(), Some("<abc@firma.example>"));
        assert_eq!(header("Auto-Submitted").as_deref(), Some("auto-generated"));
        let html = root.body_html(0).unwrap_or_default();
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(!html.contains("<script>"));
        assert!(html.contains("a=1&amp;b=2"));
    }

    #[test]
    fn a_letterhead_names_the_program_and_brings_its_logo_along() {
        let head = Letterhead {
            name: "Tom & Jerry".into(),
            logo: Some(b"\x89PNG\r\n\x1a\n".to_vec()),
            accent: Some("#8a1c4a".into()),
        };
        let own = head.letter(
            "no-reply@a.example",
            "b@b.example",
            "Hi",
            "One <b>\r\n\r\nhttps://a.example/#x\r\n\r\nTwo\r\n",
        );
        let notice = Letter {
            from: "no-reply@a.example".into(),
            to: "b@b.example".into(),
            entries: vec![Entry { link: Some("https://a.example/#x".into()), ..Entry::default() }],
            head: Some(head.clone()),
            ..Letter::default()
        };
        for raw in [own, notice.write()] {
            let message = kernoid_mime::message::Message::parse(&raw).unwrap();
            let root = message.root();
            let from = root.header("From").map(|value| value.unfolded().trim().to_owned()).unwrap();
            assert!(from.contains("Tom & Jerry") && from.contains("<no-reply@a.example>"), "{from}");
            let html = root.body_html(0).unwrap_or_default();
            assert!(html.contains("<img src=\"cid:logo@a.example\" alt=\"Tom &amp; Jerry\""), "{html}");
            assert!(html.contains("<a href=\"https://a.example/#x\" style=\"color:#8a1c4a\">"), "{html}");
            assert!(!html.contains("<b>") && !html.contains("kernoid"), "{html}");
            let raw = String::from_utf8_lossy(&raw);
            assert!(raw.contains("<logo@a.example>") && raw.contains("image/png"), "{raw}");
        }
        // Without a picture, the name.
        let plain = Letterhead { name: "Notes".into(), ..Letterhead::default() };
        let raw = plain.letter("a@a.example", "b@b.example", "Hi", "One");
        let message = kernoid_mime::message::Message::parse(&raw).unwrap();
        let html = message.root().body_html(0).unwrap_or_default();
        assert!(html.contains(">Notes</p>") && !html.contains("<img"), "{html}");
    }
}
