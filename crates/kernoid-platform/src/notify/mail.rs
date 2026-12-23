// SPDX-License-Identifier: AGPL-3.0-or-later
//! Mail of notices (KPR 0019, 2), written with kernoid-mime: text and HTML – kernoid's own template, every text of a
//! program escaped –, `Auto-Submitted`, and for kinds that are not security kinds one-click unsubscribe (RFC 8058:
//! `List-Unsubscribe` with an https link and `List-Unsubscribe-Post`).

use kernoid_mime::build::{Address, MessageBuilder};

use crate::notify::Action;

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
    pub german: bool,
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
        let (open, settings, off) = if self.german {
            (
                "Öffnen",
                "Diese Nachricht kommt nach Ihren Benachrichtigungs-Einstellungen.",
                "Mails dieser Art abbestellen",
            )
        } else {
            ("Open", "You get this message because of your notification settings.", "Stop mail of this kind")
        };
        let mut text = String::new();
        let mut html = String::from(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body style=\"font-family:sans-serif\">",
        );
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
                html.push_str(&format!("<p><a href=\"{}\">{open}</a></p>", escape(link)));
            }
            for action in &entry.actions {
                text.push_str(&format!("{}: {}\n", action.label, action.link));
                html.push_str(&format!("<p><a href=\"{}\">{}</a></p>", escape(&action.link), escape(&action.label)));
            }
            text.push('\n');
        }
        text.push_str("-- \n");
        text.push_str(settings);
        text.push('\n');
        html.push_str(&format!("<hr><p style=\"color:#666;font-size:small\">{}", escape(settings)));
        if let Some(url) = &self.unsubscribe {
            text.push_str(&format!("{off}: {url}\n"));
            html.push_str(&format!(" <a href=\"{}\">{}</a>", escape(url), escape(off)));
        }
        html.push_str("</p></body></html>");
        let mut builder = MessageBuilder::new()
            .from(Address::from(self.from.as_str()))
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
            german: false,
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
}
