// SPDX-License-Identifier: MIT
//! What a reader shows of a message: the text, HTML and attachment parts as RFC 8621, 4.1.4 chooses them. HTML as
//! plain text – for search and Sieve its full rendering, for previews its readable text only – is kernoid-markup's
//! (`kernoid_markup::html`).

use crate::message::{MessageRef, PartRef};

fn is_inline_media(media_type: &str) -> bool {
    media_type.starts_with("image/") || media_type.starts_with("audio/") || media_type.starts_with("video/")
}

struct Walk<'m> {
    message: MessageRef<'m>,
    attachments: Vec<usize>,
}

impl<'m> Walk<'m> {
    fn part(&self, index: usize) -> PartRef<'m> {
        self.message.message().part(index).expect("a part of the message")
    }

    /// `parseStructure` of RFC 8621, 4.1.4.
    fn structure(
        &mut self,
        parts: &[usize],
        multipart_type: &str,
        in_alternative: bool,
        mut html: Option<&mut Vec<usize>>,
        mut text: Option<&mut Vec<usize>>,
    ) {
        let text_length = text.as_ref().map(|list| list.len());
        let html_length = html.as_ref().map(|list| list.len());
        for (i, &index) in parts.iter().enumerate() {
            let part = self.part(index);
            let media_type = part.media_type();
            let disposition_attachment =
                part.content_disposition().is_some_and(|d| d.ctype().eq_ignore_ascii_case("attachment"));
            let is_inline = !disposition_attachment
                && (media_type == "text/plain" || media_type == "text/html" || is_inline_media(media_type))
                && (i == 0
                    || (multipart_type != "related"
                        && (is_inline_media(media_type) || part.attachment_name().is_none())));
            if part.is_multipart() {
                let sub_type = media_type.split_once('/').map_or("", |(_, sub)| sub).to_owned();
                let children: Vec<usize> = part.children().map(|child| child.id()).collect();
                self.structure(
                    &children,
                    &sub_type,
                    in_alternative || sub_type == "alternative",
                    html.as_deref_mut(),
                    text.as_deref_mut(),
                );
            } else if is_inline {
                if multipart_type == "alternative" {
                    match media_type {
                        "text/plain" => {
                            if let Some(list) = text.as_deref_mut() {
                                list.push(index);
                            }
                        }
                        "text/html" => {
                            if let Some(list) = html.as_deref_mut() {
                                list.push(index);
                            }
                        }
                        _ => self.attachments.push(index),
                    }
                    continue;
                } else if in_alternative {
                    if media_type == "text/plain" {
                        html = None;
                    }
                    if media_type == "text/html" {
                        text = None;
                    }
                }
                if let Some(list) = text.as_deref_mut() {
                    list.push(index);
                }
                if let Some(list) = html.as_deref_mut() {
                    list.push(index);
                }
                if (text.is_none() || html.is_none()) && is_inline_media(media_type) {
                    self.attachments.push(index);
                }
            } else {
                self.attachments.push(index);
            }
        }
        if multipart_type == "alternative"
            && let (Some(text), Some(html)) = (text, html)
        {
            let (text_length, html_length) = (text_length.unwrap_or(0), html_length.unwrap_or(0));
            if text_length == text.len() && html_length != html.len() {
                text.extend_from_slice(&html[html_length..]);
            }
            if html_length == html.len() && text_length != text.len() {
                html.extend_from_slice(&text[text_length..]);
            }
        }
    }
}

/// The text body, HTML body and attachments of a message, as part ids.
pub(crate) fn structure(message: MessageRef<'_>) -> (Vec<usize>, Vec<usize>, Vec<usize>) {
    let (mut text, mut html) = (Vec::new(), Vec::new());
    let mut walk = Walk { message, attachments: Vec::new() };
    walk.structure(&[message.root_index()], "mixed", false, Some(&mut html), Some(&mut text));
    (text, html, walk.attachments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Message;

    fn types(parts: Vec<PartRef<'_>>) -> Vec<String> {
        parts.iter().map(|part| part.media_type().to_owned()).collect()
    }

    #[test]
    fn bodies_of_rfc_8621() {
        // The example of RFC 8621, 4.1.4, its parts named by their content.
        let raw = "Subject: x\r\nContent-Type: multipart/mixed; boundary=1\r\n\r\n\
--1\r\nContent-Type: text/plain\r\n\r\nA\r\n\
--1\r\nContent-Type: multipart/mixed; boundary=2\r\n\r\n\
--2\r\nContent-Type: multipart/alternative; boundary=3\r\n\r\n\
--3\r\nContent-Type: multipart/mixed; boundary=4\r\n\r\n\
--4\r\nContent-Type: text/plain\r\n\r\nB\r\n\
--4\r\nContent-Type: image/jpeg\r\nContent-Disposition: inline\r\n\r\nC\r\n\
--4\r\nContent-Type: text/plain\r\n\r\nD\r\n--4--\r\n\
--3\r\nContent-Type: multipart/related; boundary=5\r\n\r\n\
--5\r\nContent-Type: text/html\r\n\r\nE\r\n\
--5\r\nContent-Type: image/jpeg\r\n\r\nF\r\n--5--\r\n--3--\r\n\
--2\r\nContent-Type: image/jpeg\r\nContent-Disposition: attachment\r\n\r\nG\r\n\
--2\r\nContent-Type: application/x-excel\r\n\r\nH\r\n\
--2\r\nContent-Type: message/rfc822\r\n\r\nSubject: J\r\n\r\nJ\r\n--2--\r\n\
--1\r\nContent-Type: text/plain\r\n\r\nK\r\n--1--\r\n";
        let message = Message::parse(raw.as_bytes()).unwrap();
        let names = |parts: Vec<PartRef<'_>>| -> String {
            parts.iter().map(|part| String::from_utf8_lossy(&part.raw_body()[..1]).into_owned()).collect()
        };
        let root = message.root();
        assert_eq!(names(root.text_body()), "ABCDK");
        assert_eq!(names(root.html_body()), "AEK");
        assert_eq!(names(root.attachments()), "CFGHS");
        assert!(root.has_attachments());
    }

    #[test]
    fn bodies_of_simple_messages() {
        let plain = Message::parse(b"Subject: x\r\n\r\nHello\r\n").unwrap();
        assert_eq!(types(plain.root().text_body()), ["text/plain"]);
        assert_eq!(types(plain.root().html_body()), ["text/plain"]);
        assert!(!plain.root().has_attachments());
        assert_eq!(plain.root().body_html(0), None);
        assert_eq!(plain.root().body_preview(3).as_deref(), Some("Hel"));
        let html = Message::parse(b"Content-Type: text/html\r\n\r\n<p>Hi <i>there</i></p>").unwrap();
        assert_eq!(html.root().body_text(0).as_deref(), Some("Hi there"));
        assert_eq!(html.root().body_html(0).as_deref(), Some("<p>Hi <i>there</i></p>"));
        let pdf = Message::parse(b"Content-Type: application/pdf\r\n\r\n%PDF").unwrap();
        assert!(pdf.root().text_body().is_empty());
        assert_eq!(types(pdf.root().attachments()), ["application/pdf"]);
    }
}
