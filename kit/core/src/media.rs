// SPDX-License-Identifier: MIT
//! The media type of a file, and which files a browser may show in place: one list for every program (KPR 0027, 5.2).
//! What is stored came from whoever wrote the file, and browsers and programs read an odd type in different ways. So it is
//! read strictly here and written anew ([`MediaType`]): what decides how a file is served and what is sent are the same
//! value. Whoever serves it sends `X-Content-Type-Options: nosniff` with it, so that a browser takes it for nothing else.

use std::{collections::BTreeSet, fmt};

/// What a file is of whose type nothing is known.
const UNKNOWN: &str = "application/octet-stream";

/// What browsers show in place, by these names only: no pages (HTML, SVG, other XML), and no playlists, which name other
/// files to load.
const SHOWN: [&str; 37] = [
    "application/pdf",
    "audio/aac",
    "audio/flac",
    "audio/m4a",
    "audio/mp3",
    "audio/mp4",
    "audio/mpeg",
    "audio/ogg",
    "audio/opus",
    "audio/wav",
    "audio/wave",
    "audio/webm",
    "audio/x-flac",
    "audio/x-m4a",
    "audio/x-wav",
    "image/apng",
    "image/avif",
    "image/bmp",
    "image/gif",
    "image/heic",
    "image/heif",
    "image/jpeg",
    "image/jpg",
    "image/jxl",
    "image/png",
    "image/tiff",
    "image/vnd.microsoft.icon",
    "image/webp",
    "image/x-icon",
    "image/x-ms-bmp",
    "text/plain",
    "video/mp4",
    "video/ogg",
    "video/quicktime",
    "video/webm",
    "video/x-m4v",
    "video/x-matroska",
];

/// What a browser may do with a file of a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shown {
    /// Shown in place as it is: one of the usual types of images, sound and video, PDF or plain text.
    AsIs,
    /// It can carry programs: HTML, SVG and other XML. Never sent as it is to be shown; what becomes of it is the
    /// policy `files.active_content`.
    Active,
    /// Only saved.
    Saved,
}

/// A media type as it is sent: what [`Display`](fmt::Display) writes is the `Content-Type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType {
    /// `type/subtype`, lower case.
    essence: String,
    /// Only for text.
    charset: Option<String>,
}

impl MediaType {
    /// Exactly one `type/subtype`; of its parameters the `charset` of a text stays. Everything else – a list, other
    /// characters, a type of several parts – is a file of unknown type, `application/octet-stream`.
    pub fn read(given: &str) -> Self {
        Self::strict(given).unwrap_or_else(|| Self { essence: UNKNOWN.into(), charset: None })
    }

    fn strict(given: &str) -> Option<Self> {
        // Several header fields are one list with commas to whoever reads them (RFC 9110, 5.3): no comma anywhere.
        if given.contains(',') {
            return None;
        }
        let mut parts = given.split(';');
        let essence = parts.next()?.trim_matches([' ', '\t']).to_ascii_lowercase();
        let (kind, subtype) = essence.split_once('/')?;
        // Parts may have types of their own.
        if !name(kind) || !name(subtype) || kind == "multipart" {
            return None;
        }
        let charset = parts.filter_map(|parameter| parameter.split_once('=')).find_map(|(key, value)| {
            key.trim_matches([' ', '\t']).eq_ignore_ascii_case("charset").then(|| value.trim_matches([' ', '\t']))
        });
        let charset = charset
            .map(|value| value.strip_prefix('"').and_then(|value| value.strip_suffix('"')).unwrap_or(value))
            .filter(|value| kind == "text" && name(value))
            .map(str::to_ascii_lowercase);
        Some(Self { charset, essence })
    }

    /// The type and subtype, lower case, without parameters.
    pub fn essence(&self) -> &str {
        &self.essence
    }

    /// What a browser may do with a file of this type.
    pub fn shown(&self) -> Shown {
        let subtype = self.essence.split_once('/').map_or("", |(_, subtype)| subtype);
        if ["xml", "svg", "html"].iter().any(|active| subtype.contains(active)) {
            Shown::Active
        } else if SHOWN.contains(&self.essence.as_str()) {
            Shown::AsIs
        } else {
            Shown::Saved
        }
    }

    /// Whether it is HTML, which can be written anew to be shown.
    pub fn is_html(&self) -> bool {
        matches!(self.essence.as_str(), "text/html" | "application/xhtml+xml")
    }

    /// Whether it is a PDF, which browsers show with a program of their own.
    pub fn is_pdf(&self) -> bool {
        self.essence == "application/pdf"
    }
}

impl fmt::Display for MediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.essence)?;
        match &self.charset {
            Some(charset) => write!(f, "; charset={charset}"),
            None => Ok(()),
        }
    }
}

/// A name as RFC 6838, 4.2 restricts it.
fn name(text: &str) -> bool {
    text.len() <= 127
        && text.starts_with(|c: char| c.is_ascii_alphanumeric())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

/// A word of a list of blocked file types as it is kept: `.exe`, `video/*`, `application/x-msdownload`; `None` if it is
/// none of these.
pub fn blocked_type(word: &str) -> Option<String> {
    let word = word.trim().to_lowercase();
    if word.len() > 127 || word.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let token =
        |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b));
    if let Some(ending) = word.strip_prefix('.') {
        let fits = !ending.is_empty() && !ending.contains(['/', '\\', '*']) && !ending.ends_with('.');
        return fits.then_some(word);
    }
    let (kind, subtype) = word.split_once('/')?;
    (token(kind) && (subtype == "*" || token(subtype))).then_some(word)
}

/// The entry of `blocked` that keeps out a file of this name and type, if one does. An ending is that of the name, also
/// with dots and spaces behind it, which some systems drop. A type that is not written as one counts as every type it
/// names: others may read it as any of them.
pub fn blocked<'a>(blocked: &'a BTreeSet<String>, name: &str, media_type: &str) -> Option<&'a str> {
    let name = name.to_lowercase();
    let name = name.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let read = MediaType::read(media_type);
    let given = media_type.to_ascii_lowercase();
    let types: BTreeSet<&str> = given
        .split(|c: char| !(c.is_ascii_alphanumeric() || "!#$&-^_.+/".contains(c)))
        .filter(|part| part.contains('/'))
        .chain([read.essence()])
        .collect();
    blocked
        .iter()
        .find(|word| match word.strip_suffix("/*") {
            Some(all) => types.iter().any(|one| one.split('/').next() == Some(all)),
            None if word.starts_with('.') => name.ends_with(word.as_str()),
            None => types.contains(word.as_str()),
        })
        .map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(given: &str) -> (String, bool) {
        let media_type = MediaType::read(given);
        (media_type.to_string(), media_type.shown() == Shown::AsIs)
    }

    #[test]
    fn a_type_is_read_strictly_and_written_anew() {
        for (given, written, shown) in [
            ("image/png", "image/png", true),
            (" Image/PNG ; name=\"a.png\"", "image/png", true),
            ("application/pdf; version=1.7", "application/pdf", true),
            ("text/plain", "text/plain", true),
            ("text/plain;charset=\"UTF-8\"; format=flowed", "text/plain; charset=utf-8", true),
            ("text/plain; charset=a b", "text/plain", true),
            ("text/plain; charset=\"utf-8", "text/plain", true),
            ("image/png; charset=utf-8", "image/png", true),
            ("text/html; charset=utf-8", "text/html; charset=utf-8", false),
            ("image/svg+xml", "image/svg+xml", false),
            ("application/xhtml+xml", "application/xhtml+xml", false),
            ("application/zip", "application/zip", false),
            ("audio/mpegurl", "audio/mpegurl", false),
            ("application/vnd.apple.mpegurl", "application/vnd.apple.mpegurl", false),
            ("image/x-unknown", "image/x-unknown", false),
        ] {
            assert_eq!(sent(given), (written.to_owned(), shown), "{given}");
            // What was written is read as the same again.
            assert_eq!(MediaType::read(written), MediaType::read(given), "{given}");
        }
    }

    #[test]
    fn what_is_not_one_type_is_a_file_of_unknown_type() {
        for given in [
            "",
            "image",
            "image/",
            "/png",
            "image/ png",
            "image /png",
            "image/png/html",
            "image/png\u{b}",
            "image/png\0",
            "image/pn\u{e4}",
            "image/png,text/html",
            "image/png, text/html",
            "image/png; a=b, text/html",
            "image/png;,text/html",
            "image/png;a=\", text/html\"",
            "text/plain; charset=utf-8, text/html",
            "text/plain; charset=utf-8,text/html",
            "text/plain;,image/svg+xml",
            "application/pdf, text/html",
            "multipart/x-mixed-replace; boundary=a",
        ] {
            assert_eq!(sent(given), (UNKNOWN.to_owned(), false), "{given:?}");
        }
    }

    #[test]
    fn what_can_carry_programs() {
        for kind in
            ["text/html", "image/svg+xml", "application/xhtml+xml", "text/xml", "application/atom+xml", "image/SVG"]
        {
            assert_eq!(MediaType::read(kind).shown(), Shown::Active, "{kind}");
        }
        for kind in ["text/csv", "application/zip", "application/javascript", "text/css", "text/html, a/b"] {
            assert_eq!(MediaType::read(kind).shown(), Shown::Saved, "{kind}");
        }
        assert!(MediaType::read("Text/HTML; charset=utf-8").is_html() && !MediaType::read("image/svg+xml").is_html());
        assert!(!MediaType::read("text/html, a/b").is_html());
    }

    #[test]
    fn what_is_blocked() {
        let set: BTreeSet<String> = [".exe", "video/*", "application/x-sh"].map(|w| blocked_type(w).unwrap()).into();
        assert_eq!(blocked(&set, "Setup.EXE", "application/octet-stream"), Some(".exe"));
        assert_eq!(blocked(&set, "setup.exe. .", "text/plain"), Some(".exe"));
        assert_eq!(blocked(&set, "a", "Video/MP4; codecs=x"), Some("video/*"));
        assert_eq!(blocked(&set, "run", "application/x-sh"), Some("application/x-sh"));
        assert_eq!(blocked(&set, "exe", "text/plain"), None);
        assert_eq!(blocked(&set, "a.exe.txt", "videos/x"), None);
        // What is not one type is blocked as each it names, and as the unknown type it is sent as.
        for odd in
            ["application/x-sh, a/b", "a/b,application/X-SH", "application/x-sh\u{b}", "a/b; c=d, application/x-sh"]
        {
            assert_eq!(blocked(&set, "run", odd), Some("application/x-sh"), "{odd:?}");
        }
        assert_eq!(blocked(&set, "a", "image/png, video/mp4"), Some("video/*"));
        let unknown: BTreeSet<String> = [UNKNOWN.to_owned()].into();
        assert_eq!(blocked(&unknown, "a", "image/png, a/b"), Some(UNKNOWN));
        assert_eq!(blocked(&unknown, "a", "image/png"), None);
        for word in ["exe", ".", "", ". exe", "*/*", "a/b/c", "/x", ".a/b", ".exe."] {
            assert_eq!(blocked_type(word), None, "{word}");
        }
        assert_eq!(blocked_type(" .TAR.gz "), Some(".tar.gz".into()));
    }
}
