// SPDX-License-Identifier: AGPL-3.0-or-later
//! The media type a file is served with. What is stored came from whoever wrote the file, and browsers and programs read
//! an odd one in different ways. So it is read strictly here and written anew: what decides how a file is served and what
//! is sent are the same value.

use axum::http::HeaderValue;

const UNKNOWN: &str = "application/octet-stream";

/// What browsers show in place, by these names only: no pages (HTML, SVG, other XML), and no playlists, which name other
/// files to load.
#[cfg(any(test, feature = "data"))]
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

/// A media type as it is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MediaType {
    /// `type/subtype`, lower case.
    essence: String,
    /// Only for text.
    charset: Option<String>,
}

impl MediaType {
    /// Exactly one `type/subtype`; of its parameters the `charset` of a text stays. Everything else – a list, other
    /// characters, a type of several parts – is a file of unknown type.
    pub(crate) fn read(given: &str) -> Self {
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

    /// Whether a browser may show it in place.
    #[cfg(any(test, feature = "data"))]
    pub(crate) fn shown(&self) -> bool {
        SHOWN.contains(&self.essence.as_str())
    }

    #[cfg(any(test, feature = "data"))]
    pub(crate) fn is_pdf(&self) -> bool {
        self.essence == "application/pdf"
    }

    pub(crate) fn header(&self) -> HeaderValue {
        let value = match &self.charset {
            Some(charset) => format!("{}; charset={charset}", self.essence),
            None => self.essence.clone(),
        };
        HeaderValue::from_str(&value).unwrap_or(HeaderValue::from_static(UNKNOWN))
    }
}

/// A name as RFC 6838, 4.2 restricts it.
fn name(text: &str) -> bool {
    text.len() <= 127
        && text.starts_with(|c: char| c.is_ascii_alphanumeric())
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::{MediaType, UNKNOWN};

    fn sent(given: &str) -> (String, bool) {
        let media_type = MediaType::read(given);
        (media_type.header().to_str().unwrap().to_owned(), media_type.shown())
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
}
