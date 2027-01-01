// SPDX-License-Identifier: MIT
//! Which files a browser may show in place, in one list for every program (KPR 0027, 5.2). The type of a file is what
//! whoever stored it says; whoever serves it sends `X-Content-Type-Options: nosniff` with it, so that a browser takes
//! it for nothing else.

use std::collections::BTreeSet;

/// What a browser may do with a file of a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shown {
    /// Shown in place as it is: an image, sound, video, PDF or plain text.
    AsIs,
    /// It can carry programs: HTML, SVG and other XML. Never sent as it is to be shown; what becomes of it is the
    /// policy `files.active_content`.
    Active,
    /// Only saved.
    Saved,
}

/// The type and subtype of a media type, lower case, without its parameters.
pub fn essence(media_type: &str) -> String {
    media_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
}

/// What a browser may do with a file of this media type.
pub fn shown(media_type: &str) -> Shown {
    let essence = essence(media_type);
    let Some((kind, subtype)) = essence.split_once('/') else { return Shown::Saved };
    if subtype.contains("xml") || subtype.contains("svg") || subtype.contains("html") {
        return Shown::Active;
    }
    match (kind, subtype) {
        ("image" | "audio" | "video", _) | ("application", "pdf") | ("text", "plain") => Shown::AsIs,
        _ => Shown::Saved,
    }
}

/// Whether a media type is HTML, which can be written anew to be shown.
pub fn is_html(media_type: &str) -> bool {
    matches!(essence(media_type).as_str(), "text/html" | "application/xhtml+xml")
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
/// with dots and spaces behind it, which some systems drop.
pub fn blocked<'a>(blocked: &'a BTreeSet<String>, name: &str, media_type: &str) -> Option<&'a str> {
    let name = name.to_lowercase();
    let name = name.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    let media_type = essence(media_type);
    let kind = media_type.split('/').next().unwrap_or_default();
    blocked
        .iter()
        .find(|word| match word.strip_suffix("/*") {
            Some(all) => all == kind,
            None if word.starts_with('.') => name.ends_with(word.as_str()),
            None => **word == media_type,
        })
        .map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_shown() {
        for kind in
            ["image/png", "IMAGE/JPEG", "audio/ogg", "video/mp4", "application/pdf", "text/plain; charset=utf-8"]
        {
            assert_eq!(shown(kind), Shown::AsIs, "{kind}");
        }
        for kind in
            ["text/html", "image/svg+xml", "application/xhtml+xml", "text/xml", "application/atom+xml", "image/SVG"]
        {
            assert_eq!(shown(kind), Shown::Active, "{kind}");
        }
        for kind in ["", "image", "text/csv", "application/zip", "application/javascript", "text/css"] {
            assert_eq!(shown(kind), Shown::Saved, "{kind}");
        }
        assert!(is_html("Text/HTML; charset=utf-8") && !is_html("image/svg+xml"));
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
        for word in ["exe", ".", "", ". exe", "*/*", "a/b/c", "/x", ".a/b", ".exe."] {
            assert_eq!(blocked_type(word), None, "{word}");
        }
        assert_eq!(blocked_type(" .TAR.gz "), Some(".tar.gz".into()));
    }
}
