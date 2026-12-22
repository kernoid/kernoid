// SPDX-License-Identifier: MIT
//! The base subject (RFC 5256, 2.1): what is left of a subject without reply and forward markers and list tags – for
//! threads and for sorting. Besides `Re:`, `Fw:` and `Fwd:`, the markers mail programs write in other languages are
//! taken off too (`AW:`, `WG:`, `SV:`, `Antw:` …), and counters (`Re[2]:`, `Re(2):`).

/// Reply and forward markers, in lower case; RFC 5256 names `re`, `fw` and `fwd`.
const MARKERS: [&str; 39] = [
    "re",
    "fw",
    "fwd",
    "aw",
    "wg",
    "sv",
    "vs",
    "vb",
    "antw",
    "doorst",
    "rif",
    "odp",
    "pd",
    "ynt",
    "ilt",
    "enc",
    "res",
    "tr",
    "rv",
    "ref",
    "vl",
    "fs",
    "vá",
    "továbbítás",
    "trs",
    "réf",
    "wtrs",
    "atb",
    "pārs",
    "ats",
    "persiųsta",
    "απ",
    "σχετ",
    "πρθ",
    "השב",
    "הועבר",
    "回复",
    "转发",
    "回覆",
];

/// A marker at the start of `text` (with a counter and the colon): what follows it.
fn marker(text: &str) -> Option<&str> {
    for marker in MARKERS {
        if !text.get(..marker.len()).is_some_and(|start| start.to_lowercase() == marker) {
            continue;
        }
        let mut rest = &text[marker.len()..];
        if let Some(open) = rest.strip_prefix(['[', '(']) {
            match open.trim_start_matches(|c: char| c.is_ascii_digit()).strip_prefix([']', ')']) {
                Some(after) => rest = after,
                None => continue,
            }
        }
        let rest = rest.trim_start();
        if let Some(rest) = rest.strip_prefix([':', '：']) {
            return Some(rest);
        }
    }
    None
}

/// A list tag (`[list] `) at the start of `text`: what follows it.
fn blob(text: &str) -> Option<&str> {
    let rest = text.strip_prefix('[')?;
    let (_, after) = rest.split_at(rest.find(['[', ']'])?);
    Some(after.strip_prefix(']')?.trim_start())
}

/// The base subject of a subject (decoded already), in time that grows with its length.
pub fn base_subject(subject: &str) -> String {
    // (1) White space as single spaces.
    let subject: String = subject.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut text = &subject[..];
    loop {
        let before = text.len();
        // (2) Trailers: `(fwd)`.
        loop {
            text = text.trim_end();
            match text.len().checked_sub(5).and_then(|at| text.split_at_checked(at)) {
                Some((start, end)) if end.eq_ignore_ascii_case("(fwd)") => text = start,
                _ => break,
            }
        }
        // (3) Leaders: markers, each perhaps after list tags.
        text = text.trim_start();
        loop {
            let mut rest = text;
            while let Some(after) = blob(rest) {
                rest = after;
            }
            match marker(rest) {
                Some(after) => text = after.trim_start(),
                None => break,
            }
        }
        // (4) List tags before a non-empty rest; no marker follows them.
        while let Some(after) = blob(text).filter(|after| !after.is_empty()) {
            text = after;
        }
        // (6) `[fwd: …]`.
        if text.len() > 6
            && text.get(..5).is_some_and(|start| start.eq_ignore_ascii_case("[fwd:"))
            && text.ends_with(']')
        {
            text = text[5..text.len() - 1].trim();
        }
        if text.len() == before {
            return text.to_owned();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_subjects() {
        for (subject, base) in [
            ("Lunch", "Lunch"),
            ("Re: Fwd: Lunch", "Lunch"),
            ("RE:  re:Lunch", "Lunch"),
            ("Re[2]: Lunch", "Lunch"),
            ("Re(3) : Lunch", "Lunch"),
            ("[team] Re: [team] Lunch", "Lunch"),
            ("Lunch (fwd)", "Lunch"),
            ("[Fwd: Re: Lunch]", "Lunch"),
            ("AW: WG: Treffen am   Montag", "Treffen am Montag"),
            ("SV: Antw: Möte", "Möte"),
            ("[only a tag]", "[only a tag]"),
            ("Re:", ""),
            ("", ""),
            ("Reply needed: soon", "Reply needed: soon"),
            ("Regarding x", "Regarding x"),
            ("回复：会议", "会议"),
        ] {
            assert_eq!(base_subject(subject), base, "{subject}");
        }
    }

    /// Any mail may carry such a subject; taking the markers off one by one, each time from the start, took minutes.
    #[test]
    fn many_markers_take_linear_time() {
        let many = |piece: &str| piece.repeat(200_000 / piece.len());
        let started = std::time::Instant::now();
        assert_eq!(base_subject(&many("[a]")), "[a]");
        assert_eq!(base_subject(&format!("{}x", many("[a] Re: "))), "x");
        assert_eq!(base_subject(&format!("x{}", many("(fwd) "))), "x");
        assert_eq!(base_subject(&format!("{}x{}", "[fwd:".repeat(20_000), "]".repeat(20_000))), "x");
        assert_eq!(base_subject(&many("[")), many("["));
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
