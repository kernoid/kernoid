// SPDX-License-Identifier: MIT
//! Text for made-up appearances: which font and code a character has, how wide it is, and where lines break.

use std::fmt::Write as _;
use std::sync::LazyLock;

use hayro::hayro_interpret::hayro_cmap::{CMap, CMapName, load_embedded};
use hayro::hayro_syntax::budget;

/// The fonts that made-up appearances draw with: those every PDF may count on, and one for each of the character
/// collections of Chinese, Japanese and Korean, which the system's fonts stand in for (`crate::fonts`).
pub(super) const RESOURCES: &[u8] = b"<< /Font << \
/He << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >> \
/HB << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >> \
/Ti << /Type /Font /Subtype /Type1 /BaseFont /Times-Roman /Encoding /WinAnsiEncoding >> \
/Co << /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >> \
/Za << /Type /Font /Subtype /Type1 /BaseFont /ZapfDingbats >> \
/GB << /Type /Font /Subtype /Type0 /BaseFont /GB /Encoding /UniGB-UTF16-H /DescendantFonts [ << /Type /Font \
/Subtype /CIDFontType0 /BaseFont /GB /DW 1000 /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 5 >> \
/FontDescriptor << /Type /FontDescriptor /FontName /GB /Flags 4 >> >> ] >> \
/JP << /Type /Font /Subtype /Type0 /BaseFont /JP /Encoding /UniJIS-UTF16-H /DescendantFonts [ << /Type /Font \
/Subtype /CIDFontType0 /BaseFont /JP /DW 1000 /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> \
/FontDescriptor << /Type /FontDescriptor /FontName /JP /Flags 4 >> >> ] >> \
/CN << /Type /Font /Subtype /Type0 /BaseFont /CN /Encoding /UniCNS-UTF16-H /DescendantFonts [ << /Type /Font \
/Subtype /CIDFontType0 /BaseFont /CN /DW 1000 /CIDSystemInfo << /Registry (Adobe) /Ordering (CNS1) /Supplement 6 >> \
/FontDescriptor << /Type /FontDescriptor /FontName /CN /Flags 4 >> >> ] >> \
/KR << /Type /Font /Subtype /Type0 /BaseFont /KR /Encoding /UniKS-UTF16-H /DescendantFonts [ << /Type /Font \
/Subtype /CIDFontType0 /BaseFont /KR /DW 1000 /CIDSystemInfo << /Registry (Adobe) /Ordering (Korea1) /Supplement 2 >> \
/FontDescriptor << /Type /FontDescriptor /FontName /KR /Flags 4 >> >> ] >> \
>> >>";

/// Longer texts are cut: no field shows that much.
const LONGEST: usize = 20_000;

/// The fonts for Latin text, by what they look like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Face {
    Sans,
    SansBold,
    Serif,
    Fixed,
}

impl Face {
    /// The one closest to a font's name, as fields name theirs: `Helv`, `HeBo`, `TiRo`, `Cour`, `Arial,Bold` …
    pub(super) fn named(name: &str) -> Self {
        let name = name.to_ascii_lowercase();
        if name.starts_with("co") {
            Self::Fixed
        } else if name.starts_with("ti") {
            Self::Serif
        } else if name.starts_with("hebo") || name.contains("bold") {
            Self::SansBold
        } else {
            Self::Sans
        }
    }

    fn resource(self) -> &'static str {
        match self {
            Self::Sans => "He",
            Self::SansBold => "HB",
            Self::Serif => "Ti",
            Self::Fixed => "Co",
        }
    }

    /// The width of a character of Windows-1252, in thousandths of the size.
    fn width(self, code: u8) -> u16 {
        // Accented letters are as wide as those without.
        let code = match code {
            0x20..=0x7e => code,
            0xc0..=0xc5 => b'A',
            0xc7 => b'C',
            0xc8..=0xcb | 0x80 => b'E',
            0xcc..=0xcf => b'I',
            0xd1 => b'N',
            0xd2..=0xd6 | 0xd8 => b'O',
            0xd9..=0xdc => b'U',
            0xe0..=0xe5 => b'a',
            0xe7 => b'c',
            0xe8..=0xeb => b'e',
            0xec..=0xef => b'i',
            0xf1 => b'n',
            0xf2..=0xf6 | 0xf8 => b'o',
            0xf9..=0xfc => b'u',
            0x85 | 0x89 | 0x97 | 0x99 | 0xc6 => b'M',
            0x91 | 0x92 | 0x82 | 0xb7 => b'\'',
            0xa0 => b' ',
            _ => b'0',
        };
        let index = usize::from(code - b' ');
        match self {
            Self::Sans => SANS[index],
            Self::SansBold => SANS_BOLD[index],
            Self::Serif => SERIF[index],
            Self::Fixed => 600,
        }
    }
}

// Adobe's metrics of the characters from the space to the tilde.
#[rustfmt::skip]
const SANS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833,
    722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556,
    556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
    260, 334, 584,
];
#[rustfmt::skip]
const SANS_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833,
    722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611,
    556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389,
    280, 389, 584,
];
#[rustfmt::skip]
const SERIF: [u16; 95] = [
    250, 333, 408, 500, 500, 833, 778, 180, 333, 333, 500, 564, 250, 333, 250, 278, 500, 500, 500, 500, 500, 500, 500,
    500, 500, 500, 278, 278, 564, 564, 564, 444, 921, 722, 667, 667, 722, 611, 556, 722, 722, 333, 389, 722, 611, 889,
    722, 722, 556, 722, 667, 556, 611, 722, 722, 944, 722, 722, 611, 333, 278, 333, 469, 500, 333, 444, 500, 444, 500,
    444, 333, 500, 500, 278, 278, 500, 278, 778, 500, 500, 500, 500, 333, 389, 278, 500, 500, 722, 500, 500, 444, 480,
    200, 480, 541,
];

/// What Windows-1252 has between 0x80 and 0x9f.
const WINDOWS: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’',
    '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

/// What PDFDocEncoding has from 0x18 on and from 0x80 on; the rest is Latin-1.
const DOCUMENT_LOW: [char; 8] = ['˘', 'ˇ', 'ˆ', '˙', '˝', '˛', '˚', '˜'];
const DOCUMENT_HIGH: [char; 33] = [
    '•', '†', '‡', '…', '—', '–', 'ƒ', '⁄', '‹', '›', '−', '‰', '„', '“', '”', '‘', '’', '‚', '™', 'ﬁ', 'ﬂ', 'Ł', 'Œ',
    'Š', 'Ÿ', 'Ž', 'ı', 'ł', 'œ', 'š', 'ž', '\u{9f}', '€',
];

/// A text string of PDF: UTF-16 or UTF-8 with its mark, or PDFDocEncoding.
pub(super) fn read(bytes: &[u8]) -> String {
    let text = match bytes {
        [0xfe, 0xff, rest @ ..] => {
            let units = rest.as_chunks::<2>().0.iter().map(|pair| u16::from_be_bytes(*pair));
            char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).take(LONGEST).collect()
        }
        [0xff, 0xfe, rest @ ..] => {
            let units = rest.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair));
            char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).take(LONGEST).collect()
        }
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(&rest[..rest.len().min(LONGEST)]).into_owned(),
        _ => {
            let read = |byte: &u8| match byte {
                0x18..=0x1f => DOCUMENT_LOW[usize::from(byte - 0x18)],
                0x80..=0xa0 => DOCUMENT_HIGH[usize::from(byte - 0x80)],
                _ => char::from(*byte),
            };
            bytes.iter().map(read).take(LONGEST).collect::<String>()
        }
    };
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// A character's code in Windows-1252.
fn windows_code(c: char) -> Option<u8> {
    match c {
        ' '..='~' | '\u{a0}'..='\u{ff}' => u8::try_from(u32::from(c)).ok(),
        '\u{2212}' => Some(b'-'),
        _ if u32::from(c) > 0xff => {
            WINDOWS.iter().position(|other| *other == c).and_then(|index| u8::try_from(0x80 + index).ok())
        }
        _ => None,
    }
}

struct Collection {
    resource: &'static str,
    codes: Option<CMap>,
}

/// In the order they are asked: simplified Chinese has most characters.
static COLLECTIONS: LazyLock<[Collection; 4]> = LazyLock::new(|| {
    [("GB", "UniGB-UTF16-H"), ("JP", "UniJIS-UTF16-H"), ("CN", "UniCNS-UTF16-H"), ("KR", "UniKS-UTF16-H")].map(
        |(resource, name)| Collection {
            resource,
            codes: load_embedded(CMapName::from_bytes(name.as_bytes()))
                .and_then(|data| CMap::parse(data, load_embedded)),
        },
    )
});

/// The font of a character that Windows-1252 does not have.
fn collection_of(c: char, japanese: bool) -> Option<&'static str> {
    let mut units = [0; 2];
    let units = c.encode_utf16(&mut units);
    let code = units.iter().fold(0, |code, unit| code << 16 | u32::from(*unit));
    let length = if units.len() == 1 { 2 } else { 4 };
    let has = |collection: &Collection| {
        collection.codes.as_ref().and_then(|codes| codes.lookup_cid_code(code, length)).is_some_and(|cid| cid != 0)
    };
    let [chinese, kana, traditional, korean] = &*COLLECTIONS;
    let order = if japanese { [kana, chinese, traditional, korean] } else { [chinese, kana, traditional, korean] };
    order.into_iter().find(|collection| has(collection)).map(|collection| collection.resource)
}

/// A piece of a line in one font.
struct Run {
    resource: &'static str,
    /// The codes in hexadecimal.
    codes: String,
    /// In thousandths of the size.
    width: u32,
}

/// A line of text, ready to be drawn.
pub(super) struct Line {
    runs: Vec<Run>,
    width: u32,
    /// Whether a character has no font.
    pub(super) incomplete: bool,
}

impl Line {
    pub(super) fn new(text: &str, face: Face) -> Self {
        let mut line = Self { runs: Vec::new(), width: 0, incomplete: false };
        let japanese = text.chars().any(|c| matches!(c, '\u{3040}'..='\u{30ff}'));
        for c in text.chars() {
            if !budget::go_on() {
                break;
            }
            let c = if c == '\t' { ' ' } else { c };
            if c.is_control() {
                continue;
            }
            if let Some(code) = windows_code(c) {
                line.push(face.resource(), format_args!("{code:02x}"), face.width(code).into());
            } else if let Some(resource) = collection_of(c, japanese) {
                let mut units = [0; 2];
                let units = c.encode_utf16(&mut units);
                let codes = units.iter().fold(String::new(), |codes, unit| format!("{codes}{unit:04x}"));
                line.push(resource, format_args!("{codes}"), 1000);
            } else {
                // Seen to be missing.
                line.incomplete = true;
                line.push(face.resource(), format_args!("{:02x}", b'?'), face.width(b'?').into());
            }
        }
        line
    }

    fn push(&mut self, resource: &'static str, code: std::fmt::Arguments<'_>, width: u32) {
        if self.runs.last().is_none_or(|run| run.resource != resource) {
            self.runs.push(Run { resource, codes: String::new(), width: 0 });
        }
        if let Some(run) = self.runs.last_mut() {
            let _ = run.codes.write_fmt(code);
            run.width += width;
        }
        self.width += width;
    }

    pub(super) fn width(&self, size: f64) -> f64 {
        f64::from(self.width) / 1000.0 * size
    }

    /// Writes the instructions that show the line from `x` on, on the baseline `y`.
    pub(super) fn draw(&self, out: &mut String, x: f64, y: f64, size: f64) {
        let mut x = x;
        for run in &self.runs {
            let _ = writeln!(out, "BT /{} {size:.2} Tf 1 0 0 1 {x:.2} {y:.2} Tm <{}> Tj ET", run.resource, run.codes);
            x += f64::from(run.width) / 1000.0 * size;
        }
    }
}

/// Breaks a text into lines no wider than `width`, between words where it can, and at most `most` of them.
pub(super) fn wrap(text: &str, face: Face, size: f64, width: f64, most: usize) -> Vec<Line> {
    let mut lines = Vec::new();
    let wide = |text: &str| Line::new(text, face).width(size);
    for paragraph in text.split('\n') {
        let mut line = String::new();
        let mut line_width = 0.0;
        for word in paragraph.split_inclusive([' ', '\t']) {
            if lines.len() >= most || !budget::go_on() {
                return lines;
            }
            let word_width = wide(word);
            let bare = wide(word.trim_end());
            if line_width + bare > width && !line.is_empty() {
                lines.push(Line::new(line.trim_end(), face));
                line.clear();
                line_width = 0.0;
            }
            if bare <= width {
                line.push_str(word);
                line_width += word_width;
                continue;
            }
            // Too long for a line of its own, or Chinese or Japanese, which has no spaces.
            for c in word.chars() {
                let char_width = wide(c.encode_utf8(&mut [0; 4]));
                if line_width + char_width > width && !line.is_empty() {
                    lines.push(Line::new(&line, face));
                    if lines.len() >= most || !budget::go_on() {
                        return lines;
                    }
                    line.clear();
                    line_width = 0.0;
                }
                line.push(c);
                line_width += char_width;
            }
        }
        lines.push(Line::new(line.trim_end(), face));
    }
    lines.truncate(most);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_strings_are_read_in_each_encoding() {
        assert_eq!(read(b"Gr\xfc\xdfe \xa0 5"), "Grüße € 5");
        assert_eq!(read(b"\xfe\xff\x00H\x00i\x4e\x2d"), "Hi中");
        assert_eq!(read(b"\xef\xbb\xbfH\xc3\xa9"), "Hé");
        assert_eq!(read(b"a\r\nb\rc"), "a\nb\nc");
    }

    #[test]
    fn characters_find_their_font() {
        let fonts = |text: &str| Line::new(text, Face::Sans).runs.iter().map(|run| run.resource).collect::<Vec<_>>();
        assert_eq!(fonts("Hi 中文"), ["He", "GB"]);
        assert_eq!(fonts("日本のかな"), ["JP"]);
        assert_eq!(fonts("한국"), ["KR"]);
        assert_eq!(fonts("Привет"), ["GB"]);
        assert!(Line::new("\u{10ffff}", Face::Sans).incomplete);
        assert!(!Line::new("Größe – 5 €", Face::Sans).incomplete);
    }

    #[test]
    fn lines_break_between_words() {
        let lines = wrap("eins zwei drei\nvier", Face::Fixed, 10.0, 60.0, 10);
        assert_eq!(lines.len(), 3, "eins zwei | drei | vier");
        assert_eq!(wrap("abcdefghijkl", Face::Fixed, 10.0, 24.0, 10).len(), 3);
        assert_eq!(wrap(&"a ".repeat(5000), Face::Fixed, 10.0, 60.0, 7).len(), 7);
    }
}
