// SPDX-License-Identifier: MIT
//! For tests: what a browser would fetch for a style sheet, read straight by CSS Syntax Level 3 (3.3 and 4.3) and apart
//! from the code it checks.

/// The characters of a name beyond ASCII: all of them, as browsers had it for long, or only those the newer standard has (4.2).
#[derive(Clone, Copy)]
pub(super) enum Names {
    All,
    Newer,
}

#[derive(Debug, PartialEq)]
enum Read {
    Ident(String),
    Function(String),
    At(String),
    Text(String),
    Url(String),
    Other(char),
}

struct Reader {
    css: Vec<char>,
    at: usize,
    names: Names,
}

impl Reader {
    fn peek(&self, ahead: usize) -> Option<char> {
        self.css.get(self.at + ahead).copied()
    }

    fn name_char(&self, c: char) -> bool {
        let beyond = |c: u32| match self.names {
            Names::All => true,
            Names::Newer => {
                matches!(c, 0xB7 | 0xC0..=0xD6 | 0xD8..=0xF6 | 0xF8..=0x37D | 0x37F..=0x1FFF | 0x200C | 0x200D
                | 0x203F | 0x2040 | 0x2070..=0x218F | 0x2C00..=0x2FEF | 0x3001..=0xD7FF | 0xF900..=0xFDCF
                | 0xFDF0..=0xFFFD | 0x10000..)
            }
        };
        c == '_' || c == '-' || c.is_ascii_alphanumeric() || (c as u32 >= 0x80 && beyond(c as u32))
    }

    fn valid_escape(&self, ahead: usize) -> bool {
        self.peek(ahead) == Some('\\') && self.peek(ahead + 1) != Some('\n')
    }

    fn starts_ident(&self) -> bool {
        let start = |c: Option<char>| c.is_some_and(|c| self.name_char(c) && c != '-' && !c.is_ascii_digit());
        match self.peek(0) {
            Some('-') => start(self.peek(1)) || self.peek(1) == Some('-') || self.valid_escape(1),
            Some('\\') => self.valid_escape(0),
            c => start(c),
        }
    }

    /// After the `\`.
    fn escape(&mut self) -> char {
        let mut value = 0;
        let mut digits = 0;
        while let Some(digit) = self.peek(0).and_then(|c| c.to_digit(16)).filter(|_| digits < 6) {
            value = value * 16 + digit;
            digits += 1;
            self.at += 1;
        }
        if digits == 0 {
            let c = self.peek(0).unwrap_or('\u{FFFD}');
            self.at += 1;
            return c;
        }
        if self.peek(0).is_some_and(|c| " \t\n".contains(c)) {
            self.at += 1;
        }
        char::from_u32(value).filter(|c| *c != '\0').unwrap_or('\u{FFFD}')
    }

    fn name(&mut self) -> String {
        let mut name = String::new();
        loop {
            if self.valid_escape(0) {
                self.at += 1;
                name.push(self.escape());
            } else if let Some(c) = self.peek(0).filter(|c| self.name_char(*c)) {
                name.push(c);
                self.at += 1;
            } else {
                return name.to_ascii_lowercase();
            }
        }
    }

    fn text(&mut self, end: char) -> String {
        let mut text = String::new();
        while let Some(c) = self.peek(0) {
            if c == '\n' {
                break;
            }
            self.at += 1;
            match c {
                c if c == end => break,
                '\\' if self.peek(0) == Some('\n') => self.at += 1,
                '\\' if self.peek(0).is_none() => {}
                '\\' => text.push(self.escape()),
                c => text.push(c),
            }
        }
        text
    }

    /// `url(` without a quotation mark. One that is broken is taken for an address, too.
    fn url(&mut self) -> String {
        let mut url = String::new();
        while let Some(c) = self.peek(0) {
            self.at += 1;
            match c {
                ')' => break,
                '\\' if self.peek(0) != Some('\n') => url.push(self.escape()),
                c => url.push(c),
            }
        }
        url.trim().to_owned()
    }

    fn next(&mut self) -> Option<Read> {
        if self.peek(0) == Some('/') && self.peek(1) == Some('*') {
            self.at += 2;
            while self.at < self.css.len() && !(self.peek(0) == Some('*') && self.peek(1) == Some('/')) {
                self.at += 1;
            }
            self.at += 2;
            return self.next();
        }
        let c = self.peek(0)?;
        if c == '"' || c == '\'' {
            self.at += 1;
            return Some(Read::Text(self.text(c)));
        }
        if c.is_ascii_digit() {
            while self.peek(0).is_some_and(|c| c.is_ascii_digit() || c == '.') {
                self.at += 1;
            }
            if self.starts_ident() {
                self.name();
            }
            return Some(Read::Other('0'));
        }
        if self.starts_ident() {
            let name = self.name();
            if self.peek(0) != Some('(') {
                return Some(Read::Ident(name));
            }
            self.at += 1;
            let blanks = (0..).take_while(|n| self.peek(*n).is_some_and(|c| " \t\n".contains(c))).count();
            if name == "url" && !matches!(self.peek(blanks), Some('"' | '\'')) {
                return Some(Read::Url(self.url()));
            }
            return Some(Read::Function(name));
        }
        self.at += 1;
        if c == '@' && self.starts_ident() {
            return Some(Read::At(self.name()));
        }
        Some(Read::Other(c))
    }
}

/// Every address the style sheet `css` has a browser fetch – those that hold what they are themselves (`data:`) and
/// places on the page aside –, and functions that take addresses in ways this does not follow, by their names.
pub(super) fn fetches(css: &str, names: Names) -> Vec<String> {
    let css = css.replace("\r\n", "\n").replace(['\r', '\x0C'], "\n").replace('\0', "\u{FFFD}");
    let mut reader = Reader { css: css.chars().collect(), at: 0, names };
    let mut found = Vec::new();
    // Whether a string here is an address: in `url(…)`, and after `@import`.
    let mut open: Vec<bool> = Vec::new();
    let mut import = false;
    while let Some(read) = reader.next() {
        match read {
            Read::Function(name) => {
                if ["image-set", "-webkit-image-set", "image", "src"].contains(&name.as_str()) {
                    found.push(name.clone());
                }
                open.push(name == "url");
            }
            Read::Other('(') => open.push(false),
            Read::Other(')') => drop(open.pop()),
            Read::Other(';' | '{') => import = false,
            Read::At(name) => import = name == "import",
            Read::Url(address) => found.push(address),
            Read::Text(address) if import || open.last() == Some(&true) => found.push(address),
            Read::Text(_) | Read::Ident(_) | Read::Other(_) => {}
        }
    }
    found.retain(|address| !address.is_empty() && !address.starts_with("data:") && !address.starts_with('#'));
    found
}

#[test]
fn the_reader_finds_what_browsers_fetch() {
    for (css, address) in [
        ("p{background:url(http://a/)}", "http://a/"),
        ("p{background:u\\72 l( 'http://a/' )}", "http://a/"),
        ("@\\69mport/**/\"http://a/\"", "http://a/"),
        ("@import url(http://a/)", "http://a/"),
        ("p{background:image-set('b' 1x)}", "image-set"),
    ] {
        assert_eq!(fetches(css, Names::All), [address], "{css}");
    }
    let strange = "p{background:x\u{A0}url(http://a/)}";
    assert!(fetches(strange, Names::All).is_empty());
    assert_eq!(fetches(strange, Names::Newer), ["http://a/"]);
    for nothing in
        ["@imp/**/ort 'http://a/'", "u/**/rl(http://a/)", "url(data:x) url(#a) 'http://a/'", "1url(http://a/)"]
    {
        assert!(fetches(nothing, Names::All).is_empty(), "{nothing}");
    }
}
