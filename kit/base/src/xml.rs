// SPDX-License-Identifier: MIT
//! A strict XML reader, written from XML 1.0 (Fifth Edition) and Namespaces in XML 1.0 (Third Edition) for documents
//! that come from others: WebDAV bodies, SAML messages.
//!
//! [`Reader`] is a pull reader over a whole document in memory: [`Reader::next_event`] gives start tags, empty-element
//! tags, end tags, text (character data with its references resolved, CDATA sections) and comments, each with the
//! bytes of the source it spans. Names are resolved to their namespaces (prefixes, the default namespace, scoping) and
//! attribute values normalized as XML 1.0 says for attributes of type CDATA (3.3.3); line ends become `\n` (2.11),
//! while a character reference such as `&#13;` stays the character it names.
//!
//! What it reads is well-formed XML 1.0 in UTF-8 and nothing more – and it refuses outright what XML can be abused
//! with:
//!
//! - a document type declaration (`<!DOCTYPE`, and with it every entity of one's own, internal or external);
//! - entity references other than the five predefined ones (`&amp;`, `&lt;`, `&gt;`, `&apos;`, `&quot;`);
//! - processing instructions, except the XML declaration at the very start, which must say version 1.0 and, if it
//!   names an encoding, UTF-8;
//! - characters XML does not allow (also by reference), malformed names, duplicate attributes (also by namespace and
//!   local name), undeclared prefixes and the misuse of the reserved prefixes `xml` and `xmlns`;
//! - documents, depths, attribute counts and names beyond the [`Limits`] the caller gives.
//!
//! Every error carries the byte where it was found. [`escape`] writes text and attribute values.

use std::{borrow::Cow, collections::HashMap, fmt, ops::Range};

/// The namespace the prefix `xml` is bound to.
pub const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace of namespace declarations; no prefix may be bound to it.
pub const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

/// What a [`Reader`] reads at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of the whole document.
    pub size: usize,
    /// Elements nested in one another (the root alone is depth 1).
    pub depth: usize,
    /// Attributes on one element, namespace declarations included.
    pub attributes: usize,
    /// Bytes of one name.
    pub name: usize,
}

/// What a prefix that is not declared means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Prefixes {
    /// An error, as Namespaces in XML says.
    #[default]
    Refuse,
    /// No namespace – for readers that rather treat such an element as unknown than fail. Here `xmlns:p=""` also
    /// undeclares `p` (as Namespaces in XML 1.1 allows) instead of failing.
    Unbound,
}

/// Why a document is refused, and the byte where that was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// What is wrong.
    pub kind: ErrorKind,
    /// The byte of the input where it was found.
    pub position: usize,
}

impl Error {
    /// The line and column (both from 1, the column in characters) of the error in `input`, the text it was read from.
    pub fn line_column(&self, input: &str) -> (usize, usize) {
        let before = &input[..floor_char_boundary(input, self.position)];
        let line = before.matches('\n').count() + 1;
        let column = before.rsplit('\n').next().map_or(0, |last| last.chars().count()) + 1;
        (line, column)
    }
}

fn floor_char_boundary(text: &str, mut at: usize) -> usize {
    at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (at byte {})", self.kind, self.position)
    }
}

impl std::error::Error for Error {}

/// What is wrong with a document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Larger than [`Limits::size`].
    TooLarge,
    /// Nested deeper than [`Limits::depth`].
    TooDeep,
    /// An element with more than [`Limits::attributes`] attributes.
    TooManyAttributes,
    /// A name longer than [`Limits::name`].
    NameTooLong,
    /// Bytes that are not UTF-8.
    NotUtf8,
    /// A character XML does not allow (production 2), directly or by reference.
    Character(u32),
    /// A document type declaration or another markup declaration.
    Dtd,
    /// A processing instruction.
    ProcessingInstruction,
    /// A reference to an entity other than the five predefined ones.
    Entity(String),
    /// An XML declaration of another version than 1.0.
    Version(String),
    /// An XML declaration of another encoding than UTF-8.
    Encoding(String),
    /// A malformed XML declaration.
    Declaration(&'static str),
    /// Not a name, or not a qualified name as Namespaces in XML requires.
    Name(String),
    /// An attribute written twice on one element.
    DuplicateAttribute(String),
    /// Two attributes of one element with the same namespace and local name.
    DuplicateExpandedName(String),
    /// A prefix that is not declared.
    UndeclaredPrefix(String),
    /// A namespace declaration or prefix that Namespaces in XML does not allow.
    Namespace(&'static str),
    /// An end tag that does not match the open element.
    MismatchedEnd {
        /// The name of the open element.
        expected: String,
        /// The name in the end tag.
        found: String,
    },
    /// An end tag without an open element.
    UnexpectedEnd(String),
    /// The document ends while an element is open.
    Unclosed(String),
    /// No root element.
    Empty,
    /// A second root element.
    MultipleRoots,
    /// Something other than white space, comments or the XML declaration outside the root element.
    OutsideRoot(&'static str),
    /// Other syntax that is not XML.
    Syntax(&'static str),
    /// The document ends inside a construct.
    UnexpectedEof(&'static str),
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the document is too large"),
            Self::TooDeep => f.write_str("elements are nested too deeply"),
            Self::TooManyAttributes => f.write_str("an element has too many attributes"),
            Self::NameTooLong => f.write_str("a name is too long"),
            Self::NotUtf8 => f.write_str("the document is not UTF-8"),
            Self::Character(c) => write!(f, "a character XML does not allow (U+{c:04X})"),
            Self::Dtd => f.write_str("a document type declaration (DTD) or another markup declaration"),
            Self::ProcessingInstruction => f.write_str("a processing instruction"),
            Self::Entity(name) => write!(f, "a reference to the entity {name}, which is none of the five predefined"),
            Self::Version(version) => write!(f, "XML version {version}: only XML 1.0 is read"),
            Self::Encoding(encoding) => write!(f, "the encoding {encoding}: only UTF-8 is read"),
            Self::Declaration(why) => write!(f, "a malformed XML declaration: {why}"),
            Self::Name(name) => write!(f, "{name:?} is not a name"),
            Self::DuplicateAttribute(name) => write!(f, "the attribute {name} is duplicated"),
            Self::DuplicateExpandedName(name) => {
                write!(f, "the attribute {name} appears twice by namespace and local name")
            }
            Self::UndeclaredPrefix(prefix) => write!(f, "the prefix {prefix} is not declared"),
            Self::Namespace(why) => f.write_str(why),
            Self::MismatchedEnd { expected, found } => {
                write!(f, "the end tag {found} does not match the open element {expected}")
            }
            Self::UnexpectedEnd(name) => write!(f, "the end tag {name} closes no element"),
            Self::Unclosed(name) => write!(f, "the element {name} is not closed"),
            Self::Empty => f.write_str("the document is empty: it has no root element"),
            Self::MultipleRoots => f.write_str("more than one root element"),
            Self::OutsideRoot(what) => write!(f, "{what} outside the root element"),
            Self::Syntax(why) => f.write_str(why),
            Self::UnexpectedEof(inside) => write!(f, "the document ends inside {inside}"),
        }
    }
}

/// What a [`Reader`] reads next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<'a> {
    /// A start tag; its end tag follows as [`Event::End`].
    Start(Tag<'a>),
    /// An empty-element tag `<a/>`; no [`Event::End`] follows.
    Empty(Tag<'a>),
    /// An end tag.
    End(End<'a>),
    /// Text inside the root element: a run of character data or a CDATA section. Two runs may follow one another
    /// (text, CDATA section, text); white space outside the root is not reported.
    Text(Text<'a>),
    /// A comment, inside or outside the root element.
    Comment(Comment<'a>),
    /// The end of the document, after its root element was closed. Reading on gives it again.
    Eof,
}

/// A start or empty-element tag, its names resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag<'a> {
    /// The name as written, `prefix:local` or `local`.
    pub name: &'a str,
    /// The prefix, empty for none.
    pub prefix: &'a str,
    /// The local name.
    pub local: &'a str,
    /// The namespace, empty for none.
    pub namespace: String,
    /// The namespaces the tag declares, in the order written.
    pub declarations: Vec<Declaration<'a>>,
    /// The attributes that are not namespace declarations, in the order written.
    pub attributes: Vec<Attribute<'a>>,
    /// The bytes of the tag, from `<` to `>`.
    pub span: Range<usize>,
}

impl Tag<'_> {
    /// The value of the attribute `local` without a namespace.
    pub fn attribute(&self, local: &str) -> Option<&str> {
        self.attributes.iter().find(|a| a.namespace.is_empty() && a.local == local).map(|a| a.value.as_str())
    }
}

/// A namespace declaration: `xmlns="uri"` (prefix empty) or `xmlns:prefix="uri"`. An empty URI undeclares the default
/// namespace (or, with [`Prefixes::Unbound`], the prefix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration<'a> {
    /// The prefix declared, empty for the default namespace.
    pub prefix: &'a str,
    /// The namespace.
    pub uri: String,
}

/// An attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// The name as written.
    pub name: &'a str,
    /// The prefix, empty for none.
    pub prefix: &'a str,
    /// The local name.
    pub local: &'a str,
    /// The namespace, empty for none – which an attribute without a prefix always has.
    pub namespace: String,
    /// The normalized value, references resolved.
    pub value: String,
}

/// An end tag, with the names of the element it closes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End<'a> {
    /// The name as written.
    pub name: &'a str,
    /// The prefix, empty for none.
    pub prefix: &'a str,
    /// The local name.
    pub local: &'a str,
    /// The namespace, empty for none.
    pub namespace: String,
    /// The bytes of the tag, from `<` to `>`.
    pub span: Range<usize>,
}

/// Text: character data with line ends normalized and references resolved, or a CDATA section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text<'a> {
    /// The text.
    pub text: Cow<'a, str>,
    /// Whether it was a CDATA section.
    pub cdata: bool,
    /// The bytes of the source.
    pub span: Range<usize>,
}

/// A comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment<'a> {
    /// What stands between `<!--` and `-->`, as written.
    pub text: &'a str,
    /// The bytes of the source.
    pub span: Range<usize>,
}

/// An element that is open.
#[derive(Debug)]
struct Open<'a> {
    name: &'a str,
    prefix: &'a str,
    local: &'a str,
    namespace: String,
    /// How many declarations were in scope before it.
    declared: usize,
}

/// A pull reader over one document. See the [module](self).
#[derive(Debug)]
pub struct Reader<'a> {
    input: &'a str,
    pos: usize,
    /// Where the document starts, after a byte order mark.
    start: usize,
    limits: Limits,
    prefixes: Prefixes,
    open: Vec<Open<'a>>,
    /// The namespace bindings in scope: prefix (empty for the default namespace) → its URIs, innermost last – a
    /// lookup takes the same time however many declarations are in scope.
    bindings: HashMap<&'a str, Vec<String>>,
    /// The prefixes declared, in order, to take back their bindings when their element ends.
    declared: Vec<&'a str>,
    root_closed: bool,
    finished: bool,
    failed: Option<Error>,
}

impl<'a> Reader<'a> {
    /// A reader of `input`. A byte order mark at its start is skipped. Refuses at once a document larger than
    /// [`Limits::size`] or with a character XML does not allow.
    pub fn new(input: &'a str, limits: Limits) -> Result<Self, Error> {
        if input.len() > limits.size {
            return Err(Error { kind: ErrorKind::TooLarge, position: limits.size });
        }
        if let Some((position, c)) = input.char_indices().find(|(_, c)| !is_xml_char(*c)) {
            return Err(Error { kind: ErrorKind::Character(c.into()), position });
        }
        let start = if input.starts_with('\u{feff}') { '\u{feff}'.len_utf8() } else { 0 };
        Ok(Self {
            input,
            pos: start,
            start,
            limits,
            prefixes: Prefixes::Refuse,
            open: Vec::new(),
            bindings: HashMap::new(),
            declared: Vec::new(),
            root_closed: false,
            finished: false,
            failed: None,
        })
    }

    /// A reader of bytes, which must be UTF-8.
    pub fn from_bytes(input: &'a [u8], limits: Limits) -> Result<Self, Error> {
        if input.len() > limits.size {
            return Err(Error { kind: ErrorKind::TooLarge, position: limits.size });
        }
        let text =
            std::str::from_utf8(input).map_err(|e| Error { kind: ErrorKind::NotUtf8, position: e.valid_up_to() })?;
        Self::new(text, limits)
    }

    /// What prefixes that are not declared mean (by default an error).
    pub fn prefixes(mut self, prefixes: Prefixes) -> Self {
        self.prefixes = prefixes;
        self
    }

    /// The byte the reader is at.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// How many elements are open.
    pub fn depth(&self) -> usize {
        self.open.len()
    }

    /// The next event. After an error, every further call gives the same error.
    pub fn next_event(&mut self) -> Result<Event<'a>, Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.step();
        if let Err(error) = &result {
            self.failed = Some(error.clone());
        }
        result
    }

    fn error<T>(&self, kind: ErrorKind, position: usize) -> Result<T, Error> {
        Err(Error { kind, position })
    }

    fn step(&mut self) -> Result<Event<'a>, Error> {
        loop {
            if self.finished {
                return Ok(Event::Eof);
            }
            let rest = &self.input[self.pos..];
            if rest.is_empty() {
                if let Some(open) = self.open.last() {
                    return self.error(ErrorKind::Unclosed(open.name.into()), self.pos);
                }
                if !self.root_closed {
                    return self.error(ErrorKind::Empty, self.pos);
                }
                self.finished = true;
                return Ok(Event::Eof);
            }
            if self.open.is_empty() {
                let space = spaces(rest);
                if space > 0 {
                    self.pos += space;
                    continue;
                }
                if !rest.starts_with('<') {
                    let what = if rest.starts_with('&') { "a reference" } else { "text" };
                    return self.error(ErrorKind::OutsideRoot(what), self.pos);
                }
            }
            if !rest.starts_with('<') {
                return self.text();
            }
            if rest.starts_with("</") {
                return self.end_tag();
            }
            if rest.starts_with("<?") {
                self.processing_instruction()?;
                continue;
            }
            if rest.starts_with("<!--") {
                return self.comment();
            }
            if rest.starts_with("<![CDATA[") {
                return self.cdata();
            }
            if rest.starts_with("<!") {
                let declaration = ["DOCTYPE", "ENTITY", "ELEMENT", "ATTLIST", "NOTATION", "["]
                    .iter()
                    .any(|keyword| rest[2..].get(..keyword.len()).is_some_and(|k| k.eq_ignore_ascii_case(keyword)));
                return match declaration {
                    true => self.error(ErrorKind::Dtd, self.pos),
                    false => self.error(ErrorKind::Syntax("<! starts neither a comment nor a CDATA section"), self.pos),
                };
            }
            return self.start_tag();
        }
    }

    /// A name at `at` – an XML name (production 5) that is also a qualified name (Namespaces in XML, 4).
    fn name(&self, at: usize) -> Result<&'a str, Error> {
        let rest = &self.input[at..];
        let mut len = 0;
        for (i, c) in rest.char_indices() {
            let ok = if i == 0 { is_name_start(c) } else { is_name_char(c) };
            if !ok {
                break;
            }
            len = i + c.len_utf8();
            if len > self.limits.name {
                return self.error(ErrorKind::NameTooLong, at);
            }
        }
        if len == 0 {
            return match rest.chars().next() {
                None => self.error(ErrorKind::UnexpectedEof("a name"), at),
                Some(c) => self.error(ErrorKind::Name(c.into()), at),
            };
        }
        let name = &rest[..len];
        let qualified = match name.split_once(':') {
            None => true,
            Some((prefix, local)) => {
                !prefix.is_empty()
                    && local.chars().next().is_some_and(|c| c != ':' && is_name_start(c))
                    && !local.contains(':')
            }
        };
        match qualified {
            true => Ok(name),
            false => self.error(ErrorKind::Name(name.into()), at),
        }
    }

    fn text(&mut self) -> Result<Event<'a>, Error> {
        let begin = self.pos;
        let rest = &self.input[begin..];
        let raw = &rest[..rest.find('<').unwrap_or(rest.len())];
        if let Some(at) = raw.find("]]>") {
            return self.error(ErrorKind::Syntax("]]> in text"), begin + at);
        }
        let text = match raw.contains(['&', '\r']) {
            true => Cow::Owned(self.decode(raw, begin, false)?),
            false => Cow::Borrowed(raw),
        };
        self.pos = begin + raw.len();
        Ok(Event::Text(Text { text, cdata: false, span: begin..self.pos }))
    }

    /// Character data or an attribute value (`raw`, at `offset`) with its line ends normalized and its references
    /// resolved; in an attribute value, white space also becomes a space (3.3.3).
    fn decode(&self, raw: &str, offset: usize, attribute: bool) -> Result<String, Error> {
        let bytes = raw.as_bytes();
        let mut out = String::with_capacity(raw.len());
        let mut run = 0;
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\r' => {
                    out.push_str(&raw[run..i]);
                    out.push(if attribute { ' ' } else { '\n' });
                    i += if bytes.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
                    run = i;
                }
                b'\n' | b'\t' if attribute => {
                    out.push_str(&raw[run..i]);
                    out.push(' ');
                    i += 1;
                    run = i;
                }
                b'<' if attribute => return self.error(ErrorKind::Syntax("< in an attribute value"), offset + i),
                b'&' => {
                    out.push_str(&raw[run..i]);
                    let (c, len) = self.reference(&raw[i..], offset + i)?;
                    out.push(c);
                    i += len;
                    run = i;
                }
                _ => i += 1,
            }
        }
        out.push_str(&raw[run..]);
        Ok(out)
    }

    /// The reference at the start of `text` (which starts with `&`): the character and the length of the reference.
    fn reference(&self, text: &str, at: usize) -> Result<(char, usize), Error> {
        let malformed = || Error { kind: ErrorKind::Syntax("& starts no reference"), position: at };
        let end = text.find(';').ok_or_else(malformed)?;
        let body = &text[1..end];
        let c = match body.strip_prefix('#') {
            Some(number) => {
                let (digits, radix) = match number.strip_prefix('x') {
                    Some(hex) => (hex, 16),
                    None => (number, 10),
                };
                if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                    return self.error(ErrorKind::Syntax("a malformed character reference"), at);
                }
                let value = u32::from_str_radix(digits, radix).unwrap_or(u32::MAX);
                match char::from_u32(value).filter(|c| is_xml_char(*c)) {
                    Some(c) => c,
                    None => return self.error(ErrorKind::Character(value), at),
                }
            }
            None => match body {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "apos" => '\'',
                "quot" => '"',
                _ if is_name(body) => return self.error(ErrorKind::Entity(body.into()), at),
                _ => return Err(malformed()),
            },
        };
        Ok((c, end + 1))
    }

    fn cdata(&mut self) -> Result<Event<'a>, Error> {
        let begin = self.pos;
        if self.open.is_empty() {
            return self.error(ErrorKind::OutsideRoot("a CDATA section"), begin);
        }
        let body = begin + "<![CDATA[".len();
        let Some(end) = self.input[body..].find("]]>") else {
            return self.error(ErrorKind::UnexpectedEof("a CDATA section"), begin);
        };
        let raw = &self.input[body..body + end];
        let text = match raw.contains('\r') {
            true => Cow::Owned(raw.replace("\r\n", "\n").replace('\r', "\n")),
            false => Cow::Borrowed(raw),
        };
        self.pos = body + end + "]]>".len();
        Ok(Event::Text(Text { text, cdata: true, span: begin..self.pos }))
    }

    fn comment(&mut self) -> Result<Event<'a>, Error> {
        let begin = self.pos;
        let body = begin + "<!--".len();
        let Some(end) = self.input[body..].find("--") else {
            return self.error(ErrorKind::UnexpectedEof("a comment"), begin);
        };
        if !self.input[body + end..].starts_with("-->") {
            return self.error(ErrorKind::Syntax("-- inside a comment"), body + end);
        }
        self.pos = body + end + "-->".len();
        Ok(Event::Comment(Comment { text: &self.input[body..body + end], span: begin..self.pos }))
    }

    /// A processing instruction: only the XML declaration at the start is read, all others are refused.
    fn processing_instruction(&mut self) -> Result<(), Error> {
        let begin = self.pos;
        let target = match self.name(begin + 2) {
            Ok(target) => target,
            Err(_) => return self.error(ErrorKind::Syntax("<? without a target"), begin),
        };
        let after = begin + 2 + target.len();
        let Some(end) = self.input[after..].find("?>") else {
            return self.error(ErrorKind::UnexpectedEof("a processing instruction"), begin);
        };
        if target == "xml" && begin == self.start {
            self.declaration(&self.input[after..after + end], begin)?;
            self.pos = after + end + "?>".len();
            return Ok(());
        }
        if target.eq_ignore_ascii_case("xml") {
            return self.error(ErrorKind::Syntax("an XML declaration that is not at the start of the document"), begin);
        }
        self.error(ErrorKind::ProcessingInstruction, begin)
    }

    /// The XML declaration's content after `<?xml` (production 23): version 1.0, UTF-8 if an encoding is named,
    /// `standalone` yes or no.
    fn declaration(&self, content: &str, at: usize) -> Result<(), Error> {
        let bad = |why| Error { kind: ErrorKind::Declaration(why), position: at };
        let mut pairs = Vec::new();
        let mut rest = content;
        loop {
            let space = spaces(rest);
            rest = &rest[space..];
            if rest.is_empty() {
                break;
            }
            if space == 0 {
                return Err(bad("white space is missing"));
            }
            let name_len = rest.find(|c: char| !c.is_ascii_lowercase()).unwrap_or(rest.len());
            let (name, after) = rest.split_at(name_len);
            let after = after[spaces(after)..].strip_prefix('=').ok_or_else(|| bad("= is missing"))?;
            let after = &after[spaces(after)..];
            let quote =
                after.chars().next().filter(|c| matches!(c, '"' | '\'')).ok_or_else(|| bad("quotes are missing"))?;
            let close = after[1..].find(quote).ok_or_else(|| bad("a value is not closed"))?;
            pairs.push((name, &after[1..1 + close]));
            rest = &after[close + 2..];
        }
        let mut pairs = pairs.into_iter().peekable();
        match pairs.next() {
            Some(("version", version)) => {
                let valid = version
                    .strip_prefix("1.")
                    .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|b| b.is_ascii_digit()));
                if !valid {
                    return Err(bad("the version is not 1.x"));
                }
                if version != "1.0" {
                    return self.error(ErrorKind::Version(version.into()), at);
                }
            }
            _ => return Err(bad("the version must come first")),
        }
        if let Some(&("encoding", encoding)) = pairs.peek() {
            pairs.next();
            let valid = encoding.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && encoding.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            if !valid {
                return Err(bad("the encoding is not an encoding name"));
            }
            if !encoding.eq_ignore_ascii_case("utf-8") {
                return self.error(ErrorKind::Encoding(encoding.into()), at);
            }
        }
        if let Some(&("standalone", standalone)) = pairs.peek() {
            pairs.next();
            if !matches!(standalone, "yes" | "no") {
                return Err(bad("standalone is neither yes nor no"));
            }
        }
        match pairs.next() {
            Some(_) => Err(bad("an unknown or misplaced pseudo-attribute")),
            None => Ok(()),
        }
    }

    fn start_tag(&mut self) -> Result<Event<'a>, Error> {
        let begin = self.pos;
        if self.open.is_empty() && self.root_closed {
            return self.error(ErrorKind::MultipleRoots, begin);
        }
        if self.open.len() >= self.limits.depth {
            return self.error(ErrorKind::TooDeep, begin);
        }
        let name = self.name(begin + 1)?;
        let mut at = begin + 1 + name.len();
        let mut raw: Vec<(&'a str, String, usize)> = Vec::new();
        let empty = loop {
            let space = spaces(&self.input[at..]);
            at += space;
            let rest = &self.input[at..];
            if rest.starts_with("/>") {
                at += 2;
                break true;
            }
            if rest.starts_with('>') {
                at += 1;
                break false;
            }
            if rest.is_empty() {
                return self.error(ErrorKind::UnexpectedEof("a start tag"), begin);
            }
            if space == 0 {
                return self.error(ErrorKind::Syntax("white space is missing before an attribute"), at);
            }
            let attribute = self.name(at)?;
            let attribute_at = at;
            at += attribute.len();
            at += spaces(&self.input[at..]);
            match self.input[at..].chars().next() {
                Some('=') => at += 1,
                None => return self.error(ErrorKind::UnexpectedEof("a start tag"), begin),
                Some(_) => return self.error(ErrorKind::Syntax("an attribute without ="), at),
            }
            at += spaces(&self.input[at..]);
            let quote = match self.input[at..].chars().next() {
                Some(quote @ ('"' | '\'')) => quote,
                None => return self.error(ErrorKind::UnexpectedEof("a start tag"), begin),
                Some(_) => return self.error(ErrorKind::Syntax("an attribute value without quotes"), at),
            };
            let value_at = at + 1;
            let Some(len) = self.input[value_at..].find(quote) else {
                return self.error(ErrorKind::UnexpectedEof("an attribute value"), at);
            };
            let value_raw = &self.input[value_at..value_at + len];
            let value = match value_raw.contains(['&', '<', '\r', '\n', '\t']) {
                true => self.decode(value_raw, value_at, true)?,
                false => value_raw.to_owned(),
            };
            at = value_at + len + 1;
            if raw.iter().any(|(other, ..)| *other == attribute) {
                return self.error(ErrorKind::DuplicateAttribute(attribute.into()), attribute_at);
            }
            raw.push((attribute, value, attribute_at));
            if raw.len() > self.limits.attributes {
                return self.error(ErrorKind::TooManyAttributes, attribute_at);
            }
        };

        // Namespaces in XML: the declarations first, for they apply to the tag they are on.
        let mut declarations = Vec::new();
        let mut attributes = Vec::with_capacity(raw.len());
        for (name, value, position) in raw {
            let declared = match name.strip_prefix("xmlns:") {
                Some(prefix) => prefix,
                None if name == "xmlns" => "",
                None => {
                    attributes.push((name, value, position));
                    continue;
                }
            };
            let refused = |why| Err(Error { kind: ErrorKind::Namespace(why), position });
            let reserved = value == XML_NAMESPACE || value == XMLNS_NAMESPACE;
            match declared {
                "" if reserved => return refused("a reserved namespace is declared as the default namespace"),
                "" => {}
                "xmlns" => return refused("the prefix xmlns is declared"),
                "xml" if value != XML_NAMESPACE => return refused("the prefix xml is bound to another namespace"),
                "xml" => {}
                _ if reserved => return refused("a reserved namespace is bound to another prefix"),
                _ if value.is_empty() && self.prefixes == Prefixes::Refuse => {
                    return refused("a prefix is undeclared (xmlns:prefix=\"\"), which Namespaces in XML 1.0 forbids");
                }
                _ => {}
            }
            declarations.push(Declaration { prefix: declared, uri: value });
        }
        let outer = self.declared.len();
        for declaration in &declarations {
            self.bindings.entry(declaration.prefix).or_default().push(declaration.uri.clone());
            self.declared.push(declaration.prefix);
        }
        let (prefix, local) = split(name);
        let namespace = self.resolve(prefix, begin)?;
        let mut resolved: Vec<Attribute<'a>> = Vec::with_capacity(attributes.len());
        for (name, value, position) in attributes {
            let (prefix, local) = split(name);
            let namespace = match prefix {
                "" => String::new(),
                _ => self.resolve(prefix, position)?,
            };
            if !namespace.is_empty()
                && resolved.iter().any(|other| other.namespace == namespace && other.local == local)
            {
                return self.error(ErrorKind::DuplicateExpandedName(name.into()), position);
            }
            resolved.push(Attribute { name, prefix, local, namespace, value });
        }
        self.pos = at;
        let tag = Tag { name, prefix, local, namespace, declarations, attributes: resolved, span: begin..at };
        if empty {
            self.undeclare(outer);
            if self.open.is_empty() {
                self.root_closed = true;
            }
            return Ok(Event::Empty(tag));
        }
        self.open.push(Open { name, prefix, local, namespace: tag.namespace.clone(), declared: outer });
        Ok(Event::Start(tag))
    }

    /// Takes back the bindings declared after the first `keep` declarations.
    fn undeclare(&mut self, keep: usize) {
        for prefix in self.declared.drain(keep..) {
            if let Some(uris) = self.bindings.get_mut(prefix) {
                uris.pop();
            }
        }
    }

    /// The namespace of `prefix` (empty for the default namespace) in the current scope.
    fn resolve(&self, prefix: &str, at: usize) -> Result<String, Error> {
        match prefix {
            "xml" => return Ok(XML_NAMESPACE.into()),
            "xmlns" => return self.error(ErrorKind::Namespace("the prefix xmlns is used on a name"), at),
            _ => {}
        }
        match self.bindings.get(prefix).and_then(|uris| uris.last()) {
            Some(uri) => Ok(uri.clone()),
            None if prefix.is_empty() || self.prefixes == Prefixes::Unbound => Ok(String::new()),
            None => self.error(ErrorKind::UndeclaredPrefix(prefix.into()), at),
        }
    }

    fn end_tag(&mut self) -> Result<Event<'a>, Error> {
        let begin = self.pos;
        let name = self.name(begin + 2)?;
        let mut at = begin + 2 + name.len();
        at += spaces(&self.input[at..]);
        match self.input[at..].chars().next() {
            Some('>') => at += 1,
            None => return self.error(ErrorKind::UnexpectedEof("an end tag"), begin),
            Some(_) => return self.error(ErrorKind::Syntax("an end tag is not closed by >"), at),
        }
        let Some(open) = self.open.pop() else {
            return self.error(ErrorKind::UnexpectedEnd(name.into()), begin);
        };
        if open.name != name {
            return self.error(ErrorKind::MismatchedEnd { expected: open.name.into(), found: name.into() }, begin);
        }
        self.undeclare(open.declared);
        if self.open.is_empty() {
            self.root_closed = true;
        }
        self.pos = at;
        Ok(Event::End(End { name, prefix: open.prefix, local: open.local, namespace: open.namespace, span: begin..at }))
    }
}

/// `prefix:local` split; the prefix is empty for none.
fn split(name: &str) -> (&str, &str) {
    name.split_once(':').unwrap_or(("", name))
}

/// The bytes of white space (production 3) at the start of `text`.
fn spaces(text: &str) -> usize {
    text.bytes().take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')).count()
}

/// Whether `c` is a character XML 1.0 allows (production 2).
pub fn is_xml_char(c: char) -> bool {
    matches!(c, '\u{9}' | '\u{A}' | '\u{D}' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

/// Production 4, NameStartChar.
fn is_name_start(c: char) -> bool {
    matches!(c,
        ':' | 'A'..='Z' | '_' | 'a'..='z' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{2FF}'
        | '\u{370}'..='\u{37D}' | '\u{37F}'..='\u{1FFF}' | '\u{200C}'..='\u{200D}' | '\u{2070}'..='\u{218F}'
        | '\u{2C00}'..='\u{2FEF}' | '\u{3001}'..='\u{D7FF}' | '\u{F900}'..='\u{FDCF}' | '\u{FDF0}'..='\u{FFFD}'
        | '\u{10000}'..='\u{EFFFF}')
}

/// Production 4a, NameChar.
fn is_name_char(c: char) -> bool {
    is_name_start(c) || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{300}'..='\u{36F}' | '\u{203F}'..='\u{2040}')
}

/// Whether `text` is a name (production 5).
fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(is_name_start) && chars.all(is_name_char)
}

/// `text` as XML text or an attribute value in quotes: `&`, `<`, `>`, `"` and `'` written as the predefined entities.
/// Everything else stays as it is – a carriage return, too, which a reader turns into a line feed unless it is written
/// as `&#13;`.
pub fn escape(text: &str) -> Cow<'_, str> {
    if !text.contains(['&', '<', '>', '"', '\'']) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits { size: 64 * 1024, depth: 16, attributes: 8, name: 64 };

    /// Every event of `xml`, or the first error.
    fn events(xml: &str) -> Result<Vec<Event<'_>>, Error> {
        let mut reader = Reader::new(xml, LIMITS)?;
        let mut out = Vec::new();
        loop {
            match reader.next_event()? {
                Event::Eof => return Ok(out),
                event => out.push(event),
            }
        }
    }

    /// All text of `xml`, joined.
    fn text(xml: &str) -> String {
        events(xml)
            .unwrap()
            .into_iter()
            .filter_map(|event| match event {
                Event::Text(text) => Some(text.text.into_owned()),
                _ => None,
            })
            .collect()
    }

    fn first_tag(xml: &str) -> Tag<'_> {
        events(xml)
            .unwrap()
            .into_iter()
            .find_map(|event| match event {
                Event::Start(tag) | Event::Empty(tag) => Some(tag),
                _ => None,
            })
            .unwrap()
    }

    fn kind(xml: &str) -> ErrorKind {
        events(xml).unwrap_err().kind
    }

    #[test]
    fn what_could_be_abused_is_refused() {
        // Billion laughs and external entities: the DTD alone is enough to refuse.
        let laughs = "<!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;\">]><lolz>&lol2;</lolz>";
        assert_eq!(kind(laughs), ErrorKind::Dtd);
        assert_eq!(kind("<!DOCTYPE r [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>"), ErrorKind::Dtd);
        assert_eq!(kind("<?xml version=\"1.0\"?>\n<!doctype a><a/>"), ErrorKind::Dtd);
        assert_eq!(kind("<a><!ENTITY e \"x\"></a>"), ErrorKind::Dtd);
        assert_eq!(kind("<a><![INCLUDE[x]]></a>"), ErrorKind::Dtd);
        // Entity references without a DTD.
        assert_eq!(kind("<a>&xxe;</a>"), ErrorKind::Entity("xxe".into()));
        assert_eq!(kind("<a b=\"&xxe;\"/>"), ErrorKind::Entity("xxe".into()));
        assert_eq!(kind("<a>&%x;</a>"), ErrorKind::Syntax("& starts no reference"));
        assert_eq!(kind("<a>a & b</a>"), ErrorKind::Syntax("& starts no reference"));
        assert_eq!(kind("<a>&amp</a>"), ErrorKind::Syntax("& starts no reference"));
        // Processing instructions.
        assert_eq!(kind("<?pi x?><a/>"), ErrorKind::ProcessingInstruction);
        assert_eq!(kind("<a><?xml-stylesheet href=\"x\"?></a>"), ErrorKind::ProcessingInstruction);
        assert!(matches!(kind("<a/><?xml version=\"1.0\"?>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind(" <?xml version=\"1.0\"?><a/>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<?XML version=\"1.0\"?><a/>"), ErrorKind::Syntax(_)));
    }

    #[test]
    fn the_declaration_must_say_xml_1_0_in_utf_8() {
        assert_eq!(kind("<?xml version=\"1.1\"?><a/>"), ErrorKind::Version("1.1".into()));
        assert_eq!(
            kind("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>"),
            ErrorKind::Encoding("ISO-8859-1".into())
        );
        assert_eq!(kind("<?xml version=\"1.0\" encoding=\"UTF-16\"?><a/>"), ErrorKind::Encoding("UTF-16".into()));
        for bad in [
            "<?xml?><a/>",
            "<?xml encoding=\"UTF-8\" version=\"1.0\"?><a/>",
            "<?xml version=\"2.0\"?><a/>",
            "<?xml version='1.0\"?><a/>",
            "<?xml version=\"1.0\"encoding=\"UTF-8\"?><a/>",
            "<?xml version=\"1.0\" standalone=\"maybe\"?><a/>",
            "<?xml version=\"1.0\" standalone=\"yes\" encoding=\"UTF-8\"?><a/>",
            "<?xml version=\"1.0\" other=\"x\"?><a/>",
        ] {
            assert!(matches!(kind(bad), ErrorKind::Declaration(_)), "{bad}");
        }
        for good in [
            "<?xml version=\"1.0\"?><a/>",
            "<?xml version='1.0' encoding='utf-8' standalone='yes' ?><a/>",
            "\u{feff}<?xml version = \"1.0\" encoding = \"UTF-8\"?>\r\n<a/>",
        ] {
            events(good).unwrap();
        }
    }

    #[test]
    fn bad_names_and_tags_are_refused() {
        for bad in [
            "<1a/>",
            "<-a/>",
            "<a b=\"1\" 2=\"\"/>",
            "< a/>",
            "<:a/>",
            "<a:/>",
            "<a:b:c/>",
            "<p:1a xmlns:p=\"urn:p\"/>",
        ] {
            assert!(matches!(kind(bad), ErrorKind::Name(_)), "{bad}");
        }
        assert_eq!(kind("<a><b></a>"), ErrorKind::MismatchedEnd { expected: "b".into(), found: "a".into() });
        assert_eq!(
            kind("<p:a xmlns:p=\"urn:p\" xmlns:q=\"urn:p\"></q:a>"),
            ErrorKind::MismatchedEnd { expected: "p:a".into(), found: "q:a".into() }
        );
        assert_eq!(kind("<a></a></b>"), ErrorKind::UnexpectedEnd("b".into()));
        assert_eq!(kind("<a><b>"), ErrorKind::Unclosed("b".into()));
        assert_eq!(kind(""), ErrorKind::Empty);
        assert_eq!(kind(" <!-- only a comment --> "), ErrorKind::Empty);
        assert_eq!(kind("<a/><b/>"), ErrorKind::MultipleRoots);
        assert_eq!(kind("<a/>x"), ErrorKind::OutsideRoot("text"));
        assert_eq!(kind("x<a/>"), ErrorKind::OutsideRoot("text"));
        assert_eq!(kind("<a/>&amp;"), ErrorKind::OutsideRoot("a reference"));
        assert_eq!(kind("<![CDATA[x]]><a/>"), ErrorKind::OutsideRoot("a CDATA section"));
        assert!(matches!(kind("<a b=\"1\"c=\"2\"/>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a b=1/>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a b/>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a b=\"<\"/>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a>]]></a>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a><!-- a -- b --></a>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a><!-- a ---></a>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a></a >x"), ErrorKind::OutsideRoot(_)));
        assert!(matches!(kind("<a></a b>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a><!X></a>"), ErrorKind::Syntax(_)));
        for eof in ["<a", "<a b=\"1", "<a><!-- x", "<a><![CDATA[x", "<a></a", "<?xml version=\"1.0\""] {
            assert!(matches!(kind(eof), ErrorKind::UnexpectedEof(_)), "{eof}");
        }
    }

    #[test]
    fn duplicate_attributes_are_refused() {
        assert_eq!(kind("<a b=\"1\" b=\"2\"/>"), ErrorKind::DuplicateAttribute("b".into()));
        assert_eq!(kind("<a xmlns:p=\"urn:p\" xmlns:p=\"urn:q\"/>"), ErrorKind::DuplicateAttribute("xmlns:p".into()));
        assert_eq!(
            kind("<a xmlns:p=\"urn:x\" xmlns:q=\"urn:x\" p:b=\"1\" q:b=\"2\"/>"),
            ErrorKind::DuplicateExpandedName("q:b".into())
        );
        // An attribute without a prefix is in no namespace, so it never collides with a prefixed one.
        events("<a xmlns=\"urn:x\" xmlns:p=\"urn:x\" b=\"1\" p:b=\"2\"/>").unwrap();
    }

    #[test]
    fn namespaces_are_checked() {
        assert_eq!(kind("<p:a/>"), ErrorKind::UndeclaredPrefix("p".into()));
        assert_eq!(kind("<a xmlns:p=\"urn:x\"><p:b/><q:c/></a>"), ErrorKind::UndeclaredPrefix("q".into()));
        assert_eq!(kind("<a q:b=\"1\"/>"), ErrorKind::UndeclaredPrefix("q".into()));
        // A declaration's scope is its element.
        assert_eq!(kind("<a><b xmlns:p=\"urn:p\"/><p:c/></a>"), ErrorKind::UndeclaredPrefix("p".into()));
        for bad in [
            "<a xmlns:p=\"\"/>",
            "<a xmlns:xmlns=\"urn:x\"/>",
            "<a xmlns:xml=\"urn:x\"/>",
            "<a xmlns:p=\"http://www.w3.org/XML/1998/namespace\"/>",
            "<a xmlns:p=\"http://www.w3.org/2000/xmlns/\"/>",
            "<a xmlns=\"http://www.w3.org/2000/xmlns/\"/>",
            "<xmlns:a/>",
        ] {
            assert!(matches!(kind(bad), ErrorKind::Namespace(_)), "{bad}");
        }
        // Allowed: binding xml to its own namespace, xml:lang, undeclaring the default namespace.
        let tag = first_tag("<a xmlns:xml=\"http://www.w3.org/XML/1998/namespace\" xml:lang=\"de\"/>");
        assert_eq!(tag.attributes[0].namespace, XML_NAMESPACE);
        let events = events("<a xmlns=\"urn:a\"><b xmlns=\"\"><c/></b><d/></a>").unwrap();
        let namespaces: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Event::Start(t) | Event::Empty(t) => Some((t.local, t.namespace.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(namespaces, [("a", "urn:a"), ("b", ""), ("c", ""), ("d", "urn:a")]);
    }

    #[test]
    fn unbound_prefixes_can_mean_no_namespace() {
        let read = |xml| {
            let mut reader = Reader::new(xml, LIMITS).unwrap().prefixes(Prefixes::Unbound);
            let mut tags = Vec::new();
            loop {
                match reader.next_event().unwrap() {
                    Event::Start(tag) | Event::Empty(tag) => tags.push(tag),
                    Event::Eof => return tags,
                    _ => {}
                }
            }
        };
        let tags = read("<p:a xmlns:q=\"urn:q\"><q:b x:c=\"1\" y:c=\"2\"/></p:a>");
        assert_eq!((tags[0].local, tags[0].namespace.as_str()), ("a", ""));
        assert_eq!((tags[1].local, tags[1].namespace.as_str()), ("b", "urn:q"));
        assert_eq!(tags[1].attributes.len(), 2);
        let tags = read("<p:a xmlns:p=\"urn:p\"><p:b xmlns:p=\"\"/></p:a>");
        assert_eq!(tags[1].namespace, "");
    }

    #[test]
    fn characters_xml_does_not_allow_are_refused() {
        assert_eq!(kind("<a>\u{1}</a>"), ErrorKind::Character(1));
        assert_eq!(kind("<a b=\"\u{0}\"/>"), ErrorKind::Character(0));
        assert_eq!(kind("<a>\u{fffe}</a>"), ErrorKind::Character(0xfffe));
        assert_eq!(kind("<a>&#0;</a>"), ErrorKind::Character(0));
        assert_eq!(kind("<a>&#x1;</a>"), ErrorKind::Character(1));
        assert_eq!(kind("<a>&#xD800;</a>"), ErrorKind::Character(0xd800));
        assert_eq!(kind("<a>&#x110000;</a>"), ErrorKind::Character(0x110000));
        assert_eq!(kind("<a>&#99999999999;</a>"), ErrorKind::Character(u32::MAX));
        assert!(matches!(kind("<a>&#X41;</a>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a>&#;</a>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a>&#x;</a>"), ErrorKind::Syntax(_)));
        assert!(matches!(kind("<a>&#1a;</a>"), ErrorKind::Syntax(_)));
        let error = Reader::from_bytes(b"<a>\xff</a>", LIMITS).unwrap_err();
        assert_eq!((error.kind, error.position), (ErrorKind::NotUtf8, 3));
    }

    #[test]
    fn limits_are_kept() {
        let at_limit = format!("{}{}", "<a>".repeat(LIMITS.depth), "</a>".repeat(LIMITS.depth));
        events(&at_limit).unwrap();
        let deep = format!("{}{}", "<a>".repeat(LIMITS.depth + 1), "</a>".repeat(LIMITS.depth + 1));
        assert_eq!(kind(&deep), ErrorKind::TooDeep);
        let deep_empty = format!("{}<a/>{}", "<a>".repeat(LIMITS.depth), "</a>".repeat(LIMITS.depth));
        assert_eq!(kind(&deep_empty), ErrorKind::TooDeep);
        let attributes: String = (0..LIMITS.attributes).map(|n| format!(" a{n}=\"\"")).collect();
        events(&format!("<a{attributes}/>")).unwrap();
        assert_eq!(kind(&format!("<a{attributes} z=\"\"/>")), ErrorKind::TooManyAttributes);
        let declarations: String = (0..=LIMITS.attributes).map(|n| format!(" xmlns:p{n}=\"urn:x\"")).collect();
        assert_eq!(kind(&format!("<a{declarations}/>")), ErrorKind::TooManyAttributes);
        events(&format!("<{}/>", "a".repeat(LIMITS.name))).unwrap();
        assert_eq!(kind(&format!("<{}/>", "a".repeat(LIMITS.name + 1))), ErrorKind::NameTooLong);
        assert_eq!(kind(&format!("<a {}=\"\"/>", "b".repeat(LIMITS.name + 1))), ErrorKind::NameTooLong);
        let large = format!("<a>{}</a>", "x".repeat(LIMITS.size));
        assert_eq!(kind(&large), ErrorKind::TooLarge);
        assert_eq!(Reader::from_bytes(large.as_bytes(), LIMITS).unwrap_err().kind, ErrorKind::TooLarge);
    }

    #[test]
    fn well_formed_edge_cases() {
        // Line ends: CRLF and a lone CR become LF in text and CDATA; a reference to CR stays CR.
        assert_eq!(text("<a>1\r\n2\r3\n4&#13;&#xD;\r</a>"), "1\n2\n3\n4\r\r\n");
        assert_eq!(text("<a><![CDATA[1\r\n2\r]]></a>"), "1\n2\n");
        assert_eq!(text("<a>BEGIN&#13;\nEND&#13;\n</a>"), "BEGIN\r\nEND\r\n");
        // The predefined entities and character references in text.
        assert_eq!(text("<a>&lt;&gt;&amp;&apos;&quot;&#65;&#x42;&#x1F600;</a>"), "<>&'\"AB\u{1F600}");
        // CDATA keeps what looks like markup; a lone ] and > are text.
        assert_eq!(text("<a><![CDATA[<b>&amp;</b>]]> ]> ]] </a>"), "<b>&amp;</b> ]> ]] ");
        // Attribute values: white space becomes a space (CRLF one space), references are kept as they are.
        let tag = first_tag("<a b=\"x\ty\r\nz&#xA;&#9;&#13;&amp;&lt;\" c='\"' d=\"'\" e=\"  two  spaces \"/>");
        assert_eq!(tag.attribute("b"), Some("x y z\n\t\r&<"));
        assert_eq!(tag.attribute("c"), Some("\""));
        assert_eq!(tag.attribute("d"), Some("'"));
        assert_eq!(tag.attribute("e"), Some("  two  spaces "), "CDATA attributes are not collapsed");
        assert_eq!(tag.attribute("f"), None);
        // > in attribute values and white space around = and before the end of tags.
        let tag = first_tag("<a  b = \"1 > 0\"\n\tc\t=\t'2'  ></a  >");
        assert_eq!((tag.attribute("b"), tag.attribute("c")), (Some("1 > 0"), Some("2")));
        // Comments: empty, with a single dash, outside the root; between text runs.
        let all = events("<!----><a>x<!-- - -->y</a><!-- after -->\n").unwrap();
        assert!(matches!(&all[0], Event::Comment(c) if c.text.is_empty()));
        assert!(matches!(&all[3], Event::Comment(c) if c.text == " - "));
        assert!(matches!(&all[6], Event::Comment(c) if c.text == " after "));
        // Names beyond ASCII.
        assert_eq!(first_tag("<übung·1 ä-b.c=\"1\"/>").local, "übung·1");
        // A byte order mark and white space around the root.
        events("\u{feff}\r\n <a/> \r\n").unwrap();
    }

    #[test]
    fn spans_and_positions_point_into_the_source() {
        let xml = "\u{feff}<?xml version=\"1.0\"?>\n<a xmlns=\"urn:a\"><b x=\"1\">t</b><c/></a>";
        let all = events(xml).unwrap();
        let spans: Vec<&str> = all
            .iter()
            .map(|event| match event {
                Event::Start(t) | Event::Empty(t) => &xml[t.span.clone()],
                Event::End(e) => &xml[e.span.clone()],
                Event::Text(t) => &xml[t.span.clone()],
                Event::Comment(c) => &xml[c.span.clone()],
                Event::Eof => "",
            })
            .collect();
        assert_eq!(spans, ["<a xmlns=\"urn:a\">", "<b x=\"1\">", "t", "</b>", "<c/>", "</a>"]);
        assert!(matches!(&all[3], Event::End(e) if e.namespace == "urn:a" && e.local == "b"));
        let xml = "<a>\n  <b>&nope;</b>\n</a>";
        let error = events(xml).unwrap_err();
        assert_eq!(error.position, 9);
        assert_eq!(error.line_column(xml), (2, 6));
        assert!(error.to_string().ends_with("(at byte 9)"));
    }

    #[test]
    fn errors_stay_and_the_end_repeats() {
        let mut reader = Reader::new("<a>&x;</a>", LIMITS).unwrap();
        assert!(matches!(reader.next_event(), Ok(Event::Start(_))));
        let error = reader.next_event().unwrap_err();
        assert_eq!(reader.next_event().unwrap_err(), error);
        let mut reader = Reader::new("<a/>", LIMITS).unwrap();
        assert!(matches!(reader.next_event(), Ok(Event::Empty(_))));
        assert_eq!(reader.next_event(), Ok(Event::Eof));
        assert_eq!(reader.next_event(), Ok(Event::Eof));
    }

    #[test]
    fn escaping_round_trips() {
        assert_eq!(escape("plain"), Cow::Borrowed("plain"));
        assert_eq!(escape("<a href=\"x\">'&'</a>"), "&lt;a href=&quot;x&quot;&gt;&apos;&amp;&apos;&lt;/a&gt;");
        assert_eq!(escape("a\r\nb"), "a\r\nb");
        let value = "<\"it's\" & more>";
        let xml = format!("<a b=\"{}\" c='{}'>{}</a>", escape(value), escape(value), escape(value));
        let tag = first_tag(&xml);
        assert_eq!((tag.attribute("b"), tag.attribute("c")), (Some(value), Some(value)));
        assert_eq!(text(&xml), value);
    }
}
