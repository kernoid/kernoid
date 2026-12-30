// SPDX-License-Identifier: AGPL-3.0-or-later
//! The grammar of SCIM filters (RFC 7644, 3.4.2.2) and of PATCH paths (3.5.2): text to a tree, nothing else. Whether
//! the attributes exist and what the comparisons mean is `matching`'s.
//!
//! Beyond the grammar, for directories that write so: `attribute[…].sub op value`, and white space as one likes.

use super::{Fault, schema::Name};

/// The longest filter or path in bytes.
const MAX_LENGTH: usize = 4096;
/// The most comparisons in one filter.
const MAX_COMPARISONS: usize = 50;
/// The deepest nesting of `(…)`, `not (…)` and `[…]`.
const MAX_DEPTH: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operator {
    Equal,
    NotEqual,
    Contains,
    StartsWith,
    EndsWith,
    Greater,
    GreaterOrEqual,
    Less,
    LessOrEqual,
}

impl Operator {
    fn parse(word: &str) -> Option<Self> {
        Some(match word.to_ascii_lowercase().as_str() {
            "eq" => Self::Equal,
            "ne" => Self::NotEqual,
            "co" => Self::Contains,
            "sw" => Self::StartsWith,
            "ew" => Self::EndsWith,
            "gt" => Self::Greater,
            "ge" => Self::GreaterOrEqual,
            "lt" => Self::Less,
            "le" => Self::LessOrEqual,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Literal {
    Null,
    Boolean(bool),
    Number,
    Text(String),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Filter<'a> {
    All(Vec<Filter<'a>>),
    Any(Vec<Filter<'a>>),
    Not(Box<Filter<'a>>),
    Present(Name<'a>),
    Compare(Name<'a>, Operator, Literal),
    /// `attribute[…]`: one value of the attribute that all of the filter holds for.
    Within(Name<'a>, Box<Filter<'a>>),
}

/// A PATCH path: `attribute[.sub]` or `attribute[filter][.sub]`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Path<'a> {
    pub name: Name<'a>,
    pub filter: Option<Filter<'a>>,
}

pub(super) fn parse_filter(text: &str) -> Result<Filter<'_>, Fault> {
    if text.len() > MAX_LENGTH {
        return Err(invalid("a filter has at most 4096 bytes"));
    }
    let mut parser = Parser { text, at: 0, comparisons: 0 };
    let filter = parser.any(0)?;
    parser.space();
    if parser.at < text.len() { Err(parser.unexpected("the end")) } else { Ok(filter) }
}

pub(super) fn parse_path(text: &str) -> Result<Path<'_>, Fault> {
    let no_path = || Fault::path("the path is not of the form attribute, attribute.sub or attribute[filter].sub");
    let text = text.trim();
    if text.len() > MAX_LENGTH {
        return Err(Fault::path("a path has at most 4096 bytes"));
    }
    let mut parser = Parser { text, at: 0, comparisons: 0 };
    let mut name = Name::parse(parser.word()).ok_or_else(no_path)?;
    let mut filter = None;
    if parser.eat('[') {
        filter = Some(parser.bracket(name, 1)?);
        if let Some(sub) = parser.sub().map_err(|_| no_path())? {
            name.sub = Some(sub);
        }
    }
    if parser.at < text.len() { Err(no_path()) } else { Ok(Path { name, filter }) }
}

fn invalid(detail: impl Into<String>) -> Fault {
    Fault { kind: "invalidFilter", detail: detail.into() }
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
    comparisons: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn space(&mut self) {
        self.at = self.text.len() - self.rest().trim_start().len();
    }

    fn eat(&mut self, wanted: char) -> bool {
        let found = self.rest().starts_with(wanted);
        if found {
            self.at += wanted.len_utf8();
        }
        found
    }

    /// What is there up to white space, a bracket or a quote; may be empty.
    fn word(&mut self) -> &'a str {
        let rest = self.rest();
        let end = rest.find(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '"'));
        let word = &rest[..end.unwrap_or(rest.len())];
        self.at += word.len();
        word
    }

    fn unexpected(&self, wanted: &str) -> Fault {
        let found: String = self.rest().chars().take(20).collect();
        let found = if found.is_empty() { "nothing".to_owned() } else { format!("{found:?}") };
        invalid(format!("{wanted} is expected at byte {}, not {found}", self.at))
    }

    /// Whether `word` follows; if not, nothing is read.
    fn keyword(&mut self, word: &str) -> bool {
        let before = self.at;
        self.space();
        let found = self.word().eq_ignore_ascii_case(word);
        if !found {
            self.at = before;
        }
        found
    }

    fn any(&mut self, depth: usize) -> Result<Filter<'a>, Fault> {
        self.chain("or", |parser| parser.all(depth), Filter::Any)
    }

    fn all(&mut self, depth: usize) -> Result<Filter<'a>, Fault> {
        self.chain("and", |parser| parser.one(depth), Filter::All)
    }

    fn chain(
        &mut self,
        keyword: &str,
        part: impl Fn(&mut Self) -> Result<Filter<'a>, Fault>,
        together: fn(Vec<Filter<'a>>) -> Filter<'a>,
    ) -> Result<Filter<'a>, Fault> {
        let first = part(self)?;
        if !self.keyword(keyword) {
            return Ok(first);
        }
        let mut parts = vec![first, part(self)?];
        while self.keyword(keyword) {
            parts.push(part(self)?);
        }
        Ok(together(parts))
    }

    fn one(&mut self, depth: usize) -> Result<Filter<'a>, Fault> {
        self.space();
        if self.eat('(') {
            return self.group(')', depth + 1);
        }
        let start = self.at;
        let word = self.word();
        if word.eq_ignore_ascii_case("not") {
            self.space();
            if !self.eat('(') {
                return Err(self.unexpected("'('"));
            }
            return Ok(Filter::Not(Box::new(self.group(')', depth + 1)?)));
        }
        let Some(name) = Name::parse(word) else {
            self.at = start;
            return Err(self.unexpected("an attribute"));
        };
        if !self.eat('[') {
            return self.comparison(name);
        }
        let inner = self.bracket(name, depth + 1)?;
        match self.sub()? {
            None => Ok(Filter::Within(name, Box::new(inner))),
            Some(sub) => {
                let more = self.comparison(Name { urn: None, attribute: sub, sub: None })?;
                Ok(Filter::Within(name, Box::new(Filter::All(vec![inner, more]))))
            }
        }
    }

    /// What is within a bracket already opened, and the closing one.
    fn group(&mut self, close: char, depth: usize) -> Result<Filter<'a>, Fault> {
        if depth > MAX_DEPTH {
            return Err(invalid("a filter is nested at most 10 levels deep"));
        }
        let filter = self.any(depth)?;
        self.space();
        if self.eat(close) { Ok(filter) } else { Err(self.unexpected(&format!("'{close}'"))) }
    }

    fn bracket(&mut self, name: Name<'a>, depth: usize) -> Result<Filter<'a>, Fault> {
        if name.sub.is_some() {
            return Err(invalid("a filter in brackets follows an attribute, not a part of one"));
        }
        self.group(']', depth)
    }

    /// `.sub` after a bracket, if it is there.
    fn sub(&mut self) -> Result<Option<&'a str>, Fault> {
        if !self.eat('.') {
            return Ok(None);
        }
        let sub = self.word();
        if super::schema::is_name(sub) { Ok(Some(sub)) } else { Err(self.unexpected("a sub-attribute")) }
    }

    fn comparison(&mut self, name: Name<'a>) -> Result<Filter<'a>, Fault> {
        self.comparisons += 1;
        if self.comparisons > MAX_COMPARISONS {
            return Err(invalid("a filter has at most 50 comparisons"));
        }
        self.space();
        let word = self.word();
        if word.eq_ignore_ascii_case("pr") {
            return Ok(Filter::Present(name));
        }
        let Some(operator) = Operator::parse(word) else {
            let word: String = word.chars().take(20).collect();
            return Err(invalid(match word.as_str() {
                "" => "an operator is missing".to_owned(),
                word => format!("the operator {word:?} is not supported"),
            }));
        };
        self.space();
        Ok(Filter::Compare(name, operator, self.literal()?))
    }

    /// A value as in JSON.
    fn literal(&mut self) -> Result<Literal, Fault> {
        let start = self.at;
        if self.rest().starts_with('"') {
            let bytes = self.rest().as_bytes();
            let mut end = 1;
            while bytes.get(end).is_some_and(|byte| *byte != b'"') {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            let text = self.rest().get(..=end).and_then(|text| serde_json::from_str(text).ok());
            let Some(text) = text else { return Err(self.unexpected("a string as in JSON")) };
            self.at += end + 1;
            return Ok(Literal::Text(text));
        }
        let word = self.word();
        if word.eq_ignore_ascii_case("true") {
            Ok(Literal::Boolean(true))
        } else if word.eq_ignore_ascii_case("false") {
            Ok(Literal::Boolean(false))
        } else if word.eq_ignore_ascii_case("null") {
            Ok(Literal::Null)
        } else if serde_json::from_str::<serde_json::Number>(word).is_ok() {
            Ok(Literal::Number)
        } else {
            self.at = start;
            Err(self.unexpected("a value as in JSON (text in quotes)"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name<'_> {
        Name::parse(text).unwrap()
    }

    fn equal<'a>(attribute: &'a str, value: &str) -> Filter<'a> {
        Filter::Compare(name(attribute), Operator::Equal, Literal::Text(value.into()))
    }

    /// `not` binds more than `and`, `and` more than `or` (RFC 7644, 3.4.2.2).
    #[test]
    fn precedence() {
        let filter = parse_filter(r#"a eq "1" or b eq "2" and not (c eq "3") or (d eq "4" or e pr) and f eq "6""#);
        assert_eq!(
            filter.unwrap(),
            Filter::Any(vec![
                equal("a", "1"),
                Filter::All(vec![equal("b", "2"), Filter::Not(Box::new(equal("c", "3")))]),
                Filter::All(vec![Filter::Any(vec![equal("d", "4"), Filter::Present(name("e"))]), equal("f", "6")]),
            ])
        );
    }

    #[test]
    fn values_and_spellings() {
        assert_eq!(
            parse_filter(r#"externalId EQ "a \"b\" \\ \u00e4)""#).unwrap(),
            equal("externalId", "a \"b\" \\ ä)")
        );
        // Without a space before the value: an example of RFC 7644, 3.5.2.2.
        assert_eq!(parse_filter(r#"value eq"x""#).unwrap(), equal("value", "x"));
        for (text, literal) in [
            ("a ne null", Literal::Null),
            ("a ne True", Literal::Boolean(true)),
            ("a ne false", Literal::Boolean(false)),
            ("a ne -1.5e3", Literal::Number),
        ] {
            assert_eq!(parse_filter(text).unwrap(), Filter::Compare(name("a"), Operator::NotEqual, literal));
        }
        // Entra ID's form, not in the grammar.
        assert_eq!(
            parse_filter(r#"emails[type eq "work"].value eq "x""#).unwrap(),
            Filter::Within(name("emails"), Box::new(Filter::All(vec![equal("type", "work"), equal("value", "x")])))
        );
    }

    #[test]
    fn what_is_no_filter() {
        for text in [
            "",
            " ",
            "a",
            "a eq",
            "a eq x",
            "a eq \"x",
            "a eq \"x\\",
            "a eq \"\\q\"",
            "a regex \"x\"",
            "a pr b",
            "and",
            "a pr and",
            "a pr or",
            "(a pr",
            "a pr)",
            "()",
            "not a pr",
            "not",
            "a[b pr",
            "a[]",
            "a[b pr].",
            "a[b pr].c",
            "a.b[c pr]",
            "a eq 01",
            "a eq \"\u{1}\"",
            "é pr",
            "a eq \"x\" \"y\"",
            "[a pr]",
            "a eq (\"x\")",
            "a.b.c pr",
            "a eq \"ä",
            "a \u{a0}é",
        ] {
            assert_eq!(parse_filter(text).unwrap_err().kind, "invalidFilter", "{text:?}");
        }
    }

    #[test]
    fn bounds() {
        let nested = |depth: usize| format!("{}a pr{}", "(".repeat(depth), ")".repeat(depth));
        assert!(parse_filter(&nested(10)).is_ok());
        assert!(parse_filter(&nested(11)).is_err());
        assert!(parse_filter(&nested(2000)).is_err());
        assert!(parse_filter(&format!("{}a[b pr]{}", "not (".repeat(10), ")".repeat(10))).is_err());
        assert!(parse_filter(&vec!["a pr"; 50].join(" and ")).is_ok());
        assert!(parse_filter(&vec!["a pr"; 51].join(" or ")).is_err());
        let long = |length: usize| format!("a eq \"{}\"", "x".repeat(length - 7));
        assert!(parse_filter(&long(4096)).is_ok());
        assert!(parse_filter(&long(4097)).is_err());
    }

    #[test]
    fn paths() {
        let path = |text| parse_path(text).unwrap();
        assert_eq!(path(" name.familyName "), Path { name: name("name.familyName"), filter: None });
        assert_eq!(
            path(r#"members[value eq "1"].displayName"#),
            Path { name: name("members.displayName"), filter: Some(equal("value", "1")) }
        );
        for bad in ["", "a b", "a.", "a.b.c", "a[b pr]c", "a[b pr].c.d", "a[b pr].c x", "/a", "a]", "\"a\""] {
            assert_eq!(parse_path(bad).unwrap_err().kind, "invalidPath", "{bad}");
        }
        for bad in ["a[", "a[b]", "a[b eq]", "a[b pr", "a.b[c pr]"] {
            assert_eq!(parse_path(bad).unwrap_err().kind, "invalidFilter", "{bad}");
        }
    }
}
