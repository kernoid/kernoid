// SPDX-License-Identifier: MIT
//! The schema's text into a tree with positions (KPR-0016, 3.1). What the tree must satisfy is `check`'s.

use super::{Allowed, Pos, SchemaError};
use crate::model::{Name, is_name};

/// Words that are not names.
const KEYWORDS: [&str; 14] = [
    "type",
    "relation",
    "permission",
    "assert",
    "granted",
    "by",
    "valid",
    "at",
    "most",
    "from",
    "now",
    "never",
    "within",
    "apart",
];

/// How deeply expressions may nest – so that no schema exhausts the stack.
const MAX_NESTING: u32 = 64;
/// The longest schema text read, in bytes.
pub(crate) const MAX_TEXT: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    /// Digits and a unit: `30d`.
    Span(String),
    Colon,
    /// `:*`
    Star,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Pipe,
    Amp,
    Minus,
    Arrow,
    Hash,
    Equals,
    End,
}

fn describe(token: &Token) -> String {
    match token {
        Token::Word(w) => format!("{w:?}"),
        Token::Span(s) => format!("{s:?}"),
        Token::Colon => "\":\"".into(),
        Token::Star => "\":*\"".into(),
        Token::LBrace => "\"{\"".into(),
        Token::RBrace => "\"}\"".into(),
        Token::LParen => "\"(\"".into(),
        Token::RParen => "\")\"".into(),
        Token::Pipe => "\"|\"".into(),
        Token::Amp => "\"&\"".into(),
        Token::Minus => "\"-\"".into(),
        Token::Arrow => "\"->\"".into(),
        Token::Hash => "\"#\"".into(),
        Token::Equals => "\"=\"".into(),
        Token::End => "the end".into(),
    }
}

fn lex(text: &str) -> Result<Vec<(Token, Pos)>, SchemaError> {
    if text.len() > MAX_TEXT {
        return Err(SchemaError::new(Pos { line: 1, column: 1 }, "the schema is longer than 1 MiB"));
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line, mut column) = (0, 1u32, 1u32);
    while i < chars.len() {
        let c = chars[i];
        let pos = Pos { line, column };
        let take = |n: usize, i: &mut usize, column: &mut u32| {
            *i += n;
            *column += n as u32;
        };
        match c {
            '\n' => {
                i += 1;
                line += 1;
                column = 1;
            }
            ' ' | '\t' | '\r' => take(1, &mut i, &mut column),
            '/' if chars.get(i + 1) == Some(&'/') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            'a'..='z' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_lowercase() || chars[i].is_ascii_digit() || chars[i] == '_')
                {
                    i += 1;
                }
                column += (i - start) as u32;
                out.push((Token::Word(chars[start..i].iter().collect()), pos));
            }
            '0'..='9' => {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i].is_ascii_lowercase()) {
                    i += 1;
                }
                column += (i - start) as u32;
                out.push((Token::Span(chars[start..i].iter().collect()), pos));
            }
            ':' if chars.get(i + 1) == Some(&'*') => {
                take(2, &mut i, &mut column);
                out.push((Token::Star, pos));
            }
            '-' if chars.get(i + 1) == Some(&'>') => {
                take(2, &mut i, &mut column);
                out.push((Token::Arrow, pos));
            }
            _ => {
                let token = match c {
                    ':' => Token::Colon,
                    '{' => Token::LBrace,
                    '}' => Token::RBrace,
                    '(' => Token::LParen,
                    ')' => Token::RParen,
                    '|' => Token::Pipe,
                    '&' => Token::Amp,
                    '-' => Token::Minus,
                    '#' => Token::Hash,
                    '=' => Token::Equals,
                    _ => return Err(SchemaError::new(pos, format!("unexpected character {c:?}"))),
                };
                take(1, &mut i, &mut column);
                out.push((token, pos));
            }
        }
    }
    out.push((Token::End, Pos { line, column }));
    Ok(out)
}

/// An expression as written, with positions.
#[derive(Debug, Clone)]
pub(super) enum PExpr {
    Name(Name, Pos),
    Follow(Name, Name, Pos),
    Union(Vec<PExpr>),
    Intersection(Vec<PExpr>),
    Exclusion(Box<PExpr>, Box<PExpr>, Pos),
}

#[derive(Debug, Clone)]
pub(super) enum PClaim {
    Never(Allowed, Pos, Name, Pos),
    Within(PExpr, PExpr),
    Apart(PExpr, PExpr),
}

#[derive(Debug, Clone)]
pub(super) enum PMember {
    Relation {
        name: Name,
        pos: Pos,
        allowed: Vec<(Allowed, Pos)>,
        granted_by: Option<PExpr>,
        valid_at_most: Option<i64>,
        valid_from_now: bool,
    },
    Permission {
        name: Name,
        pos: Pos,
        expr: PExpr,
    },
    Assert {
        name: Name,
        pos: Pos,
        claim: PClaim,
    },
}

#[derive(Debug, Clone)]
pub(super) struct PType {
    pub name: Name,
    pub pos: Pos,
    pub members: Vec<PMember>,
}

struct Parser {
    tokens: Vec<(Token, Pos)>,
    at: usize,
    nesting: u32,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.at].0
    }

    fn pos(&self) -> Pos {
        self.tokens[self.at].1
    }

    fn next(&mut self) -> (Token, Pos) {
        let token = self.tokens[self.at].clone();
        if self.at + 1 < self.tokens.len() {
            self.at += 1;
        }
        token
    }

    fn unexpected(&self, expected: &str) -> SchemaError {
        SchemaError::new(self.pos(), format!("expected {expected}, found {}", describe(self.peek())))
    }

    fn expect(&mut self, token: Token, expected: &str) -> Result<Pos, SchemaError> {
        if *self.peek() == token { Ok(self.next().1) } else { Err(self.unexpected(expected)) }
    }

    fn is_keyword(&self, word: &str) -> bool {
        matches!(self.peek(), Token::Word(w) if w == word)
    }

    fn keyword(&mut self, word: &str) -> Result<Pos, SchemaError> {
        if self.is_keyword(word) { Ok(self.next().1) } else { Err(self.unexpected(&format!("\"{word}\""))) }
    }

    fn name(&mut self, what: &str) -> Result<(Name, Pos), SchemaError> {
        let pos = self.pos();
        match self.peek() {
            Token::Word(w) if KEYWORDS.contains(&w.as_str()) => {
                Err(SchemaError::new(pos, format!("{w:?} is a keyword, not a name of {what}")))
            }
            Token::Word(w) if is_name(w) => {
                let name = w.parse().expect("checked");
                self.next();
                Ok((name, pos))
            }
            Token::Word(w) => Err(SchemaError::new(pos, format!("a name of {what} has at most 64 bytes: {w:?}"))),
            _ => Err(self.unexpected(&format!("a name of {what}"))),
        }
    }

    fn schema(&mut self) -> Result<Vec<PType>, SchemaError> {
        let mut types = Vec::new();
        while *self.peek() != Token::End {
            let pos = self.keyword("type")?;
            let (name, _) = self.name("a type")?;
            self.expect(Token::LBrace, "\"{\"")?;
            let mut members = Vec::new();
            while *self.peek() != Token::RBrace {
                members.push(self.member()?);
            }
            self.next();
            types.push(PType { name, pos, members });
        }
        Ok(types)
    }

    fn member(&mut self) -> Result<PMember, SchemaError> {
        if self.is_keyword("relation") {
            self.next();
            let (name, pos) = self.name("a relation")?;
            self.expect(Token::Colon, "\":\"")?;
            let mut allowed = vec![self.allowed()?];
            while *self.peek() == Token::Pipe {
                self.next();
                allowed.push(self.allowed()?);
            }
            let (mut granted_by, mut valid_at_most, mut valid_from_now) = (None, None, false);
            loop {
                if self.is_keyword("granted") {
                    let pos = self.next().1;
                    self.keyword("by")?;
                    if granted_by.is_some() {
                        return Err(SchemaError::new(pos, "\"granted by\" is given twice"));
                    }
                    granted_by = Some(self.expr()?);
                } else if self.is_keyword("valid") {
                    let pos = self.next().1;
                    if self.is_keyword("at") {
                        self.next();
                        self.keyword("most")?;
                        if valid_at_most.is_some() {
                            return Err(SchemaError::new(pos, "\"valid at most\" is given twice"));
                        }
                        valid_at_most = Some(self.span()?);
                    } else if self.is_keyword("from") {
                        self.next();
                        self.keyword("now")?;
                        if valid_from_now {
                            return Err(SchemaError::new(pos, "\"valid from now\" is given twice"));
                        }
                        valid_from_now = true;
                    } else {
                        return Err(self.unexpected("\"at most\" or \"from now\""));
                    }
                } else {
                    break;
                }
            }
            Ok(PMember::Relation { name, pos, allowed, granted_by, valid_at_most, valid_from_now })
        } else if self.is_keyword("permission") {
            self.next();
            let (name, pos) = self.name("a permission")?;
            self.expect(Token::Equals, "\"=\"")?;
            Ok(PMember::Permission { name, pos, expr: self.expr()? })
        } else if self.is_keyword("assert") {
            self.next();
            let (name, pos) = self.name("an assertion")?;
            self.expect(Token::Colon, "\":\"")?;
            let claim = if self.is_keyword("never") {
                self.next();
                let at = self.pos();
                let allowed = self.allowed()?;
                let (permission, ppos) = self.name("a permission")?;
                PClaim::Never(allowed.0, at, permission, ppos)
            } else {
                let left = self.expr()?;
                if self.is_keyword("within") {
                    self.next();
                    PClaim::Within(left, self.expr()?)
                } else if self.is_keyword("apart") {
                    self.next();
                    PClaim::Apart(left, self.expr()?)
                } else {
                    return Err(self.unexpected("\"within\" or \"apart\""));
                }
            };
            Ok(PMember::Assert { name, pos, claim })
        } else {
            Err(self.unexpected("\"relation\", \"permission\", \"assert\" or \"}\""))
        }
    }

    fn allowed(&mut self) -> Result<(Allowed, Pos), SchemaError> {
        let (ty, pos) = self.name("a type")?;
        match self.peek() {
            Token::Star => {
                self.next();
                Ok((Allowed::Everyone(ty), pos))
            }
            Token::Hash => {
                self.next();
                let (relation, _) = self.name("a relation")?;
                Ok((Allowed::Set(ty, relation), pos))
            }
            _ => Ok((Allowed::Object(ty), pos)),
        }
    }

    fn span(&mut self) -> Result<i64, SchemaError> {
        let pos = self.pos();
        let Token::Span(text) = self.peek().clone() else { return Err(self.unexpected("a span such as 30d")) };
        self.next();
        let digits = text.trim_end_matches(|c: char| c.is_ascii_lowercase());
        let unit = &text[digits.len()..];
        let factor = match unit {
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => return Err(SchemaError::new(pos, format!("a span is digits and m, h or d: {text:?}"))),
        };
        digits
            .parse::<i64>()
            .ok()
            .filter(|n| *n > 0)
            .and_then(|n| n.checked_mul(factor))
            .filter(|ms| *ms <= 3_650 * 86_400_000)
            .ok_or_else(|| SchemaError::new(pos, format!("a span from 1 minute to 3650 days: {text:?}")))
    }

    fn expr(&mut self) -> Result<PExpr, SchemaError> {
        self.nesting += 1;
        if self.nesting > MAX_NESTING {
            return Err(SchemaError::new(self.pos(), "expressions nest more than 64 deep"));
        }
        let first = self.term()?;
        let op = self.peek().clone();
        let result = match op {
            Token::Pipe | Token::Amp => {
                let mut list = vec![first];
                while *self.peek() == op {
                    self.next();
                    list.push(self.term()?);
                }
                if matches!(self.peek(), Token::Pipe | Token::Amp | Token::Minus) {
                    return Err(SchemaError::new(
                        self.pos(),
                        "operators are not ranked: mixing them needs parentheses",
                    ));
                }
                if op == Token::Pipe { PExpr::Union(list) } else { PExpr::Intersection(list) }
            }
            Token::Minus => {
                let pos = self.next().1;
                let right = self.term()?;
                if matches!(self.peek(), Token::Pipe | Token::Amp | Token::Minus) {
                    return Err(SchemaError::new(
                        self.pos(),
                        "an exclusion has one right side, and operators are not ranked: use parentheses",
                    ));
                }
                PExpr::Exclusion(Box::new(first), Box::new(right), pos)
            }
            _ => first,
        };
        self.nesting -= 1;
        Ok(result)
    }

    fn term(&mut self) -> Result<PExpr, SchemaError> {
        if *self.peek() == Token::LParen {
            self.next();
            let e = self.expr()?;
            self.expect(Token::RParen, "\")\"")?;
            return Ok(e);
        }
        let (name, pos) = self.name("a relation or permission")?;
        if *self.peek() == Token::Arrow {
            self.next();
            let (other, _) = self.name("a relation or permission")?;
            return Ok(PExpr::Follow(name, other, pos));
        }
        Ok(PExpr::Name(name, pos))
    }
}

pub(super) fn parse(text: &str) -> Result<Vec<PType>, SchemaError> {
    let tokens = lex(text)?;
    Parser { tokens, at: 0, nesting: 0 }.schema()
}
