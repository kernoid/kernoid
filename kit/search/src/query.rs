// SPDX-License-Identifier: MIT
//! kernoid's query language (KPR 0017, 5).
//!
//! ```text
//! query      = alternative , { "OR" , alternative } ;          (* OR between clauses, at the top or in a group *)
//! alternative= { clause } ;                                    (* clauses are AND-ed *)
//! clause     = [ "-" ] , ( group | phrase | named | term ) ;
//! group      = "(" , query , ")" ;
//! phrase     = '"' , { any - '"' } , [ '"' ] ;                 (* an open phrase runs to the end *)
//! named      = name , ":" , ( phrase | value ) ;              (* a field, a facet, `date:` – or words *)
//! value      = { any - space - "(" - ")" } ;                    (* `2026-01-01..2026-03-31`, `..2026` for dates *)
//! term       = { any - space - "(" - ")" - '"' } ;            (* cut into words; `*` at the end: a prefix *)
//! name       = letter , { letter | digit | "_" } ;
//! ```
//!
//! The parser never panics, takes any text and refuses only what goes beyond its bounds – more than
//! [`MAX_CLAUSES`] clauses, groups deeper than [`MAX_DEPTH`], a `)` without its `(` or a `(` without its `)` – with the
//! position (in characters) where it did. Nothing of the text reaches FTS5's own syntax: the index builds its
//! expressions from folded words alone, each quoted.

use serde::Serialize;

/// The most clauses a query may have, groups and their clauses counted.
pub const MAX_CLAUSES: usize = 32;
/// The deepest groups may nest.
pub const MAX_DEPTH: usize = 4;

/// A query: alternatives (OR) of clauses (AND).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Query {
    pub alternatives: Vec<Vec<Clause>>,
}

/// One condition, maybe negated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Clause {
    pub negated: bool,
    pub kind: ClauseKind,
}

/// What a clause asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ClauseKind {
    /// Words as written – several words are a phrase; `prefix` when it ended in `*`.
    Term { text: String, prefix: bool },
    /// Words in this order, exactly.
    Phrase { text: String },
    /// `name:value` – a field, a facet or `date:`, as the index knows the name; else the words of both.
    Named { name: String, value: String, quoted: bool },
    /// Alternatives in parentheses.
    Group(Query),
}

/// Why a query was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum QueryError {
    #[error("more than {MAX_CLAUSES} clauses (at {position})")]
    TooManyClauses { position: usize },
    #[error("groups deeper than {MAX_DEPTH} (at {position})")]
    TooDeep { position: usize },
    #[error("a group that is not closed (opened at {position})")]
    Unclosed { position: usize },
    #[error("a ')' without its '(' (at {position})")]
    UnexpectedClose { position: usize },
}

impl QueryError {
    /// Where in the query (in characters).
    pub fn position(&self) -> usize {
        match *self {
            QueryError::TooManyClauses { position }
            | QueryError::TooDeep { position }
            | QueryError::Unclosed { position }
            | QueryError::UnexpectedClose { position } => position,
        }
    }
}

struct Parser {
    chars: Vec<char>,
    at: usize,
    clauses: usize,
}

impl Query {
    /// Reads a query.
    pub fn parse(text: &str) -> Result<Query, QueryError> {
        let mut parser = Parser { chars: text.chars().collect(), at: 0, clauses: 0 };
        let query = parser.query(0)?;
        if parser.at < parser.chars.len() {
            // Only a ')' stops the top level early.
            return Err(QueryError::UnexpectedClose { position: parser.at });
        }
        Ok(query)
    }

    /// Whether the query asks nothing (every document matches).
    pub fn is_empty(&self) -> bool {
        self.alternatives.iter().all(Vec::is_empty)
    }
}

fn is_space(c: char) -> bool {
    c.is_whitespace()
}

fn is_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(char::is_alphabetic) && chars.all(|c| c.is_alphanumeric() || c == '_')
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn skip_spaces(&mut self) {
        while self.peek().is_some_and(is_space) {
            self.at += 1;
        }
    }

    /// Alternatives until the end or a `)` (not taken).
    fn query(&mut self, depth: usize) -> Result<Query, QueryError> {
        let mut alternatives = vec![Vec::new()];
        loop {
            self.skip_spaces();
            match self.peek() {
                None => break,
                Some(')') => {
                    if depth == 0 {
                        return Err(QueryError::UnexpectedClose { position: self.at });
                    }
                    break;
                }
                _ => {}
            }
            let start = self.at;
            if self.word_ahead() == "OR" {
                self.at += 2;
                alternatives.push(Vec::new());
                continue;
            }
            if let Some(clause) = self.clause(depth)? {
                self.clauses += 1;
                if self.clauses > MAX_CLAUSES {
                    return Err(QueryError::TooManyClauses { position: start });
                }
                alternatives.last_mut().expect("one at least").push(clause);
            }
        }
        alternatives.retain(|a| !a.is_empty());
        Ok(Query { alternatives })
    }

    /// The text up to the next space or parenthesis.
    fn word_ahead(&self) -> String {
        self.chars[self.at..].iter().take_while(|&&c| !is_space(c) && c != '(' && c != ')').collect()
    }

    fn clause(&mut self, depth: usize) -> Result<Option<Clause>, QueryError> {
        let mut negated = false;
        if self.peek() == Some('-') {
            self.at += 1;
            match self.peek() {
                None => return Ok(None),
                Some(c) if is_space(c) || c == ')' => return Ok(None),
                _ => negated = true,
            }
        }
        let kind = match self.peek() {
            Some('(') => {
                let open = self.at;
                if depth + 1 > MAX_DEPTH {
                    return Err(QueryError::TooDeep { position: open });
                }
                self.at += 1;
                let inner = self.query(depth + 1)?;
                if self.peek() != Some(')') {
                    return Err(QueryError::Unclosed { position: open });
                }
                self.at += 1;
                if inner.is_empty() {
                    return Ok(None);
                }
                ClauseKind::Group(inner)
            }
            Some('"') => ClauseKind::Phrase { text: self.phrase() },
            _ => {
                let run: String =
                    self.chars[self.at..].iter().take_while(|&&c| !is_space(c) && !"()\"".contains(c)).collect();
                if let Some((name, _)) = run.split_once(':')
                    && is_name(name)
                {
                    self.at += name.chars().count() + 1;
                    if self.peek() == Some('"') {
                        ClauseKind::Named { name: name.to_owned(), value: self.phrase(), quoted: true }
                    } else {
                        let value: String = self.chars[self.at..]
                            .iter()
                            .take_while(|&&c| !is_space(c) && c != '(' && c != ')')
                            .collect();
                        self.at += value.chars().count();
                        ClauseKind::Named { name: name.to_owned(), value, quoted: false }
                    }
                } else {
                    self.at += run.chars().count();
                    if run.is_empty() {
                        // A lone '"' or the like: nothing to search.
                        self.at += 1;
                        return Ok(None);
                    }
                    match run.strip_suffix('*') {
                        Some(stem) => ClauseKind::Term { text: stem.to_owned(), prefix: true },
                        None => ClauseKind::Term { text: run, prefix: false },
                    }
                }
            }
        };
        Ok(Some(Clause { negated, kind }))
    }

    /// A phrase from its opening `"` to its closing one, or to the end.
    fn phrase(&mut self) -> String {
        self.at += 1;
        let text: String = self.chars[self.at..].iter().take_while(|&&c| c != '"').collect();
        self.at += text.chars().count();
        if self.peek() == Some('"') {
            self.at += 1;
        }
        text
    }
}

/// A range of instants, `[from, to)` in seconds since 1970 (UTC); `None` is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct Range {
    pub from: Option<i64>,
    pub to: Option<i64>,
}

/// A date range as `date:` takes it: `2026`, `2026-03`, `2026-03-31`, `2026-01-01..2026-03-31`, `..2026`, `2026..` –
/// each end the whole period it names. `None` when it is not one.
pub fn date_range(value: &str) -> Option<Range> {
    match value.split_once("..") {
        Some((from, to)) => {
            let from = if from.is_empty() { None } else { Some(period(from)?.0) };
            let to = if to.is_empty() { None } else { Some(period(to)?.1) };
            if from.is_none() && to.is_none() {
                return None;
            }
            Some(Range { from, to })
        }
        None => {
            let (from, to) = period(value)?;
            Some(Range { from: Some(from), to: Some(to) })
        }
    }
}

/// The start and the end (exclusive) of a year, a month or a day, in seconds since 1970 (UTC).
fn period(text: &str) -> Option<(i64, i64)> {
    let parts: Vec<&str> = text.split('-').collect();
    let number = |s: &str, digits: usize| {
        (s.len() == digits && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<i64>().ok()).flatten()
    };
    let year = number(parts.first()?, 4)?;
    let day = 86_400;
    match parts.len() {
        1 => Some((days(year, 1, 1)? * day, days(year + 1, 1, 1)? * day)),
        2 => {
            let month = number(parts[1], 2)?;
            let (next_year, next_month) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
            Some((days(year, month, 1)? * day, days(next_year, next_month, 1)? * day))
        }
        3 => {
            let (month, d) = (number(parts[1], 2)?, number(parts[2], 2)?);
            let start = days(year, month, d)?;
            Some((start * day, (start + 1) * day))
        }
        _ => None,
    }
}

/// Days since 1970-01-01 of a date of the proleptic Gregorian calendar (Howard Hinnant's `days_from_civil`).
pub(crate) fn days(year: i64, month: i64, day: i64) -> Option<i64> {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let length = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=length).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// An instant of RFC 3339 (`2026-12-19T10:00:00Z`, `…+01:00`, fractions ignored) or a date alone, in seconds since
/// 1970.
pub fn instant(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, time) = match text.split_once(['T', 't', ' ']) {
        Some((d, t)) => (d, Some(t)),
        None => (text, None),
    };
    let (start, _) = period(date).filter(|_| date.len() == 10)?;
    let Some(time) = time else { return Some(start) };
    let (clock, offset) = if let Some(clock) = time.strip_suffix(['Z', 'z']) {
        (clock, 0)
    } else {
        let at = time.rfind(['+', '-'])?;
        let (clock, zone) = time.split_at(at);
        let sign = if zone.starts_with('-') { -1 } else { 1 };
        let (h, m) = zone[1..].split_once(':')?;
        (clock, sign * (i64::from(h.parse::<u8>().ok()?) * 3600 + i64::from(m.parse::<u8>().ok()?) * 60))
    };
    let clock = clock.split('.').next()?;
    let mut parts = clock.split(':').map(|p| p.parse::<i64>().ok());
    let (h, m, s) = (parts.next()??, parts.next()??, parts.next().unwrap_or(Some(0))?);
    if h > 23 || m > 59 || s > 60 {
        return None;
    }
    Some(start + h * 3600 + m * 60 + s - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn term(text: &str) -> Clause {
        Clause { negated: false, kind: ClauseKind::Term { text: text.into(), prefix: false } }
    }

    #[test]
    fn clauses_and_alternatives() {
        let q = Query::parse("  rechnung  -entwurf ").unwrap();
        assert_eq!(
            q.alternatives,
            vec![vec![
                term("rechnung"),
                Clause { negated: true, kind: ClauseKind::Term { text: "entwurf".into(), prefix: false } }
            ]]
        );
        let q = Query::parse("a OR b c").unwrap();
        assert_eq!(q.alternatives, vec![vec![term("a")], vec![term("b"), term("c")]]);
        let q = Query::parse("(a OR b) \"x y\" rech*").unwrap();
        assert_eq!(q.alternatives[0].len(), 3);
        assert_eq!(q.alternatives[0][1].kind, ClauseKind::Phrase { text: "x y".into() });
        assert_eq!(q.alternatives[0][2].kind, ClauseKind::Term { text: "rech".into(), prefix: true });
        assert!(Query::parse("").unwrap().is_empty());
        assert!(Query::parse("()  - ").unwrap().is_empty());
    }

    #[test]
    fn named() {
        let q = Query::parse("kind:invoice title:\"a b\" date:2026-01..2026-03 ratio:1").unwrap();
        let kinds: Vec<_> = q.alternatives[0].iter().map(|c| c.kind.clone()).collect();
        assert_eq!(kinds[0], ClauseKind::Named { name: "kind".into(), value: "invoice".into(), quoted: false });
        assert_eq!(kinds[1], ClauseKind::Named { name: "title".into(), value: "a b".into(), quoted: true });
        assert_eq!(
            kinds[2],
            ClauseKind::Named { name: "date".into(), value: "2026-01..2026-03".into(), quoted: false }
        );
        // A colon in a word that is not a name: just the word.
        assert_eq!(Query::parse("12:30").unwrap().alternatives[0][0], term("12:30"));
    }

    #[test]
    fn bounds() {
        let many = (0..33).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" ");
        assert!(matches!(Query::parse(&many), Err(QueryError::TooManyClauses { .. })));
        assert!(Query::parse(&many[..many.rfind(' ').unwrap()]).is_ok());
        assert_eq!(Query::parse("(((((a)))))"), Err(QueryError::TooDeep { position: 4 }));
        assert!(Query::parse("((((a))))").is_ok());
        assert_eq!(Query::parse("a (b"), Err(QueryError::Unclosed { position: 2 }));
        assert_eq!(Query::parse("a) b"), Err(QueryError::UnexpectedClose { position: 1 }));
    }

    #[test]
    fn dates() {
        let day = 86_400;
        assert_eq!(days(1970, 1, 1), Some(0));
        assert_eq!(days(2000, 3, 1), Some(11_017));
        assert_eq!(days(2026, 2, 29), None);
        let r = date_range("2026").unwrap();
        assert_eq!(r.to.unwrap() - r.from.unwrap(), 365 * day);
        let r = date_range("2024-02").unwrap();
        assert_eq!(r.to.unwrap() - r.from.unwrap(), 29 * day);
        assert_eq!(date_range("..2026").unwrap().from, None);
        assert_eq!(date_range("2026-01-01..2026-01-31").unwrap().to, Some((days(2026, 2, 1).unwrap()) * day));
        assert_eq!(date_range("soon"), None);
        assert_eq!(date_range(".."), None);
        assert_eq!(instant("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(instant("1970-01-02T00:00:00.5Z"), Some(day));
        assert_eq!(instant("1970-01-02"), Some(day));
        assert_eq!(instant("yesterday"), None);
        assert_eq!(instant("1970-01-01T01:00:00+9999999999999999:00"), None);
    }
}
