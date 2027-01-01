// SPDX-License-Identifier: MIT
//! What an administration allows, level by level (KPR 0027): a rule is declared once ([`Declaration`]), set at levels
//! ([`Level`]), each of which can only make it stricter, and [`Declaration::resolve`] says what holds and which level
//! made it so. Pure: the server, programs built on kernoid and apps compute the same from the same settings.
//!
//! [`kernoid`] are kernoid's own rules, [`links`] what a link to files may do by them.
//!
//! ```
//! use kernoid_core::policy::{Level, kernoid};
//! use serde_json::json;
//!
//! let rule = kernoid::declaration("links.max_days").unwrap();
//! let read = |value| rule.kind.read(&value).unwrap();
//! let effective = rule.resolve(&[(Level::Operator, read(json!(90))), (Level::Tenant, read(json!(30)))]);
//! assert_eq!((effective.value.to_json(), effective.origin), (json!(30), Some(Level::Tenant)));
//! // A tenant cannot allow more than the operator.
//! let effective = rule.resolve(&[(Level::Operator, read(json!(90))), (Level::Tenant, read(json!(365)))]);
//! assert_eq!((effective.value.to_json(), effective.origin), (json!(90), Some(Level::Operator)));
//! ```

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod kernoid;
pub mod links;

/// The most words in a set.
pub const MAX_WORDS: usize = 500;
/// The longest text of a declaration, in characters.
pub const MAX_TEXT: usize = 1000;
/// The most policies a program declares.
pub const MAX_DECLARATIONS: usize = 100;
/// The longest name.
const MAX_NAME: usize = 100;

/// Who sets a policy, from the top.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Whoever runs the installation.
    Operator,
    /// The organisation.
    Tenant,
    /// One file store or space.
    Place,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Operator, Level::Tenant, Level::Place];

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Operator => "operator",
            Level::Tenant => "tenant",
            Level::Place => "place",
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Level {
    type Err = PolicyError;

    fn from_str(text: &str) -> Result<Self, PolicyError> {
        Level::ALL
            .into_iter()
            .find(|level| level.as_str() == text)
            .ok_or_else(|| PolicyError::Value("operator, tenant or place".into()))
    }
}

/// What a number counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Days,
    Hours,
    Minutes,
    Bytes,
    Characters,
    Count,
}

/// What a policy's values are, and which of two is the stricter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Kind {
    /// Yes or no; no is stricter.
    Allowed,
    /// Yes or no; yes is stricter.
    Required,
    /// A bound from above, or none.
    AtMost { unit: Unit, least: u64, most: u64 },
    /// A bound from below.
    AtLeast { unit: Unit, least: u64, most: u64 },
    /// One of `words`, from the loosest to the strictest.
    OneOf { words: Vec<String> },
    /// What is not allowed; every level adds to it. `format` says what the words are.
    Blocked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<Format>,
    },
    /// What is allowed, of `words`; every level takes from it.
    Only { words: Vec<String> },
}

/// What the words of a set are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Endings and media types of files ([`crate::media::blocked_type`]).
    FileTypes,
}

/// A value of a policy, as its [`Kind`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    Flag(bool),
    /// A bound; `None` for no bound.
    Number(Option<u64>),
    Word(String),
    Words(BTreeSet<String>),
}

impl Setting {
    pub fn to_json(&self) -> Value {
        match self {
            Setting::Flag(flag) => (*flag).into(),
            Setting::Number(number) => (*number).into(),
            Setting::Word(word) => word.as_str().into(),
            Setting::Words(words) => words.iter().map(String::as_str).collect::<Vec<_>>().into(),
        }
    }

    /// The flag; `false` for other values.
    pub fn flag(&self) -> bool {
        matches!(self, Setting::Flag(true))
    }

    /// The bound, if there is one.
    pub fn number(&self) -> Option<u64> {
        match self {
            Setting::Number(number) => *number,
            _ => None,
        }
    }

    pub fn word(&self) -> &str {
        match self {
            Setting::Word(word) => word,
            _ => "",
        }
    }

    pub fn words(&self) -> BTreeSet<String> {
        match self {
            Setting::Words(words) => words.clone(),
            _ => BTreeSet::new(),
        }
    }
}

impl Serialize for Setting {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

/// What is wrong with a declaration or a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The value is none the policy takes; what it takes.
    #[error("the value is {0}")]
    Value(String),
    /// The value allows more than what holds above.
    #[error("{} allows no more than {value}", .level.map_or("the default".to_owned(), |level| format!("the {level}")))]
    Looser {
        /// Who bounds it; `None`: the default.
        level: Option<Level>,
        value: Value,
    },
    #[error("the policy cannot be set for the {0}")]
    Level(Level),
    #[error("the declaration: {0}")]
    Declaration(String),
}

impl Kind {
    /// Reads a value and brings it into its form.
    pub fn read(&self, value: &Value) -> Result<Setting, PolicyError> {
        let wrong = |what: String| PolicyError::Value(what);
        let within = |number: u64, least: u64, most: u64| {
            (least..=most)
                .contains(&number)
                .then_some(Setting::Number(Some(number)))
                .ok_or_else(|| wrong(format!("a number from {least} to {most}")))
        };
        let set = || -> Result<Vec<&str>, PolicyError> {
            let words = value.as_array().ok_or_else(|| wrong("a list of words".into()))?;
            if words.len() > MAX_WORDS {
                return Err(wrong(format!("a list of at most {MAX_WORDS} words")));
            }
            words.iter().map(|word| word.as_str().ok_or_else(|| wrong("a list of words".into()))).collect()
        };
        match self {
            Kind::Allowed | Kind::Required => {
                value.as_bool().map(Setting::Flag).ok_or_else(|| wrong("true or false".into()))
            }
            Kind::AtMost { least, most, .. } => match value {
                Value::Null => Ok(Setting::Number(None)),
                value => {
                    let number =
                        value.as_u64().ok_or_else(|| wrong(format!("a number from {least} to {most}, or null")))?;
                    within(number, *least, *most)
                }
            },
            Kind::AtLeast { least, most, .. } => {
                let number = value.as_u64().ok_or_else(|| wrong(format!("a number from {least} to {most}")))?;
                within(number, *least, *most)
            }
            Kind::OneOf { words } => value
                .as_str()
                .filter(|word| words.iter().any(|known| known == word))
                .map(|word| Setting::Word(word.to_owned()))
                .ok_or_else(|| wrong(format!("one of {}", words.join(", ")))),
            Kind::Blocked { format } => {
                let words = set()?.into_iter().map(|word| match format {
                    Some(Format::FileTypes) => crate::media::blocked_type(word).ok_or_else(|| {
                        wrong(format!(
                            "a list of endings like .exe and media types like video/*, which {word:?} is not"
                        ))
                    }),
                    None => {
                        let word = word.trim();
                        let fits = !word.is_empty() && word.len() <= 200 && !word.chars().any(char::is_control);
                        fits.then(|| word.to_owned()).ok_or_else(|| wrong("a list of words".into()))
                    }
                });
                Ok(Setting::Words(words.collect::<Result<_, _>>()?))
            }
            Kind::Only { words } => {
                let chosen: BTreeSet<String> = set()?.into_iter().map(str::to_owned).collect();
                if chosen.is_empty() || !chosen.iter().all(|word| words.contains(word)) {
                    return Err(wrong(format!("one or more of {}", words.join(", "))));
                }
                Ok(Setting::Words(chosen))
            }
        }
    }

    /// The stricter of `above` and `below` – neither, where sets are joined or cut. What a level below sets never gives
    /// more than `above`.
    pub fn stricter(&self, above: &Setting, below: &Setting) -> Setting {
        match (self, above, below) {
            (Kind::Allowed, Setting::Flag(a), Setting::Flag(b)) => Setting::Flag(*a && *b),
            (Kind::Required, Setting::Flag(a), Setting::Flag(b)) => Setting::Flag(*a || *b),
            (Kind::AtMost { .. }, Setting::Number(a), Setting::Number(b)) => Setting::Number(match (a, b) {
                (Some(a), Some(b)) => Some(*a.min(b)),
                (a, b) => a.or(*b),
            }),
            (Kind::AtLeast { .. }, Setting::Number(a), Setting::Number(b)) => Setting::Number(*a.max(b)),
            (Kind::OneOf { words }, Setting::Word(a), Setting::Word(b)) => {
                let place = |word: &String| words.iter().position(|known| known == word);
                if place(b) > place(a) { below.clone() } else { above.clone() }
            }
            (Kind::Blocked { .. }, Setting::Words(a), Setting::Words(b)) => {
                Setting::Words(a.union(b).cloned().collect())
            }
            (Kind::Only { .. }, Setting::Words(a), Setting::Words(b)) => {
                let both: BTreeSet<String> = a.intersection(b).cloned().collect();
                if both.is_empty() { above.clone() } else { Setting::Words(both) }
            }
            // Not a value of this kind: what is above holds.
            _ => above.clone(),
        }
    }
}

/// A policy: what it is, never what it is set to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    /// `<area>.<rule>`, or for a program's `<program>.<rule>` or `<program>.<area>.<rule>`.
    pub name: String,
    pub kind: Kind,
    /// What holds where nobody set it.
    pub default: Value,
    /// Where it can be set.
    pub levels: BTreeSet<Level>,
    /// What it is called, by language; `en` is always there.
    pub title: BTreeMap<String, String>,
    /// What it does and what it does not, in a sentence, by language.
    pub about: BTreeMap<String, String>,
}

/// What holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    pub value: Setting,
    /// The level that made it as strict as it is; `None`: the default.
    pub origin: Option<Level>,
}

impl Declaration {
    /// Checks a declaration that comes from outside; `program` is whose it must be.
    pub fn check(&self, program: &str) -> Result<(), PolicyError> {
        let wrong = |what: &str| Err(PolicyError::Declaration(format!("{}: {what}", self.name)));
        let part = |part: &str| {
            part.starts_with(|c: char| c.is_ascii_lowercase())
                && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        let parts: Vec<&str> = self.name.split('.').collect();
        if self.name.len() > MAX_NAME || !(2..=3).contains(&parts.len()) || !parts.iter().all(|p| part(p)) {
            return wrong("a name is <program>.<rule> or <program>.<area>.<rule>, in lower-case letters, digits and _");
        }
        if parts[0] != program || kernoid::AREAS.contains(&program) {
            return wrong("the first part of a name is the program's own");
        }
        if self.levels.is_empty() {
            return wrong("it can be set nowhere");
        }
        for texts in [&self.title, &self.about] {
            if !texts.contains_key("en") || texts.len() > 50 {
                return wrong("a title and a sentence about it in English are needed");
            }
            let language =
                |l: &str| (2..=35).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !texts.iter().all(|(l, text)| language(l) && !text.trim().is_empty() && text.chars().count() <= MAX_TEXT)
            {
                return wrong("a text is empty, too long, or its language none");
            }
        }
        match &self.kind {
            Kind::AtMost { least, most, .. } | Kind::AtLeast { least, most, .. } if least > most => {
                return wrong("the least is above the most");
            }
            Kind::OneOf { words } | Kind::Only { words } => {
                let distinct: BTreeSet<&String> = words.iter().collect();
                if words.len() < 2 || words.len() > MAX_WORDS || distinct.len() != words.len() {
                    return wrong("two words or more are needed, each once");
                }
                if words.iter().any(|word| word.trim().is_empty() || word.len() > 200) {
                    return wrong("a word is empty or too long");
                }
            }
            _ => {}
        }
        self.kind.read(&self.default).map(|_| ()).or_else(|error| wrong(&format!("the default: {error}")))
    }

    /// The default as a value.
    pub fn default_setting(&self) -> Setting {
        self.kind.read(&self.default).unwrap_or(match &self.kind {
            // A declaration is checked before it is used; were one not, it allows nothing.
            Kind::Allowed => Setting::Flag(false),
            Kind::Required => Setting::Flag(true),
            Kind::AtMost { least, .. } => Setting::Number(Some(*least)),
            Kind::AtLeast { most, .. } => Setting::Number(Some(*most)),
            Kind::OneOf { words } => Setting::Word(words.last().cloned().unwrap_or_default()),
            Kind::Blocked { .. } | Kind::Only { .. } => Setting::Words(BTreeSet::new()),
        })
    }

    /// What holds, from what each level set (KPR 0027, 2); the order of `settings` does not matter.
    pub fn resolve(&self, settings: &[(Level, Setting)]) -> Effective {
        let mut effective = Effective { value: self.default_setting(), origin: None };
        for level in Level::ALL {
            for (_, setting) in settings.iter().filter(|(of, _)| *of == level) {
                // The operator's takes the place of the default, which it alone may loosen.
                let value = if level == Level::Operator {
                    setting.clone()
                } else {
                    self.kind.stricter(&effective.value, setting)
                };
                if value != effective.value {
                    effective = Effective { value, origin: Some(level) };
                }
            }
        }
        effective
    }

    /// What holds above `level`: what a setting there is bounded by.
    pub fn above(&self, settings: &[(Level, Setting)], level: Level) -> Effective {
        let above: Vec<_> = settings.iter().filter(|(of, _)| *of < level).cloned().collect();
        self.resolve(&above)
    }

    /// Reads `value` to be set at `level`, below what `settings` say: refused if the policy is not set there, or if it
    /// is looser than what holds above.
    pub fn admit(&self, settings: &[(Level, Setting)], level: Level, value: &Value) -> Result<Setting, PolicyError> {
        if !self.levels.contains(&level) {
            return Err(PolicyError::Level(level));
        }
        let setting = self.kind.read(value)?;
        if level == Level::Operator {
            return Ok(setting);
        }
        let above = self.above(settings, level);
        // What a set blocks is added to what is blocked above; it need not name that again.
        let joined = matches!(self.kind, Kind::Blocked { .. });
        if !joined && self.kind.stricter(&above.value, &setting) != setting {
            return Err(PolicyError::Looser { level: above.origin, value: above.value.to_json() });
        }
        Ok(setting)
    }
}

#[cfg(test)]
mod tests;
