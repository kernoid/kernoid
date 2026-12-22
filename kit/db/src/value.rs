// SPDX-License-Identifier: MIT
//! What a field holds: eight kinds of values that every database can keep, compare and give back unchanged.

use jiff::Timestamp;
use uuid::Uuid;

use crate::Error;

/// The kind of a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// UTF-8 without NUL, ordered by its bytes.
    Text,
    /// A signed integer of 64 bits.
    Int,
    Bool,
    /// An instant, to the microsecond.
    Time,
    /// A UUID, ordered by its bytes – UUIDv7 therefore by time.
    Id,
    /// Bytes, for what a part sealed or hashed.
    Bytes,
    /// JSON – kept, not searched. It comes back with the same meaning, not with the same text.
    Json,
    /// A list of texts.
    Texts,
}

impl Kind {
    /// Whether values of the kind can be compared, and so be in a key or an index.
    pub fn is_ordered(self) -> bool {
        !matches!(self, Kind::Json | Kind::Texts)
    }
}

/// A value of a field; `Empty` where a field that is optional holds none.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Empty,
    Text(String),
    Int(i64),
    Bool(bool),
    Time(Timestamp),
    Id(Uuid),
    Bytes(Vec<u8>),
    Json(serde_json::Value),
    Texts(Vec<String>),
}

/// An instant without what is smaller than a microsecond: PostgreSQL keeps no more, so no adapter does.
pub fn to_micros(at: Timestamp) -> Timestamp {
    from_micros(at.as_microsecond())
}

pub(crate) fn from_micros(micros: i64) -> Timestamp {
    Timestamp::from_microsecond(micros).unwrap_or(if micros < 0 { Timestamp::MIN } else { Timestamp::MAX })
}

impl Value {
    pub fn kind(&self) -> Option<Kind> {
        Some(match self {
            Value::Empty => return None,
            Value::Text(_) => Kind::Text,
            Value::Int(_) => Kind::Int,
            Value::Bool(_) => Kind::Bool,
            Value::Time(_) => Kind::Time,
            Value::Id(_) => Kind::Id,
            Value::Bytes(_) => Kind::Bytes,
            Value::Json(_) => Kind::Json,
            Value::Texts(_) => Kind::Texts,
        })
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, Value::Empty)
    }

    /// The bytes a text or a value of bytes has; 0 for others.
    pub fn size(&self) -> usize {
        match self {
            Value::Text(text) => text.len(),
            Value::Bytes(bytes) => bytes.len(),
            Value::Json(json) => json.to_string().len(),
            _ => 0,
        }
    }

    /// Refuses what not every database can keep: NUL in a text, wherever it stands.
    pub(crate) fn check(&self, field: &str) -> Result<(), Error> {
        fn clean(json: &serde_json::Value) -> bool {
            match json {
                serde_json::Value::String(text) => !text.contains('\0'),
                serde_json::Value::Array(items) => items.iter().all(clean),
                serde_json::Value::Object(members) => {
                    members.iter().all(|(name, value)| !name.contains('\0') && clean(value))
                }
                _ => true,
            }
        }
        let fine = match self {
            Value::Text(text) => !text.contains('\0'),
            Value::Texts(texts) => texts.iter().all(|text| !text.contains('\0')),
            Value::Json(json) => clean(json),
            _ => true,
        };
        if fine { Ok(()) } else { Err(Error::Invalid(format!("`{field}` holds a NUL character"))) }
    }

    /// Values of one ordered kind, compared as every adapter does; `None` for anything else and for `Empty`.
    pub fn compare(&self, other: &Value) -> Option<std::cmp::Ordering> {
        Some(match (self, other) {
            (Value::Text(a), Value::Text(b)) => a.as_bytes().cmp(b.as_bytes()),
            (Value::Int(a), Value::Int(b)) => a.cmp(b),
            (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
            (Value::Time(a), Value::Time(b)) => a.cmp(b),
            (Value::Id(a), Value::Id(b)) => a.as_bytes().cmp(b.as_bytes()),
            (Value::Bytes(a), Value::Bytes(b)) => a.cmp(b),
            _ => return None,
        })
    }
}

macro_rules! from {
    ($($from:ty => |$value:ident| $to:expr;)*) => {
        $(impl From<$from> for Value {
            fn from($value: $from) -> Value {
                $to
            }
        })*
    };
}

from! {
    &str => |value| Value::Text(value.to_owned());
    String => |value| Value::Text(value);
    &String => |value| Value::Text(value.clone());
    i64 => |value| Value::Int(value);
    i32 => |value| Value::Int(value.into());
    i16 => |value| Value::Int(value.into());
    u32 => |value| Value::Int(value.into());
    bool => |value| Value::Bool(value);
    Timestamp => |value| Value::Time(to_micros(value));
    Uuid => |value| Value::Id(value);
    Vec<u8> => |value| Value::Bytes(value);
    &[u8] => |value| Value::Bytes(value.to_vec());
    serde_json::Value => |value| Value::Json(value);
    Vec<String> => |value| Value::Texts(value);
    &[String] => |value| Value::Texts(value.to_vec());
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Value {
        value.map_or(Value::Empty, Into::into)
    }
}
