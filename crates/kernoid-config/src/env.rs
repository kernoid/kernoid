// SPDX-License-Identifier: AGPL-3.0-or-later
//! Settings from environment variables. A variable has no type: `123456` may be a number or a password. It is read as
//! TOML where it parses, and its text is kept beside, for the settings that are text: only they know.

use std::collections::BTreeMap;

use serde::de::{DeserializeSeed, Deserializer, IntoDeserializer, MapAccess, Visitor, value::StringDeserializer};
use toml::{Value, de::Error};

/// The name of the newtype whose tables have no types of their own ([`crate::Modules`]).
pub(crate) const UNTYPED: &str = "Modules";

/// The texts of the variables that parse as something else than a string, by the path of their setting.
pub(crate) type Texts = BTreeMap<Vec<String>, String>;

/// A value of the configuration, with the texts of what variables set in it.
pub(crate) struct Setting<'t> {
    value: Value,
    path: Vec<String>,
    texts: &'t Texts,
    untyped: bool,
}

impl<'t> Setting<'t> {
    pub(crate) fn root(table: toml::Table, texts: &'t Texts) -> Self {
        Self { value: Value::Table(table), path: Vec::new(), texts, untyped: false }
    }

    fn text(&self) -> Option<&'t String> {
        self.texts.get(&self.path)
    }
}

/// For a setting that says which type it has, other than text.
macro_rules! as_parsed {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            self.value.$method(visitor)
        }
    )*};
}

impl<'de> Deserializer<'de> for Setting<'_> {
    type Error = Error;

    /// Where the setting does not say what it is: in the tables of modules, which look at the type themselves, and in
    /// `[blob]`, whose settings are text or yes and no.
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match (&self.value, self.text()) {
            (Value::Integer(_) | Value::Float(_) | Value::Datetime(_), Some(text)) if !self.untyped => {
                visitor.visit_string(text.clone())
            }
            (Value::Table(_), _) => self.deserialize_map(visitor),
            _ => self.value.deserialize_any(visitor),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.text() {
            Some(text) => visitor.visit_string(text.clone()),
            None => self.value.deserialize_string(visitor),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_string(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        mut self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.untyped |= name == UNTYPED;
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let Value::Table(table) = self.value else { return self.value.deserialize_map(visitor) };
        let rest = table.into_iter();
        visitor.visit_map(Table { rest, next: None, path: self.path, texts: self.texts, untyped: self.untyped })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.value.deserialize_enum(name, variants, visitor)
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value, Error> {
        self.value.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Error> {
        self.value.deserialize_tuple(len, visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.value.deserialize_tuple_struct(name, len, visitor)
    }

    as_parsed! {
        deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64 deserialize_i128 deserialize_u8
        deserialize_u16 deserialize_u32 deserialize_u64 deserialize_u128 deserialize_f32 deserialize_f64 deserialize_char
        deserialize_bytes deserialize_byte_buf deserialize_unit deserialize_seq deserialize_identifier
        deserialize_ignored_any
    }
}

/// The settings of a table.
struct Table<'t> {
    rest: toml::map::IntoIter<String, Value>,
    next: Option<Value>,
    path: Vec<String>,
    texts: &'t Texts,
    untyped: bool,
}

impl<'de> MapAccess<'de> for Table<'_> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Error> {
        let Some((key, value)) = self.rest.next() else { return Ok(None) };
        self.next = Some(value);
        self.path.push(key.clone());
        let key: StringDeserializer<Error> = key.into_deserializer();
        seed.deserialize(key).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let value = self.next.take().expect("a key was read before its value");
        let path = self.path.clone();
        self.path.pop();
        seed.deserialize(Setting { value, path, texts: self.texts, untyped: self.untyped })
    }
}
