// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a filter means: its attributes looked up in the schemas, its values read as their types – and then decided over
//! resources as SCIM shows them. A filter sees nothing else, so it tells nothing the answers do not.

use jiff::Timestamp;
use kernoid_accounts::provisioning::ScimLookup;
use serde_json::Value;
use uuid::Uuid;

use super::{
    Fault, boolean,
    filter::{Filter, Literal, Operator},
    schema::{Attribute, Kind, Name, Target, Type},
};

/// A filter that makes sense.
#[derive(Debug, Clone)]
pub(super) enum Condition {
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
    Present(Target),
    Compare(Target, Operator, Operand),
    /// One value of the attribute all of the condition holds for.
    Within(Target, Box<Condition>),
}

#[derive(Debug, Clone)]
pub(super) enum Operand {
    Nothing,
    Boolean(bool),
    Time(Timestamp),
    /// In lower case, unless case matters.
    Text(String, bool),
}

fn invalid(detail: String) -> Fault {
    Fault { kind: "invalidFilter", detail }
}

/// Text as it is compared where case does not matter.
pub(super) fn fold(text: &str) -> String {
    text.to_lowercase()
}

/// A time, in UTC where it does not say.
fn time(text: &str) -> Option<Timestamp> {
    text.parse().or_else(|_| format!("{text}Z").parse()).ok()
}

impl Condition {
    /// The filter for resources of `kinds`. An attribute only the other type has is one without a value there
    /// (RFC 7644, 3.4.2.1); one that no type has is an error.
    pub fn of(filter: &Filter<'_>, kinds: &[Kind]) -> Result<Self, Fault> {
        let mut known = kinds.to_vec();
        known.extend([Kind::User, Kind::Group]);
        Self::bind(filter, &|name| Target::find(name, &known))
    }

    /// The filter for the values of `attribute`: its names are sub-attributes.
    pub fn within(filter: &Filter<'_>, attribute: &'static Attribute) -> Result<Self, Fault> {
        Self::bind(filter, &|name| {
            let sub = attribute.find_sub(name.attribute)?;
            (name.urn.is_none() && name.sub.is_none()).then_some(Target { only: None, attribute: sub, sub: None })
        })
    }

    fn bind(filter: &Filter<'_>, find: &dyn Fn(Name<'_>) -> Option<Target>) -> Result<Self, Fault> {
        let target = |name: &Name<'_>| {
            let target = find(*name).ok_or_else(|| invalid(format!("{:?} is no attribute here", name.attribute)))?;
            if target.leaf().secret() {
                return Err(invalid(format!("nothing is found by {}", target.leaf().name)));
            }
            Ok(target)
        };
        let each = |parts: &[Filter<'_>]| parts.iter().map(|part| Self::bind(part, find)).collect::<Result<_, _>>();
        Ok(match filter {
            Filter::All(parts) => Self::All(each(parts)?),
            Filter::Any(parts) => Self::Any(each(parts)?),
            Filter::Not(part) => Self::Not(Box::new(Self::bind(part, find)?)),
            Filter::Present(name) => Self::Present(target(name)?),
            Filter::Within(name, part) => {
                let target = target(name)?;
                if target.attribute.kind != Type::Complex {
                    return Err(invalid(format!("{} has no parts to filter by", target.attribute.name)));
                }
                Self::Within(target, Box::new(Self::within(part, target.attribute)?))
            }
            Filter::Compare(name, operator, literal) => {
                let mut target = target(name)?;
                if target.leaf().kind == Type::Complex {
                    // `emails co "x"` is about their values.
                    target.sub = target.attribute.find_sub("value").filter(|_| target.attribute.multi);
                    if target.sub.is_none() {
                        return Err(invalid(format!("{} is compared by its parts", target.attribute.name)));
                    }
                }
                let operand = operand(target.leaf(), *operator, literal)?;
                Self::Compare(target, *operator, operand)
            }
        })
    }

    pub fn holds(&self, resource: &Value) -> bool {
        match self {
            Self::All(parts) => parts.iter().all(|part| part.holds(resource)),
            Self::Any(parts) => parts.iter().any(|part| part.holds(resource)),
            Self::Not(part) => !part.holds(resource),
            Self::Present(target) => values(target, resource).any(present),
            Self::Compare(target, operator, operand) => {
                let mut found = values(target, resource).filter(|value| present(value)).peekable();
                match (operator, operand) {
                    (Operator::NotEqual, Operand::Nothing) => found.peek().is_some(),
                    (_, Operand::Nothing) => found.peek().is_none(),
                    // Nothing is not equal to something.
                    (Operator::NotEqual, _) if found.peek().is_none() => true,
                    _ => found.any(|value| compare(value, *operator, operand)),
                }
            }
            Self::Within(target, part) => values(target, resource).any(|value| part.holds(value)),
        }
    }

    /// What finds every resource the condition can hold for without looking at all of them.
    pub fn lookup(&self) -> Option<ScimLookup> {
        match self {
            Self::All(parts) => parts.iter().find_map(Self::lookup),
            Self::Compare(target, Operator::Equal, Operand::Text(value, _)) => {
                // What is no id is nobody's.
                let id = || Uuid::parse_str(value).unwrap_or_default();
                match (target.attribute.name, target.sub.map(|sub| sub.name)) {
                    ("id", _) => Some(ScimLookup::Id(id())),
                    ("userName", _) => Some(ScimLookup::UserName(value.clone())),
                    ("externalId", _) => Some(ScimLookup::ExternalId(value.clone())),
                    ("displayName", _) => Some(ScimLookup::DisplayName(value.clone())),
                    ("members", Some("value")) => Some(ScimLookup::Member(id())),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Whether the condition is about `attribute`.
    pub fn mentions(&self, attribute: &str) -> bool {
        match self {
            Self::All(parts) | Self::Any(parts) => parts.iter().any(|part| part.mentions(attribute)),
            Self::Not(part) => part.mentions(attribute),
            Self::Present(target) | Self::Compare(target, ..) | Self::Within(target, _) => {
                target.attribute.name == attribute
            }
        }
    }
}

fn operand(attribute: &Attribute, operator: Operator, literal: &Literal) -> Result<Operand, Fault> {
    let name = attribute.name;
    let equality = matches!(operator, Operator::Equal | Operator::NotEqual);
    let ordering =
        matches!(operator, Operator::Greater | Operator::GreaterOrEqual | Operator::Less | Operator::LessOrEqual);
    match (attribute.kind, literal) {
        (_, Literal::Null) if equality => Ok(Operand::Nothing),
        (Type::Boolean, _) if !equality => {
            Err(invalid(format!("{name} is true or false: only eq, ne and pr compare it")))
        }
        (Type::Binary, _) if ordering => Err(invalid(format!("{name} has no order"))),
        (Type::Boolean, Literal::Boolean(flag)) => Ok(Operand::Boolean(*flag)),
        // Entra ID writes `primary eq "True"`.
        (Type::Boolean, Literal::Text(text)) => boolean(&Value::from(text.as_str()))
            .map(Operand::Boolean)
            .ok_or_else(|| invalid(format!("{name} is compared with true or false"))),
        (Type::Time, Literal::Text(text)) if equality || ordering => {
            time(text).map(Operand::Time).ok_or_else(|| invalid(format!("{name} is compared with a time (RFC 3339)")))
        }
        (Type::Text | Type::Reference | Type::Binary | Type::Time, Literal::Text(text)) => {
            Ok(Operand::Text(if attribute.exact { text.clone() } else { fold(text) }, attribute.exact))
        }
        _ => Err(invalid(format!("{name} cannot be compared with such a value"))),
    }
}

/// The values `target` names: those of a list one by one.
fn values<'v>(target: &Target, resource: &'v Value) -> impl Iterator<Item = &'v Value> {
    // A resource names its base schema first.
    let theirs = target.only.is_none_or(|schema| resource["schemas"][0] == schema);
    let value = theirs.then_some(&resource[target.attribute.name]);
    let sub = target.sub.map(|sub| sub.name);
    let list = value.map_or(&[][..], |value| value.as_array().map_or(std::slice::from_ref(value), Vec::as_slice));
    list.iter().map(move |value| sub.map_or(value, |sub| &value[sub]))
}

fn present(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(list) => list.iter().any(present),
        Value::Object(fields) => fields.values().any(present),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

fn compare(value: &Value, operator: Operator, operand: &Operand) -> bool {
    let ordered = |order: std::cmp::Ordering| match operator {
        Operator::Equal => order.is_eq(),
        Operator::NotEqual => order.is_ne(),
        Operator::Greater => order.is_gt(),
        Operator::GreaterOrEqual => order.is_ge(),
        Operator::Less => order.is_lt(),
        Operator::LessOrEqual => order.is_le(),
        Operator::Contains | Operator::StartsWith | Operator::EndsWith => false,
    };
    match (operand, value) {
        (Operand::Boolean(wanted), Value::Bool(flag)) => ordered(flag.cmp(wanted)),
        (Operand::Time(wanted), Value::String(text)) => time(text).is_some_and(|time| ordered(time.cmp(wanted))),
        (Operand::Text(wanted, exact), Value::String(text)) => {
            let folded;
            let text = if *exact {
                text
            } else {
                folded = fold(text);
                &folded
            };
            match operator {
                Operator::Contains => text.contains(wanted.as_str()),
                Operator::StartsWith => text.starts_with(wanted.as_str()),
                Operator::EndsWith => text.ends_with(wanted.as_str()),
                _ => ordered(text.as_str().cmp(wanted)),
            }
        }
        _ => false,
    }
}

/// What a resource is sorted by; in the order of a list that is ascending.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Key {
    Boolean(bool),
    Time(Timestamp),
    Text(String),
}

/// The value of `target` a resource is sorted by: of several the primary one, else the first (RFC 7644, 3.4.2.3).
pub(super) fn key(target: &Target, resource: &Value) -> Option<Key> {
    let of_list = resource[target.attribute.name].as_array().and_then(|list| {
        let value = list.iter().find(|value| value["primary"] == true).or(list.first())?;
        Some(target.sub.map_or(value, |sub| &value[sub.name]))
    });
    let leaf = target.leaf();
    match of_list.or_else(|| values(target, resource).next())? {
        Value::Bool(flag) => Some(Key::Boolean(*flag)),
        Value::String(text) if leaf.kind == Type::Time => time(text).map(Key::Time),
        Value::String(text) if !text.is_empty() => Some(Key::Text(if leaf.exact { text.clone() } else { fold(text) })),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{super::filter::parse_filter, *};

    fn condition(text: &str) -> Result<Condition, Fault> {
        Condition::of(&parse_filter(text)?, &[Kind::User])
    }

    fn bjensen() -> Value {
        json!({
            "schemas": [super::super::schema::USER],
            "id": "2819c223-7f76-453a-919d-413861904646",
            "externalId": "Ext-1",
            "userName": "bjensen@example.com",
            "displayName": "Bärbel O'Malley",
            "active": true,
            "emails": [
                { "value": "bjensen@example.com", "type": "work", "primary": true },
                { "value": "babs@jensen.org", "type": "work", "primary": false },
            ],
            "meta": { "resourceType": "User", "lastModified": "2011-05-13T04:42:34Z", "version": "W/\"3\"" },
        })
    }

    #[test]
    fn comparisons() {
        for (filter, holds) in [
            (r#"userName Eq "BJensen@example.com""#, true),
            (r#"Username ne "bjensen@example.com""#, false),
            (r#"displayName co "O'Malley""#, true),
            (r#"displayName sw "BÄR""#, true),
            (r#"displayName ew "malley""#, true),
            (r#"urn:ietf:params:scim:schemas:core:2.0:User:userName sw "B""#, true),
            (r#"urn:ietf:params:scim:schemas:core:2.0:Group:displayName pr"#, false),
            // Case matters for these two.
            (r#"externalId eq "Ext-1""#, true),
            (r#"externalId eq "ext-1""#, false),
            (r#"meta.resourceType eq "user""#, false),
            // The order of texts, of times and of nothing.
            (r#"userName gt "a""#, true),
            (r#"userName ge "bjensen@example.com""#, true),
            (r#"userName lt "bjensen""#, false),
            (r#"userName le "c""#, true),
            (r#"meta.lastModified gt "2011-05-13T04:42:34Z""#, false),
            (r#"meta.lastModified ge "2011-05-13T06:42:34+02:00""#, true),
            (r#"meta.lastModified lt "2011-05-13T04:42:34.001Z""#, true),
            (r#"meta.lastModified eq "2011-05-13T04:42:34""#, true),
            (r#"active eq true"#, true),
            (r#"active ne "True""#, false),
            // Several values: one is enough. One value for all: only in brackets.
            (r#"emails co "jensen.org""#, true),
            (r#"emails.value eq "babs@jensen.org" and emails.primary eq true"#, true),
            (r#"emails[value eq "babs@jensen.org" and primary eq true]"#, false),
            (
                r#"emails[type eq "work" and value co "@example.com"] or ims[type eq "xmpp" and value co "@foo.com"]"#,
                true,
            ),
            (r#"emails[not (type eq "work")]"#, false),
            // What nobody has.
            ("title pr", false),
            (r#"title eq "x""#, false),
            (r#"title ne "x""#, true),
            ("title eq null", true),
            ("userName ne null", true),
            (r#"not (title pr) and members ne "x""#, true),
            (r#"schemas eq "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User""#, false),
            (r#"schemas eq "urn:ietf:params:scim:schemas:core:2.0:User""#, true),
            ("meta pr", true),
            ("emails pr", true),
        ] {
            assert_eq!(condition(filter).unwrap().holds(&bjensen()), holds, "{filter}");
        }
    }

    #[test]
    fn what_makes_no_sense_is_refused() {
        for filter in [
            "rooms pr",
            r#"name eq "x""#,
            r#"meta co "x""#,
            "active gt true",
            r#"active co "t""#,
            r#"active eq "yes""#,
            "userName eq 5",
            "userName gt null",
            r#"meta.created gt "yesterday""#,
            r#"userName[value eq "x"]"#,
            r#"emails[emails.value eq "x"]"#,
            r#"emails[nothing pr]"#,
            r#"emails[value[value pr]]"#,
            r#"x509Certificates.value gt "x""#,
            r#"urn:x:userName eq "x""#,
            // Nobody asks for passwords, in no way.
            "password pr",
            r#"password sw "a""#,
            "not (PASSWORD eq null)",
            r#"urn:ietf:params:scim:schemas:core:2.0:User:password ne "x""#,
        ] {
            assert_eq!(condition(filter).map(|_| ()).unwrap_err().kind, "invalidFilter", "{filter}");
        }
    }

    #[test]
    fn lookups_find_no_less_than_the_filter() {
        let lookup = |filter: &str| condition(filter).unwrap().lookup();
        assert_eq!(lookup(r#"active eq true and userName eq "A@b.de""#), Some(ScimLookup::UserName("a@b.de".into())));
        assert_eq!(lookup(r#"externalId eq "A""#), Some(ScimLookup::ExternalId("A".into())));
        assert_eq!(lookup(r#"id eq "x""#), Some(ScimLookup::Id(Uuid::nil())));
        for all in [
            r#"userName eq "a" or active eq true"#,
            r#"not (userName eq "a")"#,
            r#"userName ne "a""#,
            "externalId eq null",
        ] {
            assert_eq!(lookup(all), None, "{all}");
        }
    }

    #[test]
    fn keys() {
        let key = |name: &str| {
            let name = Name::parse(name).unwrap();
            super::key(&Target::find(name, &[Kind::User]).unwrap(), &bjensen())
        };
        assert_eq!(key("emails.value"), Some(Key::Text("bjensen@example.com".into())));
        assert_eq!(key("externalId"), Some(Key::Text("Ext-1".into())));
        assert_eq!(key("title"), None);
        assert!(matches!(key("meta.lastModified"), Some(Key::Time(_))));
    }
}
