// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which attributes an answer shows (RFC 7644, 3.9): `attributes`, `excludedAttributes`.

use axum::{
    extract::{FromRequestParts, Query},
    http::request::Parts,
    response::Response,
};
use serde::Deserialize;
use serde_json::Value;

use super::{
    bad,
    schema::{Kind, Name, Returned, Target, schema},
};

#[derive(Debug, Clone, Default)]
pub(crate) struct Selection {
    /// Only these (and what is always there).
    only: Option<Vec<Target>>,
    without: Vec<Target>,
}

#[derive(Debug, Deserialize)]
struct Parameters {
    attributes: Option<String>,
    #[serde(rename = "excludedAttributes")]
    excluded: Option<String>,
}

/// The parameters of a request that is answered with a resource.
impl<S: Send + Sync> FromRequestParts<S> for Selection {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Response> {
        let Query(given) = Query::<Parameters>::try_from_uri(&parts.uri).map_err(|error| bad(&error.body_text()))?;
        let names = |list: Option<String>| list.map(|list| list.split(',').map(str::to_owned).collect::<Vec<_>>());
        Self::new(names(given.attributes), names(given.excluded))
    }
}

impl Selection {
    pub fn new(only: Option<Vec<String>>, without: Option<Vec<String>>) -> Result<Self, Response> {
        let named = |names: Option<Vec<String>>| {
            names
                .unwrap_or_default()
                .into_iter()
                .map(|name| name.trim().to_owned())
                .filter(|name| !name.is_empty())
                .collect()
        };
        let (only, without): (Vec<String>, Vec<String>) = (named(only), named(without));
        if !only.is_empty() && !without.is_empty() {
            return Err(bad("either attributes or excludedAttributes, not both"));
        }
        // A name that is no attribute shows nothing, and hides nothing. A schema's own name is that of all it has: of
        // the base schemas everything, of extensions nothing kernoid keeps.
        let whole = |name: &String| {
            schema(name)
                .is_some_and(|schema| [Kind::User, Kind::Group].iter().any(|kind| kind.schemas()[0].id == schema.id))
        };
        let targets = |names: &[String]| -> Vec<Target> {
            names.iter().filter_map(|name| Target::find(Name::parse(name)?, &[Kind::User, Kind::Group])).collect()
        };
        Ok(Self {
            only: (!only.is_empty() && !only.iter().any(whole)).then(|| targets(&only)),
            without: targets(&without),
        })
    }

    /// Whether the answer shows the attribute, or parts of it.
    pub fn shows(&self, attribute: &str) -> bool {
        let named = |target: &Target| target.attribute.name == attribute;
        self.only.as_ref().is_none_or(|only| only.iter().any(named))
            && !self.without.iter().any(|target| named(target) && target.sub.is_none())
    }

    /// The resource with what was asked for.
    pub fn of(&self, mut resource: Value) -> Value {
        if self.only.is_none() && self.without.is_empty() {
            return resource;
        }
        let base = resource["schemas"][0].clone();
        let theirs = |target: &&Target| target.only.is_none_or(|schema| base == schema);
        let Some(fields) = resource.as_object_mut() else { return resource };
        fields.retain(|name, value| {
            let always = Target::find(Name { urn: None, attribute: name, sub: None }, &[Kind::User, Kind::Group])
                .is_some_and(|target| target.attribute.returned == Returned::Always);
            if always {
                return true;
            }
            if let Some(only) = &self.only {
                let named: Vec<&Target> =
                    only.iter().filter(theirs).filter(|target| target.attribute.name == name).collect();
                if named.is_empty() {
                    return false;
                }
                if named.iter().all(|target| target.sub.is_some()) {
                    parts(value, &|part| named.iter().any(|target| target.leaf().name == part));
                }
            }
            let mut stays = true;
            for target in self.without.iter().filter(theirs).filter(|target| target.attribute.name == name) {
                match target.sub {
                    None => stays = false,
                    Some(sub) => parts(value, &|part| part != sub.name),
                }
            }
            stays
        });
        resource
    }
}

/// Leaves the parts `keep` names, in every value of a list.
fn parts(value: &mut Value, keep: &dyn Fn(&str) -> bool) {
    match value {
        Value::Object(fields) => fields.retain(|name, _| keep(name)),
        Value::Array(list) => list.iter_mut().for_each(|value| parts(value, keep)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn what_is_shown() {
        let user = json!({
            "schemas": [super::super::schema::USER], "id": "1", "userName": "a", "displayName": "A",
            "emails": [{ "value": "a", "type": "work" }, { "value": "b", "type": "work" }], "meta": { "version": "1", "created": "x" },
        });
        let of = |only: &[&str], without: &[&str]| {
            let names = |list: &[&str]| Some(list.iter().map(|name| (*name).to_owned()).collect());
            let mut shown = Selection::new(names(only), names(without)).unwrap().of(user.clone());
            assert_eq!((shown["id"].take(), shown["schemas"].is_array()), (json!("1"), true));
            shown.as_object_mut().unwrap().retain(|name, _| name != "id" && name != "schemas");
            shown
        };
        assert_eq!(of(&["USERNAME"], &[]), json!({ "userName": "a" }));
        assert_eq!(
            of(&["urn:ietf:params:scim:schemas:core:2.0:User:userName", " emails.value"], &[]),
            json!({ "userName": "a", "emails": [{ "value": "a" }, { "value": "b" }] })
        );
        assert_eq!(of(&["emails", "emails.value"], &[]), json!({ "emails": user["emails"] }));
        assert_eq!(
            of(&["password", "nothing", "urn:ietf:params:scim:schemas:core:2.0:Group:displayName"], &[]),
            json!({})
        );
        assert_eq!(
            of(&[], &["id", "schemas", "emails.type", "meta", "displayName"]),
            json!({ "userName": "a", "emails": [{ "value": "a" }, { "value": "b" }] })
        );
        assert_eq!(of(&["urn:ietf:params:scim:schemas:core:2.0:User"], &[])["displayName"], "A");
        assert!(Selection::new(Some(vec!["id".into()]), Some(vec!["id".into()])).is_err());
    }
}
