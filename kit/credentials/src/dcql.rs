// SPDX-License-Identifier: MIT
//! DCQL, the Digital Credentials Query Language of OpenID4VP (KPR 0022, 6.1): reading and checking a query, selecting
//! claims by path, choosing a claim set, matching a credential (the holder's side), checking a response and keeping
//! only what was asked for (the verifier's side).
//!
//! Claims are given as JSON: an SD-JWT VC's disclosed claims as they are, an mdoc's as
//! `{namespace: {element: value}}`, so that the same paths work for both.

use std::collections::{BTreeMap, HashSet};

use serde_json::{Map, Value};

use crate::sdjwt::{Path, Step};

/// Why a query or a response is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DcqlError {
    #[error("malformed query: {0}")]
    Query(String),
    /// A response that does not satisfy the query.
    #[error("response does not satisfy the query: {0}")]
    Unsatisfied(String),
}

type Result<T> = std::result::Result<T, DcqlError>;

fn bad(what: impl Into<String>) -> DcqlError {
    DcqlError::Query(what.into())
}

/// One element of a claims path pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Element {
    Name(String),
    Index(usize),
    /// `null`: every element of an array.
    All,
}

/// A claim asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimQuery {
    pub id: Option<String>,
    pub path: Vec<Element>,
    /// When not empty, the claim must have one of these values.
    pub values: Vec<Value>,
    /// mdoc only: whether the verifier means to keep it.
    pub intent_to_retain: Option<bool>,
}

/// A credential asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct CredentialQuery {
    pub id: String,
    pub format: String,
    pub multiple: bool,
    pub vct_values: Vec<String>,
    pub doctype_value: Option<String>,
    /// `(type, values)`: `aki`, `etsi_tl`, `openid_federation`.
    pub trusted_authorities: Vec<(String, Vec<String>)>,
    pub require_cryptographic_holder_binding: bool,
    /// Empty: no particular claims.
    pub claims: Vec<ClaimQuery>,
    /// Ids of claims, the most preferred set first; empty: all claims.
    pub claim_sets: Vec<Vec<String>>,
}

/// A set of alternatives of credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSet {
    pub options: Vec<Vec<String>>,
    pub required: bool,
}

/// A DCQL query.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub credentials: Vec<CredentialQuery>,
    pub credential_sets: Vec<CredentialSet>,
}

fn check_id(value: &Value, what: &str) -> Result<String> {
    let id = value.as_str().ok_or_else(|| bad(format!("{what} is not a string")))?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err(bad(format!("{what} {id:?}")));
    }
    Ok(id.into())
}

fn strings(value: Option<&Value>, what: &str) -> Result<Vec<String>> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::Array(list)) if !list.is_empty() => list
            .iter()
            .map(|v| v.as_str().map(String::from).ok_or_else(|| bad(format!("{what} holds a non-string"))))
            .collect(),
        Some(_) => Err(bad(format!("{what} is not a non-empty array"))),
    }
}

fn path_of(value: &Value) -> Result<Vec<Element>> {
    let list = value.as_array().filter(|l| !l.is_empty()).ok_or_else(|| bad("path is not a non-empty array"))?;
    list.iter()
        .map(|e| match e {
            Value::String(s) => Ok(Element::Name(s.clone())),
            Value::Null => Ok(Element::All),
            Value::Number(n) => n.as_u64().map(|i| Element::Index(i as usize)).ok_or_else(|| bad("path index")),
            _ => Err(bad("path element")),
        })
        .collect()
}

impl Query {
    /// Reads and checks a query: ids unique and well-formed, a known `meta` for SD-JWT VC and mdoc, mdoc paths of two
    /// names, claim sets naming claims that exist, credential sets naming credentials that exist.
    pub fn parse(value: &Value) -> Result<Self> {
        let object = value.as_object().ok_or_else(|| bad("not an object"))?;
        let list = object
            .get("credentials")
            .and_then(Value::as_array)
            .filter(|l| !l.is_empty())
            .ok_or_else(|| bad("credentials"))?;
        let mut ids = HashSet::new();
        let mut credentials = Vec::new();
        for c in list {
            let c = c.as_object().ok_or_else(|| bad("credential query is not an object"))?;
            let id = check_id(c.get("id").ok_or_else(|| bad("credential id"))?, "credential id")?;
            if !ids.insert(id.clone()) {
                return Err(bad(format!("credential id {id} twice")));
            }
            let format = c.get("format").and_then(Value::as_str).ok_or_else(|| bad("format"))?.to_string();
            let meta = c.get("meta").and_then(Value::as_object).ok_or_else(|| bad("meta"))?;
            let vct_values = strings(meta.get("vct_values"), "vct_values")?;
            let doctype_value = meta
                .get("doctype_value")
                .map(|v| v.as_str().map(String::from).ok_or_else(|| bad("doctype_value")))
                .transpose()?;
            let mdoc = format == "mso_mdoc";
            match format.as_str() {
                "dc+sd-jwt" if vct_values.is_empty() => return Err(bad("dc+sd-jwt needs vct_values")),
                "mso_mdoc" if doctype_value.is_none() => return Err(bad("mso_mdoc needs doctype_value")),
                _ => {}
            }
            let mut trusted_authorities = Vec::new();
            if let Some(list) = c.get("trusted_authorities") {
                for t in list.as_array().filter(|l| !l.is_empty()).ok_or_else(|| bad("trusted_authorities"))? {
                    let kind = t.get("type").and_then(Value::as_str).ok_or_else(|| bad("trusted authority type"))?;
                    trusted_authorities.push((kind.to_string(), strings(t.get("values"), "trusted authority values")?));
                }
            }
            let mut claims = Vec::new();
            let mut claim_ids = HashSet::new();
            if let Some(list) = c.get("claims") {
                for q in list.as_array().filter(|l| !l.is_empty()).ok_or_else(|| bad("claims"))? {
                    let q = q.as_object().ok_or_else(|| bad("claim query"))?;
                    let claim_id = q.get("id").map(|v| check_id(v, "claim id")).transpose()?;
                    if let Some(i) = &claim_id
                        && !claim_ids.insert(i.clone())
                    {
                        return Err(bad(format!("claim id {i} twice")));
                    }
                    let path = path_of(q.get("path").ok_or_else(|| bad("claim path"))?)?;
                    if mdoc && !matches!(path.as_slice(), [Element::Name(_), Element::Name(_)]) {
                        return Err(bad("an mdoc path is [namespace, element]"));
                    }
                    let values = match q.get("values") {
                        None => Vec::new(),
                        Some(Value::Array(v))
                            if !v.is_empty() && v.iter().all(|x| x.is_string() || x.is_number() || x.is_boolean()) =>
                        {
                            v.clone()
                        }
                        Some(_) => return Err(bad("values")),
                    };
                    let intent_to_retain = q
                        .get("intent_to_retain")
                        .map(|v| v.as_bool().ok_or_else(|| bad("intent_to_retain")))
                        .transpose()?;
                    claims.push(ClaimQuery { id: claim_id, path, values, intent_to_retain });
                }
            }
            let mut claim_sets = Vec::new();
            if let Some(sets) = c.get("claim_sets") {
                if claims.is_empty() || claims.iter().any(|q| q.id.is_none()) {
                    return Err(bad("claim_sets need claims with ids"));
                }
                for set in sets.as_array().filter(|l| !l.is_empty()).ok_or_else(|| bad("claim_sets"))? {
                    let set = strings(Some(set), "claim set")?;
                    if set.iter().any(|i| !claim_ids.contains(i)) {
                        return Err(bad("claim set names an unknown claim"));
                    }
                    claim_sets.push(set);
                }
            }
            let flag = |name: &str, default: bool| -> Result<bool> {
                c.get(name)
                    .map(|v| v.as_bool().ok_or_else(|| bad(name.to_string())))
                    .transpose()
                    .map(|v| v.unwrap_or(default))
            };
            credentials.push(CredentialQuery {
                id,
                format,
                multiple: flag("multiple", false)?,
                vct_values,
                doctype_value,
                trusted_authorities,
                require_cryptographic_holder_binding: flag("require_cryptographic_holder_binding", true)?,
                claims,
                claim_sets,
            });
        }
        let mut credential_sets = Vec::new();
        if let Some(sets) = object.get("credential_sets") {
            for set in sets.as_array().filter(|l| !l.is_empty()).ok_or_else(|| bad("credential_sets"))? {
                let options = set
                    .get("options")
                    .and_then(Value::as_array)
                    .filter(|l| !l.is_empty())
                    .ok_or_else(|| bad("options"))?;
                let options = options.iter().map(|o| strings(Some(o), "option")).collect::<Result<Vec<_>>>()?;
                if options.iter().flatten().any(|i| !ids.contains(i)) {
                    return Err(bad("an option names an unknown credential"));
                }
                let required = set
                    .get("required")
                    .map(|v| v.as_bool().ok_or_else(|| bad("required")))
                    .transpose()?
                    .unwrap_or(true);
                credential_sets.push(CredentialSet { options, required });
            }
        }
        Ok(Self { credentials, credential_sets })
    }

    /// The credential query with `id`.
    pub fn credential(&self, id: &str) -> Option<&CredentialQuery> {
        self.credentials.iter().find(|c| c.id == id)
    }
}

/// The claims at `path`, each with its concrete path; `None` when the path does not lead anywhere – a member missing
/// everywhere, a name on something that is not an object, an index or `null` on something that is not an array.
pub fn select(claims: &Value, path: &[Element]) -> Option<Vec<(Path, Value)>> {
    let mut selected = vec![(Path::new(), claims)];
    for element in path {
        let mut next = Vec::new();
        for (at, value) in selected {
            match (element, value) {
                (Element::Name(name), Value::Object(o)) => {
                    if let Some(v) = o.get(name) {
                        next.push((with(&at, Step::Name(name.clone())), v));
                    }
                }
                (Element::Index(i), Value::Array(a)) => {
                    if let Some(v) = a.get(*i) {
                        next.push((with(&at, Step::Index(*i)), v));
                    }
                }
                (Element::All, Value::Array(a)) => {
                    next.extend(a.iter().enumerate().map(|(i, v)| (with(&at, Step::Index(i)), v)));
                }
                _ => return None,
            }
        }
        if next.is_empty() {
            return None;
        }
        selected = next;
    }
    Some(selected.into_iter().map(|(p, v)| (p, v.clone())).collect())
}

fn with(path: &Path, step: Step) -> Path {
    let mut p = path.clone();
    p.push(step);
    p
}

/// The claims of `query` that `claims` satisfies: the first claim set (in the query's order of preference) whose every
/// claim is there with an allowed value, or all claims when there are no claim sets; `None` when nothing fits.
pub fn choose<'q>(claims: &Value, query: &'q CredentialQuery) -> Option<Vec<&'q ClaimQuery>> {
    let fits = |q: &ClaimQuery| -> bool {
        select(claims, &q.path)
            .is_some_and(|found| q.values.is_empty() || found.iter().any(|(_, v)| q.values.contains(v)))
    };
    if query.claim_sets.is_empty() {
        return query.claims.iter().all(fits).then(|| query.claims.iter().collect());
    }
    query.claim_sets.iter().find_map(|set| {
        let chosen: Vec<&ClaimQuery> =
            set.iter().filter_map(|i| query.claims.iter().find(|q| q.id.as_deref() == Some(i.as_str()))).collect();
        chosen.iter().all(|q| fits(q)).then_some(chosen)
    })
}

/// The concrete paths to reveal for the chosen claims – what a holder passes to `SdJwt::present`.
pub fn paths_to_reveal(claims: &Value, chosen: &[&ClaimQuery]) -> Vec<Path> {
    chosen.iter().filter_map(|q| select(claims, &q.path)).flatten().map(|(p, _)| p).collect()
}

/// Only the claims at the chosen paths – what a verifier keeps of a presentation.
pub fn restrict(claims: &Value, chosen: &[&ClaimQuery]) -> Value {
    let mut out = Value::Object(Map::new());
    for (path, value) in chosen.iter().filter_map(|q| select(claims, &q.path)).flatten() {
        insert(&mut out, &path, value);
    }
    out
}

fn insert(target: &mut Value, path: &[Step], value: Value) {
    let Some((first, rest)) = path.split_first() else {
        *target = value;
        return;
    };
    match first {
        Step::Name(n) => {
            if !target.is_object() {
                *target = Value::Object(Map::new());
            }
            let slot = target.as_object_mut().expect("object").entry(n.clone()).or_insert(Value::Null);
            insert(slot, rest, value);
        }
        // Arrays keep only the elements asked for, in their order: indexes are not kept.
        Step::Index(_) => {
            if !target.is_array() {
                *target = Value::Array(Vec::new());
            }
            let array = target.as_array_mut().expect("array");
            let mut slot = Value::Null;
            insert(&mut slot, rest, value);
            array.push(slot);
        }
    }
}

/// One presentation of a response, as the verifier read it.
#[derive(Debug, Clone)]
pub struct Presented {
    pub format: String,
    /// `vct` or `docType`.
    pub credential_type: String,
    pub claims: Value,
    /// Whether it was bound to a holder key (KB-JWT, device authentication).
    pub holder_bound: bool,
}

/// What a response yields once checked: per credential query id, the presentations with only the claims asked for.
pub type Kept = BTreeMap<String, Vec<Value>>;

/// Checks a response against the query: every id is the query's, one presentation unless `multiple`, format and type
/// as asked, holder binding where required, the claims of a claim set, values as allowed, and the credential sets
/// satisfied (all credentials when there are none). Returns the claims asked for, and nothing else.
pub fn check_response(query: &Query, response: &BTreeMap<String, Vec<Presented>>) -> Result<Kept> {
    let unsatisfied = |s: String| DcqlError::Unsatisfied(s);
    let mut out = BTreeMap::new();
    for (id, presentations) in response {
        let q = query.credential(id).ok_or_else(|| unsatisfied(format!("{id} was not asked for")))?;
        if presentations.is_empty() || (presentations.len() > 1 && !q.multiple) {
            return Err(unsatisfied(format!("{id}: number of presentations")));
        }
        let mut kept = Vec::new();
        for p in presentations {
            if p.format != q.format {
                return Err(unsatisfied(format!("{id}: format")));
            }
            let type_ok = match q.format.as_str() {
                "mso_mdoc" => q.doctype_value.as_deref() == Some(p.credential_type.as_str()),
                _ => q.vct_values.is_empty() || q.vct_values.contains(&p.credential_type),
            };
            if !type_ok {
                return Err(unsatisfied(format!("{id}: type")));
            }
            if q.require_cryptographic_holder_binding && !p.holder_bound {
                return Err(unsatisfied(format!("{id}: no holder binding")));
            }
            let chosen = choose(&p.claims, q).ok_or_else(|| unsatisfied(format!("{id}: claims")))?;
            kept.push(restrict(&p.claims, &chosen));
        }
        out.insert(id.clone(), kept);
    }
    let present = |ids: &Vec<String>| ids.iter().all(|i| out.contains_key(i));
    if query.credential_sets.is_empty() {
        if let Some(missing) = query.credentials.iter().find(|c| !out.contains_key(&c.id)) {
            return Err(unsatisfied(format!("{} is missing", missing.id)));
        }
    } else {
        for set in query.credential_sets.iter().filter(|s| s.required) {
            if !set.options.iter().any(present) {
                return Err(unsatisfied("a required credential set".into()));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pid_query() -> Query {
        Query::parse(&json!({
            "credentials": [{
                "id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:1"]},
                "claims": [
                    {"id": "a", "path": ["given_name"]},
                    {"id": "b", "path": ["family_name"]},
                    {"id": "c", "path": ["address", "locality"], "values": ["Köln", "Bonn"]},
                    {"id": "d", "path": ["nationalities", null]}
                ],
                "claim_sets": [["a", "b", "c"], ["a", "d"]]
            }]
        }))
        .unwrap()
    }

    fn claims() -> Value {
        json!({"vct": "urn:eudi:pid:1", "given_name": "Erika", "family_name": "Mustermann",
               "address": {"locality": "Berlin", "street_address": "Heidestraße 17"},
               "nationalities": ["DE", "FR"], "birthdate": "1964-08-12"})
    }

    #[test]
    fn paths_and_claim_sets() {
        let c = claims();
        assert_eq!(select(&c, &[Element::Name("nationalities".into()), Element::All]).unwrap().len(), 2);
        assert!(select(&c, &[Element::Name("given_name".into()), Element::All]).is_none());
        assert!(select(&c, &[Element::Name("missing".into())]).is_none());
        let q = pid_query();
        // Berlin is not among the values: the second set is chosen.
        let chosen = choose(&c, &q.credentials[0]).unwrap();
        assert_eq!(chosen.iter().map(|q| q.id.clone().unwrap()).collect::<Vec<_>>(), ["a", "d"]);
        let kept = restrict(&c, &chosen);
        assert_eq!(kept, json!({"given_name": "Erika", "nationalities": ["DE", "FR"]}));
        assert_eq!(paths_to_reveal(&c, &chosen).len(), 3);
    }

    #[test]
    fn responses() {
        let q = pid_query();
        let p = Presented {
            format: "dc+sd-jwt".into(),
            credential_type: "urn:eudi:pid:1".into(),
            claims: claims(),
            holder_bound: true,
        };
        let mut r = BTreeMap::new();
        r.insert("pid".to_string(), vec![p.clone()]);
        let out = check_response(&q, &r).unwrap();
        assert!(!out["pid"][0].as_object().unwrap().contains_key("birthdate"), "claims not asked for are dropped");
        // Without binding, of another type, twice, under an unknown id, missing: refused.
        for change in 0..5 {
            let mut r = r.clone();
            match change {
                0 => r.get_mut("pid").unwrap()[0].holder_bound = false,
                1 => r.get_mut("pid").unwrap()[0].credential_type = "other".into(),
                2 => r.get_mut("pid").unwrap().push(p.clone()),
                3 => {
                    r.insert("x".into(), vec![p.clone()]);
                }
                _ => {
                    r.clear();
                }
            }
            assert!(check_response(&q, &r).is_err(), "change {change}");
        }
    }

    #[test]
    fn malformed_queries() {
        for q in [
            json!({}),
            json!({"credentials": []}),
            json!({"credentials": [{"id": "a b", "format": "dc+sd-jwt", "meta": {"vct_values": ["x"]}}]}),
            json!({"credentials": [{"id": "a", "format": "dc+sd-jwt", "meta": {}}]}),
            json!({"credentials": [{"id": "a", "format": "mso_mdoc", "meta": {"doctype_value": "d"}, "claims": [{"path": ["only"]}]}]}),
            json!({"credentials": [{"id": "a", "format": "dc+sd-jwt", "meta": {"vct_values": ["x"]}, "claims": [{"id": "c", "path": ["x"]}], "claim_sets": [["z"]]}]}),
            json!({"credentials": [{"id": "a", "format": "dc+sd-jwt", "meta": {"vct_values": ["x"]}}, {"id": "a", "format": "dc+sd-jwt", "meta": {"vct_values": ["x"]}}]}),
            json!({"credentials": [{"id": "a", "format": "dc+sd-jwt", "meta": {"vct_values": ["x"]}}], "credential_sets": [{"options": [["b"]]}]}),
        ] {
            assert!(Query::parse(&q).is_err(), "{q}");
        }
    }
}
