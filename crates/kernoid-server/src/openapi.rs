// SPDX-License-Identifier: AGPL-3.0-or-later
//! What every operation of the REST API has in common, added to its OpenAPI description where that is generated: a name
//! of its own, who may call it, the answers the layers and extractors around the handlers give, and what each status
//! means (KPR 0024, 4). A handler describes what is its own; it says `security(())` if anyone may call it.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::Method;
use utoipa::openapi::{
    Content, OpenApi, Ref, RefOr, Required, ResponseBuilder,
    header::HeaderBuilder,
    path::{Operation, Parameter, ParameterBuilder, ParameterIn},
    schema::{AdditionalProperties, ObjectBuilder, Schema, Type},
    security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme},
};

use crate::admin::TENANT_HEADER;

const JSON: &str = "application/json";
const PROBLEM: &str = "application/problem+json";
const PROBLEM_SCHEMA: &str = "#/components/schemas/Problem";

/// The name of the scheme for tokens in the header `Authorization`.
const BEARER: &str = "bearer";
/// The session in the cookie, and the header a change made with it carries as well.
const COOKIE: &str = "cookie";
const CSRF: &str = "csrf";

const IDEMPOTENCY_KEY: &str = "IdempotencyKey";

/// What the statuses of kernoid's problems mean: the name of the shared answer, and its description.
const REFUSALS: &[(u16, &str, &str)] = &[
    (400, "BadRequest", "The request is not acceptable: a malformed value, or a rule refuses it."),
    (
        401,
        "Unauthorized",
        "No valid login, or wrong credentials; or a fresh login (`login-required`) or a second factor (`mfa-required`) is \
         needed.",
    ),
    (
        403,
        "Forbidden",
        "A permission is missing (named in `permission`), the account is deactivated, or a change with the session \
         cookie does not come from a page of the instance (`csrf`).",
    ),
    (
        404,
        "NotFound",
        "It does not exist, or the caller cannot see it; or no instance is reached under this host \
         (`unknown-instance`), or a service is off (`service-off`).",
    ),
    (408, "RequestTimeout", "The request took too long."),
    (
        409,
        "Conflict",
        "It exists already, or the name or address is in use; or the idempotency key was used for another request.",
    ),
    (412, "PreconditionFailed", "It is no longer at the version named in `If-Match`."),
    (413, "ContentTooLarge", "The request is too large."),
    (415, "UnsupportedMediaType", "The body is not of the content type described."),
    (
        422,
        "UnprocessableContent",
        "The body is JSON, but not of the form described: a member is missing, unknown or of the wrong type.",
    ),
    (429, "TooManyRequests", "Too many requests or failed attempts."),
    (503, "ServiceUnavailable", "PostgreSQL or object storage is not reachable."),
];

/// What the other statuses mean, where the operation does not say.
const ANSWERS: &[(u16, &str)] = &[
    (200, "What was asked for."),
    (201, "It is made."),
    (202, "It is accepted, and done in the background."),
    (204, "It is done."),
    (206, "The part that was asked for."),
    (507, "The quota is used up."),
];

/// 204 to a change that answers with the object otherwise (`crate::admin::changed`).
pub(crate) const UNSEEN: &str = "It is changed; the caller may change it, but not read it.";

/// Completes `openapi`, the description the handlers give.
pub(crate) fn complete(openapi: &mut OpenApi) {
    for (path, method, operation) in operations(openapi) {
        operation.operation_id = Some(operation_id(&method, path));
        describe(path, &method, operation);
    }
    open_answers(openapi);
    let components = openapi.components.get_or_insert_default();
    for (status, name, meaning) in REFUSALS {
        let mut response =
            ResponseBuilder::new().description(*meaning).content(PROBLEM, Content::new(Some(Ref::new(PROBLEM_SCHEMA))));
        if *status == 429 {
            let seconds = HeaderBuilder::new()
                .schema(Some(ObjectBuilder::new().schema_type(Type::Integer)))
                .description(Some("Seconds until another attempt is allowed."));
            response = response.header("Retry-After", seconds.build());
        }
        components.responses.insert((*name).to_owned(), response.build().into());
    }
    components.parameters.insert(IDEMPOTENCY_KEY.to_owned(), idempotency_key().into());
    let bearer = "The token of a session, or an access token of a service account.";
    let bearer = HttpBuilder::new().scheme(HttpAuthScheme::Bearer).description(Some(bearer)).build();
    let cookie = "The session of a browser (`\"cookie\": true` at login); `kernoid-session` without HTTPS.";
    let cookie = ApiKeyValue::with_description("__Host-kernoid-session", cookie);
    let csrf = "Any value: with the cookie, a change carries this header and an `Origin` of the instance.";
    let csrf = ApiKeyValue::with_description(crate::cookie::CSRF_HEADER, csrf);
    components.security_schemes.extend([
        (BEARER.to_owned(), SecurityScheme::Http(bearer).into()),
        (COOKIE.to_owned(), SecurityScheme::ApiKey(ApiKey::Cookie(cookie)).into()),
        (CSRF.to_owned(), SecurityScheme::ApiKey(ApiKey::Header(csrf)).into()),
    ]);
}

/// Every operation with its path and method.
fn operations(openapi: &mut OpenApi) -> impl Iterator<Item = (&str, Method, &mut Operation)> {
    openapi.paths.paths.iter_mut().flat_map(|(path, item)| {
        let operations = [
            (Method::GET, &mut item.get),
            (Method::PUT, &mut item.put),
            (Method::POST, &mut item.post),
            (Method::DELETE, &mut item.delete),
            (Method::PATCH, &mut item.patch),
        ];
        let operations = operations.into_iter().filter_map(|(method, operation)| Some((method, operation.as_mut()?)));
        operations.map(move |(method, operation)| (path.as_str(), method, operation))
    })
}

/// Names an operation by its method and path – `get_v1_tenant_language` – instead of the handler's name, which repeats
/// across modules: OpenAPI wants each `operationId` once, and generated clients key on it.
fn operation_id(method: &Method, path: &str) -> String {
    let parts = path.split('/').filter(|part| !part.is_empty());
    let parts = parts.map(|part| part.trim_start_matches('{').trim_end_matches('}').replace(['-', '.'], "_"));
    let slug: Vec<_> = parts.collect();
    format!("{}_{}", method.as_str().to_ascii_lowercase(), slug.join("_"))
}

/// The administrator's operations: they take the tenant to act on, or are about the instance as a whole.
fn administrative(path: &str, method: &Method, operation: &Operation) -> bool {
    let whole = ["/v1/instance/", "/v1/credentials/keys", "/v1/credentials/status-lists", "/v1/credentials/trust"];
    parameters(operation).any(|parameter| parameter.name == TENANT_HEADER)
        || whole.iter().any(|start| path.starts_with(start))
        || (path == "/v1/instance" && method == Method::PATCH)
}

fn parameters(operation: &Operation) -> impl Iterator<Item = &Parameter> {
    operation.parameters.iter().flatten().filter_map(|parameter| match parameter {
        RefOr::T(parameter) => Some(parameter),
        RefOr::Ref(_) => None,
    })
}

fn describe(path: &str, method: &Method, operation: &mut Operation) {
    let refused: Vec<u16> =
        if path.starts_with("/v1/") { refusals(path, method, operation).collect() } else { Vec::new() };
    if refused.contains(&409) {
        let key = Ref::new(format!("#/components/parameters/{IDEMPOTENCY_KEY}"));
        operation.parameters.get_or_insert_default().push(RefOr::Ref(key));
    }
    if operation.security.is_none() && path.starts_with("/v1/") {
        let bearer = SecurityRequirement::new(BEARER, [""; 0]);
        let cookie = SecurityRequirement::new(COOKIE, [""; 0]);
        let cookie = if method == Method::GET { cookie } else { cookie.add(CSRF, [""; 0]) };
        operation.security = Some(vec![bearer, cookie]);
    }
    let answers = &mut operation.responses.responses;
    for (status, response) in answers.iter_mut() {
        let status = status.parse().unwrap_or(0);
        let RefOr::T(described) = response else { continue };
        let problem = described.content.get(JSON).is_some_and(is_problem);
        if problem && described.description.is_empty() && refusal(status).is_some() {
            *response = shared(status);
            continue;
        }
        if problem && let Some(content) = described.content.shift_remove(JSON) {
            described.content.insert(PROBLEM.to_owned(), content);
        }
        if described.description.is_empty() {
            let said = ANSWERS.iter().find(|(of, _)| *of == status).map(|(_, said)| *said);
            described.description = said.or_else(|| Some(refusal(status)?.2)).unwrap_or_default().to_owned();
        }
    }
    for status in refused {
        answers.entry(status.to_string()).or_insert_with(|| shared(status));
    }
}

/// What the layers and extractors around the handler of an operation below `/v1/` refuse, whatever it does.
fn refusals(path: &str, method: &Method, operation: &Operation) -> impl Iterator<Item = u16> {
    let anyone = operation.security.as_ref().is_some_and(|needs| needs.contains(&SecurityRequirement::default()));
    let administrative = administrative(path, method, operation);
    let change = method != Method::GET;
    let body = match &operation.request_body {
        Some(RefOr::T(body)) => Some(body),
        _ => None,
    };
    let json = body.is_some_and(|body| body.content.contains_key(JSON));
    let of = [
        // An unknown parameter in the query at least.
        (400, true),
        (401, !anyone),
        (403, !anyone && (administrative || change)),
        (404, true),
        (408, true),
        // Creating with an idempotency key (`crate::idempotency`).
        (409, administrative && method == Method::POST),
        (413, body.is_some()),
        (415, json),
        (422, json),
        (429, true),
        (503, true),
    ];
    of.into_iter().filter_map(|(status, may)| may.then_some(status))
}

fn refusal(status: u16) -> Option<&'static (u16, &'static str, &'static str)> {
    REFUSALS.iter().find(|(of, ..)| *of == status)
}

/// The shared answer of a status in [`REFUSALS`].
fn shared(status: u16) -> RefOr<utoipa::openapi::Response> {
    let name = refusal(status).map_or("", |(_, name, _)| name);
    Ref::new(format!("#/components/responses/{name}")).into()
}

fn is_problem(content: &RefOr<Content>) -> bool {
    matches!(content, RefOr::T(Content { schema: Some(RefOr::Ref(of)), .. }) if of.ref_location == PROBLEM_SCHEMA)
}

fn idempotency_key() -> Parameter {
    let text = ObjectBuilder::new().schema_type(Type::String).min_length(Some(1)).max_length(Some(128));
    ParameterBuilder::new()
        .name("idempotency-key")
        .parameter_in(ParameterIn::Header)
        .required(Required::False)
        .description(Some("Within 24 hours, the same request with the same key gets the first answer again."))
        .schema(Some(text))
        .build()
}

/// Request bodies refuse unknown members, answers may get more of them: what is in answers is described as open, also
/// where a request takes the same.
fn open_answers(openapi: &mut OpenApi) {
    let mut answered = BTreeSet::new();
    let schemas = schemas(openapi);
    for (_, _, operation) in operations(openapi) {
        reachable(&operation.responses, &schemas, &mut answered);
    }
    let components = openapi.components.get_or_insert_default();
    for (name, schema) in &mut components.schemas {
        if answered.contains(name)
            && let RefOr::T(Schema::Object(object)) = schema
            && matches!(object.additional_properties.as_deref(), Some(AdditionalProperties::FreeForm(false)))
        {
            object.additional_properties = None;
        }
    }
}

type Schemas = BTreeMap<String, serde_json::Value>;

fn schemas(openapi: &OpenApi) -> Schemas {
    let schemas = openapi.components.iter().flat_map(|components| &components.schemas);
    schemas.map(|(name, schema)| (name.clone(), serde_json::to_value(schema).unwrap_or_default())).collect()
}

/// Adds the names of the schemas `from` refers to, themselves or through others.
fn reachable(from: &impl serde::Serialize, schemas: &Schemas, found: &mut BTreeSet<String>) {
    fn look(value: &serde_json::Value, schemas: &Schemas, found: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(members) => {
                let name = members.get("$ref").and_then(|to| to.as_str()?.strip_prefix("#/components/schemas/"));
                if let Some(name) = name
                    && found.insert(name.to_owned())
                    && let Some(schema) = schemas.get(name)
                {
                    look(schema, schemas, found);
                }
                members.values().for_each(|member| look(member, schemas, found));
            }
            serde_json::Value::Array(items) => items.iter().for_each(|item| look(item, schemas, found)),
            _ => {}
        }
    }
    look(&serde_json::to_value(from).unwrap_or_default(), schemas, found);
}

/// The query parameters each operation takes, for [`crate::faults`], which refuses others.
#[derive(Debug, Default)]
pub(crate) struct QueryParameters(BTreeMap<String, BTreeMap<String, BTreeSet<String>>>);

impl QueryParameters {
    pub(crate) fn of(openapi: &mut OpenApi) -> Self {
        let mut known = Self::default();
        for (path, method, operation) in operations(openapi) {
            let query = parameters(operation).filter(|parameter| parameter.parameter_in == ParameterIn::Query);
            let names = query.map(|parameter| parameter.name.clone()).collect();
            known.0.entry(path.to_owned()).or_default().insert(method.as_str().to_owned(), names);
        }
        known
    }

    /// The first parameter of `query` that the operation does not take; `HEAD` takes what `GET` does.
    pub(crate) fn unknown(&self, path: &str, method: &Method, query: &str) -> Option<String> {
        let method = if method == Method::HEAD { "GET" } else { method.as_str() };
        let known = self.0.get(path)?.get(method)?;
        url::form_urlencoded::parse(query.as_bytes())
            .map(|(name, _)| name.into_owned())
            .find(|name| !known.contains(name))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn described() -> Value {
        serde_json::to_value(crate::openapi()).unwrap()
    }

    fn each(openapi: &Value, mut look: impl FnMut(&str, &str, &Value)) {
        for (path, item) in openapi["paths"].as_object().unwrap() {
            for (method, operation) in item.as_object().unwrap() {
                look(path, method, operation);
            }
        }
    }

    fn resolved<'a>(openapi: &'a Value, value: &'a Value) -> &'a Value {
        let Some(to) = value["$ref"].as_str() else { return value };
        openapi.pointer(to.trim_start_matches('#')).unwrap_or_else(|| panic!("{to} is not there"))
    }

    #[test]
    fn every_operation_is_described_in_full() {
        let openapi = described();
        let mut ids = BTreeSet::new();
        each(&openapi, |path, method, operation| {
            let name = format!("{method} {path}");
            assert!(ids.insert(operation["operationId"].as_str().unwrap().to_owned()), "{name}: its id is another's");
            assert!(!operation["summary"].as_str().unwrap_or_default().is_empty(), "{name}: no summary");
            let given: BTreeSet<_> = operation["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|parameter| resolved(&openapi, parameter))
                .filter(|parameter| parameter["in"] == "path")
                .map(|parameter| parameter["name"].as_str().unwrap())
                .collect();
            let of_path: BTreeSet<_> =
                path.split('/').filter_map(|part| part.strip_prefix('{')?.strip_suffix('}')).collect();
            assert_eq!(given, of_path, "{name}: its path's parameters");
            for (status, response) in operation["responses"].as_object().unwrap() {
                let response = resolved(&openapi, response);
                assert!(!response["description"].as_str().unwrap_or_default().is_empty(), "{name}: {status}");
                for (kind, content) in response["content"].as_object().into_iter().flatten() {
                    let problem = content["schema"]["$ref"] == PROBLEM_SCHEMA;
                    assert_eq!(kind == PROBLEM, problem, "{name}: {status} as {kind}");
                }
            }
            if !path.starts_with("/v1/") {
                return;
            }
            let status = |status: &str| operation["responses"].get(status).is_some();
            assert!(status("400") && status("404") && status("429") && status("503"), "{name}");
            let needs = operation["security"].as_array().unwrap();
            assert!(!needs.is_empty(), "{name}");
            for scheme in needs.iter().flat_map(|need| need.as_object().unwrap().keys()) {
                assert!(openapi["components"]["securitySchemes"][scheme].is_object(), "{name}: {scheme}");
            }
            if !needs.contains(&serde_json::json!({})) {
                assert!(status("401"), "{name}");
            }
            let body = resolved(&openapi, &operation["requestBody"]);
            if body["content"][JSON].is_object() {
                assert!(status("415") && status("422"), "{name}");
            }
        });
    }

    /// What a request may hold is described as what it is: with nothing else beside it.
    #[test]
    fn request_bodies_refuse_unknown_members() {
        let mut openapi = crate::handlers_openapi();
        let schemas = schemas(&openapi);
        let mut asked = BTreeSet::new();
        for (_, _, operation) in operations(&mut openapi) {
            reachable(&operation.request_body, &schemas, &mut asked);
        }
        assert!(asked.len() > 50);
        let open: Vec<_> = asked
            .iter()
            .filter(|name| {
                let schema = &schemas[*name];
                schema["properties"].is_object() && schema["additionalProperties"] != false
            })
            .collect();
        assert!(open.is_empty(), "without `#[serde(deny_unknown_fields)]`: {open:?}");
    }

    #[test]
    fn unknown_query_parameters_are_found() {
        let known = QueryParameters::of(&mut crate::openapi());
        let unknown = |method: Method, query: &str| known.unknown("/v1/groups", &method, query);
        assert_eq!(unknown(Method::GET, "limit=2&cursor=x"), None);
        assert_eq!(unknown(Method::HEAD, "limit=2"), None);
        assert_eq!(unknown(Method::GET, "limit=2&page=3").as_deref(), Some("page"));
        assert_eq!(unknown(Method::POST, "limit=2").as_deref(), Some("limit"));
        assert_eq!(known.unknown("/somewhere/else", &Method::GET, "a=b"), None);
    }
}
