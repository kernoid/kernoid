// SPDX-License-Identifier: AGPL-3.0-or-later
//! A service with SCIM 2.0 as others make them: it keeps what it is given, and has every fault a test asks for.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{HeaderMap, Method, Response, StatusCode, Uri},
};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

const TYPE: &str = "application/scim+json";

/// A request the service got.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: Method,
    /// As it was sent, below the base URL, with the query.
    pub path: String,
    pub authorization: String,
    pub body: Value,
}

type Say = dyn Fn(&Seen) -> Option<Response<Body>> + Send + Sync;

pub struct Inner {
    pub users: BTreeMap<String, Value>,
    pub groups: BTreeMap<String, Value>,
    next: u32,
    pub seen: Vec<Seen>,
    /// What it takes for a login; `None`: anything.
    pub token: Option<String>,
    pub can_patch: bool,
    /// Forgets the `externalId` it is given, and does not filter for it.
    pub no_external_ids: bool,
    /// So many creations are done, and their answers lost.
    pub lose: u32,
    /// Creations answer with this id, whatever was created.
    pub always_id: Option<String>,
    /// Answers in its stead, where it says something.
    pub say: Option<Arc<Say>>,
    /// The next answers, whatever is asked.
    pub first: VecDeque<StatusCode>,
}

#[derive(Clone)]
pub struct Service {
    pub url: String,
    inner: Arc<Mutex<Inner>>,
    /// Creations wait here; each takes one permit.
    pub gate: Arc<Semaphore>,
    /// Creations that came as far as the gate.
    pub came: Arc<Semaphore>,
}

const OPEN: usize = 1 << 20;

pub fn answer(status: u16, body: &Value) -> Response<Body> {
    Response::builder().status(status).header("content-type", TYPE).body(Body::from(body.to_string())).unwrap()
}

impl Service {
    pub async fn start() -> Self {
        let inner = Inner {
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
            next: 1,
            seen: Vec::new(),
            token: None,
            can_patch: true,
            no_external_ids: false,
            lose: 0,
            always_id: None,
            say: None,
            first: VecDeque::new(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service = Self {
            url: format!("http://{}/scim", listener.local_addr().unwrap()),
            inner: Arc::new(Mutex::new(inner)),
            gate: Arc::new(Semaphore::new(OPEN)),
            came: Arc::new(Semaphore::new(0)),
        };
        let app = Router::new().fallback(take).with_state(service.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        service
    }

    pub fn now(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    pub fn says(&self, say: impl Fn(&Seen) -> Option<Response<Body>> + Send + Sync + 'static) {
        self.now().say = Some(Arc::new(say));
    }

    pub fn behaves(&self) {
        self.now().say = None;
    }

    /// Creations wait from now on.
    pub fn close(&self) {
        self.gate.forget_permits(OPEN);
    }

    pub fn open(&self) {
        self.gate.add_permits(OPEN);
    }

    /// The requests since the last look that were no reading.
    pub fn changes(&self) -> Vec<Seen> {
        std::mem::take(&mut self.now().seen).into_iter().filter(|seen| seen.method != Method::GET).collect()
    }

    pub fn user(&self, name: &str) -> Option<Value> {
        self.now().users.values().find(|user| user["userName"] == name).cloned()
    }

    pub fn group(&self, name: &str) -> Option<Value> {
        self.now().groups.values().find(|group| group["displayName"] == name).cloned()
    }

    /// The names of the active users, in order.
    pub fn active(&self) -> Vec<String> {
        let inner = self.now();
        let active = inner.users.values().filter(|user| user["active"] == true);
        let mut names: Vec<_> = active.map(|user| user["userName"].as_str().unwrap().to_owned()).collect();
        names.sort();
        names
    }

    pub fn put_user(&self, user: Value) -> String {
        let mut inner = self.now();
        let id = inner.new_id();
        inner.keep("/Users", &id, user);
        id
    }
}

pub fn members(group: &Value) -> Vec<String> {
    let list = group["members"].as_array().into_iter().flatten();
    list.map(|member| member["value"].as_str().unwrap().to_owned()).collect()
}

impl Inner {
    fn new_id(&mut self) -> String {
        self.next += 1;
        format!("r {}", self.next)
    }

    fn all(&mut self, collection: &str) -> Option<&mut BTreeMap<String, Value>> {
        match collection {
            "/Users" => Some(&mut self.users),
            "/Groups" => Some(&mut self.groups),
            _ => None,
        }
    }

    fn keep(&mut self, collection: &str, id: &str, mut resource: Value) -> Value {
        resource["id"] = json!(id);
        if self.no_external_ids {
            resource.as_object_mut().unwrap().remove("externalId");
        }
        self.all(collection).unwrap().insert(id.to_owned(), resource.clone());
        resource
    }
}

async fn take(
    State(service): State<Service>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let path = uri.path_and_query().unwrap().as_str();
    let seen = Seen {
        method,
        path: path.strip_prefix("/scim").unwrap_or(path).to_owned(),
        authorization: headers.get("authorization").map(|it| it.to_str().unwrap().to_owned()).unwrap_or_default(),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    };
    if seen.method == Method::POST {
        service.came.add_permits(1);
        service.gate.acquire().await.unwrap().forget();
        service.gate.add_permits(1);
    }
    let mut inner = service.now();
    inner.seen.push(seen.clone());
    if let Some(status) = inner.first.pop_front() {
        return answer(status.as_u16(), &json!({}));
    }
    if let Some(answer) = inner.say.clone().and_then(|say| say(&seen)) {
        return answer;
    }
    if inner.token.as_ref().is_some_and(|token| seen.authorization != format!("Bearer {token}")) {
        return answer(401, &json!({}));
    }
    inner.answer(&seen)
}

/// Undoes percent-encoding, after the path was taken apart.
fn plain(text: &str) -> String {
    let mut bytes = text.bytes();
    let mut plain = Vec::new();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let digits = [bytes.next().unwrap(), bytes.next().unwrap()];
            plain.push(u8::from_str_radix(std::str::from_utf8(&digits).unwrap(), 16).unwrap());
        } else {
            plain.push(byte);
        }
    }
    String::from_utf8(plain).unwrap()
}

impl Inner {
    fn answer(&mut self, seen: &Seen) -> Response<Body> {
        let (path, query) = seen.path.split_once('?').unwrap_or((&seen.path, ""));
        let query: BTreeMap<_, _> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(name, value)| (name, plain(value)))
            .collect();
        if path == "/ServiceProviderConfig" {
            return answer(200, &json!({ "patch": { "supported": self.can_patch } }));
        }
        let (collection, id) = match path[1..].split_once('/') {
            Some((collection, id)) => (format!("/{collection}"), Some(plain(id))),
            None => (path.to_owned(), None),
        };
        if self.all(&collection).is_none() {
            return answer(404, &json!({}));
        }
        let missing = id.as_ref().is_some_and(|id| !self.all(&collection).unwrap().contains_key(id));
        if missing {
            return answer(404, &json!({}));
        }
        match (seen.method.as_str(), id) {
            ("GET", Some(id)) => answer(200, &self.all(&collection).unwrap()[&id]),
            ("GET", None) => self.list(&collection, &query),
            ("POST", None) => self.create(&collection, seen.body.clone()),
            ("PUT", Some(id)) => {
                assert_eq!(seen.body["id"], json!(id), "a PUT has the id of what it replaces");
                let kept = self.keep(&collection, &id, seen.body.clone());
                answer(200, &kept)
            }
            ("PATCH", Some(id)) if self.can_patch => {
                let resource = self.all(&collection).unwrap().get_mut(&id).unwrap();
                for operation in seen.body["Operations"].as_array().unwrap() {
                    apply(resource, operation);
                }
                answer(204, &Value::Null)
            }
            ("PATCH", _) => answer(501, &json!({})),
            ("DELETE", Some(id)) => {
                self.all(&collection).unwrap().remove(&id);
                answer(204, &Value::Null)
            }
            _ => answer(405, &json!({})),
        }
    }

    fn list(&mut self, collection: &str, query: &BTreeMap<&str, String>) -> Response<Body> {
        let mut found: Vec<Value> = self.all(collection).unwrap().values().cloned().collect();
        if let Some(filter) = query.get("filter") {
            let (attribute, value) = filter.split_once(" eq ").unwrap();
            if attribute == "externalId" && self.no_external_ids {
                return answer(400, &json!({ "scimType": "invalidFilter" }));
            }
            let value: Value = serde_json::from_str(value).unwrap();
            let lower = |value: &Value| value.as_str().unwrap_or_default().to_lowercase();
            found.retain(|one| lower(&one[attribute]) == lower(&value));
        }
        let number = |name: &str, or: usize| query.get(name).map_or(or, |value| value.parse().unwrap());
        // No more than three at a time, whatever is asked for.
        let page: Vec<_> = found.iter().skip(number("startIndex", 1) - 1).take(number("count", 3).min(3)).collect();
        answer(200, &json!({ "totalResults": found.len(), "itemsPerPage": page.len(), "Resources": page }))
    }

    fn create(&mut self, collection: &str, resource: Value) -> Response<Body> {
        let name = if collection == "/Users" { "userName" } else { "displayName" };
        if self.all(collection).unwrap().values().any(|one| one[name] == resource[name]) {
            return answer(409, &json!({ "scimType": "uniqueness", "detail": "somebody has it" }));
        }
        let id = self.new_id();
        let mut kept = self.keep(collection, &id, resource);
        if self.lose > 0 {
            self.lose -= 1;
            return answer(500, &json!({ "detail": "lost" }));
        }
        if let Some(id) = &self.always_id {
            kept["id"] = json!(id);
        }
        answer(201, &kept)
    }
}

fn apply(resource: &mut Value, operation: &Value) {
    let (op, path) = (operation["op"].as_str().unwrap(), operation["path"].as_str().unwrap());
    if let Some(member) = path.strip_prefix("members[value eq ").and_then(|rest| rest.strip_suffix(']')) {
        assert_eq!(op, "remove");
        let member: Value = serde_json::from_str(member).unwrap();
        resource["members"].as_array_mut().unwrap().retain(|one| one["value"] != member);
        return;
    }
    // The attribute of an extension comes after the last colon, one of its own after a dot.
    let place = match path.rsplit_once(':') {
        Some((extension, attribute)) => vec![extension, attribute],
        None => path.split('.').collect(),
    };
    let (last, outer) = place.split_last().unwrap();
    let mut object = resource;
    for name in outer {
        if object[*name].is_null() {
            object[*name] = json!({});
        }
        object = &mut object[*name];
    }
    match op {
        "replace" => object[*last] = operation["value"].clone(),
        "remove" => drop(object.as_object_mut().unwrap().remove(*last)),
        "add" if *last == "members" => {
            if object["members"].is_null() {
                object["members"] = json!([]);
            }
            let list = object["members"].as_array_mut().unwrap();
            list.extend(operation["value"].as_array().unwrap().iter().cloned());
        }
        _ => panic!("{operation}"),
    }
}

/// A slow answer: it begins, and never ends.
pub fn never_ends() -> Response<Body> {
    let stream = futures_util::stream::unfold((), |()| async {
        tokio::time::sleep(Duration::from_millis(5)).await;
        Some((Ok::<_, std::convert::Infallible>(Bytes::from(vec![b' '; 64 * 1024])), ()))
    });
    Response::builder().status(200).header("content-type", TYPE).body(Body::from_stream(stream)).unwrap()
}
