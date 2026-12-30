// SPDX-License-Identifier: AGPL-3.0-or-later
//! Requests to a SCIM service (RFC 7644) whose address an administrator gave (KPR 0024, 9): no redirects, thirty
//! seconds, answers of at most 1 MiB. What goes wrong is told by a status and a word, never by what the service said.

use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

use jiff::Timestamp;
use kernoid_codec::percent;
use kernoid_http::{Client, Kind, Method, RequestBuilder};
use serde_json::Value;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::resource::{self, Page};
use crate::outbound;

/// How long one request may take, with its answer.
pub(super) const TIMEOUT: Duration = Duration::from_secs(30);
/// The largest answer that is read.
const MAX_ANSWER: usize = 1024 * 1024;
/// The largest answer to a refused request that is looked at for its `scimType`.
const MAX_REFUSAL: usize = 64 * 1024;
/// Resources asked for at once.
const PAGE: usize = 100;
/// Where reading a list ends, whatever the service says: a service must not keep a worker for ever.
const MAX_LISTED: usize = 200_000;
const MAX_PAGES: usize = 10_000;
const MAX_LISTING: Duration = Duration::from_secs(30 * 60);
/// The longest pause a service may ask for.
pub(super) const MAX_PAUSE: Duration = Duration::from_secs(12 * 60 * 60);
/// An access token is asked for again this long before it expires.
const LEEWAY: Duration = Duration::from_secs(60);
const SCIM: &str = "application/scim+json";

/// What it takes to log in at the service.
pub(super) enum Login {
    Bearer(Zeroizing<String>),
    Basic {
        user: String,
        password: Zeroizing<String>,
    },
    /// OAuth 2.0 client credentials (RFC 6749, 4.4).
    OAuth {
        token_url: String,
        client: String,
        secret: Zeroizing<String>,
        scope: Option<String>,
    },
}

/// What a failure is about, and so what follows from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum About {
    /// kernoid is not let in: nothing goes through until that changes.
    Login,
    /// The service is out of order, or has enough for now: later again.
    Service,
    /// This request is refused: the same one again would be, too.
    Request,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Failure {
    pub about: About,
    pub status: Option<u16>,
    pub word: &'static str,
    /// How long the service wants to be left alone.
    pub after: Option<Duration>,
}

impl Failure {
    pub fn service(word: &'static str) -> Self {
        Self { about: About::Service, status: None, word, after: None }
    }

    pub fn request(word: &'static str) -> Self {
        Self { about: About::Request, status: None, word, after: None }
    }

    /// An answer that is not what the protocol says; the status was fine.
    fn answer(status: u16) -> Self {
        Self { status: Some(status), ..Self::service("answer") }
    }

    /// Where a list is asked for, or something is to be added, "not found" is about the address.
    fn of_collection(self) -> Self {
        if self.status == Some(404) { Self { about: About::Service, ..self } } else { self }
    }

    pub fn is(&self, status: u16) -> bool {
        self.about == About::Request && self.status == Some(status)
    }
}

impl From<kernoid_http::Error> for Failure {
    fn from(error: kernoid_http::Error) -> Self {
        match error.kind() {
            Kind::TooLarge => Self::service("too_large"),
            Kind::Decode => Self::service("answer"),
            kind => Self::service(outbound::word(kind)),
        }
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// What a request says beside its address.
enum Send<'b> {
    Nothing,
    Json(&'b Value),
}

/// One service, for as long as one job works on it.
pub(super) struct Service {
    client: Client,
    base: String,
    login: Login,
    token: Mutex<Option<(Zeroizing<String>, Instant)>>,
}

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service").finish_non_exhaustive()
    }
}

/// What a header can carry of a token.
fn token_text(text: &str) -> bool {
    !text.is_empty() && text.len() <= 16 * 1024 && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

impl Service {
    pub fn new(client: Client, base: String, login: Login) -> Self {
        Self { client, base, login, token: Mutex::new(None) }
    }

    /// `collection` and the one of this id in it. The id is the service's word: whatever is in it stays one segment.
    fn one(collection: &str, id: &str) -> String {
        format!("{collection}/{}", percent::encode(id, &percent::NOT_UNRESERVED))
    }

    async fn authorized(&self, request: RequestBuilder) -> Result<RequestBuilder> {
        Ok(match &self.login {
            Login::Bearer(token) => request.bearer_auth(token.as_str()),
            Login::Basic { user, password } => request.basic_auth(user, password),
            Login::OAuth { token_url, client, secret, scope } => {
                let mut held = self.token.lock().await;
                if held.as_ref().is_none_or(|(_, until)| *until <= Instant::now()) {
                    *held = Some(self.access_token(token_url, client, secret, scope.as_deref()).await?);
                }
                let (token, _) = held.as_ref().expect("fetched just now");
                request.bearer_auth(token.as_str())
            }
        })
    }

    async fn access_token(
        &self,
        url: &str,
        client: &str,
        secret: &str,
        scope: Option<&str>,
    ) -> Result<(Zeroizing<String>, Instant)> {
        // Id and secret are encoded as in a form before they become a name and a password (RFC 6749, 2.3.1).
        let encoded = |text: &str| Zeroizing::new(percent::form::encode_component(text));
        let mut form = vec![("grant_type", "client_credentials")];
        form.extend(scope.map(|scope| ("scope", scope)));
        let request = self.client.post(url).basic_auth(&encoded(client), &encoded(secret)).form(&form);
        let answer = request.header("accept", "application/json").send().await?;
        let status = answer.status().as_u16();
        match status {
            200 => {}
            400 | 401 | 403 => {
                return Err(Failure { about: About::Login, status: Some(status), word: "token", after: None });
            }
            _ => return Err(Failure { status: Some(status), ..Failure::service("token") }),
        }
        let answer = Zeroizing::new(answer.bytes(MAX_REFUSAL).await?.to_vec());
        let unusable = Failure { status: Some(status), ..Failure::service("token") };
        #[derive(serde::Deserialize)]
        struct Token {
            access_token: String,
            token_type: String,
            expires_in: Option<u64>,
        }
        let token: Token = serde_json::from_slice(&answer).map_err(|_| unusable)?;
        let access_token = Zeroizing::new(token.access_token);
        if !token.token_type.eq_ignore_ascii_case("bearer") || !token_text(&access_token) {
            return Err(unusable);
        }
        let lifetime = Duration::from_secs(token.expires_in.unwrap_or(300).min(24 * 60 * 60));
        Ok((access_token, Instant::now() + lifetime.saturating_sub(LEEWAY)))
    }

    /// Sends one request; the answer's body if `read`, or nothing.
    async fn send(&self, method: Method, path: &str, body: Send<'_>, read: bool) -> Result<Option<Value>> {
        let mut again = matches!(self.login, Login::OAuth { .. });
        loop {
            let url = format!("{}{path}", self.base);
            let request = self.client.request(method.clone(), url.as_str()).header("accept", SCIM);
            let request = match body {
                Send::Json(value) => request.header("content-type", SCIM).body(value.to_string()),
                Send::Nothing => request,
            };
            let answer = self.authorized(request).await?.send().await?;
            let status = answer.status().as_u16();
            let after = answer.headers().get("retry-after");
            let after = after.and_then(|value| outbound::retry_after(value, Timestamp::now()));
            let failed = |about, word| {
                let after = after.map(|after| after.min(MAX_PAUSE));
                Err(Failure { about, status: Some(status), word, after })
            };
            return match status {
                200..=299 if !read => Ok(None),
                200..=299 => {
                    let bytes = answer.bytes(MAX_ANSWER).await?;
                    serde_json::from_slice(&bytes).map(Some).map_err(|_| Failure::answer(status))
                }
                // A token may be withdrawn before its time.
                401 if std::mem::take(&mut again) => {
                    *self.token.lock().await = None;
                    continue;
                }
                401 => failed(About::Login, "unauthorized"),
                403 => failed(About::Login, "forbidden"),
                300..=399 => failed(About::Service, "redirect"),
                404 => failed(About::Request, "not_found"),
                429 => failed(About::Service, "too_many_requests"),
                400..=499 => {
                    let word = match answer.bytes(MAX_REFUSAL).await {
                        Ok(bytes) => serde_json::from_slice(&bytes).ok().as_ref().and_then(scim_type),
                        Err(_) => None,
                    };
                    failed(About::Request, word.unwrap_or(if status == 409 { "uniqueness" } else { "status" }))
                }
                _ => failed(About::Service, "status"),
            };
        }
    }

    async fn read(&self, path: &str) -> Result<Value> {
        Ok(self.send(Method::GET, path, Send::Nothing, true).await?.unwrap_or_default())
    }

    /// Whether the service takes PATCH. One that does not say so gets PUT, which every service has to take.
    pub async fn can_patch(&self) -> Result<bool> {
        match self.read("/ServiceProviderConfig").await {
            Ok(config) => Ok(resource::can_patch(&config)),
            Err(failure) if failure.about == About::Request || failure.word == "answer" => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    /// Those of a collection an attribute fits; none where the service cannot look for it.
    pub async fn find(&self, collection: &str, attribute: &str, value: &str) -> Result<Vec<Value>> {
        let filter = percent::encode(resource::filter(attribute, value), &percent::NOT_UNRESERVED);
        let without_members = if collection == GROUPS { "&excludedAttributes=members" } else { "" };
        let answer = match self.read(&format!("{collection}?filter={filter}{without_members}")).await {
            Err(failure) if [400, 501].iter().any(|status| failure.status == Some(*status)) => return Ok(Vec::new()),
            answer => answer.map_err(Failure::of_collection)?,
        };
        let page = resource::page(answer).ok_or(Failure::answer(200))?;
        Ok(resource::fitting(&page, attribute, value).into_iter().cloned().collect())
    }

    /// One resource. That it is another than the one asked for is an answer kernoid cannot use.
    pub async fn get(&self, collection: &str, id: &str) -> Result<Value> {
        let path = Self::one(collection, id);
        let found = match self.read(&path).await {
            // A large group: its members' ids alone.
            Err(Failure { word: "too_large", .. }) if collection == GROUPS => {
                let brief = format!("{path}?attributes=displayName,externalId,members.value");
                self.read(&brief).await.map_err(|failure| match failure.word {
                    "too_large" => Failure::request("too_large"),
                    _ => failure,
                })?
            }
            found => found?,
        };
        if resource::id(&found) == Some(id) { Ok(found) } else { Err(Failure::answer(200)) }
    }

    /// Creates a resource; the id the service gives it. Without one, it is looked for at the next attempt.
    pub async fn create(&self, collection: &str, resource: &Value) -> Result<String> {
        let created = self.send(Method::POST, collection, Send::Json(resource), true).await;
        let created = created.map_err(Failure::of_collection)?.unwrap_or_default();
        resource::id(&created).map(str::to_owned).ok_or(Failure::answer(201))
    }

    pub async fn patch(&self, collection: &str, id: &str, patch: &Value) -> Result<()> {
        self.send(Method::PATCH, &Self::one(collection, id), Send::Json(patch), false).await.map(drop)
    }

    pub async fn put(&self, collection: &str, id: &str, resource: &Value) -> Result<()> {
        self.send(Method::PUT, &Self::one(collection, id), Send::Json(resource), false).await.map(drop)
    }

    /// Deletes a resource; one that is not there is deleted.
    pub async fn delete(&self, collection: &str, id: &str) -> Result<()> {
        match self.send(Method::DELETE, &Self::one(collection, id), Send::Nothing, false).await {
            Err(failure) if failure.is(404) || failure.is(410) => Ok(()),
            done => done.map(drop),
        }
    }

    /// Gives `each` resource of a collection once, until `stop` says otherwise. Whatever the service says of how many
    /// there are, this ends.
    pub async fn list(
        &self,
        collection: &str,
        stop: &(dyn Fn() -> bool + Sync),
        mut each: impl FnMut(&str, &Value) + std::marker::Send,
    ) -> Result<()> {
        let (began, mut seen, mut start) = (Instant::now(), HashSet::new(), 1);
        let without_members = if collection == GROUPS { "&excludedAttributes=members" } else { "" };
        for _ in 0..MAX_PAGES {
            if stop() {
                return Err(Failure::service("stopped"));
            }
            if began.elapsed() > MAX_LISTING {
                return Err(Failure::service("timeout"));
            }
            let path = format!("{collection}?startIndex={start}&count={PAGE}{without_members}");
            let answer = self.read(&path).await.map_err(Failure::of_collection)?;
            let Page { total, resources } = resource::page(answer).ok_or(Failure::answer(200))?;
            let before = seen.len();
            for one in &resources {
                if let Some(id) = resource::id(one).filter(|id| !seen.contains(*id)) {
                    each(id, one);
                    seen.insert(id.to_owned());
                }
            }
            if seen.len() > MAX_LISTED {
                return Err(Failure::service("too_many"));
            }
            start += resources.len();
            // The end, or a service that ignores where the page is to begin and answers with the same again.
            if seen.len() == before || total.is_some_and(|total| start as u64 > total) {
                return Ok(());
            }
        }
        Err(Failure::service("too_many"))
    }
}

pub(super) const USERS: &str = "/Users";
pub(super) const GROUPS: &str = "/Groups";

/// Why a service refuses a request (RFC 7644, 3.12), if it is one of the reasons there are.
fn scim_type(refusal: &Value) -> Option<&'static str> {
    const KNOWN: [&str; 9] = [
        "invalidFilter",
        "tooMany",
        "uniqueness",
        "mutability",
        "invalidSyntax",
        "invalidPath",
        "noTarget",
        "invalidValue",
        "invalidVers",
    ];
    let said = resource::text(refusal, "scimType")?;
    KNOWN.into_iter().find(|known| *known == said)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_stays_one_segment() {
        for (id, path) in [
            ("7f", "/Users/7f"),
            ("../Groups/1", "/Users/..%2FGroups%2F1"),
            ("%2e%2e/x", "/Users/%252e%252e%2Fx"),
            ("a?b#c", "/Users/a%3Fb%23c"),
            ("ä\\", "/Users/%C3%A4%5C"),
        ] {
            assert_eq!(Service::one(USERS, id), path);
            let url = url::Url::parse(&format!("https://scim.example.org/v2{path}")).unwrap();
            assert!(url.path().starts_with("/v2/Users/") && url.query().is_none(), "{url}");
        }
    }

    #[test]
    fn only_known_words_are_taken_from_a_refusal() {
        assert_eq!(scim_type(&serde_json::json!({ "scimType": "mutability" })), Some("mutability"));
        assert_eq!(scim_type(&serde_json::json!({ "scimType": "ada@example.org" })), None);
        assert_eq!(scim_type(&serde_json::json!({ "detail": "secret" })), None);
    }
}
