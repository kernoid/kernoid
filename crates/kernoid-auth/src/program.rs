// SPDX-License-Identifier: AGPL-3.0-or-later
//! The program itself at its kernoid, with a service account of its own (kernoid's KPR 0023, 5): a token for its
//! project, fetched again before it runs out, and what kernoid tells programs of their project – who holds which role
//! in it (KPR 0001, 7.9).
//!
//! An administrator makes the service account with a secret and gives it the project's role [`ACCESS_READ_ROLE`], for
//! people's addresses [`ACCESS_EMAIL_ROLE`] too. It needs no permission in the tenant.
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use kernoid_auth::program::{Program, Settings};
//!
//! let settings: Settings = serde_json::from_str(&std::fs::read_to_string("program.json")?)?;
//! let program = Program::new(settings)?;
//! for member in program.access(1000).await? {
//!     let roles: Vec<&str> = member.roles.iter().map(|held| held.role.as_str()).collect();
//!     println!("{} ({:?}): {}", member.display_name, member.kind, roles.join(", "));
//! }
//! # Ok(()) }
//! ```

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use kernoid_http::{Client, Kind, Response, Status};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::sync::Mutex;
use url::Url;

use crate::{
    outbound::{self, check_url},
    provider::{self, ExternalError},
};

/// The project role that lets a service account read who holds roles in the project.
pub const ACCESS_READ_ROLE: &str = "kernoid.access.read";
/// The project role that adds people's email addresses; by itself it allows nothing.
pub const ACCESS_EMAIL_ROLE: &str = "kernoid.access.email";

/// A new token is fetched this long before the old one runs out.
const RENEW_BEFORE: Duration = Duration::from_secs(60);
/// Members asked for at once.
const PAGE: usize = 200;
/// The largest answer read.
const MAX_ANSWER: usize = 8 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ProgramError {
    /// kernoid did not answer, or something unexpected.
    #[error(transparent)]
    Kernoid(#[from] ExternalError),
    /// kernoid gives no token: the service account, its secret or the project is not right, or it is deactivated.
    #[error("kernoid gives the service account no token: {0}")]
    Credentials(String),
    /// The service account was not given the role it needs.
    #[error("the service account was not given the role {ACCESS_READ_ROLE} in the project")]
    NotAllowed,
    /// More accounts hold roles than the caller wants to take.
    #[error("more than {0} accounts hold roles in the project")]
    TooMany(usize),
    #[error("the settings are not valid: {0}")]
    Settings(String),
}

type Result<T> = std::result::Result<T, ProgramError>;

/// Who the program is at its kernoid.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The kernoid, e.g. `https://id.example.org`.
    pub issuer: String,
    /// The service account's id.
    pub client_id: String,
    /// One of its secrets (`kss1.…`).
    pub client_secret: String,
    /// The program's project.
    pub project: String,
    /// As in [`relying::Settings`](crate::relying::Settings::allow_private).
    #[serde(default)]
    pub allow_private: bool,
    /// As in [`relying::Settings`](crate::relying::Settings::trust_proxy).
    #[serde(default)]
    pub trust_proxy: bool,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("project", &self.project)
            .field("allow_private", &self.allow_private)
            .field("trust_proxy", &self.trust_proxy)
            .finish_non_exhaustive()
    }
}

/// An account that holds roles in the program's project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// The account's id: the `subject` of its logins.
    pub id: String,
    pub kind: MemberKind,
    pub display_name: String,
    /// Whether it may log in now; one that is deactivated keeps its roles.
    pub active: bool,
    /// The address a login gives; `None` without the role [`ACCESS_EMAIL_ROLE`], and if there is none.
    #[serde(default)]
    pub email: Option<String>,
    /// Its roles in the project, by key – those with which programs act at kernoid, too.
    pub roles: Vec<HeldRole>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MemberKind {
    Person,
    Service,
    /// A kind this version does not know.
    #[serde(other)]
    Other,
}

/// A role an account holds, and where it has it from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldRole {
    pub role: String,
    /// Given to the account itself.
    pub direct: bool,
    /// The groups through which the account has it.
    #[serde(default)]
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize)]
struct Page {
    items: Vec<Member>,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize)]
struct Issued {
    access_token: String,
    expires_in: u64,
}

/// The program at its kernoid. Cheap to clone; clones share the token.
#[derive(Clone)]
pub struct Program {
    settings: Arc<Settings>,
    client: Client,
    token: Arc<Mutex<Option<(String, Instant)>>>,
}

impl std::fmt::Debug for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Program").field("settings", &self.settings).finish_non_exhaustive()
    }
}

fn unreachable(error: kernoid_http::Error) -> ProgramError {
    ExternalError::Unreachable(error.to_string()).into()
}

async fn read<T: DeserializeOwned>(response: Response) -> Result<T> {
    response.json(MAX_ANSWER).await.map_err(|error| match error.kind() {
        Kind::TooLarge | Kind::Decode => ExternalError::Invalid(error.to_string()).into(),
        _ => unreachable(error),
    })
}

impl Program {
    pub fn new(settings: Settings) -> Result<Self> {
        let issuer = Url::parse(&settings.issuer).map_err(|e| ProgramError::Settings(format!("issuer: {e}")))?;
        check_url(&issuer, settings.allow_private).map_err(|e| ProgramError::Settings(format!("issuer: {e}")))?;
        let client = outbound::client(outbound::Reach {
            allow_private: settings.allow_private,
            trust_proxy: settings.trust_proxy,
        });
        Ok(Self { settings: Arc::new(settings), client, token: Arc::default() })
    }

    /// The program's token for its project: the one it has, unless it runs out soon or kernoid did not take `refused`.
    async fn token(&self, refused: Option<&str>) -> Result<String> {
        let mut held = self.token.lock().await;
        if let Some((token, until)) = &*held
            && Some(token.as_str()) != refused
            && Instant::now() + RENEW_BEFORE < *until
        {
            return Ok(token.clone());
        }
        let Settings { issuer, client_id, client_secret, project, allow_private, .. } = &*self.settings;
        let metadata = provider::discover(&self.client, issuer, *allow_private).await?;
        let scope = format!("urn:kernoid:project:id:{project}");
        let asked = Instant::now();
        let response = self
            .client
            .post(&metadata.token_endpoint)
            .basic_auth(client_id, client_secret)
            .form(&[("grant_type", "client_credentials"), ("scope", scope.as_str())])
            .send()
            .await
            .map_err(unreachable)?;
        let status = response.status();
        if matches!(status, Status::BAD_REQUEST | Status::UNAUTHORIZED) {
            let answer: serde_json::Value = read(response).await?;
            return Err(ProgramError::Credentials(answer["error"].as_str().unwrap_or("refused").to_owned()));
        }
        if !status.is_success() {
            return Err(ExternalError::Refused(format!("the token endpoint answered {status}")).into());
        }
        let issued: Issued = read(response).await?;
        *held = Some((issued.access_token.clone(), asked + Duration::from_secs(issued.expires_in)));
        Ok(issued.access_token)
    }

    async fn page(&self, url: &Url) -> Result<Page> {
        let mut token = self.token(None).await?;
        let mut again = true;
        loop {
            let response = self.client.get(url.clone()).bearer_auth(&token).send().await.map_err(unreachable)?;
            match response.status() {
                // The account or its secret changed meanwhile, or kernoid's keys: once more with a new token.
                Status::UNAUTHORIZED if again => {
                    again = false;
                    token = self.token(Some(&token)).await?;
                }
                Status::FORBIDDEN => return Err(ProgramError::NotAllowed),
                status if status.is_success() => return read(response).await,
                status => return Err(ExternalError::Refused(format!("the list of access answered {status}")).into()),
            }
        }
    }

    /// Everybody who holds a role in the program's project, as it is now: people and service accounts – this one, too –
    /// of the service account's tenant, in the order of their ids. Refused if they are more than `most`: part of a list
    /// of who has access would look like all of it. A program asks when somebody looks, not at each request.
    pub async fn access(&self, most: usize) -> Result<Vec<Member>> {
        let base = format!("{}/v1/program/access", self.settings.issuer.trim_end_matches('/'));
        let base = Url::parse(&base).map_err(|e| ProgramError::Settings(format!("issuer: {e}")))?;
        let mut members: Vec<Member> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut url = base.clone();
            url.query_pairs_mut().append_pair("limit", &PAGE.to_string());
            if let Some(cursor) = &cursor {
                url.query_pairs_mut().append_pair("cursor", cursor);
            }
            let page = self.page(&url).await?;
            if page.items.is_empty() && page.next.is_some() {
                return Err(ExternalError::Invalid("an empty page that is not the last".into()).into());
            }
            members.extend(page.items);
            if members.len() > most {
                return Err(ProgramError::TooMany(most));
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => return Ok(members),
            }
        }
    }
}
