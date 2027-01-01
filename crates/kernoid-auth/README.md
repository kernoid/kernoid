<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# kernoid-auth

Logging in with [kernoid](https://kernoid.dev) – or any OpenID provider – for the server of another program
([KPR 0008](https://github.com/kernoid/kernoid/blob/main/kpr/0008-suite-and-building-blocks.md)). The program is a relying party of OpenID Connect:

- **Login** with the authorization code flow and PKCE, the ID token checked against the provider's keys
  (`relying::RelyingParty`).
- **Who logged in** as a `Principal`: the subject, and with kernoid its tenant (`urn:kernoid:tenant`) and its roles in
  the program's project (`urn:kernoid:project:roles`); another provider's roles through a claim the program names.
- **Sessions** of the program's own behind a trait (`sessions::Sessions`; `MemorySessions` for one process,
  `DbSessions` in the program's PostgreSQL or, with the feature `sqlite`, SQLite – `sessions::migrate` makes its table), ended by the provider's **back-channel logout**.
  Roles are those of the login; `Auth::with_lifetime` says how long a session lasts.
- **Access tokens** of the program's apps (JWT, RFC 9068) checked without asking the provider; tokens of kernoid's
  service accounts – software acting on its own, through the client credentials grant – with `verify_service_token`. `web::Authenticated` refuses service accounts (`403`) unless
  the program lets them in (`Auth::with_service_accounts`, `Principal::service`).
- **Who has access:** with a service account holding the project role `kernoid.access.read`, `program::Program` reads
  who holds which role in the program's project, and fetches and renews the token for it.
- On **axum** (feature `axum`, on by default): the routes `/auth/login`, `/auth/callback`, `/auth/logout` and
  `/auth/backchannel-logout`, and the extractor `web::Authenticated`. The session cookie is HttpOnly and
  `SameSite=Lax`; requests that change something with it need the header `kernoid-csrf` and the program's origin. A login that
  is cancelled or fails ends at `Auth::with_after_failure`, or on a plain page.

```rust,no_run
use std::sync::Arc;

use axum::{Router, routing::get};
use kernoid_auth::{
    relying::{RelyingParty, Settings},
    sessions::{self, DbSessions, kernoid_db::Db},
    web::{Auth, Authenticated},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings: Settings = serde_json::from_str(&std::fs::read_to_string("login.json")?)?;
    let db = Db::from(sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?);
    sessions::migrate(&db).await?; // makes the table of the sessions, as its owner
    let auth = Auth::new(RelyingParty::new(settings)?, Arc::new(DbSessions::new(db)));
    let app = Router::new()
        .route("/me", get(|Authenticated(who): Authenticated| async move { who.subject }))
        .merge(Auth::routes())
        .with_state(auth);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:8112").await?, app).await?;
    Ok(())
}
```

`login.json` holds `issuer`, `client_id`, `client_secret` and `redirect_uri` (`https://<program>/auth/callback`). The whole
way is in [Building on kernoid](https://kernoid.dev/building-on-kernoid/).

Requests to the provider go only to HTTPS and public addresses unless `allow_private` is set (a provider in the
program's own network, or development). A server that reaches the internet only through a proxy (`HTTPS_PROXY`) sets
`trust_proxy`: the proxy then has to refuse names that lead to addresses which are not public.

AGPL-3.0-or-later, like kernoid's server: only servers use it. Apps log in with `kernoid-client` (MIT).
