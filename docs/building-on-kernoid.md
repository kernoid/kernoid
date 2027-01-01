---
title: Building on kernoid
nav_order: 8.7
permalink: /building-on-kernoid/
---

# Building on kernoid

kernoid is the core of a suite ([KPR 0008](https://github.com/kernoid/kernoid/blob/main/kpr/0008-suite-and-building-blocks.md)):
other programs take accounts and logins from it instead of building their own, and an installation runs only the
parts it needs.

## Only what is needed

`[services]` switches mail, calendars and files off for an installation ([Configuration]({{ '/configuration/' | relative_url }})).
**Identity alone** – accounts, logins with passkeys and second factors, single sign-on with an organisation's
provider, OpenID Connect and SAML for applications, SCIM, the administration – needs nothing but PostgreSQL:

```toml
[services]
mail = false
calendars = false
files = false

[blob]
kind = "database"
```

`GET /v1/services` tells apps and other servers what an installation runs.

## Beside kernoid: `kernoid-auth`

A program's server logs in with a kernoid – or any OpenID provider – through the crate `kernoid-auth` (AGPL, on
crates.io). Register the program as an application of a project in kernoid (its redirect URI
`https://<program>/auth/callback`, back-channel logout `https://<program>/auth/backchannel-logout`); the project's
roles become the program's roles.

```toml
[dependencies]
axum = "0.8"
kernoid-auth = "0.14.1"          # with the feature sqlite, sessions in SQLite, too
sqlx = { version = "0.9", features = ["postgres", "runtime-tokio"] }
tokio = { version = "1", features = ["macros", "net", "rt-multi-thread"] }
toml = "1"
tracing-subscriber = "0.3"
```

`login.toml` is what kernoid gave the application:

```toml
issuer = "https://id.example.org"
client_id = "…"
client_secret = "…"
redirect_uri = "https://music.example.org/auth/callback"
```

```rust
use std::sync::Arc;

use axum::{Router, routing::get};
use kernoid_auth::{
    relying::{RelyingParty, Settings},
    sessions::{self, DbSessions, kernoid_db::Db},
    web::{Auth, Authenticated},
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init(); // the program's log
    let settings: Settings = toml::from_str(&std::fs::read_to_string("login.toml")?)?;
    let db = Db::from(sqlx::PgPool::connect(&std::env::var("DATABASE_URL")?).await?);
    sessions::migrate(&db).await?; // makes the table of the sessions, as its owner
    let auth = Auth::new(RelyingParty::new(settings)?, Arc::new(DbSessions::new(db)))
        .with_after_logout("https://music.example.org/goodbye")
        .with_after_failure("/welcome");
    let app = Router::new()
        .route("/library", get(library))
        .route("/welcome", get(|| async { "Log in at /auth/login?next=/library" }))
        .merge(Auth::routes())
        .with_state(auth);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:8112").await?, app).await?;
    Ok(())
}

async fn library(Authenticated(who): Authenticated) -> &'static str {
    if who.has_role("librarian") { "all of it" } else { "your parts" }
}
```

A web app sends the browser to `/auth/login?next=/library`; kernoid's login does the rest. `next` only leads to paths of
the program itself. Requests with the session cookie that change something carry the header `kernoid-csrf`. The
program's apps send kernoid's access tokens as `Authorization: Bearer` (for an application with JWT access tokens).

**Who it is.** `Principal::email` is there only if the provider says that the address is verified: know people by
their subject, not by their address. The roles of a session are those of its login. One given or taken away in kernoid
counts from the next login on – a session lasts 8 hours, `Auth::with_lifetime` makes it shorter –, and in an access
token until it expires, after an hour. To end it at once, end the account's sessions in kernoid (an administrator, on
the account's page or with the API): the back-channel logout ends those of the program within seconds.

**Service accounts** – software with a token of its own ([Service accounts]({{ '/login/' | relative_url }}#service-accounts)) –
get `403` from `Authenticated`: every one of the tenant can have a token for the project, also without a role.
`Auth::with_service_accounts` lets them in; `Principal::service` then says that it is one, and the roles what it may do.

**Where the sessions are.** `DbSessions` keeps them in the program's PostgreSQL or, with the feature `sqlite`, SQLite;
`MemorySessions` in the process, gone with it. A store of your own implements `Sessions`; what cannot be read or
written is `Unavailable`, and the request is answered `503` – nobody is logged out by a database that is down. In the
same way a request with an access token gets `502` while the provider's keys cannot be fetched, and `401` only if the
token is not good.

**When a login comes to nothing** – cancelled, not allowed to use the program, too late –, people go to
`with_after_failure`, a path of the program or a URL, with the reason as `error`: `access_denied`, `invalid_request`,
`temporarily_unavailable`, or another word of the provider. The page offers the login again, but does not start it by
itself. Without it, browsers get a plain page in English that says what happened, other clients JSON.

**Logging out.** After `POST /auth/logout` the web app sends the browser to the `next` of the answer, which ends the login
at the provider too; `with_after_logout` says where it goes from there – register that address with the application
(`post_logout_redirect_uris`). Without it, people stay on the provider's page.

**In development** kernoid and the program are on this machine or in its network, without TLS. Both sides refuse that
until they are told: `allow_private = true` in `login.toml` lets the program use a provider and a `redirect_uri` over plain
HTTP and at private addresses, and `outbound.allow_private_networks = true` in kernoid's
[configuration]({{ '/configuration/' | relative_url }}) lets kernoid reach the program's back-channel logout there. Neither belongs on
the internet.

This is the way for a **suite**: one kernoid, many programs, one login.

## kernoid built in

A program that runs on its own can build kernoid's identity into its process instead – `kernoid-server` without
its default features compiles nothing of mail, calendars or files. kernoid's crates are on crates.io:

```toml
[dependencies]
axum = "0.8"
kernoid-config = "0.14.1"
kernoid-server = { version = "0.14.1", default-features = false }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }
tokio-util = "0.7"               # CancellationToken, which ends it
tracing-subscriber = "0.3"
```

kernoid's crates carry their checked queries (sqlx's offline data) and read the database of their own build from
`KERNOID_DATABASE_URL`, not `DATABASE_URL` – a program that sets `DATABASE_URL` for its own queries builds kernoid's
crates from the offline data, untouched.

```rust
use std::path::Path;

use axum::{
    Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    routing::{get, post},
};
use kernoid_config::Config;
use kernoid_server::embedded::{Embedded, Program, Session};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init(); // the program's log
    let config = Config::load(Some(Path::new("kernoid.toml")))?; // and KERNOID__… variables
    let shutdown = CancellationToken::new();
    let program = Program::new().without_personal_data(); // or .holder(…): what it keeps about people
    let kernoid = Embedded::start_with(config, program, shutdown.clone()).await?; // migrates, starts the worker
    let routes = Router::new()
        .route("/music/me", get(|session: Session| async move { session.account.display_name }))
        .with_state(kernoid.state().clone());
    let recordings = Router::new()
        .route("/music/recordings", post(record))
        .layer(DefaultBodyLimit::max(256 * 1024 * 1024))
        .with_state(kernoid.state().clone());
    let app = kernoid.router_with(routes, recordings); // kernoid's routes and the program's, one origin
    let stop = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        stop.cancel();
    });
    kernoid.serve(app, shutdown).await?; // on http.listen – or a listener of the program's own
    Ok(())
}

/// Takes the session before the body: without a login, nothing large is read.
async fn record(session: Session, recording: Bytes) -> String {
    format!("{} bytes of {}", recording.len(), session.account.display_name)
}
```

`kernoid.toml` is kernoid's own [configuration]({{ '/configuration/' | relative_url }}); `KERNOID__…` variables override it,
as they do for `kernoid` itself, and a program with its configuration elsewhere hands its text to `Config::from_sources`:

```toml
[http]
listen = "127.0.0.1:8112"

[services]
mail = false
calendars = false
files = false

[database]
url = "postgres://music@localhost/music"           # the role the program runs with
migrate_url = "postgres://music_owner@localhost/music"
schema = "kernoid"                                 # CREATE SCHEMA kernoid AUTHORIZATION music_owner

[blob]
kind = "database"

[encryption]
main_key = "…"                                      # openssl rand -hex 32; keep it safe
```

**The first instance**, its tenant and its administrator are made by the program `kernoid` of the same version, from
its image or crates.io, with the same file – once the program has started and made the tables:

```sh
kernoid --config kernoid.toml bootstrap --host music.example.org --domain example.org --administrator ada@example.org
```

It prints a link with which the administrator sets a password. The same command line does everything else an operator does
([CLI]({{ '/cli/' | relative_url }})). A program can also make them itself: `kernoid.state().identity` has `add_instance`,
`add_tenant` and `add_account`.

`Program` is what the program gives kernoid; everything in it is optional:

- **`holder`** – what the program keeps about people, as a `Holder` for each of its stores ([Privacy and
  retention](#privacy-and-retention)); **`without_personal_data`** if it keeps nothing. With one of the two, kernoid's privacy
  runs over its own data and the program's: people ask for their export or erasure in kernoid's account page and API,
  deleted accounts and tenants are erased for good. Without either – as with `Embedded::start` – privacy is off, its API
  answers `404` and nothing deleted is erased for good, for kernoid cannot know what it would leave out; a line in the log says so.
- **`jobs`** – handlers of the program's own jobs, in the same worker ([Jobs, schedules and
  runners](#jobs-schedules-and-runners)); it adds them through `Embedded::queue`.
- **`brand`** – its name, logo and accent colour, in place of kernoid's ([The program's brand](#the-programs-brand)).

`Embedded::router` holds every request to 2 MiB and 30 seconds. What is larger or takes longer goes into the second
argument of **`router_with`**: these routes have all the other layers – the client's address, request ids, metrics, panics
answered, the limit of requests without a login – and the bounds the program sets on them, with
`DefaultBodyLimit` or tower-http's `RequestBodyLimitLayer` and `TimeoutLayer`. Requests without credentials stay at 2 MiB
and 30 seconds there, too. Whether credentials are right only the handler knows: let it take `Session` before the body.

With **`[http.acme]`** kernoid orders and renews the certificates of the instances' domains and answers the CA on
`http.acme.http_listen` (port 80). `Embedded::serve` serves with them on `http.listen`; a listener of the program's own
takes them from `Embedded::certificates`:
`kernoid_runtime::serve::https(|builder| Ok(builder.with_cert_resolver(certificates)))`.

kernoid's tables go into a schema of their own in the program's database (`database.schema = "kernoid"`; create the
schema, owned by the role of `migrate_url`, before the first start). kernoid's paths – `/login`, `/app`, `/v1`,
`/graphql`, `/oauth/v2`, `/oidc/v1`, `/idp`, `/scim/v2`, `/.well-known/…` – are kernoid's; the program's are others.
**`/`** is the program's as soon as one of its two routers has a route for it; without one, it leads to `/app/`.
`Session` refuses a login that still has to pass a second factor (`401`, `mfa-required`).
`Session::has_project_role` checks the program's roles. A program that builds kernoid in is AGPL-3.0 as a whole
([KPR 0008](https://github.com/kernoid/kernoid/blob/main/kpr/0008-suite-and-building-blocks.md), 11).

### What the administration allows

A program keeps to the [rules]({{ '/administration/' | relative_url }}#rules) of the tenant instead of having settings of its
own – and adds its own, which administrators then find beside kernoid's, with the same levels, audit log and notices
([KPR 0027](https://github.com/kernoid/kernoid/blob/main/kpr/0027-policies.md), 7):

- **Declare** with `embedded::Program::policies("todo", vec![…])`: each a `kernoid_core::policy::Declaration` – name
  (`todo.boards`), kind, which says what is stricter, default, levels, title and a sentence about it by language.
- **Ask** with `Embedded::policies().at(tenant, place)`: `get` for kernoid's rules, `of` for a declaration of the program's,
  `links` for what a public link may do. `Policies::changes` tells when to ask again.
- **Links of the program's own** go through `kernoid_core::policy::links`: `admit` when one is made, `open` each time it is
  opened – by the server that serves it, as a device that was offline may not have known the newest rule. Which files a
  browser may show says `kernoid_core::media::MediaType`: `read` the stored type, decide by `shown`, and send what it writes
  as the `Content-Type` – never the stored text.

A program beside kernoid does the same over HTTP, with a service account that holds the project role `policies`:
`PUT /v1/policies/declarations`, and `GET /v1/policies/effective?tenant=<id>&place=<place>`, whose `ETag` with
`If-None-Match` and `wait=25` answers as soon as something changed. Without kernoid's accounts there is still
`kernoid_core::policy` (feature `policy`): `Declaration::resolve` with the program's own levels.

### The program's brand

People log in to the program, not to kernoid. With a brand, they see the program's:

```rust
use kernoid_server::embedded::{Brand, Program};

let brand = Brand::new("Music School")?
    .logo(include_bytes!("logo-on-light.svg").as_slice(), include_bytes!("logo-on-dark.svg").as_slice())?
    .icon(include_bytes!("icon-512.png").as_slice())?
    .accent("#8a1c4a", "#f29bbf")?; // on light, on dark
let program = Program::new().without_personal_data().brand(brand);
```

Only the name is needed; without a brand, everything is kernoid's as before. The brand is on the login UI – logging in, a new
password, one-time links and invitations, registering, second factors, devices, logging out –, on the account page and the
rest of the web app, on links to files, and in mail. An administrator sees it there, too; the texts of the administration
go on naming kernoid where they are about it (its command line, its keys).

- **The logo** is an SVG or a PNG of at most 256 KiB, one for a light and one for a dark ground; without it, the name stands
  there. kernoid serves it from the program's own origin below `/login/brand/` and shows it only as an image, where an SVG
  runs no script; opened by its address, it is in a sandbox that allows nothing. The pages keep their
  Content-Security-Policy.
- **The icon** is square, for the browser's tab and – as a PNG – for a phone's home screen and notifications. Without it, the
  tab has the logo.
- **The accent** is written `#rrggbb`, once for light and once for dark. `Brand::accent` refuses a colour whose contrast with the
  page is below 4.5:1 (WCAG 2.2, 1.4.3) and says what it is; hardly any colour passes on both.
- **Mail** – codes, links for a password, notices – has the name as its sender's and in its text, and is HTML beside the plain
  text, with links in the accent for light. The logo is part of the message if the one for light is a PNG; mail programs show
  no SVG, so the name stands there instead. The address stays `mail.notification_from`.

What an authenticator app and a passkey are called by is the instance's name (`identity.add_instance`), not the brand's.

### From built in to a kernoid of its own

When a program's identity should serve more than the program – a suite, other programs logging in –, its schema
becomes a kernoid of its own. The accounts, their passwords, second factors and sessions move with it; an account keeps
its id, which is the subject (`sub`) the program sees through `kernoid-auth` as well. The steps (checked by
`scripts/profile-check.sh`):

1. Stop the program. Dump kernoid's schema – nothing of the program's –:
   `pg_dump --schema=kernoid --no-owner --no-privileges <program's database> > kernoid.sql`.
2. Create the new kernoid's database and its two roles ([Operations]({{ '/operations/' | relative_url }})), restore the dump as the owner,
   and configure the kernoid with `database.schema = "kernoid"` and **the program's `encryption.main_key`** (it wraps
   the tenant keys and the signing keys). Keep `[blob] kind = "database"`: the pictures of the accounts are in
   `blob_objects` (OPEN: moving them into object storage).
3. `kernoid migrate` – it brings the schema to the new kernoid's version and grants the runtime role.
4. Give the instance its new host: `kernoid instance add-domain <INSTANCE> <HOST>`, then
   `kernoid instance set-primary <INSTANCE> <HOST>` – the issuer is built from it. Passkeys are bound to the instance's RP ID: set it with
   `kernoid instance set-passkey-rp-id` to the domain they were made for, where the new host is below it; otherwise
   accounts add their passkeys again.
5. In kernoid, register the program as an application of its project (`kernoid app add`, redirect URI
   `https://<program>/auth/callback`), and in the program, replace `Embedded` by `kernoid-auth` with that client and
   the new issuer. Sessions of the program's own end: people log in once more, at the new kernoid.
6. Once the program runs against the new kernoid, drop the schema from the program's database.

## Spaces, end to end

kernoid's foundation ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)) keeps data that
only its members read: a **space** is a log of events and originals, encrypted on the devices, merged by union, and
synchronised through a **relay** that checks signatures and the space's roster but never sees content. The crates are in
kernoid's kit, under MIT, for apps of any licence: `kernoid-core`, `-blob`, `-crypt` and `-spaces` (a device's
spaces: their store in SQLite and their synchronisation through a relay; with the features `vault` and `collections`, vaults and calendars,
contacts and tasks on spaces).

```toml
[dependencies]
kernoid-crypt = "0.14.1"
kernoid-spaces = "0.14.1"
serde_json = "1"
```

```rust
use kernoid_crypt::Domain;
use kernoid_spaces::{store::Store, streams::Streams};
use serde_json::json;

// The program's own: its keys open nothing of another program's, and the relay knows it by its scheme.
const NOTES: Domain = Domain { label: "notes/crypt", scheme: "notes" };

// Ann's laptop founds a space at `relay`, https://id.example.org/relay/notes, with her account's `token`.
let mut ann = Streams::open(NOTES, "laptop".parse()?, Store::open(&dir.join("ann.db"))?);
let (space, code) = ann.found(relay, token, Some("Laptop"), Some("Ann"))?;
println!("Write this down, it brings you back when every device is lost: {code}");
let notes = ann.space_stream(&space)?; // the stream every member reads
ann.write(&space, &notes, &json!({ "kind": "note", "title": "Buy milk" }))?;
let invitation = ann.invite(&space, true)?; // a link for one new person; how it gets there is the program's matter

// Ben's phone asks to come in, and waits until a device that may let him in is there. Keep the space's id.
let mut ben = Streams::open(NOTES, "phone".parse()?, Store::open(&dir.join("ben.db"))?);
let joined = ben.join(&invitation, Some("Phone"), Some("Ben"))?;
ann.sync(&space)?; // lets him in
let report = ben.sync(&joined)?; // brings what is there
assert!(!report.waiting);
ben.write(&joined, &notes, &json!({ "kind": "note", "title": "Bought" }))?;

// Both read the same, in the same order.
ann.sync(&space)?;
let log = ann.log(&space, &notes)?.shown;
let titles: Vec<String> = log.ordered().iter().map(|(_, event)| event.members["title"].to_string()).collect();
```

`log` also has `held_back`: events dated more than a day ahead, by a wrong clock for instance, which are not shown until
their time has come. `report.ahead` names them after each `sync`. Tell your users, or they think entries are lost.

These calls wait for the relay: in an async program they run on a blocking thread (`spawn_blocking`). The program's
scheme, here `notes`, has to be among the relay's `relay.domains`.

**Which token founds a space.** The relay has to know who founds. kernoid's takes the `token` of an account whose
tenant has the relay: a session, or an access token with the scope `urn:kernoid:data`. One with `openid` alone or with
a part of the data (`urn:kernoid:data:tasks`) is answered `401`, and so is an app password. Only founding needs it –
devices that take part are known by the space's roster –, and on a relay open for a tenant `None` will do.

A space of streams lives on the device
first – `Streams::found_local` – and goes to a relay later with `Streams::publish`; what is written offline waits in an
outbox until `sync`.

Devices that reach each other need **no relay**: with the feature `peer`, `Streams::found_among_peers` founds a space its devices
exchange directly, `Streams::invite_among_peers` lets others in, and `kernoid_spaces::peer::PeerNode` listens, dials
configured addresses and keeps everything in step while the program works with the streams (`PeerNode::with`). Originals come
when they are asked for (`PeerNode::want`). Such a space stays without a relay, and has no groups. Folders on it:
[Folders without a server]({{ '/peer-sync/' | relative_url }}).

With `services.relay = true` a kernoid is that relay, below `/relay/<program>/v2/` – `<program>` is the scheme of the
program's signed requests, allowed by `relay.domains`. Spaces are founded by accounts of the installation
(`Streams::found` or `Streams::publish` with the account's token, as above), or by anyone on a relay open for a tenant
(`relay.open_for_tenant`). A tenant's administrators see its spaces – who founded them, how large they are, never what
is in them – and remove them: `GET /v1/relay/spaces`, `DELETE /v1/relay/spaces/{space}`, in GraphQL `relaySpaces` and
`removeRelaySpace`, on the command line `kernoid relay spaces` and `kernoid relay remove`. A relay and nothing else is
`[services]` with only `relay = true` – with `[blob] kind = "database"` it needs no object storage
(`deploy/compose/relay.yaml`).

A program can also be **a relay itself**, without kernoid and its accounts: `kernoid_relay::Relay::alone(db, &domains, open_for,
founders)` in a database of its own – PostgreSQL or, with the crate's feature `sqlite`, one file of SQLite –, whose tables
`kernoid_relay::migrate(&db)` makes; `kernoid_relay::router(relay)` is served by the program, over TLS. `Founders` says who may found
a space, and `with_quota` limits what a tenant's take. All originals are in that database, so such a relay is for few people and
one machine; it knows no accounts, no vaults of kernoid's file store and no administration but the crate's functions.
`default-features = false` leaves out what only a relay inside kernoid needs. Before a relay on the internet belongs what one
address may ask ([Serving on the internet](#serving-on-the-internet)).

The **tests of a program** need no relay beside them: with the feature `testing` they start one in their own process, in memory.
`kernoid_relay::testing::start("example")` gives the address for `Streams::found`, where anyone founds a space of that scheme;
`start_with_key("example", "a key")` is one where only the holder of the key does. The crate is AGPL, so it belongs in
`[dev-dependencies]`:

```toml
[dev-dependencies]
kernoid-relay = { version = "0.14.1", default-features = false, features = ["testing"] }
```

With an address in `KERNOID_TEST_RELAY` – scheme and all, `https://kernoid.example.org/relay/example` –, `start` gives that
one instead, to run the same tests against a whole kernoid.

The same is **ready to run**, for those who use the program: `kernoid-relay`, or `kernoid relay-alone`, with founding keys, limits,
backups and TLS – [A relay by itself]({{ '/relay/' | relative_url }}). Everything else the program `kernoid` does needs
PostgreSQL ([KPR 0025](https://github.com/kernoid/kernoid/blob/main/kpr/0025-stores-and-modes.md), 2).

A program's **server can be one more node** of its spaces – a member that holds every key it is given, always online
([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md), 15): `kernoid-relay` with its feature
`node` keeps what a device keeps in the server's database instead – PostgreSQL or, with the feature `sqlite`, SQLite –, and kernoid-spaces' engine runs on it – `Streams::open(domain, device, Node::new(pool, "acme", key, Handle::current())?).as_server()`,
on a blocking thread (`spawn_blocking`); `as_server` marks the node's devices in the roster, so that every member sees that the
server's operator reads what the node is shown. The node's seed, the keys of streams and the events it reads are
sealed under `key`, a secret of the program's; one database holds several nodes by name. Its tables come with kernoid's migrations: a program
that builds kernoid in has them already; any other runs `node::migrate(&Db::from(pool))` as their owner.

Where node and relay are **one process**, the node needs no port to reach it: `node::InProcess::new(relay,
"https://app.example.org", Handle::current())` is a transport for `Streams::with_transport` that hands requests to the relay
directly, by the URL at which the devices reach it – `with_others(default_transport())` for spaces on other relays, too. It is
called where the node is, on a blocking thread, and keeps no worker of the runtime waiting. `node::OnlyInProcess(founder)` as the relay's
`Founders` lets nobody but this process found spaces; devices take part as everywhere.

### Calendars, contacts and tasks in a space

With the feature `collections`, `kernoid_spaces::collections` keeps calendars, task lists and address books in a space
([KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 23): the JSCalendar and
JSContact objects a kernoid serves, end to end encrypted, over a relay, among peers, on one device, offline. With
`streams`, a `&mut Streams`, and a `space` in it:

```rust
use kernoid_spaces::collections::{self, Kind, Properties};

let work = Properties { name: "Work".into(), takes: [Kind::Event, Kind::Task].into(), ..Default::default() };
let work = collections::make(streams, space, None, &work)?;             // for everyone in the space
let done = collections::import(streams, space, &work, collections::from_ics(text)?)?;
assert!(done.refused.is_empty());

let contents = collections::read(streams, space, &work)?;
let week = contents.between(monday, next_monday, &contents.zone());     // what repeats by its instances
let shown = contents.items().next().ok_or("nothing in it")?;
let mut wanted = shown.object.clone();
wanted.insert("title".into(), "Better plans".into());
collections::change(streams, space, &work, shown, wanted)?;             // writes the title, nothing else
```

What is changed is here at once; `streams.sync(space)` takes it to the relay and brings what is new.

Changes made at the same time come together: to different properties both hold; to the same one the last holds, and the
other is in `Item::conflicts` until someone writes the property again or calls `settle`. A change beats a deletion.
**Everyone who sees a collection sees all of it** – there are no private events; what is for some only goes into a
collection made for a person (`make` with one) and shown to others with `Streams::share`. Who may write in the space may
write in all of them.

An async app takes `kernoid_client::collections` (feature `collections`) instead: the calls of `kernoid_client::{calendars,
tasks, contacts}` with the same types, on a space – forms, patches and ids of instances work on both alike. What
is in a collection moves into another one, also of another space (`tasks::move_to`): it is made there before it is
deleted here, and a move that broke off can be made again. A server's calendar or task list goes into a space and back
by copying – `raw_event` or `raw_tasks` on one side, `import` on the other –; the two are not kept in step, and no invitations are sent from a
space.

{: .note }
OPEN: kernoid's own apps do not show the collections of a space yet.

### Signed events, checkpoints and heads

Where events must stay attributable outside a space – after a `git clone`, in an export, forwarded to another space –
a program signs them on their own ([KPR 0013](https://github.com/kernoid/kernoid/blob/main/kpr/0013-signed-events.md)),
with the crates of the kit (MIT):

- `kernoid_crypt::signed::Signed` – `Signed::sign(event, &keys)` with the program's `HybridKeys` (its `Domain`), the
  event written on the device `device_of(keys.verifying())`; `Signed::read(json)` and `verify(domain, &key)` with the
  signer's verifying key, which the object names by its hash (`Signed::key`). The id of a signed event is its event's.
- `kernoid_core::log::checkpoint::Checkpoint` – `Checkpoint::of(&log)`, `check(&log)`, `prove(&log, &id)` and
  `covers(&id, &proof)`, `behind(&log)`; signed as the payload of an event (`payload(head)`, `from_event`).
- A copy that trusts a checkpoint may leave out the events it covers: `Log::prune(&checkpoint)` keeps their ids, and
  the log goes on from the ends of the chains the checkpoint names – after the program's state has taken them in, for
  they cannot be read from that copy again.
- In a space of streams: `Streams::write_signed(space, stream, payload)` and `Streams::signed_events(space, stream)`;
  `Streams::write_head(space, stream)` writes this device's signed head into the stream, `Streams::heads` reads the
  newest of each device and `Streams::behind` names the chains this device is behind on.

### Permissions

The relay enforces three permissions besides reading – `write`, `members`, `purge`
([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md), 6). An invitation gives what the inviting
device chose (`Streams::invite_with`). A device with `members` changes them later for a person, all its devices at
once: `Streams::set_permissions(space, person, &[Permission::Write])` – `&[]` makes the person a reader. The relay
refuses at once what the person's devices send beyond them; what they wrote before stays theirs.

`Streams::invite_until` lets a device in for a time, such as an auditor's: from that second on the relay serves it nothing,
and `Streams::remove_ended`, called by a device with `members`, takes it out of the roster. What it read, it may have kept.
Update the relay and every device of the space first: a relay of 0.10.1 or earlier never lets such a device in, which
only `StreamsReport::not_let_in` says, where it was invited, and a device of 0.10.1 or earlier reads nothing new of the
space until it is updated.

**Asking before somebody is let in.** Whoever has an invitation comes in with it, also someone it was not meant for. Where that matters, ask
first:

1. `Streams::invite_as(space, &Inviting { new_person: true, permissions: vec![Permission::Write], asks: true, ..Inviting::default() })`
   makes the invitation. Without `permissions` the guest only reads; `lasts` shortens the day the invitation is good for.
2. The guest joins as always. Its program shows `Streams::asked_with(space)` while it waits.
3. After a synchronisation `StreamsReport::asking` names who asks. Show `request` of each in the same form; names are only what a guest
   says of itself. The person compares the two, over the telephone for instance.
4. `Streams::let_in(space, &asking.invitation, &asking.request)` chooses, and the next synchronisation lets that device in, and no other.

Show enough of the number: what is shortened can be made to match, the sooner the shorter it is. `Streams::withdraw` takes an
invitation back. Among peers invitations do not ask.

## Building blocks for programs

Beside identity, mail, files and spaces, kernoid offers what programs otherwise build again and again
([KPR 0008](https://github.com/kernoid/kernoid/blob/main/kpr/0008-suite-and-building-blocks.md)). Each block has a
part in the kit (MIT) – pure rules, the same on a server and a device – and, where a server keeps state, a feature of
the server crate `kernoid-platform` (AGPL) on PostgreSQL – `jobs` on SQLite, too, through the kit's `kernoid-db`, which
other parts follow and which a program may use for its own data. None of them needs kernoid's server: a program takes the
crates it uses.

{: .note }
The building blocks are on crates.io.

### Evidence packages and time stamps

`kernoid-proof` ([KPR 0015](https://github.com/kernoid/kernoid/blob/main/kpr/0015-evidence.md)) dates signed
checkpoints and heads with time stamps of a Time-Stamping Authority (RFC 3161, profile of RFC 5816) – the TSA is the
operator's choice, none is preset – and puts signed events, checkpoints, inclusion proofs, time stamps and attachments
into one file, an **evidence package** (`.kproof`, canonical JSON). Anyone checks a package offline, without a server
or the keys of a space: `kernoid_proof::verify(&package, &trust, now)` in a program, or the program of the same name:

```sh
cargo install kernoid-proof
kernoid-proof verify package.kproof --trust-key sha256:… --trust-tsa tsa-root.pem
```

### Access

`kernoid-access` ([KPR 0016](https://github.com/kernoid/kernoid/blob/main/kpr/0016-access.md)) decides who may do what
to which object: relationships are tuples (`org:acme#owner@user:ada`) with a time they count from and until, and a
program's schema derives permissions from them – unions, intersections, exclusions, relations followed from object to
object, rules about who may give a relation (`granted by`), assertions the schema guarantees. It answers `check`,
`list_objects`, `list_subjects` and `explain`, gives verifiable proofs of a decision and capabilities – links that
carry a right, only ever narrowed, revoked through their tuple. On a device the tuples come from a space's log; on a
server the feature `access` of `kernoid-platform` keeps them in the program's PostgreSQL – or, with the feature `sqlite`,
SQLite –, with their history and revisions:

```rust
kernoid_platform::access::migrate(&Db::from(pool.clone())).await?; // as the owner of the tables
let grants = kernoid_platform::access::Grants::install(pool.clone(), SCHEMA).await?;
let mut tx = pool.begin().await?;
grants.write(&mut tx, &[Change::add(Actor::System, Tuple::parse("org:acme#owner@user:ada")?)]).await?;
tx.commit().await?;
assert!(grants.check(&"user:ada".parse()?, "admin", &"org:acme".parse()?, &At::now()).await?);
```

### Search on the device

`kernoid-search` ([KPR 0017](https://github.com/kernoid/kernoid/blob/main/kpr/0017-search.md)) is full-text search
over what only a device can read – spaces of streams, vaults on spaces (feature `vault`), decrypted mail (feature
`mail`) – with the index in the device's own database (SQLite FTS5), its own word cutting, folding, German and English
stemmers and query language (`rechnung -entwurf kind:file date:2026`). What a person may see stays the program's:
`Index::search_filtered` asks it for every hit – with `kernoid-access`, say.

### Jobs, schedules and runners

[KPR 0018](https://github.com/kernoid/kernoid/blob/main/kpr/0018-jobs.md): `kernoid-jobs` holds cron expressions with
time zones, schedules with a rule for missed runs, backoff, and a queue on devices (SQLite). On a server the feature
`jobs` of `kernoid-platform` is a durable queue in the program's PostgreSQL or – with the feature `sqlite` – SQLite: a job added in the caller's transaction
(`Queue::add`), claimed with leases and heartbeats, retried with backoff, keys (`dedupe`: one waiting job per key; `exclusive`: one at a time),
schedules whose runs happen exactly once however many processes run, a `Worker` with `Handlers`. The program runs
`jobs::migrate(&Db::from(pool))` as the owner of its schema; it makes the tables, the same as the migration in SQL `jobs::MIGRATOR` does. If the
program serves with another role, that one gets its rights from the owner after each migration: `SELECT jobs_grant_runtime('<role>')`
where `MIGRATOR` ran, `kernoid_db::postgres::PostgresDb::grant` otherwise. kernoid's own background work runs on it ([CLI]({{ '/cli/' | relative_url }}):
`kernoid jobs`).

Jobs can also run on other machines: the program mounts the runners' routes (`jobs::runner::router`), and
`kernoid-runner` registers there, claims jobs by long poll and runs them as processes or containers (podman or
docker, without network unless asked). It logs in as a [service account]({{ '/login/' | relative_url }}#service-accounts) holding the
program's project role `runner` (the feature `service-accounts`; the program's application must be confidential, because
the account and its role are looked up by introspection at each request), or with a token the operator hands out:

```sh
kernoid-runner --url https://ci.example.org/queue --issuer https://id.example.org \
  --client-id <service account> --project <project> --secret-file runner.secret --kind process
```

[Runners]({{ '/runners/' | relative_url }}) has the whole program, how a runner is set up, and what a job says.

A job is for whoever has its capabilities – which a runner says of itself. One that only a certain party's machines may
run is bound to their accounts, which the program knows from the login; and what must not lie in the queue, like a secret,
is added at the moment the job is handed out:

```rust
queue.add(&mut tx, NewJob::new("container", payload).requires(["linux-arm64"]).accounts([account_of_the_customer])).await?;

struct Secrets { /* … */ }
impl Handover for Secrets {
    fn hand_over<'a>(&'a self, job: &'a Claimed, to: &'a Recipient) -> BoxFuture<'a, Handed> {
        Box::pin(async move {
            match self.for_job(job, &to.account).await {
                Ok(Some(payload)) => Handed::With(payload), // in this answer only: never stored, never logged
                Ok(None) => Handed::Refuse { reason: "the secret it names was removed".into() }, // failed, until retried
                Err(_) => Handed::Later { reason: "the secrets are not reachable".into(), after: None },
            }
        })
    }
}
let routes = runner::router_with_handover(queue, runners, results, Arc::new(Secrets { /* … */ }), RunnerOptions::default());
```

### Notifications

[KPR 0019](https://github.com/kernoid/kernoid/blob/main/kpr/0019-notifications.md): kernoid keeps one inbox per person
across every program that logs in with it, and delivers by push and mail as the person chose – preferences per
program and kind, collections, quiet hours, mandatory and security kinds, content sealed so that the server cannot
read it. A program declares its kinds and sends notices through kernoid's API with a service account holding its
project role `notify` – see [Notifications]({{ '/notifications/' | relative_url }}#for-programs). The feature `notify`
of `kernoid-platform` is the same engine for a program that builds it in, in PostgreSQL or SQLite: `notify::migrate` makes
its tables. Its `Mailer` and `Pusher` are asked outside any transaction and may be asked twice for one notice, after a
crash; `Notify::deliver_due` every few seconds, or a job queue (`with_jobs`), sends what is due.

A program with kernoid's identity [built in](#kernoid-built-in) has notifications with it. It declares its kinds
at the start and sends in the transaction of what they are about; the accounts read them in kernoid's web app or API:

```rust
let notify = kernoid.notify().expect("services.notifications is on");
notify.declare("music", "Music", &[lesson_moved], true).await?;     // a KindSpec
let mut transaction = kernoid.state().db.begin().await?;
// … move the lesson …
notify.send(&mut transaction, notice).await?;                       // a NewNotice, its recipient an account's id
transaction.commit().await?;
```

Without anything to go with, `notify.send_now(notice)` sends in a transaction of its own.

### Privacy and retention

[KPR 0020](https://github.com/kernoid/kernoid/blob/main/kpr/0020-privacy.md), neutral to any law: which periods and
holds an operator sets is theirs. `kernoid-privacy` holds the rules – **erasable payloads** (personal data in an
append-only or signed log sealed under a key of its subject, erased by destroying the key while the log and its
signatures stay valid), retention periods and holds, requests with their due dates, consents, the `Holder` interface
(inventory, export, erase, restrict) every service and program implements, and export archives (ZIP with a manifest of
every entry). The feature `privacy` of `kernoid-platform` carries them out on a server: subject keys, the event
store's erasure, requests and their flows through the registered holders, records of erasures without personal data,
and the list of erased subjects applied again after a backup is restored. A program without kernoid uses the same in
PostgreSQL or SQLite: `privacy::migrate_alone(&Db::from(pool))` once as the owner, `Privacy::alone(pool, main_keys)`
with its holders and any object storage of `kernoid-blob`, `run_due` on a schedule, `apply_erased_list` before it
serves. Every store of kernoid is
such a holder; the API for it is on the page [Privacy]({{ '/privacy/' | relative_url }}).

A program that **builds kernoid in** gives its holders to `Program::holder`; they are asked after kernoid's own. A subject is
an account: `Subject::owner` is the tenant's id, `Subject::id` the account's. The entries of an export lie below the
holder's name, which has to be the program's own (`lessons/notes.txt`). A holder that fails leaves the request open: it is tried
again, and the request says why. Erasing has to work a second time, for the list of erased subjects is applied again
after a restore. When a tenant is deleted its accounts are erased one by one; what the program keeps of the tenant itself is the
program's to remove. A relay the program runs beside kernoid is a store like the others.

### Serving on the internet

`kernoid_runtime::serve` (feature `serve` of `kernoid-runtime`, in the kit, under MIT) is how kernoid's programs serve HTTP: `listener::serve_within` accepts
connections, plain or over TLS, and bounds how many there are, in all and of one address (`Connections`); `forwarded::layer`
finds the client behind trusted proxies; `certificates` reads files again when they change. **`gate`** bounds what one address
may ask of a program that reads bodies before it knows who sent them:

```rust
use kernoid_runtime::serve::gate::{self, Bodies, Gate};

let small = Bodies { most: 2 * MIB, memory: 64 * MIB, timeout: Duration::from_secs(30) };
let uploads = Bodies { most: 256 * MIB, memory: 1024 * MIB, timeout: Duration::from_secs(15 * 60) };
let gate = Gate::new(50, 200, small)              // 50 requests a second and address, 200 at once
    .with(uploads, |method, path| method == "PUT" && path.starts_with("/files/"));
let app = app
    .layer(middleware::from_fn_with_state(Arc::new(gate), gate::layer))
    .layer(middleware::from_fn_with_state(listener, forwarded::layer));
```

It counts in the memory of its process – `kernoid-relay` uses it –; the limits below are shared by all processes.

`kernoid-runtime` has the rest of what a program needs to run, too, each part a feature: `cli` (its command line), `read` and
`secret` (settings from a TOML file and environment variables), `error` (errors with context) and `logging` (its logs).

### The web app in the program

`kernoid-embed` (MIT, no dependency but axum) puts a built web app into the binary. `build.rs` names the folder, which lies in
the crate so that its package carries it:

```rust
fn main() {
    kernoid_embed::build::folder("web", "web");
}
```

```rust
static WEB: kernoid_embed::Folder = kernoid_embed::folder!("web");

async fn web_app(uri: Uri, headers: HeaderMap) -> Response {
    Web::new(&WEB, "default-src 'self'; frame-ancestors 'none'").answer(uri.path(), &headers)
}
let app = Router::new().nest("/api/v1", api).fallback(web_app);
```

Paths that are no files get `index.html`, missing assets a 404, and a program built without its web app a page that says so.
The [crate's page](https://crates.io/crates/kernoid-embed) has the rest. The web app calls the program's API with the
[client of the TypeScript SDK]({{ '/sdk/' | relative_url }}#an-openapi-client).

### Notifications and the menu bar

`kernoid-desktop` (MIT) shows notifications and an icon with a menu in the menu bar of macOS or the system tray of Windows
and Linux, without GTK or a window toolkit. The menu is a list of items with the program's own messages, and is shown anew
when something changes:

```rust
kernoid_desktop::run(|| {
    let icon = Icon::rgba(36, 36, include_bytes!("icon-36.rgba"))?;
    let view = |login| View {
        tooltip: "example".into(),
        menu: vec![Item::check("Start at login", login, Message::Login), Item::new("Quit", Message::Quit)],
    };
    let tray = Tray::start(Look::new("example", vec![icon]), view(false), move |message| { let _ = sender.send(message); })?;
    // For each message: tray.set(view(…)).
    Ok(())
})?
```

The [crate's README](https://github.com/kernoid/kernoid/blob/main/kit/desktop/README.md) has the rest.

### Limits

[KPR 0021](https://github.com/kernoid/kernoid/blob/main/kpr/0021-limits.md): meters, quotas and rate limits shared by all
processes, the feature `limits` of `kernoid-platform`, in PostgreSQL or SQLite.
