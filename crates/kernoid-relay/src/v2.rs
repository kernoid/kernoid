// SPDX-License-Identifier: AGPL-3.0-or-later
//! The protocol of the relay: streams (KPR 0012). A space has a roster – the one list the relay reads – and streams it
//! knows only by identity: it keeps their records and originals and serves them to whoever shows a token of the
//! stream and signs as a device of the roster; it appends for a device with `write` that shows a write token (or, into
//! a person's stream, a link sealed to the person). Below `/relay/<scheme>/v2/spaces/{space}/`:
//!
//! | Request | |
//! |---|---|
//! | `GET roster?after={seq}` | the roster's records after `seq` – for a device of the space; none for one that waits to join |
//! | `POST roster` | the next record (`201`, `409` when it does not follow, `403` when not valid); record 0 founds the space |
//! | `PUT streams/{stream}` | a new stream with its first generation's token hashes (`write`) – not a person's: those the roster makes |
//! | `POST streams/{stream}/generations` | the next generation's token hashes (`write`, write token of the last one) |
//! | `POST streams/{stream}/records` | a record (`write`, write token – or a sealed link into a person's stream) |
//! | `GET streams/{stream}/records?after=&limit=` | records after a position (read token of a generation) |
//! | `POST follow` | `[{stream, after, read}]` → what is new in each |
//! | `PUT`/`GET streams/{stream}/originals/{hash}` | an original (write / read token) |
//! | `DELETE streams/{stream}` | a stream with what it holds (`purge`, write token) |
//! | `POST requests` / `GET requests` | requests to join – signed by the device that asks / for devices of the space |
//!
//! Tokens travel in `kernoid-read` and `kernoid-write` (base64url); the relay compares their SHA-256. Whatever
//! writes into a stream – a record, an original, its removal – shows the write token of its **latest** generation: a
//! key someone was to lose writes nothing more. A request's signature covers its body and its tokens.

use std::{collections::BTreeMap, time::Instant};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{Extensions, HeaderMap, Method, StatusCode, Uri, header::CONTENT_TYPE},
    middleware::map_response,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use kernoid_core::{Sha256Hash, SpaceId, from_base64url, from_root, to_root};
use kernoid_crypt::{
    Domain,
    stream::{
        Device, Joining, Permission, REQUEST_SKEW, RecordKind, Request, Roster, RosterProblem, RosterRecord, StreamId,
        StreamRecord, parse_request, signed_request, verify_request,
    },
};
use kernoid_db::{
    Changes, Find, Isolation, Object, Row, Tx, Value as Field,
    op::{self, all, any, is},
    transaction,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Code, MAX_BODY, MAX_REQUESTS, QUOTA_USED_UP, REQUEST_LIFETIME, Relay, RelayError,
    around::Place,
    bad, ended, forbidden, full, not_found, now, of_tenant, refused, removed, space_id, space_removed,
    tables::{self, of, of_space, of_stream},
    wrong_token,
};

pub use kernoid_crypt::stream::{READ_HEADER, WRITE_HEADER};
const OLD_TOKEN: &str = "the write token of the latest generation is needed";
/// How many records a page holds at most.
const PAGE: u32 = 1000;
/// How many streams one `follow` may name.
const MAX_FOLLOW: usize = 1000;

/// What one answer holds of records, in bytes – the last of them may go beyond it: a relay does not build answers of any
/// size in its memory, whatever is asked for. The rest is there with the next request (`more`).
const MOST_READ: usize = 64 * 1024 * 1024;
/// How many records are read from the database at once at first; more, while they are small.
const FIRST_READ: u32 = 16;
/// How large the records read at once are to be, in bytes.
const READ_AT_ONCE: usize = 1024 * 1024;

/// What a stream and a generation of one are counted as: whatever is kept counts.
const STREAM_SIZE: i64 = 512;
const GENERATION_SIZE: i64 = 256;
/// What a relay still takes beyond its limits, of the roster and of keys: that somebody can be removed from a
/// space, and its keys changed, when the storage is used up.
const SPARE: i64 = 16 * 1024 * 1024;

/// How many rosters are kept, and how large their records are together, in bytes: beyond either, all are read anew. How
/// large a roster is, is up to who writes it.
const ROSTERS: usize = 1024;
const ROSTERS_SIZE: usize = 64 * 1024 * 1024;

/// Rosters read last, by space, each with the size of its records.
#[derive(Debug, Default)]
pub(crate) struct Rosters {
    known: std::collections::BTreeMap<String, (Roster, usize)>,
    size: usize,
}

impl Rosters {
    fn get(&self, space: &str) -> Option<(Roster, usize)> {
        self.known.get(space).cloned()
    }

    /// Keeps a roster whose records are of `size`, unless it alone is too large.
    fn keep(&mut self, space: &str, roster: Roster, size: usize) {
        self.forget(space);
        if size > ROSTERS_SIZE {
            return;
        }
        if self.known.len() >= ROSTERS || self.size + size > ROSTERS_SIZE {
            self.known.clear();
            self.size = 0;
        }
        self.size += size;
        self.known.insert(space.to_owned(), (roster, size));
    }

    pub(crate) fn forget(&mut self, space: &str) {
        if let Some((_, size)) = self.known.remove(space) {
            self.size -= size;
        }
    }
}

/// The canonical bytes of what is to be stored, unless there are more of them than its table ever takes.
fn canonical(value: &(impl kernoid_core::Object + Serialize), most: usize) -> Result<Vec<u8>, RelayError> {
    let canonical = to_root(value).map_err(|e| bad(e.to_string()))?;
    if canonical.len() > most {
        let text = format!("{} bytes are more than a relay takes of this: {most}", canonical.len());
        return Err(refused(StatusCode::PAYLOAD_TOO_LARGE, text).with(Code::TooLarge));
    }
    Ok(canonical)
}

fn stream_id(text: &str) -> Result<StreamId, RelayError> {
    text.parse().map_err(|_| bad("not the identity of a stream"))
}

/// What may still be written for a tenant: asked before a transaction, kept in it ([`Relay::room`]).
struct Allowance {
    tenant: Uuid,
    /// The tenant's quota in kernoid.
    quota: Option<i64>,
}

fn token_hash(headers: &HeaderMap, header: &str) -> Option<Vec<u8>> {
    let token = from_base64url(headers.get(header)?.to_str().ok()?)?;
    Some(Sha256Hash::of(&token).0.to_vec())
}

impl Relay {
    /// The domain and tenant of a space the relay holds, in the domain the request names.
    async fn held(&self, scheme: &str, space: &SpaceId) -> Result<(Domain, Uuid), RelayError> {
        let domain = self.domain(scheme)?;
        let one = tables::space(space.as_str()).read(&["domain", "tenant_id"]);
        let Some(row) = self.db.get(one).await? else { return Err(self.absent(space).await?) };
        if row.get::<String>("domain")? != scheme {
            return Err(not_found());
        }
        Ok((domain, row.get("tenant_id")?))
    }

    /// What is said of a space that is not here.
    async fn absent(&self, space: &SpaceId) -> Result<RelayError, RelayError> {
        let removed = self.db.get(of("relay_removed_spaces").at([space.as_str()])).await?.is_some();
        Ok(if removed { space_removed() } else { not_found() })
    }

    /// The roster of a space: the one read last, with the records added since – a roster only grows, and a record
    /// checked once stays checked.
    /// `tx` is the transaction the caller holds, if it holds one: then nothing else is asked for.
    async fn roster(&self, tx: Option<&mut Tx<'_>>, domain: Domain, space: &SpaceId) -> Result<Roster, RelayError> {
        let known = self.rosters.lock().expect("no panic while held").get(space.as_str());
        let (mut roster, mut size) = known.unwrap_or_else(|| (Roster::new(domain, space.clone()), 0));
        let known = roster.records().len() as i64;
        let new = of_space("relay_roster", space.as_str()).when(op::at_least("seq", known - 1)).read(&["canonical"]);
        let rows = match tx {
            Some(tx) => tx.find(new).await?,
            None => self.db.find(new).await?,
        };
        // The record before the new ones is the one kept: else the space was removed and founded again meanwhile.
        let mut rows = rows.into_iter();
        if let Some(last) = roster.records().last() {
            let same = match rows.next() {
                Some(row) => row.get::<Vec<u8>>("canonical")? == to_root(last).unwrap_or_default(),
                None => false,
            };
            if !same {
                self.forget(space.as_str());
                return Err(refused(StatusCode::CONFLICT, "the space changed: ask again").with(Code::Again));
            }
        }
        let mut grown = false;
        for row in rows {
            let canonical = row.get::<Vec<u8>>("canonical")?;
            let record: RosterRecord = from_root(&canonical).map_err(|e| bad(e.to_string()))?;
            roster.apply(record).map_err(|e| refused(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            size += canonical.len();
            grown = true;
        }
        if grown {
            self.rosters.lock().expect("no panic while held").keep(space.as_str(), roster.clone(), size);
        }
        Ok(roster)
    }

    /// The device of the roster that signed a request – its method, path, body and tokens –, with `permission` if one
    /// is named.
    #[allow(clippy::too_many_arguments)]
    async fn device(
        &self,
        domain: Domain,
        space: &SpaceId,
        headers: &HeaderMap,
        method: &Method,
        uri: &Uri,
        body: &[u8],
        permission: Option<Permission>,
    ) -> Result<(Roster, Device), RelayError> {
        let header = authorization(headers)?;
        let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
        let roster = self.roster(None, domain, space).await?;
        let token = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        let request =
            Request { method: method.as_str(), path, body, read: token(READ_HEADER), write: token(WRITE_HEADER) };
        let now = now();
        let Some(device) = verify_request(&roster, header, &request, now).cloned() else {
            // The time first: until it is right, nothing can be said about the device.
            return Err(match parse_request(domain, header) {
                Some((id, time, _)) if now.abs_diff(time) <= REQUEST_SKEW && roster.device(&id).is_none() => removed(),
                _ => not_signed(domain, header, now),
            });
        };
        if device.is_over(now) {
            return Err(ended());
        }
        if permission.is_some_and(|p| !device.may(p)) {
            return Err(forbidden("not allowed"));
        }
        if self.deactivated(space, &roster, &device).await? {
            return Err(
                refused(StatusCode::UNAUTHORIZED, "the device's account is deactivated").with(Code::Deactivated)
            );
        }
        Ok((roster, device))
    }

    /// Whether a device's person is an account here that was deactivated, or of a tenant that was (KPR 0012, 9). Only
    /// kernoid's own vaults say whose a person is: its name in the roster is the account's id (KPR 0006, 10).
    async fn deactivated(&self, space: &SpaceId, roster: &Roster, device: &Device) -> Result<bool, RelayError> {
        let name = roster.person(&device.person).and_then(|person| person.name.as_deref());
        let Some(account) = name.and_then(|name| name.parse::<Uuid>().ok()) else { return Ok(false) };
        self.around.deactivated(space.as_str(), account).await
    }

    /// Whether a request is signed by a device that asked to join the space and still waits.
    async fn asked_to_join(
        &self,
        domain: Domain,
        space: &SpaceId,
        headers: &HeaderMap,
        method: &Method,
        uri: &Uri,
    ) -> Result<bool, RelayError> {
        let Some(header) = headers.get("authorization").and_then(|v| v.to_str().ok()) else { return Ok(false) };
        let Some((id, ..)) = parse_request(domain, header) else { return Ok(false) };
        let request = of("relay_requests").at([space.as_str(), &id.hex()]).when(waiting()).read(&["canonical"]);
        let canonical = match self.db.get(request).await? {
            Some(row) => row.get::<Vec<u8>>("canonical")?,
            None => return Ok(false),
        };
        let Ok(joining) = from_root::<Joining>(&canonical) else {
            return Ok(false);
        };
        let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
        let request = Request { method: method.as_str(), path, body: &[], read: None, write: None };
        Ok(signed_request(domain, &joining.device, header, &request, now()))
    }

    /// The generation whose token the request carries in `header`; `generation` must be the latest for a write.
    async fn token(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        headers: &HeaderMap,
        header: &str,
    ) -> Result<i32, RelayError> {
        let hash = token_hash(headers, header).ok_or_else(|| wrong_token("a token of the stream is needed", None))?;
        let field = if header == READ_HEADER { "read_hash" } else { "write_hash" };
        let generation = self.generation_of(space, stream, field, hash).await?;
        generation.ok_or_else(|| wrong_token("not a token of this stream", None))
    }

    /// The generation with this hash of a token.
    async fn generation_of(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        field: &'static str,
        hash: Vec<u8>,
    ) -> Result<Option<i32>, RelayError> {
        let tokens = of_stream("relay_stream_tokens", space.as_str(), stream.as_str()).when(is(field, hash));
        Ok(self.db.first(tokens.read(&["generation"])).await?.map(|row| row.get("generation")).transpose()?)
    }

    /// The latest generation of a stream, if the request carries its write token: what writing into a stream takes.
    /// The token of a generation before it is of a key someone was to lose (KPR 0012, 9).
    async fn latest_token(&self, space: &SpaceId, stream: &StreamId, headers: &HeaderMap) -> Result<i32, RelayError> {
        let shown = self.token(space, stream, headers, WRITE_HEADER).await?;
        let latest = self.latest_generation(space, stream).await?.ok_or_else(not_found)?;
        if shown != latest {
            return Err(wrong_token(OLD_TOKEN, Some(latest)));
        }
        Ok(latest)
    }

    async fn latest_generation(&self, space: &SpaceId, stream: &StreamId) -> Result<Option<i32>, RelayError> {
        let latest = of_stream("relay_stream_tokens", space.as_str(), stream.as_str()).backwards();
        Ok(self.db.first(latest.read(&["generation"])).await?.map(|row| row.get("generation")).transpose()?)
    }

    /// Checks again, once the space is locked, what was checked before the transaction: that the device is still in the
    /// space and still has `permission`. Whoever removes it waits for the lock, or was before.
    async fn still_may(
        &self,
        tx: &mut Tx<'_>,
        domain: Domain,
        space: &SpaceId,
        device: &Device,
        permission: Permission,
    ) -> Result<Roster, RelayError> {
        let roster = self.roster(Some(tx), domain, space).await?;
        let known = roster.device(&device.id).ok_or_else(removed)?;
        if known.is_over(now()) {
            return Err(ended());
        }
        if !known.may(permission) {
            return Err(forbidden("not allowed"));
        }
        Ok(roster)
    }

    /// What may still be written for a tenant.
    async fn allowance(&self, tenant: Uuid) -> Result<Allowance, RelayError> {
        Ok(Allowance { tenant, quota: self.around.quota(tenant).await? })
    }

    /// Refuses `more` bytes in a space without room for them, in the transaction that adds them; `spare` is what is
    /// taken beyond the limits. What others write at the same moment into other spaces of the tenant is not seen.
    async fn room(
        &self,
        tx: &mut Tx<'_>,
        allowance: &Allowance,
        space: &SpaceId,
        more: i64,
        spare: i64,
    ) -> Result<(), RelayError> {
        let limits = self.around.limits().unwrap_or_default();
        if let Some(most) = limits.space {
            let held = tx.get(tables::space(space.as_str()).read(&["bytes"])).await?.ok_or_else(not_found)?;
            if held.get::<i64>("bytes")?.saturating_add(more) > most.saturating_add(spare) {
                return Err(full("the space holds as much as it may on this relay"));
            }
        }
        if limits.tenant.is_none() && allowance.quota.is_none() {
            return Ok(());
        }
        let used = tx.sum(of_tenant(allowance.tenant), "bytes").await?.saturating_add(more);
        if limits.tenant.is_some_and(|most| used > most.saturating_add(spare)) {
            return Err(full("the storage this relay has for spaces is used up"));
        }
        if allowance.quota.is_some_and(|most| used > most.saturating_add(spare)) {
            return Err(full(QUOTA_USED_UP));
        }
        Ok(())
    }

    /// Counts what is neither a record nor an original; the space is locked.
    async fn charge(
        &self,
        tx: &mut Tx<'_>,
        allowance: &Allowance,
        space: &SpaceId,
        stream: Option<&StreamId>,
        size: i64,
        spare: i64,
    ) -> Result<(), RelayError> {
        self.room(tx, allowance, space, size, spare).await?;
        match stream {
            Some(stream) => count_bytes(tx, space, stream, size).await,
            None => {
                tx.change(tables::space(space.as_str()).read(&["bytes"]), Changes::new().add("bytes", size)).await?;
                Ok(())
            }
        }
    }

    /// Refuses the space just added where a relay alone has as many as it may.
    async fn one_more_space(&self, tx: &mut Tx<'_>, tenant: Uuid) -> Result<(), RelayError> {
        let Some(most) = self.around.limits().and_then(|limits| limits.spaces) else { return Ok(()) };
        if tx.count(of_tenant(tenant), most.saturating_add(1)).await? > u64::from(most) {
            return Err(full("this relay holds as many spaces as it may"));
        }
        Ok(())
    }

    /// Records of a stream after `after` that a reader of `generation` gets: those of its generation and before, and
    /// the `generation` record of the next – it learns there is a newer key, nothing more. No more than `left` bytes of
    /// them, which it counts down – but for the last, so that whoever asks goes on.
    async fn records_for(
        &self,
        space: &SpaceId,
        stream: &StreamId,
        generation: i32,
        mut after: i64,
        limit: u32,
        left: &mut usize,
    ) -> Result<(Vec<Value>, bool), RelayError> {
        let mut records = Vec::new();
        let mut at_once = FIRST_READ;
        loop {
            let wanted = (limit - records.len() as u32).min(at_once);
            let readable = any([
                op::at_most("generation", i64::from(generation)),
                all([is("generation", i64::from(generation) + 1), is("kind", "generation")]),
            ]);
            let find = of_stream("relay_stream_records", space.as_str(), stream.as_str())
                .when(op::above("position", after))
                .when(readable)
                .limit(wanted + 1);
            let rows = self.db.find(find.read(&["position", "canonical"])).await?;
            let more = rows.len() > wanted as usize;
            let mut read = 0;
            for row in rows.iter().take(wanted as usize) {
                if *left == 0 {
                    return Ok((records, true));
                }
                let size = row.get::<Vec<u8>>("canonical")?.len();
                read += size;
                *left = left.saturating_sub(size);
                after = row.get::<i64>("position")?;
                records.push(json!({ "position": after, "record": stored(row)? }));
            }
            if !more || records.len() >= limit as usize {
                return Ok((records, more));
            }
            at_once = if read < READ_AT_ONCE { at_once.saturating_mul(4) } else { FIRST_READ };
        }
    }
}

/// What a request is signed with.
fn authorization(headers: &HeaderMap) -> Result<&str, RelayError> {
    let header = headers.get("authorization").and_then(|v| v.to_str().ok());
    header.ok_or_else(|| refused(StatusCode::UNAUTHORIZED, "a signed request is needed"))
}

/// Why a signature is not taken, the device aside: made at another time than the relay's, or not over this request.
fn not_signed(domain: Domain, header: &str, now: u64) -> RelayError {
    match parse_request(domain, header) {
        Some((_, time, _)) if now.abs_diff(time) > REQUEST_SKEW => {
            refused(StatusCode::UNAUTHORIZED, "this device's clock is wrong: not signed at the relay's time")
                .with(Code::Clock { now })
        }
        _ => refused(StatusCode::UNAUTHORIZED, "the signature is not one of this request"),
    }
}

/// Requests to join that are not too old.
fn waiting() -> op::Cond {
    op::at_least("received_at", op::ago(REQUEST_LIFETIME))
}

/// The stored record or request of a row, as JSON.
fn stored(row: &Row) -> Result<Value, RelayError> {
    serde_json::from_slice(&row.get::<Vec<u8>>("canonical")?).map_err(|_| bad("what is stored is not JSON"))
}

/// The keys in object storage of the originals found.
pub(crate) async fn objects(tx: &mut Tx<'_>, originals: Find) -> Result<Vec<String>, kernoid_db::Error> {
    let rows = tx.find(originals.when(op::present("blob")).read(&["blob"])).await?;
    rows.iter().map(|row| row.get("blob")).collect()
}

/// The routes of the protocol.
pub(crate) fn routes() -> Router<Relay> {
    Router::new()
        .route("/relay/{scheme}/v2/spaces/{space}/roster", get(roster).post(add_roster_record))
        .route("/relay/{scheme}/v2/spaces/{space}/streams/{stream}", put(add_stream).delete(remove_stream))
        .route("/relay/{scheme}/v2/spaces/{space}/streams/{stream}/generations", post(add_generation))
        .route("/relay/{scheme}/v2/spaces/{space}/streams/{stream}/records", get(records).post(add_record))
        .route("/relay/{scheme}/v2/spaces/{space}/streams/{stream}/originals/{hash}", get(original).put(add_original))
        .route("/relay/{scheme}/v2/spaces/{space}/follow", post(follow))
        .route("/relay/{scheme}/v2/spaces/{space}/requests", get(requests).post(add_request))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(map_response(say_too_large))
}

/// A body larger than the relay takes is refused in words of the framework: a device must know it from a relay without
/// room, and from what stands before it.
async fn say_too_large(answer: Response) -> Response {
    let ours = answer.headers().get(CONTENT_TYPE).is_some_and(|kind| kind.as_bytes().starts_with(b"application/json"));
    if answer.status() != StatusCode::PAYLOAD_TOO_LARGE || ours {
        return answer;
    }
    let text = format!("length limit exceeded: a request holds at most {MAX_BODY} bytes");
    refused(StatusCode::PAYLOAD_TOO_LARGE, text).with(Code::TooLarge).into_response()
}

#[derive(Debug, Deserialize)]
struct After {
    after: Option<i64>,
    limit: Option<u32>,
}

async fn roster(
    State(relay): State<Relay>,
    Path((scheme, space)): Path<(String, String)>,
    Query(query): Query<After>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Vec<Value>>, RelayError> {
    let space = space_id(&space)?;
    let domain = match relay.held(&scheme, &space).await {
        Ok((domain, _)) => domain,
        Err(RelayError { status: StatusCode::NOT_FOUND, .. }) if relay.domain(&scheme).is_ok() => {
            return Ok(Json(Vec::new()));
        }
        Err(error) => return Err(error),
    };
    // The roster names the space's persons and devices, and is for them alone. A device that asked to join learns whether
    // it was taken in: nothing while it waits, the roster once it is in it, a refusal when its request is gone.
    if let Err(error) = relay.device(domain, &space, &headers, &method, &uri, &[], None).await {
        if !matches!(error.code, Some(Code::Removed)) {
            return Err(error);
        }
        if relay.asked_to_join(domain, &space, &headers, &method, &uri).await? {
            return Ok(Json(Vec::new()));
        }
        // Taken in between the two looks, its request is gone as well: that is not a refusal.
        relay.device(domain, &space, &headers, &method, &uri, &[], None).await?;
    }
    let after = op::above("seq", query.after.unwrap_or(-1));
    let rows = relay.db.find(of_space("relay_roster", space.as_str()).when(after).read(&["canonical"])).await?;
    Ok(Json(rows.iter().map(stored).collect::<Result<_, _>>()?))
}

async fn add_roster_record(
    State(relay): State<Relay>,
    Path((scheme, space)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    extensions: Extensions,
    body: Bytes,
) -> Result<StatusCode, RelayError> {
    let space = space_id(&space)?;
    let domain = relay.domain(&scheme)?;
    let record: RosterRecord = from_root(&body).map_err(|e| bad(e.to_string()))?;
    let seq = record.seq;
    let added: Vec<String> = record.add_devices.iter().map(|d| d.id.hex()).collect();
    let canonical = canonical(&record, tables::ROSTER_RECORD)?;
    // What needs the pool – the founder's login, the space, the signing device – is asked before the transaction:
    // waiting for a second connection while holding one starves the pool when many write at once.
    let (founder, tenant) = if seq == 0 {
        // A space held already has its record 0 (and should two found it at once, one insert below wins).
        let held = relay.db.get(tables::space(space.as_str()).read(&["space"])).await?;
        if held.is_some() {
            return Err(refused(StatusCode::CONFLICT, "not the next record"));
        }
        if let error @ RelayError { status: StatusCode::GONE, .. } = relay.absent(&space).await? {
            return Err(error);
        }
        // An account founds a space as its own, also on an open relay (a vault names the space it founded).
        let founder = match (relay.founders.founder(&extensions, &headers).await, relay.open_for) {
            (Some(founder), _) => (founder.tenant, Some(founder.account)),
            (None, Some(tenant)) => (tenant, None),
            (None, None) => {
                return Err(refused(StatusCode::UNAUTHORIZED, relay.founders.refusal()));
            }
        };
        (Some(founder), founder.0)
    } else {
        let (_, tenant) = relay.held(&scheme, &space).await?;
        // Signed by a device of the roster; what the record may do, the roster's rules decide below.
        relay.device(domain, &space, &headers, &method, &uri, &body, None).await?;
        (None, tenant)
    };
    let allowance = relay.allowance(tenant).await?;
    transaction!(relay.db, Isolation::Locked, |tx| {
        if let Some((tenant, account)) = founder {
            let founded = Object::new()
                .set("space", space.as_str())
                .set("domain", scheme.as_str())
                .set("tenant_id", tenant)
                .set("account_id", account.map_or(Field::Empty, Field::from))
                .set("created_at", op::now())
                .set("written_at", op::now());
            if !tx.insert(of("relay_spaces"), founded).await? {
                return Err(refused(StatusCode::CONFLICT, "not the next record"));
            }
            relay.one_more_space(tx, tenant).await?;
        } else {
            // One roster writer per space at a time, and the space's row first, as every writer of the space takes it.
            lock_space(tx, &space).await?;
        }
        let mut roster = relay.roster(Some(&mut *tx), domain, &space).await?;
        // The streams of persons are the roster's: each generation of a person's key names the token hashes of the
        // person's stream, and the relay makes the stream from them – nobody makes it first, or under other tokens.
        let inboxes: Vec<(StreamId, Generation)> = record
            .person_keys
            .iter()
            .filter(|key| roster.person_key(&key.person).is_none_or(|known| known.generation < key.generation))
            .map(|key| {
                let (read, write) =
                    (kernoid_core::Bytes(key.inbox_read.0.to_vec()), kernoid_core::Bytes(key.inbox_write.0.to_vec()));
                let generation = Generation { generation: key.generation as i32, read, write };
                (StreamId::of_person(domain, &space, &key.person), generation)
            })
            .collect();
        match roster.apply(record.clone()) {
            Ok(()) => {}
            Err(RosterProblem::NotNext) => return Err(refused(StatusCode::CONFLICT, "not the next record")),
            Err(problem) => return Err(forbidden(problem.to_string())),
        }
        let next = Object::new().set("space", space.as_str()).set("seq", seq as i64);
        if !tx.insert(of("relay_roster"), next.set("canonical", canonical.clone())).await? {
            return Err(refused(StatusCode::CONFLICT, "not the next record"));
        }
        relay.charge(tx, &allowance, &space, None, canonical.len() as i64, if seq == 0 { 0 } else { SPARE }).await?;
        for (stream, generation) in &inboxes {
            if generation.generation == 0 {
                // Whatever was made under a new person's stream identity before the person was there is not the
                // person's.
                tx.remove(tables::stream(&space, stream)).await?;
            }
            tx.insert(of("relay_streams"), new_stream(&space, stream, true)).await?;
            // Removed and added, not changed: the runtime role may not change a stream's tokens.
            let tokens = of("relay_stream_tokens");
            let known = [Field::from(space.as_str()), stream.as_str().into(), i64::from(generation.generation).into()];
            tx.remove(tokens.at(known)).await?;
            tx.insert(tokens, generation.object(&space, stream)).await?;
        }
        for id in &added {
            tx.remove(of("relay_requests").at([space.as_str(), id])).await?;
        }
        tx.change(tables::space(space.as_str()), Changes::new().set("written_at", op::now())).await?;
        Ok(())
    })?;
    Ok(StatusCode::CREATED)
}

/// A stream with nothing in it.
fn new_stream(space: &SpaceId, stream: &StreamId, inbox: bool) -> Object {
    let stream = Object::new().set("space", space.as_str()).set("stream", stream.as_str());
    stream.set("inbox", inbox).set("created_at", op::now())
}

/// Locks the row of a space for a writer. Every transaction that writes a space's row and rows of its streams takes
/// the space's first, before any of the streams' – the roster, streams, generations, records, originals, removing a
/// stream –, so that writers of one space wait for each other instead of ending as a deadlock. What a writer may do is
/// checked again once it has the lock ([`Relay::still_may`]). Nothing else is asked of the database while the transaction is held: a second connection may
/// never come, when many write at once.
async fn lock_space(tx: &mut Tx<'_>, space: &SpaceId) -> Result<(), RelayError> {
    tx.lock(tables::space(space.as_str()).read(&["space"])).await?.ok_or_else(not_found)?;
    Ok(())
}

/// The latest generation of a stream, once the space is locked.
async fn latest_generation(tx: &mut Tx<'_>, space: &SpaceId, stream: &StreamId) -> Result<Option<i32>, RelayError> {
    let latest = of_stream("relay_stream_tokens", space.as_str(), stream.as_str()).backwards();
    Ok(tx.first(latest.read(&["generation"])).await?.map(|row| row.get("generation")).transpose()?)
}

/// Refuses what was to be written with the token of `shown`, if the stream has moved on since that was checked.
async fn still_latest(tx: &mut Tx<'_>, space: &SpaceId, stream: &StreamId, shown: i32) -> Result<(), RelayError> {
    let latest = latest_generation(tx, space, stream).await?.ok_or_else(not_found)?;
    if latest != shown {
        return Err(wrong_token(OLD_TOKEN, Some(latest)));
    }
    Ok(())
}

/// Counts bytes added to a stream, in it and in its space; the space is locked.
async fn count_bytes(tx: &mut Tx<'_>, space: &SpaceId, stream: &StreamId, size: i64) -> Result<(), RelayError> {
    // Only `bytes`: the runtime role may change nothing else of a stream.
    tx.change(tables::stream(space, stream).read(&["bytes"]), Changes::new().add("bytes", size)).await?;
    let changes = Changes::new().add("bytes", size).set("written_at", op::now());
    tx.change(tables::space(space.as_str()).read(&["bytes"]), changes).await?;
    Ok(())
}

/// Whether `stream` is the stream of a person the roster ever named: such streams are the roster's to make.
fn of_person(domain: Domain, space: &SpaceId, roster: &Roster, stream: &StreamId) -> bool {
    roster
        .records()
        .iter()
        .flat_map(|record| &record.add_persons)
        .any(|person| *stream == StreamId::of_person(domain, space, &person.id))
}

/// Whether `read` is the hash the roster names for a generation of the space stream.
fn is_space_read(roster: &Roster, generation: i32, read: &[u8]) -> bool {
    u32::try_from(generation)
        .ok()
        .and_then(|generation| roster.space_read(generation))
        .is_some_and(|hash| hash.0 == read)
}

#[derive(Debug, Deserialize)]
struct Generation {
    generation: i32,
    /// SHA-256 of the read token, base64url.
    read: kernoid_core::Bytes,
    write: kernoid_core::Bytes,
}

impl Generation {
    fn object(&self, space: &SpaceId, stream: &StreamId) -> Object {
        Object::new()
            .set("space", space.as_str())
            .set("stream", stream.as_str())
            .set("generation", i64::from(self.generation))
            .set("read_hash", self.read.0.clone())
            .set("write_hash", self.write.0.clone())
    }
}

async fn add_stream(
    State(relay): State<Relay>,
    Path((scheme, space, stream)): Path<(String, String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    signed: Bytes,
) -> Result<StatusCode, RelayError> {
    let (space, stream) = (space_id(&space)?, stream_id(&stream)?);
    let (domain, tenant) = relay.held(&scheme, &space).await?;
    let (roster, device) = relay.device(domain, &space, &headers, &method, &uri, &signed, None).await?;
    let body: Generation = serde_json::from_slice(&signed).map_err(|e| bad(e.to_string()))?;
    if !device.may(Permission::Write) {
        return Err(forbidden("not allowed"));
    }
    if of_person(domain, &space, &roster, &stream) {
        return Err(forbidden("a person's stream is made by the roster"));
    }
    // The space stream is the roster's too: whoever made a generation of it there registers it here, under the
    // read token the roster names.
    if roster.space_stream() == Some(&stream)
        && (roster.space_generation_author(0) != Some(device.id) || !is_space_read(&roster, 0, &body.read.0))
    {
        return Err(forbidden("the space stream is made by who founded the space, as the roster names it"));
    }
    if body.generation != 0 || body.read.0.len() != 32 || body.write.0.len() != 32 {
        return Err(bad("a stream starts with generation 0 and two token hashes of 32 bytes"));
    }
    let allowance = relay.allowance(tenant).await?;
    transaction!(relay.db, Isolation::Locked, |tx| {
        lock_space(tx, &space).await?;
        let roster = relay.still_may(tx, domain, &space, &device, Permission::Write).await?;
        if of_person(domain, &space, &roster, &stream) {
            return Err(forbidden("a person's stream is made by the roster"));
        }
        if !tx.insert(of("relay_streams"), new_stream(&space, &stream, false)).await? {
            return Err(refused(StatusCode::CONFLICT, "the stream exists"));
        }
        relay.charge(tx, &allowance, &space, Some(&stream), STREAM_SIZE, 0).await?;
        tx.insert(of("relay_stream_tokens"), body.object(&space, &stream)).await?;
        Ok(())
    })?;
    Ok(StatusCode::CREATED)
}

async fn add_generation(
    State(relay): State<Relay>,
    Path((scheme, space, stream)): Path<(String, String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    signed: Bytes,
) -> Result<StatusCode, RelayError> {
    let (space, stream) = (space_id(&space)?, stream_id(&stream)?);
    let (domain, tenant) = relay.held(&scheme, &space).await?;
    let (roster, device) = relay.device(domain, &space, &headers, &method, &uri, &signed, None).await?;
    let body: Generation = serde_json::from_slice(&signed).map_err(|e| bad(e.to_string()))?;
    if !device.may(Permission::Write) {
        return Err(forbidden("not allowed"));
    }
    if of_person(domain, &space, &roster, &stream) {
        return Err(forbidden("a person's stream is made by the roster"));
    }
    if body.read.0.len() != 32 || body.write.0.len() != 32 {
        return Err(bad("two token hashes of 32 bytes"));
    }
    let of_space_stream = roster.space_stream() == Some(&stream);
    if of_space_stream {
        // The space stream's generations are the roster's: the device that made one there registers it here, with
        // no token – so that a generation whose links opened for nobody can be followed by one that opens.
        let latest = relay.latest_generation(&space, &stream).await?.ok_or_else(not_found)?;
        let made =
            u32::try_from(body.generation).ok().and_then(|generation| roster.space_generation_author(generation));
        if made != Some(device.id) || !is_space_read(&roster, body.generation, &body.read.0) {
            return Err(forbidden("a generation of the space stream is registered by who made it in the roster"));
        }
        if body.generation <= latest {
            return Err(refused(StatusCode::CONFLICT, "not a newer generation"));
        }
    } else {
        let latest = relay.latest_token(&space, &stream, &headers).await?;
        if body.generation != latest + 1 {
            return Err(refused(StatusCode::CONFLICT, "not the next generation"));
        }
    }
    let allowance = relay.allowance(tenant).await?;
    transaction!(relay.db, Isolation::Locked, |tx| {
        lock_space(tx, &space).await?;
        relay.still_may(tx, domain, &space, &device, Permission::Write).await?;
        let latest = latest_generation(tx, &space, &stream).await?.ok_or_else(not_found)?;
        if body.generation <= latest {
            let newer = if of_space_stream { "not a newer generation" } else { "not the next generation" };
            return Err(refused(StatusCode::CONFLICT, newer));
        }
        if !tx.insert(of("relay_stream_tokens"), body.object(&space, &stream)).await? {
            return Err(refused(StatusCode::CONFLICT, "not the next generation"));
        }
        relay.charge(tx, &allowance, &space, Some(&stream), GENERATION_SIZE, SPARE).await
    })?;
    Ok(StatusCode::CREATED)
}

async fn add_record(
    State(relay): State<Relay>,
    Path((scheme, space, stream)): Path<(String, String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), RelayError> {
    let (space, stream) = (space_id(&space)?, stream_id(&stream)?);
    let (domain, tenant) = relay.held(&scheme, &space).await?;
    let (_, device) = relay.device(domain, &space, &headers, &method, &uri, &body, Some(Permission::Write)).await?;
    let record: StreamRecord = from_root(&body).map_err(|e| bad(e.to_string()))?;
    if record.space != space || record.stream != stream || !record.is_authentic(domain, &device) {
        return Err(forbidden("the record is not one this device may send here"));
    }
    let known = relay.db.get(tables::stream(&space, &stream).read(&["inbox"])).await?.ok_or_else(not_found)?;
    let inbox: bool = known.get("inbox")?;
    let sealed_into_inbox = inbox && record.kind == RecordKind::Sealed && token_hash(&headers, WRITE_HEADER).is_none();
    let mut shown = None;
    if !sealed_into_inbox {
        let latest = relay.latest_token(&space, &stream, &headers).await?;
        if record.kind != RecordKind::Sealed && i64::from(record.generation) != i64::from(latest) {
            return Err(wrong_token("a record is of the stream's latest generation", Some(latest)));
        }
        shown = Some(latest);
    }
    let id = record.id.to_string();
    let canonical = canonical(&record, tables::STREAM_RECORD)?;
    let size = canonical.len() as i64;
    let allowance = relay.allowance(tenant).await?;
    let kind = match record.kind {
        RecordKind::Event => "event",
        RecordKind::Generation => "generation",
        RecordKind::Link => "link",
        RecordKind::Sealed => "sealed",
    };
    let position = transaction!(relay.db, Isolation::Locked, |tx| {
        // The space first, as every writer of it: one writer at a time gives the positions, and the stream is still
        // there.
        lock_space(tx, &space).await?;
        relay.still_may(tx, domain, &space, &device, Permission::Write).await?;
        tx.get(tables::stream(&space, &stream).read(&["stream"])).await?.ok_or_else(not_found)?;
        if let Some(shown) = shown {
            still_latest(tx, &space, &stream, shown).await?;
        }
        let last = of_stream("relay_stream_records", space.as_str(), stream.as_str()).backwards();
        let last = tx.first(last.read(&["position"])).await?;
        let position = last.map_or(Ok(0), |row| row.get::<i64>("position"))? + 1;
        let new = Object::new()
            .set("space", space.as_str())
            .set("stream", stream.as_str())
            .set("position", position)
            .set("id", id.as_str())
            .set("generation", i64::from(record.generation))
            .set("kind", kind)
            .set("canonical", canonical.clone());
        // One that is there already is not added again.
        if !tx.insert(of("relay_stream_records"), new).await? {
            return Ok::<_, RelayError>(None);
        }
        // Keys are taken a little longer than events.
        relay.room(tx, &allowance, &space, size, if record.kind == RecordKind::Event { 0 } else { SPARE }).await?;
        count_bytes(tx, &space, &stream, size).await?;
        Ok(Some(position))
    })?;
    // The position the relay gave the record; none for one it had already.
    let status = if position.is_some() { StatusCode::CREATED } else { StatusCode::OK };
    Ok((status, Json(json!({ "position": position }))))
}

async fn records(
    State(relay): State<Relay>,
    Path((scheme, space, stream)): Path<(String, String, String)>,
    Query(query): Query<After>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Value>, RelayError> {
    let (space, stream) = (space_id(&space)?, stream_id(&stream)?);
    let (domain, _) = relay.held(&scheme, &space).await?;
    relay.device(domain, &space, &headers, &method, &uri, &[], None).await?;
    let generation = relay.token(&space, &stream, &headers, READ_HEADER).await?;
    let limit = query.limit.unwrap_or(PAGE).clamp(1, PAGE);
    let after = query.after.unwrap_or(0);
    let mut left = MOST_READ;
    let (records, more) = relay.records_for(&space, &stream, generation, after, limit, &mut left).await?;
    Ok(Json(json!({ "records": records, "more": more })))
}

#[derive(Debug, Deserialize)]
struct Followed {
    stream: StreamId,
    after: i64,
    /// The read token, base64url.
    read: String,
}

/// For each stream a device follows: what is new after its position – `{"streams": {stream: {records, more}}}`;
/// a stream whose token is not (or no longer) valid answers `{"error": …}`. A stream named twice is answered once. All
/// records together are no more than [`MOST_READ`]: the streams the answer does not come to have `more`, and none.
async fn follow(
    State(relay): State<Relay>,
    Path((scheme, space)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    signed: Bytes,
) -> Result<Json<Value>, RelayError> {
    let space = space_id(&space)?;
    let (domain, _) = relay.held(&scheme, &space).await?;
    relay.device(domain, &space, &headers, &method, &uri, &signed, None).await?;
    let followed: Vec<Followed> = serde_json::from_slice(&signed).map_err(|e| bad(e.to_string()))?;
    if followed.len() > MAX_FOLLOW {
        return Err(bad("too many streams at once"));
    }
    let followed: BTreeMap<StreamId, Followed> = followed.into_iter().map(|item| (item.stream.clone(), item)).collect();
    let mut left = MOST_READ;
    let mut streams = serde_json::Map::new();
    for item in followed.into_values() {
        let hash = from_base64url(&item.read).map(|token| Sha256Hash::of(&token).0.to_vec());
        let generation = match hash {
            Some(hash) => relay.generation_of(&space, &item.stream, "read_hash", hash).await?,
            None => None,
        };
        let answer = match generation {
            Some(generation) => {
                let (records, more) =
                    relay.records_for(&space, &item.stream, generation, item.after, PAGE, &mut left).await?;
                json!({ "records": records, "more": more })
            }
            None => json!({ "error": "not a token of this stream", "code": "generation" }),
        };
        streams.insert(item.stream.to_string(), answer);
    }
    Ok(Json(json!({ "streams": streams })))
}

async fn add_original(
    State(relay): State<Relay>,
    Path((scheme, space, stream, hash)): Path<(String, String, String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, RelayError> {
    let (space, stream) = (space_id(&space)?, stream_id(&stream)?);
    let (domain, tenant) = relay.held(&scheme, &space).await?;
    let (_, device) = relay.device(domain, &space, &headers, &method, &uri, &body, Some(Permission::Write)).await?;
    let shown = relay.latest_token(&space, &stream, &headers).await?;
    let expected: Sha256Hash = hash.parse().map_err(|_| bad("not a hash"))?;
    if Sha256Hash::of(&body) != expected {
        return Err(bad("the bytes are not those of the hash"));
    }
    let one = of("relay_stream_originals").at([space.as_str(), stream.as_str(), hash.as_str()]);
    let known = relay.db.get(one.read(&["size"])).await?;
    if known.is_some() {
        return Ok(StatusCode::OK);
    }
    let size = body.len() as i64;
    let allowance = relay.allowance(tenant).await?;
    // Asked before the bytes go to object storage, and again in the transaction.
    if let Some(quota) = allowance.quota
        && relay.used(tenant).await?.saturating_add(size) > quota
    {
        return Err(full(QUOTA_USED_UP));
    }
    let key = format!("relay/{}/{}/{}", space.as_str(), stream.as_str(), expected.hex());
    let place = relay.around.place(&relay.db, tenant, key, body).await?;
    let began = Instant::now();
    let added = transaction!(relay.db, Isolation::Locked, |tx| {
        lock_space(tx, &space).await?;
        relay.still_may(tx, domain, &space, &device, Permission::Write).await?;
        still_latest(tx, &space, &stream, shown).await?;
        let new = Object::new()
            .set("space", space.as_str())
            .set("stream", stream.as_str())
            .set("hash", hash.as_str())
            .set("size", size);
        let new = match &place {
            Place::Here(content) => new.set("content", content.clone()),
            Place::Object(key) => new.set("blob", key.as_str()),
        };
        let added = tx.insert(of("relay_stream_originals"), new).await?;
        if added {
            relay.room(tx, &allowance, &space, size, 0).await?;
            count_bytes(tx, &space, &stream, size).await?;
        }
        if let Place::Object(key) = &place {
            // Needed also if another request was quicker: the object is the same one, and this one marked it again.
            let kept = relay.around.keep(tx, tenant, key, began).await?;
            if added && !kept {
                return Err(refused(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the original is being removed: send it again later",
                )
                .with(Code::Again));
            }
        }
        Ok::<_, RelayError>(added)
    })?;
    Ok(if added { StatusCode::CREATED } else { StatusCode::OK })
}

async fn original(
    State(relay): State<Relay>,
    Path((scheme, space, stream, hash)): Path<(String, String, String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Vec<u8>, RelayError> {
    let (space, stream) = (space_id(&space)?, stream_id(&stream)?);
    let (domain, tenant) = relay.held(&scheme, &space).await?;
    relay.device(domain, &space, &headers, &method, &uri, &[], None).await?;
    relay.token(&space, &stream, &headers, READ_HEADER).await?;
    let one = of("relay_stream_originals").at([space.as_str(), stream.as_str(), hash.as_str()]);
    let mut row = relay
        .db
        .get(one.read(&["content", "blob"]))
        .await?
        .ok_or_else(|| refused(StatusCode::NOT_FOUND, "no such original"))?;
    match (row.take("content")?, row.take::<Option<String>>("blob")?) {
        (Some(content), _) => Ok(content),
        (None, Some(key)) => Ok(relay.around.object(tenant, &key).await?.to_vec()),
        (None, None) => Err(bad("a stored original has no content")),
    }
}

async fn remove_stream(
    State(relay): State<Relay>,
    Path((scheme, space, stream)): Path<(String, String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<StatusCode, RelayError> {
    let (space, stream) = (space_id(&space)?, stream_id(&stream)?);
    let (domain, tenant) = relay.held(&scheme, &space).await?;
    let (roster, device) = relay.device(domain, &space, &headers, &method, &uri, &[], Some(Permission::Purge)).await?;
    if of_person(domain, &space, &roster, &stream) || roster.space_stream() == Some(&stream) {
        return Err(forbidden("the streams of the roster stay as long as the space"));
    }
    relay.refuse_held(tenant, space.as_str()).await?;
    let shown = relay.latest_token(&space, &stream, &headers).await?;
    transaction!(relay.db, Isolation::Locked, |tx| {
        let held = tx.lock(tables::space(space.as_str()).read(&["bytes"])).await?.ok_or_else(not_found)?;
        relay.still_may(tx, domain, &space, &device, Permission::Purge).await?;
        still_latest(tx, &space, &stream, shown).await?;
        let one = tables::stream(&space, &stream);
        let bytes: i64 = tx.get(one.clone().read(&["bytes"])).await?.ok_or_else(not_found)?.get("bytes")?;
        let originals = of_stream("relay_stream_originals", space.as_str(), stream.as_str());
        let objects = objects(tx, originals).await?;
        relay.around.discard(tx, tenant, &objects).await?;
        tx.remove(one).await?;
        let left = held.get::<i64>("bytes")?.saturating_sub(bytes).max(0);
        let changes = Changes::new().set("bytes", left).set("written_at", op::now());
        tx.change(tables::space(space.as_str()), changes).await?;
        Ok::<_, RelayError>(())
    })?;
    Ok(StatusCode::NO_CONTENT)
}

/// A request to join, signed by the device it is of: only that device asks for itself, and only it replaces its request.
async fn add_request(
    State(relay): State<Relay>,
    Path((scheme, space)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, RelayError> {
    let space = space_id(&space)?;
    let (domain, _) = relay.held(&scheme, &space).await?;
    let header = authorization(&headers)?;
    let request: Joining = from_root(&body).map_err(|e| bad(e.to_string()))?;
    let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
    let signed = Request { method: method.as_str(), path, body: &body, read: None, write: None };
    let now = now();
    if !signed_request(domain, &request.device, header, &signed, now) {
        return Err(not_signed(domain, header, now));
    }
    let canonical = canonical(&request, tables::JOINING)?;
    let requests = of("relay_requests");
    relay.remove_expired_requests().await?;
    transaction!(relay.db, Isolation::Locked, |tx| {
        // Locked, so that who removes the space because nobody else is in it or waits to be (`holder`) does not miss it.
        lock_space(tx, &space).await?;
        // A device that waits already has its place: it asks again after a break, or with another name.
        let own = tx.get(requests.at([space.as_str(), &request.device.id.hex()]).read(&["member"])).await?;
        let waiting = tx.count(of_space("relay_requests", space.as_str()), MAX_REQUESTS).await?;
        if own.is_none() && waiting >= u64::from(MAX_REQUESTS) {
            return Err(refused(StatusCode::TOO_MANY_REQUESTS, "too many requests waiting"));
        }
        let request = Object::new()
            .set("space", space.as_str())
            .set("member", request.device.id.hex())
            .set("canonical", canonical.clone())
            .set("received_at", op::now());
        tx.put(requests, request).await?;
        Ok(())
    })?;
    Ok(StatusCode::CREATED)
}

async fn requests(
    State(relay): State<Relay>,
    Path((scheme, space)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<Vec<Value>>, RelayError> {
    let space = space_id(&space)?;
    let (domain, _) = relay.held(&scheme, &space).await?;
    // A device of the person who invites adds its own devices; one with `members` adds anyone.
    relay.device(domain, &space, &headers, &method, &uri, &[], None).await?;
    let waiting = of_space("relay_requests", space.as_str()).when(waiting()).read(&["canonical", "received_at"]);
    let mut rows = relay.db.find(waiting).await?;
    rows.sort_by_key(|row| row.get::<jiff::Timestamp>("received_at").ok());
    Ok(Json(rows.iter().map(stored).collect::<Result<_, _>>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rosters_are_kept_up_to_a_number_and_a_size() {
        let space = SpaceId::generate(1);
        let roster = || Roster::new(Domain { label: "test", scheme: "test" }, space.clone());
        let mut rosters = Rosters::default();
        for number in 0..ROSTERS {
            rosters.keep(&number.to_string(), roster(), 10);
        }
        assert_eq!((rosters.known.len(), rosters.size), (ROSTERS, ROSTERS * 10));
        rosters.keep("one more", roster(), 10);
        assert_eq!((rosters.known.len(), rosters.size), (1, 10));

        // One that grew counts once; what goes beyond the size begins anew, and one larger than all of it is not kept.
        rosters.keep("one more", roster(), ROSTERS_SIZE - 5);
        assert_eq!((rosters.known.len(), rosters.size), (1, ROSTERS_SIZE - 5));
        rosters.keep("another", roster(), 10);
        assert!(rosters.get("one more").is_none() && rosters.get("another").is_some());
        rosters.keep("another", roster(), ROSTERS_SIZE + 1);
        assert_eq!((rosters.known.len(), rosters.size), (0, 0));
    }
}
