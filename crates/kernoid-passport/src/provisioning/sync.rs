// SPDX-License-Identifier: AGPL-3.0-or-later
//! Making a service what it is to be (KPR 0023, 9.2 and 9.3): one worker at a time takes what is marked, works out from
//! the state now what the service should have, and changes what differs – accounts first, then the groups they are in.
//!
//! What was sent is remembered as a hash; what is there is read before it is changed. An attempt whose answer was lost
//! is found again by the identifier kernoid gave it, and a mark set while a request was on its way stays.

use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_jobs::{Backoff, NewJob, backoff::spread};
use kernoid_platform::jobs::Queue;
use kernoid_store::lock::Lock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    Provisioning,
    client::{About, Failure, GROUPS, MAX_PAUSE, Service, USERS},
    marks::{refresh, wake},
    resource::{self, Group, STEP, User, Whose},
    settings::{Removal, TargetInfo},
};
use crate::{OidcError, Result, internal};

/// The kind of the job that tells administrators of a service that needs them.
pub const STOPPED: &str = "kernoid.scim.stopped";
/// Pauses between attempts, as for webhooks (KPR 0024, 3).
const BACKOFF: Backoff = Backoff { base: Duration::from_secs(30), factor: 4.0, max: MAX_PAUSE, jitter: 0.2 };
/// After so many failures in a row the service waits as a whole.
const HOLD_AFTER: i32 = 5;
/// After so many days without a success its administrators are told.
const GIVE_UP_AFTER: SignedDuration = SignedDuration::from_hours(3 * 24);
/// How long one job works on a service before others have their turn.
const TURN: Duration = Duration::from_secs(5 * 60);
const BATCH: i64 = 100;

/// Why a service needs its administrators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    Failing,
    Held,
}

/// What the job of the kind [`STOPPED`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stopped {
    pub target: Uuid,
    pub why: Why,
}

/// Why a run ends before everything is done.
#[derive(Debug)]
pub(super) enum Halt {
    /// The service failed as a whole, or waits: it is due again later.
    Paused,
    /// The process ends.
    Stopped,
    /// The service is gone, or at another address.
    Moved,
    Broken(OidcError),
}

impl From<OidcError> for Halt {
    fn from(error: OidcError) -> Self {
        Self::Broken(error)
    }
}

impl From<sqlx::Error> for Halt {
    fn from(error: sqlx::Error) -> Self {
        Self::Broken(internal(error))
    }
}

impl From<kernoid_store::events::Error> for Halt {
    fn from(error: kernoid_store::events::Error) -> Self {
        Self::Broken(internal(error))
    }
}

/// Why nothing more is done about one object.
enum Obstacle {
    Failure(Failure),
    Halt(Halt),
}

impl From<Failure> for Obstacle {
    fn from(failure: Failure) -> Self {
        Self::Failure(failure)
    }
}

impl<E: Into<Halt>> From<E> for Obstacle {
    fn from(error: E) -> Self {
        Self::Halt(error.into())
    }
}

/// Something marked, as it was when it was taken.
struct Marked {
    group: bool,
    object: Uuid,
    remote: Option<String>,
    hash: Option<Vec<u8>>,
    present: bool,
    marked: i64,
    attempts: i32,
    tried: bool,
    wanted: bool,
    erased: bool,
}

/// What became of it.
enum After {
    /// It is there as it is to be.
    There {
        remote: String,
        hash: [u8; 32],
    },
    /// It is there and not active.
    Inactive {
        remote: String,
    },
    Gone,
    /// Something is in the way that an administrator has to look at.
    Conflict(&'static str),
    Failed(&'static str),
    /// It changed while it was looked at.
    Later,
}

/// One run at one service.
struct Run<'r> {
    provisioning: &'r Provisioning,
    info: TargetInfo,
    service: Service,
    can_patch: bool,
}

type Stop<'s> = &'s (dyn Fn() -> bool + Sync);

impl Provisioning {
    /// Works on what is due at a service, until nothing is, it fails or `stop` says so. Whoever comes while another
    /// works on it leaves it to them: they look again when they are done.
    pub async fn run(&self, target: Uuid, stop: Stop<'_>) -> Result<()> {
        let Some(lock) = Lock::try_take(self.pool(), &format!("scim target {target}")).await.map_err(internal)? else {
            return Ok(());
        };
        let done = self.work(target, stop).await;
        lock.release().await.map_err(internal)?;
        match done {
            Err(Halt::Broken(error)) => return Err(error),
            Err(Halt::Stopped) => return Ok(()),
            Ok(()) | Err(Halt::Paused | Halt::Moved) => {}
        }
        if self.due_of(Some(target)).await?.contains(&target) {
            let mut connection = self.pool().acquire().await.map_err(internal)?;
            wake(&self.queue, &mut connection, target, Duration::ZERO).await.map_err(internal)?;
        }
        Ok(())
    }

    /// Adds jobs for every service with something due; returns for how many.
    pub async fn due(&self) -> Result<usize> {
        let due = self.due_of(None).await?;
        let mut connection = self.pool().acquire().await.map_err(internal)?;
        for target in &due {
            wake(&self.queue, &mut connection, *target, Duration::ZERO).await.map_err(internal)?;
        }
        Ok(due.len())
    }

    async fn due_of(&self, target: Option<Uuid>) -> Result<Vec<Uuid>> {
        sqlx::query_scalar!(
            "SELECT t.id FROM scim_targets t
             WHERE ($1::uuid IS NULL OR t.id = $1)
               AND (EXISTS (SELECT 1 FROM scim_target_previews p WHERE p.target_id = t.id AND p.state = 'running')
                    OR t.state IN ('on', 'held', 'failing') AND (t.resume_at IS NULL OR t.resume_at <= now())
                       AND (t.reconcile_at <= now()
                            OR EXISTS (SELECT 1 FROM scim_target_objects o
                                       WHERE o.target_id = t.id AND o.next_attempt_at <= now())))",
            target
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)
    }

    /// Forgets the services of tenants that are gone for a week, whatever is left there, and old previews. Returns how
    /// many services.
    pub async fn clean_up(&self) -> Result<u64> {
        sqlx::query!("DELETE FROM scim_target_previews WHERE ended_at < now() - interval '7 days'")
            .execute(self.pool())
            .await
            .map_err(internal)?;
        let removed = sqlx::query!(
            "DELETE FROM scim_targets t USING tenants n
             WHERE n.id = t.tenant_id AND n.removed_at < now() - interval '7 days'"
        )
        .execute(self.pool())
        .await
        .map_err(internal)?;
        Ok(removed.rows_affected())
    }

    /// The service as it is set up now, and what it takes to talk to it.
    async fn service(&self, target: Uuid) -> std::result::Result<(TargetInfo, Service), Halt> {
        let info = self.oidc.scim_target(target).await?.ok_or(Halt::Moved)?;
        let login = self.oidc.scim_target_login(&info).await?.ok_or(Halt::Moved)?;
        let service = Service::new(self.client.clone(), info.settings.base_url.clone(), login);
        Ok((info, service))
    }

    async fn work(&self, target: Uuid, stop: Stop<'_>) -> std::result::Result<(), Halt> {
        let (info, service) = self.service(target).await?;
        self.preview_if_asked(&info, &service, stop).await?;
        if !info.state.is_on() || info.resume_at.is_some_and(|at| at > Timestamp::now()) {
            return Ok(());
        }
        let row = sqlx::query!(
            r#"SELECT t.can_patch, t.reconcile_at <= now() AS "reconcile?", n.removed_at IS NOT NULL AS "gone!"
               FROM scim_targets t JOIN tenants n ON n.id = t.tenant_id WHERE t.id = $1"#,
            target
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(Halt::Moved)?;
        let reconcile = row.reconcile.unwrap_or(false);
        let mut run = Run { provisioning: self, info, service, can_patch: row.can_patch.unwrap_or(false) };
        if row.can_patch.is_none() || reconcile {
            run.look_at_service().await?;
        }
        if reconcile {
            run.reconcile(stop).await?;
        }
        run.send_marked(stop).await?;
        if row.gone {
            // Whatever could not be deleted there keeps the service until `clean_up`.
            sqlx::query!(
                "DELETE FROM scim_targets t WHERE t.id = $1 AND NOT EXISTS (
                     SELECT 1 FROM scim_target_objects o WHERE o.target_id = t.id)",
                target
            )
            .execute(self.pool())
            .await?;
        }
        Ok(())
    }
}

/// The pause after the `n`th failure.
fn pause(n: i32, seed: Uuid, wanted: Option<Duration>) -> Duration {
    let n = u32::try_from(n).unwrap_or(1).max(1);
    let own = BACKOFF.delay(n, spread(&[seed.as_bytes().as_slice(), &n.to_be_bytes()].concat()));
    own.max(wanted.unwrap_or_default()).min(MAX_PAUSE)
}

fn after(pause: Duration) -> jiff_sqlx::Timestamp {
    Timestamp::now().saturating_add(pause).unwrap_or(Timestamp::MAX).to_sqlx()
}

impl Run<'_> {
    fn pool(&self) -> &sqlx::PgPool {
        self.provisioning.pool()
    }

    fn id(&self) -> Uuid {
        self.info.id
    }

    /// Whether this is still about the service the run began with; holds it there until the transaction ends.
    async fn hold(&self, connection: &mut PgConnection) -> std::result::Result<(), Halt> {
        let base = sqlx::query_scalar!("SELECT base_url FROM scim_targets WHERE id = $1 FOR SHARE", self.id())
            .fetch_optional(connection)
            .await?;
        if base.as_deref() == Some(&self.info.settings.base_url) { Ok(()) } else { Err(Halt::Moved) }
    }

    // How the service fares

    async fn works(&self) -> std::result::Result<(), Halt> {
        sqlx::query!(
            "UPDATE scim_targets SET failures = 0, failing_since = NULL, resume_at = NULL, last_success = now(),
                 last_status = NULL, last_error = NULL, state = CASE state WHEN 'failing' THEN 'on' ELSE state END
             WHERE id = $1 AND base_url = $2
               AND (failures > 0 OR state = 'failing' OR last_error IS NOT NULL OR last_success IS NULL
                    OR last_success < now() - interval '1 minute')",
            self.id(),
            self.info.settings.base_url,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Notes a failure of the service. It waits as a whole if it does not let kernoid in, asks to be left alone, failed
    /// several times in a row – or if `whole` it is that failed, not one object.
    async fn fails(&self, failure: Failure, whole: bool) -> std::result::Result<(), Halt> {
        let mut tx = self.pool().begin().await?;
        self.hold(&mut tx).await?;
        let row = sqlx::query!(
            r#"UPDATE scim_targets SET failures = failures + 1, failing_since = coalesce(failing_since, now()),
                      last_status = $2, last_error = $3 WHERE id = $1
               RETURNING failures, failing_since AS "since!", state"#,
            self.id(),
            failure.status.map(i32::from),
            failure.word,
        )
        .fetch_one(&mut *tx)
        .await?;
        let waits = whole || failure.about == About::Login || failure.after.is_some() || row.failures >= HOLD_AFTER;
        if waits {
            let n = if row.failures > HOLD_AFTER { row.failures - HOLD_AFTER + 1 } else { 1 };
            let n = if whole || failure.about == About::Login { row.failures } else { n };
            let resume = after(pause(n, self.id(), failure.after));
            sqlx::query!("UPDATE scim_targets SET resume_at = $2 WHERE id = $1", self.id(), resume as _)
                .execute(&mut *tx)
                .await?;
        }
        if row.state == "on" && Timestamp::now().duration_since(row.since.to_jiff()) >= GIVE_UP_AFTER {
            sqlx::query!("UPDATE scim_targets SET state = 'failing' WHERE id = $1", self.id())
                .execute(&mut *tx)
                .await?;
            tell(&self.provisioning.queue, &mut tx, Stopped { target: self.id(), why: Why::Failing }).await?;
        }
        tx.commit().await?;
        tracing::info!(target = %self.id(), status = ?failure.status, error = failure.word, waits, "a connected service");
        if waits { Err(Halt::Paused) } else { Ok(()) }
    }

    /// Asks what the service can do.
    async fn look_at_service(&mut self) -> std::result::Result<(), Halt> {
        match self.service.can_patch().await {
            Ok(can_patch) => {
                self.can_patch = can_patch;
                sqlx::query!(
                    "UPDATE scim_targets SET can_patch = $2 WHERE id = $1 AND base_url = $3",
                    self.id(),
                    can_patch,
                    self.info.settings.base_url
                )
                .execute(self.pool())
                .await?;
                self.works().await
            }
            Err(failure) => self.fails(failure, true).await,
        }
    }

    // What is marked

    async fn send_marked(&mut self, stop: Stop<'_>) -> std::result::Result<(), Halt> {
        let began = Instant::now();
        loop {
            // First what is marked, then the settings: a mark is never newer than the settings it is worked out with.
            let marked = self.marked().await?;
            let (info, service) = self.provisioning.service(self.id()).await?;
            if info.settings.base_url != self.info.settings.base_url {
                return Err(Halt::Moved);
            }
            if info.revision != self.info.revision {
                self.service = service;
            }
            self.info = info;
            if !self.info.state.is_on() {
                return Ok(());
            }
            let removing = self.brake().await?;
            if marked.is_empty() {
                return Ok(());
            }
            for one in marked {
                if stop() {
                    return Err(Halt::Stopped);
                }
                if began.elapsed() > TURN {
                    return Ok(());
                }
                if one.wanted || one.erased || removing || !one.present {
                    self.object(&one).await?;
                }
            }
        }
    }

    /// The next objects that are due, accounts before groups.
    async fn marked(&self) -> std::result::Result<Vec<Marked>, Halt> {
        let rows = sqlx::query!(
            r#"SELECT o.kind = 'group' AS "group!", o.object_id, o.remote_id, o.sent_hash, o.present, o.marked,
                      o.attempts, o.tried_at IS NOT NULL AS "tried!",
                      CASE o.kind WHEN 'user' THEN EXISTS (SELECT 1 FROM scim_target_people p
                                      WHERE p.target_id = $1 AND p.account_id = o.object_id)
                                  ELSE EXISTS (SELECT 1 FROM scim_target_groups g
                                      WHERE g.target_id = $1 AND g.group_id = o.object_id) END AS "wanted!",
                      o.kind = 'user' AND NOT EXISTS (SELECT 1 FROM accounts a
                                      WHERE a.id = o.object_id AND a.removed_at IS NULL) AS "erased!"
               FROM scim_target_objects o
               WHERE o.target_id = $1 AND o.next_attempt_at <= now()
               ORDER BY o.kind = 'group', o.next_attempt_at, o.object_id LIMIT $2"#,
            self.id(),
            BATCH,
        )
        .fetch_all(self.pool())
        .await?;
        let marked = rows.into_iter().map(|row| Marked {
            group: row.group,
            object: row.object_id,
            remote: row.remote_id,
            hash: row.sent_hash,
            present: row.present,
            marked: row.marked,
            attempts: row.attempts,
            tried: row.tried,
            wanted: row.wanted,
            erased: row.erased,
        });
        Ok(marked.collect())
    }

    /// Whether what no longer belongs there may be removed. More than the limit, and than a tenth of the accounts there,
    /// waits for an administrator – and with it the groups. The erased are not counted: they go in any case.
    async fn brake(&mut self) -> std::result::Result<bool, Halt> {
        let mut tx = self.pool().begin().await?;
        let target = sqlx::query!(
            "SELECT state, removal_limit, removals_allowed FROM scim_targets WHERE id = $1 FOR UPDATE",
            self.id()
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Halt::Moved)?;
        let count = sqlx::query!(
            r#"SELECT count(*) AS "present!",
                      count(*) FILTER (WHERE EXISTS (SELECT 1 FROM accounts a
                                                     WHERE a.id = o.object_id AND a.removed_at IS NULL)
                                         AND NOT EXISTS (SELECT 1 FROM scim_target_people p
                                                         WHERE p.target_id = $1 AND p.account_id = o.object_id))
                        AS "leaving!"
               FROM scim_target_objects o WHERE o.target_id = $1 AND o.kind = 'user' AND o.present"#,
            self.id()
        )
        .fetch_one(&mut *tx)
        .await?;
        let many = count.leaving > i64::from(target.removal_limit) && count.leaving * 10 > count.present;
        let held = many && count.leaving > i64::from(target.removals_allowed);
        if held {
            if target.state == "on" {
                sqlx::query!("UPDATE scim_targets SET state = 'held', removals_allowed = 0 WHERE id = $1", self.id())
                    .execute(&mut *tx)
                    .await?;
                tell(&self.provisioning.queue, &mut tx, Stopped { target: self.id(), why: Why::Held }).await?;
                tracing::info!(target = %self.id(), accounts = count.leaving, "a connected service is held");
            }
            // Not due any more; what is confirmed is marked again.
            sqlx::query!(
                "UPDATE scim_target_objects o SET next_attempt_at = NULL
                 WHERE o.target_id = $1 AND o.present AND o.next_attempt_at IS NOT NULL
                   AND CASE o.kind
                       WHEN 'user' THEN EXISTS (SELECT 1 FROM accounts a WHERE a.id = o.object_id AND a.removed_at IS NULL)
                            AND NOT EXISTS (SELECT 1 FROM scim_target_people p
                                            WHERE p.target_id = $1 AND p.account_id = o.object_id)
                       ELSE NOT EXISTS (SELECT 1 FROM scim_target_groups g
                                        WHERE g.target_id = $1 AND g.group_id = o.object_id) END",
                self.id()
            )
            .execute(&mut *tx)
            .await?;
        } else {
            if target.state == "held" {
                sqlx::query!("UPDATE scim_targets SET state = 'on' WHERE id = $1", self.id()).execute(&mut *tx).await?;
                refresh(&mut tx, self.id(), false).await?;
            }
            if count.leaving == 0 && target.removals_allowed > 0 {
                sqlx::query!("UPDATE scim_targets SET removals_allowed = 0 WHERE id = $1", self.id())
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(!held)
    }

    /// Does what is to be done about one object and notes how it went.
    async fn object(&self, one: &Marked) -> std::result::Result<(), Halt> {
        let done = match (one.group, one.wanted) {
            (false, true) => self.user(one).await,
            (true, true) => self.group(one).await,
            (_, false) => self.leave(one).await,
        };
        match done {
            Ok(done) => self.note(one, done).await,
            Err(Obstacle::Halt(halt)) => Err(halt),
            Err(Obstacle::Failure(failure)) => self.note_failure(one, failure).await,
        }
    }

    async fn user(&self, one: &Marked) -> std::result::Result<After, Obstacle> {
        let Some(person) = self.provisioning.oidc.identity.people(&[one.object]).await.map_err(OidcError::from)?.pop()
        else {
            return Ok(After::Later);
        };
        let Ok(user) = User::new(&person, &self.info.settings.mapping, true) else {
            return Ok(After::Failed("no_user_name"));
        };
        let hash = user.hash();
        if let (Some(remote), true, Some(sent)) = (&one.remote, one.present, &one.hash)
            && *sent == hash
        {
            return Ok(After::There { remote: remote.clone(), hash });
        }
        let (remote, there) = match self.find(one, USERS, ("userName", &user.user_name)).await? {
            Found::Conflict(word) => return Ok(After::Conflict(word)),
            Found::Nothing => {
                self.trying(one).await?;
                let created = self.service.create(USERS, &user.json()).await;
                return self.created(one, created, hash).await;
            }
            Found::There(remote, there) => (remote, there),
        };
        if self.can_patch {
            if let Some(patch) = user.patch(&there) {
                self.service.patch(USERS, &remote, &patch).await?;
            }
        } else if !user.is(&there) {
            self.service.put(USERS, &remote, &user.put(&there)).await?;
        }
        Ok(After::There { remote, hash })
    }

    async fn group(&self, one: &Marked) -> std::result::Result<After, Obstacle> {
        let name = sqlx::query_scalar!("SELECT name FROM groups WHERE id = $1", one.object)
            .fetch_optional(self.pool())
            .await?;
        let Some(name) = name else { return Ok(After::Later) };
        let members = sqlx::query_scalar!(
            r#"SELECT o.remote_id AS "remote!" FROM group_members m
               JOIN scim_target_objects o ON o.target_id = $1 AND o.kind = 'user' AND o.object_id = m.account_id
               WHERE m.group_id = $2 AND o.present AND o.remote_id IS NOT NULL"#,
            self.id(),
            one.object,
        )
        .fetch_all(self.pool())
        .await?;
        let group = Group { name, external_id: one.object.to_string(), members: members.into_iter().collect() };
        let hash = group.hash();
        if let (Some(remote), true, Some(sent)) = (&one.remote, one.present, &one.hash)
            && *sent == hash
        {
            return Ok(After::There { remote: remote.clone(), hash });
        }
        let (remote, there) = match self.find(one, GROUPS, ("displayName", &group.name)).await? {
            Found::Conflict(word) => return Ok(After::Conflict(word)),
            Found::Nothing => {
                self.trying(one).await?;
                let most = if self.can_patch { STEP } else { usize::MAX };
                let created = self.service.create(GROUPS, &group.json(most)).await;
                let done = self.created(one, created, hash).await?;
                if let (After::There { remote, .. }, true) = (&done, self.can_patch) {
                    for patch in group.adding(STEP) {
                        self.service.patch(GROUPS, remote, &patch).await?;
                    }
                }
                return Ok(done);
            }
            Found::There(remote, there) => (remote, there),
        };
        if self.can_patch {
            for patch in group.patches(&there) {
                self.service.patch(GROUPS, &remote, &patch).await?;
            }
        } else if let Some(resource) = group.put(&there) {
            self.service.put(GROUPS, &remote, &resource).await?;
        }
        Ok(After::There { remote, hash })
    }

    /// What the service has of an object: under the id kernoid knows, under the identifier kernoid gave it, or under its
    /// name.
    async fn find(
        &self,
        one: &Marked,
        collection: &'static str,
        (attribute, name): (&str, &str),
    ) -> std::result::Result<Found, Obstacle> {
        if let Some(remote) = &one.remote {
            match self.service.get(collection, remote).await {
                Ok(there) if resource::whose(&there, one.object) == Whose::Others => {
                    return Ok(Found::Conflict("other_identifier"));
                }
                Ok(there) => return Ok(Found::There(remote.clone(), there)),
                // Somebody deleted it there: it is made anew.
                Err(failure) if failure.is(404) || failure.is(410) => {}
                Err(failure) => return Err(failure.into()),
            }
        }
        let mut found = self.service.find(collection, "externalId", &one.object.to_string()).await?;
        if found.is_empty() {
            found = self.service.find(collection, attribute, name).await?;
            match found.iter().map(|there| resource::whose(there, one.object)).max_by_key(|whose| *whose as u8) {
                None => return Ok(Found::Nothing),
                Some(Whose::Others) => return Ok(Found::Conflict("other_identifier")),
                Some(Whose::Nobodys) if !self.info.settings.adopt => return Ok(Found::Conflict("exists")),
                Some(_) => {}
            }
        }
        let [there] = found.as_slice() else { return Ok(Found::Conflict("several")) };
        let Some(remote) = resource::id(there).map(str::to_owned) else { return Ok(Found::Conflict("several")) };
        if self.is_anothers(one, &remote).await? {
            return Ok(Found::Conflict("same_id"));
        }
        // A list may leave out a group's members.
        let there = if one.group { self.service.get(collection, &remote).await? } else { there.clone() };
        Ok(Found::There(remote, there))
    }

    async fn created(
        &self,
        one: &Marked,
        created: std::result::Result<String, Failure>,
        hash: [u8; 32],
    ) -> std::result::Result<After, Obstacle> {
        match created {
            // Taking the id would have kernoid change somebody else.
            Ok(remote) if self.is_anothers(one, &remote).await? => Ok(After::Conflict("same_id")),
            Ok(remote) => Ok(After::There { remote, hash }),
            Err(failure) if failure.is(409) => Ok(After::Conflict("exists")),
            Err(failure) => Err(failure.into()),
        }
    }

    /// Whether the service gave this id to another object of kernoid's.
    async fn is_anothers(&self, one: &Marked, remote: &str) -> std::result::Result<bool, Halt> {
        let taken = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM scim_target_objects
                              WHERE target_id = $1 AND kind = $2 AND remote_id = $3 AND object_id <> $4) AS "taken!""#,
            self.id(),
            kind(one),
            remote,
            one.object,
        );
        Ok(taken.fetch_one(self.pool()).await?)
    }

    /// Notes, before anything is created, that something may be there from now on.
    async fn trying(&self, one: &Marked) -> std::result::Result<(), Halt> {
        let mut tx = self.pool().begin().await?;
        self.hold(&mut tx).await?;
        sqlx::query!(
            "UPDATE scim_target_objects SET tried_at = now() WHERE target_id = $1 AND kind = $2 AND object_id = $3",
            self.id(),
            kind(one),
            one.object,
        )
        .execute(&mut *tx)
        .await?;
        Ok(tx.commit().await?)
    }

    /// What no longer belongs there: groups and the erased are deleted, others as the service is set.
    async fn leave(&self, one: &Marked) -> std::result::Result<After, Obstacle> {
        let collection = if one.group { GROUPS } else { USERS };
        let delete = one.group || one.erased || self.info.settings.removal == Removal::Delete;
        if let (Some(remote), false, false, false) = (&one.remote, one.group, one.present, one.erased) {
            return Ok(After::Inactive { remote: remote.clone() });
        }
        let ids: Vec<String> = match &one.remote {
            Some(remote) => vec![remote.clone()],
            // An answer that was lost may have been a yes.
            None if one.tried => {
                let found = self.service.find(collection, "externalId", &one.object.to_string()).await?;
                found.iter().filter_map(resource::id).map(str::to_owned).collect()
            }
            None => Vec::new(),
        };
        let mut left = After::Gone;
        for remote in ids {
            if delete {
                self.service.delete(collection, &remote).await?;
                continue;
            }
            let done = if self.can_patch {
                self.service.patch(collection, &remote, &resource::deactivation()).await
            } else {
                match self.service.get(collection, &remote).await {
                    Ok(there) => self.service.put(collection, &remote, &resource::deactivated(&there)).await,
                    Err(failure) => Err(failure),
                }
            };
            match done {
                Ok(()) => left = After::Inactive { remote },
                Err(failure) if failure.is(404) || failure.is(410) => {}
                Err(failure) => return Err(failure.into()),
            }
        }
        Ok(left)
    }

    async fn note(&self, one: &Marked, done: After) -> std::result::Result<(), Halt> {
        let mut tx = self.pool().begin().await?;
        self.hold(&mut tx).await?;
        let (remote, hash, present) = match done {
            After::Later => {
                sqlx::query!(
                    "UPDATE scim_target_objects SET next_attempt_at = now() + interval '5 seconds'
                     WHERE target_id = $1 AND kind = $2 AND object_id = $3 AND marked = $4",
                    self.id(),
                    kind(one),
                    one.object,
                    one.marked,
                )
                .execute(&mut *tx)
                .await?;
                return Ok(tx.commit().await?);
            }
            After::Conflict(word) | After::Failed(word) => {
                let state = if matches!(done, After::Conflict(_)) { "conflict" } else { "failed" };
                sqlx::query!(
                    "UPDATE scim_target_objects SET tried_at = now(), status = NULL, error = $5, attempts = attempts + 1,
                         state = CASE marked WHEN $4 THEN $6 ELSE 'waiting' END,
                         next_attempt_at = CASE marked WHEN $4 THEN NULL ELSE now() END
                     WHERE target_id = $1 AND kind = $2 AND object_id = $3",
                    self.id(),
                    kind(one),
                    one.object,
                    one.marked,
                    word,
                    state,
                )
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return self.works().await;
            }
            After::There { remote, hash } => (Some(remote), Some(hash), true),
            After::Inactive { remote } => (Some(remote), None, false),
            After::Gone => (None, None, false),
        };
        let forgotten = remote.is_none()
            && sqlx::query!(
                "DELETE FROM scim_target_objects
                 WHERE target_id = $1 AND kind = $2 AND object_id = $3 AND marked = $4",
                self.id(),
                kind(one),
                one.object,
                one.marked,
            )
            .execute(&mut *tx)
            .await?
            .rows_affected()
                > 0;
        if !forgotten {
            sqlx::query!(
                "UPDATE scim_target_objects SET remote_id = $5, sent_hash = $6, present = $7, attempts = 0,
                     tried_at = now(), synced_at = now(), status = NULL, error = NULL,
                     state = CASE marked WHEN $4 THEN 'synced' ELSE 'waiting' END,
                     next_attempt_at = CASE marked WHEN $4 THEN NULL ELSE now() END
                 WHERE target_id = $1 AND kind = $2 AND object_id = $3",
                self.id(),
                kind(one),
                one.object,
                one.marked,
                remote,
                hash.as_ref().map(|hash| hash.as_slice()),
                present,
            )
            .execute(&mut *tx)
            .await?;
        }
        if !one.group && (one.present != present || one.remote != remote) {
            // Their groups have a member more, or less.
            sqlx::query!(
                "UPDATE scim_target_objects SET marked = marked + 1, state = 'waiting', attempts = 0, next_attempt_at = now()
                 WHERE target_id = $1 AND kind = 'group'
                   AND object_id IN (SELECT group_id FROM group_members WHERE account_id = $2)",
                self.id(),
                one.object,
            )
            .execute(&mut *tx)
            .await?;
        }
        if !one.group && one.present && !present && !one.erased {
            sqlx::query!(
                "UPDATE scim_targets SET removals_allowed = removals_allowed - 1 WHERE id = $1 AND removals_allowed > 0",
                self.id()
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        self.works().await
    }

    async fn note_failure(&self, one: &Marked, failure: Failure) -> std::result::Result<(), Halt> {
        let next = match failure.about {
            // The object is not at fault: it is due again with the service.
            About::Login => return self.fails(failure, false).await,
            About::Service => Some(after(pause(one.attempts.saturating_add(1), one.object, failure.after))),
            About::Request => None,
        };
        let state = if next.is_some() { "waiting" } else { "failed" };
        let mut tx = self.pool().begin().await?;
        self.hold(&mut tx).await?;
        sqlx::query!(
            "UPDATE scim_target_objects SET tried_at = now(), status = $5, error = $6, attempts = attempts + 1,
                 state = CASE marked WHEN $4 THEN $7 ELSE 'waiting' END,
                 next_attempt_at = CASE marked WHEN $4 THEN $8 ELSE now() END
             WHERE target_id = $1 AND kind = $2 AND object_id = $3",
            self.id(),
            kind(one),
            one.object,
            one.marked,
            failure.status.map(i32::from),
            failure.word,
            state,
            next as _,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        if failure.about == About::Service { self.fails(failure, false).await } else { self.works().await }
    }

    // Reconciliation

    /// Reads the accounts there and marks what is not as it is to be. Groups are read one by one as they are sent, with
    /// their members: here they are only marked.
    async fn reconcile(&mut self, stop: Stop<'_>) -> std::result::Result<(), Halt> {
        let wanted = self.provisioning.wanted_users(&self.info).await?;
        let rows = sqlx::query!(
            "SELECT object_id, remote_id, present FROM scim_target_objects WHERE target_id = $1 AND kind = 'user'",
            self.id()
        )
        .fetch_all(self.pool())
        .await?;
        let present: HashMap<Uuid, bool> = rows.iter().map(|row| (row.object_id, row.present)).collect();
        let ours: HashMap<&str, Uuid> =
            rows.iter().filter_map(|row| Some((row.remote_id.as_deref()?, row.object_id))).collect();
        let (mut seen, mut differs, mut back, mut foreign) = (HashSet::new(), Vec::new(), Vec::new(), 0_i32);
        let read = self
            .service
            .list(USERS, stop, |id, there| {
                let named = || object_of(there).filter(|object| present.contains_key(object));
                let Some(object) = ours.get(id).copied().or_else(named) else {
                    foreign = foreign.saturating_add(1);
                    return;
                };
                seen.insert(object);
                match wanted.get(&object) {
                    Some(user) if !user.is(there) => differs.push(object),
                    Some(_) => {}
                    // Somebody made them active again.
                    None if present.get(&object) == Some(&false) && resource::active(there) == Some(true) => {
                        back.push(object);
                    }
                    None => {}
                }
            })
            .await;
        match read {
            Ok(()) => {}
            Err(failure) if failure.word == "stopped" => return Err(Halt::Stopped),
            // It stays without: everything else goes on.
            Err(failure) if failure.word == "too_many" => {
                tracing::warn!(target = %self.id(), "a connected service has more accounts than kernoid compares");
            }
            Err(failure) => return self.fails(failure, true).await,
        }
        if read.is_ok() {
            let missing = rows.iter().filter(|row| row.present && row.remote_id.is_some());
            differs.extend(missing.map(|row| row.object_id).filter(|object| !seen.contains(object)));
        }
        // Spread over the day by the service's id, so that they do not all come at once.
        let day = Duration::from_secs(24 * 60 * 60).mul_f64(0.95 + 0.1 * spread(self.id().as_bytes()));
        let mut tx = self.pool().begin().await?;
        self.hold(&mut tx).await?;
        sqlx::query!(
            "UPDATE scim_target_objects SET sent_hash = NULL, marked = marked + 1, state = 'waiting', attempts = 0,
                 next_attempt_at = now(), present = present OR object_id = ANY($3)
             WHERE target_id = $1 AND (kind = 'user' AND (object_id = ANY($2) OR object_id = ANY($3))
                                       OR kind = 'group' AND remote_id IS NOT NULL)",
            self.id(),
            &differs,
            &back,
        )
        .execute(&mut *tx)
        .await?;
        refresh(&mut tx, self.id(), false).await?;
        sqlx::query!(
            "UPDATE scim_targets SET reconcile_at = $2, reconciled_at = now(), foreign_accounts = $3 WHERE id = $1",
            self.id(),
            after(day) as _,
            foreign,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.works().await
    }
}

enum Found {
    Nothing,
    There(String, Value),
    Conflict(&'static str),
}

fn kind(one: &Marked) -> &'static str {
    if one.group { "group" } else { "user" }
}

/// The object of kernoid's a resource says it is.
pub(super) fn object_of(there: &Value) -> Option<Uuid> {
    Uuid::parse_str(resource::text(there, "externalId")?).ok()
}

/// Has the administrators told, in the transaction of what they are told of.
async fn tell(queue: &Queue, connection: &mut PgConnection, stopped: Stopped) -> std::result::Result<(), Halt> {
    let payload = serde_json::to_value(stopped).map_err(internal)?;
    queue.add(connection, NewJob::new(STOPPED, payload)).await.map_err(internal)?;
    Ok(())
}

impl Provisioning {
    /// Everyone who belongs to a service, as it is to have them; people without a name to log in with are left out.
    pub(super) async fn wanted_users(&self, info: &TargetInfo) -> Result<HashMap<Uuid, User>> {
        let ids: Vec<Uuid> =
            sqlx::query_scalar!(r#"SELECT account_id AS "id!" FROM scim_target_people WHERE target_id = $1"#, info.id)
                .fetch_all(self.pool())
                .await
                .map_err(internal)?;
        let mut users = HashMap::with_capacity(ids.len());
        for some in ids.chunks(500) {
            let people = self.oidc.identity.people(some).await?;
            let sent = people
                .iter()
                .filter_map(|person| Some((person.id, User::new(person, &info.settings.mapping, true).ok()?)));
            users.extend(sent);
        }
        Ok(users)
    }

    /// Has a service reconciled now, also one that waits after failures.
    pub async fn ask_reconciliation(&self, target: Uuid) -> Result<bool> {
        let mut tx = self.pool().begin().await.map_err(internal)?;
        let asked = sqlx::query!(
            "UPDATE scim_targets SET reconcile_at = now(), resume_at = NULL
             WHERE id = $1 AND state IN ('on', 'held', 'failing')",
            target
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        if asked.rows_affected() > 0 {
            wake(&self.queue, &mut tx, target, Duration::ZERO).await.map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
        Ok(asked.rows_affected() > 0)
    }
}
