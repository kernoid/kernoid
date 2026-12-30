// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a first run would do at a service (KPR 0023, 9.3), found out by reading alone.

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    Provisioning,
    client::{Failure, GROUPS, Service, USERS},
    marks::wake,
    resource::{self, Whose},
    settings::{Removal, TargetInfo},
    sync::{Halt, object_of},
};
use crate::{Result, internal};

/// How many of each kind are named.
const NAMED: usize = 20;

/// How many objects something would happen to, and the first of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Affected {
    pub count: u32,
    /// Accounts or groups of kernoid's.
    pub first: Vec<Uuid>,
}

impl Affected {
    fn of(mut objects: Vec<Uuid>) -> Self {
        objects.sort_unstable();
        let count = u32::try_from(objects.len()).unwrap_or(u32::MAX);
        objects.truncate(NAMED);
        Self { count, first: objects }
    }
}

/// What would happen to accounts, or to groups.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changes {
    pub create: Affected,
    /// There already, and taken over.
    pub adopt: Affected,
    pub change: Affected,
    pub unchanged: Affected,
    pub deactivate: Affected,
    pub delete: Affected,
    /// There already under the same name, and somebody else's.
    pub conflict: Affected,
    /// Without a name to log in with.
    pub unusable: Affected,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Findings {
    pub accounts: Changes,
    /// Of groups that are there, whether their members change is not looked at.
    pub groups: Changes,
    /// Accounts there that kernoid has nothing to do with.
    pub foreign_accounts: u32,
}

/// The last preview of a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// `running`, `done` or `failed`.
    pub state: String,
    pub started_at: Timestamp,
    pub ended_at: Option<Timestamp>,
    pub error: Option<String>,
    /// Of the present settings, and no older than a day: the service may be switched on.
    pub current: bool,
    pub result: Option<Findings>,
}

/// What a service has under a name or an identifier of ours.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Unchanged,
    Change,
    Adopt,
    Conflict,
}

impl Provisioning {
    /// Has the worker look at a service as it is set up now.
    pub async fn ask_preview(&self, target: Uuid) -> Result<()> {
        let mut tx = self.pool().begin().await.map_err(internal)?;
        sqlx::query!(
            "INSERT INTO scim_target_previews (target_id, revision, state)
             SELECT id, revision, 'running' FROM scim_targets WHERE id = $1
             ON CONFLICT (target_id) DO UPDATE SET revision = excluded.revision, state = 'running', started_at = now(),
                 ended_at = NULL, error = NULL, result = NULL",
            target
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        wake(&self.queue, &mut tx, target, Duration::ZERO).await.map_err(internal)?;
        tx.commit().await.map_err(internal)
    }

    pub(super) async fn preview_if_asked(
        &self,
        info: &TargetInfo,
        service: &Service,
        stop: &(dyn Fn() -> bool + Sync),
    ) -> std::result::Result<(), Halt> {
        // Of the settings read before; a change since is a revision this preview does not have.
        let asked = sqlx::query!(
            r#"UPDATE scim_target_previews SET revision = $2 WHERE target_id = $1 AND state = 'running'
               RETURNING started_at"#,
            info.id,
            info.revision,
        )
        .fetch_optional(self.pool())
        .await?;
        let Some(asked) = asked else { return Ok(()) };
        let found = match self.look(info, service, stop).await {
            Ok(found) => found,
            Err(halt) => return Err(halt),
        };
        let (state, error, result) = match found {
            Ok(found) => ("done", None, Some(serde_json::to_value(found).map_err(internal)?)),
            Err(failure) if failure.word == "stopped" => return Err(Halt::Stopped),
            Err(failure) => ("failed", Some(failure.word), None),
        };
        sqlx::query!(
            "UPDATE scim_target_previews SET state = $2, error = $3, result = $4, ended_at = now()
             WHERE target_id = $1 AND started_at = $5 AND state = 'running'",
            info.id,
            state,
            error,
            result,
            asked.started_at as _,
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn look(
        &self,
        info: &TargetInfo,
        service: &Service,
        stop: &(dyn Fn() -> bool + Sync),
    ) -> std::result::Result<std::result::Result<Findings, Failure>, Halt> {
        let users = self.wanted_users(info).await?;
        let people: Vec<Uuid> =
            sqlx::query_scalar!(r#"SELECT account_id AS "id!" FROM scim_target_people WHERE target_id = $1"#, info.id)
                .fetch_all(self.pool())
                .await?;
        let groups = sqlx::query!(
            r#"SELECT g.id, g.name FROM scim_target_groups t JOIN groups g ON g.id = t.group_id WHERE t.target_id = $1"#,
            info.id
        )
        .fetch_all(self.pool())
        .await?;
        let rows = sqlx::query!(
            r#"SELECT o.kind, o.object_id, o.remote_id, o.present,
                      EXISTS (SELECT 1 FROM accounts a WHERE a.id = o.object_id AND a.removed_at IS NULL) AS "known!"
               FROM scim_target_objects o WHERE o.target_id = $1"#,
            info.id
        )
        .fetch_all(self.pool())
        .await?;
        let known = |kind: &str| -> HashMap<&str, Uuid> {
            let of_kind = rows.iter().filter(|row| row.kind == kind);
            of_kind.filter_map(|row| Some((row.remote_id.as_deref()?, row.object_id))).collect()
        };

        let names = users.iter().map(|(id, user)| (user.user_name.to_lowercase(), *id)).collect();
        let mut there = Fates::new(info, users.keys().copied().collect(), names, known("user"));
        let read = service.list(USERS, stop, |id, one| there.see(id, one, "userName", |object| users[&object].is(one)));
        if let Err(failure) = read.await {
            return Ok(Err(failure));
        }
        let mut found = Findings { foreign_accounts: there.foreign, accounts: there.changes(), ..Findings::default() };
        let unusable = people.into_iter().filter(|id| !users.contains_key(id)).collect();
        found.accounts.unusable = Affected::of(unusable);
        let leaving = |kind: &str, delete: bool| {
            let wanted =
                |id: &Uuid| if kind == "user" { users.contains_key(id) } else { groups.iter().any(|g| g.id == *id) };
            let of_kind = rows.iter().filter(|row| row.kind == kind && row.present && !wanted(&row.object_id));
            let deleted = |known: bool| kind == "group" || !known || info.settings.removal == Removal::Delete;
            Affected::of(of_kind.filter(|row| deleted(row.known) == delete).map(|row| row.object_id).collect())
        };
        found.accounts.deactivate = leaving("user", false);
        found.accounts.delete = leaving("user", true);

        // Services without groups are asked for them only if some are to go there.
        if !groups.is_empty() {
            let named = groups.iter().map(|group| (group.name.to_lowercase(), group.id)).collect();
            let by_id: HashMap<Uuid, &str> = groups.iter().map(|group| (group.id, group.name.as_str())).collect();
            let mut there = Fates::new(info, by_id.keys().copied().collect(), named, known("group"));
            let read = service.list(GROUPS, stop, |id, one| {
                there.see(id, one, "displayName", |object| {
                    resource::text(one, "displayName") == by_id.get(&object).copied()
                });
            });
            if let Err(failure) = read.await {
                return Ok(Err(failure));
            }
            found.groups = there.changes();
        }
        found.groups.delete = leaving("group", true);
        Ok(Ok(found))
    }
}

/// What is there of those who are to be there.
struct Fates<'f> {
    adopt: bool,
    wanted: HashSet<Uuid>,
    names: HashMap<String, Uuid>,
    known: HashMap<&'f str, Uuid>,
    fates: HashMap<Uuid, Fate>,
    /// Found by id or identifier, which counts before a name.
    sure: HashSet<Uuid>,
    foreign: u32,
}

impl<'f> Fates<'f> {
    fn new(
        info: &TargetInfo,
        wanted: HashSet<Uuid>,
        names: HashMap<String, Uuid>,
        known: HashMap<&'f str, Uuid>,
    ) -> Self {
        let adopt = info.settings.adopt;
        Self { adopt, wanted, names, known, fates: HashMap::new(), sure: HashSet::new(), foreign: 0 }
    }

    fn see(&mut self, id: &str, one: &serde_json::Value, name: &str, same: impl Fn(Uuid) -> bool) {
        let ours = self.known.get(id).copied().or_else(|| object_of(one).filter(|id| self.wanted.contains(id)));
        if let Some(object) = ours {
            if self.wanted.contains(&object) {
                let fate = match resource::whose(one, object) {
                    Whose::Others => Fate::Conflict,
                    _ if same(object) => Fate::Unchanged,
                    _ => Fate::Change,
                };
                self.fates.insert(object, fate);
                self.sure.insert(object);
            }
            return;
        }
        let named = resource::text(one, name).and_then(|name| self.names.get(&name.to_lowercase())).copied();
        let Some(object) = named else {
            self.foreign = self.foreign.saturating_add(1);
            return;
        };
        if self.sure.contains(&object) {
            return;
        }
        let free = resource::whose(one, object) == Whose::Nobodys;
        // Two of one name: kernoid cannot tell which.
        let fate = if free && self.adopt && !self.fates.contains_key(&object) { Fate::Adopt } else { Fate::Conflict };
        self.fates.insert(object, fate);
    }

    fn changes(&self) -> Changes {
        let with = |fate: Option<Fate>| {
            Affected::of(self.wanted.iter().filter(|id| self.fates.get(id).copied() == fate).copied().collect())
        };
        Changes {
            create: with(None),
            adopt: with(Some(Fate::Adopt)),
            change: with(Some(Fate::Change)),
            unchanged: with(Some(Fate::Unchanged)),
            conflict: with(Some(Fate::Conflict)),
            ..Changes::default()
        }
    }
}
