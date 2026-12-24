// SPDX-License-Identifier: AGPL-3.0-or-later
//! The program's own sessions after a login: who is behind a session id (the cookie of its web app), until when, and
//! which login at the provider it came from – so that the provider's back-channel logout ends it. Kept behind a
//! trait, so that a program keeps them where it likes: in its own database with `DbSessions` (the feature `postgres` or
//! `sqlite`), in the process with [`MemorySessions`].

use std::{collections::HashMap, future::Future, pin::Pin, sync::Arc};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::relying::{Login, Principal};

/// How long a session of the program lasts by default.
pub const SESSION_LIFETIME: SignedDuration = SignedDuration::from_hours(8);

/// A session of the program.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub principal: Principal,
    /// For logging out at the provider (`id_token_hint`).
    pub id_token: String,
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("principal", &self.principal)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn new(login: Login, lifetime: SignedDuration) -> Self {
        Self { principal: login.principal, id_token: login.id_token, expires_at: Timestamp::now() + lifetime }
    }

    pub fn expired(&self) -> bool {
        self.expires_at <= Timestamp::now()
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The store of the sessions failed. What happened is for the program's log, not for whoever asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the store of the sessions failed")]
pub struct Unavailable;

/// Where a program keeps its sessions. Ids are random and secret; implementations should keep only their hash.
pub trait Sessions: Send + Sync + std::fmt::Debug + 'static {
    fn put<'a>(&'a self, id: &'a str, session: Session) -> BoxFuture<'a, Result<(), Unavailable>>;
    /// The session, unless there is none or it has expired. A store that cannot tell says [`Unavailable`]: the session may
    /// well be there, and whoever has it is not sent to log in again.
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Session>, Unavailable>>;
    fn remove<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), Unavailable>>;
    /// Ends the sessions a back-channel logout names: those of the provider's login `session`, or all of `subject`.
    fn remove_logins<'a>(
        &'a self,
        subject: Option<&'a str>,
        session: Option<&'a str>,
    ) -> BoxFuture<'a, Result<usize, Unavailable>>;
}

/// Sessions in the process: lost on restart, not shared between processes – for one process, and for tests.
#[derive(Debug, Clone, Default)]
pub struct MemorySessions {
    sessions: Arc<Mutex<HashMap<String, Session>>>,
}

impl MemorySessions {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Sessions for MemorySessions {
    fn put<'a>(&'a self, id: &'a str, session: Session) -> BoxFuture<'a, Result<(), Unavailable>> {
        Box::pin(async move {
            let mut sessions = self.sessions.lock().await;
            sessions.retain(|_, session| !session.expired());
            sessions.insert(id.to_owned(), session);
            Ok(())
        })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Session>, Unavailable>> {
        Box::pin(async move { Ok(self.sessions.lock().await.get(id).filter(|session| !session.expired()).cloned()) })
    }

    fn remove<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), Unavailable>> {
        Box::pin(async move {
            self.sessions.lock().await.remove(id);
            Ok(())
        })
    }

    fn remove_logins<'a>(
        &'a self,
        subject: Option<&'a str>,
        session: Option<&'a str>,
    ) -> BoxFuture<'a, Result<usize, Unavailable>> {
        Box::pin(async move {
            let mut sessions = self.sessions.lock().await;
            let before = sessions.len();
            sessions.retain(|_, kept| {
                let principal = &kept.principal;
                let named = match (subject, session) {
                    (_, Some(sid)) => principal.session.as_deref() == Some(sid),
                    (Some(sub), None) => principal.subject == sub,
                    (None, None) => false,
                };
                !named
            });
            Ok(before - sessions.len())
        })
    }
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub use kept::{DbSessions, migrate, part};
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub use kernoid_db;

/// The migration of [`DbSessions`] for a program's own schema in PostgreSQL, with a history apart from the program's
/// (`_kernoid_auth_migrations`): the same table as [`migrate`] makes.
#[cfg(feature = "postgres")]
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod kept {
    use std::sync::{Arc, LazyLock};

    use kernoid_db::op::{above, at_most, is, now};
    use kernoid_db::{Collection, Db, Error, Field, Index, Migrated, Object, One, Part, Row, Step};

    use super::{BoxFuture, Session, Sessions, Unavailable};

    /// Sessions in the program's database, PostgreSQL or SQLite, in a table of their own (`kernoid_auth_sessions`): shared
    /// between processes and kept over a restart. Only the hash of a session's id is stored; the tokens beside it are for
    /// whoever can read the database, so the program must keep that to itself.
    #[derive(Debug, Clone)]
    pub struct DbSessions {
        db: Db,
    }

    /// The sessions' part: one collection (KPR 0025, 3).
    pub fn part() -> &'static Part {
        static PART: LazyLock<Part> =
            LazyLock::new(|| Part::declare("auth", versions()).expect("the sessions' declaration is sound"));
        &PART
    }

    /// Makes the sessions' table or brings it to the newest version – once at start, by a role that may create tables.
    pub async fn migrate(db: &Db) -> Result<Migrated, Error> {
        db.migrate(part()).await
    }

    fn versions() -> Vec<Vec<Step>> {
        let sessions = Collection::new("kernoid_auth_sessions")
            .field(Field::bytes("id_hash").max(32))
            .field(Field::json("principal"))
            .field(Field::text("id_token"))
            // From the principal, to end the sessions a back-channel logout names.
            .field(Field::text("subject"))
            .field(Field::text("provider_session").optional())
            .field(Field::time("expires_at"))
            .key(&["id_hash"])
            .index(Index::new("by_subject").up("subject"))
            .index(Index::new("by_provider_session").up("provider_session"));
        vec![vec![Step::Create(sessions)]]
    }

    fn sessions() -> &'static Arc<Collection> {
        part().of("kernoid_auth_sessions")
    }

    /// Only this is stored of a session's id.
    pub(super) fn id_hash(id: &str) -> Vec<u8> {
        kernoid_crypt::secret::lookup_hash(id).to_vec()
    }

    fn kept(id: &str) -> One {
        sessions().at([id_hash(id)])
    }

    fn read(row: &Row) -> Result<Session, Error> {
        let principal = serde_json::from_value(row.get("principal")?)
            .map_err(|error| Error::Schema(format!("a session's principal: {error}")))?;
        Ok(Session { principal, id_token: row.get("id_token")?, expires_at: row.get("expires_at")? })
    }

    /// What failed is logged; the caller only learns that it did.
    fn logged<T>(result: Result<T, Error>, what: &str) -> Result<T, Unavailable> {
        result.inspect_err(|error| tracing::error!(%error, "kernoid-auth sessions: {what}")).map_err(|_| Unavailable)
    }

    impl DbSessions {
        /// The sessions in a sqlx pool of PostgreSQL or SQLite, or in a [`Db`]; [`migrate`] has made their table.
        pub fn new(db: impl Into<Db>) -> Self {
            Self { db: db.into() }
        }

        /// Removes expired sessions; how many.
        pub async fn clean_up(&self) -> Result<u64, Error> {
            self.db.remove_all(sessions().all().when(at_most("expires_at", now()))).await
        }
    }

    impl Sessions for DbSessions {
        fn put<'a>(&'a self, id: &'a str, session: Session) -> BoxFuture<'a, Result<(), Unavailable>> {
            Box::pin(async move {
                let object = Object::new()
                    .set("id_hash", id_hash(id))
                    .set("principal", serde_json::to_value(&session.principal).unwrap_or_default())
                    .set("id_token", session.id_token)
                    .set("subject", session.principal.subject)
                    .set("provider_session", session.principal.session)
                    .set("expires_at", session.expires_at);
                logged(self.db.put(sessions(), object).await, "storing a session").map(drop)
            })
        }

        fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Session>, Unavailable>> {
            Box::pin(async move {
                let row = self.db.get(kept(id).when(above("expires_at", now()))).await;
                let row = logged(row, "reading a session")?;
                row.map(|row| logged(read(&row), "reading a session")).transpose()
            })
        }

        fn remove<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), Unavailable>> {
            Box::pin(async move { logged(self.db.remove(kept(id)).await, "removing a session").map(drop) })
        }

        fn remove_logins<'a>(
            &'a self,
            subject: Option<&'a str>,
            session: Option<&'a str>,
        ) -> BoxFuture<'a, Result<usize, Unavailable>> {
            Box::pin(async move {
                let named = match (subject, session) {
                    (_, Some(sid)) => sessions().by("by_provider_session").when(is("provider_session", sid)),
                    (Some(sub), None) => sessions().by("by_subject").when(is("subject", sub)),
                    (None, None) => return Ok(0),
                };
                logged(self.db.remove_all(named).await, "back-channel logout").map(|ended| ended as usize)
            })
        }
    }
}

#[cfg(all(test, any(feature = "postgres", feature = "sqlite")))]
mod tests {
    #[test]
    fn debug_shows_no_secrets() {
        let session = super::Session {
            principal: serde_json::from_value(serde_json::json!({ "subject": "s", "roles": [] })).unwrap(),
            id_token: "secret".into(),
            expires_at: jiff::Timestamp::now(),
        };
        assert!(!format!("{session:?}").contains("secret"));
    }

    /// Sessions stored before are found by the same hash: SHA-256 of the session id.
    #[test]
    fn id_hashes_stay_as_they_were() {
        let hash = super::kept::id_hash("session-id");
        assert_eq!(
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "4bdf1e15df716f27ff6ebcc119aa4b8863a221cd54e87772d824888f4aeac5c0"
        );
    }
}
