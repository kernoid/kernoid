// SPDX-License-Identifier: AGPL-3.0-or-later
//! Runs against PostgreSQL: set `DATABASE_URL` to a role that may create databases and roles (each test gets its own
//! database; roles are shared by the cluster).

use std::sync::Arc;

use bytes::Bytes;
use kernoid_config::Blob;
use kernoid_store::{
    BlobError, BlobStore, KeyError, MainKeys, MemoryObjects, ObjectError, Objects, TenantKeys, crypto::Key, objects,
    rewrap::Tally, under_main_key,
};
use sqlx::PgPool;
use uuid::Uuid;

/// The role every test here takes on as the runtime role; created once, never given rights outside the test database.
const RUNTIME: &str = "kernoid_test_runtime";

async fn runtime_role(pool: &PgPool) {
    // CREATE ROLE has no IF NOT EXISTS; tests run in parallel, so a concurrent creation is fine too.
    let _ = sqlx::query!("CREATE ROLE kernoid_test_runtime NOLOGIN").execute(pool).await;
    sqlx::query!(r#"SELECT 1 AS "granted!" FROM kernoid_grant_runtime($1)"#, RUNTIME as &str)
        .fetch_one(pool)
        .await
        .unwrap();
}

/// Error code of `run` as the runtime role, or None if it succeeded; rolls back either way.
async fn as_runtime(
    pool: &PgPool,
    run: impl AsyncFnOnce(&mut sqlx::PgConnection) -> sqlx::Result<()>,
) -> Option<String> {
    let mut tx = pool.begin().await.unwrap();
    sqlx::query!("SET LOCAL ROLE kernoid_test_runtime").execute(&mut *tx).await.unwrap();
    let result = run(&mut tx).await;
    tx.rollback().await.unwrap();
    result.err().map(|error| error.as_database_error().and_then(|e| e.code()).unwrap_or_default().into_owned())
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn runtime_role_reads_and_adds_events_only(pool: PgPool) {
    runtime_role(&pool).await;
    let insert = async |c: &mut sqlx::PgConnection| {
        sqlx::query!(
            "INSERT INTO events (instance_id, owner, aggregate_type, aggregate_id, sequence, event_type, revision, \
             payload, creator) VALUES (gen_random_uuid(), gen_random_uuid(), 'account', 'a', 1, 'account.added', 1, '{}', 'system')"
        )
        .execute(c)
        .await
        .map(drop)
    };
    assert_eq!(as_runtime(&pool, insert).await, None);
    let select =
        async |c: &mut sqlx::PgConnection| sqlx::query!("SELECT position FROM events").fetch_all(c).await.map(drop);
    assert_eq!(as_runtime(&pool, select).await, None);

    // 42501: insufficient privilege – refused before the append-only triggers are even reached.
    let update =
        async |c: &mut sqlx::PgConnection| sqlx::query!("UPDATE events SET creator = 'x'").execute(c).await.map(drop);
    assert_eq!(as_runtime(&pool, update).await.as_deref(), Some("42501"));
    let delete = async |c: &mut sqlx::PgConnection| sqlx::query!("DELETE FROM events").execute(c).await.map(drop);
    assert_eq!(as_runtime(&pool, delete).await.as_deref(), Some("42501"));
    let disable = async |c: &mut sqlx::PgConnection| {
        sqlx::query!("ALTER TABLE events DISABLE TRIGGER events_no_update_or_delete").execute(c).await.map(drop)
    };
    assert_eq!(as_runtime(&pool, disable).await.as_deref(), Some("42501"));
    let create =
        async |c: &mut sqlx::PgConnection| sqlx::query!("CREATE TABLE intruder (x int)").execute(c).await.map(drop);
    assert_eq!(as_runtime(&pool, create).await.as_deref(), Some("42501"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn grant_function_is_not_for_everyone(pool: PgPool) {
    runtime_role(&pool).await;
    let grant = async |c: &mut sqlx::PgConnection| {
        sqlx::query!(r#"SELECT 1 AS "granted!" FROM kernoid_grant_runtime('kernoid_test_runtime')"#)
            .fetch_one(c)
            .await
            .map(drop)
    };
    assert_eq!(as_runtime(&pool, grant).await.as_deref(), Some("42501"));
}

#[tokio::test]
async fn connections_carry_the_limits() {
    let runtime = kernoid_store::connect(&kernoid_config::Database {
        url: std::env::var("DATABASE_URL").expect("DATABASE_URL").as_str().into(),
        migrate_url: None,
        max_connections: 1,
        statement_timeout_ms: 1234,
        idle_in_transaction_timeout_ms: 5678,
        schema: None,
    })
    .await
    .unwrap();
    let limits = sqlx::query!(
        r#"SELECT current_setting('statement_timeout') AS "statement!",
                  current_setting('idle_in_transaction_session_timeout') AS "idle!""#
    )
    .fetch_one(&runtime)
    .await
    .unwrap();
    assert_eq!((limits.statement.as_str(), limits.idle.as_str()), ("1234ms", "5678ms"));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn runtime_role_keeps_cursors_and_keys_but_cannot_remove_them(pool: PgPool) {
    runtime_role(&pool).await;
    let cursor = async |c: &mut sqlx::PgConnection| {
        sqlx::query!("INSERT INTO projection_cursors (name) VALUES ('p')").execute(&mut *c).await?;
        sqlx::query!("UPDATE projection_cursors SET position = 1 WHERE name = 'p'").execute(&mut *c).await.map(drop)
    };
    assert_eq!(as_runtime(&pool, cursor).await, None);
    let key = async |c: &mut sqlx::PgConnection| {
        sqlx::query!("INSERT INTO tenant_keys (tenant_id, number, wrapped, main_key) VALUES (gen_random_uuid(), 1, '', '\\x0123456789abcdef')")
            .execute(&mut *c)
            .await?;
        sqlx::query!("SELECT number FROM tenant_keys").fetch_all(&mut *c).await.map(drop)
    };
    assert_eq!(as_runtime(&pool, key).await, None);

    let remove_cursor =
        async |c: &mut sqlx::PgConnection| sqlx::query!("DELETE FROM projection_cursors").execute(c).await.map(drop);
    assert_eq!(as_runtime(&pool, remove_cursor).await.as_deref(), Some("42501"));
    // A key goes with its tenant, once that is deleted, and not before.
    for (removed, refused) in [(false, Some("42501")), (true, None)] {
        let remove_key = async |c: &mut sqlx::PgConnection| {
            let (instance, tenant) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
            sqlx::query!("INSERT INTO instances (id, name) VALUES ($1, 'i')", instance).execute(&mut *c).await?;
            sqlx::query!(
                "INSERT INTO tenants (id, instance_id, name, removed_at)
                 VALUES ($1, $2, 't', CASE WHEN $3 THEN now() END)",
                tenant,
                instance,
                removed,
            )
            .execute(&mut *c)
            .await?;
            sqlx::query!("INSERT INTO tenant_keys (tenant_id, number, wrapped, main_key) VALUES ($1, 1, '', '\\x0123456789abcdef')", tenant)
                .execute(&mut *c)
                .await?;
            sqlx::query!("DELETE FROM tenant_keys WHERE tenant_id = $1", tenant).execute(c).await.map(drop)
        };
        assert_eq!(as_runtime(&pool, remove_key).await.as_deref(), refused);
    }
    let change_key = async |c: &mut sqlx::PgConnection| {
        sqlx::query!("UPDATE tenant_keys SET wrapped = ''").execute(c).await.map(drop)
    };
    assert_eq!(as_runtime(&pool, change_key).await.as_deref(), Some("42501"));
}

/// INSERT … ON CONFLICT … DO UPDATE needs UPDATE: every move out of a mailbox records the expunged UID that way.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn runtime_role_may_record_an_expunged_uid_again(pool: PgPool) {
    runtime_role(&pool).await;
    let rights = sqlx::query!(
        r#"SELECT has_column_privilege($1, 'mailbox_expunged', 'modseq', 'UPDATE') AS "modseq!",
                  has_column_privilege($1, 'mailbox_expunged', 'uid', 'UPDATE') AS "uid!""#,
        RUNTIME
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(rights.modseq);
    assert!(!rights.uid);
}

/// The relay locks a stream's row and counts its bytes as records and originals arrive (kernoid-relay's `v2`): the runtime
/// role may do both – and change nothing else of a stream.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn runtime_role_may_count_the_bytes_of_a_stream(pool: PgPool) {
    runtime_role(&pool).await;
    let lock = async |c: &mut sqlx::PgConnection| {
        sqlx::query!("SELECT stream FROM relay_streams WHERE space = $1 AND stream = $2 FOR UPDATE", "s", "t")
            .fetch_optional(c)
            .await
            .map(drop)
    };
    assert_eq!(as_runtime(&pool, lock).await, None);
    let count = async |c: &mut sqlx::PgConnection| {
        sqlx::query!("UPDATE relay_streams SET bytes = bytes + $3 WHERE space = $1 AND stream = $2", "s", "t", 1_i64)
            .execute(c)
            .await
            .map(drop)
    };
    assert_eq!(as_runtime(&pool, count).await, None);
    let change = async |c: &mut sqlx::PgConnection| {
        sqlx::query!("UPDATE relay_streams SET inbox = true WHERE space = $1", "s").execute(c).await.map(drop)
    };
    assert_eq!(as_runtime(&pool, change).await.as_deref(), Some("42501"));
}

/// A blob store over memory whose raw content the test can see and change.
fn blobs(pool: &PgPool, main: Key) -> (BlobStore, Arc<MemoryObjects>) {
    let memory = Arc::new(MemoryObjects::new());
    let keys = Arc::new(TenantKeys::new(pool.clone(), main));
    (BlobStore::new(memory.clone(), keys), memory)
}

async fn raw(memory: &MemoryObjects, tenant: Uuid, key: &str) -> Bytes {
    memory.read(&format!("tenants/{tenant}/{key}")).await.unwrap()
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn content_is_encrypted_per_tenant(pool: PgPool) {
    let (store, memory) = blobs(&pool, Key::random().unwrap());
    let (a, b) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    let content = Bytes::from_static(b"Subject: hello\r\n\r\nthe body of a message");
    store.put(a, "mail/1", content.clone()).await.unwrap();
    store.put(b, "mail/1", content.clone()).await.unwrap();
    assert_eq!(store.get(a, "mail/1").await.unwrap(), content);
    assert_eq!(store.get(b, "mail/1").await.unwrap(), content);

    // At rest: ciphertext only, and different for each tenant.
    let (raw_a, raw_b) = (raw(&memory, a, "mail/1").await, raw(&memory, b, "mail/1").await);
    assert!(!raw_a.windows(content.len()).any(|window| window == content.as_ref()));
    assert_ne!(raw_a, raw_b);

    // One key per tenant, created on first write, stored wrapped: nonce, key, tag.
    let keys =
        sqlx::query!(r#"SELECT tenant_id, number, length(wrapped) AS "len!" FROM tenant_keys ORDER BY tenant_id"#)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(keys.iter().map(|k| (k.tenant_id, k.number)).collect::<Vec<_>>(), [(a, 1), (b, 1)]);
    assert!(keys.iter().all(|k| k.len == 24 + 32 + 16));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn changed_or_moved_content_is_refused(pool: PgPool) {
    let (store, memory) = blobs(&pool, Key::random().unwrap());
    let (a, b) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    store.put(a, "mail/1", Bytes::from_static(b"for tenant a")).await.unwrap();
    store.put(b, "mail/1", Bytes::from_static(b"for tenant b")).await.unwrap();
    let sealed = raw(&memory, a, "mail/1").await;

    // Copied to another tenant (whose key has the same number) or to another path.
    memory.put(&format!("tenants/{b}/mail/1"), sealed.clone()).await.unwrap();
    assert!(matches!(store.get(b, "mail/1").await, Err(BlobError::Crypto(_))));
    memory.put(&format!("tenants/{a}/mail/2"), sealed.clone()).await.unwrap();
    assert!(matches!(store.get(a, "mail/2").await, Err(BlobError::Crypto(_))));

    // Changed in place.
    let mut changed = sealed.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    memory.put(&format!("tenants/{a}/mail/1"), Bytes::from(changed)).await.unwrap();
    assert!(matches!(store.get(a, "mail/1").await, Err(BlobError::Crypto(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_wrong_main_key_reads_nothing(pool: PgPool) {
    let tenant = Uuid::from_u128(1);
    let (store, memory) = blobs(&pool, Key::random().unwrap());
    store.put(tenant, "mail/1", Bytes::from_static(b"secret")).await.unwrap();

    let other = BlobStore::new(memory, Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap())));
    assert!(matches!(other.get(tenant, "mail/1").await, Err(BlobError::TenantKey(KeyError::Crypto { .. }))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn concurrent_first_writes_share_one_key(pool: PgPool) {
    let tenant = Uuid::from_u128(1);
    let main = Key::random().unwrap();
    let memory = Arc::new(MemoryObjects::new());
    let writers = (0..8).map(|i| {
        // Separate key managers, as in separate processes.
        let store = BlobStore::new(memory.clone(), Arc::new(TenantKeys::new(pool.clone(), main.clone())));
        tokio::spawn(async move { store.put(tenant, &format!("mail/{i}"), Bytes::from(format!("{i}"))).await })
    });
    for writer in writers {
        writer.await.unwrap().unwrap();
    }
    let reader = BlobStore::new(memory, Arc::new(TenantKeys::new(pool.clone(), main)));
    for i in 0..8 {
        assert_eq!(reader.get(tenant, &format!("mail/{i}")).await.unwrap(), format!("{i}"));
    }
    let count = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM tenant_keys"#).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 1);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn ping_and_paths(pool: PgPool) {
    let keys = Arc::new(TenantKeys::new(pool, Key::random().unwrap()));
    let store = BlobStore::from_config(&Blob::Memory, keys).unwrap();
    store.ping().await.unwrap();
    assert!(matches!(store.get(Uuid::from_u128(1), "missing").await, Err(BlobError::NotFound)));
    assert!(matches!(store.put(Uuid::from_u128(1), "../x", Bytes::new()).await, Err(BlobError::InvalidKey(_))));
    store.delete(Uuid::from_u128(1), "missing").await.unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn objects_in_postgresql_are_sealed_and_limited(pool: PgPool) {
    let tenant = Uuid::from_u128(1);
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let store = BlobStore::open(&Blob::Database, keys.clone(), pool.clone()).unwrap();
    assert!(matches!(BlobStore::from_config(&Blob::Database, keys), Err(BlobError::NeedsDatabase)));
    store.ping().await.unwrap();
    store.put(tenant, "avatars/a/1", Bytes::from_static(b"picture")).await.unwrap();
    store.put(tenant, "avatars/a/1", Bytes::from_static(b"another")).await.unwrap();
    assert_eq!(store.get(tenant, "avatars/a/1").await.unwrap(), "another");
    // Sealed like everything else: the table holds no plain content.
    let stored = sqlx::query_scalar!("SELECT content FROM blob_objects").fetch_one(&pool).await.unwrap();
    assert!(!stored.windows(7).any(|w| w == b"another"));
    // Bound to its path: moved elsewhere, it no longer opens.
    sqlx::query!("UPDATE blob_objects SET path = 'tenants/00000000-0000-0000-0000-000000000001/x'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.get(tenant, "x").await.is_err());
    store.delete(tenant, "x").await.unwrap();
    assert!(matches!(store.get(tenant, "x").await, Err(BlobError::NotFound)));
    // As much as an object may have fits the table once it is sealed, to the byte.
    let largest = Bytes::from(vec![7u8; kernoid_store::DATABASE_OBJECT_LIMIT]);
    store.put(tenant, "big", largest.clone()).await.unwrap();
    assert!(store.get(tenant, "big").await.unwrap() == largest);
    let one_more = sqlx::query!("UPDATE blob_objects SET content = content || '\\x00'").execute(&pool).await;
    assert!(one_more.unwrap_err().to_string().contains("blob_objects_content_check"));
    let large = Bytes::from(vec![0u8; kernoid_store::DATABASE_OBJECT_LIMIT + 1]);
    assert!(matches!(store.put(tenant, "big", large).await, Err(BlobError::TooLarge(_))));
    // The runtime role may keep objects there.
    runtime_role(&pool).await;
    let write = async |c: &mut sqlx::PgConnection| {
        sqlx::query!("INSERT INTO blob_objects (path, content) VALUES ('p', '\\x00')").execute(c).await.map(drop)
    };
    assert_eq!(as_runtime(&pool, write).await, None);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn rotated_tenant_keys_keep_old_content_readable(pool: PgPool) {
    let tenant = Uuid::from_u128(1);
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let memory = Arc::new(MemoryObjects::new());
    let store = BlobStore::new(memory.clone(), keys.clone());
    store.put(tenant, "old", Bytes::from_static(b"before")).await.unwrap();

    assert_eq!(keys.rotate(tenant).await.unwrap(), 2);
    store.put(tenant, "new", Bytes::from_static(b"after")).await.unwrap();
    assert_eq!(&raw(&memory, tenant, "old").await[5..9], 1u32.to_be_bytes());
    assert_eq!(&raw(&memory, tenant, "new").await[5..9], 2u32.to_be_bytes());
    assert_eq!(store.get(tenant, "old").await.unwrap(), "before");
    assert_eq!(store.get(tenant, "new").await.unwrap(), "after");
    // Other tenants are not affected.
    store.put(Uuid::from_u128(2), "x", Bytes::new()).await.unwrap();
    assert_eq!(&raw(&memory, Uuid::from_u128(2), "x").await[5..9], 1u32.to_be_bytes());
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn main_key_rotation_rewraps_everything(pool: PgPool) {
    let (old, new) = (Key::random().unwrap(), Key::random().unwrap());
    let memory = Arc::new(MemoryObjects::new());
    let before = BlobStore::new(memory.clone(), Arc::new(TenantKeys::new(pool.clone(), old.clone())));
    for tenant in 1..=3 {
        before.put(Uuid::from_u128(tenant), "mail/1", Bytes::from(format!("tenant {tenant}"))).await.unwrap();
    }

    // New main key configured, old one kept as previous: everything stays readable before the rewrap.
    let both = MainKeys::new(new.clone(), vec![old.clone()]);
    let keys = under_main_key(&pool, &both);
    assert_eq!(keys.count(&both).await.unwrap(), Tally { previous: 3, ..Tally::default() });
    let during = BlobStore::new(memory.clone(), Arc::new(TenantKeys::with_main_keys(pool.clone(), both.clone())));
    assert_eq!(during.get(Uuid::from_u128(1), "mail/1").await.unwrap(), "tenant 1");

    assert_eq!(keys.seal_again(&both).await.unwrap(), Tally { current: 3, again: 3, ..Tally::default() });
    assert_eq!(keys.seal_again(&both).await.unwrap(), Tally { current: 3, ..Tally::default() });

    // The old main key is no longer needed – and no longer enough.
    let after = BlobStore::new(memory.clone(), Arc::new(TenantKeys::new(pool.clone(), new)));
    for tenant in 1..=3 {
        assert_eq!(after.get(Uuid::from_u128(tenant), "mail/1").await.unwrap(), format!("tenant {tenant}"));
    }
    let stale = BlobStore::new(memory, Arc::new(TenantKeys::new(pool.clone(), old)));
    assert!(matches!(stale.get(Uuid::from_u128(1), "mail/1").await, Err(BlobError::TenantKey(_))));
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_key_no_main_key_opens_is_counted_and_left(pool: PgPool) {
    let tenant = Uuid::from_u128(1);
    TenantKeys::new(pool.clone(), Key::random().unwrap()).current(tenant).await.unwrap();
    // A main key that never wrapped anything: the existing key is "unknown" and cannot be rewrapped.
    let unrelated = MainKeys::new(Key::random().unwrap(), Vec::new());
    let keys = under_main_key(&pool, &unrelated);
    assert_eq!(keys.count(&unrelated).await.unwrap(), Tally { unknown: 1, ..Tally::default() });
    assert_eq!(keys.seal_again(&unrelated).await.unwrap(), Tally { unknown: 1, ..Tally::default() });
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn one_process_holds_a_lock(pool: sqlx::PgPool) {
    use kernoid_store::lock::Lock;
    let first = Lock::try_take(&pool, "rotation").await.unwrap().expect("free");
    assert!(Lock::try_take(&pool, "rotation").await.unwrap().is_none(), "held");
    let other = Lock::try_take(&pool, "another job").await.unwrap().expect("a lock of its own");
    first.release().await.unwrap();
    let again = Lock::try_take(&pool, "rotation").await.unwrap().expect("released");
    // Dropped without release – a process that died – the lock goes with its connection.
    drop(again);
    let mut taken = None;
    for _ in 0..50 {
        taken = Lock::try_take(&pool, "rotation").await.unwrap();
        if taken.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(taken.is_some(), "the lock ended with its connection");
    other.release().await.unwrap();
}

async fn tenant(pool: &PgPool) -> Uuid {
    let (instance, tenant) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query!("INSERT INTO instances (id, name) VALUES ($1, 'i')", instance).execute(pool).await.unwrap();
    sqlx::query!("INSERT INTO tenants (id, instance_id, name) VALUES ($1, $2, 't')", tenant, instance)
        .execute(pool)
        .await
        .unwrap();
    tenant
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn content_that_arrives_slowly_is_not_garbage_at_its_end(pool: PgPool) {
    use kernoid_store::parts;
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let (store, tenant) = (BlobStore::in_memory(keys), tenant(&pool).await);
    // A part at once, and the rest in small pieces for longer than that part may wait.
    let wait = jiff::SignedDuration::from_secs(6);
    let slow = futures_util::stream::unfold(0, |n| async move {
        let piece = if n == 0 {
            vec![7u8; parts::PART_SIZE]
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            vec![7u8; 1]
        };
        (n < 16).then_some((Ok::<_, std::convert::Infallible>(Bytes::from(piece)), n + 1))
    });
    let due = jiff::Timestamp::now() + wait;
    let stored = parts::put(&store, &pool, tenant, "files/slow", slow, u64::MAX, due).await.unwrap();
    assert_eq!(stored.parts, 2);
    let due = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM blob_garbage WHERE due_at <= now()"#);
    assert_eq!(due.fetch_one(&pool).await.unwrap(), 0);
}

/// Object storage that does not let go of one object.
#[derive(Debug)]
struct Stuck(MemoryObjects);

impl Objects for Stuck {
    fn put(&self, key: &str, bytes: Bytes) -> objects::BoxFuture<'_, Result<(), ObjectError>> {
        self.0.put(key, bytes)
    }
    fn get(
        &self,
        key: &str,
        range: Option<std::ops::Range<u64>>,
    ) -> objects::BoxFuture<'_, Result<objects::Body, ObjectError>> {
        self.0.get(key, range)
    }
    fn head(&self, key: &str) -> objects::BoxFuture<'_, Result<u64, ObjectError>> {
        self.0.head(key)
    }
    fn delete(&self, key: &str) -> objects::BoxFuture<'_, Result<(), ObjectError>> {
        if key.ends_with("/stuck") {
            return Box::pin(async { Err(ObjectError::Service { status: 403, message: "locked".into() }) });
        }
        self.0.delete(key)
    }
    fn list(&self, prefix: &str) -> objects::BoxFuture<'_, Result<Vec<String>, ObjectError>> {
        self.0.list(prefix)
    }
    fn copy(&self, from: &str, to: &str) -> objects::BoxFuture<'_, Result<(), ObjectError>> {
        self.0.copy(from, to)
    }
    fn upload(&self, key: &str) -> objects::BoxFuture<'_, Result<Box<dyn objects::Upload>, ObjectError>> {
        self.0.upload(key)
    }
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn an_object_that_cannot_be_deleted_holds_up_no_other(pool: PgPool) {
    use kernoid_store::garbage;
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let (store, tenant) = (BlobStore::new(Arc::new(Stuck(MemoryObjects::new())), keys), tenant(&pool).await);
    for key in ["stuck", "other"] {
        store.put(tenant, key, Bytes::from_static(b"x")).await.unwrap();
        garbage::mark_now(&mut pool.acquire().await.unwrap(), tenant, key).await.unwrap();
    }
    // It is told, after everything else went; and it is not due again at once.
    assert!(garbage::collect(&pool, &store, 10).await.is_err());
    assert!(matches!(store.get(tenant, "other").await, Err(BlobError::NotFound)));
    assert_eq!(garbage::collect(&pool, &store, 10).await.unwrap(), 0);
    let left = sqlx::query_scalar!("SELECT key FROM blob_garbage").fetch_all(&pool).await.unwrap();
    assert_eq!(left, ["stuck"]);
}

/// Whoever seals inside a transaction holds a connection, perhaps the last one of the pool.
#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn tenant_keys_do_not_wait_for_a_second_connection(pool: PgPool) {
    let one = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let main = Key::random().unwrap();
    let keys = TenantKeys::new(one.clone(), main.clone());
    let tenants: Vec<Uuid> = (1..=5).map(Uuid::from_u128).collect();
    let tx = one.begin().await.unwrap();
    let made = futures_util::future::join_all(tenants.iter().map(|tenant| keys.current(*tenant))).await;
    assert!(made.iter().all(|made| made.as_ref().unwrap().0 == 1));
    // Known by its number alone, as content names it.
    TenantKeys::new(one.clone(), main).get(tenants[0], 1).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(keys.rotate(tenants[0]).await.unwrap(), 2);
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn objects_in_a_folder_are_sealed_files(pool: PgPool) {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("objects-{}", Uuid::now_v7()));
    let keys = Arc::new(TenantKeys::new(pool.clone(), Key::random().unwrap()));
    let config = Blob::Folder(kernoid_config::Folder { path: path.clone() });
    let store = BlobStore::open(&config, keys.clone(), pool.clone()).unwrap();
    let tenant = Uuid::from_u128(1);
    store.put(tenant, "mail/a", Bytes::from_static(b"a letter")).await.unwrap();
    // Another process finds it, sealed under the tenant's key.
    let again = BlobStore::from_config(&config, keys).unwrap();
    assert_eq!(again.get(tenant, "mail/a").await.unwrap(), "a letter");
    let file = std::fs::read(path.join(format!("tenants/{tenant}/mail/a.object"))).unwrap();
    assert!(!file.windows(6).any(|part| part == b"letter"));
    again.delete(tenant, "mail/a").await.unwrap();
    assert!(matches!(store.get(tenant, "mail/a").await, Err(BlobError::NotFound)));
    std::fs::remove_dir_all(path).unwrap();
}
