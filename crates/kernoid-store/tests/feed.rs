// SPDX-License-Identifier: AGPL-3.0-or-later
//! The feed of changes, over a real PostgreSQL.

use std::time::Duration;

use kernoid_store::feed::{self, EVERY_ACCOUNT, Feed};
use sqlx::PgPool;
use tokio::sync::broadcast::{Receiver, error::RecvError};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// The next thing heard.
async fn next(heard: &mut Receiver<Uuid>) -> Result<Uuid, RecvError> {
    tokio::time::timeout(Duration::from_secs(60), heard.recv()).await.expect("a change is heard")
}

/// Waits until the connection listens. What happened before that nobody knows: every account counts as changed, which
/// is said once – a listener that keeps up hears it as well as one that does not.
async fn connected(heard: &mut Receiver<Uuid>) {
    assert_eq!(next(heard).await, Ok(EVERY_ACCOUNT));
    assert!(heard.is_empty());
}

#[sqlx::test(migrations = false)]
async fn changes_are_heard_from_this_version_and_the_one_before(pool: PgPool) {
    let (feed, stop) = (Feed::default(), CancellationToken::new());
    let mut heard = feed.subscribe();
    let listening = tokio::spawn(feed.clone().listen(pool.clone(), stop.clone()));
    connected(&mut heard).await;

    let (new, old) = (Uuid::from_u128(2), Uuid::from_u128(3));
    let mut tx = pool.begin().await.unwrap();
    feed::publish(&mut tx, new).await.unwrap();
    // A program's own id reaches nobody.
    feed::publish(&mut tx, "somebody").await.unwrap();
    // As a process of 0.9 says it.
    sqlx::query!("SELECT pg_notify('kernoid_mail', $1)", old.to_string()).execute(&mut *tx).await.unwrap();
    assert!(heard.is_empty(), "only at the commit");
    tx.commit().await.unwrap();
    assert_eq!([next(&mut heard).await, next(&mut heard).await], [Ok(new), Ok(old)]);

    stop.cancel();
    tokio::time::timeout(Duration::from_secs(5), listening).await.expect("it stops").unwrap();
}

#[sqlx::test(migrator = "kernoid_store::MIGRATOR")]
async fn a_lost_connection_counts_as_a_change_of_every_account(pool: PgPool) {
    let feed = Feed::default();
    let mut changes = feed.subscribe();
    let stop = CancellationToken::new();
    let listening = tokio::spawn(feed.clone().listen(pool.clone(), stop.clone()));
    let account = Uuid::from_u128(7);
    connected(&mut changes).await;
    feed::publish(&mut pool.acquire().await.unwrap(), account).await.unwrap();
    assert_eq!(next(&mut changes).await, Ok(account));
    let ended = sqlx::query_scalar!(
        r#"SELECT count(pg_terminate_backend(pid)) AS "ended!" FROM pg_stat_activity
           WHERE datname = current_database() AND query LIKE 'LISTEN%'"#
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ended, 1);
    assert_eq!(next(&mut changes).await, Ok(EVERY_ACCOUNT));
    stop.cancel();
    listening.await.unwrap();
}
