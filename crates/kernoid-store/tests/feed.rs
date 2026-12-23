// SPDX-License-Identifier: AGPL-3.0-or-later
//! The feed of changes, over a real PostgreSQL.

use std::time::Duration;

use kernoid_store::feed::{self, Feed};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[sqlx::test(migrations = false)]
async fn changes_are_heard_from_this_version_and_the_one_before(pool: PgPool) {
    let (feed, stop) = (Feed::default(), CancellationToken::new());
    let mut heard = feed.subscribe();
    let listening = tokio::spawn(feed.clone().listen(pool.clone(), stop.clone()));
    let next = async |heard: &mut tokio::sync::broadcast::Receiver<Uuid>| {
        tokio::time::timeout(Duration::from_secs(20), heard.recv()).await.expect("a change is heard").unwrap()
    };
    // Once the connection listens.
    let probe = Uuid::from_u128(1);
    while heard.is_empty() {
        feed::publish(&mut pool.acquire().await.unwrap(), probe).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    while !heard.is_empty() {
        assert_eq!(next(&mut heard).await, probe);
    }

    let (new, old) = (Uuid::from_u128(2), Uuid::from_u128(3));
    let mut tx = pool.begin().await.unwrap();
    feed::publish(&mut tx, new).await.unwrap();
    // A program's own id reaches nobody.
    feed::publish(&mut tx, "somebody").await.unwrap();
    // As a process of 0.9 says it.
    sqlx::query!("SELECT pg_notify('kernoid_mail', $1)", old.to_string()).execute(&mut *tx).await.unwrap();
    assert!(heard.is_empty(), "only at the commit");
    tx.commit().await.unwrap();
    assert_eq!([next(&mut heard).await, next(&mut heard).await], [new, old]);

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
    let heard = async |changes: &mut tokio::sync::broadcast::Receiver<Uuid>| {
        tokio::time::timeout(std::time::Duration::from_secs(20), changes.recv()).await.unwrap()
    };
    // Until it listens nothing is heard.
    while changes.is_empty() {
        feed::publish(&mut pool.acquire().await.unwrap(), account).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(heard(&mut changes).await, Ok(account));
    while changes.try_recv().is_ok() {}
    let ended = sqlx::query_scalar!(
        r#"SELECT count(pg_terminate_backend(pid)) AS "ended!" FROM pg_stat_activity
           WHERE datname = current_database() AND query LIKE 'LISTEN%'"#
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ended, 1);
    assert!(matches!(heard(&mut changes).await, Err(tokio::sync::broadcast::error::RecvError::Lagged(_))));
    stop.cancel();
    listening.await.unwrap();
}
