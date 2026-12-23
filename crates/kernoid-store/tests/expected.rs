// SPDX-License-Identifier: AGPL-3.0-or-later
//! The state a call expects, over the transactions of its changes; set `DATABASE_URL` as for the other tests.

use kernoid_store::expected::{Expected, Missed};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Missed(#[from] Missed),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Whether a change of a store whose last change is `modseq` is let through; it is made, and kept if `keep`.
async fn change(pool: &PgPool, expected: &Expected, account: Uuid, modseq: i64, keep: bool) -> bool {
    let mut tx = pool.begin().await.unwrap();
    match expected.check::<Error>(&mut tx, account, modseq).await {
        Err(Error::Missed(_)) => return false,
        other => other.unwrap(),
    }
    expected.changing(&mut tx, account).await.unwrap();
    // The same transaction may come to the store again.
    expected.check::<Error>(&mut tx, account, modseq + 1).await.unwrap();
    match keep {
        true => tx.commit().await.unwrap(),
        false => tx.rollback().await.unwrap(),
    }
    true
}

#[sqlx::test(migrations = false)]
async fn only_the_first_change_that_is_kept_is_held_to_the_state(pool: PgPool) {
    let account = Uuid::now_v7();
    let expected = Expected::new(account, 5);
    assert!(change(&pool, &expected, Uuid::now_v7(), 9, true).await, "another account's store is not meant");
    assert!(change(&pool, &expected, account, 5, false).await);
    assert!(change(&pool, &expected, account, 5, true).await);
    assert!(change(&pool, &expected, account, 9, true).await, "others may change it now");
    assert!(!expected.is_missed());

    // Rolled back, and its number taken by somebody else.
    let expected = Expected::new(account, 5);
    assert!(change(&pool, &expected, account, 5, false).await);
    assert!(!change(&pool, &expected, account, 6, true).await);
    assert!(expected.is_missed());
    assert!(!change(&pool, &expected, account, 5, true).await, "missed is missed");
}
