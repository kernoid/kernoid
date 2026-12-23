// SPDX-License-Identifier: AGPL-3.0-or-later
//! Limits in PostgreSQL (set `DATABASE_URL` as for the other crates) and, with the feature `sqlite`, in SQLite – in a
//! database with nothing else in it, as a program has it (KPR 0021).

use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use kernoid_platform::limits::{
    self, Consequence, Count, Fails, LimitError, Limits, Meter, Refusal, address_scope,
    calc::Rate,
    kernoid_db::{Clock, Db, Isolation, Manual},
};

const SENT: Meter = Meter { name: "test.sent", window: 86_400, fails: Fails::Closed };
const REFUSED: Meter = Meter { name: "test.refused", window: 3600, fails: Fails::Closed };
const STOPS: Consequence =
    Consequence { meter: SENT.name, first: SignedDuration::from_hours(1), most: SignedDuration::from_hours(24) };

macro_rules! on_both {
    ($name:ident) => {
        mod $name {
            #[sqlx::test(migrations = false)]
            async fn postgres(pool: sqlx::PgPool) {
                super::$name(pool.into()).await;
            }

            #[cfg(feature = "sqlite")]
            #[tokio::test]
            async fn sqlite() {
                use kernoid_platform::limits::kernoid_db::sqlite::SqliteDb;
                let file = format!("limits-{}.db", uuid::Uuid::now_v7());
                let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(file);
                super::$name(SqliteDb::open(path).await.unwrap().into()).await;
            }
        }
    };
}

async fn limits(db: Db) -> (Limits, Db, Manual) {
    let clock = Manual::new("2026-12-22T10:00:00Z".parse::<Timestamp>().unwrap());
    let db = db.with_clock(Clock::Manual(clock.clone()));
    limits::migrate(&db).await.unwrap();
    limits::migrate(&db).await.unwrap();
    (Limits::new(db.clone()), db, clock)
}

fn refused(result: Result<(), LimitError>) -> Refusal {
    match result {
        Err(LimitError::Refused(refusal)) => refusal,
        other => panic!("not refused: {other:?}"),
    }
}

on_both!(all_scopes_or_none);
async fn all_scopes_or_none(db: Db) {
    let (limits, _, clock) = limits(db).await;
    let of = |account: &str| [Count::new(format!("account:{account}"), Some(5)), Count::new("tenant:t", Some(8))];
    limits.take(&SENT, 5, &of("a")).await.unwrap();
    let refusal = refused(limits.take(&SENT, 1, &of("a")).await);
    assert_eq!((refusal.scope.as_str(), refusal.retry_after), ("account:a", Some(SignedDuration::from_hours(14))));
    // The tenant refuses: the account's count stays as it was.
    assert_eq!(refused(limits.take(&SENT, 4, &of("b")).await).scope, "tenant:t");
    let usage = limits.usage(&SENT, &of("b")[0]).await.unwrap();
    assert_eq!((usage.count, usage.most), (0, Some(5)));
    limits.take(&SENT, 3, &of("b")).await.unwrap();
    assert_eq!(limits.usage(&SENT, &of("b")[1]).await.unwrap().count, 8);
    // More than a day allows: waiting does not help.
    assert_eq!(refused(limits.take(&SENT, 6, &of("c")).await).retry_after, None);
    // The next day begins at midnight.
    clock.forward(Duration::from_secs(14 * 3600));
    assert_eq!(limits.usage(&SENT, &of("a")[0]).await.unwrap().count, 0);
    limits.take(&SENT, 5, &of("a")).await.unwrap();
    assert_eq!(limits.clean_up().await.unwrap(), 1, "b's counter of yesterday");
}

on_both!(the_narrowest_bound_holds);
async fn the_narrowest_bound_holds(db: Db) {
    let (limits, db, _) = limits(db).await;
    let ada = || [Count::new("account:ada", Some(1)).or_bound_of("accounts-of:t")];
    let set = async |scope: &'static str, most: Option<u64>| {
        let mut tx = db.begin(Isolation::Locked).await.unwrap();
        limits::store_bound(&mut tx, SENT.name, scope, "tenant:t", most).await.unwrap();
        tx.commit().await.unwrap();
    };
    limits.take(&SENT, 1, &ada()).await.unwrap();
    refused(limits.take(&SENT, 1, &ada()).await);
    set("accounts-of:t", Some(3)).await;
    limits.take(&SENT, 2, &ada()).await.unwrap();
    refused(limits.take(&SENT, 1, &ada()).await);
    set("account:ada", None).await;
    limits.take(&SENT, 100, &ada()).await.unwrap();
    assert_eq!(limits.bounds("tenant:t").await.unwrap().len(), 2);
    assert!(limits.bounds("tenant:other").await.unwrap().is_empty());
    let mut tx = db.begin(Isolation::Locked).await.unwrap();
    limits::remove_bound(&mut tx, SENT.name, "account:ada").await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(limits.usage(&SENT, &ada()[0]).await.unwrap().most, Some(3));
}

on_both!(blocks_are_read_in_pages);
async fn blocks_are_read_in_pages(db: Db) {
    let (limits, db, clock) = limits(db).await;
    let mut tx = db.begin(Isolation::Locked).await.unwrap();
    let hour = db.now().await.unwrap() + SignedDuration::from_hours(1);
    for n in 0..23 {
        // Every third ends soon and does not count then.
        let until = (n % 3 == 0).then_some(hour);
        limits::store_block(&mut tx, SENT.name, &format!("account:{n:02}"), "tenant:t", until, "test").await.unwrap();
    }
    limits::store_block(&mut tx, SENT.name, "account:else", "tenant:u", None, "test").await.unwrap();
    tx.commit().await.unwrap();
    for (expected, forward) in [(23, 0), (15, 3601)] {
        clock.forward(Duration::from_secs(forward));
        let (mut seen, mut last) = (Vec::new(), None::<String>);
        loop {
            let after = last.as_ref().map(|scope| (SENT.name, scope.as_str()));
            let page = limits.blocks("tenant:t", after, 4).await.unwrap();
            seen.extend(page.iter().map(|block| block.scope.clone()));
            match page.last() {
                Some(block) if page.len() == 4 => last = Some(block.scope.clone()),
                _ => break,
            }
        }
        assert_eq!(seen.len(), expected);
        assert!(seen.is_sorted_by(|a, b| a < b), "each once, in order");
    }
}

on_both!(crossing_a_limit_blocks_longer_each_time);
async fn crossing_a_limit_blocks_longer_each_time(db: Db) {
    let (limits, db, clock) = limits(db).await;
    let ada = Count::new("account:ada", Some(2));
    let cross = async || {
        for n in 0..3 {
            assert_eq!(limits.record(&REFUSED, 1, &ada, STOPS, "tenant:t").await.unwrap(), n == 2);
        }
    };
    let hour = Duration::from_secs(3600);
    let sending = [Count::new("account:ada", None)];
    for hours in [1, 2, 4] {
        limits.take(&SENT, 1, &sending).await.unwrap();
        cross().await;
        let refusal = refused(limits.take(&SENT, 1, &sending).await);
        assert_eq!((refusal.blocked, refusal.retry_after), (true, Some(SignedDuration::from_hours(hours))));
        assert_eq!(limits.blocked(SENT.name, "account:ada").await.unwrap(), Some(refusal));
        assert_eq!(limits.blocks("tenant:t", None, 10).await.unwrap()[0].reason, "test.refused");
        // Nobody else is.
        limits.take(&SENT, 1, &[Count::new("account:bob", None)]).await.unwrap();
        clock.forward(hour * u32::try_from(hours).unwrap());
        assert!(limits.blocks("tenant:t", None, 10).await.unwrap().is_empty());
    }
    // Clean for a day, it is forgotten.
    clock.forward(hour * 24);
    limits.clean_up().await.unwrap();
    cross().await;
    assert_eq!(refused(limits.take(&SENT, 1, &sending).await).retry_after, Some(SignedDuration::from_hours(1)));
    // Lifted by hand; and set by hand, without an end.
    let mut tx = db.begin(Isolation::Locked).await.unwrap();
    limits::remove_block(&mut tx, SENT.name, "account:ada").await.unwrap();
    tx.commit().await.unwrap();
    limits.take(&SENT, 1, &sending).await.unwrap();
    let mut tx = db.begin(Isolation::Locked).await.unwrap();
    limits::store_block(&mut tx, SENT.name, "account:ada", "tenant:t", None, "administrator").await.unwrap();
    tx.commit().await.unwrap();
    clock.forward(hour * 24 * 400);
    limits.clean_up().await.unwrap();
    assert_eq!(refused(limits.take(&SENT, 1, &sending).await).retry_after, None);
}

on_both!(a_bucket_refills_and_goes);
async fn a_bucket_refills_and_goes(db: Db) {
    let (limits, _, clock) = limits(db).await;
    let rate = Rate { burst: 3, per_second: 1 };
    let take = async |scope: &str| limits.take_tokens("test.requests", Fails::Open, 1, scope, rate).await;
    for _ in 0..3 {
        take("address:192.0.2.1").await.unwrap();
    }
    let refusal = refused(take("address:192.0.2.1").await);
    assert_eq!(refusal.retry_seconds(), Some(1));
    take("address:192.0.2.2").await.unwrap();
    clock.forward(Duration::from_secs(1));
    take("address:192.0.2.1").await.unwrap();
    assert_eq!(limits.clean_up().await.unwrap(), 1, "the other is full again");
    clock.forward(Duration::from_secs(3));
    assert_eq!(limits.clean_up().await.unwrap(), 1);
}

/// Two programs with a pool each, asking at once: exactly as many as allowed get through.
#[sqlx::test(migrations = false)]
async fn several_processes_share_one_count(pool: sqlx::PgPool) {
    let (limits, _, clock) = limits(pool.clone().into()).await;
    let other = sqlx::postgres::PgPoolOptions::new().connect_with((*pool.connect_options()).clone()).await.unwrap();
    let other = Limits::new(Db::from(other).with_clock(Clock::Manual(clock)));
    let rate = Rate { burst: 20, per_second: 0 };
    let mut tasks = Vec::new();
    for n in 0..60 {
        let limits = if n % 2 == 0 { limits.clone() } else { other.clone() };
        tasks.push(tokio::spawn(async move {
            let counts = [Count::new("tenant:t", Some(25)), Count::new(format!("account:{}", n % 3), None)];
            let sent = limits.take(&SENT, 1, &counts).await.is_ok();
            let asked = limits.take_tokens("test.requests", Fails::Closed, 1, "address:x", rate).await.is_ok();
            (sent, asked)
        }));
    }
    let mut through = (0, 0);
    for task in tasks {
        let (sent, asked) = task.await.unwrap();
        through = (through.0 + u32::from(sent), through.1 + u32::from(asked));
    }
    assert_eq!(through, (25, 20));
}

/// Without its database, what guards refuses and what only counts lets through.
#[sqlx::test(migrations = false)]
async fn without_a_database(pool: sqlx::PgPool) {
    let limits = Limits::new(pool.clone());
    let count = [Count::new("account:a", None)];
    assert!(matches!(limits.take(&SENT, 1, &count).await, Err(LimitError::Database(_))), "no tables");
    pool.close().await;
    assert!(limits.take(&SENT, 1, &count).await.is_err());
    limits.take(&Meter { fails: Fails::Open, ..SENT }, 1, &count).await.unwrap();
}

#[test]
fn an_ipv6_customer_is_one_scope() {
    let scope = |address: &str| address_scope(address.parse().unwrap());
    assert_eq!(scope("2001:db8:1:2:3::4"), "address:2001:db8:1:2::/64");
    assert_eq!(scope("2001:db8:1:2:ffff::"), scope("2001:db8:1:2::1"));
    assert_eq!(scope("::ffff:192.0.2.7"), "address:192.0.2.7");
}
