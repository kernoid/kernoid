<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# kernoid-grants

A program's tuples of access in PostgreSQL – the server side of [`kernoid-access`](../../kit/access), kernoid's
relationship-based access ([RFC 0016](../../rfcs/0016-access.md)). It needs neither kernoid's server nor its events:
a program runs `kernoid_grants::MIGRATOR` in its own database (the migrations keep a history of their own,
`_kernoid_grants_migrations`), grants its runtime role what it needs with `SELECT access_grant_runtime('role')`, installs
its schema and asks.

```rust,ignore
let grants = kernoid_grants::Grants::install(pool, SCHEMA).await?;
let mut tx = pool.begin().await?;
grants.write(&mut tx, &[Change::add(Actor::System, Tuple::parse("org:falkoss#owner@user:ada")?)]).await?;
tx.commit().await?;
assert!(grants.check(&"user:ada".parse()?, "admin", &"org:falkoss".parse()?, &At::now()).await?);
```

Licence: AGPL-3.0-or-later.
