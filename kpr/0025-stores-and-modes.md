# KPR 0025 – Stores and modes

- **Status:** Partly implemented
- **Licence:** CC BY 4.0

## Abstract

This document defines in which modes kernoid's parts work – on a server, over a relay, on a device alone, between devices
directly, without a connection – and how a part keeps its data without knowing which database holds it: through one database
interface with one adapter per database. PostgreSQL and SQLite are the adapters kernoid delivers.

## Terminology

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" are to be interpreted as described in RFC 2119 and RFC
8174 when, and only when, they appear in all capitals.

- **Part:** a building block (KPR 0008, 13), the relay, or a kind of data a space holds.
- **Database interface:** the operations parts have for keeping data, the same for every database.
- **Adapter:** an implementation of the database interface on one database.
- **Conformance suite:** the tests of the interface that every adapter passes.

## 1. Modes

| Mode | Where the data is | What it needs |
|---|---|---|
| **server** | a server's database, PostgreSQL or SQLite | a network connection to the server |
| **relay** | on every device; a relay passes on what it cannot read | a relay (KPR 0012) |
| **local** | on one device | nothing |
| **peer** | on every device; the devices exchange it directly | a path between two devices |
| **offline** | as in the mode before the connection was lost | nothing until it is back |

- A part MUST say in its KPR which modes it supports. A mode it does not support is a stated decision with its reason.
- Going from one mode to another MUST NOT need another data format: a space founded on one device can be published to a
  relay later, or shared with other devices directly. **OPEN:** taking a space from peers to a relay needs a new space for now
  (KPR 0012, 16).
- In every mode but *server*, writing works without a connection, and what was written is sent when one is back.

## 2. What needs PostgreSQL

An installation of kernoid with accounts needs PostgreSQL: identity and its protocols (KPR 0003, 0023), mail (KPR 0002) and the
server's stores of calendars, contacts, tasks and files (KPR 0004, 0005), which share transactions with the accounts.

Without such an installation, the same kinds of data live in a **space** (KPR 0012), in the modes relay, local, peer and
offline: files as vaults (KPR 0006, 10), calendars, contacts and tasks as collections of a space (KPR 0004, 23).
**OPEN:** kernoid's apps show vaults, but not collections of a space yet.

Everything else MUST work with both PostgreSQL and SQLite: access, jobs with the runner protocol, notices, limits,
retention and erasure, webhooks, login sessions of programs, the relay, and a server as a node of a space. All of them are on the
interface of section 3.

**Retention and erasure** keep their requests, holds, rules and consents as events of kernoid's event store where there is
one; that store is part of identity and PostgreSQL's. A program without kernoid gets a log of the part's own in its place, in
either database, with the same flows (KPR 0020, 4.5).

**A relay on SQLite** (`kernoid_relay::Relay::alone`, KPR 0012, 14) is a relay in a program of its own, without an installation of kernoid
around it: one file, one machine.

- It serves the whole protocol of KPR 0012, with the same rules, for as many programs' schemes as it is given, and keeps every
  original in its file. The program says who may found a space, and MAY give one quota for all tenants alike.
- What a space takes – its roster and streams too – counts. A limit MAY be set for one space, for a tenant's together and for
  their number, and is kept in the transaction that writes. What changes members and keys is taken up to 16 MiB beyond it.
- It has no accounts, so none is deactivated; no vaults of a file store (KPR 0006); no quotas by tenant; no API to
  administer it – the program calls `spaces`, `used` and `remove_space`. Content is sealed end to end, but not again
  under a tenant's key: who holds the file sees what a relay sees (KPR 0012).
- One process writes at a time, so a write to one space waits for one to another.
- Its originals are in the database. It MAY be given a place for those larger than 64 KiB, a folder or S3
  (`Relay::with_blobs`, `[blob]` of the program); what is in the database already stays there and MUST stay readable.
  An object is named in a table before it is written, and removed after the transaction that no longer needs it, as in
  an installation (KPR 0002, 7).

The same works in PostgreSQL.

**The ready-made program** is `kernoid-relay`; `kernoid relay-alone` runs the same commands. It reads a configuration of its own, not an
installation's, and needs no PostgreSQL. Its spaces belong to one tenant.

- The schemes it keeps are configured (default `["kernoid"]`).
- Who may found a space is one of three settings: holders of a **founding key** (the default), anyone, or nobody – then the
  spaces that are there go on. A founding key is a random secret of 256 bits with an identity, shown once; the relay keeps its hash
  and compares in constant time. A revoked key founds nothing more.
- It MUST NOT log tokens or keys, MUST make its file readable by its user alone, and MUST refuse what exceeds its limits with a
  reason.
- Its commands MAY run beside it on the same file, and make a consistent backup while it runs.
- It MUST bound the connections open at once, in total and per address, and the memory that bodies take before their signature is
  checked.

**A relay restored from a backup** gives positions a second time (KPR 0012, 5), and what was written after the backup is not
sent again. A device notices without the relay's help: with every synchronisation it asks for the last roster record and
for the last record of each stream it keeps once more. Where the relay has none there, or another one, the device MUST tell its program
(`SyncError::RelayBehind`) – unless the relay says that the space was removed (KPR 0012, 14). If it is the roster, synchronising ends there, before the outbox and the streams; if it is a stream, it reads on what comes after
its position, which may leave out what the relay put at positions used before. It does not notice: a stream the relay no
longer knows, which looks like a purged one; a stream whose last record it had refused; originals; and a device added after the
backup is told that it was removed. **OPEN:** giving a relay back what it lost (below).

The program `kernoid` as an installation needs PostgreSQL also with `relay` as its only service, since its tenants, accounts and jobs
are there.

## 3. The database interface

Every part of section 2 that MUST work with both databases keeps its data through **one** interface, the kit's crate `kernoid-db`. A new
database needs one adapter, not one per part. What a device kept before the interface existed – its own queue, the streams of its
spaces, its relationships – stays in its tables, read synchronously, also in a browser; it shares the parts' rules.

- **Model.** A part declares its **collections**: typed fields, a primary key, and the indexes it reads by. An adapter maps
  them to what its database has – tables with real columns and indexes on PostgreSQL and SQLite –, so that an administrator can
  read them with the database's own tools.
- **Operations.** Get by key; find by an index with equality, a range, an order and a limit; insert, replace, change and delete, each
  optionally only if a condition on the object still holds; count within a limit; take the next free object of an index for a
  time (a lease). What needs more is composed of these by the part, or is not a matter for this interface.
- **No SQL**, table name or type of a database driver appears in the interface.
- **Transactions** are serializable for what they read and wrote, or fail with "again", and the part repeats them. A
  program that keeps its own data in the same database MUST be able to lend its own transaction to a part, so that its
  change and the part's – a job queued, a notice sent – happen together or not at all.
- **Waking up.** "Wait until something may have changed in this collection", with a longest wait. PostgreSQL uses `NOTIFY`, SQLite a
  signal inside the process and polling between processes. Nothing may depend on being woken.
- **Time** comes from a clock given to the adapter; an adapter for several servers MAY use the database's clock and says so.
- **Migrations** are declared with the collections, by version, and each part has its own history (KPR 0008, 15). They MAY
  be run again after a crash at any step, and programs of the version before go on reading and writing meanwhile: what takes
  something away belongs in a release after the last one that needs it. A part MAY also have its tables made by a migration
  in SQL, as kernoid has: they MUST be the ones declared, with the same columns and indexes.
- **Secrets** are sealed by the part before the adapter sees them (KPR 0001, 6).
- **Capabilities.** An adapter states what it can do: several writers, waking up, transactions over several objects. A part that needs what
  an adapter lacks refuses at start with a clear message, never later.

A part's rules are written once, above the interface. An adapter holds no rule of a part.

## 4. Adapters

| Adapter | For | Writers |
|---|---|---|
| PostgreSQL | several processes and servers | many |
| SQLite | one machine: a single binary, a device | one at a time, several processes MAY share the file |
| device | an app: SQLite, synchronous | one at a time |
| memory | tests | one process |

- PostgreSQL and SQLite are the only adapters kernoid delivers and supports. Others – MariaDB, MongoDB, DuckDB – are written against the
  same interface, in kernoid or elsewhere.
- Every adapter MUST pass the **conformance suite**, which is published with the interface (`kernoid_db::conformance`): concurrency (nothing leased
  twice), a crash between two steps, transactions rolled back, order, limits and clocks. Every part's own tests run on both
  delivered adapters.
- SQLite adapters use WAL, `BEGIN IMMEDIATE` for writing, a busy timeout and foreign keys, and keep write transactions
  short.

## 5. Peers

Two devices of a space MAY exchange its streams directly. The rules below hold for every such exchange; KPR 0012, 16 to 22
defines it, `kernoid_spaces::peer` implements it. A space is kept among peers or at a relay, not both (KPR 0012, 16).

- A device trusts a peer no more than a relay: every record is checked as KPR 0012, 7 demands, whoever delivers it.
- The connection is encrypted and both sides prove a device key that the space's roster names. A stranger learns neither
  which space nor which streams are asked for.
- Devices that exchange directly MUST converge to the same state, in whatever order and through whomever records come.
- **A configured address is enough.** A device with a known address – in a local network or a VPN such as a WireGuard mesh – is named
  once and then kept in sync, without discovery and without any third machine. The network's own encryption does not replace
  this section's.
- Any device MAY pass on records of streams it follows to devices that may read them, so that two that are never awake at
  the same time meet through a third.
- Listening is off until an address to listen at is given.
- Finding a peer by itself – on the local network or by a code shown on one screen – is off until a person turns it on.
  **OPEN:** not built yet.

## Security considerations

- An adapter that breaks a rule of its interface can lease a job twice or grant what was revoked. The conformance suite
  is part of the interface, and its race tests run on every change.
- A SQLite file is protected by the file system only. Its directory MUST be readable by the program's user alone; content is
  sealed as on PostgreSQL.
- Directly connected devices see each other's network addresses; a relay hides them from one another.

## Open questions

- Finding peers on the local network (section 5); taking a space from peers to a relay (KPR 0012, 16).
- Giving a relay that was restored from a backup back what it lost (below).

**Giving a relay back what it lost.** Devices hold most of what a restored relay lacks: the roster, and of every stream the
records they read or wrote. Today they cannot return it. The relay takes a roster record and a stream's record from its author
only, and positions used twice hide new records from devices that had read further. Who may vouch for whom is what KPR
0012, 5, 7 and 9 rest on, so it is not built before it was reviewed.

Proposal, for spaces of protocol 2:

- **Positions are not used twice.** After a restore, which its operator declares with a command, the relay goes on with
  positions far beyond any it can have given (the last one plus 2^32). Positions need only ascend, so devices read on
  without missing anything new. This part alone changes no protocol.
- **The roster first.** Any device of the space's roster – the relay's or the one it brings – may hand over the records that
  follow the relay's last one. Each is signed by its author and names the one before, so the relay checks them as it checks new ones; the device
  that brings them vouches for nothing. Until the roster is back, a device that knows more of it writes nothing: a device
  removed after the backup is a member again in the relay's eyes, and must not be written for.
- **Two rosters.** If the relay took another record at a position meanwhile, the lines compete. The one whose record at
  that position removes a device or person wins; of two such, or none, the one with the smaller hash. What the losing line did is done again on top
  of the winning one. **To be reviewed:** whether KPR 0012, 17 can be taken over as it is.
- **Then generations and records.** For each stream a device looks for the last record it and the relay share, going back from the end
  of what it keeps. It sends its own later ones again as they are – the relay knows a record by its identity and takes it once.
  Records of others go to a list `returned`, which the relay takes from any device with `write`, checked against the
  author's key and the roster at the position they name; readers check them as any other. A generation's token hashes come with its record.
- **Who was removed** could return records it wrote after its removal, naming a position before it. The relay had refused
  them, but no longer knows that. **To be reviewed:** whether records of removed devices are taken only if a head or checkpoint of a
  member (KPR 0013) covers them, or if two devices return the same one.
- **Originals** are sent again by a device that keeps them, when a record names one the relay does not have.

Costs: a command, two requests and a list in the relay (with a migration), and in devices the search for the common
record. A relay that only claims to have lost something makes devices send again what it already had, no more; how often
they do it for one relay needs a limit. Until then: back up often, and after a restore found the space anew from a device that has all of it.

## References

- RFC 2119, RFC 8174 – key words
- KPR 0004, KPR 0006 – calendars, contacts and tasks; vaults
- KPR 0008, KPR 0012 – building blocks, spaces and streams
