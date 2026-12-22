# KPR 0025 – Stores and modes

- **Status:** Partly implemented
- **Licence:** CC BY 4.0

## Abstract

This document defines in which modes kernoid's parts work – on a server, over a relay, on a device alone, between devices
directly, without a connection – and how a part keeps its data without knowing which database holds it: behind a store
interface with one adapter per database. PostgreSQL and SQLite are the adapters kernoid delivers.

## Terminology

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" are to be interpreted as described in RFC 2119 and RFC
8174 when, and only when, they appear in all capitals.

- **Part:** a building block (KPR 0008, 13), the relay, or a kind of data a space holds.
- **Store interface:** the operations a part needs of its storage, as a Rust trait.
- **Adapter:** an implementation of a store interface on one database.
- **Conformance suite:** the tests of a store interface that every adapter passes.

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
  relay later, and devices that met directly can go on over a relay.
- In every mode but *server*, writing works without a connection, and what was written is sent when one is back.

## 2. What needs PostgreSQL

An installation of kernoid with accounts needs PostgreSQL: identity and its protocols (KPR 0003, 0023), mail (KPR 0002) and the
server's stores of calendars, contacts, tasks and files (KPR 0004, 0005), which share transactions with the accounts.

Without such an installation, the same kinds of data live in a **space** (KPR 0012), in the modes relay, local, peer and
offline: files as vaults (KPR 0006), calendars, contacts and tasks as collections of a space. **OPEN:** collections of a
space are not built yet.

Everything else MUST work with both PostgreSQL and SQLite: access, jobs with the runner protocol, notices, limits,
retention and erasure, webhooks, login sessions of programs, the relay, and a server as a node of a space. **OPEN:** SQLite is not built
yet for the parts of `kernoid-platform` and the relay.

## 3. Store interfaces

- A part's rules are written once, against its store interface. An adapter holds no rule: it stores, finds and locks.
- An interface names what the part means ("lease the next due job"), not how a database does it. It MUST NOT carry SQL, table
  names or a type of a database driver, so that an adapter for a database without SQL is possible.
- **Transactions.** An interface has a transaction type of its adapter. A program that keeps its own data in the same
  database MUST be able to pass its own transaction, so that its change and the part's – a job queued, a notice sent – happen
  together or not at all.
- **Waking up.** An interface has "wait until something may have changed", with a longest wait. PostgreSQL uses `NOTIFY`, SQLite a
  signal inside the process and polling between processes. Nothing may depend on being woken.
- **Time** comes from the part's clock, given to the adapter, never from the database, where one process writes; where several
  servers write, the adapter MAY use the database's clock and says so.
- **Migrations** belong to the adapter, with a history of their own (KPR 0008, 14).
- **Secrets** are sealed by the part before the adapter sees them (KPR 0001, 6).

## 4. Adapters

| Adapter | For | Writers |
|---|---|---|
| PostgreSQL | several processes and servers | many |
| SQLite | one machine: a single binary, a device | one at a time, several processes MAY share the file |
| memory | tests | one process |

- Every adapter MUST pass the interface's conformance suite, which is published with the interface: concurrency (no job
  leased twice), crash between two steps, transactions rolled back, order, limits and clocks.
- SQLite adapters use WAL, `BEGIN IMMEDIATE` for writing, a busy timeout and foreign keys, and keep write transactions
  short.
- An adapter for another database – MariaDB, MongoDB – is written against the same interface and suite, in kernoid or
  elsewhere. A database without transactions over several objects cannot carry an interface that needs them. kernoid delivers and supports
  PostgreSQL and SQLite only.

## 5. Peers

Two devices of a space MAY exchange its streams directly. **OPEN:** not built yet; the rules here are what a design has to keep.

- A device trusts a peer no more than a relay: every record is checked as KPR 0012, 7 demands, whoever delivers it.
- The connection is encrypted and both sides prove a device key that the space's roster names. A stranger learns neither
  which space nor which streams are asked for.
- What was exchanged directly and what a relay delivers MUST converge to the same state in any order.
- Finding a peer – on the local network or by a code shown on one screen – is off until a person turns it on.

## Security considerations

- An adapter that breaks a rule of its interface can lease a job twice or grant what was revoked. The conformance suite
  is part of the interface, and its race tests run on every change.
- A SQLite file is protected by the file system only. Its directory MUST be readable by the program's user alone; content is
  sealed as on PostgreSQL.
- Directly connected devices see each other's network addresses; a relay hides them from one another.

## Open questions

None.

## References

- RFC 2119, RFC 8174 – key words
- KPR 0008, KPR 0012 – building blocks, spaces and streams
