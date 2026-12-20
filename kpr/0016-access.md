<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0016 – Access: who may do what to which object

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document defines a model of permissions on a program's objects: relationships between subjects and objects are
stored as tuples with validity in time, and permissions are derived from them by a schema of unions, intersections,
exclusions and relations followed from object to object. It defines the schema language, its meaning, the questions
that can be asked, who may grant a relation, verifiable proofs of a decision, capabilities (links that carry a right),
assertions a schema guarantees, and how tuples are kept on a server and on devices. The same evaluation runs on both.
The kit crate `kernoid-access` (MIT) holds the language and the evaluation as pure functions; the feature `access` of
`kernoid-platform` (AGPL, `kernoid_platform::access`) keeps tuples in PostgreSQL – the kit's `kernoid-access` on a server.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

## 1. Scope

This model governs a program's own objects. It does not replace kernoid's administration rights, project roles, the
grants of mail, calendars and files (KPR 0002, KPR 0004, KPR 0005) or the permissions a relay enforces (KPR 0012);
section 11 makes a login's tenant and project roles usable here. Conditions on anything but time (address, device,
attributes of an object) are not part of the model; a program checks them besides.

## 2. Objects, subjects and tuples

- An **object** is `type:id`. A type matches `[a-z][a-z0-9_]{0,63}`; an id is 1 to 256 bytes of
  `[A-Za-z0-9._~@|+=/-]` and is opaque to the model (`org/name`, `<project>/<role>`).
- A **subject** is one of:
  - an object: `user:01a1…`;
  - a **subject set**: `team:core#member` – every subject that has `member` on `team:core`;
  - **everyone of a type**: `user:*` – any subject that is an object of type `user`. It is valid only where the
    schema allows it for that relation (section 3) and never names a subject set.
- A **tuple** says that a subject has a relation to an object: `repo:acme/web#writer@team:core#member`. Besides its
  three parts it carries:
  - **validity**: `from` (inclusive) and `until` (exclusive), both optional timestamps. A tuple outside them counts
    for nothing;
  - **who wrote it**: the subject that wrote it (`granted_by`), or `system` for the program itself;
  - **where it was written**: its position – a revision on a server (section 8.1), a position in a log on a device
    (section 8.2);
  - for a removed tuple, the position at which it was removed.

A tuple is never changed. Giving the same relation again with other validity writes a new tuple; taking it away marks
the tuple removed at a position. The history stays, and every question can be asked **at** a point.

**At** is the point of a question: a time (for validity), optionally a position (what was written by then), and
optionally `at_least` – a revision the answer MUST reflect (section 8.1). A question without a position is asked of
everything known. Every question of section 5 takes an `At`.

## 3. The schema language

A program describes its types in a text it ships with its code. The schema is versioned with the program; a stored
tuple that a new schema no longer allows is not counted and is reported (section 10), never silently reinterpreted.

### 3.1 Grammar

```ebnf
schema      = { type } ;
type        = "type" name "{" { member } "}" ;
member      = relation | permission | assertion ;

relation    = "relation" name ":" allowed { "|" allowed } { option } ;
allowed     = name                       (* an object of this type          *)
            | name "#" name              (* a subject set of this type      *)
            | name ":*" ;                (* everyone of this type           *)
option      = "granted" "by" expr        (* who may write and remove tuples *)
            | "valid" "at" "most" span   (* tuples must carry until <= from + span *)
            | "valid" "from" "now" ;     (* tuples may not begin in the past *)
span        = digits ( "m" | "h" | "d" ) ;

permission  = "permission" name "=" expr ;

expr        = term
            | term "|" term { "|" term }     (* union        *)
            | term "&" term { "&" term }     (* intersection *)
            | term "-" term ;                (* exclusion    *)
term        = name                           (* a relation or permission of this type      *)
            | name "->" name                 (* follow a relation, then ask the other type *)
            | "(" expr ")" ;

assertion   = "assert" name ":" claim ;
claim       = "never" allowed name           (* no such subject ever has the permission *)
            | expr "within" expr             (* every subject of the first has the second *)
            | expr "apart" expr ;            (* no subject has both                        *)

name        = lower { lower | digit | "_" } ;    (* at most 64 bytes *)
```

Whitespace and comments (`//` to the end of the line) separate tokens. Operators have no precedence over each other:
an expression that mixes `|`, `&` and `-` MUST use parentheses – `a | b - c` is an error, `(a | b) - c` is not.
Keywords (`type`, `relation`, `permission`, `assert`, `granted`, `by`, `valid`, `at`, `most`, `from`, `now`, `never`,
`within`, `apart`) are not names. A follow is one step: `a->b->c` is not in the grammar; the type in the middle names
a permission that passes it on.

### 3.2 Validity of a schema

The parser refuses a schema, with line and column, when:

- a name is defined twice in a type, or a type twice;
- a term names nothing of its type, or `a->b` follows an `a` that is a permission, or whose allowed types do not all
  define `b`;
- a relation allows a type the schema does not define;
- **exclusion is not stratified**: a relation or permission depends on itself through the right side of a `-`.
  Strata are found as the strongly connected components of the schema's graph with its negative edges. Recursion
  through `|`, `&`, `->` and subject sets is allowed and means the least fixpoint;
- a `granted by` names something the type does not define, or uses `-` on something that depends on the relation it
  guards (granting would then change who may grant).

A `granted by` that leads back to the relation it guards (`relation owner: user granted by owner`) is allowed: the
first tuple of such a relation is written by the program (section 7).

### 3.3 Meaning

`has(o, p, s, at)` is defined for an object `o`, a relation or permission `p` of its type, a subject `s` and a point
`at`. It holds when:

- **relation** `r`: there is a tuple `o#r@x` valid at `at` with
  - `x = s`, or
  - `x = t:*` and `s` is an object of type `t`, or
  - `x = q#r2` (a subject set) and `has(q, r2, s, at)`;
- **union** `e1 | e2`: `has` holds for `e1` or for `e2`;
- **intersection** `e1 & e2`: for both;
- **exclusion** `e1 - e2`: for `e1` and not for `e2`;
- **computed** `n` (another relation or permission of the same type): `has(o, n, s, at)`;
- **follow** `a->b`: there is a tuple `o#a@q` valid at `at` with `q` an object (not a subject set, not `*`) and
  `has(q, b, s, at)`.

A subject that is itself a subject set (asking for `team:core#member`) has a permission when the set is named as a
subject along the way; a set is never expanded to stand for its members' rights.

With recursion and stratified exclusion, `has` is the least fixpoint of these rules taken stratum by stratum: every
relation used under `-` is computed in full before the expression that excludes it (the semantics of stratified
Datalog).

## 4. Examples

### 4.1 A code hosting service

```
type user {}

type org {
  relation owner: user granted by owner
  relation member: user | team#member granted by admin
  permission admin = owner
  permission read = member | admin
}

type team {
  relation org: org granted by org->admin
  relation maintainer: user granted by org->admin
  relation member: user | team#member granted by maintainer | org->admin
}

type repo {
  relation org: org
  relation everyone: user:* granted by admin              // public repositories
  relation reader: user | team#member granted by admin
  relation writer: user | team#member granted by admin
  relation maintainer: user | team#member granted by admin
  permission admin = maintainer | org->admin
  permission write = writer | admin
  permission read = reader | write | everyone | org->read

  assert public_is_read_only: never user:* write
}

type branch {
  relation repo: repo
  relation frozen: user:* granted by repo->admin          // a frozen branch takes no pushes
  permission push = repo->write - frozen
}
```

`public_is_read_only` is proven from the schema alone (section 10): `user:*` is allowed only in `everyone`, and
`everyone` reaches `read` but not `write`.

### 4.2 A document archive on devices

```
type person {}

type group {
  relation manager: person granted by manager
  relation member: person | group#member granted by manager
}

type space {
  relation admin: person granted by admin
  relation member: person | group#member granted by admin
}

type link {}                                               // a guest link (section 9)

type folder {
  relation space: space
  relation parent: folder
  relation editor: person | group#member granted by manage
  relation viewer: person | group#member | link granted by manage valid at most 30d
  permission manage = space->admin | parent->manage
  permission edit = editor | manage | parent->edit
  permission view = viewer | edit | parent->view
}

type document {
  relation folder: folder
  relation owner: person granted by folder->edit
  relation private: person:* granted by owner               // only the owner sees it
  permission edit = owner | (folder->edit - private)
  permission view = owner | (folder->view - private)

  assert links_only_read: never link edit
}
```

The tuples come from events in the space (section 8.2) and are checked at each event's position.

### 4.3 A sheet music library of an association

```
type member {}
type link {}

type org {
  relation admin: member granted by admin
  relation librarian: member granted by admin
  relation member: member granted by admin
  permission library = librarian | admin
}

type ensemble {
  relation org: org
  relation leader: member granted by org->admin
  relation player: member granted by leader | org->admin
  permission manage = leader | org->admin
  permission library = org->library
}

type part {
  relation ensemble: ensemble
  relation holder: member | link granted by ensemble->manage | ensemble->library valid at most 30d
  permission read = holder | ensemble->manage
}
```

`ensemble` names the permission it passes on (`library`), since `ensemble->org->library` is not in the grammar. Guest
links that expire are tuples `part:…#holder@link:…` with `until`.

### 4.4 A bookkeeping system

```
type user {}

type company {
  relation owner: user granted by owner
  relation clerk: user granted by owner
  relation advisor: user granted by owner                  // the tax adviser
  permission book = owner | clerk
  permission read = book | advisor

  assert advisor_reads: advisor apart book
}

type ledger {
  relation company: company
  permission book = company->book
  permission read = company->read
}

type voucher {
  relation ledger: ledger
  permission book = ledger->book
  permission read = ledger->read
}
```

`advisor_reads` cannot be proven from the schema – an owner may also be named adviser – so it is kept at every write
(section 10): giving `clerk` to an adviser, or `advisor` to a clerk, is refused.

## 5. Questions

Every question takes an `At` and limits (section 6); none answers "yes" or "no" when a limit is reached.

- **`check(subject, permission, object, at) -> bool`**: does `has` hold. Evaluated top-down from the object: each term
  asks for the tuples it needs (`o#r`, valid at `at`); subject sets and follows recurse. A visited set of
  `(object, relation, subject)` cuts positive recursion – reaching a node again yields "not by this way", which is the
  least fixpoint for monotone rules. The right side of `-` is a separate, complete question with its own visited set;
  its limits count in the whole.
- **`explain(…) -> Option<Proof>`**: as `check`, keeping the derivation (section 12). `None` when the answer is no.
- **`list_objects(subject, permission, type, at, page) -> Page<Object>`**: the objects of a type on which the subject
  has the permission. Evaluated bottom-up: from the subject (every subject set it is found in, and `type:*`) along the
  tuples that name it, then up the schema's reverse graph. That gives the candidates of the union parts and of the left
  operands of `&` and `-`; every candidate that came through `&` or `-` is confirmed with `check`. Pages are in the
  order of object ids, with a cursor. A page is complete or the question fails.
- **`list_subjects(object, permission, at, page) -> Page<Subject>`**: who has the permission. Top-down expansion of
  the union parts down to objects; `t:*` is returned as such, never expanded; candidates from `&` and `-` are confirmed
  with `check`. Every subject listed has the permission, and every subject that has it is listed – an object that has
  it only because everyone of its type has it is listed through `t:*`, and also by itself where an exclusion names it.
- **`changed_since(position) -> [(object, relation)]`**: what a cache must forget.

The evaluation does no input or output (sans-IO). `Access::start(question, at)` returns an `Evaluation` that answers
`Next::Need(requests)` – the tuples of `o#r` at `at`, or the tuples naming a subject – or `Next::Done(answer)`, and is
fed with `feed`; it runs the question again over what it was fed until nothing is missing. A device answers from its
store at once; a server answers a round's requests with one batched query.

## 6. Limits

- **Depth**: at most 32 steps of subject sets and follows on one path (`Limits::depth`, default 32).
- **Work**: at most 20 000 tuples read for one question (`Limits::tuples`), and at most 1 000 objects confirmed by
  `check` for a page of `list_objects` (`Limits::confirmations`).
- A question that reaches a limit fails with `AccessError::TooComplex`. It MUST NOT be taken as "no": a right side of
  `-` that gave up does not count as "not excluded". Programs deny.
- Positive cycles in the schema (a team of teams) are allowed; cycles through exclusion are refused (section 3.2).
  Cycles in tuples (team A in B, B in A) are cut by the visited set.

A program MAY set the limits lower. Raising them above the defaults is possible and is logged.

## 7. Granting

A relation's `granted by` expression is the permission needed on the same object to write or remove a tuple of that
relation. A program writes tuples in the name of a subject (`Change { actor, … }`), and `admit` checks
`has(object, granted_by, actor, at)` at the position the change will take – so the check and the write are one step:
one transaction on a server (section 8.1), one event on a device (section 8.2).

- A relation without `granted by` is written only by the program (`actor = system`).
- `valid at most <span>` refuses a tuple without `until`, or with `until` later than `from` (or the write) plus the
  span.
- `valid from now` refuses a tuple whose `from` is before the write.
- Removing a tuple needs the same `granted by`; a subject MAY always remove a tuple that names itself (leaving).
- The first owner of an object is written by `system` when the program creates the object.

There is no implicit rule that one may give only what one has; a schema that wants it says so
(`relation writer: user granted by write`).

## 8. Consistency

### 8.1 On a server

- Every change takes the next **revision** of the program's grants (one sequence per database schema). A writer takes
  the one row of `access_state` first, so revisions follow the order of commits without gaps; each change that changes
  something takes one, and the write `NOTIFY`s the channel `kernoid_access` with the latest revision.
- Changes are written in the caller's transaction (`Grants::write(&mut tx, changes)`): a tuple exists exactly when the
  object it is about does.
- `At::at_least(rev)`: the answer reflects every change up to `rev` ("read your writes"). The question waits for the
  revision (`Grants::with_wait`, two seconds by default) and then fails with `Behind`. Without it, a question sees what
  is committed.
- `At::as_of(rev)` asks of the past: the tuples written up to `rev` and not removed by then.
- Every question reads the database: one query per round of the evaluation, batched.
- A program MAY prune removed tuples older than a horizon (`Grants::prune(before)`); the prune is recorded as a change,
  and questions as of an earlier revision are refused from then on.

### 8.2 On a device

A program on the foundation writes tuple changes as events in a stream of the space – usually the space stream, which
every member reads (KPR 0012). The engine reads them as a source of tuples:

- The **position** is the event's place in the log's order (KPR 0010: hybrid logical clock, then the event's id). A
  change counts from its position; a question at a position sees what came before it.
- Of two changes of the same tuple, the later in log order wins. Every device with the same events has the same state.
- A change whose actor did not have `granted by` **at the change's position** is not taken; it is listed as a conflict
  (`Replay::conflicts()`).
- An event that arrives late, with a position before events already applied, rewinds the store to its position
  (`Memory::rewind`) and the changes from there are applied again. The store keeps every tuple with the positions it
  was added and removed at; no state per checkpoint is needed.
- `log::Replay` reads events of kind `kernoid_access` at their log position – signed ones with `receive_signed`,
  which keeps the signed event for proofs – or changes at a position the caller chooses (`receive_at`).

A writer's hybrid logical clock is the writer's own claim: a device removed at a position could write with an earlier
time to place its write before its removal. The relay's order of records (KPR 0012) cannot be backdated; a program
that needs revocation to hold against its members uses the relay's position of the record as the change's position.
The engine takes either.

A server is, to a device, one more source: a program MAY hand a device a snapshot of its server's tuples with its
revision, which the device's questions take as their position.

Events of tuple changes have the kind `kernoid_access` and the members `op` (`add` or `remove`), `tuple` (canonical)
and `actor`. A program MAY wrap them in events of its own and hand the engine the tuples.

## 9. Capabilities

A link that lets whoever holds it read a folder is a subject `link:<id>` with a tuple (`folder:x#viewer@link:<id>`). A
**capability** is a token that proves its holder holds that link:

```json
{
  "v": 1,
  "link": "link:01a2…",
  "schema": "<hash of the schema>",
  "issuer": "<verifying key of the issuer>",
  "blocks": [
    { "caveats": [{ "permissions": ["view"] }, { "until": "2027-01-15T00:00:00Z" }],
      "next": "<verifying key of the next block>", "sig": "…" },
    { "caveats": [{ "object": "document:7f…" }], "next": "…", "sig": "…" }
  ],
  "secret": "<the seed of the last block's next key>"
}
```

- Each block signs, after the label `kernoid capability v1\0`, the canonical JSON of the version, the link, the
  schema's hash, the issuer, its index, the signature of the block before, its caveats and its `next`. Blocks can be
  neither reordered nor moved to another token.
- The first block is signed by the issuer (the device or server that made the link); each next block by the key the
  block before named. `secret` MUST be the seed of the last block's `next`, so a holder who removes the last block
  does not hold the seed of the one before.
- A holder MAY add a block with more caveats and hand on the narrower token. Nobody can remove a block or widen one:
  caveats only add up.
- **Caveats**, all of which MUST hold: permissions, an object at or below the link's objects (reached by follows from
  them), `until` and `from`.
- **Checking**: the chain's signatures, the caveats against the question, and the link's tuple **at the question's
  point**. A link is revoked by removing its tuple – at once on a server, from that position on a device. Offline, a
  device checks against what it has read.
- The link's id is never stored in clear: the server and the space keep its hash. A token travels in the fragment of a
  URL, never in a path or a query.
- Signatures are hybrid (ML-DSA-65 and Ed25519, `kernoid_crypt::pq`); there is no classical-only form. A block is about
  3.4 KB.

## 10. Assertions

An assertion is a statement about every object of its type:

- `never t p` – no subject `t:…` (or `t:*`, or a set `t:…#r`, as written) has `p`;
- `e1 within e2` – every subject that has `e1` has `e2`;
- `e1 apart e2` – no subject has both.

They are kept in two ways:

1. **From the schema.** `never` is proven when the schema's graph – which allowed subject types reach which relations
   and permissions, through unions, both sides of intersections, the left side of exclusions, subject sets and
   follows – has no path from the type to the permission. The parser reports each assertion as proven or as kept at
   run time (`Schema::assertions`).
2. **At every write.** A change is refused with `GrantError::Assertion(name)` when, after it, an assertion no longer
   holds for the subjects the change touches on the objects it reaches – through subject sets and through relations
   followed in the schema's expressions or assertions. Reach is bounded by the limits of section 6; a change whose
   reach is larger is refused with `AssertionUnchecked`, unless the program accepts it (`accept_unchecked`).

On a device the same check refuses the event as a conflict, deterministically, at the event's position.

A stored tuple that a new version of the schema no longer allows is not counted and is reported. A tuple that breaks
an assertion added later is reported by `Access::audit` and still counted.

## 11. Contextual tuples from a login

A program that logs in with kernoid (KPR 0009) receives the account's tenant and project roles in its `Principal`.
They are not copied into tuples but given for one question: `principal::contextual` takes the values of a verified
login and makes the tuples `kernoid_role:<project>/<role>#holder@user:<id>` and
`kernoid_tenant:<tenant>#member@user:<id>`, valid for that question only. A schema uses them like any type
(`relation reader: user | kernoid_role#holder`); the program writes `repo:x#reader@kernoid_role:<project>/<role>#holder`
once.

Contextual tuples MUST come only from a verified token or a session the program holds, never from a request body. A
proof that uses one names the token's issuer and time and is only as strong as that.

## 12. Proofs

`explain` returns a **proof**: the derivation as canonical JSON of type `kernoid_access_proof`, version 1 – a flat list
of steps, each naming the steps below it by index, the root last. A step is one of `relation`, `name`, `follow`,
`union`, `intersection`, `exclusion`.

- **Leaves** are tuples, each with its position and, where the tuple came from a signed event, that event (KPR 0013).
- **Union** names the branch that held; **intersection** both; **follow** the tuple followed and the proof below.
- **Exclusion** cannot be shown by a path: "not excluded" is the absence of tuples. The right side is evaluated without
  keeping a proof; the step names the position and a checkpoint of the log at it (KPR 0013).

`kernoid_access::verify(schema, proof, keys) -> Verdict` checks every leaf's signature, every tuple's validity at the
proof's point and every step against the schema, whose hash the proof names. The `Verdict` lists the exclusions;
`Verdict::confirm(access, tuples)` asks them again of the log the verifier has replayed up to the checkpoint. A proof of
only positive steps needs nothing but itself.

On a server, tuples are not signed events; the change log records who and when, and the server signs the proof
(`Proof::sign`, label `kernoid access proof v1\0`) with its instance key. On a device, every tuple is an event of the
program, signed when the program signs its events.

In an evidence package (KPR 0015) a proof is an attachment – its canonical bytes – with a claim of kind
`kernoid_access_proof` about it. With a timestamp it shows that a subject had a permission on an object at a time.

## 13. Interfaces

### 13.1 `kernoid-access` (kit, MIT)

On `kernoid-base` and `kernoid-crypt` only.

```rust
pub struct Schema { /* parsed and checked */ }
impl Schema {
    pub fn parse(text: &str) -> Result<Schema, SchemaError>;          // line and column
    pub fn hash(&self) -> Sha256Hash;
    pub fn assertions(&self) -> &[AssertionReport];                    // proven or at run time
}

pub struct Object { pub ty: TypeName, pub id: ObjectId }
pub enum Subject { Object(Object), Set(Object, RelationName), Everyone(TypeName) }
pub struct Tuple { pub object: Object, pub relation: RelationName, pub subject: Subject,
                   pub from: Option<Timestamp>, pub until: Option<Timestamp> }
pub struct At { pub time: Timestamp, pub position: Option<Position>, pub at_least: Option<u64> }
pub enum Position { Revision(u64), Log(LogPosition) }

pub struct Limits { pub depth: u32, pub tuples: u32, pub confirmations: u32 }

/// A store the caller answers from; in memory: `Memory`; wrappers: `Overlay`, `WithContext`.
pub trait Tuples {
    fn of(&self, object: &Object, relation: &RelationName, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError>;
    fn naming(&self, subject: &Subject, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError>;
}

impl Access<'_> {
    pub fn check(&self, t: &dyn Tuples, s: &Subject, p: &str, o: &Object, at: &At) -> Result<bool, AccessError>;
    pub fn explain(&self, t: &dyn Tuples, s: &Subject, p: &str, o: &Object, at: &At) -> Result<Option<Proof>, AccessError>;
    pub fn list_objects(&self, t: &dyn Tuples, s: &Subject, p: &str, ty: &str, at: &At, page: PageRequest) -> Result<Page<Object>, AccessError>;
    pub fn list_subjects(&self, t: &dyn Tuples, o: &Object, p: &str, at: &At, page: PageRequest) -> Result<Page<Subject>, AccessError>;
    /// Checks a change before it is written: `granted by`, validity options, assertions.
    pub fn admit(&self, t: &dyn Tuples, change: &Change, at: &At) -> Result<(), GrantError>;
    pub fn audit(&self, t: &dyn Tuples) -> Report;
    /// The same questions, sans-IO.
    pub fn start(&self, question: Question, at: &At) -> Evaluation;
}

pub fn verify(schema: &Schema, proof: &Proof, keys: &impl Keys) -> Result<Verdict, ProofError>;

pub mod capability { /* Token::issue, Token::attenuate, Token::check */ }
pub mod log        { /* Replay: tuples from events of kind `kernoid_access` */ }
pub mod principal  { /* contextual tuples from a verified login */ }
```

### 13.2 Feature `access` of `kernoid-platform` (AGPL)

On `kernoid-access` and PostgreSQL, without kernoid's event store or accounts, so that a program without kernoid's
server can use it. Its migrations run in the program's database schema (KPR 0009) and keep a history of their own
(`kernoid_platform::access::MIGRATOR`).

```sql
CREATE TABLE access_state   (one boolean PRIMARY KEY DEFAULT true CHECK (one),       -- one row
                             revision bigint NOT NULL DEFAULT 0, pruned_before bigint NOT NULL DEFAULT 0);
CREATE TABLE access_schema  (version integer PRIMARY KEY, text text NOT NULL, hash bytea NOT NULL,
                             created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE access_tuples  (id bigserial PRIMARY KEY,
                             object_type text NOT NULL, object_id text NOT NULL, relation text NOT NULL,
                             subject_type text NOT NULL, subject_id text NOT NULL,       -- id '*' = everyone
                             subject_relation text NOT NULL DEFAULT '',                 -- '' = not a subject set
                             valid_from timestamptz, valid_until timestamptz,
                             added_rev bigint NOT NULL, added_by text NOT NULL,
                             removed_rev bigint, removed_by text);
CREATE INDEX access_tuples_object  ON access_tuples (object_type, object_id, relation, added_rev);
CREATE INDEX access_tuples_subject ON access_tuples (subject_type, subject_id, subject_relation, added_rev);
CREATE TABLE access_changes (rev bigint PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(),
                             actor text NOT NULL, op text NOT NULL,                      -- add, remove, prune
                             tuple text NOT NULL, valid_from timestamptz, valid_until timestamptz);
```

- A new schema version is stored when the schema's hash changes.
- The indexes are not partial: questions as of a revision read removed tuples too. A change keeps its tuple as text,
  so the history needs no pruned tuple. A change is never deleted.
- The runtime role gets what `access_grant_runtime(role)` grants: `SELECT` on all four tables; `INSERT` into
  `access_schema`, `access_tuples` and `access_changes`; `UPDATE` only of `access_state`'s two counters and of a
  tuple's `removed_rev` and `removed_by`; `DELETE` on `access_tuples`, for a prune, which deletes only tuples removed at
  or before its horizon.

```rust
impl Grants {
    pub async fn install(pool: PgPool, schema: &str) -> Result<Grants, GrantsError>;    // a new version if it changed
    pub async fn open(pool: PgPool) -> Result<Grants, GrantsError>;                    // the latest
    pub async fn write(&self, tx: &mut PgConnection, changes: &[Change]) -> Result<u64, GrantsError>;
    pub async fn check(&self, s: &Subject, p: &str, o: &Object, at: &At) -> Result<bool, GrantsError>;
    // explain, list_objects, list_subjects, ask (any question), changed_since, prune, revision, with_wait
}
```

## Security considerations

- The evaluation decides who reads and writes everything a program holds. It fails closed: every error is a refusal,
  and `TooComplex` is never "no" (section 6).
- Attacks the implementation MUST refuse include: granting oneself a relation without `granted by`; granting backwards
  in time against `valid from now`; a guest link without `until` where the schema bounds it; exclusion through
  recursion; a depth or fan-out bomb under `-`; a subject set where an object is expected; ids and names beyond their
  limits; a capability with a block removed, reordered, widened, re-signed by another key, or used after its tuple was
  removed; a late event that reorders a revocation; a contextual tuple from an unverified source.
- A hybrid logical clock can be backdated by its writer; revocation that must hold against members uses the relay's
  order (section 8.2).
- Capability tokens are bearer secrets: they travel only in URL fragments, and only hashes of link ids are stored.

## Open questions

- Whether patents cover the method of the published model this one starts from.
- Whether a device uses the hybrid logical clock position or the relay's position for changes by default.
- An HTTP interface of the feature `access` for programs in other languages.
- A cache of tuples per process that forgets on `NOTIFY`.
- Conditions beyond time.
- Whether kernoid's grants on mail, calendars and files move onto this model.
- Proving `within` and `apart` for all possible tuples.
- Whether a tuple that breaks an assertion added later should stop being counted.
- A job that checks a whole type after a write accepted with `accept_unchecked` (KPR 0018).

## References

- RFC 2119, RFC 8174 – key words.
- R. Pang et al., *Zanzibar: Google's Consistent, Global Authorization System*, USENIX ATC 2019.
- KPR 0009 – kernoid in other servers; KPR 0010 – The foundation; KPR 0012 – Streams; KPR 0013 – Signed events;
  KPR 0015 – Evidence packages; KPR 0018 – Jobs.
