<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# RFC 0016 – Access: who may do what to which object

- **Status:** proposed; accepted in discussion with the maintainer on 2026-12-19, not yet implemented. Building block
  B of the building blocks for programs ([0014](0014-building-blocks-for-programs.md)).
- **Scope:** a model of permissions on a program's objects, and two crates:
  - `kernoid-access` (kit, MIT): the schema language and the evaluation, as pure functions;
  - `kernoid-grants` (server, AGPL): the relationships kept in PostgreSQL.

  Not in scope: kernoid's own administration rights ([0001](0001-data-and-event-model.md), 7.4), its project roles
  (7.5), the grants of mail, calendars and files ([0002](0002-mail-data-model.md), [0004](0004-calendars-and-contacts.md),
  [0005](0005-files.md)) and the four permissions a relay enforces ([0012](0012-streams.md), 7) – all stay as they are
  (section 15).
- **No name of its own for now** (maintainer, 2026-12-19): the model is "kernoid access"; whether it – or other models
  of kernoid – gets a name of its own is being looked at apart. The crates keep their names either way.

## 1. Why

Every program on kernoid answers "may this person do this to that object", and each has built its own answer, with
inheritance of its own:

| Program | What it has | Where |
|---|---|---|
| plektaro | person or organisation owner → admin; organisation members read; teams give read, write or admin on all repositories or chosen ones; collaborators per repository; public repositories readable by all | `plektaro/crates/plektaro-service/src/access.rs` (SQL) |
| aktujo | ten rights, roles Admin/User/Guest as data of the space stream, audiences and groups, folders whose settings are inherited, private documents, guest links; checked at the time of the event, on the device | `aktujo/crates/aktujo-core/src/access.rs`, `aktujo-sdk/src/access.rs`, `sharing.rs`, `guests.rs`; aktujo RFC 0007–0009 |
| notenwart | organisation roles (admin, librarian, leader, member), leaders per ensemble, parts granted per member, guest links that expire | `notenwart/migrations/0001_init.sql`, `0005_programs_and_grants.sql`, `0013_guest_links.sql` |
| spezado / librotenado | members with Read, Write or Manage; roles per organisation decided, not built | `librotenado/crates/librotenado/src/encryption.rs`, spezado `CLAUDE.md` |

The four models differ in their nouns, not in their structure: subjects are related to objects, objects to other
objects, and a permission follows from relations along those links. Two of the programs check on a server, two on a
device, against a log that arrives out of order. This RFC gives them one model, one schema language, one evaluation –
the same on the server and on the device – and what none of them has yet: rights at a point in time, rules about who
may give a right, proofs of a decision, links that carry a right offline, and statements a schema guarantees.

The model's core – relationships stored as tuples, permissions derived from them by a schema of unions and of
relations followed from object to object – follows Pang et al., *Zanzibar: Google's Consistent, Global Authorization
System*, USENIX ATC 2019. Everything else here is kernoid's own. The implementations that follow that paper (among
them SpiceDB, OpenFGA and Ory Keto) are not read for this work: their source and their schema languages are no
template, the syntax below is written for kernoid. Whether patents cover the method is **OPEN** (section 16).

## 2. Objects, subjects and tuples

- An **object** is `type:id`. A type is `[a-z][a-z0-9_]{0,63}`; an id is 1 to 256 bytes of
  `[A-Za-z0-9._~@|+=/-]` – opaque to the model (`/` as the examples' `org/name` and `<project>/<role>` need it; maintainer, 2026-12-19). A program chooses its ids: kernoid's accounts are UUIDs, a
  repository may be `org/name`.
- A **subject** is one of:
  - an object: `user:01a1…`;
  - a **subject set**: `team:core#member` – every subject that has `member` on `team:core`;
  - **everyone of a type**: `user:*` – any subject that is an object of type `user`. It is valid only where the
    schema allows it for that relation (section 3), and never names a subject set.
- A **tuple** says that a subject has a relation to an object: `repo:kernoid/kernoid#writer@team:core#member`.
  Besides the three parts it carries:
  - **validity** – `from` (inclusive) and `until` (exclusive), both optional, as timestamps. A tuple outside them
    counts for nothing;
  - **who wrote it** – the subject that wrote it (`granted_by`), or `system` for the program itself;
  - **where it was written** – its position: a revision on the server (section 9.1), a position in a log on a device
    (section 9.2);
  - for a tuple that was taken away, the position at which it was.

A tuple is never changed. Giving the same relation again with other validity is a new tuple; taking it away marks the
tuple removed at a position. So the history stays, and every question can be asked **at** a point.

**At** is the point of a question: a time (for validity) and, optionally, a position (what was written by then). A
question without a position is asked of everything known. Every query of section 5 takes an `At`.

## 3. The schema language

A program describes its types once, in a text it ships with its code. The schema is versioned with the program; a
stored tuple that a new schema no longer allows is not counted (and reported, section 11), never silently
reinterpreted.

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

Whitespace and comments (`//` to the end of the line) separate tokens. Operators are not ranked against each other:
an expression that mixes `|`, `&` and `-` needs parentheses – `a | b - c` is an error, `(a | b) - c` is not. Keywords
(`type`, `relation`, `permission`, `assert`, `granted`, `by`, `valid`, `at`, `most`, `from`, `now`, `never`,
`within`, `apart`) are not names.

### 3.2 What the schema must satisfy

The parser refuses a schema – with line and column – when:

- a name is defined twice in a type, or a type twice;
- a term names nothing of its type, or `a->b` follows a relation `a` that is a permission, or whose allowed types do
  not all define `b`;
- a relation allows a type the schema does not define;
- **exclusion is not stratified**: a relation or permission depends on itself through the right side of a `-`
  (section 4.2). Recursion through `|`, `&`, `->` and subject sets is allowed and means the least fixpoint;
- a `granted by` names something the type does not define, or uses `-` on a relation that depends on the relation it
  guards (giving a right would then change who may give it).

A `granted by` that leads back to the relation it guards (`relation owner: user granted by owner`) is allowed: the
first tuple of such a relation is written by the program (section 7).

### 3.3 Meaning

`has(o, p, s, at)` is defined for an object `o`, a relation or permission `p` of its type, a subject `s` and a point
`at`. It holds when:

- **relation** `r`: there is a tuple `o#r@x` valid at `at` with
  - `x = s`, or
  - `x = t:*` and `s` is an object of type `t`, or
  - `x = q#r2` (a subject set) and `has(q, r2, s, at)`;
- **union** `e1 | e2`: `has` for `e1` or for `e2`;
- **intersection** `e1 & e2`: for both;
- **exclusion** `e1 - e2`: for `e1` and not for `e2`;
- **computed** `n` (another relation or permission of the same type): `has(o, n, s, at)`;
- **follow** `a->b`: there is a tuple `o#a@q` valid at `at` with `q` an object (not a subject set, not `*`) and
  `has(q, b, s, at)`.

A subject that is itself a subject set (`check` for `team:core#member`) has a permission when the set is named as a
subject along the way – a set is never expanded to stand for its members' rights.

With recursion and stratified exclusion, `has` is the least fixpoint of these rules, taken stratum by stratum: every
relation used under `-` is computed in full before the expression that excludes it. This is the semantics of
stratified Datalog; section 5 evaluates it without materialising it, and the tests of section 13 compare the two.

## 4. Examples

### 4.1 plektaro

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

`public_is_read_only` is proven by the schema alone (section 11): `user:*` is allowed only in `everyone`, and
`everyone` reaches `read` but not `write`.

### 4.2 aktujo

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

type link {}                                               // a guest link (section 10)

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

The tuples come from aktujo's events in the space (section 9.2) and are checked at each event's position, which is
what aktujo does today with its own code.

### 4.3 notenwart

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

A follow is one step: `ensemble->org->library` is not in the grammar, so `ensemble` names the permission it passes on
(`library`). Guest links that expire are tuples `part:…#holder@link:…` with `until`; the 30 days are an example.

### 4.4 spezado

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
(section 11): giving `clerk` to an adviser, or `advisor` to a clerk, is refused.

## 5. Questions

All questions take an `At` and limits (section 6), and none of them answers "yes" when a limit is reached.

- **`check(subject, permission, object, at) -> bool`** – does `has` hold. Evaluated top-down from the object: each
  term asks for the tuples it needs (`o#r`, valid at `at`), subject sets and follows recurse. A visited set of
  `(object, relation, subject)` cuts positive recursion – reaching a node again yields "not by this way", which is the
  least fixpoint for monotone rules. Under `-` the right side is a separate, complete question: its own visited set,
  and its own limits counted in the whole.
- **`explain(…) -> Option<Proof>`** – as `check`, keeping the derivation (section 8). `None` when the answer is no.
- **`list_objects(subject, permission, type, at, page) -> Page<Object>`** – which objects of a type the subject has
  the permission on. Evaluated bottom-up: from the subject (and every subject set it is found in, and `type:*`) along
  the tuples that name it, then up the schema's reverse graph – for each term of the permission, which relations and
  follows could lead to it. That gives the candidates of the union parts and of the left operands of `&` and `-`;
  every candidate that came through `&` or `-` is then confirmed with `check`. Pages are in the order of object ids,
  with a cursor; a page is complete or the question fails – it never returns a partial page as complete.
- **`list_subjects(object, permission, at, page) -> Page<Subject>`** – who has it. Top-down expansion of the union
  parts down to objects; `user:*` is returned as such (it is a subject), never expanded; candidates from `&` and `-`
  are confirmed with `check`. What is listed has the permission, and every subject that has it is listed – an object
  that has it only because everyone of its type has it may be listed beside `t:*` or only through it (the
  implementation lists it where an exclusion names it).
- **`lookup` on changes**: `changed_since(position) -> [(object, relation)]` – what a cache must forget (section 9).

The evaluation is written **without input and output** (sans-IO): it is a state machine that answers "need the tuples
of `o#r` at `at`" or "need the tuples naming `s`" and is fed by its caller. On a device the caller reads its store at
once; on the server the caller is async and batches what several steps need. One evaluation for both, and the tests
drive it with an in-memory store.

## 6. Limits and cycles

- **Depth**: at most 32 steps of subject sets and follows on one path (`Limits::depth`, default 32).
- **Work**: at most 20 000 tuples read for one question (`Limits::tuples`), and at most 1 000 objects confirmed by
  `check` for a page of `list_objects`.
- A question that reaches a limit fails with `AccessError::TooComplex` – it is never answered "no". This matters for
  exclusion: a right side that gave up must not count as "not excluded". The caller decides; programs deny.
- **Cycles in the schema** are allowed where positive (a team of teams) and refused where they pass through
  exclusion (section 3.2). **Cycles in the tuples** (team A in B, B in A) are cut by the visited set and cost nothing
  but the visit.

The limits are the program's to set lower; raising them above the defaults is possible and logged.

## 7. Who may give a right

A relation's `granted by` expression is the permission one needs on the same object to write or to remove a tuple of
that relation. The program writes tuples in the name of a subject (`Change { actor, … }`), and `kernoid-access`
checks `has(object, granted_by, actor, at)` at the position the change will take – so the check and the write are
one step on the server (in the transaction, section 9.1) and one event on a device (section 9.2).

- A relation without `granted by` is written only by the program (`actor = system`). That is the safe default.
- `valid at most <span>` refuses a tuple without `until`, or with `until` later than `from` (or the write) plus the
  span – a guest link cannot be given for good by mistake.
- `valid from now` refuses a tuple whose `from` is before the write: nobody grants backwards.
- Removing a tuple needs the same `granted by` – and a subject may always remove a tuple that names itself (leaving).
- The first owner of an object is written by `system` – the program, when it creates the object.

There is no rule "one may give only what one has": it would make delegation of administration impossible. Where a
program wants it, the schema says it: `relation writer: user granted by write`.

## 8. Proofs

`explain` returns a **proof**: the tree of the derivation, each node a rule of section 3.3 with what it used.

- **Leaves** are tuples, each with its position and, where the tuple came from a signed event, the event
  ([0013](0013-signed-events.md), 2).
- **Union** names the branch that held; **intersection** both; **follow** the tuple followed and the proof below.
- **Exclusion** cannot be shown by a path: "not excluded" is the absence of tuples. Its proof is the position and a
  checkpoint of the log at it ([0013](0013-signed-events.md), 3): whoever verifies replays the tuples of the
  checkpoint's log and asks the right side again.

A proof is **verified** by `kernoid_access::verify(schema, proof, keys)`: every leaf's signature, every tuple's
validity at the proof's point, every step against the schema (whose hash the proof names). A proof of only positive
steps needs nothing but itself; one with exclusion needs the log up to the checkpoint.

A proof travels in an evidence package ([0015](0015-evidence.md)) – with a time stamp it shows *that X had permission
P on O at T*, to someone without kernoid and without the space's keys: that the tax adviser had only `read` on the day
of a booking, that a deployment was approved by someone with `admin`.

On the server, tuples are not signed events unless the program asks for it: the change log (section 9.1) records who
and when, and the server signs the proof with its instance key. On a device every tuple is an event of the program,
and signed when the program signs its events (RFC 0013).

## 9. Consistency

### 9.1 On the server (`kernoid-grants`)

- Every change gets the next **revision** of the program's grants (one sequence per database schema).
- Changes are written in the caller's transaction (`Grants::write(&mut tx, changes)`), so a tuple exists exactly when
  the object it is about does – no tuple for a repository that was not created, none left for one that was removed in
  the same transaction.
- A question may ask for **at least** a revision (`At::at_least(rev)`): the answer reflects every change up to it.
  A program passes the revision of its last write to the next request ("read your writes"). Without it, a question
  sees what is committed.
- `At::as_of(rev)` asks of the past – the tuples written up to `rev` and not removed by then.
- A cache of tuples per process is allowed and forgets on `NOTIFY` of a new revision; a question with `at_least`
  newer than the cache waits for it or reads the database.

### 9.2 On a device (from streams)

A program on the foundation writes tuple changes as events in a stream of the space – usually the space stream, which
every member reads ([0012](0012-streams.md), 4). The engine reads them as one more source of tuples:

- The **position** is the event's place in the log's order ([0010](0010-foundation.md): HLC, then the event's id).
  A change counts from its position; a question at a position sees what came before it.
- Two changes of the same tuple at once: the later in log order wins – a removal after an add removes, an add after a
  removal gives again. Every device that has the same events has the same state.
- A change whose actor did not have `granted by` **at the change's position** is not taken; the program lists it as a
  conflict (as aktujo does with refused events today).
- An event that arrives late, with a position before others already applied, means what came after it is evaluated
  again from there. The engine's store keeps every tuple with the positions it was added and removed at, so it goes
  back to the late event's position (`Memory::rewind`) and applies the changes from there again – no state per
  checkpoint is needed (decided while building).

A writer's HLC is the writer's own claim. A device removed at a position could write with an earlier time stamp to
place its write before its removal. The relay's order of records ([0012](0012-streams.md), 6) is the order nobody can
backdate; a program that needs revocation to hold against its members uses the relay's position of the record as the
position of the change – the engine takes either. Which of the two kernoid recommends by default is **OPEN** with the
same question in [0012](0012-streams.md), 11.

The server is, to a device, one more source: a program with a server and devices may keep tuples in `kernoid-grants`
and hand the device a snapshot with its revision, which the device's questions take as their position.

## 10. Capabilities: links that carry a right

A link that lets whoever holds it read a folder is a subject (`link:<id>`) with a tuple (`folder:x#viewer@link:<id>`).
What the holder shows is a **capability**: a token that proves it holds that link.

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

Each block signs, after the label `kernoid capability v1\0`, the canonical JSON of the version, the link, the schema's
hash, the issuer, its index, the signature of the block before, its caveats and its `next` – so blocks can be neither
reordered nor moved to another token. The `secret` must be the seed of the last block's `next`: a holder who takes the
last block away does not have the seed of the one before.

- The first block is signed by the issuer – the device or the server that made the link; each next block by the key
  the block before named. Whoever holds a token can **add** a block with more caveats and hand on the narrower token;
  nobody can take a block away (the chain breaks) or widen one (caveats only ever add up).
- **Caveats**, all of which must hold: a permission (or several), an object at or below the link's objects (reached
  by follows from them), `until`, and `from`.
- **Checking** a request with a capability: the chain's signatures; the caveats against the question; and the tuple of
  the link **at the question's point** – so a link is **revoked by removing its tuple**, at once on the server, from
  that position on a device. Offline, a device checks against what it has read.
- The token's id is never stored: the server and the space keep the hash of the link's id, as kernoid's links of files
  do today ([0005](0005-files.md)). A token goes in the fragment of a URL, never in a path or a query.
- Signatures are the hybrid ones of `kernoid_crypt::pq` (ML-DSA-65 and Ed25519). A block with an ML-DSA-65 signature
  is about 3.4 KB, which makes long chains long URLs. Decided (maintainer, 2026-12-19): hybrid only – no
  Ed25519 alone, as everywhere in kernoid what adds security and breaks nothing is not a choice ([0006](0006-end-to-end-encryption.md)).

## 11. Assertions

An assertion is a statement about every object of its type:

- `never t p` – no subject `t:…` (or `t:*`, or a set `t:…#r`, as written) has `p`;
- `e1 within e2` – every subject that has `e1` has `e2`;
- `e1 apart e2` – no subject has both.

They are kept in two ways:

1. **From the schema.** `never` is proven when the schema's graph – which allowed subject types reach which
   relations and permissions, through unions, intersections (both sides), the left side of exclusions, subject sets and
   follows – has no path from the type to the permission. The parser reports every assertion as proven or as kept at
   run time. Proving `within` and `apart` for all possible tuples is a question for later, with verkodo (outlook H of
   [0014](0014-building-blocks-for-programs.md)).
2. **At every write.** A change is refused (`GrantError::Assertion(name)`) when, after it, an assertion no longer holds
   for the subjects the change touches on the objects it reaches. What a change reaches is bounded by the limits of
   section 6; a change whose reach is larger is refused with `AssertionUnchecked` unless the program has said it
   accepts it, and then a job ([0018](0018-jobs.md)) checks the whole type and reports what it finds.

On a device the same check refuses the event (as a conflict) – deterministically, because it runs at the event's
position.

A stored tuple that a new version of the schema no longer allows, or that breaks an assertion added later, is not
counted and is reported (`Report::unlawful`), so a program sees what its change of schema took away.

## 12. Bridge to kernoid's identity

A program that logs in with kernoid ([0009](0009-kernoid-in-other-servers.md): `kernoid-auth`, or kernoid built in)
gets the account's tenant and project roles in its `Principal`. `kernoid-access` does not copy them into tuples – they
are given **for the question**:

- `kernoid_access::principal::contextual(&principal)` makes the tuples `kernoid_role:<project>/<role>#holder@user:<id>`
  and `kernoid_tenant:<tenant>#member@user:<id>`, valid for that question only;
- a schema uses them like any type (`relation reader: user | kernoid_role#holder`), and the program writes the tuple
  `repo:x#reader@kernoid_role:<project>/<role>#holder` once.

Contextual tuples come only from a verified token or a session the program holds, never from a request's body; a proof
that uses one names the token's issuer and its time, and is only as strong as that.

## 13. Crates and interfaces

### 13.1 `kernoid-access` (kit, MIT)

On `kernoid-base` and `kernoid-crypt` (for proofs and capabilities), nothing else; the parser, the evaluation, the
proofs and the capabilities are kernoid's own code (rule "Own code before dependencies", `CLAUDE.md`).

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
pub struct At { pub time: Timestamp, pub position: Option<Position> }
pub enum Position { Revision(u64), Log(LogPosition) }

pub struct Limits { pub depth: u32, pub tuples: u32, pub confirmations: u32 }

/// A store the caller answers from; the in-memory one is `Memory`.
pub trait Tuples {
    fn of(&self, object: &Object, relation: &RelationName, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError>;
    fn naming(&self, subject: &Subject, at: &At, out: &mut Vec<Stored>) -> Result<(), StoreError>;
}

pub struct Access<'a> { schema: &'a Schema, limits: Limits }
impl Access<'_> {
    pub fn check(&self, t: &impl Tuples, s: &Subject, p: &str, o: &Object, at: &At) -> Result<bool, AccessError>;
    pub fn explain(&self, t: &impl Tuples, s: &Subject, p: &str, o: &Object, at: &At) -> Result<Option<Proof>, AccessError>;
    pub fn list_objects(&self, t: &impl Tuples, s: &Subject, p: &str, ty: &str, at: &At, page: PageRequest) -> Result<Page<Object>, AccessError>;
    pub fn list_subjects(&self, t: &impl Tuples, o: &Object, p: &str, at: &At, page: PageRequest) -> Result<Page<Subject>, AccessError>;
    /// Checks a change before it is written: `granted by`, validity options, assertions.
    pub fn admit(&self, t: &impl Tuples, change: &Change, at: &At) -> Result<(), GrantError>;
    /// The same questions, sans-IO, for async callers.
    pub fn start(&self, question: Question) -> Evaluation;
}

pub fn verify(schema: &Schema, proof: &Proof, keys: &impl Keys) -> Result<Verdict, ProofError>;

pub mod capability { /* Token::issue, Token::attenuate, Token::check */ }
pub mod log { /* tuples from kernoid-log events: the event kind `kernoid_access`, replay per checkpoint */ }
pub mod principal { /* contextual tuples from kernoid-auth's Principal, feature `kernoid-auth` */ }
```

Events of tuple changes in a log: kind `kernoid_access`, members `op` (`add` or `remove`), `tuple` (canonical, as
above) and `actor`. A program may wrap them in its own events instead and hand the engine the tuples; the kind is a
convenience, not a requirement.

### 13.2 `kernoid-grants` (server, AGPL)

On `kernoid-access` and sqlx with PostgreSQL – not on `kernoid-events` or kernoid's identity, so that a program
without kernoid's server uses it too. Its migrations run in the program's database schema
([0009](0009-kernoid-in-other-servers.md), 4) with the program's migrator.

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

A writer takes the row of `access_state` first, so revisions follow the order of commits without gaps; every change
that changes something takes one, and the write `NOTIFY`s `kernoid_grants` with the latest. The indexes are not
partial: questions as of a revision read removed tuples too. A change keeps its tuple as text, so the history needs no
tuple that was pruned. The migrations keep a history of their own (`_kernoid_grants_migrations`, the crate's
`sqlx.toml`; migration 0070) – a program runs `kernoid_grants::MIGRATOR` in its database, kernoid would run it beside
`kernoid-store`'s.

The runtime role gets what `access_grant_runtime(role)` grants: select on all four tables, insert into
`access_schema`, `access_tuples` and `access_changes`, update only of `access_state`'s two counters and of a tuple's
`removed_rev` and `removed_by`, and delete on `access_tuples` – for a prune, which deletes only tuples removed at or
before its horizon. A change is never deleted. History questions (`as_of`) use the full table; a program may prune
removed tuples older than a horizon it chooses (`Grants::prune(before)`), recorded as a change; questions as of an
earlier revision are refused from then on.

```rust
pub struct Grants { /* pool, schema, cache */ }
impl Grants {
    pub async fn install(pool: PgPool, schema: &str) -> Result<Grants, GrantsError>;    // a new version if it changed
    pub async fn open(pool: PgPool) -> Result<Grants, GrantsError>;                    // the latest
    pub async fn write(&self, tx: &mut PgConnection, changes: &[Change]) -> Result<u64, GrantsError>;
    pub async fn check(&self, s: &Subject, p: &str, o: &Object, at: &At) -> Result<bool, GrantsError>;
    // explain, list_objects, list_subjects, ask (any question), changed_since, prune, revision
}
```

An HTTP interface, so that programs in other languages ask a `kernoid-grants` service, is **OPEN** – today every user
is Rust and embeds the crate. So is the cache of section 9.1: every question reads the database (one query per round
of the evaluation, batched); a question with `at_least` waits for the revision (`Grants::with_wait`, two seconds by
default) and then fails with `Behind`.

### 13.3 Decided while building

- **The API takes `&dyn Tuples`**, so that the sans-IO driver and wrappers (`Overlay`, `WithContext`) compose;
  `Access::start(question, at)` returns an `Evaluation` that answers `Next::Need(requests)` or `Next::Done(answer)` and
  is fed with `feed`; it runs the question again over what it was fed until nothing is missing.
- **Proofs are a flat list of steps**, each naming the steps below it by index and the root last (`Step`: `relation`,
  `name`, `follow`, `union`, `intersection`, `exclusion`), as canonical JSON of type `kernoid_access_proof`, version 1.
  `verify` returns the exclusions in its `Verdict`; `Verdict::confirm(access, tuples)` asks them again of the log the
  verifier read. A server signs with `Proof::sign` (label `kernoid access proof v1\0`). In an evidence package
  ([0015](0015-evidence.md)) a proof is an attachment – its canonical bytes – with a claim of kind
  `kernoid_access_proof` about it; neither crate depends on the other.
- **`At` carries `at_least`** besides time and position.
- **Exclusion is stratified by the schema's graph** (strongly connected components with the negative edges), and the
  right side of `-` is a question of its own – with no proof kept, so that its "no" is never shown as a path.
- **Assertions at a write** are checked on the objects the change reaches through subject sets and through relations
  followed in the schema's expressions or its assertions.
- **The bridge to `Principal`** (section 12) needs no dependency on `kernoid-auth`: `principal::contextual` takes the
  values of a verified login – the kit cannot depend on a server crate.
- **Tuples from a log**: `log::Replay` reads events of kind `kernoid_access` (signed ones with `receive_signed`, which
  keeps the signed event for proofs) at their log position, or changes at a position of the caller's choice
  (`receive_at`, the relay's order); `conflicts()` lists what was refused.

## 14. Security and tests

The evaluation decides who reads and writes everything a program holds; it is part of the external audit before 1.0,
and is changed only with review and with tests of what it refuses.

- **Against a naive evaluator.** The tests carry a second evaluator that materialises every relation of a small
  universe as sets, stratum by stratum, to the fixpoint. A generator of its own (seeded, reproducible) makes random
  schemas – unions, intersections, stratified exclusions, subject sets, follows, wildcards, recursion – and random
  tuples with validity, and every `check`, `list_objects` and `list_subjects` must agree with the naive answer.
  Proofs from `explain` must verify; altered proofs must not.
- **Attacks**, each a test: granting oneself a relation one has no `granted by` for; granting backwards in time against
  `valid from now`; a guest link without `until`; cycles of groups; a schema with exclusion through recursion; a depth
  or fan-out bomb under `-` that must fail, not allow; a subject set where an object is expected; ids and names at
  their limits and beyond; a capability with a block removed, reordered, widened, re-signed by another key, or used
  after its tuple was removed; a late event that reorders a revocation; a contextual tuple from an unverified source.
- **Fail closed**: every error is a refusal to the caller's code paths in kernoid's own uses; `TooComplex` is never
  "no" (section 6).

## 15. Not part of this

- kernoid's own administration rights and project roles – they stay events of `kernoid-identity`; section 12 makes them
  usable here.
- Grants on mail, calendars and files. Whether they move onto this model is **OPEN** and no condition of this RFC.
- What the relay enforces: still the four permissions of a device. A program's rights are checked by the devices.
- Conditions on anything but time (address, device, attributes of the object). A program checks them besides; a later
  extension is **OPEN**.

## 16. Steps

1. The schema language: parser, checks of section 3.2, the schema's graph, static proof of `never`.
2. `check` and `explain` with limits, sans-IO; the in-memory store; the naive evaluator and the generator.
3. `list_objects`, `list_subjects`, `changed_since`.
4. `admit`: `granted by`, validity options, assertions at write.
5. `kernoid-grants`: tables, revisions, writing in the caller's transaction, cache with `NOTIFY`, `as_of`, `prune`.
6. Tuples from logs: the event kind, positions, replay per checkpoint, conflicts.
7. Proofs and `verify`; proofs in evidence packages ([0015](0015-evidence.md)).
8. Capabilities.
9. The bridge to `Principal`.
10. Documentation (`docs/`), and a first program on it – plektaro's `access.rs` (server) and aktujo's rights (device)
    are the two to try it against.

## 17. Open

- **OPEN:** a name of the model's own (none for now, see the top).
- **OPEN:** whether patents cover the method of the paper this model starts from – to be looked at with the legal
  review before 1.0.
- **OPEN:** by default, the HLC position or the relay's position for changes on a device (section 9.2).
- **OPEN:** an HTTP interface of `kernoid-grants` for programs in other languages.
- **OPEN:** conditions beyond time.
- **OPEN:** whether kernoid's grants on mail, calendars and files move onto this model.
- **OPEN:** proving `within` and `apart` for all tuples (with verkodo).
- **OPEN:** a tuple that breaks an assertion added later is reported by `Access::audit`, but still counted by the
  evaluation – only tuples the schema no longer allows are left out.
- **OPEN:** the job that checks a whole type after a write accepted with `accept_unchecked` (with [0018](0018-jobs.md)).
- **OPEN:** a cache of tuples in `kernoid-grants` that forgets on `NOTIFY` (section 9.1).
- **OPEN:** whether kernoid's own migrations run `kernoid-grants`' once kernoid uses the block itself – today only
  programs do, and kernoid's `kernoid_grant_runtime` is unchanged.
