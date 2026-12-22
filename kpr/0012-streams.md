<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0012 – Spaces and streams

- **Type:** Standards
- **Status:** Implemented

## Abstract

A **space** is a unit of end-to-end encrypted data shared by a set of members: an event log merged by union, originals
stored by hash, and keys only the members hold.

A space of protocol 2 is divided into **streams**: logs of records, each sealed under a key of its own that
changes by **generations**. Keys form a tree through **links**, so a device reads exactly the streams it is linked to.
A relay serves streams to holders of tokens derived from the keys and checks signatures against the space's
**roster**, without learning who reads what. This document defines the keys, records, links, tokens, the roster's
rules, the relay protocol, removing devices and persons, groups, and writing offline. What a program keeps in its
streams is the program's.

It also defines the crates that implement spaces, the hybrid post-quantum keys they use, the relay that hosts spaces
without seeing their content, and a server acting as a node of a space (sections 12 to 15). kernoid's vaults, which
are spaces shown as folders of a file store, are KPR 0006, 10.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Device** – a member that holds keys and signs what it writes.
- **Person** – a set of devices that share a person key; what is shown to a person reaches all its devices.
- **Stream** – an ordered log of records under one chain of keys.
- **Generation** – one key of a stream; a new generation replaces the key for everything written after it.
- **Roster** – the strictly ordered member list of a space, the only thing the relay reads.
- **Link** – a stream's key sealed to something above it.
- **Space stream** – the root stream of a space; its generations are kept in the roster.
- **Person stream** – a stream per person, used as the person's inbox.
- **Due** – a stream that needs a new generation before anything more is written to it.
- **`<domain label>`** – the program's `Domain` label (section 12).

All hybrid keys, seals and signatures are those of `kernoid_crypt::pq` (section 13). Canonical encoding is RFC 8785.

- **Space** – what is shared and encrypted as a whole.
- **Event** – an immutable fact in a space, identified by its hash.
- **Member** – a device, backend or recovery code admitted to a space.
- **Original** – a file's bytes, stored by hash, encrypted.
- **Relay** – a server that stores and forwards a space's encrypted data and checks members' signatures; it holds no
  key of the space.
- **Node** – a server that is itself a device of a space and holds its keys.
- **Program** – software that keeps its data in spaces; the kinds of events are the program's.

## 1. Keys

| Key | Purpose | Made from |
|---|---|---|
| **device** | signs what the device writes; receives what is sealed to it | `pq::HybridKeys` of the device's seed |
| **person** | receives links to what is shown to the person | `pq::HybridKeys` of the person's seed; the seed is sealed to each device of the person |
| **stream** | one key per generation; seals nothing itself (section 2) | 32 random bytes |
| **recovery** | gives back a person's seed | a recovery code, deriving `HybridKeys` |

All keys of protocol 2 are hybrid. A device's receiving key MUST have the correct length. Seeds, stream keys and shared
secrets are wiped when dropped (`zeroize`). A seed handed out of `kernoid_crypt` (`HybridKeys::seed`,
`Roster::person_seeds`) is a plain array that its holder must wipe.

## 2. Streams and records

A **stream** has an identity `s-` followed by 26 characters of `a-z0-9` (random, 130 bits) and a chain of generations.
A **record** of a stream is:

```text
record = {
  space, stream, generation,    // which stream, sealed under which generation's key
  author,                       // the device: SHA-256 of its hybrid verifying key
  at,                           // the position in the roster the author had seen (rights are checked there)
  kind,                         // event, generation, link or sealed
  previous,                     // identity of the author's previous record in this stream (a chain per device and stream)
  nonce, ciphertext,            // XChaCha20-Poly1305 under the sealing key of the generation
  id,                           // SHA-256 of the header above, the nonce and the ciphertext
  signature                     // hybrid signature of the canonical encoding of everything above
}
```

- The **associated data** of the encryption is the canonical encoding of the header – `space`, `stream`,
  `generation`, `author`, `at`, `kind` and `previous` – so a ciphertext moved into another record does not open.
- **One key, one purpose.** A generation's key seals nothing itself. The sealing key is
  `HKDF(key, "kernoid stream seal v1")`; the two tokens (section 4) are derived separately.
- The payload of an `event` record is the program's event (section 12: clock, position in the device's chain, hash of
  the event before). Merging is union.
- **Chains.** A reader that receives a record whose `previous` is not the last record it saw of that author in that
  stream counts it (`StreamsReport::missing`): the relay omitted or reordered records.
- **Generations.** A stream's first generation is made with the stream. A new generation is a record of kind
  `generation` in the stream, written under the **new** key, holding the previous key sealed with the new one; whoever
  has the newest key reads back to the beginning.
- **The roster carries what a device needs before it can read any stream:** each person's key per generation (its seed
  sealed to each of the person's devices, the previous seed chained to it) and the links of the space stream to every
  person.

## 3. The tree of keys

A **link** gives a stream's key to whoever can open something above it:

```text
link = { stream, generation, sealed }   // a record in the stream above
```

- **To a stream** above (e.g. a folder for a document in it): `sealed` is XChaCha20-Poly1305 under that stream's
  current key, associated data `link`, the stream and the generation.
- **To a person** (a stream shown to the person; the space stream to every person): `sealed` is `pq::seal` to the
  person's receiving key, with the same context and the space, so that a link belongs to one space.
- A link MUST NOT name the space stream or a person's stream.

**Person streams.** A person stream has a derived identity (`StreamId::of_person`: SHA-256 of the domain, the space and
the person) so that any device can find it, and one key per generation of the person's key (`StreamKey::of_person`,
from the person's seed of that generation).

- **The roster makes it.** Each generation of a person's key names the hashes of the person stream's tokens
  (`PersonKey::inbox_read`, `PersonKey::inbox_write`). The relay makes the stream and its generations from them when it
  takes the roster record. No device makes or removes a person stream; none can make it first. When a person's key
  rotates, its inbox gets a new generation; the previous seed opens only what came before.
- **It is an inbox.** A device with `write` MAY append records of kind `sealed` to it **without** its write token – a
  link sealed to the person, which only the person opens. Every other write needs the write token; reading always needs
  the read token. The person stream is the only inbox.

A device starts at its person stream, opens the links there and follows them down. It knows every stream it may read
and no other. Which links a program writes – into folders, persons, groups – is the program's.

## 4. Tokens and requests

For each generation of a stream, two tokens are derived from its key:

```text
read  = HKDF-SHA256(stream key, info = "<domain label> stream read "  || stream || generation)
write = HKDF-SHA256(stream key, info = "<domain label> stream write " || stream || generation)
```

- The relay keeps only `SHA-256(token)`. Whoever makes a stream or a generation registers both hashes.
- **Reading** a stream needs a read token of one of its generations.
- **Writing** – a record, an original, the stream's removal – needs the write token of the stream's **latest**
  generation **and** a signature by a device that is a member with `write` at the relay's head of the roster. A record
  MUST be of that generation. A key of an earlier generation writes nothing more.
- Both reading and writing need the device to be a member now: the relay checks the request's signature against the
  roster.
- A reader with an old generation's token reads the records **up to** the next generation and the `generation` record
  that follows; it cannot open that record without the new key and learns only that a newer generation exists.

**Request signatures** (`<scheme>-pq2`) cover the method, the path with its query, the time (±300 s), and the SHA-256
of the body, of the read token and of the write token, so that what a proxy sees of one request serves no other. No
other signature form is accepted.

**The space stream.** Its generations are records of the roster, each naming the hash of its read token
(`SpaceLinks::read`). The relay takes a space-stream generation's token hashes from the device that made it in the
roster, under that read hash, without a write token. Devices take the space stream's keys from the roster alone, and
only a key whose read token has the hash named, so whoever makes a generation cannot give different persons different
keys. A generation whose links open for nobody MUST NOT be the last one (section 7).

**Who reads a stream can write it**, if its device has `write`: the write token derives from the same key. The relay's
rights are per device; finer rights – who may change what in a stream – are the program's, checked by devices at a
record's `at`. A stream some may only read is two streams: one they are linked to and one they are not.

## 5. The relay protocol

Below `/relay/<scheme>/v2/spaces/{space}/`:

| Request | What |
|---|---|
| `GET roster?after=` / `POST roster` | the roster, ordered by the relay; readable only by the space's devices and by a device that asked to join (section 6) |
| `PUT streams/{stream}` | makes a stream with its first generation's token hashes (write signature); not a person stream |
| `POST streams/{stream}/generations` | adds a generation's token hashes (write token of the previous generation, write signature; for the space stream: by the device that made the generation in the roster) |
| `POST streams/{stream}/records` | appends a record (write token, write signature); the relay assigns a position and returns it |
| `GET streams/{stream}/records?after=` | records after a position (read token) |
| `POST follow` | for a list of `{stream, position, read token}`: what is new, and which streams changed |
| `PUT`/`GET streams/{stream}/originals/{hash}` | originals of a stream by hash (write / read token) |
| `DELETE streams/{stream}` | removes a stream with its originals (a member with `purge`, write token); not the space stream or a person stream |

- The relay takes a record it already holds once; sending it again creates no second record.
- The relay keeps the rosters it has checked and reads only what was added.
- Storage, quotas and limits are as in section 14, in the tables `relay_streams`, `relay_generations`,
  `relay_stream_records` and `relay_stream_originals`.
- The relay learns identities, sizes and times of streams and which streams a device follows together, not their
  content.

Protocol 2 is not compatible with protocol 1; a space is of one protocol.

## 6. The roster

The roster is the one strictly ordered list the relay reads. Its records are signed (hybrid) and name:

- **devices** – verifying key, receiving key, their person, and the permissions the relay enforces: `write`,
  `members`, `purge`, besides membership itself (reading). A device without `write` still makes its own person's
  stream and its generations.
- **persons** – an identity (`p-` and 26 characters) and a receiving key.
- **servers** – a device marked `server`: every member sees that the server's operator can read what the server is
  shown. A device marks itself (`Streams::as_server`; a node does so for its devices). Anyone MAY carry the mark, since
  it asks for less trust; a device's adder knows whose it is.

**Who writes a person's key.** A person's key – a new generation, or seals of the current one for new devices – MUST
come from a device of that person, from the device that adds the person in the same record, or, after removing one of
the person's devices, from a device with `members`. Seals and links of the space stream are written once and never
replaced. A link names the person's current key; a link of the current generation goes only to a person added in the
same record. Only a person's own devices make the person's stream. A device opens a person's seed only if its
receiving key is the one the roster published.

**Invitations.** An invited device gets the permissions the invitation was made with (`invite_with`; `invite` gives
`write` if the inviting device may write, otherwise nothing, i.e. reading), whatever its request asks for, and never
more than the inviting device has when it adds it. The permissions stay with the inviting device; the invitation does
not carry them. A request the roster's rules refuse is passed over. A person who asked to join checks that the roster
gives the person the key its device made.

**Permissions of persons.** A roster record MAY carry `set_permissions`
(`[{"person": …, "permissions": [...]}]`, one entry per person; requires `members`). From that record on, every device
of the person has exactly those permissions, including devices added in the same record. A device added for the person
later has at most them, whoever adds it (`BeyondPerson` otherwise; `members` alone does not lift it). Removing the
person forgets them. Until a person is given permissions, each of its devices keeps its own. A space MUST keep a
device with `members` (`NoManager`). The relay enforces the current roster at once: a device that has not yet read the
change is refused. API: `Streams::set_permissions`.

**A device adds devices of its own person without `members`.** Whoever removes a device should look at what it added
(`Roster::added_by`); several devices can be removed in one record (`Streams::remove_devices`).

## 7. What a device accepts

Neither the relay nor the other devices are trusted. A device checks what it is handed before it keeps it:

- **A roster** MUST begin with the record this device knows the space by: an invitation carries the hash of roster
  record 0 (`…#streams=<space>.<secret>.<p|d>.<hash>`); a device recovered from a recovery code carries the code's proof
  of it (`recovery_proof`: HMAC-SHA256, keyed from the code's seed, over the space and that hash; a code without a proof
  does not recover); a device that founded or joined keeps it. A roster the relay made up is detected.
- **A record** is checked against the roster at the position it names (`at`, `Roster::device_at`): its author MUST have
  been a member then, with `write`, under the device name it had then. What was written with `write` stays its
  author's. A record of a generation that had ended in the relay's order is not taken.
- **A link's key** is taken only when the stream vouches for it: for a stream the device already reads, a newer
  generation MUST lead back through the stream's `generation` records to the key the device holds; a stream it does not
  read yet MUST be one the relay keeps under that key's read token. Without this check, any device with `write` could
  seal a key of its own into a person's stream for a stream the person reads.
- **What does not open is passed over** and counted (`StreamsReport::refused`): a malformed record, link, seal or chain
  costs only itself, never the synchronisation. Keys of persons and of the space stream are read link by link and seal
  by seal. A generation of the space stream MAY chain to an older generation than the one before
  (`SpaceLinks::previous_generation`), so that the device following a broken generation makes one that reads back past
  it; such keys are checked against `SpaceLinks::read`.
- **An audience** (section 8) written by a device whose person was not in the audience before is not taken.

## 8. Groups

A **group** is a stream whose key is sealed into its members' person streams and which names them in an event
`{"kind": "kernoid_audience", "persons": [...]}`, encrypted and signed like every event. What is shown to a group is
linked below it.

- A device renewing a stream links every person the newest audience names (otherwise it knows only the persons it
  linked itself).
- **Taking a person out** writes the audience without the person and renews the group. Every device that reads the new
  audience forgets the person as a target and marks the streams below the group due, comparing the audience before and
  after the records it read, so that a device that never linked the person also renews.
- **Taken in again**, a person reads on, including what was written meanwhile: a device takes older generations' keys
  from the `generation` records of newer ones before it reads.
- The audience is the newest `kernoid_audience` event in the log's order.
- No record kind is added; the relay sees nothing of groups.
- API (`kernoid-spaces`): `new_group`, `show_to_group`, `add_to_group`, `remove_from_group`, `audience`.

Event kinds beginning with `kernoid_` are the foundation's. Who may change a group, and a program's other permissions
and roles, are data of the program's streams, checked by devices at a record's `at`; the relay enforces only
membership, `write`, `members` and `purge`.

## 9. Removing a device or a person

1. A roster record removes the device. The relay serves it **nothing more** at once – no stream, no original – since
   its signatures no longer verify against the roster.
2. Its person gets a new seed, sealed to the person's other devices (a new generation of the person key in the
   roster). A device of the person chains the previous seed to it. A device of another person with `members` cannot
   chain it and MUST NOT pretend to: the person's devices then keep the keys they had, and links sealed to the old
   generation are read by devices that already read them, not by devices added later. Because that device knows the
   new seed, the first device of the person that reads the roster moves the person to a seed of its own, chained to
   that one.
3. Every device of the space marks **due** each stream the removed device could open – those reachable from that
   person stream.
4. The first device that writes into a due stream first makes a new generation, writes the links for the stream's
   current audience, then writes. Nothing new is written under a key the removed device knows. A stream nobody writes
   to again keeps its key.

A person is removed the same way, without step 2.

## 10. On a device

`kernoid_spaces::store` keeps the roster, streams, their keys, parents, records, events, positions, due marks and the
outbox in SQLite (schema version 3). `kernoid_spaces::streams::Streams`:

- founds a space with a recovery code; invites devices of the inviting person and new persons;
- follows the streams a device can open;
- writes into a stream, first making a new generation when it is due, and the generation of a stream above when that
  is due too;
- makes streams below a stream or for a person, shares a stream with a person;
- keeps originals in parts of 16 MiB;
- removes devices and persons, recovers, purges.

## 11. Writing offline

The protocol is unchanged; what changes is when a device sends.

- **A space without a relay.** `Streams::found_local` makes what `found` makes – roster record 0, the recovery code's
  device with its proof, the person's key and stream, the space stream's first generation – and keeps it in the store;
  the space's state names no relay. `Streams::publish(space, relay, founder)` sends it later: the roster's records in
  order (record 0 with the founder's token), the space stream's first generation under the read token record 0 names,
  then the outbox. After a break it resumes, asking the relay what it holds of the roster first. Only the founding
  device publishes. `found` is `found_local` and `publish` at once.
- **Writing is local first.** `write`, `new_stream`, `share`, `link_below`, `put_original` (with a store of originals,
  `Streams::with_blobs`), `purge`, and with them `new_group`, `show_to_group` and `add_to_group`, take effect on the
  device at once and put an entry into the **outbox**: `stream`, `event`, `link`, `original` or `purge`, in order, in
  the clear on a device (sealed under the node's key on a server's node). `log()` and `original()` read on the device;
  `original()` fetches only parts the device does not hold, and keeps them.
- **Sealed when sent.** The outbox is sent in order – by each of those operations when the space is at a relay, and by
  `sync` after reading the roster and before following. An entry is sealed, chained to its author's previous record and
  given a generation only then: a stream due since someone left gets its new generation first, so what was written
  offline is sealed with the newest generation. The record made for an entry is kept with it before sending and sent
  again unchanged after a break. When the relay refuses an entry because the stream moved on (403) or was renewed by
  another device at the same time (409), the device reads the space again – if its record came back, it was taken – and
  otherwise seals the entry anew, once.
- **Refused for good** – `write` lost, the stream purged – the entry leaves the outbox and is named in
  `StreamsReport::rejected`; what it wrote stays on the writing device only.
- **Not sendable now** – the relay unreachable (`SyncError::Unreachable`), busy or failing – the entry waits
  (`StreamsReport::queued`, `Streams::queued`); the operation does not fail.
- **Online only:** everything that writes the roster – inviting, joining, adding and removing devices and persons,
  recovering – and making a new generation (`renew`, `remove_from_group`), which first sends the outbox and fails while
  anything waits. A space on the device alone has one device and only the first generation of each stream until it is
  published.
- A stream made offline and purged before it reached the relay is forgotten, with what waited for it.
- `StreamsReport` names `sent`, `rejected`, `queued`, `local`, `refused` and `missing`.

## 12. Spaces

- A **space** is shared and encrypted as a whole.
- Its **events** are immutable, identified by their hash, and merged by union. Each event carries its device's hybrid
  logical clock, its position in the device's chain of events and the hash of the event before.
- Its **members** – devices, backends, recovery codes – are an ordered list that the relay keeps.
- **Originals** are stored by hash, encrypted.
- kernoid defines no kinds of events beyond those named `kernoid_…` in this document and KPR 0013; all other kinds are
  the programs'.

| Crate | Licence | What |
|---|---|---|
| `kernoid-base` | MIT | canonical encoding (RFC 8785, as far as used), hashes `sha256:…`, identities of spaces, base64url; with the feature `log` (`kernoid_base::log`) devices, hybrid logical clocks, events of any kind, the log of a space, merging, the agreed order |
| `kernoid-blob` | MIT | originals by SHA-256: the trait `Blobs`; in memory, in a folder, in object storage |
| `kernoid-crypt` | MIT | members and their keys from a seed, chains of keys, envelopes, signed requests, invitations, recovery codes; hybrid keys (`pq`, section 13); streams (sections 1 to 11) |
| `kernoid-spaces` | MIT | a device's spaces: their store in SQLite (`store`) and their synchronisation through a relay – writing, invitations, removing members, recovery; feature `vault`: vaults on spaces (KPR 0006, 10) |
| `kernoid-relay` | AGPL | the relay on PostgreSQL and object storage (section 14); feature `node`: a server as a node (section 15) |

The MIT crates are part of the kit (KPR 0008) and run on devices. The relay is a server crate.

**Domains.** The labels of key derivation and signatures are a parameter (`Domain`). kernoid's own labels are
`kernoid/…`; a program MUST pass its own, so that its keys open nothing of another program's.

## 13. Hybrid post-quantum keys (`kernoid_crypt::pq`)

Every key of protocol 2 is hybrid.

- **Receiving:** X-Wing (draft-connolly-cfrg-xwing-kem-11): ML-KEM-768 and X25519 combined with SHA3-256. Private key
  32 bytes, public key 1216 bytes, ciphertext 1120 bytes. **Sealing** to a receiving key is a KEM–DEM: HKDF-SHA256 over
  X-Wing's shared secret, bound to the ciphertext, the receiving key and a context the caller names (e.g. a stream and
  a generation), then XChaCha20-Poly1305. A public key MUST encode back to the bytes it was read from; this is FIPS
  203's modulus check (a key with a coefficient of q or more is refused).
- **Signing:** Ed25519 and ML-DSA-65 (FIPS 204, deterministic, the domain's label as context) over the same message,
  prefixed with a label of the construction and the domain. A signature is valid only when both halves are. Public key
  1984 bytes, signature 3373 bytes.
- **From one seed:** both key pairs are derived from a seed with HKDF-SHA256 and a label per half, so that a recovery
  code gives back every key.

The X-Wing implementation is checked against the draft's test vectors.

## 14. The relay

With the service `relay` (KPR 0008) the role `api` serves the relay below `/relay/<scheme>/…`. `<scheme>` is the
program's domain as its signed requests name it (`kernoid`, or a program's). `relay.domains` lists the schemes an
installation keeps (default `["kernoid"]`; names of `a-z`, `0-9` and `-`, at most 32 characters, at least one). A space
belongs to its scheme and does not exist under another.

Two protocols are served:

- **Protocol 1** below `/relay/<scheme>/v1/spaces/{space}/…`: ordered member lists and envelopes. It remains for spaces
  made with it.
- **Protocol 2** below `/relay/<scheme>/v2/spaces/{space}/…`: streams (sections 1 to 11).

A space is of one protocol.

**Storage.** Member lists, records, envelopes and their order are kept in PostgreSQL (tables `relay_spaces`,
`relay_records`, `relay_envelopes`, `relay_requests`; for protocol 2 those of section 5), in kernoid's one migration
history. Envelopes larger than 64 KiB go through the blob store, sealed with the tenant's key as all content (a second
layer; the first is the space's), and become garbage when their space is removed. One writer per space at a time
(`FOR UPDATE`).

**Founding.** A space MAY be founded by:

- an account of the installation, with its session or an access token of kernoid's apps in the header
  `kernoid-session` – the space belongs to the account's tenant; or
- anyone, on a relay open for a tenant (`relay.open_for_tenant`) – the space belongs to that tenant.

**Quota.** A tenant's spaces together MUST NOT exceed its **relay quota** (event `tenant.relay_quota_set`; REST
`/v1/relay/quota`, GraphQL `relayQuota`, CLI `kernoid relay quota`). An envelope that would exceed it is refused with
`413`; what is stored stays.

**Access.** Members write and read by signed requests; the relay checks each signature against the ordered member
list. The relay never holds a key of a space.

**Limits.** A request is at most 64 MiB. Protocol 2 splits larger originals into parts of 16 MiB on the device
(`kernoid_spaces::streams::PART`).

**Administration.** A tenant's spaces (identity, scheme, founder, size, last write) can be listed and removed: REST
`/v1/relay/spaces`, GraphQL `relaySpaces` and `removeRelaySpace`, CLI `kernoid relay`.

## 15. A server as a node

`kernoid-spaces` keeps a node's spaces of streams behind the trait `StreamBackend`: `Store` in SQLite on a device
(feature `sqlite`, default) and `kernoid_relay::node::Node` (feature `node` of `kernoid-relay`) in PostgreSQL on a
server, built without SQLite.

- A node is a device of the space like any other: `Streams<Node>` founds, joins, follows the streams it can open,
  writes, and makes new generations when due. It marks its devices as servers (section 6).
- What only the node may read – its state with its seed, stream keys, events read, its outbox (`node_outbox`) – is
  sealed under the node's key, a secret of the program's, bound to node, space, stream and kind (the outbox to space
  and position). The roster and records are as public as at the relay.
- One database holds several nodes, by name (tables `node_*`).
- What a node does for a program – acting for people without devices, evaluating a program's rules – is the program's.

Spaces MAY be founded on a device without a relay and published later; writing is local first and sent from an outbox
(section 11).

## Security considerations

- **What the relay learns:** identities, sizes and times of streams, and which streams a device follows together
  (`follow` does not hide this). It never holds a stream key; it holds only token hashes.
- **Ordering trust.** Nothing orders records against the roster but the relay. A removed device that kept a stream's
  key can, with the relay's help, have records taken that name a position at which it was still a member. A relay can
  withhold the end of a stream or of the roster: a device detects gaps within an author's chain (`previous`), not what
  never came. Signed heads (KPR 0013) help detect withheld events.
- **Devices added by devices.** A device adds devices of its own person without `members`; a device that fell into
  other hands may have added others before it was removed.
- **Lost generations.** Whoever writes a stream can make a generation whose key nobody else gets; the stream is then
  read up to there and written no more. For the space stream the next writer makes a generation past it; for other
  streams the program makes a new stream.
- **No key commitment.** XChaCha20-Poly1305 does not commit to its key. A stream key is checked against the relay's
  token hash (the roster's, for the space stream), so two keys for one generation need the relay's help; then one
  ciphertext could open to two texts.
- **Server mark.** `server` is what a device says of itself.
- **Groups.** Two devices changing a group at once end with one audience. A device that reads a stream below a group
  but not the group itself does not learn that someone left and does not renew before it writes.
- **Offline originals.** An original is sealed when it is kept, with the stream's generation of that moment, not when
  it is sent: what a device kept offline and sends after someone left is under a key that person held. The relay hands
  it out only for a read token of the stream, and its identity is in events the person cannot read. A part's identity
  is the hash of its sealed bytes, so it cannot be sealed anew when sent.
- **Forks after 403.** If the relay took a record under a generation that was renewed meanwhile and no longer hands it
  to the writing device, the event is sent a second time in a new record; readers take the event once (by its hash)
  and count the fork of the author's chain as `missing`.
- **Rejected writes** stay in the writing device's log; the program decides what to show.
- **Keys at rest.** Stream keys and seeds are kept in the device's store; protecting that store (e.g. with a key of the
  operating system's key store, as vaults do, KPR 0006, 10) is the program's.
- The relay sees identities, sizes and times of spaces and streams, never keys or content. Large envelopes are sealed
  a second time with the tenant's key.
- Domain labels separate the keys of programs: a key derived for one program opens nothing of another's.
- Hybrid keys hold as long as either half holds; a signature is valid only when both halves verify.
- A node's operator can read what the node is shown; nodes are marked as servers in the roster (section 6).

## Open questions

- An independent review of sections 2 to 4, `kernoid_crypt::stream` and `kernoid_crypt::pq`.
- Whether a device added by a device without `members` should need a second confirmation.
- A purge waiting in the outbox carries the stream key of when it was asked for; if another device renewed the stream
  meanwhile, the relay refuses it. Options: keep the stream, hidden, until the purge is sent (a store change), or let
  the relay take a purge on the device's `purge` permission alone (a protocol change).
- Whether `follow` should hide which streams a device asks for together.
- Following tens of thousands of streams, and new generations in large groups: to be measured.
- An independent review of `kernoid_crypt::pq`, `kernoid_crypt::stream` and the vault model.

## References

- RFC 2119, RFC 8174 – key words
- RFC 8785 – JSON Canonicalization Scheme
- draft-irtf-cfrg-xchacha – XChaCha20-Poly1305
- draft-connolly-cfrg-xwing-kem-11 – X-Wing
- FIPS 180-4 – SHA-256; FIPS 203 – ML-KEM; FIPS 204 – ML-DSA
- FIPS 203 – ML-KEM; FIPS 204 – ML-DSA
- KPR 0006, KPR 0008, KPR 0013
