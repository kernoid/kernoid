<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0012 – Spaces and streams

- **Type:** Standards
- **Status:** Implemented; sections 16 to 22 are a draft until they are reviewed

## Abstract

A **space** is a unit of end-to-end encrypted data shared by a set of members: an event log merged by union, originals
stored by hash, and keys only the members hold.

A space is divided into **streams**: logs of records, each sealed under a key of its own that
changes by **generations**. Keys form a tree through **links**, so a device reads exactly the streams it is linked to.
A relay serves streams to holders of tokens derived from the keys and checks signatures against the space's
**roster**, without learning who reads what. This document defines the keys, records, links, tokens, the roster's
rules, the relay protocol, removing devices and persons, groups, writing offline, and devices that synchronise directly,
without a relay (sections 16 to 22). What a program keeps in its
streams is the program's.

It also defines the crates that implement spaces, the hybrid post-quantum keys they use, the relay that hosts spaces
without seeing their content, and a server acting as a node of a space (sections 12 to 15). kernoid's vaults, which
are spaces shown as folders of a file store, are KPR 0006, 10; calendars, contacts and tasks in a space are KPR 0004, 23.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Device** – a member that holds keys and signs what it writes.
- **Person** – a set of devices that share a person key; what is shown to a person reaches all its devices.
- **Stream** – an ordered log of records under one chain of keys.
- **Generation** – one key of a stream; a new generation replaces the key for everything written after it.
- **Roster** – the strictly ordered list of a space's persons and devices, the only thing the relay reads.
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
- **Peer** – another device of the space, reached directly (section 16).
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

All keys of a space are hybrid. A device's receiving key MUST have the correct length. Seeds, stream keys and shared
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
- **Chains.** A reader that receives a record whose `previous` it was not handed before, or one without `previous` of an
  author it has records of in that stream, counts it (`StreamsReport::missing`): the relay omitted or reordered records.
  Two records that name the same one are no gap: a record sealed again (section 11) names the one before the first.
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
| `GET roster?after=` / `POST roster` | the roster, ordered by the relay; readable only by the space's devices. A device that waits to join MUST get no records, only an empty list, and a refusal once its request is gone (section 6) |
| `POST requests` / `GET requests` | a request to join: the relay MUST take it only with a signature of the device it is of, and only that device replaces it / the requests that wait, for the space's devices (section 6) |
| `PUT streams/{stream}` | makes a stream with its first generation's token hashes (write signature); not a person stream |
| `POST streams/{stream}/generations` | adds a generation's token hashes (write token of the previous generation, write signature; for the space stream: by the device that made the generation in the roster) |
| `POST streams/{stream}/records` | appends a record (write token, write signature); the relay assigns a position and returns it |
| `GET streams/{stream}/records?after=` | records after a position (read token) |
| `POST follow` | for a list of `{stream, position, read token}`: what is new, and which streams changed |
| `PUT`/`GET streams/{stream}/originals/{hash}` | originals of a stream by hash (write / read token) |
| `DELETE streams/{stream}` | removes a stream with its originals (a member with `purge`, write token); not the space stream or a person stream |

- The relay takes a record it already holds once; sending it again creates no second record.
- An answer to `GET records` and `POST follow` holds at most 1000 records of a stream, and about 64 MiB of all streams
  together. Where there are more, `more` is true – also with no records, for a stream the answer did not come to – and
  the device asks again after the last position. `follow` takes at most 1000 streams at once.
- The relay keeps the rosters it has checked and reads only what was added.
- **Refusals.** A refusal is a JSON object with `error`, a text for people that may change, and – where a device has to
  tell it from others – `code`, which does not. A refusal without a code is one the table does not name; a device takes a
  code it does not know like none.

  | `code` | Status | What it says |
  |---|---|---|
  | `removed` | 401 | the space has no such device (any more) |
  | `ended` | 401 | the device's access has ended (section 6); it is still in the roster until a device removes it |
  | `space_removed` | 410 | the space was at the relay and was removed there (section 14) |
  | `clock` | 401 | the request was signed more than 300 seconds off the relay's time, which is `now` (seconds since 1970); said before anything about the device |
  | `deactivated` | 401 | the account of the device's person, or its tenant, is deactivated; the device is still one of the space |
  | `not_allowed` | 403 | the device may not do this, or nobody may |
  | `generation` | 403 | not a token of the stream, or one of a generation before the latest, which `latest` then names; also `code` of a stream in the answer to `follow` |
  | `full` | 413 | no room in the space or for the tenant, or no more spaces: later perhaps |
  | `too_large` | 413 | more than the relay takes in one request, ever |
  | `again` | 409, 503 | the same request may be taken if it is sent again |

  Only `removed` says that a device was removed. An answer without a code, or with one
  the device does not know – of something between the two, say – is taken by its status alone, and never for a removal.
- Storage, quotas and limits are as in section 14, in the tables `relay_roster`, `relay_streams`,
  `relay_stream_tokens`, `relay_stream_records` and `relay_stream_originals`.
- The relay learns identities, sizes and times of streams and which streams a device follows together, not their
  content.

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
not carry them. Until it is added, the invited device knows the space as one it waits for (`Streams::waiting`), also
after a restart, and not among those it is in (`Streams::spaces`). An invitation is good for 24 hours and once: the inviting device takes nobody in after that.
Before it adds a device it MUST note which invitation that one comes with, and where it did not learn the relay's answer, it MUST look
in the roster before it lets anyone in with the same invitation. A request
the roster's rules refuse is passed over. An invitation MAY be good for less (`Inviting::lasts`), and the inviting device can take it
back (`Streams::withdraw`).

**Invitations that ask.** With an invitation made so (`Inviting::asks`) the inviting device MUST NOT add a device until its program
has chosen the request (`Streams::let_in`). A request is known by the SHA-256 of its canonical encoding with everything in it: the
identity of a device covers its verifying key alone, not the receiving key the space's keys are sealed to. Both sides can show that hash
(`StreamsReport::asking`, `Streams::asked_with`); names in a request are claims. A request that replaces the chosen one is another one.
Neither the invitation, the request nor the relay tells that the inviting device asks. Among peers invitations do not ask.

**Coming in.** A person who asked to join checks that the roster gives the person the key its
device made.

**Permissions of persons.** A roster record MAY carry `set_permissions`
(`[{"person": …, "permissions": [...]}]`, one entry per person; requires `members`). From that record on, every device
of the person has exactly those permissions, including devices added in the same record. A device added for the person
later has at most them, whoever adds it (`BeyondPerson` otherwise; `members` alone does not lift it). Removing the
person forgets them. Until a person is given permissions, each of its devices keeps its own. A space MUST keep a
device with `members` (`NoManager`). The relay enforces the current roster at once: a device that has not yet read the
change is refused. API: `Streams::set_permissions`.

**Access for a time.** A device MAY carry `until`, the second since 1970 at which its access ends
(`Streams::invite_until`). From then on the relay refuses every request it signs, with `ended`, by the relay's clock –
also when no other device is there to remove it. A device with an `until` adds only devices that end no later, also with
`members`; otherwise the record is refused. The device with `members` that a space MUST keep is one without `until`. The end
does not renew any stream: that follows from the removal (section 9), which a device with `members` does when it finds the
end passed (`Streams::remove_ended`). An `until` is never changed; another end takes a new invitation. A version that does
not know the field refuses the roster record, since its signature covers the field. A relay that does so never lets the
invited device in; the device that invited it reports that (`StreamsReport::not_let_in`, `ends_unknown`). Among peers
(section 16) nobody enforces an end, and invitations carry none.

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
outbox in SQLite (schema version 6). Opened with a key (`Store::open_sealed`), it seals the secrets in it under that
key, each bound to what it is and where it belongs: the state of a space with the device's and the person's seeds,
stream keys, the events read, the outbox. A sealed store opens only with its key; a store opened with a key for the
first time is sealed then. `kernoid_spaces::streams::Streams`:

- founds a space with a recovery code; invites devices of the inviting person and new persons;
- follows the streams a device can open;
- writes into a stream, first making a new generation when it is due, and the generation of a stream above when that
  is due too. The new key is kept, with each record made for it, before the relay hears of it, and the stream stays due
  until its last link is sent: after a break the device goes on where it stopped (`sync`, or the next write). An answer
  that was lost it makes up for by reading with the new read token – the relay takes it only if it has the generation;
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
- **Several at once.** `write_events` takes events the program made, in streams of one space or several, and keeps all of
  them with their entries of the outbox or none. Each has to be the device's next in its stream. That holds on the
  device: they are sent one by one, and another device may see the first before the second.
- **Sealed when sent.** The outbox is sent in order – by each of those operations when the space is at a relay (unless
  the program asked for `Streams::sending_at_sync`), and by `sync` after reading the roster and before following. An entry is sealed, chained to its author's previous record and
  given a generation only then: a stream due since someone left gets its new generation first, so what was written
  offline is sealed with the newest generation. The record made for an entry is kept with it before sending and sent
  again unchanged after a break. When the relay refuses an entry because the stream moved on (403) or was renewed by
  another device at the same time (409), the device reads the space again – if its record came back, it was taken – and
  otherwise seals the entry anew, once.
- **Refused for now** – another device registered a new generation and did not link its key yet, the relay has no
  room (`full`), or it fails at the entry (a status of 500 or above, or 408) – the entry waits, with everything that
  needs it: what follows of its stream, and links below it. Other streams go on: the order holds within a stream and
  from a stream to what is linked below it, and nothing depends on it beyond that. `Streams::delayed` names such entries
  with what the relay said. One that waits for another device is refused for good after a week and at least eight tries;
  one that waits for room, or that the relay fails at, is not. A relay that fails at three entries fails at all: the
  others are not tried that time.
- **Refused for good** – `write` lost, the person taken out of the stream's audience, the stream purged – the entry
  leaves the outbox and is named in `StreamsReport::rejected`; what it wrote stays on the writing device only.
- An entry is named by its stream, its kind and what the program knows it by: the hash of the event, or those of the
  original's parts.
- **The space was removed at the relay** (`space_removed`) – every operation that asks the relay says so
  (`SyncError::SpaceRemoved`). The device keeps what it has, also what waits.
- **Not sendable now** – the relay unreachable (`SyncError::Unreachable`), or asking for patience (429) – the entry waits
  (`StreamsReport::queued`, `Streams::queued`); the operation does not fail.
- **A wrong clock.** The relay refuses a request signed more than five minutes off its own time as such (`clock`,
  section 5), and the device says that its clock is wrong, and by how much. A vault a device was removed from is forgotten there only when nothing waits in its outbox; what waits
  is sent once the device came in again.
- **Online only:** everything that writes the roster – inviting, joining, adding and removing devices and persons,
  recovering – and making a new generation (`renew`, `remove_from_group`), which first sends the outbox and fails while
  anything waits. A space on the device alone has one device and only the first generation of each stream until it is
  published.
- **Purging.** A purged stream is hidden on the device at once – no longer listed, read or written – and forgotten when
  the relay removed it. Until then the device keeps its keys and goes on following it, so that the purge is sent with
  the newest key even if another device renewed the stream meanwhile. If the relay refuses the purge for good, the
  stream shows again. A stream made offline and purged before it reached the relay is forgotten, with what waited for
  it.
- `StreamsReport` names `sent`, `rejected`, `queued`, `local`, `refused`, `missing` and `not_let_in`. What a synchronisation that
  breaks off, or the reading before a change, would have told is kept on the device and is in the next report that is returned.

## 12. Spaces

- A **space** is shared and encrypted as a whole.
- Its **events** are immutable, identified by their hash, and merged by union. Each event carries its device's hybrid
  logical clock, its position in the device's chain of events and the hash of the event before.
- **Times far ahead.** In a space at a relay, a device holds back an event dated more than 24 hours ahead of its own
  clock, whoever wrote it: it keeps the event and does not show it until its time has come.
  - Whether an event is shown follows from its time alone, whenever the log is read – not from when or in what order
    it came. Devices with the same events show the same, as far as their clocks agree. What an earlier version took is
    held back, too.
  - A device that writes goes on after the latest event shown, so no clock goes along with a time far ahead. Its chain
    goes on from its last event, shown or not: it may step back in time there. A program that makes its events itself
    takes `seq` and `prev` from `Streams::chain_head`.
  - Later events of the same device are shown if their own time allows it. The chain then has a gap until what was held back
    is shown. So a device whose clock was wrong, or had gone along with another's, is heard again once it is right.
  - The clock compared with is never behind the one this device had when the relay last took a request of its – the
    relay refuses a wrong one (section 5) –, so that nothing shown disappears when a clock falls back.
  - What becomes due counts as `received` in the next `StreamsReport`. Heads and checkpoints (KPR 0013) of a device count
    what is held back.
  - `Streams::ahead` names stream, author and time of such events, the device's own among them, and so does every synchronisation
    (`StreamsReport::ahead`); `Streams::log` gives what is shown and what is held back apart. Honest ones can be among them: an earlier version went along with a time far ahead. A program says that
    something is missing, above all where it adds up, and never takes what is held back for deleted.
  - Nothing is written anew with another time: the old event would still come in when its time has come, and others
    name it by its hash.
  - Without a relay – among peers, or on one device – nobody vouches for a clock: everything is shown, and `ahead` tells
    of it. Writing fails if an event there has the last time there is, as nothing could come after it
    (`SyncError::ClockExhausted`); what the foundation writes itself, a removal among it, does not.
- Its **members** – devices, backends, recovery codes – are in an ordered list, the roster, that the relay keeps
  (section 6).
- **Originals** are stored by hash, encrypted.
- kernoid defines no kinds of events beyond those named `kernoid_…` in this document and KPR 0013; all other kinds are
  the programs'.

The device's side is in the kit (KPR 0008, 1): identities, clocks, events and logs in `kernoid-core`, keys in
`kernoid-crypt`, originals in `kernoid-blob`, a device's store and synchronisation in `kernoid-spaces`. The relay is the
server crate `kernoid-relay`.

**Domains.** The labels of key derivation and signatures are a parameter (`Domain`). kernoid's own labels are
`kernoid/…`; a program MUST pass its own, so that its keys open nothing of another program's. A domain is named by its
scheme – what stands before the signature in `Authorization` (section 5) –, and its label MUST be `<scheme>/crypt`: a
relay knows the scheme alone.

## 13. Hybrid post-quantum keys (`kernoid_crypt::pq`)

Every key of a space is hybrid.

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

The protocol is that of sections 1 to 11, below `/relay/<scheme>/v2/spaces/{space}/…`.

**Storage.** Rosters, streams, records and their order are kept in PostgreSQL (tables `relay_spaces`, `relay_requests`
and those of section 5), in kernoid's one migration history. Originals larger than 64 KiB go through the blob store,
sealed with the tenant's key as all content (a second layer; the first is the space's), and become garbage when their
space is removed. One writer per space at a time: who writes locks the space first, and whether the device is still a
member and its token still the newest generation's is checked again under the lock. The relay's tables are declared for
every database (KPR 0025, 3), so that a relay without kernoid around it can keep them, and all originals, in PostgreSQL
or SQLite. What such a relay leaves out – quotas by tenant, deactivated accounts, vaults, administration – and the
program that runs one are in KPR 0025, 2.

**Founding.** A space MAY be founded by:

- an account of the installation, with its session or an access token of kernoid's apps in the header
  `kernoid-session` – the space belongs to the account's tenant; or
- anyone, on a relay open for a tenant (`relay.open_for_tenant`) – the space belongs to that tenant. It cannot be
  deleted while the configuration names it; a relay that starts and finds it deleted all the same is open for no one.

On a relay without accounts (KPR 0025, 2) the header carries a founding key instead, or nothing where anyone may found.

**Quota.** A tenant's spaces together MUST NOT exceed its **relay quota** (event `tenant.relay_quota_set`; REST
`/v1/relay/quota`, GraphQL `relayQuota`, CLI `kernoid relay quota`). Whatever is kept counts: rosters, streams and their
generations, records, originals. Of rosters and keys 16 MiB more are taken, so that somebody can still be removed. What
would exceed it is refused with `413`; what is stored stays. A relay without accounts has limits of its own (KPR 0025,
2).

**Access.** Members write and read by signed requests; the relay checks each signature against the roster. The relay never
holds a key of a space. A vault's persons are accounts of the installation (KPR 0006, 10): the relay refuses a request of a
device whose person's account, or its tenant, is deactivated (`401`).

**Limits.** A request is at most 64 MiB. Larger originals are split into parts of 16 MiB on the device
(`kernoid_spaces::streams::PART`). A record of a stream has at most 2 MiB, a record of the roster 4 MiB, a request to join
64 KiB; more is refused as `too_large`. A device writes no event of more than 1 500 000 bytes
(`kernoid_spaces::streams::EVENT`), which sealed is below that; larger content is an original.

**Administration.** A tenant's spaces (identity, scheme, founder, size, last write) can be listed and removed: REST
`/v1/relay/spaces`, GraphQL `relaySpaces` and `removeRelaySpace`, CLI `kernoid relay`. Of a removed space – by an
administrator, with its vault or with the account that was alone in it – the relay keeps the identity and the time, and
nothing else (table `relay_removed_spaces`). It answers every request for it with `space_removed`, and nobody founds a
space of that identity there again. So a device tells a space that was removed from a relay that lost it (KPR 0025, 2).

## 15. A server as a node

`kernoid-spaces` keeps a node's spaces of streams behind the trait `StreamBackend`: `Store` in SQLite on a device
(feature `sqlite`, default) and `kernoid_relay::node::Node` (feature `node` of `kernoid-relay`) on a
server, on the database interface (KPR 0025, 3): in PostgreSQL or, with the feature `sqlite`, SQLite.

- A node is a device of the space like any other: `Streams<Node>` founds, joins, follows the streams it can open,
  writes, and makes new generations when due. It marks its devices as servers (section 6).
- What only the node may read – its state with its seed, stream keys, events read, its outbox (`node_outbox`) – is
  sealed under the node's key, a secret of the program's, bound to node, space, stream and kind (the outbox to space
  and position). The roster and records are as public as at the relay.
- One database holds several nodes, by name (tables `node_*`).
- A node MAY reach a relay in its own process without a port, by the relay's public URL (`node::InProcess`). A relay for the
  spaces of its process alone lets only such requests found spaces (`node::OnlyInProcess`): they are marked where a
  request from outside cannot be.
- What a node does for a program – acting for people without devices, evaluating a program's rules – is the program's.

Spaces MAY be founded on a device without a relay and published later; writing is local first and sent from an outbox
(section 11).

## 16. Peers: a space without a relay

Two or more devices keep a space among themselves, over any network path between them: a **peer space**
(`kernoid_spaces::peer`, feature `peer`). The formats of the roster, of records, links and originals, and what is signed,
are those of the sections before. What changes is who gives them an order, and which key a stream has in each generation.

**What the relay does, and what takes its place:**

| The relay | Among peers |
|---|---|
| gives records positions, which are a reader's cursor | every device keeps its own arrival log; a cursor is per peer, and worth nothing elsewhere |
| refuses a record whose author may not write now | every device judges every record by the same rule (section 18), in any order of arrival |
| takes one next roster record and refuses the other | one device orders additions; removals need no order; what forks anyway is resolved by rule (section 17) |
| takes one new generation of a stream | a stream's next key is derived, not made (section 19) |
| vouches for the key a link brings | a stream's identity is derived from its key (section 19) |
| makes person streams from the roster | every device derives them from the roster |
| keeps originals | each device keeps those it made or fetched and hands them on (section 20) |
| removes a purged stream | a purge is an event that wins over everything else in its stream (section 18) |
| takes a record once, by its identity | the same, on every device |
| counts against a quota | each device limits what it takes (section 21) |

**One or the other.** A space is a peer space or a space at a relay, never both. A space founded on a device (section 11)
becomes a peer space when it is given its first peer or invitation to one, and stays one.

- A space **at a relay** is not exchanged among its devices. Roster and records come from the relay alone: a peer
  could lie about positions, and a reader could not tell. **OPEN:** fetching originals from one another there too; a
  part's identity is the hash of its bytes, so where it came from does not matter.
- A peer space MUST NOT be published to a relay. The relay takes a record from its author
  only and one generation of a stream at a time; what absent devices wrote could not be brought there. What it would
  take is in the open questions. Until then, a new space at the relay takes over the contents.
- **Groups** (section 8) are refused in a peer space: taking a person out of one needs an order between the audience and
  the streams' keys that peers do not have. Sharing a stream with a person and removing a person from the space
  work.

## 17. The roster among peers

The roster stays one line of records, each naming the hash of the one before. No relay refuses a second record after
the same one, so devices keep **every valid record they were handed**, a tree rooted in record 0, and compute the line from
it. The line is a function of the set of records alone: devices with the same records have the same line.

**The keeper.** The **seniority** of a device is the place of its first addition in the roster. The keeper is the most
senior device of the line that has `members`, is not the device of a recovery code and is not suspended (below).

- Only the keeper adds persons and devices and changes permissions; its software refuses these on any other device and names
  the keeper. The next roster record of any other device (a person moving on to a seed of its own, section 9) is
  handed to the keeper, which appends it if it is the next one.
- **Any device with `members` removes** a device or a person at once, also the keeper, without asking anyone. A removal
  record in a peer space also carries the space stream's next generation, linked to everyone left, so that removing and
  changing the locks are one record.

So the line forks only when a removal is made while the keeper cannot be reached and writes at the same time, when a device
is restored from a copy, or when a member breaks the rules.

**Choosing the line.** From record 0 on, where a record has more than one valid successor, each successor begins a
**branch**: it and everything below it. Let its author be the author of that first record. A branch *removes* another
if a record in it removes the other's author.

1. A branch that is removed by another one which it does not itself remove, drops out. If all drop out, all stay in.
2. Of those left, the branch wins whose author is the most senior in the line up to the fork; between two of one author, the one
   whose first record has the lower hash.

**No removal is lost.** A device that a valid record of a losing branch removes, and that is still in the line, is
**suspended**: from then on it is treated as removed – no connection, no records of it beyond section 18 –,
before anyone does anything. The keeper then removes it in the line, with new keys. Two devices that removed each other
are both out. If no device with `members` is left unsuspended, the space goes on without membership changes until a new one is
founded.

**Everything else of a losing branch is undone and shown:** persons and devices only it added are not in the space and ask to join
again; permissions it set do not hold. A device reports the fork, the losing records' authors, whom they
removed and whom they added (`PeerStatus::forks`). What their devices wrote stays, by section 18.

A device keeps at most 1024 roster records off the line. More are refused and counted: only a device that may write roster records can
make them.

## 18. Which records are taken

A device takes records from any member that hands them over, in any order, and judges each by the roster's line and
the other records of the stream, never by who brought it or when:

1. It is authentic: its identity and its author's signature hold, and the author is a device some valid roster record added.
2. **Either** its author has `write` in the line now, and has had it without a break since the position the record names
   or longer;
   **or** a **cut** that is itself taken covers it.

Rosters go before records in every answer, so an author is known when its records come.

**Cuts.** Someone who was removed can write a record that names a position before the removal, and give it to a device
that does not know better. No date or position in it helps. What helps is what the others held. When a device learns that an
author may no longer write, it marks what it had taken of that author; at the end of the exchange in which it learnt of it,
a device with `write` states for each chain of that author it holds, unless a cut it holds covers it by then, how far it goes:

`{"kind": "kernoid_cut", "device": <the author>, "last": <identity of a record>}`

An event like any other, in the stream the chain is in – for a chain in a person's stream, which others cannot write
readably for all, in the space stream, with the member `stream` naming it. It covers that record and all before it in the
author's chain (`previous`). So:

- What at least one remaining device with `write` had taken before it learnt of the removal, everyone takes. What turns up
  only afterwards, nobody does.
- A device with `write` never gives up a record it had taken. A device without it states no cut; what it alone had received
  from the removed device it withdraws until some cut covers it.
- Cuts only add. The set taken is the least that satisfies the rule, so the order in which records and cuts arrive does not
  change it. A cut by a removed device counts only if covered itself.
- A record that is authentic but neither its author's to write nor covered is kept **aside**: not shown, not passed on, and
  judged again with every new cut (`PeerStatus::aside`).
- What a removed device wrote and had given to nobody is lost to the others. Before removing a device that is only being
  replaced, let it synchronise.

**Conflicts between events** are the program's matter as always: events merge by union and are ordered by their clocks.
KPR 0006, 10 says what two versions of one file in kernoid's vaults become, KPR 0004, 23.2 what two changes of one event,
contact or task do.

**Purging.** `{"kind": "kernoid_purge"}`, written by a device that has or had `purge` in a record that is taken (so with `write`), ends a stream: whoever takes it drops the stream's
other records, its events and its originals, hides it, and takes only cuts and purges of it from then on. The purge itself is kept and
passed on, so that a device returning after months neither brings the stream back nor keeps it. The space
stream and person streams cannot be purged.

**A device that was away** for months reads the roster first, then what it lacks. What it wrote itself meanwhile is taken if it
is still a member. If it was removed, peers refuse the connection and say only that; what it wrote
since stays with it alone.

## 19. Keys without an order

In a peer space the **generation of every stream is the generation of the space stream's key**, which the roster gives. A
stream has one **root**, the 32 random bytes it was made with, and in generation *g* the key

`HKDF-SHA256(salt = the space stream's key of g, input = the root, info = "<label> peer stream <space> <stream> <g>")`

- Whoever may read a stream holds its root; whoever is in the space holds the space stream's key. Whoever was removed lacks the
  space stream's new key, whoever may not read the stream lacks its root; neither learns the stream's next key. Nobody has to be
  reached, no two devices can make different keys for one generation, and no `generation` records or `due` marks are needed.
- A **link** carries the root, as generation 0. A person added later reads a stream shown to them from its beginning,
  as at a relay.
- The space stream's own keys and persons' keys stay those of the roster.
- A stream's **identity is derived from its root**: its 128 bits are the first of
  `HKDF-SHA256(input = the root, info = "<label> stream identity <space>")`. A link whose root does not give the stream it names is
  refused. So nobody can lead a device to a wrong key for a stream, whoever brings the link first. Streams made for a relay are
  named so too.
- Originals are sealed with the key of the generation current when they are put, as before.
- A device that has not read of a removal goes on sealing with the generation before. The removed device could read that if
  someone handed it over; no device that knows of the removal does.
- When a person's key moves on, one of its devices with `write` seals the roots shown to the person alone to the new
  key, so that devices the person adds later read them.

**After a fork** of the roster, the losing branch may have had space keys of its own, with records sealed under what follows
from them. They stay readable: devices keep the space keys of losing branches and try them, and a device with `write` that holds one
writes it into the space stream as a `link` naming the space stream itself, for those added later; it counts if its read
token's hash is the one the losing branch names. New records always use the line's keys. **OPEN:** a root sealed to a key a
person had only in a losing branch is read by the devices the person had then, not by those added later.

## 20. The exchange

**Connection.** TCP to a configured address, TLS 1.3 only, key exchange X25519MLKEM768 only, no resumption, no server name
sent. The listener's certificate is made at start, names nothing and proves nothing: proof comes inside, bound to
the connection by its exported keying material (*E*, 32 bytes, RFC 8446, 7.5). In this order, any failure ending the
connection without a word:

1. The dialler sends `HMAC(S, "dial" ‖ E)`, with *S* derived from the hash of roster record 0, which every member knows
   and which is as random as a key. The listener finds the space it fits.
2. The listener answers `HMAC(S, "listen" ‖ E)`.
3. The dialler names its device and signs role, space and *E* with its hybrid device key. The listener checks it against its
   line.
4. The listener does the same.

A stranger who dials gets step 1 wrong and sees a closed connection; a stranger who is dialled sees 32 random bytes. Whoever stands
between two devices has two different *E*. If one side does not know the other's device yet, it is handed the
roster's records, which prove themselves, and looks again. Knowing *S* is not enough for that, since a device removed since
knows it too: a listener that asks for them signs as in step 4 first, and the dialler hands them to a device of its own line
only. Two devices that both do not know each other – possible after a fork – meet through a third one.

Whoever says it is the very device it dials is checked like anyone else.

**Joining.** An invitation is `kernoid-peer://<address>[,<address>]#streams=…` as in section 7. The invited device dials with *S* derived
from the invitation's secret, sends its request (`Joining`, section 6) and is added at once by the keeper, which is
the only one to invite. An invitation works once and for 24 hours.

**Asking.** Requests go one way on a connection: one side asks, the other answers. A dialler opens four: for records and
for originals, which must not hold up the records, one each to ask and one to be asked, so that one reachable device is
enough. Messages are a length, a JSON header and bytes. Before every answer the answerer looks whether the asker is still a
member; if not, it says so and ends the connection.

- `open` – the streams the asker reads. For each it proves that with an HMAC over the stream and *E*, keyed from the stream's
  root, so that no key or token is handed to someone who might not have it. The space stream and persons' streams need no proof:
  every member keeps them, the latter sealed to the person. A stream the answerer does not know and one not proven are answered
  alike: not at all. One it comes to know later is named in the answer to a `pull`.
- `pull` – what is new since the asker's cursor: roster records first, on and off the line, then records of the opened streams. With
  nothing new, the answer waits up to 25 seconds for something: that is how changes travel at once.
- `backfill` – the records of a stream opened for the first time, up to the cursor.
- `original` – a range of a part of an original of an opened stream. An interrupted part goes on where it stopped,
  also after a restart, and is stored only if its hash is the one asked for; anything else touches nothing that is stored.
  An original of the space stream or of a person's needs no proof either: the asker is a member, and the bytes are sealed. What
  is asked for of a stream the asker cannot open is not asked of anyone, and `PeerNode::problems` says so.
- `amend` – a roster record for the keeper.

A cursor names the place in the answerer's arrival log and the record there. If that is not what the answerer has (a restored
or new store), reading starts over; what is held already is recognised by its identity.

**Passing on.** A device hands on everything it has taken in streams the asker proves to read, whoever wrote it. Two devices
that are never awake together meet through a third.

**Finding each other.** Addresses are configured: `host:port`, IPv4, IPv6 in brackets or a name. Both sides MAY dial; a second
connection for the same purpose is refused; one the same device dialled before gives way to its new one. Failed attempts are repeated after 1 second, doubling to 60, with a random
part. Listening is off until an address to bind to is given. **OPEN:** finding devices on the local
network.

## 21. Limits among peers

| What | Limit |
|---|---|
| connections at once; from one address | 256; 64 |
| of them not yet proven; from one address | 64; 16 |
| time to prove oneself | 10 seconds |
| message before proof; header; bytes | 64 KiB (a handed-over roster: 16 MiB); 4 MiB; 24 MiB |
| records of an answer | 4 MiB, at least one; at most 2048 |
| range of an original | 1 MiB |
| records kept aside per space | 100 000; more are dropped, and everything is read again when a cut names one not held |
| idle connection | 90 seconds |
| kept of what others wrote, per space | 1 GiB of records, 100 GiB of originals |

They are settings of the program (`peer::Limits`). Someone with many addresses in the network can still take every place of
the unproven, for as long as they go on.

**A device's room.** Whoever has `write` can make every other device store something. So each device has a limit of
its own, per space, for what it keeps of what **others** wrote (`streams::Room`). Nothing of the exchange depends on
it, and no other device is told of it:

- What does not fit is **left, not refused**. The cursor of section 20 stays before the first record left, and a
  stream whose earlier records were not all taken does not count as read, also across a restart. Meanwhile the device
  reads on from further along the log, only in its memory: smaller records, and all the following, still come. Once a
  record left would fit – the limit was raised, something was purged –, it reads from the kept place again; what it
  has already is passed over.
- The **roster** has no limit, so that a removal always arrives; only who has `members` adds to it. Purges and cuts are taken up to 16 MiB beyond the
  limit: they are what makes room.
- An original is left when its size is known, before its bytes are taken. It stays wanted and is fetched once there is
  room.
- What the device **writes itself** does not count and is never refused.
- It is told: `PeerStatus::room` has what is taken and whether something was left. A record that names one left before
  it counts as one with a gap (section 18) until that comes. A lower limit removes nothing.

A device that is full does not hand on what it left; others get that from those who have it. Within the limit a member
can still crowd out the others' records: whose they are is not weighed. Then the members remove it, and purge what it
filled.

## 22. What is guaranteed among peers, and what is not

Guaranteed, if the cryptography holds and the software of the devices named keeps to this document:

- Devices that hold the same roster records and records show the same state, whatever the order, repetitions, breaks and ways
  they came by. Devices that can reach each other, also through others, come to hold the same.
- A removal holds on every device from the moment it learns of it, also if other changes were made at the same
  time, and cannot be undone by anything the removed device writes.
- Nobody outside the space learns from a device's port which space it holds, who is in it, or that it is kernoid rather than
  another TLS 1.3 service, as far as the answers go.

| Attack | What happens |
|---|---|
| a stranger on the port | step 1 fails; costs the listener a TLS handshake, bounded by section 21 |
| a former member on the port | knows *S*, so it learns that the space is here, and that its device is no longer taken; nothing else |
| a member hands over forged or altered records | refused: signatures and identities |
| a member hands over old records again | known by their identity |
| a member **withholds** records or the end of the roster | gaps in an author's chain are counted (`missing`); a withheld end shows only by another way or by heads (KPR 0013). A device that hears only from one peer believes what that peer leaves out does not exist |
| a removed device writes on with an old position | taken only by devices that have not learnt of the removal, until they do; what they take by then stays |
| a removed device forks the roster before its removal | its branch drops out; if it had `members` and removes its remover there, both are out. It can remove others that way. It could have done so before it was removed |
| a stolen device with `members` | the same: remove it from any other device with `members` and let every device learn of it |
| a member with `members` gives persons different space keys | the hash in the roster (`read`) shows it; that person is cut off, as at a relay |
| replay of a connection, or of a proof on another one | *E* differs |
| downgrade | there is one version and one key exchange; a peer without it is not spoken to |
| a member dates its events in the far future | they stay the last ones of their kind, so a file it changed is what it says for good; the versions before it are there as after any change. Everyone's clocks go on after them. `Streams::ahead` names the member; at a relay they are held back (section 12) |
| a member sends names that mean something to a terminal or a file system | names that are paths, or that the system takes for another entry's, are not written; `kernoid-tui` prints no control characters |
| exhausting a device | limits of section 21; a member can still cause work, and fill what each device lets others fill |
| who sees what on the network | addresses, times and sizes; a peer also sees which streams another reads of those it reads itself, and every member sees that something was sealed to a person, by whom and when |

**Keys at rest.** `kernoid-tui sync` and `kernoid_client::sync::device` seal a device's store (`Store::open_sealed`) with a
random key of its own, kept in one of three places (`sync::keys`):

- the system's **key store** – the default. If the key is there and cannot be had, the device does not open; it never makes
  another one;
- a **file** beside the store that only its user can read, where there is no key store or the user says so. It protects a
  copy of the store without the file, not against whoever reads the user's files;
- sealed under a **passphrase** (Argon2id, 64 MiB, 3 passes, 4 lanes; `kernoid_crypt::password::derive`), asked for when the
  device is opened.

Where it is is noted only once it was saved there and read back, and only then is anything sealed with it. A store from before is
sealed at first use; what it was before may survive on the medium until it is overwritten. The databases of
the folder (names, sizes, times) and of the device (addresses) are not sealed.

**Room.** Beside the folder a device keeps the originals sealed: a copy of every file. It stays, because an original's
identity is the hash of its *sealed* bytes, with a random nonce: it cannot be made again from the file in the folder,
which the user may also change or delete at any moment, while others are still to fetch it. Old versions and what is in the
trash are cleared (`sync::room`), under these rules:

- **Only on the device itself.** Nothing is written into the space. (A purge would win over what an absent device
  wrote meanwhile.) Records stay.
- **Never** the current version of a file that is there, nor its older ones while the current one is not on this device, nor
  whatever an event names that the program does not understand.
- The others go once they were of no use for the time set, 30 days unless told otherwise. It is not read off a clock
  but **counted while another device is connected**, a day at most between two looks: a device that is alone for long,
  or whose clock jumps, clears nothing. What comes into use again begins anew.
- What no event taken names – left by a break, just being put there, or only in a record set aside (section 18) – goes after
  the same time, 30 days where the rest is kept for ever; it stays for a day at least, also when the user clears at once.
- A file whose content was cleared here is not brought back from the trash here, only on a device that has it.

So whoever has a file in its tree has its content or waits for it from someone who has, and nobody is made to fetch
what was cleared: devices ask for current versions only. The exception is a current version that is taken back later, because its
author turns out to have been removed (section 18) or a branch loses (17): the version before counts again, and if every device
had cleared it by then, its content is gone.

A copied store makes two
devices with one key: their chains fork, which others count as `missing` and nothing repairs. A device is never restored
from a backup while the original goes on; it is invited anew.

**Not reviewed.** Sections 16 to 21 are new constructions: the derivation of keys (section 19), identities from roots (19), cuts (18), the choice of the line
(17) and the proof inside TLS (20). None of it has had an independent review. They are part of the review before 1.0.

## Security considerations

- **What the relay learns:** identities, sizes and times of streams, and which streams a device follows together
  (`follow` does not hide this). It never holds a stream key; it holds only token hashes.
- **Ordering trust.** Nothing orders records against the roster but the relay. A removed device that kept a stream's
  key can, with the relay's help, have records taken that name a position at which it was still a member. A relay can
  withhold the end of a stream or of the roster: a device detects gaps within an author's chain (`previous`), not what
  never came. Signed heads (KPR 0013) help detect withheld events.
- **Access for a time.** An `until` rests on the relay: one that means harm serves the device on, and with it whoever kept
  the keys, until a device with `members` removed it. What the device read, it may have kept.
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
- **Keys at rest.** Stream keys and seeds are kept in the device's store; keeping them from whoever reads its
  files takes a key the program keeps elsewhere, in the operating system's key store (section 22): given to `Store::open_sealed`, or
  used to seal the whole store as vaults do (KPR 0006, 10). Without one – `Store::open` – they are readable in the file.
  With `Store::open_sealed`, the roster, the ids of streams, positions and times stay readable.
- The relay sees identities, sizes and times of spaces and streams, never keys or content. Large originals are sealed
  a second time with the tenant's key.
- Domain labels separate the keys of programs: a key derived for one program opens nothing of another's.
- Hybrid keys hold as long as either half holds; a signature is valid only when both halves verify.
- A node's operator can read what the node is shown; nodes are marked as servers in the roster (section 6).

## Open questions

- An independent review of sections 2 to 4 and 13, of peers (16 to 22), and of the vault model (KPR 0006, 10).
- Publishing a peer space to a relay (below); a limit for what a member stores with its peers (21).
- Whether a device added by a device without `members` should need a second confirmation.
- Whether `follow` should hide which streams a device asks for together.
- Following tens of thousands of streams, and new generations in large groups: to be measured.

**Publishing a peer space to a relay.** No primitive and no key derivation has to change: streams are named from their
roots at a relay too, and the tokens of a generation follow from its derived key like from any other. What has to change is
who vouches for what – rules that sections 5, 7 and 18 rest on –, so it is not built before it was reviewed. In a
peer space the relay as it is refuses, or readers at it do not understand:

1. *Records of others.* `POST …/records` takes a record from its author only, and the author may be away for months or removed.
2. *Generations of others.* The token hashes of a space-stream generation are taken from the device that made it only.
3. *No chain.* Readers at a relay follow `generation` records back to the key they hold; peers have none.
4. *Losing branches.* Records sealed under a losing branch's space key fit no generation the relay knows, and cannot be
   sealed anew without their author.
5. *Cuts.* A record of a removed device that names an old position is taken by peers only if a cut covers it. Readers at a
   relay rely on the relay having refused it; a relay that takes records passed on no longer does.
6. *Two truths.* Devices that have not heard of the move go on writing, adding and removing among peers.

Proposal, for spaces of protocol 2:

- **The move is a roster record** by the keeper, `move_to_relay: {relay, relay_scheme}`, allowed only when the line has no unsettled
  removal. After it no roster record is valid but those the relay has ordered, and every device that takes it ends the
  exchange for the space. A branch that competes with it is resolved by section 17; what a losing branch removed is removed
  again at the relay, first of all.
- **The keeper opens the space at the relay** in a state `importing`, bound to the hash of the move's record. In it, and
  only from the keeper, the relay takes (a) token hashes of any generation of the space stream whose read hash the roster
  names, and (b) records of any device the roster ever had, checked against that author's key, in a separate list
  `imported` without positions of its own. Nobody else writes until the keeper ends the state; a move that breaks off goes on.
- **A manifest vouches for them.** Per stream the keeper writes one event `kernoid_imported` with the root of a Merkle tree
  (KPR 0013) over the identities of the imported records it takes by section 18, and their number. Readers take an imported record only
  if the manifest covers it. That puts the keeper in the place the cuts had: it can leave records out, or let in ones of a removed
  device that no peer had taken; both show to a device that was a peer, which compares and reports. **To be reviewed:** whether that is acceptable, or
  every device with `write` has to confirm the manifest.
- **Keys.** The keeper writes one `generation` record per derived generation, in order, each sealed under the newer key as in
  section 2. Up to the move's generation keys are derived (section 19), after it they are made as at a relay. Links that carry a root
  stay valid: the root is generation 0. Imported records name the space key they are under, `{generation, read}`, if it is a
  losing branch's; that key goes to every person in a `link` naming the space stream, as among peers.
- **Whoever comes later** finds the move with the first peer or, asking the relay in the invitation's place, there. What it wrote among
  peers since goes into its outbox and is sealed anew as its own (section 11), originals under their old identities.
  What a third device had from it reaches the relay only with its author; one that never comes back is lost beyond the import.
- **Purged streams** are not imported; originals go up as at any `put_original`.

Costs: a new state and two rules in the relay (with a migration), one roster field, one event, and in devices reading `imported`. Until then:
found a space at the relay, copy the files, keep the peer space for its history.

## References

- RFC 2119, RFC 8174 – key words
- RFC 8785 – JSON Canonicalization Scheme
- draft-irtf-cfrg-xchacha – XChaCha20-Poly1305
- draft-connolly-cfrg-xwing-kem-11 – X-Wing
- FIPS 180-4 – SHA-256; FIPS 203 – ML-KEM; FIPS 204 – ML-DSA
- FIPS 203 – ML-KEM; FIPS 204 – ML-DSA
- KPR 0004, KPR 0006, KPR 0008, KPR 0013
