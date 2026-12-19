<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0013 – Signed events, checkpoints and heads

- **Status:** accepted by the maintainer on 2026-12-19 ("Ja, annehmen"); implemented on 2026-12-19 and released in
  0.8.3 – what was decided while building is section 7, how the open questions were closed section 8. Asked for by plektaro (its RFC 0001, *Events and
  rules*); the maintainer's condition (2026-12-19): kernoid may be generalised where plektaro gains and kernoid loses
  nothing.
- **Scope:** three additions to the foundation ([0010](0010-foundation.md), [0012](0012-streams.md)) – events signed
  on their own, checkpoints of a log and signed heads. Nothing that exists changes: no format, no protocol, no
  default.

## 1. Why

A space's events are signed today only as part of their stream record ([0012](0012-streams.md), 3): the signature
covers the ciphertext. Once an event is opened, nobody can show a third party who wrote it – and outside a space
there is no way to sign an event at all.

plektaro keeps the agreements about a work – rules, reviews, approvals for deployments – as events that must be
verifiable after a `git clone`, in plain text, without the keys of any space, and the same events in a kernoid space
for the relay. It would otherwise build its own signed envelope beside kernoid-log, its own checkpoints and its own
answer to withheld events. These are generic: other programs on the foundation may want them too – an export of a
space that stays attributable, events forwarded from one space to another, an audit trail of bookings (spezado), a
large space a new device should not have to read from the first event (aktujo). Whether they do is theirs to say.

## 2. Signed events (`kernoid_crypt::signed`)

A **signed event** is a canonical JSON object (RFC 8785, `kernoid-base`):

```json
{"type": "signed", "event": { … a kernoid-log event … }, "key": "sha256:…", "sig": "…"}
```

- `key` – the id of the signer's hybrid verifying key ([0010](0010-foundation.md), 6): `sha256:` over its bytes, as a
  stream record's `author`.
- `sig` – base64url without padding of the hybrid signature (Ed25519 and ML-DSA-65; both must hold) over
  `"kernoid signed event v1\0"` followed by the event's canonical encoding, under the program's `Domain` – so a
  signature of an event is never one of a record or a request, and never one of another program's.
- **The device is the key:** the event's `time.device` is the 64 lowercase hex digits of the key's hash (a valid
  `DeviceId`). A device's chain of events is then the chain of its key; a reader checks that they match.
- The id of a signed event is the id of its event: identity does not depend on where or how it was signed.

In the crate that already holds the keys (`kernoid-crypt` depends on `kernoid-log`): `Signed::sign(event, keys)`,
`Signed::verify(domain, key) -> Result<&Event, _>` – the object names its key only by its hash, so whoever verifies
passes the key, found by `Signed::key()` in a roster or a program's own list –, `Signed::read` and
`Signed::to_canonical`. `kernoid-log`'s events are unchanged; a `Log` keeps the events, a program keeps the
signatures beside them (decided while building: a `Log` holds only objects of type `event`; `Signed::event_canonical`
is what goes into it).

**In a stream:** a program may write a signed event as the payload of an `event` record (`Streams::write_signed`,
signed with the device's own hybrid key). A device then checks that the event's signer is the record's `author`, and
passes it over otherwise (counted in `StreamsReport::refused`). The device keeps the signed form
(`Streams::signed_events`); the stream's log holds its event. The
record format does not change; a program that does not opt in sees no difference. Cost for one that does: about
3.4 KB per event for the second signature.

## 3. Checkpoints (`kernoid_log::checkpoint`)

A **checkpoint** says what a log held at a point, so that a device can trust that part without reading every event:

```json
{"type": "checkpoint", "count": 120000, "root": "sha256:…", "heads": {"<device>": {"seq": 812, "event": "sha256:…"}}}
```

- `root` – the root of a Merkle tree (SHA-256, as RFC 9162 builds it) over the ids of the events in the order of
  their ids – each leaf the 32 bytes of an id; `heads` – the last event of each device's chain.
- `kernoid-log` builds it from a `Log`, checks a `Log` against it and proves that an event is covered (an inclusion
  proof). It is signed as an event is (section 2). **Who** may sign one that counts – a threshold of members, a
  server – is the program's.
- A device that takes a checkpoint keeps the events it covers without checking their signatures again; it still
  fetches them when it needs their content. A copy may leave them out (section 8).

## 4. Signed heads

A **head** is a device's signed statement "this is what I have of the log, now": a checkpoint with the device's
clock. A relay that withholds a device's newer events is found out by a reader who holds a newer head of another
device that saw them – `StreamsReport::missing` finds gaps only within one device's chain. A program decides whose
heads it asks for and how old one may be; plektaro's server writes one with every push. In a stream, a head is a
signed event of the stream it describes (section 8); the relay keeps no heads of its own.

## 5. Not part of this

- The roster stays as it is: its permissions are what a relay enforces. A program's own rules – plektaro's rule
  sets – are events of the program.
- Resolving a device's fork ([0010](0010-foundation.md) reports it, `ChainProblem::Fork`) stays the program's.
- No change of an existing format, protocol or default; the version of the protocol stays 2.

## 6. Open

- The order: signed events first (plektaro needs them for its first prototype),
  checkpoints and heads when a log grows.
- The review of `pq` and `stream` ([0012](0012-streams.md), 11) covers section 2's signature only once a reviewer
  has read it.

## 7. Decided while building

The implementation (`kernoid_crypt::signed`, `kernoid_log::checkpoint`, `Streams::write_signed`/`signed_events`)
decided where this KPR was silent – minimally, each open to change before a release:

- **Verifying takes the key.** A signed event names its key only by `sha256:` of its bytes (2), so
  `Signed::verify(domain, key)` takes the hybrid verifying key and checks that it is the one named; where a program
  finds it – a roster's `Device::verifying`, its own list – is the program's.
- **Members besides `type`, `event`, `key`, `sig` are refused** when a signed event is read: the signature does not
  cover them.
- **The device of a signed event** is `kernoid_crypt::signed::device_of(key)`; signing an event of another device is
  refused (`SignedError::Device`). In a stream, a signed event's device is that key and not the roster's device name
  (which plain events carry): the reader checks the signer against the record's author instead. A device's signed
  events are therefore a chain of their own beside its plain ones.
- **Signatures beside the log** (the OPEN of 2): a `Log` keeps events; in a stream the store keeps the signed form and
  the log its event (`StreamBackend::stream_events` gives what is stored, `stream_log` and `signed_events` read it).
- **The tree's leaves** are the 32 bytes of each event's id, in the order of the ids; an empty log's root is SHA-256 of
  nothing (RFC 9162, 2.1.1). It is checked against the certificate-transparency test vectors. Since the order is by id
  and not by arrival, a later tree is no extension of an earlier one: there are inclusion proofs
  (`Checkpoint::prove`, `Checkpoint::covers`), no consistency proofs.
- **A fork's head** in a checkpoint is the event of the highest position, of those the one with the highest id – as
  `Log::chain_head` chooses.
- **"Signed as an event is"** (3): a checkpoint is the payload of an event of kind `kernoid_checkpoint`, a head
  (4) of kind `kernoid_head` – the event's time being the device's clock –, and that event is signed
  (`Checkpoint::payload(head)`, `Checkpoint::from_event`). They are events of the signer's chain like any other.
  They go into the log they describe (section 8).
- **Withheld events:** `Checkpoint::behind(log)` names the devices whose chains a checkpoint or head names further
  than a log holds them.

## 8. Closed before the release

Decided on 2026-12-19 while preparing 0.8.3 (the maintainer: "alle Punkte umsetzen"):

- **Checkpoints and heads go into the log they describe.** They are events of the signer's chain; beside the log,
  their positions would be missing from it and every reader would see a gap. In it, the next checkpoint covers them.
- **A copy may leave out what a checkpoint covers** (`Log::prune`): a checkpoint the program trusts, after its state
  has taken the events in. The copy keeps the identities of what it left out (32 bytes each), so it can still be
  checked against a checkpoint – this one or a later one – and prove inclusion; its chains go on from the ends the
  checkpoint names (`Log::base`), and an event of a device at a position the checkpoint covers is reported as a fork.
  What was left out does not come back by merging, and cannot be passed on: a copy that leaves events out serves
  no other device. A pruned copy's state puts the root of what it left out in front, so two copies pruned at the same
  point agree. A stream's store keeps every event it fetched; starting a new device of a space at a checkpoint –
  fetching records from a position on – needs the relay protocol and stays the program's, which can keep its own
  pruned log.
- **The relay keeps no heads of its own.** A head is a signed event in the stream it describes
  (`Streams::write_head`); a device reads the newest of each device (`Streams::heads`) and learns which chains it is
  behind on (`Streams::behind`). A relay's own store of heads would add nothing: a relay that holds back events can
  hold back heads as well, in either place – what finds it out is devices that meet otherwise, or another relay, and
  they compare the signed heads they hold.
