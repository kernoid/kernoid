<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# RFC 0013 – Signed events, checkpoints and heads

- **Status:** proposal, 2026-12-19. Not decided, not implemented. Asked for by plektaro (its RFC 0001, *Events and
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
`Signed::verify(domain) -> Result<&Event, _>`, reading and writing the canonical form. `kernoid-log` is unchanged;
a `Log` keeps the events, a program keeps the signatures beside them or as a `Log` of signed events (**OPEN:** which,
while building).

**In a stream:** a program may write a signed event as the payload of an `event` record. A device then checks that
the event's signer is the record's `author`, and passes it over otherwise (counted in `StreamsReport::refused`). The
record format does not change; a program that does not opt in sees no difference. Cost for one that does: about
3.4 KB per event for the second signature.

## 3. Checkpoints (`kernoid_log::checkpoint`)

A **checkpoint** says what a log held at a point, so that a device can trust that part without reading every event:

```json
{"type": "checkpoint", "count": 120000, "root": "sha256:…", "heads": {"<device>": {"seq": 812, "event": "sha256:…"}}}
```

- `root` – the root of a Merkle tree (SHA-256, as RFC 9162 builds it) over the ids of the events in the order of
  their ids; `heads` – the last event of each device's chain.
- `kernoid-log` builds it from a `Log`, checks a `Log` against it and proves that an event is covered (an inclusion
  proof). It is signed as an event is (section 2). **Who** may sign one that counts – a threshold of members, a
  server – is the program's.
- A device that takes a checkpoint keeps the events it covers without checking their signatures again; it still
  fetches them when it needs their content (**OPEN:** whether events covered by a checkpoint may be left out of a
  copy).

## 4. Signed heads

A **head** is a device's signed statement "this is what I have of the log, now": a checkpoint with the device's
clock. A relay that withholds a device's newer events is found out by a reader who holds a newer head of another
device that saw them – `StreamsReport::missing` finds gaps only within one device's chain. A program decides whose
heads it asks for and how old one may be; plektaro's server writes one with every push. **OPEN:** whether the relay
should keep the newest head of every device of a space and hand them out (it can withhold those too – but not
without the devices noticing once they meet).

## 5. Not part of this

- The roster stays as it is: its permissions are what a relay enforces. A program's own rules – plektaro's rule
  sets – are events of the program.
- Resolving a device's fork ([0010](0010-foundation.md) reports it, `ChainProblem::Fork`) stays the program's.
- No change of an existing format, protocol or default; the version of the protocol stays 2.

## 6. Open

- Acceptance by the maintainer; the order: signed events first (plektaro needs them for its first prototype),
  checkpoints and heads when a log grows.
- The review of `pq` and `stream` ([0012](0012-streams.md), 11) covers section 2's signature only once a reviewer
  has read it.
