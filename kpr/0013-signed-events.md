<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0013 – Signed events, checkpoints and heads

- **Type:** Standards
- **Status:** Implemented

## Abstract

This document defines three additions to spaces (KPR 0010, KPR 0012): **signed events**, which can be verified on
their own, outside any space and without its keys; **checkpoints**, which state what a log held at a point as a Merkle
root; and **heads**, a device's signed statement of what it has of a log, which let readers detect withheld events.
No existing format, protocol or default changes.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Event** – an event of `kernoid-base`'s `log` (KPR 0010).
- **Log** – a `Log` of `kernoid_base::log`: a set of events with per-device chains.
- **Hybrid key / signature** – those of `kernoid_crypt::pq` (KPR 0010).
- **Program** – software whose events these are; it chooses its `Domain`.

## 1. Signed events (`kernoid_crypt::signed`)

A **signed event** is a canonical JSON object (RFC 8785):

```json
{"type": "signed", "event": { … a kernoid-base log event … }, "key": "sha256:…", "sig": "…"}
```

- `key` – the id of the signer's hybrid verifying key: `sha256:` over its bytes, as a stream record's `author`.
- `sig` – base64url without padding of the hybrid signature (Ed25519 and ML-DSA-65; both MUST hold) over the bytes
  `"kernoid signed event v1\0"` followed by the event's canonical encoding, under the program's `Domain`. A signature
  of an event is thus never one of a record or a request, nor one of another program.
- **The device is the key.** The event's `time.device` MUST be the 64 lowercase hex digits of the key's hash
  (`kernoid_crypt::signed::device_of(key)`, a valid `DeviceId`). A device's chain of signed events is the chain of its
  key. Signing an event of another device is refused (`SignedError::Device`). A reader MUST check that device and key
  match.
- **Identity.** The id of a signed event is the id of its event; it does not depend on where or how it was signed.
- **Reading.** Members other than `type`, `event`, `key` and `sig` MUST be refused: the signature does not cover them.
- **Verifying takes the key.** The object names its key only by hash, so the verifier passes the key:
  `Signed::verify(domain, key) -> Result<&Event, _>` checks that the key is the one named and that the signature holds.
  Where the key is found – a roster's `Device::verifying`, a program's own list (`Signed::key()` gives the hash to look
  up) – is the program's.
- API: `Signed::sign(event, keys)`, `Signed::verify`, `Signed::read`, `Signed::to_canonical`,
  `Signed::event_canonical`.
- **Signatures beside the log.** A `Log` holds only objects of type `event`; `Signed::event_canonical` is what goes into
  it. A program keeps the signed form beside the log.

**In a stream.** A program MAY write a signed event as the payload of an `event` record (`Streams::write_signed`,
signed with the device's own hybrid key). A reading device MUST check that the event's signer is the record's `author`
and pass the record over otherwise (counted in `StreamsReport::refused`). In a stream, a signed event's device is its
key, not the roster's device name that plain events carry, so a device's signed events form a chain of their own
beside its plain ones. The store keeps the signed form (`StreamBackend::stream_events`; read with `stream_log` and
`Streams::signed_events`), the stream's log its event. The record format is unchanged; a signed event costs about
3.4 KB more for the signature.

## 2. Checkpoints (`kernoid_base::log::checkpoint`)

A **checkpoint** states what a log held at a point:

```json
{"type": "checkpoint", "count": 120000, "root": "sha256:…", "heads": {"<device>": {"seq": 812, "event": "sha256:…"}}}
```

- `count` – the number of events covered.
- `root` – the root of a Merkle tree built as in RFC 9162 (SHA-256) whose leaves are the 32 bytes of each event's id,
  in the order of the ids. The root of an empty log is SHA-256 of nothing (RFC 9162, 2.1.1).
- `heads` – for each device, the last event of its chain: its position `seq` and id. For a forked chain it is the event
  at the highest position, and among those the one with the highest id (as `Log::chain_head` chooses).
- Because leaves are ordered by id, not by arrival, a later tree is not an extension of an earlier one. There are
  inclusion proofs (`Checkpoint::prove`, `Checkpoint::covers`), no consistency proofs.
- `kernoid-base`'s `log` builds a checkpoint from a `Log`, checks a `Log` against it and proves that an event is covered.
- **Signed as an event.** A checkpoint is the payload of an event of kind `kernoid_checkpoint`, and that event is
  signed (section 1) – `Checkpoint::payload`, `Checkpoint::from_event`. It is an event of the signer's chain like any
  other. Who may sign a checkpoint that counts – a threshold of members, a server – is the program's.
- **Into the log it describes.** Checkpoints and heads MUST be written into the log they describe; otherwise their
  positions would be missing from the signer's chain and every reader would see a gap. The next checkpoint covers them.
- A device that takes a checkpoint keeps the events it covers without checking their signatures again; it still
  fetches them when it needs their content.
- **Withheld events.** `Checkpoint::behind(log)` names the devices whose chains a checkpoint or head names further than
  the log holds them.

### 2.1 Pruned copies

A copy of a log MAY leave out what a trusted checkpoint covers (`Log::prune`), after the program's state has taken
those events in.

- The copy keeps the identities of what it left out (32 bytes each), so it can still be checked against this or a
  later checkpoint and prove inclusion.
- Its chains continue from the ends the checkpoint names (`Log::base`); an event of a device at a position the
  checkpoint covers is reported as a fork.
- What was left out does not come back by merging and cannot be passed on: a pruned copy serves no other device.
- A pruned copy's state puts the root of what it left out in front, so two copies pruned at the same point agree.
- A stream's store keeps every event it fetched. Starting a new device of a space at a checkpoint is the program's,
  which can keep its own pruned log.

## 3. Heads

A **head** is a device's signed statement "this is what I have of the log, now": a checkpoint in an event of kind
`kernoid_head`, whose time is the device's clock (`Checkpoint::payload(head)`).

- A relay that withholds a device's newer events is detected by a reader holding a newer head of another device that
  saw them; `StreamsReport::missing` detects gaps only within one device's chain.
- In a stream, a head is a signed event of the stream it describes (`Streams::write_head`). A device reads the newest
  head of each device (`Streams::heads`) and learns which chains it is behind on (`Streams::behind`).
- The relay keeps no heads of its own: a relay that holds back events can hold back heads as well. Devices that meet
  otherwise, or another relay, compare the signed heads they hold.
- Whose heads a program asks for and how old one may be is the program's.

## 4. Scope

- The roster is unchanged: its permissions are what a relay enforces. A program's own rules are its events.
- Resolving a device's fork (`ChainProblem::Fork`) is the program's.
- The relay protocol stays version 2.

## Security considerations

- Domain separation: the prefix `"kernoid signed event v1\0"` and the program's `Domain` keep signatures of events
  apart from signatures of records, requests and other programs.
- A signed event binds its device to its key; a reader that skips the check of `time.device` against the key can be
  given events attributed to another device.
- A checkpoint is only as trustworthy as its signer; which signers count is the program's decision.
- Without consistency proofs, two checkpoints cannot be shown to describe the same history; comparing heads detects
  withheld events but requires a second channel (another device or relay).
- A pruned copy trusts the checkpoint it was pruned at: events it left out are no longer verified.
- The hybrid signature is covered by the review of `kernoid_crypt::pq` (KPR 0012).

## Open questions

- Starting a new device of a space at a checkpoint (fetching records from a position on) would need a change of the
  relay protocol.

## References

- RFC 2119, RFC 8174 – key words
- RFC 4648 – base64url
- RFC 8785 – JSON Canonicalization Scheme
- RFC 9162 – Certificate Transparency Version 2.0 (Merkle trees)
- RFC 8032 – Ed25519; FIPS 204 – ML-DSA
- KPR 0010, KPR 0012
