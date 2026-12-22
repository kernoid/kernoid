<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0010 – Spaces

- **Type:** Standards
- **Status:** Implemented

## Abstract

A **space** is a unit of end-to-end encrypted data shared by a set of members: an event log merged by union, originals
stored by hash, and keys only the members hold. This document defines the crates that implement spaces on devices and
servers, the hybrid post-quantum keys they use, the relay that hosts spaces without seeing their content, a server
acting as a node of a space, and kernoid's vaults, which are spaces shown as folders of a file store. The stream
protocol inside a space is KPR 0012.

## Terminology

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 (RFC 2119,
RFC 8174) when, and only when, they appear in all capitals.

- **Space** – what is shared and encrypted as a whole.
- **Event** – an immutable fact in a space, identified by its hash.
- **Member** – a device, backend or recovery code admitted to a space.
- **Original** – a file's bytes, stored by hash, encrypted.
- **Relay** – a server that stores and forwards a space's encrypted data and checks members' signatures; it holds no
  key of the space.
- **Node** – a server that is itself a device of a space and holds its keys.
- **Program** – software that keeps its data in spaces; the kinds of events are the program's.

## 1. Crates

| Crate | Licence | What |
|---|---|---|
| `kernoid-base` | MIT | canonical encoding (RFC 8785, as far as used), hashes `sha256:…`, identities of spaces, base64url; with the feature `log` (`kernoid_base::log`) devices, hybrid logical clocks, events of any kind, the log of a space, merging, the agreed order |
| `kernoid-blob` | MIT | originals by SHA-256: the trait `Blobs`; in memory, in a folder, in object storage |
| `kernoid-crypt` | MIT | hybrid keys (`pq`, section 3); rosters, streams and their keys, signed requests (KPR 0012); signed events (KPR 0013); recovery codes |
| `kernoid-spaces` | MIT | a device's spaces: their store in SQLite (`store`) and their synchronisation through a relay – writing, invitations, removing members, recovery; feature `vault`: vaults on spaces (section 6) |
| `kernoid-relay` | AGPL | the relay on PostgreSQL and object storage (section 4); feature `node`: a server as a node (section 5) |

The MIT crates are part of the kit (KPR 0008) and run on devices. The relay is a server crate.

**Domains.** The labels of key derivation and signatures are a parameter (`Domain`). kernoid's own labels are
`kernoid/…`; a program MUST pass its own, so that its keys open nothing of another program's.

## 2. Spaces

- A **space** is shared and encrypted as a whole.
- Its **events** are immutable, identified by their hash, and merged by union. Each event carries its device's hybrid
  logical clock, its position in the device's chain of events and the hash of the event before.
- Its **members** – devices, backends, recovery codes – are in an ordered list, the roster, that the relay keeps
  (KPR 0012, 6).
- **Originals** are stored by hash, encrypted.
- kernoid defines no kinds of events beyond those named `kernoid_…` in KPR 0012 and KPR 0013; all other kinds are the
  programs'.

## 3. Hybrid post-quantum keys (`kernoid_crypt::pq`)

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

## 4. The relay

With the service `relay` (KPR 0008) the role `api` serves the relay below `/relay/<scheme>/…`. `<scheme>` is the
program's domain as its signed requests name it (`kernoid`, or a program's). `relay.domains` lists the schemes an
installation keeps (default `["kernoid"]`; names of `a-z`, `0-9` and `-`, at most 32 characters, at least one). A space
belongs to its scheme and does not exist under another.

The protocol is KPR 0012's, below `/relay/<scheme>/v2/spaces/{space}/…`. (Its predecessor below `/v1/` – member lists
and envelopes – was served until 0.9; migration 0117 stops while the relay still holds a space of it.)

**Storage.** Rosters, streams, records and their order are kept in PostgreSQL (tables `relay_spaces`, `relay_requests`
and those of KPR 0012, 5), in kernoid's one migration history. Originals larger than 64 KiB go through the blob store, sealed with the tenant's key as all content (a second
layer; the first is the space's), and become garbage when their space is removed. One writer per space at a time
(`FOR UPDATE`).

**Founding.** A space MAY be founded by:

- an account of the installation, with its session or an access token of kernoid's apps in the header
  `kernoid-session` – the space belongs to the account's tenant; or
- anyone, on a relay open for a tenant (`relay.open_for_tenant`) – the space belongs to that tenant.

**Quota.** A tenant's spaces together MUST NOT exceed its **relay quota** (event `tenant.relay_quota_set`; REST
`/v1/relay/quota`, GraphQL `relayQuota`, CLI `kernoid relay quota`). What would exceed it is refused with
`413`; what is stored stays.

**Access.** Members write and read by signed requests; the relay checks each signature against the roster. The
relay never holds a key of a space. A vault's persons are accounts of the installation (section 6): the relay refuses a
request of a device whose person's account, or its tenant, is deactivated (`401`).

**Limits.** A request is at most 64 MiB. Larger originals are split into parts of 16 MiB on the device
(`kernoid_spaces::streams::PART`).

**Administration.** A tenant's spaces (identity, scheme, founder, size, last write) can be listed and removed: REST
`/v1/relay/spaces`, GraphQL `relaySpaces` and `removeRelaySpace`, CLI `kernoid relay`.

## 5. A server as a node

`kernoid-spaces` keeps a node's spaces of streams behind the trait `StreamBackend`: `Store` in SQLite on a device
(feature `sqlite`, default) and `kernoid_relay::node::Node` (feature `node` of `kernoid-relay`) in PostgreSQL on a
server, built without SQLite.

- A node is a device of the space like any other: `Streams<Node>` founds, joins, follows the streams it can open,
  writes, and makes new generations when due. It marks its devices as servers (KPR 0012).
- What only the node may read – its state with its seed, stream keys, events read, its outbox (`node_outbox`) – is
  sealed under the node's key, a secret of the program's, bound to node, space, stream and kind (the outbox to space
  and position). The roster and records are as public as at the relay.
- One database holds several nodes, by name (tables `node_*`).
- What a node does for a program – acting for people without devices, evaluating a program's rules – is the program's.

Spaces MAY be founded on a device without a relay and published later; writing is local first and sent from an outbox
(KPR 0012).

## 6. Vaults

kernoid's file stores (KPR 0005) are **managed**: the server reads the data. A **vault** is the end-to-end encrypted
form: a space shown as a folder of a file store. Vaults are implemented by `kernoid_spaces::vault` and
used by the SDK (`Vaults`), the web app (as WebAssembly), the apps, the terminal app and the file sync.

1. **Model.** The vault's root directory is the space stream. Every directory and file is a stream linked below its
   directory. A directory's events name what lies in it: `entry` (stream, name, directory or file, in the vault's trash
   or not) and `gone`; the space stream also carries the vault's name (`vault`). A file's events are its versions
   (`version`: the parts of its original, size, type, time). Contents are originals in parts of 16 MiB. Moving links
   the stream below its new directory and leaves the old one. Removing for good purges the streams where the device
   may (`purge`). Renaming the vault is an event of the space stream.
2. **The file store keeps only the vault's directory**, which names the space (JMAP property `kernoid:space`, column
   `file_nodes.space_id`). The directory holds nothing; its name is an id. The server MUST check that the space is one
   the creator founded at this relay. When the directory is destroyed, the worker removes the space
   (`relay_space_removals`). The JMAP session names the relay (capability `https://kernoid.dev/jmap/space-vaults`,
   `relayUrl`).
3. **Members are accounts.** Each member is a person of the space, named by the account's id. Creating and sharing a
   vault give the account a recovery code of its person (`Streams::add_person`), encrypted to the account's OpenPGP key
   and kept by the server (`VaultKey/set`, `file_vault_keys`). Every device of the account comes in with it
   (`Vaults::enter`, `Streams::recover`). Ending a membership removes the person and its code; what is written
   afterwards is out of its reach.
4. **Levels follow the grant.** The members follow whom the vault's directory is shared with and how far
   (`kernoid_spaces::vault::set_members`): read is a person without permissions; edit is `write`; edit and share is
   `write`, `members` and `purge`. A change of level means the person leaves and comes in again with a new code; its
   devices find themselves removed, forget the vault and come in again (`kernoid_spaces::vault::sync`).
5. **Groups.** Sharing with a group makes each of its members a member at the group's level (principals name a group's
   members in `kernoid:members`).
6. **Reconciling.** Grants changed elsewhere (administration API, another app) reach the members the next time a device
   that may add members opens the vault (`Vaults::reconcile`). A device that may only read is offered no action that
   changes the vault.
7. **OpenPGP vaults** (KPR 0006, 6) are no longer made: the server takes `kernoid:newVault` with a space alone. Existing
   ones stay readable and are copied into a new vault by a member's app (`Vaults::move_vault`: name,
   directories, files, members). The OpenPGP vault stays until whoever moved it removes it.
8. **In the browser** the same code runs as WebAssembly in a worker: SQLite in memory, saved whole to IndexedDB after
   each change; the relay is reached by synchronous requests (`kernoid_spaces::transport::Transport`). The page founds
   with its session cookie, which the relay accepts with the CSRF header and an `Origin` of the instance.
9. **Sealed at rest.** A device keeps its vaults' store – keys of streams and persons, names, what was read – sealed:
   in a file under XChaCha20-Poly1305 with a key from the system's key store (`kernoid_spaces::vault::sealed`), in the
   browser under AES-GCM with a non-extractable `CryptoKey`.
10. **File sync.** A vault's entries are paths of the synced folder, a file's version its blob; deleting moves the
    entry into the vault's trash.
11. **System file managers.** Each file-manager integration is a device of its own: the app hands it a sealed store,
    the login kept for it and a sealed file of codes, into which it writes the code of each vault it enters. An item
    is identified as `s|<vault's directory>|<stream>`; a change in the vaults makes the integration read everything
    again (the anchor carries a digest).

## Security considerations

- The relay sees identities, sizes and times of spaces and streams, never keys or content. Large originals are sealed
  a second time with the tenant's key.
- Domain labels separate the keys of programs: a key derived for one program opens nothing of another's.
- Hybrid keys hold as long as either half holds; a signature is valid only when both halves verify.
- Whoever added a person to a vault knew its recovery code.
- A node's operator can read what the node is shown; nodes are marked as servers in the roster (KPR 0012).
- Creating a vault requires a login by token or the web app's session; the relay accepts no app passwords.

## Open questions

- An independent review of `kernoid_crypt::pq`, `kernoid_crypt::stream` and the vault model.
- Apple's File Provider reads the integration's files only from an app group's container, which needs a signing team.

## References

- RFC 2119, RFC 8174 – key words
- RFC 5869 – HKDF
- RFC 8032 – Ed25519
- RFC 8785 – JSON Canonicalization Scheme
- draft-connolly-cfrg-xwing-kem-11 – X-Wing
- draft-irtf-cfrg-xchacha – XChaCha20-Poly1305
- FIPS 203 – ML-KEM; FIPS 204 – ML-DSA
- KPR 0005, KPR 0006, KPR 0008, KPR 0012, KPR 0013
