<!-- SPDX-License-Identifier: MIT -->
# kernoid-spaces

A device's end-to-end encrypted spaces: their store and their synchronisation through a relay – or, with the feature
`peer`, directly among the devices (`peer::PeerNode`; KPR 0012, 16 to 22; not reviewed independently yet).

- **Store** (`store`, feature `sqlite`, on by default): rosters, streams with their keys, records and events, a
  program's settings, the outbox – in SQLite, or SQLCipher with the feature `sqlcipher`. Without `sqlite`, a
  program brings its own `StreamBackend` – a server keeps its spaces in PostgreSQL through the feature `node` of
  `kernoid-relay` – and keeps SQLite out of its build.
- **Streams** (`streams`, [KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)): founding a
  space, invitations with the permissions the inviting device chooses, recovery, persons and their permissions,
  streams with generations of keys, links, originals (large ones in parts), purging, signed events and heads.
- **Local first:** `Streams::found_local` founds a space without a relay, `Streams::publish` brings it to one later.
  What a device writes – also offline – is done at once and waits in an outbox until `sync` sends it, sealed with each
  stream's newest generation then (KPR 0012, 11).
- **Transport:** with the feature `native` (default) relays are reached through kernoid-http (rustls on AWS-LC, post-quantum
  key exchange preferred); without it, the program gives a `Transport` of its own.

## Features

| Feature | What it adds |
|---|---|
| `native` (default) | reaching relays over HTTPS through kernoid-http |
| `sqlite` (default) | the device's store in SQLite (`store::Store`) |
| `sqlcipher` | the store encrypted as a whole: SQLCipher instead of SQLite |
| `serialize` | the store as bytes and back (`Store::to_bytes`, `from_bytes`), for a store kept elsewhere than in a file |
| `vault` | vaults on spaces (`vault`), see below |
| `collections` | calendars, task lists and address books in a space (`collections`), see below |
| `wasm` | vaults in a web page (`vault::wasm`), built as `@kernoid/vault` |

## Vaults on spaces (`vault`)

A vault is a space of streams
([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md), 10): its root directory is the space
stream, every directory and file a stream of its own linked below its directory. A directory's events say what lies
in it (`Entry`, `Gone`), the space stream also the vault's name; a file's events are its versions, whose contents are
originals in parts. The module offers founding and renaming a vault, listing, making directories, putting, reading,
renaming, moving, trashing and removing entries, and members with their level – `read`, `edit`, or `full` (also members and
purging) – each coming in with a recovery code of its person (`add_member`, `set_members`, `remove_member`). Everything is
synchronous; an async program runs it off its runtime.

`vault::sealed` keeps a device's store sealed in one file (`KVS1`: kernoid-crypt's `seal` – XChaCha20-Poly1305 – under a key the program keeps in
the system's key store), written beside the old one and renamed over it.

A store kept as a SQLite file (`store::Store`) takes the key itself: `Store::open_sealed` seals the seeds, stream keys,
events and the outbox in it, and refuses the file without the key.

## Calendars, tasks and contacts in a space (`collections`)

A collection is a stream with JSCalendar events and tasks or JSContact cards
([KPR 0004](https://github.com/kernoid/kernoid/blob/main/kpr/0004-calendars-and-contacts.md), 23), over a relay, among
peers and offline. `collections::{make, list, read}` are the collections and what is in them, `create`, `change`, `patch`,
`remove`, `move_to` and `import` change it, `Contents::between` expands what repeats, `from_ics`, `from_vcf`,
`Contents::to_ics` and `to_vcf` are files. Two devices that changed one object at the same time come to the same state:
both changes hold if they are to different properties; of two to the same one the last holds, and the other is a
`Conflict` until somebody decides. A change beats a deletion. It works with every `StreamBackend`.

## In a web page (`wasm`)

`vault::wasm::WebVaults` is the same for a web page: the store is kept in memory and handed to the page as bytes after
each change (the page keeps them, e.g. in IndexedDB); the relay is reached through a synchronous function of the page –
`send(method, url, headers, body)` returning `{ status, body, date }` –, so it runs in a worker. `scripts/build-wasm-vault.sh`
builds it into `web/vault/dist` (`@kernoid/vault`); SQLite is compiled for the browser, which needs a clang that knows
wasm32 and an `llvm-ar`.

Part of kernoid's foundation ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)):
end-to-end encrypted spaces that kernoid and programs built on it keep data in. In kernoid's kit: MIT
([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
