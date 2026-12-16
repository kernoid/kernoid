<!-- SPDX-License-Identifier: MIT -->
# kernoid-spaces

A device's end-to-end encrypted spaces: their store in SQLite (`store`, the feature `sqlite`, on by default; SQLCipher with the feature `sqlcipher`) – a server keeps them in PostgreSQL instead, through `StreamBackend` (kernoid-relay's feature `node`) –
events, member records and rosters, streams with their keys, settings, what was sent – and their synchronisation
through a relay – kernoid's (`kernoid-relay`, the service `relay`): founding, invitations, recovery, members, streams
with generations of keys (`streams`), and protocol 1 (`Replica`). Until 0.5.0 the crates `kernoid-replica` and
`kernoid-space-store`.

A space of streams lives on the device first: `Streams::found_local` founds one without a relay, `Streams::publish`
brings it to one later, and what a device writes – also offline – is done at once and waits in an outbox until `sync`
sends it, sealed with each stream's newest generation then
([RFC 0012](https://github.com/kernoid/kernoid/blob/main/rfcs/0012-streams.md), 9).

Part of kernoid's foundation ([RFC 0010](https://github.com/kernoid/kernoid/blob/main/rfcs/0010-foundation.md)) –
end-to-end encrypted spaces, which kernoid, aktujo, notenwart and spezado keep data in. Taken over from aktujo's core
(aktujo 0.4.1). In kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's
server is AGPL-3.0.
