<!-- SPDX-License-Identifier: MIT -->
# kernoid-base

The base of kernoid's foundation: the canonical encoding of JSON (RFC 8785, restricted to what the foundation uses), hashes `sha256:…`, identities of spaces, bytes in base64url, root objects with their type. No I/O.

With the feature `log`, the event log of a space: device names, hybrid logical clocks, events of any kind, merging by
union, the agreed order, the state, chains per device; checkpoints of a log – a Merkle tree over its events with
inclusion proofs, and the ends of the devices' chains ([KPR 0013](https://github.com/kernoid/kernoid/blob/main/kpr/0013-signed-events.md)). Until 0.8.6 the crate `kernoid-log`.

With the feature `cli`, the command line of a program: `kernoid_base::commands! {}` around enums and structs makes them
readable from arguments and environment variables, with help, suggestions for mistyped names and exit codes – no
procedural macro, no dependency.

Binary encodings – base64, DER, X.509, deflate, ZIP – are kernoid-codec's; XML and HTML are kernoid-markup's.

Part of kernoid's foundation ([KPR 0010](https://github.com/kernoid/kernoid/blob/main/kpr/0010-foundation.md)):
end-to-end encrypted spaces that kernoid and programs built on it keep data in. In kernoid's kit: MIT
([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
