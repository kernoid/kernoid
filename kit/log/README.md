<!-- SPDX-License-Identifier: MIT -->
# kernoid-log

The event log of a space: device names, hybrid logical clocks, events of any kind, merging by union, the agreed order, the state, chains per device; checkpoints of a log – a Merkle tree over its events with inclusion proofs, and the ends of the devices' chains ([KPR-0013](https://github.com/kernoid/kernoid/blob/main/rfcs/0013-signed-events.md)).

Part of kernoid's foundation ([KPR-0010](https://github.com/kernoid/kernoid/blob/main/rfcs/0010-foundation.md)) –
end-to-end encrypted spaces, which kernoid, aktujo, notenwart and spezado keep data in. Taken over from aktujo's core
(aktujo 0.4.1). In kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's
server is AGPL-3.0.
