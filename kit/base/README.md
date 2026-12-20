<!-- SPDX-License-Identifier: MIT -->
# kernoid-base

The base of kernoid's foundation: the canonical encoding of JSON (RFC 8785, restricted to what the foundation uses), hashes `sha256:…`, identities of spaces, bytes in base64url, root objects with their type. No I/O.

With features, the formats every part of kernoid shares, each written once from its standard:

- `der` – DER (ITU-T X.690), read strictly (definite and shortest lengths, shortest integers, DER's times, no trailing
  bytes, nesting bounded, SETs in DER's order) and written; `time`, the points in time it carries.
- `x509` (with `der`) – X.509 (RFC 5280): certificates, names, public keys, extensions, CRLs, read and written, and
  certification requests (PKCS #10, RFC 2986). Structure only: no signature is checked or made here.
- `deflate` – raw deflate (RFC 1951): compressing, and inflating with a limit of the output.
- `log` – the event log of a space: device names, hybrid logical clocks, events of any kind, merging by union, the
  agreed order, the state, chains per device; checkpoints of a log – a Merkle tree over its events with inclusion
  proofs, and the ends of the devices' chains ([KPR 0013](https://github.com/kernoid/kernoid/blob/main/kpr/0013-signed-events.md)). Until 0.8.6 the crate `kernoid-log`.
- `xml` – a strict XML reader, kernoid's own, written from XML 1.0 (Fifth Edition) and Namespaces in XML 1.0 – a pull reader with namespaces resolved, attribute values and line ends normalized, positions for errors; it refuses DTDs, entities other than the five predefined ones, processing instructions other than the XML declaration, encodings other than UTF-8 and everything beyond the limits its caller gives. And `escape` for text and attribute values. No further dependencies.

Part of kernoid's foundation ([KPR 0010](https://github.com/kernoid/kernoid/blob/main/kpr/0010-foundation.md)):
end-to-end encrypted spaces that kernoid and programs built on it keep data in. In kernoid's kit: MIT
([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
