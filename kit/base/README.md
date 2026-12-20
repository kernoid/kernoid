<!-- SPDX-License-Identifier: MIT -->
# kernoid-base

The base of kernoid's foundation: the canonical encoding of JSON (RFC 8785, restricted to what the foundation uses), hashes `sha256:…`, identities of spaces, bytes in base64url, root objects with their type. No I/O.

With a feature, the strict XML reader kernoid's parts share:

- `xml` – a strict XML reader, kernoid's own, written from XML 1.0 (Fifth Edition) and Namespaces in XML 1.0 – a pull reader with namespaces resolved, attribute values and line ends normalized, positions for errors; it refuses DTDs, entities other than the five predefined ones, processing instructions other than the XML declaration, encodings other than UTF-8 and everything beyond the limits its caller gives. And `escape` for text and attribute values. No further dependencies.

Binary encodings – base64, DER, X.509, deflate, ZIP – are kernoid-codec's.

Part of kernoid's foundation ([KPR 0010](https://github.com/kernoid/kernoid/blob/main/kpr/0010-foundation.md)):
end-to-end encrypted spaces that kernoid and programs built on it keep data in. In kernoid's kit: MIT
([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
