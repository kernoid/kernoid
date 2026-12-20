<!-- SPDX-License-Identifier: MIT -->
# kernoid-codec

kernoid's one implementation of binary encodings – each a feature, each written from its standard, with its test
vectors where it has them:

- `base64` – bytes as text (RFC 4648): base16 (`hex`, lower case written, either case read), base32 (`base32`, with
  and without padding) and base64 and base64url (`base64`, with and without padding). Reading is strict: characters
  outside the alphabet, lengths no encoding gives, wrong padding and non-zero bits after the last byte are refused.
- `der` – DER (ITU-T X.690), read strictly (definite and shortest lengths, shortest integers, DER's times, no trailing
  bytes, nesting bounded, SETs in DER's order) and written; `time`, the points in time it carries.
- `ber` (with `der`) – BER as protocols such as LDAP send it: lengths in every definite form, indefinite lengths of
  constructed values where the caller allows them, integers and booleans as BER has them; written as DER.
- `x509` (with `der`, `base64`) – X.509 (RFC 5280): certificates, names, public keys, extensions, CRLs, read and
  written, and certification requests (PKCS #10, RFC 2986); PEM (RFC 7468) both ways. Structure only: no signature is
  checked or made here.
- `deflate` – raw deflate (RFC 1951): compressing, and inflating with a limit of the output.
- `zip` (with `deflate`) – ZIP archives (PKWARE's APPNOTE 6.3.10) with ZIP64: written as a stream, entries stored or
  deflated, and read whole to be checked.

The rule: no other DER, X.509, deflate, ZIP or base64 in kernoid's server or its kit – what needs one of them takes
it from here.

Part of kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is
AGPL-3.0.
