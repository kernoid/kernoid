<!-- SPDX-License-Identifier: MIT -->
# Test data of kernoid-proof

Fetched on 2026-12-19 for the tests in `../tokens.rs` – public data of the TSAs, kept byte for byte as they came:

- `object.txt` – the object stamped; `request.tsq` – the request for it, written by OpenSSL
  (`openssl ts -query -data object.txt -sha256 -cert`), nonce `B609D0B1C627EE94`.
- `freetsa.tsr` (https://freetsa.org/tsr), `digicert.tsr` (http://timestamp.digicert.com), `sectigo.tsr`
  (http://timestamp.sectigo.com) – their replies to that request.
- The roots their chains end in, DER: `freetsa-root.der` (https://freetsa.org/files/cacert.pem),
  `digicert-root-g4.der` (DigiCert Trusted Root G4), `sectigo-root-r46.der` (Sectigo Public Time Stamping Root R46)
  and `usertrust-rsa.der` (USERTrust RSA Certification Authority, which cross-signs R46) – the last three as macOS's
  system root store holds them.

The tokens carry the TSAs' certificates; they are the TSAs' public data, not kernoid's. OPEN: whether REUSE should
name them apart from the kit's MIT annotation.
