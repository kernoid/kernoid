<!-- SPDX-License-Identifier: MIT -->
# Test data of kernoid-proof

- `object.txt` – an object to stamp; `request.tsq` – the request for it as OpenSSL writes it
  (`openssl ts -query -data object.txt -sha256 -cert`), nonce `B609D0B1C627EE94`. `../tokens.rs` checks that
  kernoid-proof writes the same bytes.

No data of public TSAs is kept: tokens, chains, CRLs and OCSP responses of the tests come from the TSA of the tests
(`../support`). kernoid-proof was tried against the TSAs and OCSP responders of DigiCert, Sectigo and FreeTSA on
2026-12-19, without keeping their replies.
