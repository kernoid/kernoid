<!-- SPDX-License-Identifier: MIT -->
# kernoid-crypt

End-to-end encryption of a space: members and their keys from a seed, the chain of space keys, the ordered member list, envelopes, signed requests to a relay, invitations, recovery codes; events signed on their own with hybrid keys – Ed25519 and ML-DSA-65 – readable in plain text ([KPR 0013](https://github.com/kernoid/kernoid/blob/main/kpr/0013-signed-events.md)). The labels of key derivation are a `Domain`: kernoid's own is `Domain::KERNOID`; a program passes its own, so that its keys open nothing of another program's.

## OpenPGP (feature `openpgp`)

The end-to-end encryption of kernoid's apps ([KPR 0006](https://github.com/kernoid/kernoid/blob/main/kpr/0006-end-to-end-encryption.md))
in `kernoid_crypt::openpgp` – OpenPGP through [rpgp](https://github.com/rpgp/rpgp), nothing of its own:

- **Keys** (`keys`): an account's OpenPGP key of one of two kinds – `pqc`, a v6 key with ML-DSA-65+Ed25519 and
  ML-KEM-768+X25519 (RFC 9980), or `compatible`, a v4 Curve25519 key for older software – and protected copies of its
  secret key (Argon2 with AES-256-OCB), unlocked with a recovery code or a passkey's PRF.
- **Messages** (`message`): encrypting to several recipients and signing, decrypting and verifying.
- **Mail** (`mime`, `compose`): PGP/MIME with header protection (RFC 9788) and the encrypted summary kernoid's apps
  show in lists; mail built and read in the client – read with [kernoid-mime](../mime), the server's parser.

Without the feature, neither rpgp nor kernoid-mime is built. With `openpgp-wasm` it builds the `Keyring` of kernoid's
web app (wasm-bindgen), which `scripts/build-wasm-e2e.sh` turns into `web/e2e/dist` (`@kernoid/e2e`). The protocol
around it – finding keys, publishing them, the copies kept by the server – is in `kernoid-client`. Until 0.8.6 this was
the crate `kernoid-e2e`.

## JOSE and COSE (features `jose`, `cose`)

kernoid's one JOSE (`kernoid_crypt::jose`) and COSE (`kernoid_crypt::cose`), written from the RFCs and tested with
their vectors: JWS compact and flattened, JWK and JWK Sets with thumbprints (RFC 7515, 7517, 7638, 8037), JWT claims
checked against the caller's time and leeway (`jose::jwt`, no clock of its own), JWE with ECDH-ES and AES-GCM, and
COSE_Sign1 and COSE_Key (RFC 9052, 9053) on [kernoid-codec](../codec)'s `cbor`. RS, PS, ES, EdDSA and HS, every
signature through [aws-lc-rs](https://github.com/aws/aws-lc-rs). Strict: `none` is never accepted, an unknown `crit`
is refused, the algorithm comes from what the caller expects and what the key fits – never from the header alone –,
elliptic-curve points are checked to lie on their curve, keys with private members are refused. Part of kernoid's
external audit before 1.0.

Part of kernoid's foundation ([KPR 0010](https://github.com/kernoid/kernoid/blob/main/kpr/0010-foundation.md)):
end-to-end encrypted spaces that kernoid and programs built on it keep data in. In kernoid's kit: MIT
([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
