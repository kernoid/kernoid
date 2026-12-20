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

## Further procedures

Each behind its own feature, so that the relay and `kernoid-spaces` build none of them:

- **`ece`** – Web Push's message encryption (RFC 8291) in RFC 8188's `aes128gcm` content coding, both directions: a
  server encrypts for a device (`ece::encrypt`), the device decrypts with its P-256 key and authentication secret
  (`ece::decrypt`, `EcdhKey`); the content coding alone is `ece::aes128gcm`. Through aws-lc-rs; tested against the
  RFCs' examples.
- **`password`** – password hashing with Argon2id as PHC strings (`password::hash`, `verify`, `needs_rehash`) and the
  costs kernoid uses (`Cost::LOGIN`, `Cost::PROTECTED_KEY` – the cost of the OpenPGP protected copies).
- **`otp`** – one-time passwords: HOTP (RFC 4226) and TOTP (RFC 6238) with HMAC-SHA-1, -SHA-256 or -SHA-512
  (`otp::hotp`, `otp::Totp`); tested against the RFCs' vectors.

Part of kernoid's foundation ([KPR 0010](https://github.com/kernoid/kernoid/blob/main/kpr/0010-foundation.md)):
end-to-end encrypted spaces that kernoid and programs built on it keep data in. In kernoid's kit: MIT
([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
