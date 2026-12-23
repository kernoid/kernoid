<!-- SPDX-License-Identifier: MIT -->
# kernoid-crypt

End-to-end encryption of a space (feature `spaces`, on by default): hybrid keys (`pq`: Ed25519 with ML-DSA-65, X25519
with ML-KEM-768); streams with their roster, keys, records, links and signed requests to a relay (`stream`,
[KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)); events signed on their own, readable in
plain text (`signed`, [KPR 0013](https://github.com/kernoid/kernoid/blob/main/kpr/0013-signed-events.md)); recovery
codes. The labels of key derivation are a `Domain`: kernoid's own is `Domain::KERNOID`; a program passes its own, so
that its keys open nothing of another program's. The records and originals of streams and what is sealed to a hybrid key
are sealed through `seal` (below), the nonce kept in a field of its own where the format has one; `tests/sealed.rs` pins
what 0.8.6 sealed. A crate that needs only the other features turns the default off (`default-features = false`) and
builds neither ML-KEM, ML-DSA, Ed25519 nor X25519.

## Sealing (feature `seal`)

kernoid's one sealing with a symmetric key, in `kernoid_crypt::seal`: XChaCha20-Poly1305 for one message – `seal` and
`open`, a random nonce of 24 bytes, the ciphertext and its tag, bound to associated data that says what and whose it
is – and the STREAM construction of Hoang, Reyhanitabar, Rogaway and Vizár (2015) over the same AEAD for content in
segments, each with its own tag (`seal::chunks`: segment by segment, or a message held whole); `seal_detached` and
`open_detached` keep the nonce apart. kernoid's server seals its content and secrets with it (kernoid-store),
[kernoid-privacy](../privacy) its erasable payloads, [kernoid-spaces](../spaces) a device's store of vaults, and the
spaces (`spaces`) their records, originals and seals to hybrid keys. The formats around the sealed bytes are theirs; tests pin
what they sealed before. Tested with XChaCha20-Poly1305's vector of draft-irtf-cfrg-xchacha-03 and with what it refuses.

## The system's key store (feature `keystore`)

`kernoid_crypt::keystore::{get, set, delete}` keep secrets by a service and an account in the system's key store – the
Keychain on macOS and iOS, the Credential Manager on Windows, the Secret Service over D-Bus elsewhere (kernoid's own
client). For a program that wants nothing else:

```toml
kernoid-crypt = { version = "0.10", default-features = false, features = ["keystore"] }
```

```rust
kernoid_crypt::keystore::set("my-app", "login", token.as_bytes())?;
let kept = kernoid_crypt::keystore::get("my-app", "login")?; // None when nothing is kept
kernoid_crypt::keystore::delete("my-app", "login")?;
```

The calls block, and the system may ask the person first. Android's Keystore is reached from Java, not from here: there
the functions answer with an error. The Windows part is the crate's only unsafe code; without the feature it is forbidden.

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
around it – finding keys, publishing them, the copies kept by the server – is in `kernoid-client`.
Until 0.8.6 this was the crate `kernoid-e2e`.

## Checking X.509 (feature `pki`)

`kernoid_crypt::pki` checks certificates as kernoid takes them – kernoid's own, written from RFC 5280, RFC 5652,
RFC 5035, RFC 6960 and RFC 8954, on [kernoid-codec](../codec)'s DER and X.509 structures, signatures and hashes
through aws-lc-rs:

- **Certificates and CRLs** (`x509`): version 3, the extensions it understands, chains to anchors the caller gives,
  RSA PKCS #1/PSS (2048 bits at least) and ECDSA P-256/P-384 with SHA-2 – nothing weaker; names compared as their
  encodings.
- **OCSP** (`ocsp`, RFC 6960): requests with a nonce, responses of the issuer or its delegated responder, `fetch`
  through the caller's `Transport` – the crate has no HTTP client.
- **CMS** (`cms`): `SignedData` of one signer with signed attributes, the signer named by `signingCertificateV2`.
- **TLS servers' certificates** (`tls`): a profile of its own beside `x509`'s, which stays as strict as it is –
  chains as servers on the Internet send them, checked by RFC 5280 to an anchor the caller vouches for (a name and a
  key, with the name constraints of its certificate; not checked as a CA by itself): RSA, ECDSA on P-256, P-384 and
  P-521, Ed25519; `serverAuth` where purposes are named; name constraints of DNS names, addresses, IP addresses and
  directory names honoured; host names as RFC 6125 and RFC 9525 have them (`dNSName` only, wildcards of one label).
  DANE in `kernoid-smtp` checks chains with it.

- **Issuing** (`issue`): keys (ECDSA P-256/P-384, RSA 2048, Ed25519; PKCS #8), self-signed and CA-signed
  certificates and PKCS #10 requests – what kernoid makes itself: its SAML key, ACME's requests, the CAs and keys of
  digital credentials, certificates for tests. It builds, never checks; the same key, serial and input give the same
  bytes.

kernoid-proof's RFC 3161 time stamps and kernoid-credentials' trust anchors use it. With `jose` or `cose` as well, a
certificate's key is a JOSE key (`jose::PublicKey::from_certificate`, `from_spki`, `to_spki`), and `verify_fixed`
checks RSA or ECDSA signatures whose hash is named apart from the key, as XML Signature names them. Without the
feature, aws-lc-rs is not built.
## Further procedures

Each behind its own feature, so that the relay and `kernoid-spaces` build none of them:

- **`ece`** – Web Push's message encryption (RFC 8291) in RFC 8188's `aes128gcm` content coding, both directions: a
  server encrypts for a device (`ece::encrypt`), the device decrypts with its P-256 key and authentication secret
  (`ece::decrypt`, `EcdhKey`); the content coding alone is `ece::aes128gcm`. Through aws-lc-rs; tested against the
  RFCs' examples.
- **`password`** – password hashing with Argon2id as PHC strings (`password::hash`, `verify`, `needs_rehash`), keys derived from a passphrase (`password::derive`) and the
  costs kernoid uses (`Cost::LOGIN`, `Cost::PROTECTED_KEY` – the cost of the OpenPGP protected copies).
- **`otp`** – one-time passwords: HOTP (RFC 4226) and TOTP (RFC 6238) with HMAC-SHA-1, -SHA-256 or -SHA-512
  (`otp::hotp`, `otp::Totp`); tested against the RFCs' vectors.
- **`secret`** – what every service repeats: random bytes (`secret::fill`, `random`) and bearer tokens of 256 bits in
  base64url (`token`, `token_of`), the SHA-256 a secret is stored and found by (`lookup_hash`), comparing in time
  that depends on the length only (`eq`), HMAC-SHA-256 as a keyed hash (`keyed`), and numbers and codes a person
  types drawn without bias (`below`, `code`). The form around a token – a prefix, an id, groups – and what a hash is
  bound to are the caller's. Tested against FIPS 180-2 and RFC 4231.
- **`pkce`** – PKCE with `S256` (RFC 7636): `pkce::verifier`, `challenge`, `valid` and `verify` (constant time) – for
  kernoid's provider, its clients and kernoid-auth; tested against the RFC's example.
- **`webhook`** – the signatures of webhooks, *Standard Webhooks* 1.0.0 `v1` (`webhook::Secret`, `signatures`, `verify`):
  for kernoid, which sends them, and for receivers in Rust; tested against the specification's example.

The OpenPGP feature also gives the Web Key Directory's hash of a local part (`openpgp::wkd_hash`: SHA-1, z-base-32 by
[kernoid-codec](../codec)), tested against the draft's example.
## JOSE and COSE (features `jose`, `cose`)

kernoid's one JOSE (`kernoid_crypt::jose`) and COSE (`kernoid_crypt::cose`), written from the RFCs and tested with
their vectors: JWS compact and flattened, JWK and JWK Sets with thumbprints (RFC 7515, 7517, 7638, 8037), JWT claims
checked against the caller's time and leeway (`jose::jwt`, no clock of its own), JWE with ECDH-ES and AES-GCM, and
COSE_Sign1 and COSE_Key (RFC 9052, 9053) on [kernoid-codec](../codec)'s `cbor`. RS, PS, ES, EdDSA and HS, every
signature through [aws-lc-rs](https://github.com/aws/aws-lc-rs). Strict: `none` is never accepted, an unknown `crit`
is refused, the algorithm comes from what the caller expects and what the key fits – never from the header alone –,
elliptic-curve points are checked to lie on their curve, keys with private members are refused. Part of kernoid's
external audit before 1.0.

Part of kernoid's foundation ([KPR 0012](https://github.com/kernoid/kernoid/blob/main/kpr/0012-streams.md)):
end-to-end encrypted spaces that kernoid and programs built on it keep data in. In kernoid's kit: MIT
([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is AGPL-3.0.
