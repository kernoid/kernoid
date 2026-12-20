<!-- SPDX-License-Identifier: MIT -->
# kernoid-proof

Evidence packages and RFC 3161 time stamps for [kernoid](https://kernoid.dev)'s signed events
([KPR 0015](https://github.com/kernoid/kernoid/blob/main/kpr/0015-evidence.md)).

- **Time stamps** after RFC 3161 with the profile of RFC 5816, over a signed checkpoint or head of `kernoid-base`'s `log`:
  the request, the reply and every check of the token – the signed attributes, the signature, the TSA's certificate
  and its chain to trust anchors the verifier names, revocation data carried with it. The TSA is the operator's
  choice; none is preset. Requests go through a `Transport` the caller gives.
- **Evidence packages** (`.kproof`, canonical JSON): signed events, checkpoints, heads, inclusion proofs, time
  stamps, attachments and claims – checked offline by `verify(&package, &trust, now)`, a pure function whose report
  says which facts hold and what each rests on.
- RFC 3161 is kernoid's own, written from RFC 3161 and RFC 5816; the checks of certificates, CMS and OCSP under it
  are [kernoid-crypt](../crypt)'s (feature `pki`), on kernoid-codec's DER and X.509 structures; signatures and hashes
  through aws-lc-rs.

The program of the same name checks a package:

```sh
cargo install kernoid-proof
kernoid-proof verify package.kproof --trust-key sha256:… --trust-tsa tsa-root.pem
kernoid-proof show package.kproof
```

MIT licensed.
