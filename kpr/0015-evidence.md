<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0015 – Evidence packages and timestamps

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines two things. A **timestamp** is a token of a Time-Stamping Authority (RFC 3161) over a signed
checkpoint or head of a log (KPR 0013); it dates every event the checkpoint covers. An **evidence package** is one
file that carries signed events together with everything needed to check them – keys, checkpoints, inclusion proofs,
timestamps, revocation data, attachments – so that a third party can verify them offline, without a server and
without the keys of any space. Both are built by the kit crate `kernoid-proof` (MIT), which also ships a program of the
same name.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- **Checkpoint**, **head**, **signed event**, **domain**: as in KPR 0013.
- **TSA**: a Time-Stamping Authority after RFC 3161.
- **Target**: the bytes a timestamp is about. The **target hash** is SHA-256 over them.
- **Verifier**: whoever checks a package; only the verifier decides what is trusted.

## 1. Timestamps

### 1.1 What is stamped

The target is the canonical encoding (RFC 8785) of a signed checkpoint or signed head event as a whole – the object of
`type` `signed`, including its signature – so that the stamp dates the signature too. The target hash
(`kernoid_proof::target_hash`) is SHA-256 over those bytes; it is not the event's identity. A package MAY also stamp an
attachment; the target hash is then the attachment's `hash`.

A stamp of a checkpoint dates every event it covers: an event's inclusion proof (RFC 9162) leads to the stamped root,
so the event existed no later than the stamp's time – whoever signed the checkpoint. Whether the signer is trusted is a
separate fact.

### 1.2 The request

A request is a `TimeStampReq` (RFC 3161, 2.4.1):

- `version` 1;
- `messageImprint` with SHA-256 over the target, the algorithm identifier written with NULL parameters;
- `nonce`: 64 random bits;
- `certReq` true;
- `reqPolicy` only if the TSA's configuration names a policy.

It is sent with HTTP `POST` as `application/timestamp-query` and answered as `application/timestamp-reply` (RFC 3161,
3.4). The crate has no HTTP client: the caller passes a `Transport`.

### 1.3 Checking a reply

A reply MUST pass every one of these checks; otherwise it is refused.

1. `status` is granted (0) or granted with modifications (1).
2. The token is a CMS `SignedData` (RFC 5652), version 3, of content type `id-ct-TSTInfo`, with exactly one signer.
   The signer is identified by issuer and serial number or by subject key identifier, and MUST name the same
   certificate as the signed attributes.
3. `TSTInfo`'s imprint equals the request's (algorithm and hash; the algorithm's parameters MAY be absent or NULL),
   its nonce equals the request's, and its policy equals the configured one if one is configured.
4. The signed attributes are in DER order, each present once with one value, and hold `content-type`,
   `message-digest` (the digest of the encapsulated `TSTInfo`) and `signingCertificateV2` (RFC 5035; `ESSCertIDv2`
   without a written default) or `signingCertificate`. With `signingCertificate`, SHA-1 only identifies the
   certificate; it is never used to sign.
5. The signature verifies with the certificate's key. Allowed: RSA (PKCS #1 v1.5 or PSS) or ECDSA (P-256, P-384) with
   SHA-256, SHA-384 or SHA-512. The signature algorithm `rsaEncryption` or `id-ecPublicKey` stands for the digest
   algorithm's hash; a combined algorithm MUST name the same hash. Any other algorithm is refused, not ignored.
6. The TSA's certificate is version 3, has the extended key usage `id-kp-timeStamping` alone and marked critical
   (RFC 3161, 2.3), is not a CA, has a key usage – if any – with `digitalSignature` or `nonRepudiation`, and was valid
   at `genTime`.
7. A chain of at most 8 certificates below the anchor leads to a trust anchor the verifier names. Anchors are
   certificates; every CA certificate of the chain, the anchor included, has `basicConstraints` CA and `keyCertSign`
   and was valid at `genTime`. If several chains exist, the first that holds counts.

Unknown critical extensions in any certificate are refused. Certificate policies are read as "any policy". Name
constraints are not processed; a critical name constraints extension is refused. Names in a chain are compared by
their encodings.

### 1.4 Revocation

For every certificate of the chain except the anchor, the package MUST carry a CRL signed by its issuer or an OCSP
response (RFC 6960) about it; otherwise the report says "revocation not checked" for that stamp.

- An OCSP response counts when its issuer signed it, or a responder the issuer delegated to: a certificate the issuer
  issued directly, with `id-kp-OCSPSigning`, not a CA, valid when the response was produced, and named by the response
  by name or key hash. Responses are read strictly: DER, a `BasicOCSPResponse`, no unknown critical extension. The
  status `unknown` counts for nothing.
- A `CertID` MAY use SHA-1 or SHA-2; it only identifies. Requests (`ocsp::fetch`, through the caller's `Transport`) use
  SHA-1 (RFC 5019) and a nonce (RFC 8954). A response MAY omit the nonce (a pre-produced response) but MUST NOT change
  it.
- When several sources speak about a certificate, any revocation counts, and the report gives the latest time of the
  information.
- A revocation at or before `genTime` refuses the stamp. A later revocation with the reason `affiliationChanged`,
  `superseded` or `cessationOfOperation` leaves the stamp standing and is reported as "revoked only at". Any other
  reason, or none, refuses the stamp: a compromised key may have signed anything at any time.

### 1.5 Time

`genTime` plus the stated accuracy is the time by which the target is shown to have existed. A stamp later than the
caller's `now` is refused. Certificates are checked at `genTime`; the report is made at the caller's `now`. Neither
reads the system clock: the crate has its own time type (`Time`, UTC, nanoseconds), and `Time::now()` is offered for
callers.

### 1.6 Keeping the token

A token is kept as an event of kind `kernoid_timestamp` of the device that asked for it, in the log it dates:

```json
{"target": "sha256:…", "tsa": "<name>", "token": "<base64url of the DER>"}
```

`stamp_signed(&tsa, name, &signed, &transport) -> Stamp` requests and checks a stamp of a signed checkpoint or head;
`Stamp::payload()` is the event's payload. Every device of a space then has the token.

### 1.7 Providers

TSAs are configured by whoever operates: a server's `[timestamps]` section lists TSAs (URL, trust anchor, optional
policy and credentials); a program has its own setting. **No provider is preset.** Several MAY be named and asked in
turn, or all of them for one object. A server sends requests only over HTTPS to public addresses.

A qualified TSA answers in the same format; whether a token is qualified is a question of the provider and of trust
lists, not of this format.

## 2. The evidence package

### 2.1 Format

One file of canonical JSON (RFC 8785), media type `application/vnd.kernoid.proof+json`, extension `.kproof`:

```json
{
  "type": "kernoid-proof",
  "version": 1,
  "domain": "<the program's domain>",
  "keys": [{"id": "sha256:…", "verifying": "<base64url>", "label": "<optional, not trusted>"}],
  "events": ["<signed events, canonical>"],
  "checkpoints": ["<signed checkpoint events>"],
  "heads": ["<signed head events>"],
  "inclusions": [{"event": "sha256:…", "checkpoint": "sha256:…", "index": 41, "path": ["sha256:…"]}],
  "timestamps": [{"target": "sha256:…", "token": "<base64url DER>",
                  "certificates": ["<base64url DER>"], "revocation": ["<base64url DER>"]}],
  "attachments": [{"hash": "sha256:…", "name": "<optional>", "bytes": "<base64url>"}],
  "claims": [{"kind": "<program's>", "about": "sha256:…", "text": "<what the program asserts>"}]
}
```

- `keys` identify the signers' hybrid verifying keys. Carrying a key makes it known, not trusted.
- `events` are signed events (KPR 0013) – only those the package is about, not a whole log.
- `checkpoints` and `inclusions` show that events belong to a log of a given size and root; `heads` show what a device
  had at a time. Heads count as checkpoints for inclusions. An inclusion names events and checkpoints by their
  identities.
- `timestamps` carry the token, the certificates of its chain and the revocation data (CRLs or OCSP responses) fetched
  when it was stamped. `target` is a target hash (section 1.1).
- `attachments` carry content an event refers to by hash, when the package should hold it.
- `claims` state what a program says the package shows ("approved by two maintainers", "access held at that time",
  KPR 0016). The package checks only that a claim names something in it; the meaning is the program's.

Rules:

- Every member MUST be present, also when its list is empty. Members besides these are refused.
- `version` changes with any change of meaning.
- The format has no size limit. A reader takes up to 256 MiB unless told to take more (`Package::read_up_to`; the
  program's `--max-size`).
- Reading checks the form, including that checkpoints and heads are of their kinds. The builder checks that the parts
  fit together and refuses what does not (an inclusion of an event not in the package, a timestamp of an object not in
  it). `verify` checks everything again: a package changed after building is reported, never trusted.

### 2.2 DER

DER from a TSA or a package is read strictly: definite lengths only, minimal lengths and integers, no trailing bytes,
nesting and sizes bounded. What DER does not allow is refused, so that one object has one encoding.

## 3. Verification

`kernoid_proof::verify(package, &Trust, now) -> Report` is a pure function: no network, no clock but `now`.

**Trust is the verifier's.** `Trust` names the signers' keys it accepts – by id, or by a rule `Fn(key, event) -> bool`
(for example a roster that says who may sign what) –, the TSAs' trust anchors and the domain. Nothing is trusted
because it is in the package. A package of another domain is reported, and its signatures fail.

What is checked: every signature (hybrid: both halves, under the domain); every inclusion path against its
checkpoint's root (RFC 9162); every timestamp after section 1 against its target; every claim's reference; every
attachment's hash.

The report lists each established fact with what it rests on, and each failure with its reason:

| Fact | Meaning |
|---|---|
| `Signed` | event E was signed by key K (and whether K is trusted) |
| `InLog` | E is in the log of checkpoint C (count, root) |
| `Stamped` | C existed no later than T, according to TSA S, whose chain ends in anchor A |
| `ExistedBy` | therefore E existed no later than T |
| `Attachment` | an attachment's bytes match its hash |
| `Claim` | a claim names something in the package |

A package with a failure is not invalid as a whole: the report says which facts hold. A program states what it needs
with `Report::requires`, taking `Need::Signed`, `Need::InLog`, `Need::ExistedBy` and `Need::NoFailure`.

## 4. The program `kernoid-proof`

- `kernoid-proof verify <file> [--trust-key <id>]… [--trust-tsa <certificate>]… [--domain <d>] [--at <RFC 3339>]
  [--lang de|en] [--max-size <bytes>]` prints the report in plain words. `--domain` defaults to the package's,
  `--at` to the system clock.
- Exit status: 0 when nothing failed and every event of `events` was signed by a trusted key; 1 otherwise; 2 when it
  cannot run.
- `kernoid-proof show <file>` lists the content.

The program is a binary of the crate and needs nothing else.

## 5. Interface

The checks of certificates under a timestamp are `kernoid-crypt`'s (kit, MIT; feature `pki`), shared with other
users of X.509 such as digital credentials (KPR 0022):

```rust
// kernoid_crypt::pki
pub mod x509;       // certificates and CRLs: names, validity, keys, extensions, chains to given anchors
pub mod cms;        // SignedData with one signer and signed attributes
pub mod ocsp;       // RFC 6960 requests and responses
pub use kernoid_codec::{der, time};   // DER reading and writing, the times it carries

pub trait Transport { fn post(&self, url: &str, media_type: &str, body: &[u8]) -> Result<Vec<u8>, TransportError>; }
```

`kernoid-proof` (kit, MIT), on `kernoid-base` (with `log`) and `kernoid-crypt` (with `pki`):

```rust
pub mod tsp;        // RFC 3161: TimeStampReq, TimeStampResp, TSTInfo; request, check

pub struct Tsa { pub url: String, pub anchors: Vec<Certificate>, pub policy: Option<Oid> }
pub fn stamp_signed(tsa: &Tsa, name: &str, signed: &Signed, transport: &dyn Transport) -> Result<Stamp, StampError>;
pub fn target_hash(signed: &Signed) -> Sha256Hash;

pub struct Package { /* section 2 */ }
impl Package {
    pub fn builder(domain: Domain) -> PackageBuilder;
    pub fn read(bytes: &[u8]) -> Result<Package, FormatError>;
    pub fn read_up_to(bytes: &[u8], max: usize) -> Result<Package, FormatError>;
    pub fn to_canonical(&self) -> Vec<u8>;
}
pub fn verify(package: &Package, trust: &Trust, now: Time) -> Report;
```

The builder takes events, checkpoints with their inclusion proofs (`Checkpoint::prove`), heads, timestamps (read from
`kernoid_timestamp` events), attachments and claims. Signatures and hashes are computed only through aws-lc-rs.

## 6. Out of scope

- Signatures of documents (PAdES, XAdES, CAdES) and their long-term validation. They MAY use `der`, `x509` and `tsp`.
- Exports in a program's own format; a program MAY put one into a package as an attachment.

## Security considerations

- The DER reader is attack surface: everything it reads comes from outside. It refuses indefinite and non-minimal
  lengths, non-minimal integers, wrong tags, truncation, nesting past its bound and oversized lengths.
- Only the algorithms of section 1.3 are accepted; a token with another is refused.
- Certificates are checked at `genTime`, the report at the caller's `now`; the crate never reads the system clock.
- Trust anchors and trusted keys come from the verifier, never from the package or from a TSA's reply.
- A package changed after it was built is detected by `verify`; nothing in it is trusted because it is there.

## Open questions

- Renewing evidence before a TSA's algorithms or keys weaken – re-stamping earlier stamps as in RFC 4998.
- Qualified timestamps: reading trust lists; choice of provider.
- Registering `application/vnd.kernoid.proof+json` with IANA.
- Whether chains ever need the name matching of RFC 5280, 7.1 instead of comparing encodings.
- Helpers in streams (KPR 0012) that stamp a checkpoint or head and keep the token; until then a program appends
  `Stamp::payload()` itself.
- Fuzzing of `der`, `x509`, `cms`, `ocsp` and `Package::read`.

## References

- RFC 2119, RFC 8174 – key words.
- RFC 3161 – Time-Stamp Protocol; RFC 5816 – ESSCertIDv2 update for RFC 3161.
- RFC 5035 – ESS update: adding CertID algorithm agility.
- RFC 5280 – X.509 certificate and CRL profile.
- RFC 5652 – Cryptographic Message Syntax.
- RFC 6960 – OCSP; RFC 5019 – lightweight OCSP profile; RFC 8954 – OCSP nonce extension.
- RFC 8785 – JSON Canonicalization Scheme.
- RFC 9162 – Certificate Transparency 2.0 (Merkle inclusion proofs).
- RFC 4998 – Evidence Record Syntax.
- ITU-T X.690 – ASN.1 encoding rules (BER, CER, DER).
- KPR 0012 – Streams; KPR 0013 – Signed events, checkpoints and heads; KPR 0016 – Access; KPR 0020 – Privacy.
