<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR-0015 – Evidence packages and timestamps

- **Status:** accepted in discussion with the maintainer on 2026-12-19; implemented on 2026-12-19 in the kit crate
  `kernoid-proof` (steps 1–6 of section 9) – what was decided while building is section 11. Building block A of
  [0014](0014-building-blocks-for-programs.md).
- **Scope:** a time a third party attests for a checkpoint or a head ([0013](0013-signed-events.md)), and one file
  that carries signed events with everything needed to check them – offline, without kernoid and without the keys of
  any space. A kit crate, `kernoid-proof` (MIT), with a small program of the same name. Nothing that exists changes.

## 1. Why

[0013](0013-signed-events.md) made events signed and logs checkable. Two things are missing:

- **A time someone else attests.** A device sets its own clock; a hybrid logical clock orders events but proves no
  date. Whether a booking was made before a deadline, a document filed before a date or a release approved before a
  deployment needs a time that does not come from the writer.
- **Something to hand over.** Auditors, courts, tax inspectors, the users of a repository check without kernoid and
  without a space's keys. Today each program would write its own export.

Who needs it (survey of 2026-12-19, [0014](0014-building-blocks-for-programs.md), 1): aktujo asks for RFC 3161 time
stamps (its RFC 0010); plektaro's signed approvals must be checkable after `git clone` (its RFC 0001, built on
[0013](0013-signed-events.md)); librotenado and spezado keep an audit trail of bookings and export it. kernoid itself
uses the package for the manifest of an export ([0020](0020-privacy.md)) and for proofs of access
([0016](0016-access.md)).

## 2. Timestamps

A **timestamp** is a token of a Time-Stamping Authority (TSA) after RFC 3161 – with the profile of RFC 5816 (ESSCertIDv2,
so SHA-2 for the signer's certificate) – over the hash of one object:

- **What is stamped:** the canonical bytes of a signed checkpoint or head event ([0013](0013-signed-events.md),
  7: an event of kind `kernoid_checkpoint` or `kernoid_head`, signed). The message imprint is SHA-256 over
  those bytes. Stamping a checkpoint dates every event it covers: an event is shown to have existed no later than the
  stamp's time by its inclusion proof in the checkpoint ([0013](0013-signed-events.md), 3).
- **The request** (RFC 3161, 2.4.1): version 1, the imprint with SHA-256, a random nonce of 64 bits, `certReq` true,
  a policy only if the provider requires one. Sent with HTTP `POST` as `application/timestamp-query`, answered as
  `application/timestamp-reply` (RFC 3161, 3.4).
- **Checking the reply**, all of these or it is refused:
  1. `status` is granted (0) or granted with modifications (1);
  2. the token is a CMS `SignedData` (RFC 5652) of content type `id-ct-TSTInfo`, with one signer;
  3. `TSTInfo`'s imprint is the request's (algorithm and hash), its nonce the request's, its policy the one asked
     for if one was;
  4. the signed attributes hold `content-type`, `message-digest` (the digest of the encapsulated `TSTInfo`) and
     `signingCertificateV2` (or `signingCertificate`, then with SHA-1 only to identify the certificate, never to
     sign) naming the signer's certificate;
  5. the signature verifies with the certificate's key – RSA (PKCS #1 v1.5 or PSS) or ECDSA (P-256, P-384) with
     SHA-256, -384 or -512, through aws-lc-rs; nothing weaker;
  6. the certificate has the extended key usage `id-kp-timeStamping`, and only that, marked critical (RFC 3161,
     2.3); it was valid at `genTime`;
  7. its chain leads to a trust anchor the **verifier** names (section 4), each CA certificate with
     `basicConstraints` CA and `keyCertSign`, each valid at `genTime`.
- **Revocation:** a token is checked against revocation data the package carries (CRLs or OCSP responses fetched
  when it was stamped, section 3); kernoid-proof has no HTTP client – `ocsp::fetch` asks a responder through the
  caller's `Transport`, as `stamp` asks a TSA. Both CRLs and OCSP responses are read (section 11). **OPEN:** renewing
  evidence before a TSA's
  algorithms or keys weaken – re-stamping the earlier stamps, as RFC 4998 (Evidence Record Syntax) does it – comes
  in a second step.
- **Kept with the log:** the token becomes an event of kind `kernoid_timestamp` of the device that asked for it, in
  the log it dates (as checkpoints and heads go into theirs, [0013](0013-signed-events.md), 8):
  `{"target": "sha256:…", "tsa": "<name>", "token": "<base64url of the DER>"}`. Every device of a space then has it.
- **Providers:** configured by whoever operates – kernoid's `[timestamps]` section with a list of TSAs (URL, trust
  anchor, optional policy and credentials), a program's own setting otherwise. **None is preset**, as push relays are
  not ([0007](0007-push-notifications.md), 1). Several may be named and asked in turn, or all of them for one object.
  kernoid asks only through `kernoid_oidc::outbound` (HTTPS, public addresses); the kit takes the transport as a
  trait, so that a device uses its HTTP client and a test a recording.
- **Qualified timestamps:** a qualified TSA answers in the same format; whether a token is qualified is a question of
  the provider and of trust lists, not of this format. **OPEN:** reading trust lists, and which provider – costs.

## 3. The evidence package

One file, canonical JSON (RFC 8785, `kernoid-base`), media type `application/vnd.kernoid.proof+json`, extension
`.kproof`:

```json
{
  "type": "kernoid-proof",
  "version": 1,
  "domain": "<the program's Domain>",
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

- `keys` identify the signers' hybrid verifying keys; carrying a key makes it known, not trusted (section 4).
- `events` are signed events ([0013](0013-signed-events.md), 2) – not every event of a log, only what the package is
  about. `checkpoints` and `inclusions` show that they belong to a log of a given size and root; `heads` what a device
  had at a time.
- `attachments` carry content an event refers to by hash (an original, a document), when the package should hold it;
  otherwise only the hash is in the event.
- `claims` are what a program says the package shows – "approved by two maintainers", "access held at that time"
  ([0016](0016-access.md)). kernoid-proof checks that a claim names something in the package; what it means is the
  program's.
- **Members besides these are refused**, as in a signed event ([0013](0013-signed-events.md), 7). `version` changes
  with any change of meaning.
- **Size:** a package lists what it proves, not a whole log. The format has no limit; a reader takes up to 256 MiB
  unless it is told to take more (`Package::read_up_to`, the program's `--max-size`) – maintainer, 2026-12-19.

## 4. Checking

`kernoid_proof::verify(package, &Trust, now) -> Report` is a pure function: no network, no clock but the one the caller
passes.

- **Trust is the verifier's.** `Trust` names the signers' keys it accepts (by id, or a roster or rule set of the
  program that says who may sign what) and the TSAs' trust anchors. Nothing in the package is trusted because it is
  in the package.
- **What is checked:** every signature (hybrid: both halves, under the package's domain); every inclusion path against
  its checkpoint's root (RFC 9162); every timestamp after section 2 against its target; every claim's reference;
  every attachment's hash.
- **The report** lists what is established, each fact with what it rests on:
  - *event E was signed by key K* (and whether K is trusted);
  - *E is in the log of checkpoint C (count, root)*;
  - *C existed no later than T*, according to TSA S, whose chain ends in anchor A;
  - *so E existed no later than T*;

  and what failed, each with its reason. A package with a failure is not "invalid" as a whole: the report says which
  facts hold. A program decides which facts it needs (`Report::requires`).
- **The program `kernoid-proof`:** `kernoid-proof verify <file> [--trust-key <id>]… [--trust-tsa <certificate>]…`
  prints the report in plain words (de/en) and exits non-zero when a required fact is missing;
  `kernoid-proof show <file>` lists the content. Built from the kit, installable with `cargo install kernoid-proof`,
  without the rest of kernoid. Released with kernoid, the binaries attached to the release.

## 5. The crate

`kernoid-proof` (kit, MIT) on `kernoid-base`, `kernoid-log` and `kernoid-crypt`:

```rust
pub mod der;        // DER reading and writing – the subset X.509, CMS and RFC 3161 need
pub mod x509;       // certificates: names, validity, keys, extensions, chains to given anchors
pub mod cms;        // SignedData with one signer and signed attributes
pub mod tsp;        // RFC 3161: TimeStampReq, TimeStampResp, TSTInfo; request, check

pub trait Transport { fn post(&self, url: &str, media_type: &str, body: &[u8]) -> Result<Vec<u8>, TransportError>; }

pub struct Tsa { pub url: String, pub anchors: Vec<Certificate>, pub policy: Option<Oid> }
pub fn stamp(tsa: &Tsa, target: &[u8], transport: &dyn Transport) -> Result<Timestamp, StampError>;

pub struct Package { /* section 3 */ }
impl Package {
    pub fn builder(domain: Domain) -> PackageBuilder;
    pub fn read(bytes: &[u8]) -> Result<Package, FormatError>;
    pub fn to_canonical(&self) -> Vec<u8>;
}
pub fn verify(package: &Package, trust: &Trust, now: Time) -> Report;
```

(As built, section 11: the time is `kernoid_proof::Time`, since `Timestamp` is the token; a stamp of a checkpoint is
`stamp_signed(&tsa, name, &signed, &transport) -> Stamp`, whose `payload()` is the `kernoid_timestamp` event.)

A builder takes events, checkpoints with their inclusion proofs (`Checkpoint::prove`), heads, timestamps (read from
`kernoid_timestamp` events), attachments and claims, and refuses what does not fit together (an inclusion of an event
not in the package, a timestamp of an object not in it).

**Own code** ([0014](0014-building-blocks-for-programs.md), 2): DER, the parts of X.509 and CMS a timestamp needs and
RFC 3161 are written here from X.690, RFC 5280, RFC 5652, RFC 3161, RFC 5816 and RFC 5035 – no `der`, `x509-cert` or
`cms` crate. Signatures and hashes only through aws-lc-rs. The reader is strict: definite lengths only, minimal
encodings, no trailing bytes, nesting and sizes bounded – what DER does not allow is refused, so that one object has
one encoding.

**kernoid's own use:** `kernoid-server` stamps the checkpoints of what kernoid exports and proves (the manifest of an
export, [0020](0020-privacy.md)) when `[timestamps]` names a provider, as a job ([0018](0018-jobs.md)).
`kernoid-identity`'s certificates (`kernoid_identity::certificate`, today on x509-cert) may later move onto
`kernoid_proof::der`/`x509` – when that code is touched, by the rule of own code.

## 6. Security

- **The reader is attack surface:** DER from a TSA or from a package comes from outside. Tests of what it refuses:
  indefinite lengths, non-minimal lengths and integers, wrong tags, truncation, nesting past the bound, huge lengths;
  fuzzing of `der`, `x509`, `cms` and `Package::read` before 1.0.
- **Algorithm agility:** only the algorithms in section 2; a token with another is refused, not ignored.
- **Time:** a certificate is checked at the stamp's `genTime`, the package's report at the caller's `now`; neither
  takes the system clock itself.
- **Trust anchors** come from the verifier, never from the package or from a TSA's reply.
- Part of the external audit before 1.0 ([0014](0014-building-blocks-for-programs.md), 2).

## 7. Tests

- RFC 3161's structures against tokens of real TSAs, kept as test files with the certificates of their chains (the
  tokens are public data); a recording transport for requests.
- Every step of section 2's checks with a token that fails exactly that step.
- Packages built, read, written again byte for byte; every fact of the report and every failure.
- The program run against test packages; the report's wording in de and en.

## 8. Not part of this

- **Signatures of documents** (PAdES, XAdES, CAdES) and their long-term validation: aktujo's (its RFC 0010). They may
  use `kernoid_proof::der`, `x509` and `tsp`.
- **Exports in a program's format** (for tax audits, for instance): the program's; it may put such an export into a
  package as an attachment.
- **A timestamping service of falkOSS:** only when the means allow it, as with a push relay.

## 9. Implementation plan

1. `der` with its tests of what it refuses.
2. `x509` (reading, chains to given anchors) and `cms` (SignedData, one signer).
3. `tsp`: request, reply, check; tested against a TSA of the tests, without data of public TSAs (maintainer,
   2026-12-19) – tried by hand against DigiCert, Sectigo and FreeTSA.
4. `kernoid_timestamp` events and `Streams`/`Log` helpers to stamp a checkpoint or head and keep the token.
5. `Package`, builder, `verify`, `Report`.
6. The program `kernoid-proof`; CI builds and attaches it to releases.
7. kernoid's `[timestamps]` and its use for exports.

## 10. Open

- **OPEN:** renewing evidence (RFC 4998) before algorithms weaken (section 2).
- **OPEN:** qualified timestamps – trust lists, provider, costs (section 2).
- **OPEN:** the media type – registering `application/vnd.kernoid.proof+json` with IANA or not.
- **OPEN:** step 4's helpers in `Streams` (kernoid-spaces) – today a program appends `Stamp::payload()` with
  `Log::append` or writes it with `Streams::write`; step 6's release binaries in CI; step 7, kernoid's own
  `[timestamps]` and its use for exports ([0020](0020-privacy.md)).
- **OPEN:** names in a chain are compared as their encodings (section 11) – whether a TSA's chain ever needs RFC 5280,
  7.1's matching of differently encoded names.
- **OPEN:** fuzzing of `der`, `x509`, `cms` and `Package::read` (section 6), and the external audit.

## 11. Decided while building

The implementation (`kit/proof`, 2026-12-19) settled where this KPR was silent – each open to change before a release:

- **What is stamped is the signed object as a whole:** the canonical encoding of a signed checkpoint or head (`type`
  `signed`, with its signature), so that the stamp dates the signature too. A time stamp's `target` – in a
  `kernoid_timestamp` event and in a package – is SHA-256 over those bytes (`kernoid_proof::target_hash`), not the
  event's identity; an inclusion names events and checkpoints by their identities. A package may also stamp an
  attachment (its `hash`).
- **The request** writes the imprint's algorithm with NULL parameters, as OpenSSL does and TSAs take; it was checked
  byte for byte against OpenSSL's. In a reply, the parameters may be absent or NULL; the nonce must be the request's,
  and the policy the configured one if there is one.
- **The token is read strictly:** `SignedData` version 3, exactly one signer (identified by issuer and serial or by
  key identifier, which must name the certificate the signed attributes name), signed attributes in DER's order,
  each once with one value, `ESSCertIDv2` without a written default; the signature algorithm `rsaEncryption` or
  `id-ecPublicKey` stands for the digest algorithm's hash, a combined one must name it. A certificate is accepted only
  in version 3; unknown critical extensions are refused (certificate policies are read as "any policy", name
  constraints are not processed and refused when critical).
- **The TSA's certificate** must have the extended key usage `id-kp-timeStamping` alone and critical, no `cA`, and a
  key usage, if any, with `digitalSignature` or `nonRepudiation`. **Anchors** are certificates; they must be CAs
  with `keyCertSign` and valid at `genTime` like every CA of the chain. A chain is at most 8 certificates long below
  the anchor; of several ways, the first that holds counts.
- **Revocation (CRLs and OCSP):** for every certificate of the chain but the anchor, a CRL signed by its issuer or
  an OCSP response (RFC 6960) about it must be carried, or the report says "not checked". A response counts when
  the issuer signed it or a responder it delegated to – a certificate it issued directly with `id-kp-OCSPSigning`,
  no CA, valid when the response was made, named by the response by name or key hash; it is read strictly (DER, a
  `BasicOCSPResponse`, no unknown critical extension), and a status `unknown` counts for nothing. A `CertID` may use
  SHA-1 or SHA-2 – it only identifies; requests use SHA-1 (RFC 5019) and a nonce (RFC 8954), which a response may
  leave out (responses made before) but not change. When several say something, any revocation counts, and the
  report gives the latest time of the information (OCSP was decided by the maintainer on 2026-12-19, and tried
  against the responders of DigiCert, Sectigo and FreeTSA). A revocation at or before `genTime` refuses the stamp; a later one
  only for the reasons affiliationChanged, superseded or cessationOfOperation leaves it standing ("revoked only at");
  any other reason, or none, refuses it – a compromised key may have signed anything at any time.
- **Time:** `genTime` plus the stated accuracy is the time an object is shown to have existed by; a stamp later than
  the caller's `now` is refused. kernoid-proof has a time type of its own (`Time`, UTC, nanoseconds) and reads no
  clock; `Time::now()` is there for callers.
- **What the report derives:** an event in a checkpoint that is stamped existed by the stamp's time *whoever signed
  the checkpoint* – the root was stamped and the path leads to it; that the signer is trusted is a separate fact.
  Heads count as checkpoints for inclusions. Facts are `Signed`, `InLog`, `Stamped`, `ExistedBy`, `Attachment` and
  `Claim`; `Report::requires` takes `Need::Signed`, `InLog`, `ExistedBy` and `NoFailure`.
- **Trust** names keys by id, or a rule `Fn(key, event) -> bool` (a roster), the TSA anchors and the domain; a package
  of another domain is reported, and its signatures fail.
- **The package** requires every member, also when a list is empty; reading checks the form (and that checkpoints and
  heads are of their kinds), the builder whether it fits together, `verify` everything again – a package that was
  changed after building is reported, never trusted.
- **The program** takes `--domain` (the package's by default), `--at` (RFC 3339, the system's clock by default) and
  `--lang`; `verify` exits with 0 when nothing failed and every event of `events` was signed by a trusted key, with
  1 otherwise, with 2 when it cannot run. It is a binary of the crate, so `cargo install kernoid-proof` installs it.
- **Transport:** the crate has no HTTP client of its own; whoever stamps passes a `Transport` (a device's client,
  kernoid's `outbound`, a recording in tests).
