<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# KPR 0022 – Digital credentials: verifying, issuing and holding

- **Type:** Standards
- **Status:** Partly implemented

## Abstract

This document defines how kernoid takes part in ecosystems of digital credentials – attestations of attributes that a
person keeps in a wallet and presents to whom they choose, with only the attributes asked for. kernoid takes three
roles: it **verifies** presentations (as a relying party: at registration, at login, for a step-up and for checks of
single attributes such as an age), it **issues** credentials of its own (membership of a tenant, roles, a verified
address), and its apps **hold** credentials that need no certified wallet and present them. It defines the formats
kernoid reads and writes – SD-JWT and SD-JWT VC, mdoc with COSE, token status lists –, the protocols – OpenID for
Verifiable Presentations and OpenID for Verifiable Credential Issuance in the high-assurance profile –, how trust in
issuers and in kernoid as a verifier is configured, what a tenant may ask for, and the administration of all of it.
The kit crate `kernoid-credentials` (MIT) holds formats, protocol messages and checks as pure functions; the feature
`eudi` of `kernoid-passport` (AGPL) holds the server's endpoints, state and administration.

It names no law. Which credentials an operator must accept, which it may ask for and which registrations it needs are
the operator's to know; this document gives the technical means and the configuration to follow them.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT", "MAY" and "OPTIONAL" are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- **Credential**: a signed set of claims about a subject, issued by an **issuer** to a **holder**, bound to a key of
  the holder (holder binding). Two formats: **SD-JWT VC** (section 4) and **mdoc** (section 8).
- **Presentation**: what a holder sends a **verifier** – a credential with only the disclosed claims and a proof of
  possession of its key over the verifier's nonce and identifier.
- **Wallet**: the holder's software. A **certified wallet** is one whose keys an issuer of person identification data
  accepts through attestations of the wallet and its keys (section 11.1).
- **PID**: person identification data – a credential of a person's identity issued by a public provider to certified
  wallets only. kernoid verifies PIDs; it never issues or holds them.
- **Attestation**: any credential that is not a PID.
- **Trust anchor**: a certificate or key the verifier trusts to have issued a credential (section 9).
- **Access certificate**: the X.509 certificate that authenticates kernoid as a verifier towards wallets;
  **registration certificate**: a signed statement of what kernoid has registered to ask for (section 9.3).
- **Instance**, **tenant**, **account**: as in KPR 0001.

## 1. Roles

| Role | kernoid does | Section |
|---|---|---|
| Verifier | requests presentations, checks them, maps claims to accounts and to decisions | 5, 6 |
| Issuer | issues attestations of what it knows about an account, keeps their status | 10 |
| Holder | stores attestations in its apps and presents them to verifiers | 11 |
| Administration | configures trust, certificates, queries, credential types, keys, status | 12 |

kernoid MUST NOT act as a provider of PIDs, MUST NOT store a holder's PID, and MUST NOT ask for more claims than a
tenant's configuration names for the purpose at hand (section 6.2).

## 2. Architecture

### 2.1 Kit: `kernoid-credentials` (MIT)

Everything a verifier, an issuer and a holder share, without I/O, usable by kernoid's server, its apps and any other
program:

| Module | Holds |
|---|---|
| `jose` | JWK with thumbprints, JWS (ES256/384/512, EdDSA; RSA only for verifying), JWE with ECDH-ES and AES-GCM |
| `sdjwt` | SD-JWT: issuing, reading with every refusal, key binding, presenting a subset |
| `vc` | SD-JWT VC: the claims of the format, issuer keys from `x5c` or issuer metadata, type metadata |
| `status` | token status lists, JSON and CWT |
| `dcql` | DCQL queries: reading, checking, matching a credential (holder), checking a response (verifier) |
| `openid4vp` | requests (signed request objects, client identifiers), responses, handovers, the verification of a response |
| `openid4vci` | offers, issuer metadata, token and nonce, proofs, credential requests and responses |
| `mdoc` (feature `mdoc`) | COSE_Sign1, COSE_Key, the MSO, `IssuerSigned`, `DeviceResponse`, issuing, presenting and verifying, session transcripts |
| `trust` | trust anchors and chains (through `kernoid-proof`'s X.509 checks), access and registration certificates |

CBOR and X.509 come from kernoid's codec crate, signatures, key agreement, ciphers and hashes only from aws-lc-rs.
Nothing of any reference implementation of these protocols is taken.

### 2.2 Server: feature `eudi` of `kernoid-passport` (AGPL)

The endpoints of section 5 and 10, the state of transactions, issued credentials and status lists, trust anchors as
configuration, the bridge from a verified presentation to kernoid's logins (KPR 0003) and the administration of
section 12. Fetching issuer metadata, status lists and trusted lists goes through kernoid's outbound client (HTTPS,
public addresses only).

## 3. JOSE

### 3.1 Algorithms

Signatures kernoid makes: ES256 (default), ES384, ES512, EdDSA (Ed25519). Signatures kernoid accepts by default: ES256,
ES384, ES512, EdDSA; RSA (PS256…PS512, RS256…RS512, at least 2048 bits) only where a trust configuration names it.
`none`, HMAC and unknown algorithms are refused; a header with `crit` is refused. Encryption: ECDH-ES (direct) on
P-256, P-384 or P-521 with A128GCM or A256GCM; the Concat KDF of RFC 7518, 4.6.2 with `apu` and `apv` when given.
Base64url without padding is required wherever base64url is named; `x5c` is standard base64.

### 3.2 Keys

A JWK MUST carry only public members where a public key is expected; an EC point MUST lie on its curve. Thumbprints
are RFC 7638 with SHA-256.

## 4. SD-JWT and SD-JWT VC

### 4.1 Issuing

The issuer starts from the full claims and names the paths that are selectively disclosable. Disclosures of nested
claims are made inside the disclosures of the claims around them. Each disclosure has a salt of 128 random bits.
Every `_sd` array MAY carry decoy digests (random count, at most a configured number) and is sorted. `_sd_alg` is
`sha-256` unless configured otherwise.

### 4.2 SD-JWT VC

The issuer JWT has `typ: dc+sd-jwt` and the claims `iss`, `vct`, `iat`, `exp` and/or `status`, `cnf.jwk` (when the
credential is bound to a key) – none of them selectively disclosable. `vct#integrity` is checked when the type metadata
is fetched. `aka_vcts` MUST NOT contain `vct`. Binary values are `data:` URIs.

### 4.3 Reading and refusing

A reader refuses: a digest that appears twice (in the payload or among the disclosures), a disclosure that no digest
refers to, a disclosure that is not a JSON array of two (array element) or three (member) elements or whose salt is
not a string, a member named `_sd` or `...` or named like a member already there, `_sd` that is not an array of
strings, `{"...": d}` with other members or outside an array, an unknown `_sd_alg`. Digests that match no disclosure
are decoys or undisclosed claims and are dropped. A verifier then checks `nbf`, `exp`, `iat` with a configured leeway
and the status (section 7).

### 4.4 Key binding

Whether a key binding is required is the verifier's policy, never decided by its presence. The KB-JWT has
`typ: kb+jwt`, is signed with the key in `cnf.jwk` and carries `aud` (the verifier's client identifier, or
`origin:<origin>` over the Digital Credentials API), `nonce` (the request's), `iat` (within a configured window) and
`sd_hash` – base64url of the `_sd_alg` hash over the presentation up to and including its last `~`. Transaction data
is bound by `transaction_data_hashes` (each base64url string hashed as received) and `transaction_data_hashes_alg`.

### 4.5 Issuer keys

The issuer's key comes from `x5c` (the leaf validated to a trust anchor of section 9; the chain does not contain the
anchor and its leaf is not self-signed) or, where a trust configuration allows it, from issuer metadata at
`https://<host>/.well-known/jwt-vc-issuer/<path>` whose `issuer` equals `iss` and which has exactly one of `jwks` and
`jwks_uri`. With `x5c` the issuer's identity is the leaf's subject, not `iss`.

## 5. Verifying: presentations by OpenID4VP

### 5.1 The request

kernoid sends a signed request object (`typ: oauth-authz-req+jwt`) by reference: `request_uri` with
`request_uri_method=post`, so that the wallet can send its metadata and a `wallet_nonce`, which the object then
echoes. The object carries `response_type=vp_token`, `client_id`, `nonce` (at least 128 random bits), `state`,
`response_mode`, `response_uri`, `dcql_query`, `client_metadata` with the response encryption key and
`vp_formats_supported`, and `verifier_info` with the registration certificate when one is configured (9.3). A
transaction expires after a configured time (default 5 minutes) and is used once.

### 5.2 Client identifier

kernoid identifies itself with `x509_hash:<base64url SHA-256 of the access certificate's DER>` and the chain in `x5c`
(without the anchor). `x509_san_dns:` is supported for ecosystems that use it. Requests without an access certificate
(`redirect_uri:`, unsigned) are only for development and MUST be switched on explicitly per instance.

### 5.3 Flows

- **Same device**: the browser opens `openid4vp://` (or `haip-vp://`) with `client_id` and `request_uri`; the wallet
  answers to `response_uri`; kernoid answers the wallet with a `redirect_uri` carrying a one-time code that binds the
  result to the browser's session.
- **Cross device**: the same URI as a QR code; the browser waits for the transaction's result (long poll or server-sent
  events) and receives it only with the session that started it.
- **Digital Credentials API**: the browser asks the platform with the protocol `openid4vp-v1-signed`; the response comes
  back through the page, `response_mode=dc_api.jwt`, the audience `origin:<origin of the instance>`.

### 5.4 The response

`response_mode` is `direct_post.jwt` (or `dc_api.jwt`): the response is a JWE to a fresh P-256 key of the transaction,
ECDH-ES with A128GCM or A256GCM (both advertised); unencrypted `direct_post` MUST be switched on explicitly.
`vp_token` is an object keyed by the DCQL credential ids, each an array of presentations (one unless `multiple`).

### 5.5 Verification

For each presentation, in this order, any failure refusing the whole response:

1. the format is the one the query named, and the credential's type (`vct`, `docType`) one of its values;
2. the issuer's signature, with a key of section 4.5 or 8.3 chaining to a trust anchor allowed for that type;
3. validity times, with leeway;
4. the holder binding: KB-JWT (4.4) or `DeviceAuth` over the session transcript (8.4), nonce and audience of this
   transaction;
5. the status, when the credential has one (section 7);
6. the disclosed claims satisfy the query (6.1) – the response is refused when claims are missing, and claims not asked
   for are dropped before anything else sees them.

The result is the transaction's: the credential type, the issuer, the claims asked for, the time. Presentations are not
stored; the result is kept only until it is used or the transaction expires.

### 5.6 Uses

- **Registration** (KPR 0003): a tenant may require or offer a presentation; the claims fill the account's profile as
  configured; the account remembers the issuer and a **subject key** derived as below, not the claims.
- **Login**: a credential bound to a person is a login method of the account it was linked to. The subject key is
  HMAC-SHA-256 with the instance's secret of keyed hashes over `issuer ‖ 0 ‖ type ‖ 0 ‖ subject claims`, where the
  subject claims are those the trust configuration names (e.g. a personal identifier); without such a claim the
  credential can not be a login.
- **Step-up**: an operation of an application may require a fresh presentation of a type; the session records the type
  and the time (`acr`/`amr` of the ID token: `amr` `vc`).
- **Attribute checks**: a query asking only for a derived claim (e.g. an age threshold) returns only that answer to the
  application; nothing else is kept.

## 6. Queries

### 6.1 DCQL

kernoid sends and reads DCQL: `credentials` (each with `id`, `format`, `meta` – `vct_values` or `doctype_value` –,
`claims` with `path` and optional `values`, `claim_sets`, `multiple`, `require_cryptographic_holder_binding`,
`trusted_authorities`) and `credential_sets`. A path is a list of member names, array indexes and `null` (every
element); for mdoc exactly `[namespace, element]`. A holder matches a query against its credentials; a verifier checks
that a response satisfies it.

### 6.2 What a tenant may ask for

A tenant's **purposes** each name a DCQL query, the credential types and issuers it accepts, and the use (registration,
login, step-up, check). kernoid sends only queries of configured purposes, and only claims that are both in the purpose
and – where a registration certificate is configured – among the registered claims. Instance administrators set which
credential types a tenant may use at all.

## 7. Status lists

A credential's `status.status_list` names an index and the URI of a status list token (`typ: statuslist+jwt`, or for
mdoc a CWT – a tagged COSE_Sign1 of type `application/statuslist+cwt`), whose entries are 1, 2, 4 or 8 bits packed from
the least significant bit, compressed with zlib. Values: 0 valid, 1 invalid, 2 suspended, 3 and 0x0C–0x0F the
application's, 4–11 reserved. A verifier fetches the token (at most `MAX_LIST` bytes after inflating), checks `typ`, its
signature with a key of the credential's issuer, `sub` equal to the URI, `exp`, and keeps it until `exp` or `ttl`. An
index outside the list, and a list that can not be fetched or checked, refuse the presentation unless the purpose allows
a stale list up to a configured age.

## 8. mdoc

### 8.1 Structures

`IssuerSigned` (`nameSpaces`: lists of `IssuerSignedItemBytes` – tag 24 around `{digestID, random, elementIdentifier,
elementValue}` – and `issuerAuth`), the MSO (`version`, `digestAlgorithm`, `valueDigests`, `deviceKeyInfo`, `docType`,
`validityInfo` with `signed`, `validFrom`, `validUntil`, and a `status` naming a status list when present) and
`DeviceResponse` (`version`, `documents`, `status`) as ISO/IEC 18013-5 defines them, in CBOR as the codec crate reads it.

### 8.2 Digests

A value digest is the hash of the complete `IssuerSignedItemBytes` (tag 24 and byte string). The item's bytes are
hashed as received; the heads of tag and byte string must be in their shortest form, so that hashing them as written
again gives the bytes the issuer hashed – an item with a longer head does not match its digest and is refused. `random` is at least 16 bytes; digest identifiers are unique in a
namespace; an element appears once.

### 8.3 Issuer authentication

`issuerAuth` is a COSE_Sign1 (tag 18 or untagged) with `alg` in the protected header, no critical headers, the
certificate chain in `x5chain` (label 33, protected or unprotected; one certificate as a byte string, several as an
array), empty external data, the MSO as tag 24 payload. Algorithms ES256/384/512 and
EdDSA. `validFrom` ≥ `signed`, `validUntil` > `validFrom`.

### 8.4 Device authentication

`deviceSignature` is a COSE_Sign1 with a detached payload: `DeviceAuthenticationBytes` = tag 24 over
`["DeviceAuthentication", SessionTranscript, docType, DeviceNameSpacesBytes]`. Over OpenID4VP the session transcript
is `[null, null, ["OpenID4VPHandover", SHA-256(CBOR([client_id, nonce, jwk_thumbprint or null, response_uri]))]]`, over
the Digital Credentials API `[null, null, ["OpenID4VPDCAPIHandover", SHA-256(CBOR([origin, nonce, jwk_thumbprint or
null]))]]`, where `jwk_thumbprint` is that of the response encryption key. `deviceMac` is accepted only where a reader
key exists (proximity), which OpenID4VP has not.

## 9. Trust

### 9.1 Anchors

A trust configuration names, per credential type: anchors (certificates) or a list of anchors fetched from a URL
(section 9.2), the algorithms, whether issuer metadata may replace `x5c`, and the claims that make a subject key (5.6).
An issuer's chain is checked with the X.509 checks of KPR 0015, 1.3 at the time of verification.

### 9.2 Lists of trusted entities

kernoid reads lists of trusted entities in their JSON form, checks their signature with a configured anchor, and keeps
them until their next update. **OPEN**: the XML form of trusted lists with its XAdES signature.

### 9.3 Access and registration certificates

The operator obtains them; kernoid keeps the access certificate's key (generated by kernoid, as a certificate request
the operator hands in, or imported) and chain per instance, and registration certificates per purpose, and sends them
as in 5.1 and 5.2. The registration certificate is sent by value in `verifier_info`; **OPEN**: its `format` value and
encoding, which this document will follow once settled.

## 10. Issuing: credentials by OpenID4VCI

### 10.1 What kernoid issues

Credential types a tenant defines from what kernoid knows: membership of the tenant, roles and project roles, a
verified address (mail or postal, as the account holds it), the account's display name – each as SD-JWT VC (`vct`
`https://<instance host>/credentials/<type>`) and, where configured, mdoc (docType `dev.kernoid.<type>.1`). Claims are
selectively disclosable unless the type says otherwise. An issued credential is valid for a configured time, refreshed
by issuing anew.

### 10.2 Flows

kernoid is its own authorization server for issuance: the **authorization code** flow with PKCE, pushed authorization
requests and DPoP, the account logging in as in KPR 0003; and the **pre-authorized code** flow from a credential offer
an administrator or the account makes, with a transaction code by mail when configured. Endpoints: metadata at
`/.well-known/openid-credential-issuer`, nonce, credential, deferred credential (unused – kernoid issues at once),
notification.

### 10.3 Proofs and wallets

A credential request carries `proofs.jwt` (`typ: openid4vci-proof+jwt`, `aud` the issuer, `nonce` a fresh `c_nonce`,
one of `jwk`, `kid`, `x5c`); each proof's key receives one credential (batch up to a configured size). Key attestations
(`typ: key-attestation+jwt`) and wallet attestations are checked when a credential type requires them; by default
kernoid's types require neither.

### 10.4 Keys and status

Each instance has signing keys for issuance (ES256 by default) with an X.509 certificate from a configured CA or a
self-issued one for development, rotated like OIDC keys (KPR 0001). Every issued credential takes an index of a status
list of its type, chosen at random among free ones; revoking or suspending an account or a role sets the entries of its
credentials. Status lists are served at `/credentials/status/<list>` and signed anew on change and before `exp`.

### 10.5 Records

kernoid records that it issued, to which account, which type, which status index, and when – not the salts or the
credential itself.

## 11. Holding

### 11.1 What an app may hold

kernoid's apps are not certified wallets: they hold no PID and no credential whose issuer requires a wallet or key
attestation of a certified wallet. They hold attestations whose issuers accept them – kernoid's own (section 10) and
others' that need no attestation of the wallet.

### 11.2 Storage and keys

Credentials are kept together in one file of the app, sealed (XChaCha20-Poly1305) under a key the app keeps in the
system's key store (KPR 0011); the holder keys are in that file. Each credential has a holder key of its own, so that
presentations of two credentials are not linked by a key; an issuer that gives several copies binds each to another
key. The keys are software keys: a key in a secure element or a key attestation is OPEN (Open questions).

### 11.3 Receiving and presenting

The app receives credential offers (`openid-credential-offer://`, QR or link), runs OpenID4VCI's flows, and answers
OpenID4VP requests (`openid4vp://`, `haip-vp://`): it checks the request's signature and client identifier, shows the
verifier and – when sent – the registration certificate with a warning for claims beyond it, matches the DCQL query
against its credentials, lets the person choose, and presents only what was asked.

## 12. Administration

REST and GraphQL with the same permission checks, the CLI and the web app's administration:

| Object | Operations | Who |
|---|---|---|
| Trust configurations | list, create, change, remove, test with a sample | instance administrators |
| Access certificate and key | create key and request, import chain, show, remove | instance administrators |
| Purposes and their queries | list, create, change, remove | tenant administrators (within the instance's allowed types) |
| Registration certificates | import per purpose, show, remove | tenant administrators |
| Credential types to issue | list, create, change, remove | tenant administrators |
| Credential offers | make for an account, list, withdraw | tenant administrators; an account for itself |
| Issued credentials | list, revoke, suspend, reinstate | tenant administrators; an account sees its own |
| Status lists | list, show | instance administrators |
| Linked credentials (logins) | list, unlink | the account; tenant administrators |

Configuration and administration are events (KPR 0001); keys, transaction state, nonces and codes are not.

## Security considerations

- Every signature is checked against an algorithm allowed by configuration; keys never come from the token alone
  except the holder's `cnf`, which the issuer signed.
- A presentation is bound to one transaction by nonce, audience and (mdoc) the session transcript; transactions are
  used once and expire.
- Responses are encrypted to a key of the transaction, so that the claims travel only between wallet and kernoid.
- The browser that started a transaction alone receives its result (same-device code, session binding for cross
  device) – a QR code seen by another is of no use to them.
- Reading SD-JWT and mdoc refuses everything section 4.3 and 8 refuse; digests are compared over bytes as received.
- Status lists and lists of trusted entities are bounded in size and fetched only over HTTPS to public addresses.
- Issued credentials carry decoy digests and random status indexes, so that neither claims count nor issuing order show.
- Requests, responses, metadata, keys and status lists travel only over HTTPS; plain HTTP is taken only to this
  machine (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`), for development and tests. A wallet follows no redirects
  and reads at most 1 MiB of any answer.

## Privacy considerations

- kernoid asks only for what a purpose names; claims not asked for are dropped before they reach any other part.
- Presentations are not stored; a login keeps a keyed hash of the subject claims, not the claims.
- Holder keys are one per credential in the apps; batches of credentials of one type allow one per verifier.
- What kernoid records of issuance names no claim values.

## Open questions

- **OPEN**: the encoding of registration certificates and the `format` of `verifier_info`.
- **OPEN**: trusted lists in their XML form with XAdES signatures.
- **OPEN**: the MSO's revocation member in the next edition of ISO/IEC 18013-5 (not yet public); kernoid reads a
  `status` member like a CWT's until then.
- **OPEN**: device engagement and reader authentication for proximity presentations (ISO/IEC 18013-5 over BLE/NFC).
- **OPEN**: issuing to wallets with key attestations of a certified wallet, and whether kernoid's types need them.
- **OPEN**: the wallets' attestation of kernoid's own apps.
- **OPEN**: holder keys in a secure element of the device (Secure Enclave, StrongBox) instead of the sealed file.
- **OPEN**: reading requests from a QR code with the camera, links opened from other apps, and the Digital
  Credentials API of the operating systems in kernoid's apps (they take a pasted link for now).
- **OPEN**: the authorization code flow (PAR, PKCE) and deferred issuance on the holder's side.

## References

- RFC 2119, RFC 8174 – key words.
- RFC 7515, 7516, 7517, 7518, 7519, 7638, 7800, 8037 – JOSE, JWT, thumbprints, proof of possession, Ed25519.
- RFC 9901 – Selective Disclosure for JWTs (SD-JWT).
- draft-ietf-oauth-sd-jwt-vc-28 – SD-JWT-based Verifiable Digital Credentials.
- draft-ietf-oauth-status-list-22 – Token Status List.
- RFC 1950, RFC 1951 – zlib, deflate.
- RFC 8949 – CBOR; RFC 9052, 9053 – COSE; RFC 9360 – COSE certificate headers.
- OpenID for Verifiable Presentations 1.0; OpenID for Verifiable Credential Issuance 1.0; OpenID4VC High Assurance
  Interoperability Profile 1.0.
- draft-ietf-oauth-attestation-based-client-auth-12; RFC 9449 – DPoP; RFC 9126 – PAR; RFC 7636 – PKCE.
- ISO/IEC 18013-5:2021 – mobile driving licence; ISO/IEC TS 18013-7 – online presentation.
- W3C Digital Credentials API.
- KPR 0001 – Data and event model; KPR 0003 – Accounts, logins and services; KPR 0011 – The app kit; KPR 0015 –
  Evidence packages and timestamps; KPR 0020 – Privacy.
