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
| `sdjwt` | SD-JWT: issuing, reading with every refusal, key binding, presenting a subset |
| `vc` | SD-JWT VC: the claims of the format, issuer keys from `x5c` or issuer metadata, type metadata |
| `status` | token status lists, JSON and CWT |
| `dcql` | DCQL queries: reading, checking, matching a credential (holder), checking a response (verifier) |
| `openid4vp` | requests (signed request objects, client identifiers), responses, handovers, the verification of a response |
| `openid4vci` | offers, issuer metadata, token and nonce, proofs, credential requests and responses |
| `mdoc` (feature `mdoc`) | the MSO, `IssuerSigned`, `DeviceResponse`, issuing, presenting and verifying, session transcripts |
| `trust` | trust anchors and chains (through `kernoid-crypt`'s X.509 checks, feature `pki`), access and registration certificates |

JOSE (JWK with thumbprints, JWS, JWE with ECDH-ES and AES-GCM – section 3) and COSE (COSE_Sign1, COSE_Key) are not
the crate's own: they are those of kernoid's crypt crate (`kernoid-crypt`, features `jose` and `cose`), which every part
of kernoid that signs or reads JOSE or COSE shares. CBOR and X.509 come from kernoid's codec crate, signatures, key
agreement, ciphers and hashes only from aws-lc-rs.
Nothing of any reference implementation of these protocols is taken.

### 2.2 Server: feature `eudi` of `kernoid-passport` (AGPL)

The endpoints of section 5 and 10, the state of transactions, issued credentials and status lists, trust anchors as
configuration, the bridge from a verified presentation to kernoid's logins (KPR 0003) and the administration of
section 12. Fetching issuer metadata, status lists and trusted lists goes through kernoid's outbound client (HTTPS,
public addresses only).

Its endpoints, below the instance's host:

| Path | What |
|---|---|
| `/credentials/requests/<transaction>` | the request object (GET, or POST with `wallet_nonce`) – 5.1 |
| `/credentials/responses/<transaction>` | the wallet's response – 5.4 |
| `/credentials/status/<list>` | a status list of the instance – section 7, 10.4 |
| `/credentials/<tenant>/token`, `/nonce`, `/credential` | a tenant's issuer – section 10 |
| `/.well-known/openid-credential-issuer/credentials/<tenant>` | its metadata |
| `/.well-known/oauth-authorization-server/credentials/<tenant>` | its authorization server's metadata |
| `/v1/credentials/…`, `/v1/account/credential-links` | the browser's side of a presentation and section 12, in REST and GraphQL |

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
`response_mode`, `response_uri`, `dcql_query`, `client_metadata` with the response encryption key (with its `kid`)
and `vp_formats_supported`, and `verifier_info` with the registration certificate and the registrar's dataset when
the purpose has them (9.3). A transaction expires after a configured time (default 5 minutes) and is used once.

### 5.2 Client identifier

kernoid identifies itself with `x509_hash:<base64url SHA-256 of the access certificate's DER>` and the chain in `x5c`
(without the anchor). The kit reads `x509_san_dns:` too, for ecosystems that use it; the server's use of it is OPEN.
Unsigned requests (`redirect_uri:`) are not offered.

### 5.3 Flows

- **Same device**: the browser opens `openid4vp://` (or `haip-vp://`) with `client_id` and `request_uri`; the wallet
  answers to `response_uri`; kernoid answers the wallet with a `redirect_uri` – the address the browser named, of the
  instance itself – whose fragment carries the transaction and a one-time response code; the result is handed out only
  with that code and the secret the browser got when it started the transaction.
- **Cross device**: the same URI as a QR code; the browser asks for the transaction's state with its secret until it is
  done, and receives the result only with that secret.
- **Digital Credentials API**: the browser asks the platform with the protocol `openid4vp-v1-signed`
  (`navigator.credentials.get` with `digital.requests`); the request object comes with the transaction – there is no
  `request_uri`, `response_uri` or redirect –, `response_mode=dc_api.jwt`, `expected_origins` the instance's origin and
  its login UI's, and no `state`, which the API does not define (OpenID4VP 1.0, A.2); a response carrying one is
  refused. The page hands the credential's `data` – `{"response": <JWE>}` (A.4) – back with the transaction's secret;
  kernoid verifies it with the audience `origin:<origin>` (and, for mdocs, the session transcript of that origin) for
  one of the expected origins, so that an answer made for another origin is refused. The audience is `origin:` for
  signed requests too: A.4 and B.3.6 bind the key binding to the origin, `client_id` to the request object. Such a transaction is neither served by
  `request_uri` nor answered by `direct_post`. kernoid's login UI uses the API where the browser has it and offers the
  same-device link and the QR code otherwise.

A result is read once: reading it ends the transaction.

### 5.4 The response

`response_mode` is `direct_post.jwt` (or `dc_api.jwt`): the response is a JWE to a fresh P-256 key of the transaction,
ECDH-ES with A128GCM or A256GCM (both advertised); unencrypted `direct_post` is not offered. The JWE must name the
key by its `kid` (OpenID4VP 1.0, 8.3); one naming another key or none is refused. A refused response ends the
transaction.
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

A purpose (6.2) is a **login** or a **check**.

- **Login**: a credential bound to a person is a login method of the account it was linked to – linked by a
  presentation of a login purpose while the account is logged in recently (KPR 0003), unlinked by the account or an
  administrator. The account keeps the trust configuration and a **subject key**, not the claims: HMAC-SHA-256 with
  the instance's secret of keyed hashes over `issuer ‖ 0 ‖ type ‖ (0 ‖ claim)*`, the claims those the trust
  configuration names (e.g. a personal identifier), each in its JSON form. A login purpose asks for one credential,
  and each of its credential queries fits exactly one of its trust configurations, which names subject claims the
  query asks for. A session it opens records the check `credential` (`amr` `vc` in ID tokens).
- **Check**: the claims asked for, given once to the browser that started the transaction – a query asking only for a
  derived claim (e.g. an age threshold) returns only that answer; nothing is kept.
- **Registration** (KPR 0003), filling the profile from the claims, and **step-up** (an operation requiring a fresh
  presentation of a type, recorded in the session as type and time) are OPEN.

## 6. Queries

### 6.1 DCQL

kernoid sends and reads DCQL: `credentials` (each with `id`, `format`, `meta` – `vct_values` or `doctype_value` –,
`claims` with `path` and optional `values`, `claim_sets`, `multiple`, `require_cryptographic_holder_binding`,
`trusted_authorities`) and `credential_sets`. A path is a list of member names, array indexes and `null` (every
element); for mdoc exactly `[namespace, element]`. A holder matches a query against its credentials; a verifier checks
that a response satisfies it.

### 6.2 What a tenant may ask for

A tenant's **purposes** each name a DCQL query, the trust configurations of the instance whose credentials it accepts
(each credential query fitting at least one), and the use (5.6). kernoid sends only queries of configured purposes,
and – where the purpose carries a registration certificate (9.3) – only claims among the registered ones. Instance
administrators decide which credential types a tenant may use at all through the trust configurations they keep.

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

A trust configuration of the instance names a format and a credential type, its anchors (certificates, PEM) and the
claims that make a subject key (5.6). An issuer's chain is checked with the X.509 checks of KPR 0015, 1.3 at the time
of verification; the algorithms are those of 3.1. A list of anchors fetched from a URL (9.2), other algorithms per
configuration and issuer metadata in place of `x5c` are OPEN. A trust configuration may take its anchors from a
trusted list (9.2) besides or instead of its own.

### 9.2 Lists of trusted entities

A trust configuration may name a trusted list in the form of ETSI TS 119 612 (the EU's lists of trusted lists, the
lists of PID providers and access certificate authorities): its HTTPS address, the certificates its signature must be
made with, whether it is a list of lists (then the lists it points to are read – only those in XML, of the territories
named –, each checked against the certificates of its pointer), and the service types whose certificates are anchors
(all when none). Only services whose status is `granted` give anchors. The signature is checked strictly, on
kernoid's own XML (as SAML's, KPR 0001, 7.7): one enveloped XAdES signature of the whole list, Exclusive XML
Canonicalization, SHA-2, RSA PKCS #1 v1.5, RSASSA-PSS or ECDSA, the key only from the configured certificates (a
certificate in the signature's `KeyInfo` is not trusted), its `SignedProperties` referenced and its
`SigningCertificate` naming the configured certificate; DTDs, entities, inclusive canonicalization, SHA-1 and a second
signature are refused. TS 119 612 V2.4.1, B.1 requires Exclusive XML Canonicalization for the signature and the
list's transform, so a list canonicalized inclusively does not conform; 5.7.1 asks for a XAdES baseline B signature
with the algorithms of ETSI TS 119 312, which include RSASSA-PSS – kernoid takes it by RFC 6931's URIs
(`…xmldsig-more#sha256-rsa-MGF1`, `sha384-`, `sha512-`: MGF1 with the same hash, a salt as long as the hash), not by
the parameterised URI of RFC 9231.

Lists of trusted entities in the form of ETSI TS 119 602 V1.1.1 are read too, in its JSON binding (A.1) – the form
its profiles give the lists of PID providers, wallet providers and the providers of access and registration
certificates (annexes D to I). Such a list is a compact JWS signed with a JAdES baseline B signature (ETSI TS 119
182-1 V1.2.1), checked in a profile of its own: `alg` RS, PS or ES with SHA-2; the signing certificate named by
`x5t#S256`, `x5t#o` (SHA-384 or SHA-512) or `x5c` (TS 119 182-1, 5.1.7), each naming the same one of the configured certificates;
a claimed signing time, `iat` or `sigT` (TS 119 182-1, 5.1.11 and 5.2.1); no `crit` – so neither detached content (`sigD`) nor an
unencoded payload (`b64`, RFC 7797) –, no `x5u`, `jku`, `jwk` or `sigX5ts`. A service without `ServiceStatus` is
listed as approved (TS 119 602, 6.6.0, note 1 – the profiles of its annexes D to G and I forbid the status); with a status, only `granted` and
`notified` (TS 119 602, H.3) give anchors. A list of lists may point to lists of either form; from a LoTE kernoid follows pointers
whose `MimeType` is XML's or names JSON or JOSE – TS 119 602 names no media type of its own (OPEN). kernoid tells the
forms apart by their first character (`<` for XML).

A list is read by the worker when it is due – six hours after the last reading or at its `NextUpdate`, again after 15
minutes when a reading failed – or at once by an administrator; its anchors are used only while its `NextUpdate` lies
ahead, and a failed reading keeps those read before (with the error shown) until then.

### 9.3 Access and registration certificates

The operator obtains them. kernoid generates the instance's access key and certifies it with a certification
authority of its own, made for the key, until the operator imports the chain of a certificate request kernoid writes
(PKCS #10) – the leaf must certify the key; a new key waits until it is activated.

A **registration certificate** says what a relying party registered to ask for. ETSI TS 119 475 V1.2.1, 5.2 makes it
a JWT of `typ` `rc-wrp+jwt` signed by a provider of registration certificates with its chain in `x5c`, naming the
party (`sub`, `name`), its purposes and – in `credentials`, in the shape of DCQL's credential queries (`format`,
`meta`, `claim` paths) – what it may ask for; the CWT form (`rc-wrp+cwt`) is not read. A purpose (6.2) may carry one,
and the registrar's dataset beside it. When an administrator sets them kernoid checks that the certificate reads,
has not expired and registers every credential and claim of the purpose's query – a query asking for more is refused
– and that the dataset has its members (`identifier`, `srvDescription`, `registryURI`, `intendedUseIdentifier`,
`purpose`, `policyURI`). Its signature is the wallet's to check against the registrars it trusts; kernoid does not
need the registrars' certificates. Requests carry them by value in `verifier_info` (OpenID4VP 1.0, 5.1; the formats
are the ecosystem's, 5.11) as ETSI TS 119 472-2 V1.3.1, 6.3.2.2 profiles it: `{"format": "registration_cert",
"data": <base64url of the JWT>}` and `{"format": "registrar_dataset", "data": {…}}`, both without `credential_ids`.
The kit reads, verifies and compares them (`kernoid_credentials::registration`: `RegistrationCertificate::read`,
`verify`, `beyond`, `from_verifier_info`).

## 10. Issuing: credentials by OpenID4VCI

### 10.1 What kernoid issues

Each tenant is an issuer of its own, `https://<instance host>/credentials/<tenant>`. It defines credential types –
a name (lower-case letters, digits, `-`; never changed), a title, a lifetime and its formats – from what kernoid
knows: `tenant` (id and name), `name` (the display name), `email` (the native address) and `roles` (the roles assigned
to the account itself). As SD-JWT VC the `vct` is `<issuer>/<name>` and every top-level claim is selectively
disclosable, with decoys; as mdoc the docType is `dev.kernoid.<name>.1`, the claims in the namespace `dev.kernoid.1`.
Credential configurations are named `<name>_sd_jwt` and `<name>_mdoc`. A credential is refreshed by issuing anew.
Roles through groups, project roles and postal addresses are OPEN.

### 10.2 Flows

kernoid is its own authorization server for issuance. The **pre-authorized code** flow: an administrator makes a
credential offer for an account and a type (`openid-credential-offer://`, valid 24 hours), with a six-digit
transaction code shown once when asked for; the code is used up by the first token request, right or wrong; tokens are
bound to the wallet's DPoP key (RFC 9449), each proof used once. Endpoints: metadata, token, nonce, credential –
kernoid issues at once.

The **authorization code** flow: the wallet pushes its request (RFC 9126, `/credentials/<tenant>/par`, required) with
`response_type=code`, PKCE with `S256` (RFC 7636; `plain` is refused), a redirect URI (HTTPS, a loopback address or a
private scheme with a dot, no fragment) and one credential type – by `scope` (the type's name) or
`authorization_details` of type `openid_credential`; a request inside the request (`request`, `request_uri`) is
refused. It gets a `request_uri` valid ten minutes and sends the browser to `/credentials/<tenant>/authorize`, which
takes it once and sends the browser on to the login UI (`/wallet#request=<handle>`, a handle of its own). The person
logs in as in KPR 0003 and agrees or declines; agreeing needs an active person of the tenant. The wallet's redirect URI
gets `code` (valid two minutes, used once) or `error=access_denied`, with `state` and `iss` (RFC 9207). The token
request takes the code with the same `client_id`, `redirect_uri` and the PKCE verifier; a wrong verifier uses the
code up. Offers an account makes for itself and the transaction code sent by mail are OPEN. kernoid offers no
notification endpoint (OpenID4VCI 1.0, 11 makes it optional) and does not advertise one.

**Deferred issuance** (OpenID4VCI 1.0, 9): a credential type may need an administrator's approval. A credential
request for such a type, its proofs checked, is answered with HTTP 202 and `{"transaction_id", "interval"}` (OpenID4VCI 1.0, 8.3;
`interval` 60 seconds); kernoid keeps the holder keys of the proofs and the hashes of the transaction id and the
access token, with the token's DPoP key, for seven days. The wallet asks `/credentials/<tenant>/deferred_credential`
(advertised as `deferred_credential_endpoint`, OpenID4VCI 1.0, 12.2.4) with the same access token, a DPoP proof of the same key and
the `transaction_id`: while nothing is decided it gets 202 again; once approved, the credentials (200, one per
holder key, issued then) and the request is gone; once declined, `credential_request_denied` (OpenID4VCI 1.0, 9.3) and the request is
gone; an unknown, expired or used id is `invalid_transaction_id`. A request for an account that is no longer active is
declined. Administrators list waiting requests and approve or decline them (section 12).

### 10.3 Proofs and wallets

A credential request carries `proofs.jwt` (`typ: openid4vci-proof+jwt`, `aud` the issuer, `nonce` a fresh `c_nonce`,
one of `jwk`, `kid`, `x5c`); each proof's key receives one credential (up to 10 per request); one `c_nonce` serves
all proofs of a request and is used up by it. Key attestations
(`typ: key-attestation+jwt`) are OPEN.

**Wallet attestation** (draft-ietf-oauth-attestation-based-client-auth-12) is a tenant's setting: `off` (the default:
attestations are ignored), `optional` (an attestation presented is checked) or `required` (a wallet without a valid
one is refused, `invalid_client`), with the certificates of the wallet providers trusted. At the PAR and token
endpoints the wallet sends `OAuth-Client-Attestation` (`typ: oauth-client-attestation+jwt`, signed by a key whose
`x5c` chain leads to a trusted provider, `sub` the client id, `cnf.jwk` the wallet's key, no older than 31 days) and
either `OAuth-Client-Attestation-PoP` (`typ: oauth-client-attestation-pop+jwt`, `aud` the issuer, a `jti` used once,
no older than five minutes) or – the combined mode – a DPoP proof made with the attested key. An authorization pushed
by an attested wallet is bound to its key: the code is redeemed only by the same key. The server's metadata names
`attest_jwt_client_auth` and `attest_jwt_client_auth_dpop` and the algorithms when the setting is not `off`.

The **attestation challenge** (draft 12, 6.3): when the setting is not `off`, the server's metadata names
`challenge_endpoint`, `/credentials/<tenant>/challenge`, which answers a POST with `{"attestation_challenge": …}`
(not cached), a random value valid five minutes and used once, kept as its hash. A PoP JWT must carry such a
`challenge` (draft 12, 6.1): without one, or with one kernoid did not give, gave for another tenant, or that is used up or
expired, the request is refused with HTTP 400, `use_attestation_challenge` and a fresh challenge in the header
`OAuth-Client-Attestation-Challenge` (draft 12, 6.1 and 7.4). In the combined mode the DPoP nonce gives the freshness
(draft 12, 5.2) and no
challenge is asked for.

### 10.4 Keys and status

Each instance has an issuing key (ES256) certified as its access key is (9.3); a new key waits until it is activated –
rotation is the administrator's. Every issued credential takes an index of a status list of the instance (2 bits,
16 384 entries; a new list once three quarters are taken), chosen at random among free ones. Administrators revoke
(for good), suspend and reinstate issued credentials. When an account is deactivated or erased, the worker
(`kernoid.credentials.revoke_inactive`, every minute) revokes the unexpired credentials issued to it and declines its
waiting requests; the status list records the revocation by `system:credentials`. That a role's removal revokes
credentials naming it is OPEN. Status lists are served at `/credentials/status/<list>` as JWT or – for `Accept:
application/statuslist+cwt`, mdocs – as CWT, signed when asked for, valid 24 hours, `ttl` one hour.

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
verifier and – when sent – the registration certificate with a warning for claims beyond it (OPEN: the kit can,
`registration`; the SDK and the apps do not yet), matches the DCQL query
against its credentials, lets the person choose, and presents only what was asked.

## 12. Administration

REST and GraphQL with the same permission checks, the CLI (`kernoid credentials …`, a command for every operation
below) and the web app's administration:

| Object | Operations | Who |
|---|---|---|
| Trust configurations | list, create, change, remove, read the trusted list now | `instance.manage` (list: `directory.read`) |
| Access and issuing keys | create key and request, import chain, activate, list, remove | `instance.manage` (list: `instance.read`) |
| Purposes, their queries and registration certificates | list, create, change, remove | `identity_providers.manage` (list: `directory.read`) |
| Credential types to issue (and whether they need approval) | list, create, change, remove | `identity_providers.manage` (list: `directory.read`) |
| Issuer settings (wallet attestation) | read, change | `identity_providers.manage` (read: `directory.read`) |
| Credential offers | make for an account, list, withdraw | `accounts.manage` (list: `directory.read`) |
| Requests waiting for approval (10.2) | list, approve, decline | `accounts.manage` (list: `directory.read`) |
| Issued credentials | list, revoke, suspend, reinstate | `accounts.manage` (list: `directory.read`) |
| Status lists | list | `instance.read` |
| Linked credentials (logins) | list, link, unlink | the account (recently logged in); `accounts.manage` |

Who acts on an account is no stronger than it. OPEN: testing a trust configuration with a sample, offers an account
makes for itself, an account's view of what was issued to it.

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

- **OPEN**: registration certificates as CWT (`rc-wrp+cwt`), and checking them in kernoid's apps – the kit reads and
  verifies the JWT form (`registration`), the SDK and the apps do not use it yet (11.3).
- **OPEN**: the media type of lists of trusted entities in JSON (TS 119 602 names none); trusted lists checked by the
  apps (the kit has no XML signature).
- **OPEN**: the MSO's revocation member in the next edition of ISO/IEC 18013-5 (not yet public); kernoid reads a
  `status` member like a CWT's until then.
- **OPEN**: device engagement and reader authentication for proximity presentations (ISO/IEC 18013-5 over BLE/NFC).
- **OPEN**: issuing to wallets with key attestations of a certified wallet, and whether kernoid's types need them.
- **OPEN**: the wallets' attestation of kernoid's own apps – they would need a wallet provider to attest them. What the
  apps need for the authorization code flow: PAR with PKCE `S256`, a redirect URI of their own scheme with a dot (e.g.
  `dev.kernoid.app:/credentials`), DPoP for the token, and – where an issuer requires it – a wallet attestation with its
  PoP or DPoP by the attested key.
- **OPEN**: holder keys in a secure element of the device (Secure Enclave, StrongBox) instead of the sealed file.
- **OPEN**: reading requests from a QR code with the camera, links opened from other apps, and the Digital
  Credentials API of the operating systems in kernoid's apps (they take a pasted link for now): the apps would
  register as a provider of the platform's API (Android's Credential Manager, iOS's identity document provider) and
  answer `openid4vp-v1-signed` requests with `dc_api.jwt`, the audience `origin:<the caller's origin>`, which the kit
  makes (`holder::present_over_dc_api`).
- **OPEN**: the authorization code flow, the attestation challenge and deferred issuance on the holder's side (the kit
  has the messages – `openid4vci`'s `AuthorizationRequest`, `deferred_response`, `attestation`'s challenge –, the SDK
  not yet the steps).
- **OPEN**: the server's parts named in 5.2, 5.6, 9.1, 10.1, 10.4 and section 12.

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
- ETSI TS 119 612 V2.4.1 – Trusted Lists; ETSI TS 119 602 V1.1.1 – Lists of trusted entities; ETSI TS 119 182-1
  V1.2.1 – JAdES; ETSI EN 319 132-1 – XAdES; RFC 6931 – XML security URIs.
- ETSI TS 119 475 V1.2.1 – relying party attributes and registration certificates; ETSI TS 119 472-2 V1.3.1 – profiles
  of OpenID4VP for presentations of attestations.
- KPR 0001 – Data and event model; KPR 0003 – Accounts, logins and services; KPR 0011 – The app kit; KPR 0015 –
  Evidence packages and timestamps; KPR 0020 – Privacy.
