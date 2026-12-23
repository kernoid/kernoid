---
title: Digital credentials
nav_order: 4.7
permalink: /credentials/
---

# Digital credentials

kernoid speaks the protocols of digital identity wallets – such as the European Digital Identity Wallets – in all
three roles of [KPR 0022](https://github.com/kernoid/kernoid/blob/main/kpr/0022-digital-credentials.md): it asks
wallets for credentials (verifier), it issues credentials of its own (issuer), and kernoid's apps keep credentials
(holder).

| What | Standard |
|---|---|
| Credentials | SD-JWT VC (`dc+sd-jwt`) and ISO/IEC 18013-5 mdoc (`mso_mdoc`) |
| Asking for them | OpenID for Verifiable Presentations 1.0 with DCQL – same device, another device by QR code, the Digital Credentials API |
| Issuing them | OpenID for Verifiable Credential Issuance 1.0, pre-authorized code with transaction code or authorization code with PAR and PKCE, DPoP, wallet attestation |
| Revoking them | Token Status List (JWT and CWT) |

## The library

`kernoid-credentials` (in the kit, MIT, on crates.io) holds the formats and every check as pure functions – the server,
the apps and any other program use the same code:

- `sdjwt`, `vc` – SD-JWT and SD-JWT VC: issuing, reading with every refusal, key binding, presenting a subset;
- `mdoc` (feature `mdoc`) – COSE, the mobile security object, issuing, presenting only the elements asked for, the
  session transcripts of OpenID4VP;
- `status` – status lists, signed as JWT or (with `mdoc`) CWT;
- `dcql` – queries: which credential answers, which claims a presentation shows, whether a response satisfies them;
- `openid4vp`, `openid4vci` – the messages of both protocols, signed request objects with `x509_hash` and
  `x509_san_dns` client identifiers, encrypted responses (`direct_post.jwt`), proofs of possession, DPoP;
- `trust` – anchors and certificate chains (access certificates of verifiers, certificates of issuers);
- `holder` – what an app keeps, which credentials answer a request, the response with only what was asked for.

Signatures, key agreement and ciphers come only from aws-lc-rs, CBOR and X.509 from `kernoid-codec`. Nothing is taken
from a reference implementation of these protocols; the tests run the specifications' examples and try what the
checks must refuse.

## The apps

The Flutter package `kernoid_credentials` (`CredentialsFeature`) adds a page *Credentials* to an app built on the kit:

- **Receive** – paste an offer link (`openid-credential-offer://…`); the app redeems it, with the transaction code if the
  issuer asks for one, and keeps the credential with a key of its own.
- **Present** – paste a request link (`openid4vp://…`); the app shows who asks, why, and exactly which claims each
  credential would show, and sends them only when the person agrees. It may also decline.

Credentials are kept in one file sealed with a key from the system's key store. The apps are not certified wallets:
they hold attestations whose issuers accept that – kernoid's own among them – never person identification data.
Scanning QR codes, links opened from other apps, the operating systems' Digital Credentials API and keys in a secure
element are OPEN (KPR 0022, Open questions).

## The server

kernoid verifies presentations and issues its tenants' credentials (the feature `eudi` of `kernoid-passport`, on in
kernoid's default build). Who may change what is listed in KPR 0022, 12; everything is in REST (`/v1/credentials/…`,
see the [API]({{ '/api/' | relative_url }})), GraphQL and the CLI (`kernoid credentials …`).

### Keys

Each instance has two keys, made on first use: **access** signs the requests kernoid sends to wallets (its certificate
is the verifier's identity, `x509_hash:` client identifier), **issuing** signs credentials and status lists. kernoid
certifies each with a certification authority it makes for the key – fine for trying, but wallets and verifiers only
trust what they were told to. For real use, have the keys certified:

```sh
kernoid credentials add-key <instance> access        # a new key, waiting
kernoid credentials key-request <instance> <key> > access.csr
# … the certification authority of your ecosystem certifies it …
kernoid credentials import-chain <instance> <key> access-chain.pem
kernoid credentials activate-key <instance> <key>
```

### Asking wallets for credentials

1. An instance administrator adds a **trust configuration**: a format (`dc+sd-jwt` or `mso_mdoc`), the credential type
   (`vct` or docType), the issuers' certification authorities, and – for logins – the claims that name the person:

   ```json
   {"name": "Member card", "format": "dc+sd-jwt", "credential_type": "https://example.org/member",
    "anchors": ["-----BEGIN CERTIFICATE-----…"], "subject_claims": [["member_number"]]}
   ```

2. A tenant administrator adds a **purpose**: a name, `login` or `check`, a DCQL query and the trust configurations it
   accepts. kernoid asks only for what a purpose names, and hands on only the claims it asked for. Where the ecosystem
   registers relying parties, the purpose also takes the **registration certificate** the registrar issued for it (a
   JWT of type `rc-wrp+jwt`) and the registrar's dataset; kernoid refuses a query that asks for more than the
   certificate registers, and sends both to wallets with each request (`verifier_info`).
3. The browser starts a presentation (`POST /v1/credentials/presentations`) and gets a link and a secret: it opens the
   link on the same device, or shows it as a QR code for a phone. The wallet fetches the signed request, answers with
   an encrypted response, and kernoid verifies it – signatures, holder binding, validity, the status list – before
   anything else sees it.
4. The browser reads the result once with its secret (and, on the same device, the response code of the wallet's
   redirect): the claims of a check, or a session for a login.

Where the browser has the **Digital Credentials API**, kernoid's login UI asks the wallet through it
(`"dc_api": true` when starting: the answer carries the signed request object, which goes to
`navigator.credentials.get`; the credential's `data` goes back to `POST /v1/credentials/presentations/{id}/dc-api`).
kernoid checks that the answer was made for the instance's origin. Without the API, or when no wallet answers there,
the login UI shows the link and the QR code.

Instead of – or besides – listing certification authorities, a trust configuration may read them from a **trusted
list** – ETSI TS 119 612 in XML, or a list of trusted entities of ETSI TS 119 602 in JSON (the form of the lists of
PID providers, wallet providers and registrars):

```json
{"name": "PID providers", "format": "dc+sd-jwt", "credential_type": "urn:eudi:pid:1", "anchors": [],
 "trusted_list": {"url": "https://…/lotl.xml", "signers": ["-----BEGIN CERTIFICATE-----…"], "list_of_lists": true,
                  "territories": ["DE"], "service_types": ["http://uri.etsi.org/Svc/Svctype/Provider/PID"]}}
```

kernoid takes a list only with a valid signature of one of the `signers` – XAdES for XML (RSA, RSA-PSS or ECDSA),
compact JAdES for JSON – (for a list of lists, each list it points to with the certificates of its pointer), uses the
certificates of granted services (in JSON lists, every listed service unless its status says otherwise), and reads it
again when it is due – the worker looks every five minutes; `POST /v1/credentials/trust/{id}/refresh` reads it at once. Until its
`NextUpdate`, a list that cannot be read again keeps its anchors; the trust configuration shows the error.

A credential becomes a login once a logged-in account links it (`POST /v1/account/credential-links`, after a recent
login). kernoid keeps only a keyed hash of the issuer, the type and the subject claims – no claims.

### Issuing credentials

A tenant administrator defines a **credential type** – a name, a title, the claims (`tenant`, `name`, `email`,
`roles`), the formats and how long a credential is valid – and makes an **offer** for an account, optionally with a
transaction code to tell the person separately. The offer is a link or QR code for the wallet
(`openid-credential-offer://…`), valid 24 hours and redeemed once. Each tenant is an issuer of its own at
`https://<host>/credentials/<tenant>`.

Wallets may also start by themselves – OpenID4VCI's **authorization code flow**: the wallet pushes its request to
`/credentials/<tenant>/par` (PKCE with `S256`), sends the browser to `/credentials/<tenant>/authorize`, and the person
logs in to kernoid's login UI and agrees (`/login/wallet`). A login UI of the instance's own does the same through
`POST /v1/credentials/authorization`, `…/approve` and `…/decline`.

A tenant may require **wallet attestation** (`PUT /v1/credentials/issuer`: `off`, `optional` or `required`, with the
certification authorities of the wallet providers it trusts): wallets then show an attestation of their provider at
the PAR and token endpoints, with a proof of possession – carrying a fresh challenge from
`POST /credentials/<tenant>/challenge` – or a DPoP proof of the attested key.

A credential type may **need approval**: a wallet asking for it gets a transaction id instead of the credential and
asks again at `/credentials/<tenant>/deferred_credential`. Administrators see the waiting requests
(`GET /v1/credentials/deferred`, `kernoid credentials deferred`, the web app's tab “Waiting”) and approve or decline
them; an undecided request expires after seven days.

Issued credentials are listed with their status; an administrator suspends, reinstates or revokes them, and the
instance's status lists (`/credentials/status/<list>`) say so to every verifier. When an account is deactivated or
erased, the worker revokes what was issued to it.

Not built yet (KPR 0022, Open questions): registration and step-up with credentials, registration certificates as
CWT, checking registration certificates in kernoid's apps.
