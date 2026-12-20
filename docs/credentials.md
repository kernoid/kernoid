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
| Issuing them | OpenID for Verifiable Credential Issuance 1.0, pre-authorized code with transaction code, DPoP |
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

kernoid as verifier and issuer (the feature `eudi` of `kernoid-passport`), its administration and configuration follow
on this page once they are built.
