<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Credits

kernoid stands on the work of others. This file names the projects kernoid's code came from or follows, and what it
took from each; kernoid's specifications (`kpr/`) describe kernoid alone and name none of them. The libraries kernoid builds on are in
`Cargo.lock`, `kit/Cargo.lock`, `tui/Cargo.lock`, `operator/Cargo.lock` and `web/pnpm-lock.yaml`, each with its own licence.

## Stalwart

[Stalwart](https://github.com/stalwartlabs/stalwart) by Stalwart Labs LLC – mail and collaboration server. Code was
taken from **v0.16.27** (and calcard, jmap-tools and the Sieve interpreter from **v1.1.0**, commit `e7cde9b`) under
`AGPL-3.0-only`, never anything under the Stalwart Enterprise License (`scripts/check-sel.sh`). By 2026-11-20 all of it
was replaced by kernoid's own code, written from the RFCs: the IMAP and DAV protocols, the SMTP session, client, DANE
and MTA-STS, threading, the Sieve interpreter (`kernoid-sieve`), scheduling, the CalDAV and CardDAV query filters, and
calcard and jmap-tools (`kit/pim`, `kernoid-pim`, MIT). No file of kernoid is taken over or derived from Stalwart's
any more.

**Libraries** of Stalwart Labs were used until 2026-11-20: `mail-parser`, `mail-builder`, `mail-auth` and
`smtp-proto` (Apache-2.0 OR MIT). Since then kernoid reads and writes messages with its own `kernoid-mime` (`kit/mime`,
MIT), and mail authentication and SMTP on the wire are its own (`kernoid_smtp::auth`, `kernoid_smtp::proto`) – all
written from the RFCs, not from their source.

## ZITADEL

[ZITADEL](https://github.com/zitadel/zitadel) – identity and access management. kernoid's identity follows
its concepts; **no code was ported so far**, so no file is derived from ZITADEL's source. Code written while reading
that source would be marked as derived and be `AGPL-3.0-only`.

| In kernoid | ZITADEL's concept |
|---|---|
| instances and tenants (KPR 0001) | instances and organizations |
| `crates/kernoid-store/src/events` | the event store – written from its documentation |
| `crates/kernoid-accounts/src/project.rs`, project grants | projects, roles, project grants |
| `crates/kernoid-passport/src/flow.rs` | the claim with project roles (like `urn:zitadel:iam:org:project:roles`) |
| `crates/kernoid-passport/src/keys.rs` | the life cycle of web keys |
| `crates/kernoid-server/src/oidc.rs` | the paths of the OpenID Connect endpoints |
| `crates/kernoid-server/src/admin/` | the header naming the tenant administered (like `x-zitadel-orgid`) |
| logins (KPR 0003) | login names, login settings, linking accounts of identity providers by username or verified email |
| service accounts (KPR 0023, 5) | machine users with client credentials; the audience scope of a project (like `urn:zitadel:iam:org:project:id:{id}:aud`) |
| custom profile data (planned) | user schemas (v3, still alpha) |
| webhooks (KPR 0024, 3); hooks that decide (planned) | actions |

## aktujo

kernoid's foundation of end-to-end encrypted spaces – `kernoid-core` (with its `log`), `kernoid-blob`, `kernoid-crypt`,
`kernoid-spaces` and the relay (`kernoid-relay`) in their first form – was taken over from the core of
[aktujo](https://github.com/falkoss/aktujo) at aktujo 0.4.1 (commit `fdf967f`), whose author holds the rights and
licensed it to kernoid under MIT (the kit) and AGPL-3.0-or-later (the relay). Streams (KPR 0012),
signed events (KPR 0013) and the building blocks for programs (KPR 0015–0021) were written for kernoid.

## hayro

[hayro](https://github.com/LaurenzV/hayro) by Laurenz Stampfl and the hayro authors (`Apache-2.0 OR MIT`) draws the PDFs that
kernoid's apps show. Four of its crates – `hayro`, `hayro-interpret`, `hayro-syntax` 0.10.0 and `hayro-font` 0.6.0 – are in
`kit/hayro` with changes of ours, which its `README.md` lists; its other crates come from crates.io. Parts of
`hayro-syntax` and `hayro-interpret` are ported from Mozilla's [pdf.js](https://github.com/mozilla/pdf.js) (Apache-2.0). In place of the
fonts every PDF may count on it brings those of Foxit from [PDFium](https://pdfium.googlesource.com/pdfium/) (BSD-3-Clause).

## Others

- **Specifications** kernoid implements are cited where they are used: the RFCs of the IETF, the JMAP drafts, OpenID
  and SAML.
- **[bergshamra](https://github.com/kushaldas/bergshamra)** (BSD-2-Clause) verified and decrypted kernoid's SAML
  messages until 2026-11-20. kernoid's own XML signatures and encryption (`crates/kernoid-passport/src/saml/`) replaced
  it; they were written from the W3C Recommendations and SAML 2.0, without reading bergshamra's source – nothing of it
  was taken over.
- **Written from the specifications instead of taken as libraries** (2026-11-20; nothing of the former libraries'
  source was read): the ACME client (RFC 8555, in place of instant-acme), certificates and certificate requests
  (RFC 5280, RFC 2986, in place of rcgen – on x509-cert until 2026-12-20, since on kernoid's own X.509, now kernoid-codec's), the OTLP trace exporter (OpenTelemetry Protocol,
  in place of opentelemetry and tracing-opentelemetry), the Prometheus text format (in place of
  metrics-exporter-prometheus and the `metrics` facade), the QR encoder (ISO/IEC 18004, in place of qrcode; in kernoid-codec since 2026-12-20), the
  embedding of the web builds (in place of rust-embed) and reading a password without echo (in place of rpassword).
- **base16, base32 and base64** (RFC 4648, 2026-12-20): kernoid-codec's `base64`, written from the RFC with its test
  vectors, in place of the crates `hex` and `base64`.
  On 2026-12-20 IDNA followed: UTS #46's processing and Punycode (RFC 3492) in kernoid-codec, in place of idna, its
  tables generated from Unicode's files and tested with Unicode's IdnaTestV2.txt.
- **[Snowball](https://snowballstem.org)** (BSD-3-Clause): the German and English stemmers of `kernoid-search` follow
  its algorithms (`snowballstem/snowball` at `ae7477951f04`), and its tests run against Snowball's vocabularies
  (`snowballstem/snowball-data` at `1ac166d3b223`, in `kit/search/tests/data/snowball/` with its `COPYING`).
- **[CommonMark](https://commonmark.org)** (specification CC BY-SA 4.0): `kernoid-markup`'s Markdown is written from
  the CommonMark specification 0.31.2 by John MacFarlane – not from the source of cmark, commonmark.js,
  pulldown-cmark, comrak or markdown-rs –, its GitHub extensions from the GitHub Flavored Markdown specification 0.29,
  and its tests run against both specifications' examples and recreate cmark's list of pathological inputs
  (`kit/markup/tests/`); the table of named character references is generated from WHATWG's `entities.json` (CC BY
  4.0).
- **IBM Plex** (SIL OFL 1.1) is the typeface of the brand, the documentation and the web app.
- **[Lucide](https://lucide.dev)** (ISC; the icons that come from [Feather](https://feathericons.com), MIT): the web
  app's icons are copied from it (`web/app/src/ui/icons.ts`), and `kit/flutter/kernoid_ui/assets/icons/Lucide.ttf`
  holds those the kit and kernoid's app use, cut from the font of lucide-static 1.58.0 by
  `kit/flutter/kernoid_ui/tool/icons.py`.
- **[falkoss/starterpack](https://github.com/falkoss/starterpack)** gave the repository its shape (REUSE, DCO,
  documentation).
