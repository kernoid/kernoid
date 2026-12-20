<!-- SPDX-License-Identifier: MIT -->
# kernoid-codec

kernoid's one implementation of encodings – each a feature, each written from its standard, with its test
vectors where it has them:

- `base64` – bytes as text (RFC 4648): base16 (`hex`, lower case written, either case read), base32 (`base32`, with
  and without padding, and z-base-32 – `base32::Z_BASE_32`, the Web Key Directory's) and base64 and base64url (`base64`, with and without padding). Reading is strict: characters
  outside the alphabet, lengths no encoding gives, wrong padding and non-zero bits after the last byte are refused.
- `der` – DER (ITU-T X.690), read strictly (definite and shortest lengths, shortest integers, DER's times, no trailing
  bytes, nesting bounded, SETs in DER's order) and written; `time`, the points in time it carries.
- `ber` (with `der`) – BER as protocols such as LDAP send it: lengths in every definite form, indefinite lengths of
  constructed values where the caller allows them, integers and booleans as BER has them; written as DER.
- `x509` (with `der`, `base64`) – X.509 (RFC 5280): certificates, names, public keys, extensions, CRLs, read and
  written, and certification requests (PKCS #10, RFC 2986); PEM (RFC 7468) both ways. Structure only: no signature is
  checked or made here.
- `deflate` – raw deflate (RFC 1951): compressing, and inflating with a limit of the output.
- `zip` (with `deflate`) – ZIP archives (PKWARE's APPNOTE 6.3.10) with ZIP64: written as a stream, entries stored or
  deflated, and read whole to be checked.
- `cbor` – CBOR (RFC 8949): a strict decoder (definite lengths only, unique map keys, bounded depth, nothing after
  the item) with profiles – `Options::WEBAUTHN`, the default, refuses tags and floats as WebAuthn's structures have
  none; `Options::DETERMINISTIC` takes tags and floats but only the deterministic encoding of section 4.2.1 – and an
  encoder that always writes that deterministic form (shortest heads and floats, map keys in the order of their
  encodings). kernoid's passkeys read authenticators' data with it; ISO mdoc and COSE need both directions.
- `idna` – internationalised domain names: UTS #46's ToASCII and ToUnicode (nontransitional; CheckHyphens,
  CheckBidi, CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength as `Options`), `domain_to_ascii` as the URL Standard
  has it, and Punycode (RFC 3492, `idna::punycode`). Its tables – the IDNA mapping, NFC, Bidi_Class, Joining_Type –
  are generated from Unicode's files for the Unicode version of Rust's `char` (17.0): `tests/idna.rs` checks them and
  writes them again with `KERNOID_CODEC_WRITE_TABLES=1`, and runs every line of IdnaTestV2.txt.
- `percent` – percent-encoding (RFC 3986, 2.1) with the sets kernoid's users need (`CONTROLS`, `NON_ALPHANUMERIC`,
  `NOT_UNRESERVED`, the URL Standard's `FORM`, RFC 8187's `ATTRIBUTE`, or one's own), read leniently as the URL
  Standard does (`decode`) or strictly (`decode_strict`); and `application/x-www-form-urlencoded` (WHATWG URL
  Standard, 5: `form::encode`, `form::append`, `form::parse`, and `form::decode_component_strict`).
- `protobuf` – the wire format of protocol buffers without schemas: a `Writer` of fields (varints, ZigZag, fixed
  32 and 64 bits, length-delimited bytes, strings, nested messages) and a `Reader` of a message's fields; groups are
  refused. kernoid's OTLP exporter writes with it.
- `qr` – QR codes (ISO/IEC 18004) in byte mode at error correction level M, versions 1 to 40, as modules or as an
  SVG image with its quiet zone; tested module for module against another encoder. kernoid's TOTP setup draws its
  `otpauth://` URIs with it.
- `quoted-printable` – quoted-printable (RFC 2045, 6.7): read leniently as mail and vCards are found (`decode`)
  or strictly with the reason of a refusal (`decode_strict`), written with lines of at most 76 characters (`encode`);
  and the `Q` encoding of encoded words (RFC 2047, 4.2: `decode_q`, `encode_q`). kernoid-mime and kernoid-pim use it.

```rust
let ascii = kernoid_codec::idna::domain_to_ascii("bücher.de")?; // "xn--bcher-kva.de"
let key = kernoid_codec::cbor::decode(&bytes)?;
let text = kernoid_codec::quoted_printable::decode(b"Gr=C3=BC=C3=9Fe");
```

The test data – Unicode's files under the Unicode License v3, the QR symbols of another encoder, certificates –
stays in the repository (`tests/`) and is not packaged.

The rule: no other DER, X.509, deflate, ZIP, base64, CBOR, QR, quoted-printable, IDNA, percent-encoding, form encoding or protocol buffers in kernoid's server or its kit – what needs one of them takes
it from here.

Part of kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is
AGPL-3.0.
