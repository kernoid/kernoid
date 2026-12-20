<!-- SPDX-License-Identifier: MIT -->
# kernoid-codec

[kernoid](https://kernoid.dev)'s one implementation of encodings – its own code, written from the standards and
tested with their test vectors, without dependencies. Each encoding is a feature; none is on by default.

- **`cbor`** – CBOR (RFC 8949): a strict decoder (definite lengths only, unique map keys, bounded depth, nothing after
  the item) with profiles – `Options::WEBAUTHN`, the default, refuses tags and floats as WebAuthn's structures have
  none; `Options::DETERMINISTIC` takes tags and floats but only the deterministic encoding of section 4.2.1 – and an
  encoder that always writes that deterministic form (shortest heads and floats, map keys in the order of their
  encodings). kernoid's passkeys read authenticators' data with it; ISO mdoc and COSE need both directions.
- **`idna`** – internationalised domain names: UTS #46's ToASCII and ToUnicode (nontransitional; CheckHyphens,
  CheckBidi, CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength as `Options`), `domain_to_ascii` as the URL Standard
  has it, and Punycode (RFC 3492, `idna::punycode`). Its tables – the IDNA mapping, NFC, Bidi_Class, Joining_Type –
  are generated from Unicode's files for the Unicode version of Rust's `char` (17.0): `tests/idna.rs` checks them and
  writes them again with `KERNOID_CODEC_WRITE_TABLES=1`, and runs every line of IdnaTestV2.txt.
- **`protobuf`** – the wire format of protocol buffers without schemas: a `Writer` of fields (varints, ZigZag, fixed
  32 and 64 bits, length-delimited bytes, strings, nested messages) and a `Reader` of a message's fields; groups are
  refused. kernoid's OTLP exporter writes with it.
- **`qr`** – QR codes (ISO/IEC 18004) in byte mode at error correction level M, versions 1 to 40, as modules or as an
  SVG image with its quiet zone; tested module for module against another encoder. kernoid's TOTP setup draws its
  `otpauth://` URIs with it.
- **`quoted-printable`** – quoted-printable (RFC 2045, 6.7): read leniently as mail and vCards are found (`decode`)
  or strictly with the reason of a refusal (`decode_strict`), written with lines of at most 76 characters (`encode`);
  and the `Q` encoding of encoded words (RFC 2047, 4.2: `decode_q`, `encode_q`). kernoid-mime and kernoid-pim use it.

```rust
let ascii = kernoid_codec::idna::domain_to_ascii("bücher.de")?; // "xn--bcher-kva.de"
let key = kernoid_codec::cbor::decode(&bytes)?;
let text = kernoid_codec::quoted_printable::decode(b"Gr=C3=BC=C3=9Fe");
```

The test data – Unicode's files under the Unicode License v3, the QR symbols of the other encoder – stays in the
repository (`tests/data`) and is not packaged.

MIT licensed, part of kernoid's kit (KPR 0008).
