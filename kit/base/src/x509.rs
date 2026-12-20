// SPDX-License-Identifier: MIT
//! X.509 (RFC 5280) and certification requests (PKCS #10, RFC 2986): certificates, names, public keys, extensions,
//! CRLs – read and written, written from the RFCs. kernoid's one implementation: kernoid-proof, the server's own
//! certificates, SAML's keys and DANE use it.
//!
//! This is the structure only. Nothing here checks or makes a signature, follows a chain or decides what a certificate
//! may be used for – that is the caller's, with its cryptography and its policy (kernoid-proof's `x509`, the server
//! through aws-lc-rs).
//!
//! Reading is strict: DER as [`der`](crate::der) reads it (shortest lengths and integers, no trailing bytes, nesting
//! bounded, SETs in DER's order), the fields in their order and nothing after them, extensions only in version 3 and
//! never an empty list, keys and signatures in whole octets. Two DEFAULTs written out – an extension's `critical`
//! FALSE and basicConstraints' `cA` FALSE – are not DER either, but are read (as other readers do) and reported as
//! written ([`Extension::critical`], [`BasicConstraints::ca`]), so that a strict caller can refuse them.

use std::{fmt, ops::Range};

use base64::{Engine, engine::general_purpose::STANDARD};

use crate::{
    der::{self, DerError, Oid, Tlv, tag, write},
    time::Time,
};

/// Object identifiers of X.509, PKCS and the algorithms kernoid meets, in dotted form.
pub mod oid {
    /// SHA-1 – only to identify certificates.
    pub const SHA1: &str = "1.3.14.3.2.26";
    /// SHA-256.
    pub const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    /// SHA-384.
    pub const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    /// SHA-512.
    pub const SHA512: &str = "2.16.840.1.101.3.4.2.3";
    /// rsaEncryption.
    pub const RSA: &str = "1.2.840.113549.1.1.1";
    /// RSASSA-PSS.
    pub const RSA_PSS: &str = "1.2.840.113549.1.1.10";
    /// MGF1.
    pub const MGF1: &str = "1.2.840.113549.1.1.8";
    /// sha256WithRSAEncryption.
    pub const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
    /// sha384WithRSAEncryption.
    pub const RSA_SHA384: &str = "1.2.840.113549.1.1.12";
    /// sha512WithRSAEncryption.
    pub const RSA_SHA512: &str = "1.2.840.113549.1.1.13";
    /// id-ecPublicKey.
    pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    /// prime256v1 (P-256).
    pub const P256: &str = "1.2.840.10045.3.1.7";
    /// secp384r1 (P-384).
    pub const P384: &str = "1.3.132.0.34";
    /// secp521r1 (P-521).
    pub const P521: &str = "1.3.132.0.35";
    /// ecdsa-with-SHA256.
    pub const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
    /// ecdsa-with-SHA384.
    pub const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
    /// ecdsa-with-SHA512.
    pub const ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
    /// id-Ed25519 (RFC 8410).
    pub const ED25519: &str = "1.3.101.112";
    /// commonName.
    pub const COMMON_NAME: &str = "2.5.4.3";
    /// basicConstraints.
    pub const BASIC_CONSTRAINTS: &str = "2.5.29.19";
    /// keyUsage.
    pub const KEY_USAGE: &str = "2.5.29.15";
    /// extKeyUsage.
    pub const EXT_KEY_USAGE: &str = "2.5.29.37";
    /// subjectKeyIdentifier.
    pub const SUBJECT_KEY_ID: &str = "2.5.29.14";
    /// authorityKeyIdentifier.
    pub const AUTHORITY_KEY_ID: &str = "2.5.29.35";
    /// certificatePolicies.
    pub const CERTIFICATE_POLICIES: &str = "2.5.29.32";
    /// subjectAltName.
    pub const SUBJECT_ALT_NAME: &str = "2.5.29.17";
    /// cRLDistributionPoints.
    pub const CRL_DISTRIBUTION_POINTS: &str = "2.5.29.31";
    /// authorityInfoAccess.
    pub const AUTHORITY_INFO_ACCESS: &str = "1.3.6.1.5.5.7.1.1";
    /// id-kp-timeStamping.
    pub const TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
    /// id-kp-OCSPSigning.
    pub const OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
    /// id-ad-ocsp, the access method of an OCSP responder in authorityInfoAccess.
    pub const OCSP: &str = "1.3.6.1.5.5.7.48.1";
    /// id-pkix-ocsp-nocheck (RFC 6960, 4.2.2.2.1).
    pub const OCSP_NO_CHECK: &str = "1.3.6.1.5.5.7.48.1.5";
    /// cRLNumber.
    pub const CRL_NUMBER: &str = "2.5.29.20";
    /// cRLReason.
    pub const CRL_REASON: &str = "2.5.29.21";
    /// invalidityDate.
    pub const INVALIDITY_DATE: &str = "2.5.29.24";
    /// extensionRequest, the attribute of a certification request (PKCS #9, RFC 2985, 5.4.2).
    pub const EXTENSION_REQUEST: &str = "1.2.840.113549.1.9.14";
}

/// The offsets of `part` – a slice of `whole` – in `whole`.
fn range_in(whole: &[u8], part: &[u8]) -> Range<usize> {
    let start = part.as_ptr() as usize - whole.as_ptr() as usize;
    start..start + part.len()
}

/// The one value inside `[n] EXPLICIT`.
fn explicit_inner<'a>(explicit: &Tlv<'a>) -> Result<Tlv<'a>, DerError> {
    let mut inner = explicit.contents()?;
    let value = inner.read()?;
    inner.finish()?;
    Ok(value)
}

/// An AlgorithmIdentifier (RFC 5280, 4.1.1.2): an object identifier and its parameters, if any.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AlgorithmIdentifier {
    der: Vec<u8>,
    oid: Oid,
    parameters: Option<Range<usize>>,
}

impl fmt::Debug for AlgorithmIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AlgorithmIdentifier({}{})", self.oid, if self.parameters.is_some() { ", …" } else { "" })
    }
}

impl AlgorithmIdentifier {
    /// Reads an AlgorithmIdentifier.
    pub fn read(algorithm: &Tlv<'_>) -> Result<Self, DerError> {
        let mut reader = algorithm.sequence()?;
        let oid = reader.read()?.oid()?;
        let parameters = if reader.is_empty() { None } else { Some(reader.read()?) };
        reader.finish()?;
        Ok(AlgorithmIdentifier {
            der: algorithm.raw.to_vec(),
            oid,
            parameters: parameters.map(|p| range_in(algorithm.raw, p.raw)),
        })
    }

    /// An AlgorithmIdentifier of `oid` with `parameters` – an encoded value, as NULL (`05 00`) – or none.
    pub fn new(oid: &Oid, parameters: Option<&[u8]>) -> Self {
        let oid_der = write::oid(oid);
        let der = write::sequence(&[&oid_der, parameters.unwrap_or_default()]);
        let header = der.len() - oid_der.len() - parameters.map_or(0, <[u8]>::len);
        let start = header + oid_der.len();
        AlgorithmIdentifier { parameters: parameters.map(|p| start..start + p.len()), der, oid: oid.clone() }
    }

    /// The object identifier.
    pub fn oid(&self) -> &Oid {
        &self.oid
    }

    /// The parameters, if there are any.
    pub fn parameters(&self) -> Option<Tlv<'_>> {
        let range = self.parameters.clone()?;
        Some(der::parse(&self.der[range]).expect("read or written as DER"))
    }

    /// The AlgorithmIdentifier as a value.
    pub fn tlv(&self) -> Tlv<'_> {
        der::parse(&self.der).expect("read or written as DER")
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }
}

/// A SubjectPublicKeyInfo (RFC 5280, 4.1.2.7): the key's algorithm and the key – of any algorithm.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SubjectPublicKeyInfo {
    der: Vec<u8>,
    algorithm: AlgorithmIdentifier,
    key: Range<usize>,
}

impl fmt::Debug for SubjectPublicKeyInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SubjectPublicKeyInfo({}, {} bytes)", self.algorithm.oid, self.key.len())
    }
}

impl SubjectPublicKeyInfo {
    /// Reads a SubjectPublicKeyInfo: its subjectPublicKey must be whole octets.
    pub fn read(spki: &Tlv<'_>) -> Result<Self, DerError> {
        let mut reader = spki.sequence()?;
        let algorithm = AlgorithmIdentifier::read(&reader.read()?)?;
        let key = reader.read()?.bit_octets()?;
        reader.finish()?;
        Ok(SubjectPublicKeyInfo { der: spki.raw.to_vec(), algorithm, key: range_in(spki.raw, key) })
    }

    /// Reads a SubjectPublicKeyInfo from its encoding – nothing may follow it.
    pub fn from_der(bytes: &[u8]) -> Result<Self, DerError> {
        SubjectPublicKeyInfo::read(&der::parse(bytes)?)
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> &AlgorithmIdentifier {
        &self.algorithm
    }

    /// The subjectPublicKey's octets: an RSAPublicKey, an EC point, an Ed25519 key …
    pub fn key(&self) -> &[u8] {
        &self.der[self.key.clone()]
    }

    /// The encoding – what TLSA's selector 1 (RFC 6698, 2.1.2) and aws-lc-rs's public keys take.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }
}

/// A distinguished name (RFC 5280, 4.1.2.4), kept as its encoding; two names are equal if their encodings are.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Name(Vec<u8>);

impl Name {
    /// Reads a Name: a SEQUENCE of SETs, in DER's order, of type and value.
    pub fn read(name: &Tlv<'_>) -> Result<Self, DerError> {
        let mut reader = name.sequence()?;
        while !reader.is_empty() {
            let set = reader.read()?.expect(tag::SET)?;
            let attributes = set.set_of()?;
            if attributes.is_empty() {
                return Err(DerError::Invalid("RelativeDistinguishedName without an attribute"));
            }
            for attribute in attributes {
                let mut inner = attribute.sequence()?;
                inner.read()?.oid()?;
                inner.read()?;
                inner.finish()?;
            }
        }
        Ok(Name(name.raw.to_vec()))
    }

    /// The name of one commonName in a UTF8String, as kernoid names what it makes.
    pub fn with_common_name(common_name: &str) -> Self {
        let attribute = write::sequence(&[&write::oid(&Oid::new(oid::COMMON_NAME)), &write::utf8(common_name)]);
        Name(write::sequence(&[&write::set_of(&[&attribute])]))
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.0
    }

    /// The value of the first common name, if there is one.
    pub fn common_name(&self) -> Option<String> {
        self.attributes().into_iter().find_map(|(key, value)| (key == "CN").then_some(value))
    }

    /// The attributes in their order: short names for the usual types (`CN`, `O` …), others in dotted form; values
    /// that are no text as `#` and their DER in hex (RFC 4514, 2.4).
    pub fn attributes(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let Ok(tlv) = der::parse(&self.0) else { return out };
        let Ok(mut reader) = tlv.sequence() else { return out };
        while let Ok(set) = reader.read() {
            for attribute in set.set_of().unwrap_or_default() {
                let Ok(mut inner) = attribute.sequence() else { continue };
                let (Ok(oid), Ok(value)) = (inner.read().and_then(|t| t.oid()), inner.read()) else { continue };
                let key = match oid.to_string().as_str() {
                    "2.5.4.3" => "CN".to_owned(),
                    "2.5.4.6" => "C".to_owned(),
                    "2.5.4.7" => "L".to_owned(),
                    "2.5.4.8" => "ST".to_owned(),
                    "2.5.4.10" => "O".to_owned(),
                    "2.5.4.11" => "OU".to_owned(),
                    "2.5.4.5" => "serialNumber".to_owned(),
                    "2.5.4.97" => "organizationIdentifier".to_owned(),
                    other => other.to_owned(),
                };
                let value = value.text().unwrap_or_else(|_| format!("#{}", hex::encode(value.raw)));
                out.push((key, value));
            }
        }
        out
    }
}

impl fmt::Display for Name {
    /// The attributes in their order, as `O=…, CN=…`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.attributes().into_iter().map(|(k, v)| format!("{k}={v}")).collect();
        f.write_str(&parts.join(", "))
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

/// An extension (RFC 5280, 4.1.2.9) – its value is read by the caller, with the functions of [`ext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// extnID.
    pub oid: Oid,
    /// `critical` as written: absent (FALSE, as DER has it), or the BOOLEAN – `Some(false)` is a DEFAULT written out.
    pub critical: Option<bool>,
    /// extnValue's content: the extension's own DER.
    pub value: Vec<u8>,
}

impl Extension {
    /// An extension as DER writes it: `critical` only when true.
    pub fn new(oid: &str, critical: bool, value: Vec<u8>) -> Self {
        Extension { oid: Oid::new(oid), critical: critical.then_some(true), value }
    }

    /// Whether it is critical.
    pub fn is_critical(&self) -> bool {
        self.critical == Some(true)
    }

    /// Whether it is the extension `oid` (dotted).
    pub fn is(&self, oid: &str) -> bool {
        self.oid.is(oid)
    }

    /// Reads an Extension.
    pub fn read(extension: &Tlv<'_>) -> Result<Self, DerError> {
        let mut fields = extension.sequence()?;
        let oid = fields.read()?.oid()?;
        let critical = fields.optional(tag::BOOLEAN)?.map(|t| t.boolean()).transpose()?;
        let value = fields.read()?.octets()?;
        // The value is DER of its own: one value, nothing after it.
        der::parse(value)?;
        fields.finish()?;
        Ok(Extension { oid, critical, value: value.to_vec() })
    }

    /// Reads Extensions: a SEQUENCE of at least one.
    pub fn read_list(list: &Tlv<'_>) -> Result<Vec<Self>, DerError> {
        let values = list.sequence()?.all()?;
        if values.is_empty() {
            return Err(DerError::Invalid("Extensions without one"));
        }
        values.iter().map(Extension::read).collect()
    }

    /// The encoding.
    pub fn to_der(&self) -> Vec<u8> {
        let critical = self.critical.map(write::boolean).unwrap_or_default();
        write::sequence(&[&write::oid(&self.oid), &critical, &write::octets(&self.value)])
    }

    /// The encoding of Extensions.
    pub fn list_to_der(extensions: &[Extension]) -> Vec<u8> {
        let encoded: Vec<Vec<u8>> = extensions.iter().map(Extension::to_der).collect();
        let parts: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        write::sequence(&parts)
    }
}

/// The first extension `oid` (dotted) of a list.
pub fn find<'a>(extensions: &'a [Extension], oid: &str) -> Option<&'a Extension> {
    extensions.iter().find(|extension| extension.is(oid))
}

/// The values of the extensions kernoid reads and writes (RFC 5280, 4.2.1 and 5.3).
pub mod ext {
    use super::{DerError, Oid, Tlv, der, tag, write};

    /// basicConstraints (4.2.1.9).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BasicConstraints {
        /// `cA` as written: absent (FALSE), or the BOOLEAN – `Some(false)` is a DEFAULT written out.
        pub ca: Option<bool>,
        /// pathLenConstraint.
        pub path_length: Option<u64>,
    }

    impl BasicConstraints {
        /// Reads the value.
        pub fn read(value: &[u8]) -> Result<Self, DerError> {
            let mut fields = der::parse(value)?.sequence()?;
            let ca = fields.optional(tag::BOOLEAN)?.map(|t| t.boolean()).transpose()?;
            let path_length = fields.optional(tag::INTEGER)?.map(|t| t.u64()).transpose()?;
            fields.finish()?;
            Ok(BasicConstraints { ca, path_length })
        }

        /// Whether a CA.
        pub fn is_ca(&self) -> bool {
            self.ca == Some(true)
        }

        /// The value of a CA (`cA` TRUE) or of an end entity (empty), with an optional path length.
        pub fn write(ca: bool, path_length: Option<u64>) -> Vec<u8> {
            let ca = if ca { write::boolean(true) } else { Vec::new() };
            let path = path_length.map(write::integer).unwrap_or_default();
            write::sequence(&[&ca, &path])
        }
    }

    /// keyUsage (4.2.1.3): bit `n` of the RFC at `1 << n`.
    pub fn key_usage(value: &[u8]) -> Result<u16, DerError> {
        let (_, octets) = der::parse(value)?.bits()?;
        if octets.len() > 2 {
            return Err(DerError::Invalid("keyUsage of more than 9 bits"));
        }
        let mut bits = 0u16;
        for (i, byte) in octets.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    bits |= 1 << (i * 8 + bit);
                }
            }
        }
        Ok(bits)
    }

    /// extKeyUsage (4.2.1.12): the purposes.
    pub fn ext_key_usage(value: &[u8]) -> Result<Vec<Oid>, DerError> {
        let purposes = der::parse(value)?.sequence()?.all()?;
        if purposes.is_empty() {
            return Err(DerError::Invalid("extKeyUsage without a purpose"));
        }
        purposes.iter().map(Tlv::oid).collect()
    }

    /// subjectKeyIdentifier (4.2.1.2).
    pub fn subject_key_id(value: &[u8]) -> Result<Vec<u8>, DerError> {
        Ok(der::parse(value)?.octets()?.to_vec())
    }

    /// authorityInfoAccess (4.2.2.1): the URIs of the access descriptions of `method`; other kinds of names are
    /// left out.
    pub fn access_uris(value: &[u8], method: &str) -> Result<Vec<String>, DerError> {
        let mut out = Vec::new();
        let mut descriptions = der::parse(value)?.sequence()?;
        while !descriptions.is_empty() {
            let mut description = descriptions.read()?.sequence()?;
            let found = description.read()?.oid()?;
            let location = description.read()?;
            description.finish()?;
            if found.is(method)
                && let GeneralName::Uri(uri) = GeneralName::read(&location)?
            {
                out.push(uri);
            }
        }
        Ok(out)
    }

    /// A GeneralName (4.2.1.6) – the kinds kernoid reads; the others kept as their tag and encoding.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum GeneralName {
        /// rfc822Name [1].
        Email(String),
        /// dNSName [2].
        Dns(String),
        /// uniformResourceIdentifier [6].
        Uri(String),
        /// iPAddress [7]: 4 or 16 octets.
        Ip(Vec<u8>),
        /// Any other: its tag and its encoding.
        Other(u8, Vec<u8>),
    }

    impl GeneralName {
        /// Reads a GeneralName; IA5String's must be ASCII.
        pub fn read(name: &Tlv<'_>) -> Result<Self, DerError> {
            let ia5 = || {
                std::str::from_utf8(name.value)
                    .ok()
                    .filter(|text| text.is_ascii())
                    .map(str::to_owned)
                    .ok_or(DerError::Invalid("IA5String"))
            };
            Ok(match name.tag {
                t if t == tag::context(1) => GeneralName::Email(ia5()?),
                t if t == tag::context(2) => GeneralName::Dns(ia5()?),
                t if t == tag::context(6) => GeneralName::Uri(ia5()?),
                t if t == tag::context(7) => {
                    if !matches!(name.value.len(), 4 | 16) {
                        return Err(DerError::Invalid("iPAddress"));
                    }
                    GeneralName::Ip(name.value.to_vec())
                }
                t => GeneralName::Other(t, name.raw.to_vec()),
            })
        }
    }

    /// subjectAltName (4.2.1.6): the names, at least one.
    pub fn subject_alt_names(value: &[u8]) -> Result<Vec<GeneralName>, DerError> {
        let names = der::parse(value)?.sequence()?.all()?;
        if names.is_empty() {
            return Err(DerError::Invalid("subjectAltName without a name"));
        }
        names.iter().map(GeneralName::read).collect()
    }

    /// The value of a subjectAltName of DNS names; a name that is not ASCII (IA5String) is refused – write A-labels.
    pub fn write_dns_names(names: &[impl AsRef<str>]) -> Result<Vec<u8>, DerError> {
        if names.is_empty() {
            return Err(DerError::Invalid("subjectAltName without a name"));
        }
        let encoded = names
            .iter()
            .map(|name| {
                let name = name.as_ref();
                if name.is_ascii() {
                    Ok(write::tlv(tag::context(2), name.as_bytes()))
                } else {
                    Err(DerError::Invalid("IA5String"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let parts: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        Ok(write::sequence(&parts))
    }

    /// cRLReason (5.3.1): the code.
    pub fn crl_reason(value: &[u8]) -> Result<u64, DerError> {
        let code = der::parse(value)?.expect(tag::ENUMERATED)?.integer_bytes()?;
        Tlv::unsigned(code)
    }
}

/// Fields of a certificate or a CRL's TBS part read with `fields`, and the outer SEQUENCE's three values.
struct Signed<'a> {
    tbs: Tlv<'a>,
    algorithm: AlgorithmIdentifier,
    signature: Vec<u8>,
}

fn read_signed(bytes: &[u8]) -> Result<Signed<'_>, DerError> {
    let outer = der::parse(bytes)?;
    let mut fields = outer.sequence()?;
    let tbs = fields.expect(tag::SEQUENCE)?;
    let algorithm = AlgorithmIdentifier::read(&fields.read()?)?;
    let signature = fields.read()?.bit_octets()?.to_vec();
    fields.finish()?;
    Ok(Signed { tbs, algorithm, signature })
}

/// A certificate (RFC 5280, 4.1) of version 1, 2 or 3, of any algorithm.
#[derive(Clone)]
pub struct Certificate {
    der: Vec<u8>,
    tbs: Range<usize>,
    version: u8,
    serial: Vec<u8>,
    tbs_algorithm: AlgorithmIdentifier,
    issuer: Name,
    not_before: Time,
    not_after: Time,
    subject: Name,
    public_key: SubjectPublicKeyInfo,
    extensions: Vec<Extension>,
    signature_algorithm: AlgorithmIdentifier,
    signature: Vec<u8>,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der == other.der
    }
}

impl Eq for Certificate {}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Certificate({})", self.subject)
    }
}

impl Certificate {
    /// Reads a certificate from DER.
    pub fn read(bytes: &[u8]) -> Result<Self, DerError> {
        let Signed { tbs, algorithm, signature } = read_signed(bytes)?;
        let mut fields = tbs.sequence()?;
        let version = match fields.optional(tag::context_constructed(0))? {
            // version is DEFAULT v1: written, it is v2 or v3.
            Some(explicit) => match explicit_inner(&explicit)?.u64()? {
                1 => 2,
                2 => 3,
                0 => return Err(DerError::Invalid("version v1 written out")),
                _ => return Err(DerError::Invalid("certificate version")),
            },
            None => 1,
        };
        let serial = fields.expect(tag::INTEGER)?.integer_bytes()?.to_vec();
        let tbs_algorithm = AlgorithmIdentifier::read(&fields.read()?)?;
        let issuer = Name::read(&fields.read()?)?;
        let mut validity = fields.read()?.sequence()?;
        let not_before = validity.read()?.time()?;
        let not_after = validity.read()?.time()?;
        validity.finish()?;
        let subject = Name::read(&fields.read()?)?;
        let public_key = SubjectPublicKeyInfo::read(&fields.read()?)?;
        for unique_id in [1, 2] {
            if let Some(id) = fields.optional(tag::context(unique_id))? {
                if version < 2 {
                    return Err(DerError::Invalid("a unique identifier before version 2"));
                }
                // A BIT STRING, implicitly tagged.
                der::parse(&write::tlv(tag::BIT_STRING, id.value))?.bits()?;
            }
        }
        let extensions = match fields.optional(tag::context_constructed(3))? {
            Some(_) if version < 3 => return Err(DerError::Invalid("extensions before version 3")),
            Some(explicit) => Extension::read_list(&explicit_inner(&explicit)?)?,
            None => Vec::new(),
        };
        fields.finish()?;
        Ok(Certificate {
            tbs: range_in(bytes, tbs.raw),
            der: bytes.to_vec(),
            version,
            serial,
            tbs_algorithm,
            issuer,
            not_before,
            not_after,
            subject,
            public_key,
            extensions,
            signature_algorithm: algorithm,
            signature,
        })
    }

    /// Reads a certificate from PEM (`-----BEGIN CERTIFICATE-----`) or DER.
    pub fn read_pem_or_der(bytes: &[u8]) -> Result<Self, DerError> {
        match pem(bytes) {
            Some(der) => Certificate::read(&der),
            None => Certificate::read(bytes),
        }
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// tbsCertificate's encoding – what the signature is over.
    pub fn tbs(&self) -> &[u8] {
        &self.der[self.tbs.clone()]
    }

    /// The version: 1, 2 or 3.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The serial number's content octets (an INTEGER's, two's complement).
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    /// The signature algorithm inside tbsCertificate – RFC 5280, 4.1.1.2 has it equal to the one outside.
    pub fn tbs_algorithm(&self) -> &AlgorithmIdentifier {
        &self.tbs_algorithm
    }

    /// The issuer.
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// The subject.
    pub fn subject(&self) -> &Name {
        &self.subject
    }

    /// The beginning of its validity.
    pub fn not_before(&self) -> Time {
        self.not_before
    }

    /// The end of its validity.
    pub fn not_after(&self) -> Time {
        self.not_after
    }

    /// The subject's public key.
    pub fn public_key(&self) -> &SubjectPublicKeyInfo {
        &self.public_key
    }

    /// The extensions, in their order.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// The signature algorithm outside tbsCertificate.
    pub fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// The signature's octets.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// The DER inside the first PEM block of a certificate (RFC 7468), if `bytes` are PEM.
pub fn pem(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let start = text.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = start + text[start..].find("-----END CERTIFICATE-----")?;
    let body: String = text[start..end].chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(body).ok()
}

/// tbsCertificate of version 3, to be signed: [`to_der`](TbsCertificate::to_der) gives what the signature is over,
/// [`signed`] the certificate.
#[derive(Debug, Clone)]
pub struct TbsCertificate {
    /// The serial number, an unsigned big-endian magnitude (RFC 5280, 4.1.2.2: positive, at most 20 octets).
    pub serial: Vec<u8>,
    /// The signature algorithm – the same is written outside.
    pub signature: AlgorithmIdentifier,
    /// The issuer.
    pub issuer: Name,
    /// The beginning of its validity, to the second.
    pub not_before: Time,
    /// The end of its validity, to the second.
    pub not_after: Time,
    /// The subject.
    pub subject: Name,
    /// The subject's public key.
    pub public_key: SubjectPublicKeyInfo,
    /// The extensions; none, and the field is left out.
    pub extensions: Vec<Extension>,
}

impl TbsCertificate {
    /// The encoding: times as RFC 5280, 4.1.2.5 has them – UTCTime through 2049, GeneralizedTime from 2050.
    pub fn to_der(&self) -> Vec<u8> {
        let validity =
            write::sequence(&[&write::certificate_time(self.not_before), &write::certificate_time(self.not_after)]);
        let extensions = if self.extensions.is_empty() {
            Vec::new()
        } else {
            write::explicit(3, &Extension::list_to_der(&self.extensions))
        };
        write::sequence(&[
            &write::explicit(0, &write::integer(2)),
            &write::unsigned(&self.serial),
            self.signature.as_der(),
            self.issuer.as_der(),
            &validity,
            self.subject.as_der(),
            self.public_key.as_der(),
            &extensions,
        ])
    }
}

/// A certificate or a certification request: the signed part, the algorithm and the signature's octets.
pub fn signed(tbs: &[u8], algorithm: &AlgorithmIdentifier, signature: &[u8]) -> Vec<u8> {
    write::sequence(&[tbs, algorithm.as_der(), &write::bits(signature)])
}

/// A certification request (PKCS #10, RFC 2986) of version 1.
#[derive(Clone)]
pub struct CertificationRequest {
    der: Vec<u8>,
    info: Range<usize>,
    subject: Name,
    public_key: SubjectPublicKeyInfo,
    extensions: Vec<Extension>,
    signature_algorithm: AlgorithmIdentifier,
    signature: Vec<u8>,
}

impl fmt::Debug for CertificationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertificationRequest({})", self.subject)
    }
}

impl CertificationRequest {
    /// certificationRequestInfo of `subject` and `public_key` with the requested `extensions` (an extensionRequest
    /// attribute, PKCS #9; none and the attributes are empty) – what the signature is over.
    pub fn info(subject: &Name, public_key: &SubjectPublicKeyInfo, extensions: &[Extension]) -> Vec<u8> {
        let attributes = if extensions.is_empty() {
            write::tlv(tag::context_constructed(0), &[])
        } else {
            let values = write::set_of(&[&Extension::list_to_der(extensions)]);
            let attribute = write::sequence(&[&write::oid(&Oid::new(oid::EXTENSION_REQUEST)), &values]);
            write::tlv(tag::context_constructed(0), &attribute)
        };
        write::sequence(&[&write::integer(0), subject.as_der(), public_key.as_der(), &attributes])
    }

    /// Reads a request: version 1; of the attributes only extensionRequest is read, others are skipped.
    pub fn read(bytes: &[u8]) -> Result<Self, DerError> {
        let Signed { tbs, algorithm, signature } = read_signed(bytes)?;
        let mut fields = tbs.sequence()?;
        if fields.expect(tag::INTEGER)?.u64()? != 0 {
            return Err(DerError::Invalid("certification request version"));
        }
        let subject = Name::read(&fields.read()?)?;
        let public_key = SubjectPublicKeyInfo::read(&fields.read()?)?;
        let attributes = fields.expect(tag::context_constructed(0))?;
        fields.finish()?;
        let mut extensions = Vec::new();
        for attribute in attributes.set_of()? {
            let mut inner = attribute.sequence()?;
            let kind = inner.read()?.oid()?;
            let values = inner.read()?.expect(tag::SET)?.set_of()?;
            inner.finish()?;
            if kind.is(oid::EXTENSION_REQUEST) {
                if values.len() != 1 || !extensions.is_empty() {
                    return Err(DerError::Invalid("extensionRequest"));
                }
                extensions = Extension::read_list(&values[0])?;
            }
        }
        Ok(CertificationRequest {
            info: range_in(bytes, tbs.raw),
            der: bytes.to_vec(),
            subject,
            public_key,
            extensions,
            signature_algorithm: algorithm,
            signature,
        })
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// certificationRequestInfo's encoding – what the signature is over.
    pub fn info_der(&self) -> &[u8] {
        &self.der[self.info.clone()]
    }

    /// The subject.
    pub fn subject(&self) -> &Name {
        &self.subject
    }

    /// The public key.
    pub fn public_key(&self) -> &SubjectPublicKeyInfo {
        &self.public_key
    }

    /// The extensions requested.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// The signature algorithm.
    pub fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// The signature's octets.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

/// An entry of a CRL (RFC 5280, 5.1.2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedEntry {
    /// The serial number's content octets.
    pub serial: Vec<u8>,
    /// revocationDate.
    pub date: Time,
    /// crlEntryExtensions.
    pub extensions: Vec<Extension>,
}

/// A certificate revocation list (RFC 5280, 5) of version 1 or 2.
#[derive(Clone)]
pub struct Crl {
    der: Vec<u8>,
    tbs: Range<usize>,
    version: u8,
    tbs_algorithm: AlgorithmIdentifier,
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    revoked: Vec<RevokedEntry>,
    extensions: Vec<Extension>,
    signature_algorithm: AlgorithmIdentifier,
    signature: Vec<u8>,
}

impl fmt::Debug for Crl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Crl({}, {})", self.issuer, self.this_update)
    }
}

impl Crl {
    /// Reads a CRL from DER.
    pub fn read(bytes: &[u8]) -> Result<Self, DerError> {
        let Signed { tbs, algorithm, signature } = read_signed(bytes)?;
        let mut fields = tbs.sequence()?;
        let version = match fields.optional(tag::INTEGER)? {
            Some(version) if version.u64()? == 1 => 2,
            Some(_) => return Err(DerError::Invalid("CRL version")),
            None => 1,
        };
        let tbs_algorithm = AlgorithmIdentifier::read(&fields.read()?)?;
        let issuer = Name::read(&fields.read()?)?;
        let this_update = fields.read()?.time()?;
        let next_update = match fields.peek() {
            Some(tag::UTC_TIME | tag::GENERALIZED_TIME) => Some(fields.read()?.time()?),
            _ => None,
        };
        let mut revoked = Vec::new();
        if let Some(list) = fields.optional(tag::SEQUENCE)? {
            let mut entries = list.contents()?;
            while !entries.is_empty() {
                let mut entry = entries.read()?.sequence()?;
                let serial = entry.expect(tag::INTEGER)?.integer_bytes()?.to_vec();
                let date = entry.read()?.time()?;
                let extensions = match entry.optional(tag::SEQUENCE)? {
                    Some(_) if version < 2 => return Err(DerError::Invalid("entry extensions before version 2")),
                    Some(list) => Extension::read_list(&list)?,
                    None => Vec::new(),
                };
                entry.finish()?;
                revoked.push(RevokedEntry { serial, date, extensions });
            }
        }
        let extensions = match fields.optional(tag::context_constructed(0))? {
            Some(_) if version < 2 => return Err(DerError::Invalid("extensions before version 2")),
            Some(explicit) => Extension::read_list(&explicit_inner(&explicit)?)?,
            None => Vec::new(),
        };
        fields.finish()?;
        Ok(Crl {
            tbs: range_in(bytes, tbs.raw),
            der: bytes.to_vec(),
            version,
            tbs_algorithm,
            issuer,
            this_update,
            next_update,
            revoked,
            extensions,
            signature_algorithm: algorithm,
            signature,
        })
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// tbsCertList's encoding – what the signature is over.
    pub fn tbs(&self) -> &[u8] {
        &self.der[self.tbs.clone()]
    }

    /// The version: 1 or 2.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The signature algorithm inside tbsCertList.
    pub fn tbs_algorithm(&self) -> &AlgorithmIdentifier {
        &self.tbs_algorithm
    }

    /// The issuer.
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// When it was issued.
    pub fn this_update(&self) -> Time {
        self.this_update
    }

    /// When the next is due, if it says.
    pub fn next_update(&self) -> Option<Time> {
        self.next_update
    }

    /// The revoked certificates.
    pub fn revoked(&self) -> &[RevokedEntry] {
        &self.revoked
    }

    /// crlExtensions.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// The signature algorithm outside tbsCertList.
    pub fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// The signature's octets.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}
