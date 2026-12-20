// SPDX-License-Identifier: MIT
//! ISO/IEC 18013-5 mdocs as OpenID4VP and OpenID4VCI carry them (KPR 0022, 8): COSE_Sign1 (RFC 9052) with the
//! algorithms of section 3.1, the mobile security object (MSO) and its value digests, `IssuerSigned` issued and read,
//! documents of a `DeviceResponse` made by the holder – only the elements asked for, with a device signature over the
//! session transcript – and verified, and the session transcripts of OpenID4VP's handovers (its appendix B.2.6).
//!
//! CBOR is kernoid-codec's. Digests are over the encoding of each `IssuerSignedItemBytes` (tag 24 around the item's
//! bytes as received); an issuer that wrote that tag or byte string with a longer head than needed is refused.
//! Device MACs (`deviceMac`) are not taken – they need the reader's key of a proximity session (KPR 0022, Open
//! questions).

use std::collections::{BTreeMap, BTreeSet};

use kernoid_codec::cbor::{self, Options, Value};
use serde_json::{Map, Value as Json};

use crate::{
    jose::{Algorithm, Curve, JoseError, PublicKey, SigningKey, b64, sha256},
    status::Reference,
    trust::{Anchors, TrustError, check_chain},
};

/// The `format` of mdocs in OpenID4VP and OpenID4VCI.
pub const FORMAT: &str = "mso_mdoc";

/// Why an mdoc was refused.
#[derive(Debug, thiserror::Error)]
pub enum MdocError {
    #[error("{0}")]
    Cbor(#[from] cbor::Invalid),
    #[error("{0}")]
    Jose(#[from] JoseError),
    #[error("{0}")]
    Trust(#[from] TrustError),
    #[error("malformed: {0}")]
    Malformed(&'static str),
    #[error("a value digest does not match: {0}")]
    Digest(String),
    #[error("not valid at this time")]
    Time,
    #[error("the device signature does not hold")]
    DeviceSignature,
}

type Result<T, E = MdocError> = std::result::Result<T, E>;

fn bad(what: &'static str) -> MdocError {
    MdocError::Malformed(what)
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

/// A map with text keys.
fn tmap(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(pairs.into_iter().map(|(k, v)| (text(k), v)).collect())
}

/// `#6.24(bstr .cbor value)`.
fn embed(value: &Value) -> Result<Value> {
    Ok(Value::Tag(24, Box::new(Value::Bytes(cbor::encode(value)?))))
}

/// The item inside a `#6.24(bstr)`, with its bytes.
fn embedded(value: &Value) -> Result<(Value, &[u8])> {
    match value {
        Value::Tag(24, inner) => {
            let bytes = inner.as_bytes().ok_or(bad("tag 24 around something not bytes"))?;
            Ok((cbor::decode_with(bytes, &Options::ALL)?, bytes))
        }
        _ => Err(bad("tag 24 expected")),
    }
}

fn field<'a>(map: &'a Value, key: &'static str) -> Result<&'a Value> {
    map.text_key(key).ok_or(MdocError::Malformed(key))
}

// ---- Time ----

/// Seconds since 1970 of a `tdate` (`#6.0` of RFC 3339's date-time in UTC, without fractions – ISO/IEC 18013-5, 7.1).
pub fn read_tdate(value: &Value) -> Result<i64> {
    let s = match value {
        Value::Tag(0, inner) => inner.as_text().ok_or(bad("tdate"))?,
        _ => return Err(bad("tdate")),
    };
    let b = s.as_bytes();
    let digits = |range: std::ops::Range<usize>| -> Result<i64> {
        let part = b.get(range).ok_or(bad("tdate"))?;
        if !part.iter().all(u8::is_ascii_digit) {
            return Err(bad("tdate"));
        }
        Ok(part.iter().fold(0, |n, d| n * 10 + i64::from(d - b'0')))
    };
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
    {
        return Err(bad("tdate: YYYY-MM-DDThh:mm:ssZ"));
    }
    let (y, m, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hh, mm, ss) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    let leap = |y: i64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let month_days = [31, if leap(y) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&m) || d < 1 || d > month_days[(m - 1) as usize] || hh > 23 || mm > 59 || ss > 59 {
        return Err(bad("tdate"));
    }
    Ok(days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// A `tdate` of seconds since 1970.
pub fn tdate(unix: i64) -> Value {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    Value::Tag(
        0,
        Box::new(Value::Text(format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            secs / 60 % 60,
            secs % 60
        ))),
    )
}

// Howard Hinnant's algorithms for the proleptic Gregorian calendar.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

// ---- COSE ----

/// The COSE algorithm identifier (RFC 9053, RFC 8812).
pub fn cose_algorithm(algorithm: Algorithm) -> Option<i128> {
    Some(match algorithm {
        Algorithm::Es256 => -7,
        Algorithm::Es384 => -35,
        Algorithm::Es512 => -36,
        Algorithm::EdDsa => -8,
        _ => return None,
    })
}

fn from_cose_algorithm(id: i128) -> Option<Algorithm> {
    Some(match id {
        -7 => Algorithm::Es256,
        -35 => Algorithm::Es384,
        -36 => Algorithm::Es512,
        -8 => Algorithm::EdDsa,
        _ => return None,
    })
}

/// A public key as a COSE_Key (RFC 9053, 7).
pub fn cose_key(key: &PublicKey) -> Value {
    match key {
        PublicKey::Ec { curve, x, y } => {
            let crv = match curve {
                Curve::P256 => 1,
                Curve::P384 => 2,
                Curve::P521 => 3,
            };
            Value::Map(vec![
                (Value::Int(1), Value::Int(2)),
                (Value::Int(-1), Value::Int(crv)),
                (Value::Int(-2), Value::Bytes(x.clone())),
                (Value::Int(-3), Value::Bytes(y.clone())),
            ])
        }
        PublicKey::Ed25519(x) => Value::Map(vec![
            (Value::Int(1), Value::Int(1)),
            (Value::Int(-1), Value::Int(6)),
            (Value::Int(-2), Value::Bytes(x.clone())),
        ]),
        PublicKey::Rsa { .. } => Value::Null,
    }
}

/// Reads a COSE_Key of an EC2 (P-256, P-384, P-521) or OKP (Ed25519) key; the point must lie on its curve.
pub fn read_cose_key(value: &Value) -> Result<PublicKey> {
    let int = |k| value.int_key(k).and_then(Value::as_int);
    let bytes = |k| value.int_key(k).and_then(Value::as_bytes);
    match (int(1), int(-1)) {
        (Some(2), Some(crv)) => {
            let curve = match crv {
                1 => Curve::P256,
                2 => Curve::P384,
                3 => Curve::P521,
                _ => return Err(bad("COSE_Key: curve")),
            };
            let (x, y) = (bytes(-2).ok_or(bad("COSE_Key: x"))?, bytes(-3).ok_or(bad("COSE_Key: y"))?);
            Ok(PublicKey::from_point(curve, &[&[4][..], x, y].concat())?)
        }
        (Some(1), Some(6)) => {
            let x = bytes(-2).filter(|x| x.len() == 32).ok_or(bad("COSE_Key: x"))?;
            Ok(PublicKey::Ed25519(x.to_vec()))
        }
        _ => Err(bad("COSE_Key: only EC2 and Ed25519")),
    }
}

fn sig_structure(protected: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    Ok(cbor::encode(&Value::Array(vec![
        text("Signature1"),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.to_vec()),
    ]))?)
}

/// A COSE_Sign1 (untagged, as ISO/IEC 18013-5 carries it) of `payload` – detached when `detached` – with `x5chain`
/// (label 33) in the unprotected header when given.
pub fn sign1(key: &SigningKey, payload: &[u8], detached: bool, x5chain: &[Vec<u8>]) -> Result<Value> {
    sign1_with(key, Vec::new(), payload, detached, x5chain)
}

/// [`sign1`] with further protected headers beside `alg`.
pub fn sign1_with(
    key: &SigningKey,
    protected: Vec<(Value, Value)>,
    payload: &[u8],
    detached: bool,
    x5chain: &[Vec<u8>],
) -> Result<Value> {
    let alg = cose_algorithm(key.algorithm()).ok_or(bad("no COSE algorithm for this key"))?;
    let mut headers = vec![(Value::Int(1), Value::Int(alg))];
    headers.extend(protected);
    let protected = cbor::encode(&Value::Map(headers))?;
    let signature = key.sign(&sig_structure(&protected, payload)?);
    let unprotected = match x5chain {
        [] => Value::Map(Vec::new()),
        [one] => Value::Map(vec![(Value::Int(33), Value::Bytes(one.clone()))]),
        many => Value::Map(vec![(Value::Int(33), Value::Array(many.iter().cloned().map(Value::Bytes).collect()))]),
    };
    Ok(Value::Array(vec![
        Value::Bytes(protected),
        unprotected,
        if detached { Value::Null } else { Value::Bytes(payload.to_vec()) },
        Value::Bytes(signature),
    ]))
}

/// A COSE_Sign1 as read: its algorithm, `x5chain`, payload (if not detached), and what it signs over.
#[derive(Debug, Clone)]
pub struct Sign1 {
    pub algorithm: Algorithm,
    pub x5chain: Vec<Vec<u8>>,
    pub payload: Option<Vec<u8>>,
    /// The protected header, read.
    pub headers: Value,
    protected: Vec<u8>,
    signature: Vec<u8>,
}

impl Sign1 {
    /// Reads a COSE_Sign1, tagged (18) or not: the algorithm in the protected header, no critical headers.
    pub fn read(value: &Value) -> Result<Self> {
        let value = match value {
            Value::Tag(18, inner) => inner,
            v => v,
        };
        let Value::Array(parts) = value else { return Err(bad("COSE_Sign1")) };
        let [protected, unprotected, payload, signature] = parts.as_slice() else {
            return Err(bad("COSE_Sign1: four parts"));
        };
        let protected = protected.as_bytes().ok_or(bad("COSE_Sign1: protected"))?.to_vec();
        let headers =
            if protected.is_empty() { Value::Map(Vec::new()) } else { cbor::decode_with(&protected, &Options::ALL)? };
        if !matches!(headers, Value::Map(_)) || !matches!(unprotected, Value::Map(_)) {
            return Err(bad("COSE_Sign1: headers"));
        }
        if headers.int_key(2).is_some() || unprotected.int_key(2).is_some() {
            return Err(bad("COSE_Sign1: critical headers"));
        }
        if unprotected.int_key(1).is_some() {
            return Err(bad("COSE_Sign1: the algorithm must be protected"));
        }
        let algorithm = headers
            .int_key(1)
            .and_then(Value::as_int)
            .and_then(from_cose_algorithm)
            .ok_or(bad("COSE_Sign1: algorithm"))?;
        let chain = headers.int_key(33).or_else(|| unprotected.int_key(33));
        let x5chain = match chain {
            None => Vec::new(),
            Some(Value::Bytes(one)) => vec![one.clone()],
            Some(Value::Array(many)) if many.len() >= 2 => {
                many.iter().map(|c| c.as_bytes().map(<[u8]>::to_vec).ok_or(bad("x5chain"))).collect::<Result<_>>()?
            }
            Some(_) => return Err(bad("x5chain")),
        };
        let payload = match payload {
            Value::Null => None,
            Value::Bytes(b) => Some(b.clone()),
            _ => return Err(bad("COSE_Sign1: payload")),
        };
        let signature = signature.as_bytes().ok_or(bad("COSE_Sign1: signature"))?.to_vec();
        Ok(Self { algorithm, x5chain, payload, headers, protected, signature })
    }

    /// Checks the signature with `key` over the payload – or over `detached` when it is detached.
    pub fn verify(&self, key: &PublicKey, allowed: &[Algorithm], detached: Option<&[u8]>) -> Result<()> {
        if !allowed.contains(&self.algorithm) {
            return Err(JoseError::Algorithm(self.algorithm.name().into()).into());
        }
        let payload = match (&self.payload, detached) {
            (Some(p), None) => p.as_slice(),
            (None, Some(d)) => d,
            _ => return Err(bad("COSE_Sign1: payload attached and detached")),
        };
        Ok(key.verify(self.algorithm, &sig_structure(&self.protected, payload)?, &self.signature)?)
    }
}

// ---- Issuing ----

/// What an issuer puts into an mdoc.
#[derive(Debug, Clone)]
pub struct Issue<'a> {
    pub doctype: &'a str,
    /// Per namespace, the data elements.
    pub namespaces: Vec<(String, Vec<(String, Value)>)>,
    /// The holder's key (the MSO's `deviceKeyInfo`).
    pub device_key: &'a PublicKey,
    pub signed: i64,
    pub valid_from: i64,
    pub valid_until: i64,
    /// The issuer's certificate chain (DER, leaf first, no anchor).
    pub x5chain: Vec<Vec<u8>>,
    pub status: Option<Reference>,
    /// Digests without an element in each namespace, so that the count of elements does not show.
    pub decoys: usize,
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    aws_lc_rs::rand::fill(&mut out).expect("random bytes");
    out
}

/// Issues an mdoc: its `IssuerSigned` (CBOR). Digest ids are random and unique, each element carries 32 random bytes.
pub fn issue(key: &SigningKey, m: Issue<'_>) -> Result<Vec<u8>> {
    let mut ids = BTreeSet::new();
    let mut fresh = || loop {
        let id = u32::from_be_bytes(random::<4>()) & 0x7fff_ffff;
        if ids.insert(id) {
            return id;
        }
    };
    let mut namespaces = Vec::new();
    let mut digests = Vec::new();
    for (ns, elements) in &m.namespaces {
        let mut items = Vec::new();
        let mut ns_digests = Vec::new();
        for (name, value) in elements {
            let id = fresh();
            let item = tmap(vec![
                ("digestID", Value::Int(id.into())),
                ("random", Value::Bytes(random::<32>().to_vec())),
                ("elementIdentifier", text(name)),
                ("elementValue", value.clone()),
            ]);
            let bytes = embed(&item)?;
            ns_digests.push((Value::Int(id.into()), Value::Bytes(sha256(&cbor::encode(&bytes)?))));
            items.push(bytes);
        }
        for _ in 0..m.decoys {
            ns_digests.push((Value::Int(fresh().into()), Value::Bytes(random::<32>().to_vec())));
        }
        namespaces.push((text(ns), Value::Array(items)));
        digests.push((text(ns), Value::Map(ns_digests)));
    }
    let mut mso = vec![
        ("version", text("1.0")),
        ("digestAlgorithm", text("SHA-256")),
        ("valueDigests", Value::Map(digests)),
        ("deviceKeyInfo", tmap(vec![("deviceKey", cose_key(m.device_key))])),
        ("docType", text(m.doctype)),
        (
            "validityInfo",
            tmap(vec![
                ("signed", tdate(m.signed)),
                ("validFrom", tdate(m.valid_from)),
                ("validUntil", tdate(m.valid_until)),
            ]),
        ),
    ];
    if let Some(r) = &m.status {
        mso.push((
            "status",
            tmap(vec![("status_list", tmap(vec![("idx", Value::Int(r.index as i128)), ("uri", text(&r.uri))]))]),
        ));
    }
    let payload = cbor::encode(&embed(&tmap(mso))?)?;
    let auth = sign1(key, &payload, false, &m.x5chain)?;
    Ok(cbor::encode(&tmap(vec![("nameSpaces", Value::Map(namespaces)), ("issuerAuth", auth)]))?)
}

// ---- Reading ----

/// An `IssuerSigned` as read and checked against its MSO – the issuer's signature not yet against anchors.
#[derive(Debug, Clone)]
pub struct IssuerSigned {
    pub doctype: String,
    /// Per namespace, element → value, of the elements present.
    pub elements: BTreeMap<String, BTreeMap<String, Value>>,
    pub device_key: PublicKey,
    pub signed: i64,
    pub valid_from: i64,
    pub valid_until: i64,
    pub status: Option<Reference>,
    pub issuer_auth: Sign1,
    /// The items as received, per namespace and element – for a presentation.
    items: BTreeMap<String, BTreeMap<String, Value>>,
}

impl IssuerSigned {
    /// Reads `IssuerSigned`: every element's digest must be the MSO's for its digest id, ids unique per namespace.
    pub fn read(value: &Value) -> Result<Self> {
        let auth = Sign1::read(field(value, "issuerAuth")?)?;
        let payload = auth.payload.as_deref().ok_or(bad("issuerAuth: detached"))?;
        let (mso, _) = embedded(&cbor::decode_with(payload, &Options::ALL)?)?;
        if field(&mso, "version")?.as_text() != Some("1.0") {
            return Err(bad("MSO version"));
        }
        let hash = match field(&mso, "digestAlgorithm")?.as_text() {
            Some("SHA-256") => &aws_lc_rs::digest::SHA256,
            Some("SHA-384") => &aws_lc_rs::digest::SHA384,
            Some("SHA-512") => &aws_lc_rs::digest::SHA512,
            _ => return Err(bad("MSO digestAlgorithm")),
        };
        let doctype = field(&mso, "docType")?.as_text().ok_or(bad("docType"))?.to_string();
        let device_key = read_cose_key(field(field(&mso, "deviceKeyInfo")?, "deviceKey")?)?;
        let validity = field(&mso, "validityInfo")?;
        let (signed, valid_from, valid_until) = (
            read_tdate(field(validity, "signed")?)?,
            read_tdate(field(validity, "validFrom")?)?,
            read_tdate(field(validity, "validUntil")?)?,
        );
        if valid_from < signed || valid_from >= valid_until {
            return Err(bad("validity: signed ≤ validFrom < validUntil"));
        }
        let status = match mso.text_key("status") {
            None => None,
            Some(s) => {
                let list = field(s, "status_list")?;
                let index = field(list, "idx")?.as_int().and_then(|i| usize::try_from(i).ok()).ok_or(bad("idx"))?;
                let uri = field(list, "uri")?.as_text().ok_or(bad("uri"))?.to_string();
                Some(Reference { index, uri })
            }
        };
        let value_digests = field(&mso, "valueDigests")?;
        let mut elements = BTreeMap::new();
        let mut items_out = BTreeMap::new();
        if let Some(namespaces) = value.text_key("nameSpaces") {
            let Value::Map(namespaces) = namespaces else { return Err(bad("nameSpaces")) };
            for (ns, items) in namespaces {
                let ns = ns.as_text().ok_or(bad("namespace"))?;
                let digests = value_digests.text_key(ns).ok_or_else(|| MdocError::Digest(ns.into()))?;
                let Value::Array(items) = items else { return Err(bad("namespace items")) };
                let mut seen = BTreeSet::new();
                let (values, raw): (&mut BTreeMap<String, Value>, &mut BTreeMap<String, Value>) =
                    (elements.entry(ns.to_string()).or_default(), items_out.entry(ns.to_string()).or_default());
                for wrapped in items {
                    let (item, _) = embedded(wrapped)?;
                    let id = field(&item, "digestID")?.as_int().ok_or(bad("digestID"))?;
                    let name = field(&item, "elementIdentifier")?.as_text().ok_or(bad("elementIdentifier"))?;
                    if field(&item, "random")?.as_bytes().is_none_or(|r| r.len() < 16) {
                        return Err(bad("random: at least 16 bytes"));
                    }
                    let digest = aws_lc_rs::digest::digest(hash, &cbor::encode(wrapped)?);
                    if digests.int_key(id).and_then(Value::as_bytes) != Some(digest.as_ref()) {
                        return Err(MdocError::Digest(format!("{ns}/{name}")));
                    }
                    if !seen.insert(id) || values.contains_key(name) {
                        return Err(bad("an element or digest id twice"));
                    }
                    values.insert(name.to_string(), field(&item, "elementValue")?.clone());
                    raw.insert(name.to_string(), wrapped.clone());
                }
            }
        }
        Ok(Self {
            doctype,
            elements,
            device_key,
            signed,
            valid_from,
            valid_until,
            status,
            issuer_auth: auth,
            items: items_out,
        })
    }

    /// Checks the issuer's signature with its `x5chain` to `anchors` at `now`, and the validity; gives the issuer's
    /// subject.
    pub fn verify_issuer(&self, anchors: &Anchors, now: i64, leeway: i64, allowed: &[Algorithm]) -> Result<String> {
        let trusted = check_chain(&self.issuer_auth.x5chain, anchors, kernoid_codec::time::Time::from_unix(now))?;
        self.issuer_auth.verify(&trusted.key, allowed, None)?;
        if now + leeway < self.valid_from || now - leeway > self.valid_until {
            return Err(MdocError::Time);
        }
        Ok(trusted.subject())
    }

    /// The elements as JSON for DCQL (`{namespace: {element: value}}`; KPR 0022, 8.1).
    pub fn claims(&self) -> Json {
        Json::Object(
            self.elements
                .iter()
                .map(|(ns, e)| (ns.clone(), Json::Object(e.iter().map(|(k, v)| (k.clone(), to_json(v))).collect())))
                .collect(),
        )
    }

    /// A document of a `DeviceResponse` with only `reveal` (namespace, element), signed by `device_key` over
    /// `transcript`.
    pub fn present(&self, reveal: &[(String, String)], device_key: &SigningKey, transcript: &Value) -> Result<Value> {
        if device_key.public_key() != self.device_key {
            return Err(bad("not the device key of this mdoc"));
        }
        let mut namespaces: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
        for (ns, name) in reveal {
            let item = self.items.get(ns).and_then(|i| i.get(name)).ok_or(bad("an element it does not hold"))?;
            namespaces.entry(ns).or_default().push(item.clone());
        }
        let device_namespaces = embed(&Value::Map(Vec::new()))?;
        let authentication = embed(&Value::Array(vec![
            text("DeviceAuthentication"),
            transcript.clone(),
            text(&self.doctype),
            device_namespaces.clone(),
        ]))?;
        let signature = sign1(device_key, &cbor::encode(&authentication)?, true, &[])?;
        let auth = &self.issuer_auth;
        let issuer_auth = Value::Array(vec![
            Value::Bytes(auth.protected.clone()),
            match auth.x5chain.as_slice() {
                [one] => Value::Map(vec![(Value::Int(33), Value::Bytes(one.clone()))]),
                [] => Value::Map(Vec::new()),
                many => {
                    Value::Map(vec![(Value::Int(33), Value::Array(many.iter().cloned().map(Value::Bytes).collect()))])
                }
            },
            auth.payload.clone().map_or(Value::Null, Value::Bytes),
            Value::Bytes(auth.signature.clone()),
        ]);
        Ok(tmap(vec![
            ("docType", text(&self.doctype)),
            (
                "issuerSigned",
                tmap(vec![
                    (
                        "nameSpaces",
                        Value::Map(namespaces.into_iter().map(|(ns, items)| (text(ns), Value::Array(items))).collect()),
                    ),
                    ("issuerAuth", issuer_auth),
                ]),
            ),
            (
                "deviceSigned",
                tmap(vec![
                    ("nameSpaces", device_namespaces),
                    ("deviceAuth", tmap(vec![("deviceSignature", signature)])),
                ]),
            ),
        ]))
    }
}

/// An mdoc element as JSON: text, numbers, booleans, null, arrays and maps with text keys as they are; byte strings
/// as base64url; `tdate` and `full-date` (tags 0 and 1004) as their text.
pub fn to_json(value: &Value) -> Json {
    match value {
        Value::Int(i) => i64::try_from(*i).map(Json::from).unwrap_or_else(|_| Json::String(i.to_string())),
        Value::Bytes(b) => Json::String(b64(b)),
        Value::Text(t) => Json::String(t.clone()),
        Value::Array(a) => Json::Array(a.iter().map(to_json).collect()),
        Value::Map(m) => Json::Object(
            m.iter()
                .map(|(k, v)| (k.as_text().map(String::from).unwrap_or_else(|| format!("{k:?}")), to_json(v)))
                .collect::<Map<_, _>>(),
        ),
        Value::Tag(_, inner) => to_json(inner),
        Value::Float(f) => serde_json::Number::from_f64(*f).map_or(Json::Null, Json::Number),
        Value::Bool(b) => Json::Bool(*b),
        Value::Null => Json::Null,
    }
}

/// A `DeviceResponse` of documents (`status` 0).
pub fn device_response(documents: Vec<Value>) -> Result<Vec<u8>> {
    Ok(cbor::encode(&tmap(vec![
        ("version", text("1.0")),
        ("documents", Value::Array(documents)),
        ("status", Value::Int(0)),
    ]))?)
}

/// A verified document of a `DeviceResponse`.
#[derive(Debug, Clone)]
pub struct VerifiedDocument {
    pub doctype: String,
    pub issuer_subject: String,
    /// The elements disclosed, as JSON (`{namespace: {element: value}}`).
    pub claims: Json,
    pub status: Option<Reference>,
    pub valid_until: i64,
}

/// Verifies a `DeviceResponse` (CBOR): status 0, every document's issuer chain to `anchors` (per docType – `None`
/// refuses the type), its digests and validity, and the device signature over `transcript` with the MSO's key.
pub fn verify_device_response(
    bytes: &[u8],
    transcript: &Value,
    anchors: &dyn Fn(&str) -> Option<Anchors>,
    now: i64,
    leeway: i64,
    allowed: &[Algorithm],
) -> Result<Vec<VerifiedDocument>> {
    let response = cbor::decode_with(bytes, &Options::ALL)?;
    if field(&response, "version")?.as_text() != Some("1.0") {
        return Err(bad("DeviceResponse version"));
    }
    if field(&response, "status")?.as_int() != Some(0) {
        return Err(bad("DeviceResponse status"));
    }
    let Value::Array(documents) = field(&response, "documents")? else { return Err(bad("documents")) };
    if documents.is_empty() {
        return Err(bad("no documents"));
    }
    let mut out = Vec::new();
    for document in documents {
        let doctype = field(document, "docType")?.as_text().ok_or(bad("docType"))?;
        let issuer_signed = IssuerSigned::read(field(document, "issuerSigned")?)?;
        if issuer_signed.doctype != doctype {
            return Err(bad("docType differs from the MSO's"));
        }
        let anchors = anchors(doctype).ok_or(bad("an mdoc type that is not taken"))?;
        let issuer_subject = issuer_signed.verify_issuer(&anchors, now, leeway, allowed)?;
        let device_signed = field(document, "deviceSigned")?;
        let device_namespaces = field(device_signed, "nameSpaces")?;
        let (inner, _) = embedded(device_namespaces)?;
        if !matches!(&inner, Value::Map(m) if m.is_empty()) {
            return Err(bad("device-signed elements are not taken"));
        }
        let auth = field(device_signed, "deviceAuth")?;
        if auth.text_key("deviceMac").is_some() {
            return Err(bad("deviceMac is not taken"));
        }
        let signature = Sign1::read(field(auth, "deviceSignature")?)?;
        let authentication = embed(&Value::Array(vec![
            text("DeviceAuthentication"),
            transcript.clone(),
            text(doctype),
            device_namespaces.clone(),
        ]))?;
        signature
            .verify(&issuer_signed.device_key, allowed, Some(&cbor::encode(&authentication)?))
            .map_err(|_| MdocError::DeviceSignature)?;
        out.push(VerifiedDocument {
            doctype: doctype.into(),
            issuer_subject,
            claims: issuer_signed.claims(),
            status: issuer_signed.status.clone(),
            valid_until: issuer_signed.valid_until,
        });
    }
    Ok(out)
}

// ---- Session transcripts (OpenID4VP 1.0, B.2.6) ----

/// The session transcript of a presentation by redirect: `[null, null, ["OpenID4VPHandover", sha-256 of
/// [client_id, nonce, jwkThumbprint or null, response_uri]]]`.
pub fn openid4vp_transcript(
    client_id: &str,
    nonce: &str,
    thumbprint: Option<&[u8]>,
    response_uri: &str,
) -> Result<Value> {
    let info = cbor::encode(&Value::Array(vec![
        text(client_id),
        text(nonce),
        thumbprint.map_or(Value::Null, |t| Value::Bytes(t.to_vec())),
        text(response_uri),
    ]))?;
    Ok(Value::Array(vec![
        Value::Null,
        Value::Null,
        Value::Array(vec![text("OpenID4VPHandover"), Value::Bytes(sha256(&info))]),
    ]))
}

/// The session transcript of a presentation over the Digital Credentials API: `[null, null,
/// ["OpenID4VPDCAPIHandover", sha-256 of [origin, nonce, jwkThumbprint or null]]]`.
pub fn dc_api_transcript(origin: &str, nonce: &str, thumbprint: Option<&[u8]>) -> Result<Value> {
    let info = cbor::encode(&Value::Array(vec![
        text(origin),
        text(nonce),
        thumbprint.map_or(Value::Null, |t| Value::Bytes(t.to_vec())),
    ]))?;
    Ok(Value::Array(vec![
        Value::Null,
        Value::Null,
        Value::Array(vec![text("OpenID4VPDCAPIHandover"), Value::Bytes(sha256(&info))]),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestCa;

    const NOW: i64 = 1_800_000_000;
    const NS: &str = "dev.kernoid.membership.1";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// OpenID4VP 1.0, B.2.6.1: the example's handover and session transcript.
    #[test]
    fn the_openid4vp_handover_of_the_specification() {
        let thumbprint: Vec<u8> = (0..32)
            .map(|i| {
                u8::from_str_radix(
                    &"4283ec927ae0f208daaa2d026a814f2b22dca52cf85ffa8f3f8626c6bd669047"[2 * i..2 * i + 2],
                    16,
                )
                .unwrap()
            })
            .collect();
        let t = openid4vp_transcript(
            "x509_san_dns:example.com",
            "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA",
            Some(&thumbprint),
            "https://example.com/response",
        )
        .unwrap();
        assert_eq!(
            hex(&cbor::encode(&t).unwrap()),
            "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
        );
    }

    #[test]
    fn dates() {
        for t in [0, 951_782_400, 1_800_000_000, 4_102_444_799] {
            assert_eq!(read_tdate(&tdate(t)).unwrap(), t);
        }
        assert_eq!(read_tdate(&tdate(951_782_400)).unwrap(), 951_782_400); // 2000-02-29
        assert_eq!(tdate(951_782_400), Value::Tag(0, Box::new(text("2000-02-29T00:00:00Z"))));
        for bad in
            ["2001-02-29T00:00:00Z", "2024-01-01T00:00:00+01:00", "2024-01-01T00:00:00.5Z", "2024-13-01T00:00:00Z"]
        {
            assert!(read_tdate(&Value::Tag(0, Box::new(text(bad)))).is_err(), "{bad}");
        }
        assert!(read_tdate(&text("2024-01-01T00:00:00Z")).is_err(), "untagged");
    }

    struct Setup {
        ca: TestCa,
        holder: SigningKey,
        issued: Vec<u8>,
    }

    fn setup() -> Setup {
        let ca = TestCa::new("mdoc IACA");
        let issuer = SigningKey::generate(Algorithm::Es256).unwrap();
        let cert = ca.issue("Document Signer", &issuer.public_key(), &[]);
        let holder = SigningKey::generate(Algorithm::Es256).unwrap();
        let issued = issue(
            &issuer,
            Issue {
                doctype: "dev.kernoid.membership.1",
                namespaces: vec![(
                    NS.into(),
                    vec![
                        ("tenant".into(), text("Example e.V.")),
                        ("member_since".into(), Value::Tag(1004, Box::new(text("2020-01-01")))),
                        ("email".into(), text("ada@example.org")),
                    ],
                )],
                device_key: &holder.public_key(),
                signed: NOW - 10,
                valid_from: NOW - 10,
                valid_until: NOW + 3600,
                x5chain: vec![cert],
                status: Some(Reference { index: 7, uri: "https://kernoid.example/credentials/status/1".into() }),
                decoys: 2,
            },
        )
        .unwrap();
        Setup { ca, holder, issued }
    }

    #[test]
    fn issued_read_presented_verified() {
        let s = setup();
        let read = IssuerSigned::read(&cbor::decode_with(&s.issued, &Options::ALL).unwrap()).unwrap();
        assert_eq!(read.claims()[NS]["member_since"], "2020-01-01");
        assert_eq!(read.status.as_ref().unwrap().index, 7);
        let anchors = Anchors::new(&[s.ca.certificate()]).unwrap();
        assert_eq!(read.verify_issuer(&anchors, NOW, 5, Algorithm::DEFAULT).unwrap(), "CN=Document Signer");
        assert!(matches!(read.verify_issuer(&anchors, NOW + 7200, 5, Algorithm::DEFAULT), Err(MdocError::Time)));

        let transcript = openid4vp_transcript("x509_hash:abc", "n", None, "https://v.example/r").unwrap();
        let doc = read.present(&[(NS.into(), "tenant".into())], &s.holder, &transcript).unwrap();
        let response = device_response(vec![doc]).unwrap();
        let take = |d: &str| (d == "dev.kernoid.membership.1").then(|| anchors.clone());
        let verified = verify_device_response(&response, &transcript, &take, NOW, 5, Algorithm::DEFAULT).unwrap();
        assert_eq!(verified[0].claims, serde_json::json!({NS: {"tenant": "Example e.V."}}));
        assert!(!String::from_utf8_lossy(&response).contains("ada@example.org"), "the e-mail address stayed home");

        // Another transcript (another verifier, another nonce) breaks the device signature.
        let other = openid4vp_transcript("x509_hash:abc", "m", None, "https://v.example/r").unwrap();
        assert!(matches!(
            verify_device_response(&response, &other, &take, NOW, 5, Algorithm::DEFAULT),
            Err(MdocError::DeviceSignature)
        ));
        // An issuer the verifier does not take, a type it does not take.
        let stranger = Anchors::new(&[TestCa::new("Other").certificate()]).unwrap();
        assert!(
            verify_device_response(&response, &transcript, &|_| Some(stranger.clone()), NOW, 5, Algorithm::DEFAULT)
                .is_err()
        );
        assert!(verify_device_response(&response, &transcript, &|_| None, NOW, 5, Algorithm::DEFAULT).is_err());
        // Another device key cannot present it.
        let thief = SigningKey::generate(Algorithm::Es256).unwrap();
        assert!(read.present(&[(NS.into(), "tenant".into())], &thief, &transcript).is_err());
    }

    /// Changes one element's value inside its tag-24 bytes: the digest no longer matches.
    #[test]
    fn a_changed_element_is_refused() {
        let s = setup();
        let mut value = cbor::decode_with(&s.issued, &Options::ALL).unwrap();
        let Value::Map(top) = &mut value else { panic!() };
        let Value::Map(namespaces) = &mut top.iter_mut().find(|(k, _)| k.as_text() == Some("nameSpaces")).unwrap().1
        else {
            panic!()
        };
        let Value::Array(items) = &mut namespaces[0].1 else { panic!() };
        let (mut item, _) = embedded(&items[0]).unwrap();
        let Value::Map(pairs) = &mut item else { panic!() };
        for (k, v) in pairs.iter_mut() {
            if k.as_text() == Some("elementValue") {
                *v = text("Mallory");
            }
        }
        items[0] = embed(&item).unwrap();
        assert!(matches!(IssuerSigned::read(&value), Err(MdocError::Digest(_))));
    }

    #[test]
    fn cose_refusals() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let signed = sign1(&key, b"payload", false, &[]).unwrap();
        let read = Sign1::read(&signed).unwrap();
        read.verify(&key.public_key(), Algorithm::DEFAULT, None).unwrap();
        assert!(read.verify(&key.public_key(), &[Algorithm::EdDsa], None).is_err(), "an algorithm not allowed");
        let other = SigningKey::generate(Algorithm::Es256).unwrap();
        assert!(read.verify(&other.public_key(), Algorithm::DEFAULT, None).is_err());
        assert!(read.verify(&key.public_key(), Algorithm::DEFAULT, Some(b"x")).is_err(), "attached and detached");
        // The algorithm in the unprotected header, critical headers, three parts.
        let Value::Array(parts) = signed.clone() else { panic!() };
        let mut moved = parts.clone();
        moved[1] = Value::Map(vec![(Value::Int(1), Value::Int(-7))]);
        assert!(Sign1::read(&Value::Array(moved)).is_err());
        let mut crit = parts.clone();
        crit[1] = Value::Map(vec![(Value::Int(2), Value::Array(vec![Value::Int(33)]))]);
        assert!(Sign1::read(&Value::Array(crit)).is_err());
        assert!(Sign1::read(&Value::Array(parts[..3].to_vec())).is_err());
        // An Ed25519 key round trip through COSE_Key; an off-curve EC2 key.
        let ed = SigningKey::generate(Algorithm::EdDsa).unwrap();
        assert_eq!(read_cose_key(&cose_key(&ed.public_key())).unwrap(), ed.public_key());
        let off = Value::Map(vec![
            (Value::Int(1), Value::Int(2)),
            (Value::Int(-1), Value::Int(1)),
            (Value::Int(-2), Value::Bytes(vec![1; 32])),
            (Value::Int(-3), Value::Bytes(vec![2; 32])),
        ]);
        assert!(read_cose_key(&off).is_err());
    }
}
