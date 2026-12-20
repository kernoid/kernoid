// SPDX-License-Identifier: MIT
//! Status lists (KPR 0022, 7; IETF Token Status List): one entry of 1, 2, 4 or 8 bits per credential, compressed
//! with zlib (RFC 1950 around RFC 1951's deflate, kernoid-codec's), carried in a signed JWT `statuslist+jwt` – or,
//! for mdocs (feature `mdoc`), a CWT `application/statuslist+cwt` – that the issuer publishes, referred to from a
//! credential as `status.status_list.{idx, uri}`.
//!
//! Entry `i` of a list with `bits` bits per entry lies in byte `i * bits / 8`, starting at the bit
//! `(i * bits) % 8` counted from the least significant.

use kernoid_codec::deflate;
use serde_json::{Map, Value, json};

use kernoid_crypt::jose::{self, Algorithm, JoseError, Jws, PublicKey, SigningKey, b64, unb64};

/// The status values every list knows; 3 and from 0x0C on are the application's, 4–11 are reserved.
pub const VALID: u8 = 0;
pub const INVALID: u8 = 1;
pub const SUSPENDED: u8 = 2;

/// At most this many bytes after inflating – 16 MiB, 134 million entries of one bit.
pub const MAX_LIST: usize = 16 << 20;

/// Why a list or its token is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StatusError {
    #[error("JOSE: {0}")]
    Jose(#[from] JoseError),
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// Not zlib, or larger than [`MAX_LIST`].
    #[error("does not inflate")]
    Compression,
    /// An index past the list's end.
    #[error("index out of the list")]
    Index,
    /// The token's `sub` is not the URI the credential named, or the token is expired.
    #[error("token does not fit: {0}")]
    Token(&'static str),
}

type Result<T> = std::result::Result<T, StatusError>;

/// A status list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusList {
    bits: u8,
    bytes: Vec<u8>,
}

impl StatusList {
    /// A list of `len` entries of `bits` bits, all [`VALID`].
    pub fn new(bits: u8, len: usize) -> Result<Self> {
        if ![1, 2, 4, 8].contains(&bits) {
            return Err(StatusError::Malformed("bits must be 1, 2, 4 or 8"));
        }
        Ok(Self { bits, bytes: vec![0; (len * bits as usize).div_ceil(8)] })
    }

    /// Bits per entry.
    pub fn bits(&self) -> u8 {
        self.bits
    }

    /// The number of entries the bytes hold.
    pub fn len(&self) -> usize {
        self.bytes.len() * 8 / self.bits as usize
    }

    /// Whether the list holds no entry.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The status of entry `index`.
    pub fn get(&self, index: usize) -> Result<u8> {
        let bit = index.checked_mul(self.bits as usize).ok_or(StatusError::Index)?;
        let byte = self.bytes.get(bit / 8).ok_or(StatusError::Index)?;
        let mask = ((1u16 << self.bits) - 1) as u8;
        Ok((byte >> (bit % 8)) & mask)
    }

    /// Sets entry `index` to `status`.
    pub fn set(&mut self, index: usize, status: u8) -> Result<()> {
        let mask = ((1u16 << self.bits) - 1) as u8;
        if status & !mask != 0 {
            return Err(StatusError::Malformed("status does not fit the bits"));
        }
        let bit = index.checked_mul(self.bits as usize).ok_or(StatusError::Index)?;
        let byte = self.bytes.get_mut(bit / 8).ok_or(StatusError::Index)?;
        *byte = (*byte & !(mask << (bit % 8))) | (status << (bit % 8));
        Ok(())
    }

    /// The JSON form `{"bits": …, "lst": …}`.
    pub fn to_json(&self) -> Value {
        json!({"bits": self.bits, "lst": b64(zlib(&self.bytes))})
    }

    /// Reads the JSON form.
    pub fn from_json(value: &Value) -> Result<Self> {
        let bits = value.get("bits").and_then(Value::as_u64).ok_or(StatusError::Malformed("bits"))?;
        let lst = value.get("lst").and_then(Value::as_str).ok_or(StatusError::Malformed("lst"))?;
        let bits = u8::try_from(bits).map_err(|_| StatusError::Malformed("bits"))?;
        let mut list = Self::new(bits, 0)?;
        list.bytes = unzlib(&unb64(lst)?)?;
        Ok(list)
    }

    /// The signed status list token (`typ: statuslist+jwt`) for the list published at `uri`.
    pub fn sign(
        &self,
        key: &SigningKey,
        header: Map<String, Value>,
        uri: &str,
        iat: i64,
        exp: Option<i64>,
        ttl: Option<i64>,
    ) -> String {
        let mut header = header;
        header.insert("typ".into(), "statuslist+jwt".into());
        let mut claims = json!({"sub": uri, "iat": iat, "status_list": self.to_json()});
        if let Some(exp) = exp {
            claims["exp"] = exp.into();
        }
        if let Some(ttl) = ttl {
            claims["ttl"] = ttl.into();
        }
        jose::sign(key, header, &claims)
    }
}

#[cfg(feature = "mdoc")]
const CWT_TYPE: &str = "application/statuslist+cwt";

#[cfg(feature = "mdoc")]
impl StatusList {
    /// The CBOR form `{"bits": …, "lst": bstr}`.
    pub fn to_cbor(&self) -> kernoid_codec::cbor::Value {
        use kernoid_codec::cbor::Value as C;
        C::Map(vec![
            (C::Text("bits".into()), C::Int(self.bits.into())),
            (C::Text("lst".into()), C::Bytes(zlib(&self.bytes))),
        ])
    }

    /// Reads the CBOR form.
    pub fn from_cbor(value: &kernoid_codec::cbor::Value) -> Result<Self> {
        let bits = value.text_key("bits").and_then(|b| b.as_int()).ok_or(StatusError::Malformed("bits"))?;
        let lst = value.text_key("lst").and_then(|l| l.as_bytes()).ok_or(StatusError::Malformed("lst"))?;
        let mut list = Self::new(u8::try_from(bits).map_err(|_| StatusError::Malformed("bits"))?, 0)?;
        list.bytes = unzlib(lst)?;
        Ok(list)
    }

    /// The signed status list token as a CWT (`COSE_Sign1_Tagged`, type `application/statuslist+cwt`), for mdocs.
    pub fn sign_cwt(
        &self,
        key: &SigningKey,
        uri: &str,
        iat: i64,
        exp: Option<i64>,
        ttl: Option<i64>,
        x5chain: &[Vec<u8>],
    ) -> Result<Vec<u8>> {
        use kernoid_codec::cbor::{self, Value as C};
        let mut claims = vec![(C::Int(2), C::Text(uri.into())), (C::Int(6), C::Int(iat.into()))];
        if let Some(exp) = exp {
            claims.push((C::Int(4), C::Int(exp.into())));
        }
        if let Some(ttl) = ttl {
            claims.push((C::Int(65534), C::Int(ttl.into())));
        }
        claims.push((C::Int(65533), self.to_cbor()));
        let malformed = |_| StatusError::Malformed("CBOR");
        let payload = cbor::encode(&C::Map(claims)).map_err(malformed)?;
        let signed = kernoid_crypt::cose::sign1_with(
            key,
            vec![(C::Int(16), C::Text(CWT_TYPE.into()))],
            &payload,
            false,
            x5chain,
        )
        .map_err(|_| StatusError::Malformed("COSE"))?;
        cbor::encode(&C::Tag(18, Box::new(signed))).map_err(malformed)
    }
}

/// Reads a status list token in CWT form fetched from `uri` and checks it as [`verify_token`] does: tagged
/// COSE_Sign1, its type, the signature, `sub` (2) equal to `uri`, not expired at `now`.
#[cfg(feature = "mdoc")]
pub fn verify_cwt(token: &[u8], key: &PublicKey, algorithms: &[Algorithm], uri: &str, now: i64) -> Result<Token> {
    let (claims, sign1) = read_cwt(token)?;
    if sign1.headers.int_key(16).and_then(|t| t.as_text()) != Some(CWT_TYPE) {
        return Err(StatusError::Token("type"));
    }
    sign1.verify(key, algorithms, None).map_err(|_| StatusError::Token("signature"))?;
    let int = |k| claims.int_key(k).and_then(|v| v.as_int()).and_then(|v| i64::try_from(v).ok());
    if claims.int_key(2).and_then(|v| v.as_text()) != Some(uri) {
        return Err(StatusError::Token("sub"));
    }
    let iat = int(6).ok_or(StatusError::Token("iat"))?;
    let exp = int(4);
    if exp.is_some_and(|exp| exp <= now) {
        return Err(StatusError::Token("expired"));
    }
    let ttl = int(65534);
    if ttl.is_some_and(|t| t <= 0) {
        return Err(StatusError::Token("ttl"));
    }
    let list = StatusList::from_cbor(claims.int_key(65533).ok_or(StatusError::Malformed("status list"))?)?;
    Ok(Token { list, iat, exp, ttl })
}

/// The certificate chain (DER, leaf first) a status list token in CWT form carries in `x5chain` – unchecked: to find
/// the key [`verify_cwt`] is given, after the chain was checked to the issuer's anchors.
#[cfg(feature = "mdoc")]
pub fn cwt_x5chain(token: &[u8]) -> Result<Vec<Vec<u8>>> {
    Ok(read_cwt(token)?.1.x5chain)
}

#[cfg(feature = "mdoc")]
fn read_cwt(token: &[u8]) -> Result<(kernoid_codec::cbor::Value, kernoid_crypt::cose::Sign1)> {
    use kernoid_codec::cbor::{self, Options, Value as C};
    let value = cbor::decode_with(token, &Options::ALL).map_err(|_| StatusError::Malformed("CBOR"))?;
    if !matches!(value, C::Tag(18, _)) {
        return Err(StatusError::Malformed("not a tagged COSE_Sign1"));
    }
    let sign1 = kernoid_crypt::cose::Sign1::read(&value).map_err(|_| StatusError::Malformed("COSE_Sign1"))?;
    let payload = sign1.payload.as_deref().ok_or(StatusError::Malformed("payload"))?;
    let claims = cbor::decode_with(payload, &Options::ALL).map_err(|_| StatusError::Malformed("CBOR"))?;
    Ok((claims, sign1))
}

/// A status list token checked: its list and when it may be kept until.
#[derive(Debug, Clone)]
pub struct Token {
    pub list: StatusList,
    pub iat: i64,
    pub exp: Option<i64>,
    pub ttl: Option<i64>,
}

/// Reads a status list token fetched from `uri` and checks it: `typ`, signature, `sub` equal to `uri`, not
/// expired at `now`.
pub fn verify_token(token: &str, key: &PublicKey, algorithms: &[Algorithm], uri: &str, now: i64) -> Result<Token> {
    let jws = Jws::decode(token)?;
    if jws.typ() != Some("statuslist+jwt") {
        return Err(StatusError::Token("typ"));
    }
    jws.verify(key, algorithms)?;
    let claims = jws.claims()?;
    if claims.get("sub").and_then(Value::as_str) != Some(uri) {
        return Err(StatusError::Token("sub"));
    }
    let iat = claims.get("iat").and_then(Value::as_i64).ok_or(StatusError::Token("iat"))?;
    let exp = claims.get("exp").and_then(Value::as_i64);
    if exp.is_some_and(|exp| exp <= now) {
        return Err(StatusError::Token("expired"));
    }
    let ttl = claims.get("ttl").and_then(Value::as_i64);
    let list = StatusList::from_json(claims.get("status_list").ok_or(StatusError::Malformed("status_list"))?)?;
    Ok(Token { list, iat, exp, ttl })
}

/// The reference a credential carries: `status.status_list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub index: usize,
    pub uri: String,
}

impl Reference {
    /// Reads `{"status_list": {"idx": …, "uri": …}}` – the value of a credential's `status`.
    pub fn from_claim(status: &Value) -> Result<Self> {
        let list = status.get("status_list").ok_or(StatusError::Malformed("status_list"))?;
        let index = list.get("idx").and_then(Value::as_u64).ok_or(StatusError::Malformed("idx"))?;
        let uri = list.get("uri").and_then(Value::as_str).ok_or(StatusError::Malformed("uri"))?;
        if !crate::secure_url(uri) {
            return Err(StatusError::Malformed("uri is not https"));
        }
        Ok(Self { index: usize::try_from(index).map_err(|_| StatusError::Index)?, uri: uri.into() })
    }

    /// The claim's value.
    pub fn to_claim(&self) -> Value {
        json!({"status_list": {"idx": self.index, "uri": self.uri}})
    }
}

/// zlib (RFC 1950): a header without a dictionary, deflate, Adler-32.
fn zlib(bytes: &[u8]) -> Vec<u8> {
    // CMF 0x78: deflate, 32 KiB window; FLG 0xDA: highest level, check bits so that CMF·256+FLG is a multiple of 31.
    let mut out = vec![0x78, 0xDA];
    out.extend(deflate::deflate(bytes));
    out.extend(adler32(bytes).to_be_bytes());
    out
}

fn unzlib(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 6 {
        return Err(StatusError::Compression);
    }
    let (cmf, flg) = (data[0], data[1]);
    if cmf & 0x0F != 8 || cmf >> 4 > 7 || (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 || flg & 0x20 != 0 {
        return Err(StatusError::Compression);
    }
    let body = &data[2..data.len() - 4];
    let bytes = deflate::inflate_at_most(body, MAX_LIST).map_err(|_| StatusError::Compression)?;
    let check = u32::from_be_bytes(data[data.len() - 4..].try_into().expect("four bytes"));
    if adler32(&bytes) != check {
        return Err(StatusError::Compression);
    }
    Ok(bytes)
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in bytes.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_specifications_one_bit_example() {
        // Token Status List, the example of section 4.1: 16 entries of one bit.
        let list = StatusList::from_json(&json!({"bits": 1, "lst": "eNrbuRgAAhcBXQ"})).unwrap();
        let want = [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1];
        let got: Vec<u8> = (0..16).map(|i| list.get(i).unwrap()).collect();
        assert_eq!(got, want);
        assert_eq!(list.get(16), Err(StatusError::Index));
    }

    #[test]
    fn the_specifications_two_bit_example() {
        // Token Status List, the example of section 4.1: 12 entries of two bits.
        let list = StatusList::from_json(&json!({"bits": 2, "lst": "eNo76fITAAPfAgc"})).unwrap();
        let want = [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3];
        let got: Vec<u8> = (0..12).map(|i| list.get(i).unwrap()).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn set_write_read_and_sign() {
        let mut list = StatusList::new(2, 1000).unwrap();
        list.set(7, SUSPENDED).unwrap();
        list.set(999, INVALID).unwrap();
        assert!(list.set(3, 4).is_err());
        let back = StatusList::from_json(&list.to_json()).unwrap();
        assert_eq!(back, list);
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let uri = "https://issuer.example/status/1";
        let token = list.sign(&key, Map::new(), uri, 100, Some(200), Some(60));
        let read = verify_token(&token, &key.public_key(), Algorithm::DEFAULT, uri, 150).unwrap();
        assert_eq!(read.list.get(7).unwrap(), SUSPENDED);
        assert_eq!(read.list.get(8).unwrap(), VALID);
        assert_eq!(
            verify_token(&token, &key.public_key(), Algorithm::DEFAULT, "https://other", 150).unwrap_err(),
            StatusError::Token("sub")
        );
        assert_eq!(
            verify_token(&token, &key.public_key(), Algorithm::DEFAULT, uri, 200).unwrap_err(),
            StatusError::Token("expired")
        );
    }

    #[test]
    fn refuses_what_is_not_zlib() {
        for lst in [b64(deflate::deflate(&[0; 4])), b64([0x78, 0xDA, 1, 2, 3, 4]), String::new()] {
            assert!(StatusList::from_json(&json!({"bits": 1, "lst": lst})).is_err());
        }
        let mut z = zlib(&[1, 2, 3]);
        let last = z.len() - 1;
        z[last] ^= 1;
        assert_eq!(unzlib(&z), Err(StatusError::Compression));
        assert!(StatusList::from_json(&json!({"bits": 3, "lst": "eNrbuRgAAhcBXQ"})).is_err());
        assert!(Reference::from_claim(&json!({"status_list": {"idx": 1, "uri": "http://x"}})).is_err());
    }

    /// The draft's example of a token in CWT form (section 5.2): structure, type, `sub`, times and the list – its
    /// signature cannot be checked without the example's key, which the draft does not give.
    #[cfg(feature = "mdoc")]
    #[test]
    fn the_specifications_cwt_example() {
        let hex = "d2845820a2012610781a6170706c69636174696f6e2f7374617475736c6973742b637774a1044231325850a502782168747470733a2f2f6578616d706c652e636f6d2f7374617475736c697374732f31061a648c5bea041a8898dfea19fffe19a8c019fffda2646269747301636c73744a78dadbb918000217015d584093fa4d01032b18c35e2fe1101b77fd6cc9440022caa4694450c4e4e9feab4e99d1fa6d9772ce2bf3a12e0323ded7c982c5e101a5e67f0cbc1e2b6f57ce99c279";
        let bytes: Vec<u8> =
            (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        let (claims, sign1) = read_cwt(&bytes).unwrap();
        assert_eq!(sign1.algorithm, Algorithm::Es256);
        assert_eq!(sign1.headers.int_key(16).and_then(|t| t.as_text()), Some(CWT_TYPE));
        assert_eq!(claims.int_key(2).and_then(|t| t.as_text()), Some("https://example.com/statuslists/1"));
        let list = StatusList::from_cbor(claims.int_key(65533).unwrap()).unwrap();
        // The same list as the one-bit example of section 4.1.
        let statuses: Vec<u8> = (0..16).map(|i| list.get(i).unwrap()).collect();
        assert_eq!(statuses, [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1]);
        // Its signature is not the key's of anyone here.
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        assert!(
            verify_cwt(&bytes, &key.public_key(), Algorithm::DEFAULT, "https://example.com/statuslists/1", 0).is_err()
        );
    }

    #[cfg(feature = "mdoc")]
    #[test]
    fn cwt_signed_and_verified() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let mut list = StatusList::new(2, 100).unwrap();
        list.set(42, SUSPENDED).unwrap();
        let uri = "https://kernoid.example/credentials/status/1";
        let token = list.sign_cwt(&key, uri, 1000, Some(2000), Some(300), &[]).unwrap();
        let read = verify_cwt(&token, &key.public_key(), Algorithm::DEFAULT, uri, 1500).unwrap();
        assert_eq!(read.list.get(42).unwrap(), SUSPENDED);
        assert_eq!((read.iat, read.exp, read.ttl), (1000, Some(2000), Some(300)));
        assert_eq!(
            verify_cwt(&token, &key.public_key(), Algorithm::DEFAULT, uri, 2000).unwrap_err(),
            StatusError::Token("expired")
        );
        assert_eq!(
            verify_cwt(&token, &key.public_key(), Algorithm::DEFAULT, "https://other.example/1", 1500).unwrap_err(),
            StatusError::Token("sub")
        );
        let other = SigningKey::generate(Algorithm::Es256).unwrap();
        assert!(verify_cwt(&token, &other.public_key(), Algorithm::DEFAULT, uri, 1500).is_err());
        // Untagged: refused.
        assert!(verify_cwt(&token[1..], &key.public_key(), Algorithm::DEFAULT, uri, 1500).is_err());
    }
}
