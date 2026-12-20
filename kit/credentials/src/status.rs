// SPDX-License-Identifier: MIT
//! Status lists (KPR 0022, 7; IETF Token Status List): one entry of 1, 2, 4 or 8 bits per credential, compressed
//! with zlib (RFC 1950 around RFC 1951's deflate, kernoid-base's), carried in a signed JWT `statuslist+jwt` that the
//! issuer publishes, referred to from a credential as `status.status_list.{idx, uri}`.
//!
//! Entry `i` of a list with `bits` bits per entry lies in byte `i * bits / 8`, starting at the bit
//! `(i * bits) % 8` counted from the least significant.

use kernoid_codec::deflate;
use serde_json::{Map, Value, json};

use crate::jose::{self, Algorithm, JoseError, Jws, PublicKey, SigningKey, b64, unb64};

/// The status values every list knows; 3 and from 0x0B on are the application's, 4–10 are reserved.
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
        if !uri.starts_with("https://") {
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
}
