// SPDX-License-Identifier: MIT
//! Web Push's message encryption (RFC 8291) in the `aes128gcm` content coding of RFC 8188, both directions: an
//! application server encrypts for a device ([`encrypt`]), the device decrypts with its key and authentication secret
//! ([`decrypt`]). The content coding itself – a header with salt, record size and key id, then records sealed with
//! AES-128-GCM under a key and nonce derived with HKDF-SHA-256 – is [`aes128gcm`].
//!
//! Keys are ECDH on P-256 ([`EcdhKey`]); public keys are uncompressed points (65 bytes, starting with `0x04`). All
//! cryptography through aws-lc-rs.

use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, ECDH_P256, PrivateKey, UnparsedPublicKey},
    encoding::{AsBigEndian, EcPrivateKeyBin},
    error::Unspecified,
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

/// The record size an application server writes into the header: a push message is one record of at most 4096 bytes
/// (RFC 8291, 4).
pub const RECORD_SIZE: u32 = 4096;
/// The longest plaintext of a push message: 4096 bytes less the header (86), the padding delimiter (1) and the tag
/// (16) – RFC 8291, 4.
pub const MAX_PLAINTEXT: usize = RECORD_SIZE as usize - 86 - 1 - TAG;

const TAG: usize = 16;
/// The length of an uncompressed P-256 point – the only key id of a push message (RFC 8291, 4).
const POINT: usize = 65;

/// Why a message is not encrypted or decrypted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EceError {
    #[error("the plaintext is longer than one record holds")]
    TooLarge,
    #[error("not an aes128gcm message: {0}")]
    Malformed(&'static str),
    #[error("not a P-256 key")]
    Key,
    #[error("the message does not decrypt")]
    Decrypt,
    #[error("no random numbers")]
    Random,
}

/// An ECDH key on P-256: a device's (its subscription's public key is [`EcdhKey::public_key`]) or the one-time key of
/// an application server.
pub struct EcdhKey {
    private: PrivateKey,
    public: Vec<u8>,
}

impl std::fmt::Debug for EcdhKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdhKey").field("public", &self.public).finish_non_exhaustive()
    }
}

impl EcdhKey {
    /// A new random key.
    pub fn generate() -> Result<Self, EceError> {
        Self::from(PrivateKey::generate(&ECDH_P256).map_err(|_| EceError::Random)?)
    }

    /// The key whose private scalar is `private` (32 bytes, big-endian).
    pub fn from_private(private: &[u8]) -> Result<Self, EceError> {
        Self::from(PrivateKey::from_private_key(&ECDH_P256, private).map_err(|_| EceError::Key)?)
    }

    fn from(private: PrivateKey) -> Result<Self, EceError> {
        let public = private.compute_public_key().map_err(|_| EceError::Key)?.as_ref().to_vec();
        Ok(Self { private, public })
    }

    /// The public key, an uncompressed point (65 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// The private scalar (32 bytes, big-endian), for keeping the key.
    pub fn private_key(&self) -> Result<Zeroizing<Vec<u8>>, EceError> {
        let bin: EcPrivateKeyBin<'static> = self.private.as_be_bytes().map_err(|_| EceError::Key)?;
        Ok(Zeroizing::new(bin.as_ref().to_vec()))
    }

    fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, EceError> {
        agreement::agree(&self.private, UnparsedPublicKey::new(&ECDH_P256, peer), EceError::Key, |secret| {
            Ok(Zeroizing::new(secret.to_vec()))
        })
    }
}

/// A new authentication secret for a subscription: 16 random bytes (RFC 8291, 3.2).
pub fn auth_secret() -> Result<[u8; 16], EceError> {
    let mut secret = [0u8; 16];
    SystemRandom::new().fill(&mut secret).map_err(|_| EceError::Random)?;
    Ok(secret)
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> hmac::Tag {
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    for part in parts {
        context.update(part);
    }
    context.sign()
}

/// The input keying material of the content coding (RFC 8291, 3.4): HKDF-SHA-256 of the shared ECDH secret, salted
/// with the authentication secret, bound to both public keys.
fn web_push_ikm(ecdh: &[u8], auth_secret: &[u8], device_public: &[u8], server_public: &[u8]) -> Zeroizing<Vec<u8>> {
    let prk = hmac_sha256(auth_secret, &[ecdh]);
    let ikm = hmac_sha256(prk.as_ref(), &[b"WebPush: info\0", device_public, server_public, &[1]]);
    Zeroizing::new(ikm.as_ref().to_vec())
}

/// `plaintext` encrypted for a device with its public key and authentication secret: one record, a random salt and a
/// new key of the application server (RFC 8291, 3.4).
pub fn encrypt(device_public: &[u8], auth_secret: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, EceError> {
    let mut salt = [0u8; 16];
    SystemRandom::new().fill(&mut salt).map_err(|_| EceError::Random)?;
    encrypt_with(device_public, auth_secret, &EcdhKey::generate()?, salt, plaintext)
}

/// [`encrypt`] with the application server's key and the salt given – for tests against known values. Never use a
/// key or a salt twice.
pub fn encrypt_with(
    device_public: &[u8],
    auth_secret: &[u8],
    server: &EcdhKey,
    salt: [u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, EceError> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(EceError::TooLarge);
    }
    let ecdh = server.agree(device_public)?;
    let ikm = web_push_ikm(&ecdh, auth_secret, device_public, server.public_key());
    aes128gcm::seal(&ikm, salt, server.public_key(), RECORD_SIZE, plaintext)
}

/// A push message decrypted by the device whose key and authentication secret it was encrypted for. A message of
/// more than one record, or whose key id is not a P-256 point, is refused (RFC 8291, 4).
pub fn decrypt(device: &EcdhKey, auth_secret: &[u8], body: &[u8]) -> Result<Vec<u8>, EceError> {
    let header = aes128gcm::Header::read(body)?;
    if header.key_id.len() != POINT || header.key_id[0] != 4 {
        return Err(EceError::Malformed("the key id is not the server's public key"));
    }
    if header.records.len() > header.record_size as usize {
        return Err(EceError::Malformed("a push message is one record"));
    }
    let ecdh = device.agree(header.key_id)?;
    let ikm = web_push_ikm(&ecdh, auth_secret, device.public_key(), header.key_id);
    aes128gcm::open(&ikm, &header)
}

/// The `aes128gcm` content coding (RFC 8188).
pub mod aes128gcm {
    use super::*;

    /// The header of a message (RFC 8188, 2.1) and the records after it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Header<'a> {
        pub salt: [u8; 16],
        pub record_size: u32,
        pub key_id: &'a [u8],
        pub records: &'a [u8],
    }

    impl<'a> Header<'a> {
        /// The header of `body`; a record size below 18 is refused.
        pub fn read(body: &'a [u8]) -> Result<Self, EceError> {
            let fixed = body.get(..21).ok_or(EceError::Malformed("shorter than its header"))?;
            let salt: [u8; 16] = fixed[..16].try_into().expect("16 bytes");
            let record_size = u32::from_be_bytes(fixed[16..20].try_into().expect("4 bytes"));
            if record_size < 18 {
                return Err(EceError::Malformed("a record size below 18"));
            }
            let id_end = 21 + usize::from(fixed[20]);
            let key_id = body.get(21..id_end).ok_or(EceError::Malformed("shorter than its key id"))?;
            Ok(Self { salt, record_size, key_id, records: &body[id_end..] })
        }
    }

    /// The content encryption key and the nonce's base (RFC 8188, 2.2 and 2.3).
    fn keys(ikm: &[u8], salt: &[u8]) -> Result<(LessSafeKey, [u8; 12]), EceError> {
        let prk = hmac_sha256(salt, &[ikm]);
        let cek = hmac_sha256(prk.as_ref(), &[b"Content-Encoding: aes128gcm\0", &[1]]);
        let nonce = hmac_sha256(prk.as_ref(), &[b"Content-Encoding: nonce\0", &[1]]);
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek.as_ref()[..16]).map_err(|_| EceError::Key)?);
        Ok((key, nonce.as_ref()[..12].try_into().expect("12 bytes")))
    }

    /// The nonce of record `sequence`: the base XOR the sequence number (RFC 8188, 2.3).
    fn nonce(base: &[u8; 12], sequence: u64) -> Result<Nonce, Unspecified> {
        let mut nonce = *base;
        for (byte, counter) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= counter;
        }
        Nonce::try_assume_unique_for_key(&nonce)
    }

    /// `plaintext` sealed in records of `record_size` bytes, without padding: each record holds as much as fits, the
    /// last one ends with the delimiter `0x02`, the others with `0x01`.
    pub fn seal(
        ikm: &[u8],
        salt: [u8; 16],
        key_id: &[u8],
        record_size: u32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, EceError> {
        if record_size < 18 {
            return Err(EceError::Malformed("a record size below 18"));
        }
        let id_length = u8::try_from(key_id.len()).map_err(|_| EceError::Malformed("a key id over 255 bytes"))?;
        let (key, base) = keys(ikm, &salt)?;
        let per_record = record_size as usize - 1 - TAG;
        let records = plaintext.len().div_ceil(per_record).max(1);
        let mut body = Vec::with_capacity(21 + key_id.len() + plaintext.len() + records * (1 + TAG));
        body.extend_from_slice(&salt);
        body.extend_from_slice(&record_size.to_be_bytes());
        body.push(id_length);
        body.extend_from_slice(key_id);
        for sequence in 0..records {
            let start = sequence * per_record;
            let part = &plaintext[start..(start + per_record).min(plaintext.len())];
            let mut record = Vec::with_capacity(part.len() + 1 + TAG);
            record.extend_from_slice(part);
            record.push(if sequence + 1 == records { 2 } else { 1 });
            key.seal_in_place_append_tag(
                nonce(&base, sequence as u64).map_err(|_| EceError::Key)?,
                Aad::empty(),
                &mut record,
            )
            .map_err(|_| EceError::Key)?;
            body.extend_from_slice(&record);
        }
        Ok(body)
    }

    /// The plaintext of a message whose header is `header`, with the input keying material `ikm`. Every record but
    /// the last is `record_size` bytes and ends with the delimiter `0x01`, the last one with `0x02`; padding is zeros
    /// after the delimiter. A message cut after a record, or with a record changed, is refused.
    pub fn open(ikm: &[u8], header: &Header<'_>) -> Result<Vec<u8>, EceError> {
        if header.records.is_empty() {
            return Err(EceError::Malformed("no records"));
        }
        let (key, base) = keys(ikm, &header.salt)?;
        let mut plaintext = Vec::with_capacity(header.records.len());
        let mut chunks = header.records.chunks(header.record_size as usize).enumerate().peekable();
        while let Some((sequence, chunk)) = chunks.next() {
            let last = chunks.peek().is_none();
            if chunk.len() < TAG + 1 {
                return Err(EceError::Malformed("a record shorter than its tag and delimiter"));
            }
            let mut record = Zeroizing::new(chunk.to_vec());
            let opened = key
                .open_in_place(nonce(&base, sequence as u64).map_err(|_| EceError::Decrypt)?, Aad::empty(), &mut record)
                .map_err(|_| EceError::Decrypt)?;
            let delimiter = opened.iter().rposition(|&byte| byte != 0).ok_or(EceError::Decrypt)?;
            match (opened[delimiter], last) {
                (2, true) | (1, false) => plaintext.extend_from_slice(&opened[..delimiter]),
                (1, true) => return Err(EceError::Malformed("the message ends before its last record")),
                _ => return Err(EceError::Decrypt),
            }
        }
        Ok(plaintext)
    }
}
