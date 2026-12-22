// SPDX-License-Identifier: MIT
//! Signatures of webhooks (feature `webhook`): *Standard Webhooks* 1.0.0 with its scheme `v1`, HMAC-SHA-256 – the
//! sender's side for kernoid (KPR 0024, 3), the receiver's for programs that take kernoid's webhooks or anyone else's.
//!
//! What is signed is `{webhook-id}.{webhook-timestamp}.{body}`, the bytes of the body as they were sent. A receiver
//! reads the body as JSON only after [`verify`], and takes an id it has seen as delivered already.

use std::fmt;

use kernoid_codec::base64::{STANDARD, STANDARD_NO_PAD};
use zeroize::Zeroizing;

use crate::secret::{self, NoRandomness, keyed};

/// The header with the message's id, the same over all attempts.
pub const ID_HEADER: &str = "webhook-id";
/// The header with the time of the attempt, in seconds since 1970.
pub const TIMESTAMP_HEADER: &str = "webhook-timestamp";
/// The header with the signatures, separated by spaces.
pub const SIGNATURE_HEADER: &str = "webhook-signature";
/// How far a message's time may be from the receiver's clock, in seconds.
pub const TOLERANCE: u64 = 5 * 60;

const PREFIX: &str = "whsec_";
const VERSION: &str = "v1,";

/// The secret both sides hold.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// Why a message is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The text is not `whsec_` and base64 of 16 to 64 bytes.
    #[error("not a webhook secret")]
    Secret,
    #[error("the time of the message is not a number of seconds")]
    Timestamp,
    /// Older or newer than [`TOLERANCE`] allows: replayed, or a clock is wrong.
    #[error("the message is too old or from the future")]
    Time,
    /// No signature of the message fits a secret.
    #[error("no valid signature")]
    Signature,
}

impl Secret {
    /// 32 random bytes.
    pub fn generate() -> Result<Self, NoRandomness> {
        Ok(Self(Zeroizing::new(secret::random::<32>()?.to_vec())))
    }

    /// Reads a secret as it was shown: `whsec_` and base64. The standard asks for 24 to 64 bytes; its own example has 18,
    /// so 16 are enough here.
    pub fn parse(text: &str) -> Result<Self, Refused> {
        let encoded = text.trim().strip_prefix(PREFIX).ok_or(Refused::Secret)?;
        let bytes = STANDARD.decode(encoded).or_else(|_| STANDARD_NO_PAD.decode(encoded));
        Self::from_bytes(bytes.map_err(|_| Refused::Secret)?)
    }

    /// The secret of these bytes, 16 to 64.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Refused> {
        let bytes = Zeroizing::new(bytes);
        if (16..=64).contains(&bytes.len()) { Ok(Self(bytes)) } else { Err(Refused::Secret) }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The secret as it is shown to who receives: `whsec_` and base64.
    pub fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("{PREFIX}{}", STANDARD.encode(&*self.0)))
    }

    fn mac(&self, id: &str, timestamp: &str, body: &[u8]) -> [u8; 32] {
        let mut signed = Vec::with_capacity(id.len() + timestamp.len() + body.len() + 2);
        for part in [id.as_bytes(), b".", timestamp.as_bytes(), b".", body] {
            signed.extend_from_slice(part);
        }
        keyed(&self.0, &signed)
    }

    /// The signature of a message: `v1,` and base64. `id` must not hold a full stop, which separates what is signed.
    pub fn sign(&self, id: &str, timestamp: i64, body: &[u8]) -> String {
        format!("{VERSION}{}", STANDARD.encode(self.mac(id, &timestamp.to_string(), body)))
    }
}

/// The value of [`SIGNATURE_HEADER`]: a signature with each secret – two while one replaces the other.
pub fn signatures(secrets: &[Secret], id: &str, timestamp: i64, body: &[u8]) -> String {
    let all: Vec<String> = secrets.iter().map(|secret| secret.sign(id, timestamp, body)).collect();
    all.join(" ")
}

/// Whether a message comes from who holds one of `secrets` and is of now: `id`, `timestamp` and `signature` are the three
/// headers, `body` the bytes as they came, `now` the receiver's clock in seconds since 1970. Signatures of other
/// versions than `v1` are passed over.
pub fn verify(
    secrets: &[Secret],
    id: &str,
    timestamp: &str,
    signature: &str,
    body: &[u8],
    now: i64,
) -> Result<(), Refused> {
    let digits = !timestamp.is_empty() && timestamp.bytes().all(|byte| byte.is_ascii_digit());
    let at: i64 = timestamp.parse().ok().filter(|_| digits).ok_or(Refused::Timestamp)?;
    if at.abs_diff(now) > TOLERANCE {
        return Err(Refused::Time);
    }
    let macs: Vec<[u8; 32]> = secrets.iter().map(|secret| secret.mac(id, timestamp, body)).collect();
    let given = signature.split(' ').filter_map(|one| one.strip_prefix(VERSION));
    let mut valid = false;
    for one in given.filter_map(|one| STANDARD.decode(one).ok()) {
        for mac in &macs {
            valid |= secret::eq(mac, &one);
        }
    }
    if valid { Ok(()) } else { Err(Refused::Signature) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "msg_loFOjxBNrRLzqYUf";
    const AT: i64 = 1_731_705_121;
    const BODY: &[u8] = br#"{"event_type":"ping","data":{"success":true}}"#;
    const SIGNATURE: &str = "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=";

    fn secret() -> Secret {
        Secret::parse("whsec_plJ3nmyCDGBKInavdOK15jsl").unwrap()
    }

    fn check(signature: &str, now: i64) -> Result<(), Refused> {
        verify(&[secret()], ID, &AT.to_string(), signature, BODY, now)
    }

    #[test]
    fn signs_as_standard_webhooks_does() {
        assert_eq!(secret().sign(ID, AT, BODY), SIGNATURE);
        assert_eq!(check(SIGNATURE, AT), Ok(()));
    }

    #[test]
    fn both_secrets_count_while_one_replaces_the_other() {
        let new = Secret::generate().unwrap();
        let header = signatures(&[new.clone(), secret()], ID, AT, BODY);
        let stamp = AT.to_string();
        for known in [new.clone(), secret()] {
            assert_eq!(verify(&[known], ID, &stamp, &header, BODY, AT), Ok(()));
        }
        let only_new = signatures(&[new], ID, AT, BODY);
        assert_eq!(check(&only_new, AT), Err(Refused::Signature));
    }

    #[test]
    fn refuses_what_was_changed_or_replayed() {
        let stamp = AT.to_string();
        assert_eq!(verify(&[secret()], "msg_other", &stamp, SIGNATURE, BODY, AT), Err(Refused::Signature));
        assert_eq!(verify(&[secret()], ID, &stamp, SIGNATURE, b"{}", AT), Err(Refused::Signature));
        assert_eq!(verify(&[secret()], ID, &(AT + 1).to_string(), SIGNATURE, BODY, AT), Err(Refused::Signature));
        assert_eq!(verify(&[], ID, &stamp, SIGNATURE, BODY, AT), Err(Refused::Signature));
        for now in [AT + 301, AT - 301, 0, i64::MIN, i64::MAX] {
            assert_eq!(check(SIGNATURE, now), Err(Refused::Time), "{now}");
        }
        assert_eq!(check(SIGNATURE, AT + 300), Ok(()));
        for stamp in ["", "now", "-5", "+1731705121", " 1731705121", "99999999999999999999"] {
            assert_eq!(verify(&[secret()], ID, stamp, SIGNATURE, BODY, AT), Err(Refused::Timestamp), "{stamp}");
        }
        for signature in
            ["", "v1,", "v1", "v2,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=", "v1,rAvf", &SIGNATURE[3..]]
        {
            assert_eq!(check(signature, AT), Err(Refused::Signature), "{signature}");
        }
        assert_eq!(check(&format!("v1a,xyz {SIGNATURE}"), AT), Ok(()));
    }

    #[test]
    fn secrets() {
        let secret = Secret::generate().unwrap();
        assert_eq!(secret.as_bytes().len(), 32);
        assert_eq!(Secret::parse(&secret.to_text()), Ok(secret.clone()));
        assert_eq!(format!("{secret:?}"), "Secret(…)");
        for text in ["", "whsec_", "whsec_AAAA", "plJ3nmyCDGBKInavdOK15jsl", "whsec_plJ3nmyCDGBKInavdOK15js!"] {
            assert_eq!(Secret::parse(text), Err(Refused::Secret), "{text}");
        }
    }
}
