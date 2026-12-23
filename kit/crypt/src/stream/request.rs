// SPDX-License-Identifier: MIT
//! Requests to a relay, signed by a device.

use kernoid_base::{Sha256Hash, base64url, from_base64url};

use super::roster::{Device, DeviceKeyId, Roster};
use crate::Domain;
use crate::pq::HybridKeys;

/// The header of a request with a read token, base64url.
pub const READ_HEADER: &str = "kernoid-read";

/// The header of a request with a write token, base64url.
pub const WRITE_HEADER: &str = "kernoid-write";

// Requests

/// What a request's signature covers: the method, the path with its query, the time, and the hashes of the body and
/// of the tokens it carries – so that nothing of a request seen on its way serves another one.
fn request_message(
    method: &str,
    path: &str,
    time: u64,
    body: &[u8],
    read: Option<&str>,
    write: Option<&str>,
) -> Vec<u8> {
    let hash = |bytes: &[u8]| Sha256Hash::of(bytes).hex();
    format!(
        "{method} {path} {time} {} {} {}",
        hash(body),
        hash(read.unwrap_or_default().as_bytes()),
        hash(write.unwrap_or_default().as_bytes()),
    )
    .into_bytes()
}

/// The parts of a request its signature covers besides the time.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The path with its query.
    pub path: &'a str,
    pub body: &'a [u8],
    /// The read and the write token as the headers carry them.
    pub read: Option<&'a str>,
    pub write: Option<&'a str>,
}

/// The value of `Authorization` of a request to a relay's `v2`: `<scheme>-pq2 <device> <time> <signature>`, the hybrid
/// signature over the method, the path, the time and the SHA-256 of the body, of the read token and of the write token
/// (of nothing where there is none).
pub fn request_signature(domain: Domain, keys: &HybridKeys, request: &Request<'_>, time: u64) -> String {
    let message = request_message(request.method, request.path, time, request.body, request.read, request.write);
    format!("{}-pq2 {} {time} {}", domain.scheme, keys.verifying().id().hex(), base64url(&keys.sign(&message)))
}

/// The device and the signature of a request, as the header says: to be checked against the roster with
/// [`verify_request`].
pub fn parse_request(domain: Domain, header: &str) -> Option<(DeviceKeyId, u64, Vec<u8>)> {
    let rest = header.strip_prefix(domain.scheme)?.strip_prefix("-pq2 ")?;
    let mut parts = rest.split(' ');
    let (device, time, signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || device.len() != 64 {
        return None;
    }
    let mut id = [0u8; 32];
    kernoid_codec::hex::decode_to_slice(device, &mut id).ok()?;
    Some((Sha256Hash(id), time.parse().ok()?, from_base64url(signature)?))
}

/// How far the time of a request may be from the relay's, in seconds.
pub const REQUEST_SKEW: u64 = 300;

/// The device of the roster that signed a request, if its time is within [`REQUEST_SKEW`] of `now`.
pub fn verify_request<'a>(roster: &'a Roster, header: &str, request: &Request<'_>, now: u64) -> Option<&'a Device> {
    let (id, ..) = parse_request(roster.domain, header)?;
    let device = roster.device(&id)?;
    signed_request(roster.domain, device, header, request, now).then_some(device)
}

/// Whether `device` – one not in a roster yet, which asked to join – signed a request, within [`REQUEST_SKEW`] of
/// `now`.
pub fn signed_request(domain: Domain, device: &Device, header: &str, request: &Request<'_>, now: u64) -> bool {
    let Some((id, time, signature)) = parse_request(domain, header) else { return false };
    let message = request_message(request.method, request.path, time, request.body, request.read, request.write);
    id == device.id && now.abs_diff(time) <= REQUEST_SKEW && device.verify(domain, &message, &signature)
}
