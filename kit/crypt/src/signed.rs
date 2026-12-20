// SPDX-License-Identifier: MIT
//! Signed events (kernoid's KPR 0013, 1): an event of `kernoid_base::log` signed on its own with a hybrid key
//! ([`pq`](crate::pq): Ed25519 and ML-DSA-65, both must hold), readable and verifiable in plain text by anyone who has
//! the signer's verifying key – after a copy, outside any space.
//!
//! As a root object (canonical JSON, RFC 8785):
//!
//! ```json
//! {"type": "signed", "event": { … }, "key": "sha256:…", "sig": "…"}
//! ```
//!
//! - `key` is the identity of the signer's hybrid verifying key: SHA-256 over its bytes, as a stream record's
//!   `author`. The key itself is not in the object: whoever verifies has it from elsewhere – a space's roster, a
//!   program's own list of keys – and looks it up by this identity.
//! - `sig` is the hybrid signature, base64url without padding, over `"kernoid signed event v1\0"` and the event's
//!   canonical encoding, under the program's [`Domain`]: a signature of an event is never one of a record or a
//!   request, and never one of another program's.
//! - The device is the key: the event's `time.device` is the 64 hexadecimal digits of the key's identity
//!   ([`device_of`]), so that a device's chain of events is the chain of its key.
//! - The identity of a signed event is that of its event ([`Signed::id`]).
//!
//! Members besides these four are refused: the signature does not cover them.

use kernoid_base::log::{DeviceId, Event, EventError, EventHash};
use kernoid_base::{
    CanonicalError, Object, ObjectError, Sha256Hash, base64url, canonicalize, from_base64url, to_canonical_vec,
};
use serde_json::{Map, Value};

use crate::{
    Domain,
    pq::{HybridKeys, HybridVerifyingKey},
};

/// What the signature covers before the event's canonical encoding.
const LABEL: &[u8] = b"kernoid signed event v1\0";

/// Why a signed event cannot be made, read or verified.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignedError {
    /// Not a signed event: of another type, without a member, with a member besides the four.
    #[error(transparent)]
    Object(#[from] ObjectError),
    /// Its event is not one.
    #[error(transparent)]
    Event(#[from] EventError),
    /// The event's device is not the signing key's ([`device_of`]).
    #[error("the event's device is not the key that signs it")]
    Device,
    /// The verifying key given is not the one the object names.
    #[error("the object names another key")]
    Key,
    /// The signature is not the key's over this event in this domain.
    #[error("the signature is not valid")]
    Signature,
}

impl From<CanonicalError> for SignedError {
    fn from(error: CanonicalError) -> Self {
        SignedError::Object(error.into())
    }
}

/// The device name of the events a key signs: the 64 lower-case hexadecimal digits of its identity.
pub fn device_of(key: &HybridVerifyingKey) -> DeviceId {
    key.id().hex().parse().expect("64 hexadecimal digits are a device name")
}

/// An event signed with a hybrid key. Made by [`Signed::sign`] or read by [`Signed::read`]; what it says is to be
/// believed only after [`Signed::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    event: Event,
    /// The event's canonical encoding – what is signed and what its identity is taken over.
    canonical: Vec<u8>,
    key: Sha256Hash,
    sig: Vec<u8>,
}

impl Object for Signed {
    const TYPE: &'static str = "signed";
}

fn message(event: &[u8]) -> Vec<u8> {
    [LABEL, event].concat()
}

impl Signed {
    /// Signs `event` with `keys` in their domain. The event's device must be the keys' ([`device_of`]).
    pub fn sign(event: Event, keys: &HybridKeys) -> Result<Self, SignedError> {
        if *event.device() != device_of(keys.verifying()) {
            return Err(SignedError::Device);
        }
        let canonical = event.to_canonical()?;
        let sig = keys.sign(&message(&canonical));
        Ok(Signed { event, canonical, key: keys.verifying().id(), sig })
    }

    /// Reads a signed event from JSON in any formatting. Nothing is verified yet but its form.
    pub fn read(json: &[u8]) -> Result<Self, SignedError> {
        let canonical = canonicalize(json)?;
        let content = |what: &str| ObjectError::Content(Self::TYPE, what.to_owned());
        let value: Value = serde_json::from_slice(&canonical).map_err(|e| CanonicalError::Json(e.to_string()))?;
        let Value::Object(mut members) = value else { return Err(content("not an object").into()) };
        match members.remove("type") {
            Some(Value::String(found)) if found == Self::TYPE => {}
            found => {
                let found = found.map(|t| t.as_str().map_or_else(|| t.to_string(), str::to_owned));
                return Err(ObjectError::Type { expected: Self::TYPE, found }.into());
            }
        }
        let event = members.remove("event").ok_or_else(|| content("without an event"))?;
        let key = match members.remove("key") {
            Some(Value::String(key)) => key.parse().map_err(|_| content("key: not a hash"))?,
            _ => return Err(content("without a key").into()),
        };
        let sig = match members.remove("sig") {
            Some(Value::String(sig)) => from_base64url(&sig).ok_or_else(|| content("sig: not base64url"))?,
            _ => return Err(content("without a signature").into()),
        };
        if let Some(name) = members.keys().next() {
            return Err(content(&format!("a member the signature does not cover: {name:?}")).into());
        }
        let canonical = to_canonical_vec(&event)?;
        let event = Event::read(&canonical)?;
        Ok(Signed { event, canonical, key, sig })
    }

    /// The canonical encoding of the signed event as a root object – what is stored and passed on.
    pub fn to_canonical(&self) -> Vec<u8> {
        let event: Value = serde_json::from_slice(&self.canonical).expect("a canonical event is JSON");
        let mut members = Map::new();
        members.insert("type".into(), Self::TYPE.into());
        members.insert("event".into(), event);
        members.insert("key".into(), Value::String(self.key.to_string()));
        members.insert("sig".into(), Value::String(base64url(&self.sig)));
        to_canonical_vec(&Value::Object(members)).expect("a signed event has a canonical encoding")
    }

    /// Whether `key` signed the event in `domain`: the key is the one named, the event's device is the key's, and
    /// both halves of the signature hold. The event, once verified.
    pub fn verify(&self, domain: Domain, key: &HybridVerifyingKey) -> Result<&Event, SignedError> {
        if key.id() != self.key {
            return Err(SignedError::Key);
        }
        if *self.event.device() != device_of(key) {
            return Err(SignedError::Device);
        }
        if !key.verify(domain, &message(&self.canonical), &self.sig) {
            return Err(SignedError::Signature);
        }
        Ok(&self.event)
    }

    /// The identity of the signed event: its event's, SHA-256 over the event's canonical encoding.
    pub fn id(&self) -> EventHash {
        Sha256Hash::of(&self.canonical)
    }

    /// The identity of the key that signed it, to look the key up by.
    pub fn key(&self) -> &Sha256Hash {
        &self.key
    }

    /// The event – not to be believed before [`Signed::verify`].
    pub fn event(&self) -> &Event {
        &self.event
    }

    /// The event's canonical encoding, for a `kernoid_base::log::Log` (`Log::receive`).
    pub fn event_canonical(&self) -> &[u8] {
        &self.canonical
    }
}

/// Whether JSON is a root object of type `signed` – to tell a signed event from a plain one before reading it.
pub fn is_signed(json: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Typed {
        #[serde(rename = "type")]
        kind: Option<String>,
    }
    serde_json::from_slice::<Typed>(json).is_ok_and(|typed| typed.kind.as_deref() == Some(Signed::TYPE))
}

#[cfg(test)]
mod tests {
    use kernoid_base::log::{Clock, Log, checkpoint::Checkpoint};
    use serde::Serialize;

    use super::*;

    #[derive(Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum Payload {
        RuleSet { rule: String },
    }

    const EXAMPLE: Domain = Domain { label: "example/crypt", scheme: "example" };

    fn keys(n: u8) -> HybridKeys {
        HybridKeys::from_seed(EXAMPLE, [n; 32])
    }

    fn written(keys: &HybridKeys, log: &mut Log, rule: &str) -> Event {
        let mut clock = Clock::new(device_of(keys.verifying()));
        if let Some(latest) = log.latest() {
            clock.observe(latest, 1_000);
        }
        let hash = log.append(&mut clock, 1_000, &Payload::RuleSet { rule: rule.into() }).unwrap();
        log.get(&hash).unwrap().clone()
    }

    #[test]
    fn a_signed_event_is_read_and_verified_in_plain_text() {
        let alice = keys(1);
        let mut log = Log::new();
        let event = written(&alice, &mut log, "two reviews");
        let signed = Signed::sign(event.clone(), &alice).unwrap();
        let json = signed.to_canonical();
        let text = std::str::from_utf8(&json).unwrap();
        assert!(text.starts_with(r#"{"event":{"#), "{text}");
        assert!(text.contains(&format!(r#""key":"{}""#, alice.verifying().id())));
        assert!(text.ends_with(r#","type":"signed"}"#));

        let read = Signed::read(&json).unwrap();
        assert_eq!(read, signed);
        assert_eq!(read.verify(EXAMPLE, alice.verifying()).unwrap(), &event);
        assert_eq!(read.id(), log.hashes().next().copied().unwrap(), "the identity is the event's");
        assert_eq!(read.key(), &alice.verifying().id());
        assert_eq!(read.event_canonical(), log.canonical(&read.id()).unwrap());
        assert!(is_signed(&json) && !is_signed(read.event_canonical()) && !is_signed(b"[1]"));

        // Any formatting reads to the same.
        let pretty = serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&json).unwrap()).unwrap();
        assert_eq!(Signed::read(&pretty).unwrap(), signed);

        // The signature is deterministic: signing again gives the same bytes.
        assert_eq!(Signed::sign(event, &alice).unwrap().to_canonical(), json);
    }

    #[test]
    fn only_the_key_of_the_device_signs() {
        let (alice, bob) = (keys(1), keys(2));
        let event = written(&alice, &mut Log::new(), "x");
        assert_eq!(Signed::sign(event.clone(), &bob), Err(SignedError::Device));
        let named =
            Event::new(Clock::new("laptop".parse().unwrap()).now(1), 1, None, &Payload::RuleSet { rule: "x".into() });
        assert_eq!(Signed::sign(named.unwrap(), &alice), Err(SignedError::Device));
        // Device names are of lower-case hexadecimal digits only.
        assert_eq!(device_of(alice.verifying()).as_str(), alice.verifying().id().hex());
    }

    fn tamper(json: &[u8], change: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
        let mut value: Value = serde_json::from_slice(json).unwrap();
        change(value.as_object_mut().unwrap());
        serde_json::to_vec(&value).unwrap()
    }

    #[test]
    fn tampered_and_forged_events_are_refused() {
        let (alice, mallory) = (keys(1), keys(9));
        let event = written(&alice, &mut Log::new(), "two reviews");
        let json = Signed::sign(event.clone(), &alice).unwrap().to_canonical();
        let verify =
            |json: &[u8], key: &HybridVerifyingKey| Signed::read(json).and_then(|s| s.verify(EXAMPLE, key).cloned());

        // A changed member of the event.
        let changed = tamper(&json, |m| m["event"]["rule"] = "no reviews".into());
        assert_eq!(verify(&changed, alice.verifying()), Err(SignedError::Signature));
        // A changed position in the chain.
        let moved = tamper(&json, |m| m["event"]["seq"] = 2.into());
        assert_eq!(verify(&moved, alice.verifying()), Err(SignedError::Signature));
        // A member added to the event.
        let added = tamper(&json, |m| m["event"]["extra"] = true.into());
        assert_eq!(verify(&added, alice.verifying()), Err(SignedError::Signature));

        // Another key named: the given one is not it.
        let renamed = tamper(&json, |m| m["key"] = mallory.verifying().id().to_string().into());
        assert_eq!(verify(&renamed, alice.verifying()), Err(SignedError::Key));
        // Mallory's key named, the signature still Alice's: Mallory's key is not the event's device.
        assert_eq!(verify(&renamed, mallory.verifying()), Err(SignedError::Device));

        // Mallory signs an event as her own device and claims it is Alice's: her signature is not Alice's.
        let forged = Signed::sign(written(&mallory, &mut Log::new(), "no reviews"), &mallory).unwrap();
        let claimed = tamper(&forged.to_canonical(), |m| {
            m["key"] = alice.verifying().id().to_string().into();
            m["event"]["time"]["device"] = device_of(alice.verifying()).as_str().into();
        });
        assert_eq!(verify(&claimed, alice.verifying()), Err(SignedError::Signature));

        // Either half alone is not enough.
        let signature = |json: &[u8]| {
            from_base64url(serde_json::from_slice::<Value>(json).unwrap()["sig"].as_str().unwrap()).unwrap()
        };
        let theirs =
            signature(&Signed::sign(written(&alice, &mut Log::new(), "other"), &alice).unwrap().to_canonical());
        for range in [0..64, 64..theirs.len()] {
            let mut mixed = signature(&json);
            mixed[range.clone()].copy_from_slice(&theirs[range]);
            let mixed = tamper(&json, |m| m["sig"] = base64url(&mixed).into());
            assert_eq!(verify(&mixed, alice.verifying()), Err(SignedError::Signature));
        }
        // A cut signature, a signature of another length.
        let cut = tamper(&json, |m| m["sig"] = base64url(&signature(&json)[..100]).into());
        assert_eq!(verify(&cut, alice.verifying()), Err(SignedError::Signature));

        // Another program's domain: the same keys' signature is not valid there.
        let elsewhere = HybridKeys::from_seed(Domain::KERNOID, [1; 32]);
        let theirs = Signed::sign(written(&elsewhere, &mut Log::new(), "x"), &elsewhere).unwrap();
        assert_eq!(theirs.verify(EXAMPLE, elsewhere.verifying()), Err(SignedError::Signature));
        assert!(theirs.verify(Domain::KERNOID, elsewhere.verifying()).is_ok());

        // The signature of the event as a stream record would sign it is not one of a signed event.
        let bare = alice.sign(&event.to_canonical().unwrap());
        let unlabelled = tamper(&json, |m| m["sig"] = base64url(&bare).into());
        assert_eq!(verify(&unlabelled, alice.verifying()), Err(SignedError::Signature));
    }

    #[test]
    fn what_is_not_a_signed_event_is_refused() {
        let alice = keys(1);
        let json = Signed::sign(written(&alice, &mut Log::new(), "x"), &alice).unwrap().to_canonical();
        let refused = [
            tamper(&json, |m| drop(m.remove("key"))),
            tamper(&json, |m| drop(m.remove("sig"))),
            tamper(&json, |m| drop(m.remove("event"))),
            tamper(&json, |m| m["type"] = "event".into()),
            tamper(&json, |m| drop(m.insert("note".into(), "not signed".into()))),
            tamper(&json, |m| m["key"] = "sha256:00".into()),
            tamper(&json, |m| m["sig"] = "a+b/".into()),
            tamper(&json, |m| m["sig"] = format!("{}=", m["sig"].as_str().unwrap()).into()),
            tamper(&json, |m| drop(m["event"].as_object_mut().unwrap().remove("prev"))),
            tamper(&json, |m| m["event"]["type"] = "checkpoint".into()),
        ];
        for json in refused {
            assert!(Signed::read(&json).is_err(), "{}", String::from_utf8_lossy(&json));
        }
        assert!(Signed::read(b"[]").is_err());
        assert!(Signed::read(br#"{"type":"signed","event":{},"key":1.5,"sig":""}"#).is_err());
    }

    #[test]
    fn a_checkpoint_is_signed_as_an_event_is() {
        let (alice, server) = (keys(1), keys(3));
        let mut log = Log::new();
        for rule in ["a", "b", "c"] {
            written(&alice, &mut log, rule);
        }
        let checkpoint = Checkpoint::of(&log);
        let mut clock = Clock::new(device_of(server.verifying()));
        let head = Event::new(clock.now(2_000), 1, None, &checkpoint.payload(true)).unwrap();
        let signed = Signed::read(&Signed::sign(head, &server).unwrap().to_canonical()).unwrap();
        let event = signed.verify(EXAMPLE, server.verifying()).unwrap();
        assert_eq!(event.kind, kernoid_base::log::checkpoint::HEAD);
        assert_eq!(event.time.wall_ms, 2_000);
        let read = Checkpoint::from_event(event).unwrap();
        assert_eq!(read.check(&log), Ok(()));
        let id = log.hashes().next().copied().unwrap();
        assert!(read.covers(&id, &Checkpoint::prove(&log, &id).unwrap()));
    }
}
