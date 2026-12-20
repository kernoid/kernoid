// SPDX-License-Identifier: MIT
//! Checkpoints of a log (kernoid's KPR 0013, 2 and 3): what a log held at a point – how many events, the root of a
//! Merkle tree over their identities and the last event of each device's chain – so that a device can trust that part
//! without reading every event, and prove that an event is part of it.
//!
//! The tree is RFC 9162's (2.1): SHA-256, leaves hashed with a `0x00` prefix, inner nodes with `0x01`, split at the
//! largest power of two below the size. Its leaves are the 32 bytes of the events' identities in the order of the
//! identities – the order every copy of a log agrees on without reading the events. The tree is not one of a log
//! that only grows, so there are inclusion proofs and no consistency proofs.
//!
//! A checkpoint is signed as an event is: written as the payload of an event of kind [`CHECKPOINT`] – or of kind
//! [`HEAD`] for a device's own statement "this is what I have of the log, now", the event's time being the device's
//! clock – and that event signed (`kernoid_crypt::signed`). Who may sign one that counts is the program's.

use std::collections::BTreeMap;

use kernoid_base::{MAX_SAFE_INTEGER, Object, Sha256Hash};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{DeviceId, Event, EventError, EventHash, Log};

/// The kind of an event that carries a checkpoint.
pub const CHECKPOINT: &str = "kernoid_checkpoint";
/// The kind of an event that carries a device's head: a checkpoint with the device's clock (the event's time).
pub const HEAD: &str = "kernoid_head";

/// The last event of one device's chain a checkpoint covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainHead {
    /// Its position in the chain.
    #[serde(deserialize_with = "kernoid_base::safe_u64")]
    pub seq: u64,
    /// Its identity.
    pub event: EventHash,
}

/// What a log held at a point.
///
/// As a root object: `{"type": "checkpoint", "count": …, "root": "sha256:…", "heads": {"<device>": {"seq": …,
/// "event": "sha256:…"}}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// The number of events.
    #[serde(deserialize_with = "kernoid_base::safe_u64")]
    pub count: u64,
    /// The root of the Merkle tree over the events' identities in their order.
    pub root: Sha256Hash,
    /// The last event of each device's chain. Where a chain forks, the event of the highest position, of those the
    /// one with the highest identity – as [`Log::chain_head`] chooses.
    pub heads: BTreeMap<DeviceId, ChainHead>,
}

impl Object for Checkpoint {
    const TYPE: &'static str = "checkpoint";
}

/// Proof that an event is one of a checkpoint's (RFC 9162, 2.1.3): its index in the order of identities and the
/// hashes on the way to the root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InclusionProof {
    /// The event's index among the identities, from 0.
    #[serde(deserialize_with = "kernoid_base::safe_u64")]
    pub index: u64,
    /// The audit path, from the leaf up.
    pub path: Vec<Sha256Hash>,
}

/// How a log differs from a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointMismatch {
    /// Another number of events.
    #[error("the log holds {found} events, the checkpoint {expected}")]
    Count {
        /// The checkpoint's.
        expected: u64,
        /// The log's.
        found: u64,
    },
    /// Other events.
    #[error("the log holds other events than the checkpoint")]
    Root,
    /// Other ends of the devices' chains.
    #[error("the ends of the devices' chains differ from the checkpoint's")]
    Heads,
}

/// What a checkpoint names of a device's chain that a log does not hold: something was withheld, or has not arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Behind {
    /// The device.
    pub device: DeviceId,
    /// The end of its chain the checkpoint names.
    pub named: ChainHead,
    /// The end of its chain the log holds; none if it holds no event of the device.
    pub held: Option<ChainHead>,
}

fn leaf(data: &[u8]) -> Sha256Hash {
    Sha256Hash(Sha256::new().chain_update([0u8]).chain_update(data).finalize().into())
}

fn node(left: &Sha256Hash, right: &Sha256Hash) -> Sha256Hash {
    Sha256Hash(Sha256::new().chain_update([1u8]).chain_update(left.0).chain_update(right.0).finalize().into())
}

/// The largest power of two below `n` (`n` ≥ 2).
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// MTH of RFC 9162, 2.1.1.
fn tree_hash(leaves: &[Sha256Hash]) -> Sha256Hash {
    match leaves.len() {
        0 => Sha256Hash::of(b""),
        1 => leaves[0],
        n => {
            let k = split(n);
            node(&tree_hash(&leaves[..k]), &tree_hash(&leaves[k..]))
        }
    }
}

/// PATH of RFC 9162, 2.1.3.1.
fn path(index: usize, leaves: &[Sha256Hash]) -> Vec<Sha256Hash> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = split(leaves.len());
    let (mut path, sibling) = if index < k {
        (path(index, &leaves[..k]), tree_hash(&leaves[k..]))
    } else {
        (path(index - k, &leaves[k..]), tree_hash(&leaves[..k]))
    };
    path.push(sibling);
    path
}

/// The Merkle root over leaves of any bytes, as RFC 9162 builds it.
pub fn merkle_root<'a>(leaves: impl IntoIterator<Item = &'a [u8]>) -> Sha256Hash {
    let leaves: Vec<Sha256Hash> = leaves.into_iter().map(leaf).collect();
    tree_hash(&leaves)
}

/// Whether `proof` shows that `data` is the leaf at `proof.index` of a tree of `size` leaves with `root` (RFC 9162,
/// 2.1.3.2).
pub fn verify_inclusion(root: &Sha256Hash, size: u64, data: &[u8], proof: &InclusionProof) -> bool {
    if proof.index >= size {
        return false;
    }
    let (mut f, mut s) = (proof.index, size - 1);
    let mut r = leaf(data);
    for p in &proof.path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            if f & 1 == 0 {
                while f & 1 == 0 && f != 0 {
                    f >>= 1;
                    s >>= 1;
                }
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

impl Checkpoint {
    /// The checkpoint of what `log` holds.
    pub fn of(log: &Log) -> Self {
        let leaves: Vec<Sha256Hash> = log.identities().map(|hash| leaf(&hash.0)).collect();
        Checkpoint { count: leaves.len() as u64, root: tree_hash(&leaves), heads: heads(log) }
    }

    /// Whether `log` holds exactly what the checkpoint says – the same events and the same ends of the chains.
    pub fn check(&self, log: &Log) -> Result<(), CheckpointMismatch> {
        let found = Checkpoint::of(log);
        if found.count != self.count {
            return Err(CheckpointMismatch::Count { expected: self.count, found: found.count });
        }
        if found.root != self.root {
            return Err(CheckpointMismatch::Root);
        }
        if found.heads != self.heads {
            return Err(CheckpointMismatch::Heads);
        }
        Ok(())
    }

    /// The proof that `event` is one of `log`'s – a log that holds what this checkpoint covers ([`Checkpoint::check`]);
    /// none if the log does not hold the event.
    pub fn prove(log: &Log, event: &EventHash) -> Option<InclusionProof> {
        let leaves: Vec<Sha256Hash> = log.identities().map(|hash| leaf(&hash.0)).collect();
        let index = log.identities().position(|hash| hash == event)?;
        Some(InclusionProof { index: index as u64, path: path(index, &leaves) })
    }

    /// Whether `proof` shows that `event` is one of the events this checkpoint covers.
    pub fn covers(&self, event: &EventHash, proof: &InclusionProof) -> bool {
        verify_inclusion(&self.root, self.count, &event.0, proof)
    }

    /// The devices whose chains the checkpoint names further than `log` holds them – events withheld from this copy,
    /// or not arrived yet. A head of another device that saw them shows what a relay held back; within one device's
    /// chain [`Log::verify`] finds the gaps.
    pub fn behind(&self, log: &Log) -> Vec<Behind> {
        let held = heads(log);
        self.heads
            .iter()
            .filter(|(device, named)| {
                log.get(&named.event).is_none()
                    && !log.is_pruned(&named.event)
                    && held.get(*device).is_none_or(|held| held.seq <= named.seq)
            })
            .map(|(device, named)| Behind { device: device.clone(), named: *named, held: held.get(device).copied() })
            .collect()
    }

    /// The payload of an event that carries the checkpoint: of kind [`CHECKPOINT`], or [`HEAD`] for a device's head.
    /// Write it with [`Log::append`] or [`Event::new`], sign the event with `kernoid_crypt::signed`.
    pub fn payload(&self, head: bool) -> Value {
        let mut members = Map::new();
        members.insert("kind".into(), Value::String(if head { HEAD } else { CHECKPOINT }.into()));
        members.insert("count".into(), self.count.into());
        members.insert("root".into(), Value::String(self.root.to_string()));
        members.insert("heads".into(), serde_json::to_value(&self.heads).expect("heads are JSON"));
        Value::Object(members)
    }

    /// The checkpoint an event of kind [`CHECKPOINT`] or [`HEAD`] carries.
    pub fn from_event(event: &Event) -> Result<Self, EventError> {
        if event.kind != CHECKPOINT && event.kind != HEAD {
            return Err(EventError::Payload(format!("an event of kind {:?} carries no checkpoint", event.kind)));
        }
        let checkpoint: Checkpoint = serde_json::from_value(Value::Object(event.members.clone()))
            .map_err(|e| EventError::Payload(format!("not a checkpoint: {e}")))?;
        if checkpoint.count > MAX_SAFE_INTEGER {
            return Err(EventError::Payload("a count beyond 2^53 - 1".into()));
        }
        Ok(checkpoint)
    }
}

fn heads(log: &Log) -> BTreeMap<DeviceId, ChainHead> {
    let mut heads: BTreeMap<DeviceId, ChainHead> = log.base().clone();
    for hash in log.hashes() {
        let event = log.get(hash).expect("listed");
        let candidate = ChainHead { seq: event.seq, event: *hash };
        heads
            .entry(event.device().clone())
            .and_modify(|head| {
                if (candidate.seq, candidate.event) > (head.seq, head.event) {
                    *head = candidate;
                }
            })
            .or_insert(candidate);
    }
    heads
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::*;
    use crate::Clock;

    #[derive(Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum Payload {
        Note { text: String },
    }

    fn note(text: &str) -> Payload {
        Payload::Note { text: text.into() }
    }

    fn device(name: &str) -> DeviceId {
        name.parse().unwrap()
    }

    fn log_of(n: usize) -> Log {
        let mut log = Log::new();
        let (mut a, mut b) = (Clock::new(device("a")), Clock::new(device("b")));
        for i in 0..n {
            let clock = if i % 3 == 0 { &mut b } else { &mut a };
            log.append(clock, i as u64 + 1, &note(&i.to_string())).unwrap();
        }
        log
    }

    /// The test vectors of certificate-transparency's reference implementation (RFC 6962's tree, which RFC 9162
    /// keeps): the roots of the first 1 to 8 of these leaves.
    #[test]
    fn the_tree_is_rfc_9162s() {
        let leaves: Vec<Vec<u8>> =
            ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]
                .iter()
                .map(|hex| kernoid_codec::hex::decode(hex).unwrap())
                .collect();
        let roots = [
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
            "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
            "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
        ];
        for (n, root) in roots.iter().enumerate() {
            assert_eq!(merkle_root(leaves[..=n].iter().map(Vec::as_slice)).hex(), *root, "{} leaves", n + 1);
        }
        assert_eq!(
            merkle_root(std::iter::empty()).hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn every_event_has_a_proof_and_no_other_does() {
        for n in 1..=17 {
            let log = log_of(n);
            let checkpoint = Checkpoint::of(&log);
            assert_eq!(checkpoint.count, n as u64);
            for hash in log.hashes() {
                let proof = Checkpoint::prove(&log, hash).unwrap();
                assert!(checkpoint.covers(hash, &proof), "{n} events");
                let other = Sha256Hash::of(b"not in the log");
                assert!(!checkpoint.covers(&other, &proof));
                let mut moved = proof.clone();
                moved.index = (moved.index + 1) % n as u64;
                assert!(n == 1 || !checkpoint.covers(hash, &moved));
                let mut short = proof.clone();
                if short.path.pop().is_some() {
                    assert!(!checkpoint.covers(hash, &short));
                }
                let mut long = proof.clone();
                long.path.push(other);
                assert!(!checkpoint.covers(hash, &long));
                let mut beyond = proof.clone();
                beyond.index = n as u64;
                assert!(!checkpoint.covers(hash, &beyond));
            }
            assert!(Checkpoint::prove(&log, &Sha256Hash::of(b"x")).is_none());
        }
    }

    #[test]
    fn a_log_is_checked_against_its_checkpoint() {
        let log = log_of(7);
        let checkpoint = Checkpoint::of(&log);
        assert_eq!(checkpoint.check(&log), Ok(()));
        assert_eq!(checkpoint.heads[&device("a")].seq, 4);
        assert_eq!(checkpoint.heads[&device("b")].seq, 3);

        let mut grown = log.clone();
        grown.append(&mut Clock::new(device("c")), 99, &note("later")).unwrap();
        assert_eq!(checkpoint.check(&grown), Err(CheckpointMismatch::Count { expected: 7, found: 8 }));

        let mut other = log_of(6);
        other.append(&mut Clock::new(device("c")), 99, &note("other")).unwrap();
        assert_eq!(checkpoint.check(&other), Err(CheckpointMismatch::Root));

        let mut forged = checkpoint.clone();
        forged.heads.get_mut(&device("a")).unwrap().seq = 3;
        assert_eq!(forged.check(&log), Err(CheckpointMismatch::Heads));
    }

    #[test]
    fn a_newer_head_shows_what_was_withheld() {
        let mut full = Log::new();
        let (mut a, mut b) = (Clock::new(device("a")), Clock::new(device("b")));
        full.append(&mut a, 1, &note("1")).unwrap();
        full.append(&mut b, 2, &note("2")).unwrap();
        let withheld = full.clone();
        let third = full.append(&mut a, 3, &note("3")).unwrap();
        let head = Checkpoint::of(&full);
        assert!(head.behind(&full).is_empty());
        let behind = head.behind(&withheld);
        assert_eq!(behind.len(), 1);
        assert_eq!(behind[0].device, device("a"));
        assert_eq!(behind[0].named, ChainHead { seq: 2, event: third });
        assert_eq!(behind[0].held.unwrap().seq, 1);
        // A copy that is further along is not behind.
        let mut further = full.clone();
        further.append(&mut a, 4, &note("4")).unwrap();
        assert!(head.behind(&further).is_empty());
        // Nothing of a device at all.
        assert_eq!(Checkpoint::of(&further).behind(&Log::new()).len(), 2);
    }

    #[test]
    fn a_checkpoint_travels_as_an_event() {
        let log = log_of(5);
        let checkpoint = Checkpoint::of(&log);
        let mut signer = log.clone();
        let mut clock = Clock::new(device("server"));
        for head in [false, true] {
            let hash = signer.append(&mut clock, 100, &checkpoint.payload(head)).unwrap();
            let event = signer.get(&hash).unwrap();
            assert_eq!(event.kind, if head { HEAD } else { CHECKPOINT });
            assert_eq!(Checkpoint::from_event(event).unwrap(), checkpoint);
        }
        let as_json = kernoid_base::to_root(&checkpoint).unwrap();
        assert_eq!(kernoid_base::from_root::<Checkpoint>(&as_json).unwrap(), checkpoint);
        let other = Event::new(clock.now(200), 9, None, &note("x")).unwrap();
        assert!(Checkpoint::from_event(&other).is_err());
        let mut extra = Event::new(clock.now(300), 9, None, &checkpoint.payload(false)).unwrap();
        extra.members.insert("extra".into(), 1.into());
        assert!(Checkpoint::from_event(&extra).is_err());
    }
}
