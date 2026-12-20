// SPDX-License-Identifier: MIT
//! The evidence package (KPR 0015, 2.1): one file, canonical JSON (RFC 8785), media type [`MEDIA_TYPE`], extension
//! `.kproof`, that carries signed events with everything needed to check them.
//!
//! Reading checks the form only – members, encodings, that signed objects are signed objects; what they say is
//! checked by [`verify`](fn@crate::verify). The builder refuses what does not fit together.

use std::collections::BTreeSet;

use kernoid_base::log::{
    EventHash, Log,
    checkpoint::{CHECKPOINT, Checkpoint, HEAD, InclusionProof},
};
use kernoid_base::{Bytes, Object, ObjectError, Sha256Hash, from_root, to_root};
use kernoid_crypt::{Domain, pq::HybridVerifyingKey, signed::Signed};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use kernoid_crypt::pki::x509::Certificate;

use crate::{
    event::{Stamp, target_hash},
    tsp::Timestamp,
};

/// The media type of a package.
pub const MEDIA_TYPE: &str = "application/vnd.kernoid.proof+json";

/// The version of the format this crate reads and writes.
pub const VERSION: u64 = 1;

/// The largest package [`Package::read`] takes: 256 MiB. The format has no limit; a reader that expects larger ones
/// says so with [`Package::read_up_to`] (KPR 0015, 2.1).
pub const MAX_SIZE: usize = 256 << 20;

/// Why bytes are not a package.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// Larger than the reader takes ([`MAX_SIZE`] unless it said otherwise).
    #[error("larger than {0} bytes")]
    TooLarge(usize),
    /// Not canonical-able JSON of type `kernoid-proof`, or with members besides those of the format.
    #[error(transparent)]
    Object(#[from] ObjectError),
    /// Of another version.
    #[error("of version {0}, not {VERSION}")]
    Version(u64),
    /// An entry of `events`, `checkpoints` or `heads` that is not a signed event, or of the wrong kind.
    #[error("{0}")]
    Signed(String),
}

/// A signer's key, as the package names it. Carrying it makes it known, not trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    /// SHA-256 over the key's bytes.
    pub id: Sha256Hash,
    /// The hybrid verifying key.
    pub verifying: Bytes,
    /// A name for people; not trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// That an event is one of a checkpoint's (or a head's) events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inclusion {
    /// The event's identity.
    pub event: EventHash,
    /// The identity of the checkpoint's (or head's) event.
    pub checkpoint: EventHash,
    /// The event's index among the identities.
    #[serde(deserialize_with = "kernoid_base::safe_u64")]
    pub index: u64,
    /// The audit path, from the leaf up.
    pub path: Vec<Sha256Hash>,
}

impl Inclusion {
    /// The proof, as `kernoid_base::log` checks it.
    pub fn proof(&self) -> InclusionProof {
        InclusionProof { index: self.index, path: self.path.clone() }
    }
}

/// A time stamp with what checks it: certificates the token lacks, revocation data (CRLs or OCSP responses) fetched
/// when it was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StampEntry {
    /// SHA-256 over the bytes stamped: a signed object's canonical encoding, or an attachment.
    pub target: Sha256Hash,
    /// The token's DER.
    pub token: Bytes,
    /// Certificates of the chain the token does not carry, DER.
    pub certificates: Vec<Bytes>,
    /// CRLs and OCSP responses, DER.
    pub revocation: Vec<Bytes>,
}

/// Content an event refers to by hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// SHA-256 over the bytes.
    pub hash: Sha256Hash,
    /// A name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The bytes.
    pub bytes: Bytes,
}

/// What a program says the package shows. kernoid-proof checks only that `about` names something in the package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    /// The program's kind of claim.
    pub kind: String,
    /// What it is about: an event's identity, a stamped target, an attachment's hash or a key's id.
    pub about: Sha256Hash,
    /// What the program asserts.
    pub text: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Format {
    #[serde(deserialize_with = "kernoid_base::safe_u64")]
    version: u64,
    domain: String,
    keys: Vec<Key>,
    events: Vec<Value>,
    checkpoints: Vec<Value>,
    heads: Vec<Value>,
    inclusions: Vec<Inclusion>,
    timestamps: Vec<StampEntry>,
    attachments: Vec<Attachment>,
    claims: Vec<Claim>,
}

impl Object for Format {
    const TYPE: &'static str = "kernoid-proof";
}

/// An evidence package. Its members are open to read; [`verify`](fn@crate::verify) checks whatever they hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// The label of the program's [`Domain`] the signatures are made in.
    pub domain: String,
    /// The signers' keys.
    pub keys: Vec<Key>,
    /// Signed events the package is about.
    pub events: Vec<Signed>,
    /// Signed checkpoints (events of kind `kernoid_checkpoint`).
    pub checkpoints: Vec<Signed>,
    /// Signed heads (events of kind `kernoid_head`).
    pub heads: Vec<Signed>,
    /// Which events are in which checkpoints.
    pub inclusions: Vec<Inclusion>,
    /// Time stamps.
    pub timestamps: Vec<StampEntry>,
    /// Content referred to by hash.
    pub attachments: Vec<Attachment>,
    /// What the program asserts.
    pub claims: Vec<Claim>,
}

fn read_signed(values: Vec<Value>, kind: Option<&str>, list: &str) -> Result<Vec<Signed>, FormatError> {
    values
        .into_iter()
        .enumerate()
        .map(|(i, value)| {
            let json = serde_json::to_vec(&value).expect("JSON");
            let signed = Signed::read(&json).map_err(|e| FormatError::Signed(format!("{list}[{i}]: {e}")))?;
            if let Some(kind) = kind
                && signed.event().kind != kind
            {
                return Err(FormatError::Signed(format!("{list}[{i}]: not of kind {kind}")));
            }
            Ok(signed)
        })
        .collect()
}

fn values(list: &[Signed]) -> Vec<Value> {
    list.iter().map(|s| serde_json::from_slice(&s.to_canonical()).expect("canonical JSON")).collect()
}

impl Package {
    /// A builder of a package for signatures in `domain`.
    pub fn builder(domain: Domain) -> PackageBuilder {
        PackageBuilder {
            package: Package {
                domain: domain.label.to_owned(),
                keys: Vec::new(),
                events: Vec::new(),
                checkpoints: Vec::new(),
                heads: Vec::new(),
                inclusions: Vec::new(),
                timestamps: Vec::new(),
                attachments: Vec::new(),
                claims: Vec::new(),
            },
            error: None,
        }
    }

    /// Reads a package from JSON in any formatting: every member of the format, none besides; at most
    /// [`MAX_SIZE`] bytes.
    pub fn read(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::read_up_to(bytes, MAX_SIZE)
    }

    /// [`Package::read`] with a limit of the reader's own – one that expects packages larger than [`MAX_SIZE`].
    pub fn read_up_to(bytes: &[u8], limit: usize) -> Result<Self, FormatError> {
        if bytes.len() > limit {
            return Err(FormatError::TooLarge(limit));
        }
        let format: Format = from_root(bytes)?;
        if format.version != VERSION {
            return Err(FormatError::Version(format.version));
        }
        Ok(Package {
            domain: format.domain,
            keys: format.keys,
            events: read_signed(format.events, None, "events")?,
            checkpoints: read_signed(format.checkpoints, Some(CHECKPOINT), "checkpoints")?,
            heads: read_signed(format.heads, Some(HEAD), "heads")?,
            inclusions: format.inclusions,
            timestamps: format.timestamps,
            attachments: format.attachments,
            claims: format.claims,
        })
    }

    /// The canonical encoding: what is written to a `.kproof` file.
    pub fn to_canonical(&self) -> Vec<u8> {
        let format = Format {
            version: VERSION,
            domain: self.domain.clone(),
            keys: self.keys.clone(),
            events: values(&self.events),
            checkpoints: values(&self.checkpoints),
            heads: values(&self.heads),
            inclusions: self.inclusions.clone(),
            timestamps: self.timestamps.clone(),
            attachments: self.attachments.clone(),
            claims: self.claims.clone(),
        };
        to_root(&format).expect("a package has a canonical encoding")
    }

    /// Every signed object: events, checkpoints, heads.
    pub fn signed(&self) -> impl Iterator<Item = &Signed> {
        self.events.iter().chain(&self.checkpoints).chain(&self.heads)
    }

    /// The signed object of an event's identity.
    pub fn find(&self, id: &EventHash) -> Option<&Signed> {
        self.signed().find(|s| s.id() == *id)
    }

    /// The signed object a time stamp's target names.
    pub fn stamped(&self, target: &Sha256Hash) -> Option<&Signed> {
        self.signed().find(|s| target_hash(s) == *target)
    }

    /// Everything a claim may be about: identities of events, targets of signed objects, attachments, keys.
    fn names(&self) -> BTreeSet<Sha256Hash> {
        let mut names: BTreeSet<Sha256Hash> = self.signed().flat_map(|s| [s.id(), target_hash(s)]).collect();
        names.extend(self.attachments.iter().map(|a| a.hash));
        names.extend(self.keys.iter().map(|k| k.id));
        names
    }

    /// Whether a claim's `about` names something in the package.
    pub fn names_it(&self, about: &Sha256Hash) -> bool {
        self.names().contains(about)
    }
}

/// Why a builder refuses a package.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// A signed object whose key the package does not carry.
    #[error("no key {0} for a signed object")]
    NoKey(Sha256Hash),
    /// A checkpoint or head of another kind.
    #[error("{0} is not of kind kernoid_checkpoint or kernoid_head")]
    Kind(EventHash),
    /// A signed object twice.
    #[error("{0} twice")]
    Twice(Sha256Hash),
    /// An inclusion of an event, or in a checkpoint, the package does not carry.
    #[error("an inclusion of {0} that the package does not carry")]
    Inclusion(EventHash),
    /// An inclusion proof that does not hold.
    #[error("the inclusion of {0} does not hold")]
    Proof(EventHash),
    /// A time stamp of an object the package does not carry, or not over it.
    #[error("a time stamp of {0} that the package does not carry")]
    Stamp(Sha256Hash),
    /// A claim about something the package does not carry.
    #[error("a claim about {0} that the package does not carry")]
    Claim(Sha256Hash),
}

/// Builds a package; [`PackageBuilder::build`] checks that it fits together.
#[derive(Debug)]
pub struct PackageBuilder {
    package: Package,
    error: Option<BuildError>,
}

impl PackageBuilder {
    /// A signer's key, with a label for people.
    pub fn key(mut self, key: &HybridVerifyingKey, label: Option<&str>) -> Self {
        let id = key.id();
        if !self.package.keys.iter().any(|k| k.id == id) {
            self.package.keys.push(Key { id, verifying: Bytes(key.0.clone()), label: label.map(str::to_owned) });
        }
        self
    }

    /// A signed event the package is about.
    pub fn event(mut self, signed: Signed) -> Self {
        self.package.events.push(signed);
        self
    }

    /// A signed checkpoint.
    pub fn checkpoint(mut self, signed: Signed) -> Self {
        if signed.event().kind != CHECKPOINT {
            self.error.get_or_insert(BuildError::Kind(signed.id()));
        }
        self.package.checkpoints.push(signed);
        self
    }

    /// A signed head.
    pub fn head(mut self, signed: Signed) -> Self {
        if signed.event().kind != HEAD {
            self.error.get_or_insert(BuildError::Kind(signed.id()));
        }
        self.package.heads.push(signed);
        self
    }

    /// That `event` is one of the events of `checkpoint` (an identity of a checkpoint or head), by `proof`.
    pub fn inclusion(mut self, event: EventHash, checkpoint: EventHash, proof: InclusionProof) -> Self {
        self.package.inclusions.push(Inclusion { event, checkpoint, index: proof.index, path: proof.path });
        self
    }

    /// That `event` is one of the events of `checkpoint`, proved from `log` – the log the checkpoint describes.
    pub fn prove(self, log: &Log, checkpoint: &Signed, event: EventHash) -> Self {
        match Checkpoint::prove(log, &event) {
            Some(proof) => self.inclusion(event, checkpoint.id(), proof),
            None => {
                let mut builder = self;
                builder.error.get_or_insert(BuildError::Proof(event));
                builder
            }
        }
    }

    /// A time stamp of `target` (a signed object's [`target_hash`] or an attachment's hash), with the certificates
    /// the token lacks and revocation data.
    pub fn timestamp(
        mut self,
        target: Sha256Hash,
        token: &Timestamp,
        certificates: &[Certificate],
        revocation: &[Vec<u8>],
    ) -> Self {
        self.package.timestamps.push(StampEntry {
            target,
            token: Bytes(token.token().to_vec()),
            certificates: certificates.iter().map(|c| Bytes(c.as_der().to_vec())).collect(),
            revocation: revocation.iter().cloned().map(Bytes).collect(),
        });
        self
    }

    /// A time stamp as a log keeps it ([`Stamp`], from a `kernoid_timestamp` event).
    pub fn stamp(self, stamp: &Stamp, certificates: &[Certificate], revocation: &[Vec<u8>]) -> Self {
        self.timestamp(stamp.target, &stamp.token, certificates, revocation)
    }

    /// Content an event refers to.
    pub fn attachment(mut self, bytes: Vec<u8>, name: Option<&str>) -> Self {
        self.package.attachments.push(Attachment {
            hash: Sha256Hash::of(&bytes),
            name: name.map(str::to_owned),
            bytes: Bytes(bytes),
        });
        self
    }

    /// What the program asserts about something in the package.
    pub fn claim(mut self, kind: &str, about: Sha256Hash, text: &str) -> Self {
        self.package.claims.push(Claim { kind: kind.to_owned(), about, text: text.to_owned() });
        self
    }

    /// The package, if it fits together: every signer's key carried, no object twice, every inclusion of an event
    /// in a checkpoint the package carries and holding, every time stamp over an object the package carries, every
    /// claim about something in it.
    pub fn build(self) -> Result<Package, BuildError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let package = self.package;
        let mut seen = BTreeSet::new();
        for signed in package.signed() {
            if !package.keys.iter().any(|k| k.id == *signed.key()) {
                return Err(BuildError::NoKey(*signed.key()));
            }
            if !seen.insert(signed.id()) {
                return Err(BuildError::Twice(signed.id()));
            }
        }
        for inclusion in &package.inclusions {
            let checkpoint = package
                .checkpoints
                .iter()
                .chain(&package.heads)
                .find(|c| c.id() == inclusion.checkpoint)
                .ok_or(BuildError::Inclusion(inclusion.checkpoint))?;
            if package.find(&inclusion.event).is_none() {
                return Err(BuildError::Inclusion(inclusion.event));
            }
            let checkpoint =
                Checkpoint::from_event(checkpoint.event()).map_err(|_| BuildError::Kind(inclusion.checkpoint))?;
            if !checkpoint.covers(&inclusion.event, &inclusion.proof()) {
                return Err(BuildError::Proof(inclusion.event));
            }
        }
        for entry in &package.timestamps {
            let bytes = match package.stamped(&entry.target) {
                Some(signed) => crate::event::target_of(signed),
                None => match package.attachments.iter().find(|a| a.hash == entry.target) {
                    Some(attachment) => attachment.bytes.0.clone(),
                    None => return Err(BuildError::Stamp(entry.target)),
                },
            };
            if !Timestamp::read(&entry.token.0).is_ok_and(|t| t.is_of(&bytes)) {
                return Err(BuildError::Stamp(entry.target));
            }
        }
        for claim in &package.claims {
            if !package.names_it(&claim.about) {
                return Err(BuildError::Claim(claim.about));
            }
        }
        Ok(package)
    }
}
