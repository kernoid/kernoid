// SPDX-License-Identifier: MIT
//! Proofs of a decision (KPR 0016, 12): the derivation `explain` found, as data anyone can check with the schema –
//! every step against its rule, every tuple's validity at the proof's point, every signature of a tuple that came
//! from a signed event. "Not excluded" cannot be shown by a path: such a proof names the point, and the verifier asks
//! the right side again of the log up to it ([`Verdict::confirm`]).
//!
//! As canonical JSON (RFC 8785), the steps as a flat list – each step's parts before it, the last the root – so that
//! no proof nests deeper than a reader allows:
//!
//! ```json
//! {"type": "kernoid_access_proof", "v": 1, "schema": "sha256:…", "subject": "user:a", "permission": "read",
//!  "object": "repo:x", "at": {"time": "…"}, "steps": [{"rule": "relation", "tuple": {…}}, …]}
//! ```
//!
//! A proof travels in an evidence package of `kernoid-proof` (KPR 0015) as one of its attachments; OPEN until that
//! crate's interface is settled – [`Proof::to_canonical`] is what goes in.

use kernoid_base::{Sha256Hash, base64url, canonicalize, from_base64url, to_canonical_vec};
use kernoid_crypt::{
    Domain,
    pq::{HybridKeys, HybridVerifyingKey},
    signed::Signed,
};
use serde::{Deserialize, Serialize};

use crate::{
    Access, AccessError, Limits,
    eval::{Engine, Fail},
    log::{self as access_log, LogChange},
    model::{At, Name, Object, Op, Position, Stored, Subject},
    schema::{Expr, Member, Schema},
    store::Tuples,
};

/// The type of a proof's root object.
pub const PROOF_TYPE: &str = "kernoid_access_proof";
/// What a server's signature of a proof covers before the proof's canonical encoding.
const LABEL: &[u8] = b"kernoid access proof v1\0";

/// One step of a derivation: a rule of KPR 0016, 3.3 and what it used. `below` names earlier steps by their index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// A relation held: by a tuple naming the subject (or everyone of its type), or naming a subject set the subject
    /// is in – then `below` proves that.
    Relation {
        tuple: Stored,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        below: Option<u32>,
    },
    /// Another relation or permission of the same object held.
    Name { below: u32 },
    /// A relation was followed to an object that has the name.
    Follow { tuple: Stored, below: u32 },
    /// One branch of a union held.
    Union { branch: u32, below: u32 },
    /// Every operand of an intersection held.
    Intersection { below: Vec<u32> },
    /// The left side held, and the right side did not – which the verifier asks again.
    Exclusion { left: u32 },
}

/// A server's signature of a proof with its key (KPR 0016, 12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofSignature {
    /// The identity of the hybrid verifying key.
    pub key: Sha256Hash,
    /// The hybrid signature, base64url.
    pub sig: String,
}

/// A proof that a subject had a permission on an object at a point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    #[serde(rename = "type")]
    kind: String,
    /// The version of the format: 1.
    pub v: u32,
    /// The hash of the schema the steps follow.
    pub schema: Sha256Hash,
    /// Who.
    pub subject: Subject,
    /// What.
    pub permission: Name,
    /// On which object.
    pub object: Object,
    /// When, and of what was written by when.
    pub at: At,
    /// The steps; the last is the root.
    pub steps: Vec<Step>,
    /// For a proof with exclusions on a device: the signed checkpoint (`kernoid_crypt::signed`, canonical) of the log
    /// the verifier replays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<String>,
    /// A server's signature over the rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ProofSignature>,
}

/// Why a proof is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// Not a proof, or not one of this version.
    #[error("not a proof: {0}")]
    Form(String),
    /// Of another schema.
    #[error("the proof follows another schema")]
    Schema,
    /// A step does not follow the schema's rule, or names a tuple that does not fit.
    #[error("a step does not hold: {0}")]
    Step(String),
    /// A tuple does not count at the proof's point.
    #[error("a tuple does not count at the proof's point: {0}")]
    Validity(String),
    /// A signature does not hold, or its key is unknown.
    #[error("a signature does not hold: {0}")]
    Signature(String),
    /// Asking an exclusion's right side again failed.
    #[error("asking again failed: {0}")]
    Access(AccessError),
    /// The right side of an exclusion holds after all.
    #[error("{0} is excluded after all")]
    Excluded(String),
}

/// The keys a verifier trusts, and the domain the program signs in.
pub trait Keys {
    /// The program's domain: tuples' events and proofs are signed in it.
    fn domain(&self) -> Domain;
    /// The verifying key of this identity, if the verifier knows and trusts it.
    fn key(&self, id: &Sha256Hash) -> Option<HybridVerifyingKey>;
}

/// A right side of an exclusion the proof claims did not hold: what the verifier asks again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exclusion {
    /// The object.
    pub object: Object,
    /// The expression that must not hold.
    pub excluded: Expr,
}

/// What a verified proof rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Every step held. If there are no [`Verdict::exclusions`], the permission held at the point – as far as the
    /// tuples are to be believed: see the next two.
    pub steps: usize,
    /// Tuples whose signed event verified.
    pub signed: usize,
    /// Tuples without a signed event: believed on the proof's signature, or the verifier's trust in its source.
    pub unsigned: usize,
    /// The key of the server that signed the proof, if one did and it verified.
    pub signed_by: Option<Sha256Hash>,
    /// The tuples given for the question only, with their sources (KPR 0016, 11).
    pub contextual: Vec<Stored>,
    /// Exclusions to ask again of the log up to the point; empty for a proof of only positive steps.
    pub exclusions: Vec<Exclusion>,
    subject: Subject,
    at: At,
}

impl Verdict {
    /// Asks every exclusion's right side again, of `tuples` – what the verifier read from the log up to the proof's
    /// checkpoint. Fails if any holds.
    pub fn confirm(&self, access: &Access<'_>, tuples: &dyn Tuples) -> Result<(), ProofError> {
        let mut engine = Engine::new(access.schema, access.limits, tuples, &self.at);
        for exclusion in &self.exclusions {
            match engine.holds(&exclusion.object, &exclusion.excluded, &self.subject) {
                Ok(false) => {}
                Ok(true) => {
                    return Err(ProofError::Excluded(format!("{} on {}", exclusion.excluded, exclusion.object)));
                }
                Err(fail) => return Err(ProofError::Access(fail.into())),
            }
        }
        Ok(())
    }
}

impl Proof {
    /// A proof from an engine's steps, keeping only what the root uses, renumbered.
    pub(crate) fn assemble(
        schema: &Schema,
        subject: &Subject,
        permission: &Name,
        object: &Object,
        at: &At,
        arena: &[Step],
        root: u32,
    ) -> Proof {
        let mut steps = Vec::new();
        let mut map = std::collections::HashMap::new();
        fn visit(i: u32, arena: &[Step], steps: &mut Vec<Step>, map: &mut std::collections::HashMap<u32, u32>) -> u32 {
            if let Some(&n) = map.get(&i) {
                return n;
            }
            let mut step = arena[i as usize].clone();
            match &mut step {
                Step::Relation { below, .. } => {
                    if let Some(b) = below {
                        *b = visit(*b, arena, steps, map);
                    }
                }
                Step::Name { below } | Step::Follow { below, .. } | Step::Union { below, .. } => {
                    *below = visit(*below, arena, steps, map);
                }
                Step::Intersection { below } => {
                    for b in below.iter_mut() {
                        *b = visit(*b, arena, steps, map);
                    }
                }
                Step::Exclusion { left } => *left = visit(*left, arena, steps, map),
            }
            steps.push(step);
            let n = steps.len() as u32 - 1;
            map.insert(i, n);
            n
        }
        visit(root, arena, &mut steps, &mut map);
        Proof {
            kind: PROOF_TYPE.into(),
            v: 1,
            schema: schema.hash(),
            subject: subject.clone(),
            permission: permission.clone(),
            object: object.clone(),
            at: at.clone(),
            steps,
            checkpoint: None,
            signature: None,
        }
    }

    /// The canonical encoding: what is stored, signed and put in an evidence package.
    pub fn to_canonical(&self) -> Vec<u8> {
        to_canonical_vec(self).expect("a proof has a canonical encoding")
    }

    /// Reads a proof from JSON in any formatting. Nothing is verified yet but its form.
    pub fn read(json: &[u8]) -> Result<Proof, ProofError> {
        let canonical = canonicalize(json).map_err(|e| ProofError::Form(e.to_string()))?;
        let proof: Proof = serde_json::from_slice(&canonical).map_err(|e| ProofError::Form(e.to_string()))?;
        if proof.kind != PROOF_TYPE || proof.v != 1 {
            return Err(ProofError::Form("not of type kernoid_access_proof, version 1".into()));
        }
        Ok(proof)
    }

    fn unsigned(&self) -> Vec<u8> {
        let mut copy = self.clone();
        copy.signature = None;
        [LABEL, &copy.to_canonical()].concat()
    }

    /// Signs the proof with a server's key (KPR 0016, 12): on a server, tuples are not signed events, and the server
    /// vouches for them. Keys of the program's domain.
    pub fn sign(&mut self, keys: &HybridKeys) {
        self.signature = None;
        let sig = keys.sign(&self.unsigned());
        self.signature = Some(ProofSignature { key: keys.verifying().id(), sig: base64url(&sig) });
    }
}

/// Verifies a proof (KPR 0016, 12): its schema is `schema`, every step follows its rule, every tuple counts at the
/// proof's point and fits the schema, every signed tuple's event verifies with a key `keys` trust and says what the
/// tuple says, and a server's signature, if there is one, verifies. Exclusions are returned in the verdict, to be
/// asked again of the log ([`Verdict::confirm`]).
pub fn verify(schema: &Schema, proof: &Proof, keys: &impl Keys) -> Result<Verdict, ProofError> {
    if proof.kind != PROOF_TYPE || proof.v != 1 {
        return Err(ProofError::Form("not of type kernoid_access_proof, version 1".into()));
    }
    if proof.schema != schema.hash() {
        return Err(ProofError::Schema);
    }
    let mut signed_by = None;
    if let Some(signature) = &proof.signature {
        let key = keys
            .key(&signature.key)
            .ok_or_else(|| ProofError::Signature(format!("the proof's key {} is not trusted", signature.key)))?;
        let sig = from_base64url(&signature.sig).ok_or_else(|| ProofError::Signature("not base64url".into()))?;
        if key.id() != signature.key || !key.verify(keys.domain(), &proof.unsigned(), &sig) {
            return Err(ProofError::Signature("the proof's signature".into()));
        }
        signed_by = Some(signature.key);
    }
    let root = proof.steps.len().checked_sub(1).ok_or_else(|| ProofError::Form("no steps".into()))?;
    let mut checker = Checker {
        schema,
        proof,
        keys,
        verdict: Verdict {
            steps: 0,
            signed: 0,
            unsigned: 0,
            signed_by,
            contextual: Vec::new(),
            exclusions: Vec::new(),
            subject: proof.subject.clone(),
            at: proof.at.clone(),
        },
        limits: Limits::default(),
    };
    if schema.member(proof.object.ty.as_str(), proof.permission.as_str()).is_none() {
        return Err(ProofError::Step(format!("{} has no {}", proof.object.ty, proof.permission)));
    }
    checker.node(root as u32, &proof.object, &proof.permission, 0)?;
    Ok(checker.verdict)
}

struct Checker<'a, K> {
    schema: &'a Schema,
    proof: &'a Proof,
    keys: &'a K,
    verdict: Verdict,
    limits: Limits,
}

impl<K: Keys> Checker<'_, K> {
    fn step(&mut self, index: u32, limit: u32) -> Result<&Step, ProofError> {
        self.verdict.steps += 1;
        if self.verdict.steps > self.limits.tuples as usize {
            return Err(ProofError::Form("too many steps".into()));
        }
        if index >= limit {
            return Err(ProofError::Form(format!("step {index} is not before the step that uses it")));
        }
        self.proof.steps.get(index as usize).ok_or_else(|| ProofError::Form(format!("no step {index}")))
    }

    /// The step at `index` proves `subject` has `name` on `object`; parts must come before `index`.
    fn node(&mut self, index: u32, object: &Object, name: &Name, depth: u32) -> Result<(), ProofError> {
        if depth > self.limits.depth {
            return Err(ProofError::Form("the proof goes deeper than the limits".into()));
        }
        let schema = self.schema;
        let member = schema
            .member(object.ty.as_str(), name.as_str())
            .ok_or_else(|| ProofError::Step(format!("{} has no {name}", object.ty)))?;
        match member {
            Member::Permission(e) => self.expr(index, object, e, depth),
            Member::Relation(_) => {
                let step = self.step(index, index + 1)?.clone();
                let Step::Relation { tuple, below } = step else {
                    return Err(ProofError::Step(format!("{name} of {object} is a relation")));
                };
                self.tuple(&tuple, object, name)?;
                let subject = &self.proof.subject;
                match (&tuple.tuple.subject, below) {
                    (named, None) if named == subject => Ok(()),
                    (Subject::Everyone(t), None) if matches!(subject, Subject::Object(o) if o.ty == *t) => Ok(()),
                    (Subject::Set(q, r), Some(below)) => {
                        let (q, r) = (q.clone(), r.clone());
                        self.below(below, index)?;
                        self.node(below, &q, &r, depth + 1)
                    }
                    _ => Err(ProofError::Step(format!("{} does not name the subject", tuple.tuple))),
                }
            }
        }
    }

    fn below(&self, below: u32, index: u32) -> Result<(), ProofError> {
        if below < index { Ok(()) } else { Err(ProofError::Form(format!("step {below} is not before {index}"))) }
    }

    fn expr(&mut self, index: u32, object: &Object, e: &Expr, depth: u32) -> Result<(), ProofError> {
        let step = self.step(index, index + 1)?.clone();
        match (e, step) {
            (Expr::Name(name), Step::Name { below }) => {
                self.below(below, index)?;
                self.node(below, object, name, depth)
            }
            (Expr::Follow(relation, name), Step::Follow { tuple, below }) => {
                self.tuple(&tuple, object, relation)?;
                let Subject::Object(q) = &tuple.tuple.subject else {
                    return Err(ProofError::Step(format!(
                        "{} is followed to a subject that is no object",
                        tuple.tuple
                    )));
                };
                self.below(below, index)?;
                self.node(below, &q.clone(), name, depth + 1)
            }
            (Expr::Union(list), Step::Union { branch, below }) => {
                let e = list.get(branch as usize).ok_or_else(|| ProofError::Step(format!("no branch {branch}")))?;
                self.below(below, index)?;
                self.expr(below, object, e, depth)
            }
            (Expr::Intersection(list), Step::Intersection { below }) => {
                if below.len() != list.len() {
                    return Err(ProofError::Step("an intersection needs every operand".into()));
                }
                for (e, b) in list.iter().zip(below) {
                    self.below(b, index)?;
                    self.expr(b, object, e, depth)?;
                }
                Ok(())
            }
            (Expr::Exclusion(left, right), Step::Exclusion { left: l }) => {
                self.below(l, index)?;
                self.expr(l, object, left, depth)?;
                self.verdict.exclusions.push(Exclusion { object: object.clone(), excluded: (**right).clone() });
                Ok(())
            }
            (e, step) => Err(ProofError::Step(format!("{e} is not proven by a step {}", rule(&step)))),
        }
    }

    /// A tuple a step uses: of this object and relation, fitting the schema, counting at the point, and – if it came
    /// from a signed event – signed.
    fn tuple(&mut self, stored: &Stored, object: &Object, relation: &Name) -> Result<(), ProofError> {
        let tuple = &stored.tuple;
        if tuple.object != *object || tuple.relation != *relation {
            return Err(ProofError::Step(format!("{tuple} is not of {object}#{relation}")));
        }
        self.schema.fits(tuple).map_err(|e| ProofError::Step(e.to_string()))?;
        if !tuple.valid_at(self.proof.at.time) {
            return Err(ProofError::Validity(tuple.to_string()));
        }
        if let (Some(added), Some(at)) = (&stored.added, &self.proof.at.position)
            && added > at
        {
            return Err(ProofError::Validity(format!("{tuple} was written after the point")));
        }
        if let (Some(removed), Some(at)) = (&stored.removed, &self.proof.at.position)
            && removed <= at
        {
            return Err(ProofError::Validity(format!("{tuple} was taken away by the point")));
        }
        if stored.removed.is_some() && self.proof.at.position.is_none() {
            return Err(ProofError::Validity(format!("{tuple} was taken away")));
        }
        if stored.context.is_some() {
            self.verdict.contextual.push(stored.clone());
        }
        match &stored.signed {
            None => self.verdict.unsigned += 1,
            Some(json) => {
                let signed = Signed::read(json.as_bytes()).map_err(|e| ProofError::Signature(e.to_string()))?;
                let key = self
                    .keys
                    .key(signed.key())
                    .ok_or_else(|| ProofError::Signature(format!("the key {} is not trusted", signed.key())))?;
                let event =
                    signed.verify(self.keys.domain(), &key).map_err(|e| ProofError::Signature(e.to_string()))?;
                let change = access_log::read(event)
                    .ok_or_else(|| ProofError::Signature("the signed event is not of kind kernoid_access".into()))?
                    .map_err(|e| ProofError::Signature(e.to_string()))?;
                let LogChange { op, tuple: said, actor } = change;
                if op != Op::Add || said != *tuple || actor != stored.granted_by {
                    return Err(ProofError::Signature(format!("the signed event does not say {tuple}")));
                }
                if let Some(Position::Log(position)) = &stored.added
                    && (position.event != signed.id() || position.time != event.time)
                {
                    return Err(ProofError::Signature(format!("{tuple} is not at the signed event's position")));
                }
                self.verdict.signed += 1;
            }
        }
        Ok(())
    }
}

fn rule(step: &Step) -> &'static str {
    match step {
        Step::Relation { .. } => "relation",
        Step::Name { .. } => "name",
        Step::Follow { .. } => "follow",
        Step::Union { .. } => "union",
        Step::Intersection { .. } => "intersection",
        Step::Exclusion { .. } => "exclusion",
    }
}

impl From<Fail> for ProofError {
    fn from(fail: Fail) -> Self {
        ProofError::Access(fail.into())
    }
}
