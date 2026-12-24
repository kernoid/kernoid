// SPDX-License-Identifier: MIT
//! Capabilities: links that carry a right (KPR 0016, 9).
//!
//! A link is a subject (`link:<hash of its id>`) with tuples like any other (`folder:x#viewer@link:…`); a
//! [`Token`] proves that its holder holds the link. Its blocks form a chain: the first signed by the issuer, each
//! next by the key the one before named. Whoever holds a token may add a block with more caveats and hand on the
//! narrower token ([`Token::attenuate`]) – nobody can take a block away, reorder or widen one: each block's signature
//! covers the one before, and the token carries the secret key of the last block's `next` only, which must match
//! ([`Token::check`]). The token is checked against the link's tuple at the question's point, so a link is revoked by
//! removing its tuple.
//!
//! ```json
//! {"v": 1, "link": "link:<id>", "schema": "sha256:…", "issuer": "<verifying key>",
//!  "blocks": [{"caveats": [{"permissions": ["view"]}, {"until": "2027-01-15T00:00:00Z"}], "next": "…", "sig": "…"}],
//!  "secret": "<seed of the last next>"}
//! ```
//!
//! The link's id itself is stored nowhere but in the token: tuples name the hash ([`link_subject`]). A token belongs
//! in the fragment of a URL ([`Token::encode`]), never in a path or a query. Signatures are the hybrid ones of
//! `kernoid_crypt::pq`; a block is about 7 KB in base64url – hybrid only, never Ed25519 alone (KPR 0016, 9).

use kernoid_base::{Sha256Hash, base64url, from_base64url, random, to_canonical_vec};
use kernoid_crypt::{
    Domain,
    pq::{HybridKeys, HybridVerifyingKey},
};
use serde::{Deserialize, Serialize};

use crate::{
    Access, AccessError,
    eval::Engine,
    model::{At, Name, Object, Subject},
    store::Tuples,
    time::Timestamp,
};

/// What a capability's signature covers before the block.
const LABEL: &[u8] = b"kernoid capability v1\0";
/// At most this many blocks in a token.
pub const MAX_BLOCKS: usize = 16;
/// At most this many caveats in a block.
pub const MAX_CAVEATS: usize = 16;

/// A condition of a capability; all of a token's must hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Caveat {
    /// The question's permission is one of these.
    Permissions(Vec<Name>),
    /// The question's object is this one, or below it (reached from it by relations its type follows).
    Object(Object),
    /// Only before this time.
    Until(Timestamp),
    /// Only from this time on.
    From(Timestamp),
}

/// One block of the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    /// Its conditions.
    pub caveats: Vec<Caveat>,
    /// The verifying key that signs the next block, base64url.
    pub next: String,
    /// The signature of the key before – the issuer's for the first block –, base64url.
    pub sig: String,
}

/// A capability token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    /// The version of the format: 1.
    pub v: u32,
    /// The link, with its id – the secret part.
    pub link: Object,
    /// The hash of the schema it was issued under.
    pub schema: Sha256Hash,
    /// The issuer's verifying key, base64url.
    pub issuer: String,
    /// The chain.
    pub blocks: Vec<Block>,
    /// The seed of the last block's `next` key, base64url.
    pub secret: String,
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("v", &self.v)
            .field("schema", &self.schema)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// Why a token is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityError {
    /// Not a token of this version, or too large.
    #[error("not a capability: {0}")]
    Form(String),
    /// Of another schema.
    #[error("the capability was issued under another schema")]
    Schema,
    /// Its issuer is not trusted.
    #[error("the issuer is not trusted")]
    Issuer,
    /// The chain is broken: a signature, a block taken away or reordered, or a secret that is not the last block's.
    #[error("the chain of blocks does not hold")]
    Chain,
    /// A caveat does not hold for the question.
    #[error("a caveat does not hold: {0}")]
    Caveat(String),
    /// The link does not have the permission – it was revoked, or never had it.
    #[error("the link does not have the permission")]
    Denied,
    /// The question failed.
    #[error(transparent)]
    Access(#[from] AccessError),
}

/// What checks tokens: the program's domain, its questions and the issuers it trusts.
#[derive(Debug, Clone, Copy)]
pub struct Verifier<'a> {
    /// The domain tokens are signed in.
    pub domain: Domain,
    /// The questions of the schema tokens are issued under.
    pub access: Access<'a>,
    /// The issuers' verifying keys.
    pub trusted: &'a [HybridVerifyingKey],
}

/// The subject a link's tuples name: the link's type and the hash of its id, in hexadecimal.
pub fn link_subject(link: &Object) -> Subject {
    Subject::Object(Object { ty: link.ty.clone(), id: Sha256Hash::of(link.id.as_bytes()).hex() })
}

/// A new link of type `ty` with a random id.
pub fn new_link(ty: &str) -> Result<Object, kernoid_base::ParseError> {
    Object::new(ty, &base64url(&random::<32>()))
}

#[derive(Serialize)]
struct Signing<'a> {
    v: u32,
    link: &'a Object,
    schema: &'a Sha256Hash,
    issuer: &'a str,
    index: usize,
    prev: &'a str,
    caveats: &'a [Caveat],
    next: &'a str,
}

fn message(token: &Token, index: usize, caveats: &[Caveat], next: &str) -> Vec<u8> {
    let prev = if index == 0 { "" } else { token.blocks[index - 1].sig.as_str() };
    let signing = Signing {
        v: token.v,
        link: &token.link,
        schema: &token.schema,
        issuer: &token.issuer,
        index,
        prev,
        caveats,
        next,
    };
    [LABEL, &to_canonical_vec(&signing).expect("a block is JSON")].concat()
}

fn key(text: &str) -> Result<HybridVerifyingKey, CapabilityError> {
    from_base64url(text).map(HybridVerifyingKey).ok_or(CapabilityError::Chain)
}

impl Token {
    /// Issues a token for `link` – whose tuples name [`link_subject`] – signed by `issuer` (keys of `domain`).
    pub fn issue(
        domain: Domain,
        issuer: &HybridKeys,
        link: Object,
        schema: Sha256Hash,
        caveats: Vec<Caveat>,
    ) -> Result<Token, CapabilityError> {
        let mut token = Token {
            v: 1,
            link,
            schema,
            issuer: base64url(&issuer.verifying().0),
            blocks: Vec::new(),
            secret: String::new(),
        };
        token.append(domain, issuer, caveats)?;
        Ok(token)
    }

    fn append(&mut self, domain: Domain, signer: &HybridKeys, caveats: Vec<Caveat>) -> Result<(), CapabilityError> {
        if self.blocks.len() >= MAX_BLOCKS || caveats.len() > MAX_CAVEATS {
            return Err(CapabilityError::Form(format!("at most {MAX_BLOCKS} blocks of {MAX_CAVEATS} caveats")));
        }
        let seed = random::<32>();
        let next = base64url(&HybridKeys::from_seed(domain, seed).verifying().0);
        let sig = base64url(&signer.sign(&message(self, self.blocks.len(), &caveats, &next)));
        self.blocks.push(Block { caveats, next, sig });
        self.secret = base64url(&seed);
        Ok(())
    }

    /// A narrower token: this one with a block of more caveats. Anyone holding a token can make one; nobody can
    /// widen it.
    pub fn attenuate(&self, domain: Domain, caveats: Vec<Caveat>) -> Result<Token, CapabilityError> {
        let seed: [u8; 32] = from_base64url(&self.secret)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| CapabilityError::Form("the secret is not a seed".into()))?;
        let signer = HybridKeys::from_seed(domain, seed);
        let mut token = self.clone();
        token.append(domain, &signer, caveats)?;
        Ok(token)
    }

    /// The token as text for a URL's fragment: base64url of its canonical JSON.
    pub fn encode(&self) -> String {
        base64url(&to_canonical_vec(self).expect("a token is JSON"))
    }

    /// Reads a token from [`Token::encode`]'s text.
    pub fn decode(text: &str) -> Result<Token, CapabilityError> {
        if text.len() > 256 * 1024 {
            return Err(CapabilityError::Form("too long".into()));
        }
        let json = from_base64url(text).ok_or_else(|| CapabilityError::Form("not base64url".into()))?;
        serde_json::from_slice(&json).map_err(|e| CapabilityError::Form(e.to_string()))
    }

    /// The subject the link's tuples name.
    pub fn subject(&self) -> Subject {
        link_subject(&self.link)
    }

    /// Checks a request made with the token – `permission` on `object` at `at` (KPR 0016, 9): the issuer is one the
    /// verifier trusts, the chain holds and ends in the secret, every caveat holds, and the link has the permission on
    /// the object at the point – which a removed tuple no longer gives.
    pub fn check(
        &self,
        verifier: &Verifier<'_>,
        tuples: &dyn Tuples,
        permission: &str,
        object: &Object,
        at: &At,
    ) -> Result<(), CapabilityError> {
        let Verifier { domain, access, trusted } = *verifier;
        if self.v != 1 || self.blocks.is_empty() || self.blocks.len() > MAX_BLOCKS {
            return Err(CapabilityError::Form("version 1, with 1 to 16 blocks".into()));
        }
        if self.schema != access.schema_hash() {
            return Err(CapabilityError::Schema);
        }
        let issuer = key(&self.issuer)?;
        if !trusted.contains(&issuer) {
            return Err(CapabilityError::Issuer);
        }
        let mut signer = issuer;
        for (index, block) in self.blocks.iter().enumerate() {
            if block.caveats.len() > MAX_CAVEATS {
                return Err(CapabilityError::Form("too many caveats".into()));
            }
            let sig = from_base64url(&block.sig).ok_or(CapabilityError::Chain)?;
            if !signer.verify(domain, &message(self, index, &block.caveats, &block.next), &sig) {
                return Err(CapabilityError::Chain);
            }
            signer = key(&block.next)?;
        }
        let seed: [u8; 32] =
            from_base64url(&self.secret).and_then(|s| s.try_into().ok()).ok_or(CapabilityError::Chain)?;
        if *HybridKeys::from_seed(domain, seed).verifying() != signer {
            return Err(CapabilityError::Chain);
        }

        let mut engine = Engine::new(access.schema, access.limits, tuples, at);
        for caveat in self.blocks.iter().flat_map(|b| &b.caveats) {
            let holds = match caveat {
                Caveat::Permissions(list) => list.iter().any(|p| p == permission),
                Caveat::Object(ancestor) => engine.below(object, ancestor).map_err(AccessError::from)?,
                Caveat::Until(until) => at.time < *until,
                Caveat::From(from) => at.time >= *from,
            };
            if !holds {
                return Err(CapabilityError::Caveat(caveat_text(caveat)));
            }
        }
        if access.check(tuples, &self.subject(), permission, object, at)? {
            Ok(())
        } else {
            Err(CapabilityError::Denied)
        }
    }
}

fn caveat_text(caveat: &Caveat) -> String {
    serde_json::to_string(caveat).unwrap_or_default()
}
