// SPDX-License-Identifier: MIT
//! The profile of TLS server certificates: chains as servers on the Internet send them, checked by RFC 5280 to an
//! anchor the caller vouches for, with host names as RFC 6125 and RFC 9525 have them – what DANE (RFC 6698, 7671,
//! 7672) needs of `kernoid-smtp`. Beside [`super::x509`]'s profile, not in its place: that one stays as strict as time
//! stamps and digital credentials want it.
//!
//! What this profile takes that the strict one does not:
//!
//! - keys and signatures TLS allows: RSA (PKCS #1 v1.5 or PSS, 2048 to 8192 bits), ECDSA on P-256, P-384 and P-521,
//!   Ed25519 – each with SHA-256, -384 or -512 (Ed25519 with its own); nothing weaker, no SHA-1;
//! - DEFAULT values written out (`critical FALSE`, `cA FALSE`), which DER forbids but certificates carry;
//! - name constraints (RFC 5280, 4.2.1.10) – honoured: DNS names, mail addresses, IP addresses and directory names,
//!   any other form refused where the certificates below carry a name of it;
//! - an anchor that is a name and a key (an [`Anchor`]): what the caller vouches for need not be a CA by its own
//!   extensions, and its dates are not checked – DANE-TA's record vouches for it (RFC 7671, 5.2).
//!
//! What it asks that the strict one does not: the server's certificate is no CA, its purposes – if it names any –
//! include `serverAuth`, as do those of every CA on the way (as rustls-webpki asks); it names the host in a `dNSName`
//! (the common name is no name for TLS, RFC 9525, 6.3); a wildcard is the whole left-most label and stands for one
//! label. Unknown critical extensions are refused, as everywhere.
//!
//! Signatures through aws-lc-rs; the structures are kernoid-codec's.

use std::fmt;

use aws_lc_rs::signature;
use kernoid_codec::x509::{self as base, ext::GeneralName};

use super::{
    der::{self, DerError, Oid, Tlv, tag},
    time::Time,
    x509::{CertError, Hash, MAX_CHECKS, MAX_POOL, Name, algorithm_identifier, key_usage, oid, one_more},
};

/// `id-kp-serverAuth` (RFC 5280, 4.2.1.12).
pub const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
/// `id-ce-nameConstraints` (RFC 5280, 4.2.1.10).
pub const NAME_CONSTRAINTS: &str = "2.5.29.30";

/// The longest chain looked for, the anchor not counted.
pub const MAX_CHAIN: usize = 8;

/// An elliptic curve of ECDSA this profile takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    /// P-256.
    P256,
    /// P-384.
    P384,
    /// P-521.
    P521,
}

/// A public key this profile takes.
#[derive(Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// RSA: the RSAPublicKey's DER (RFC 8017, A.1.1).
    Rsa(Vec<u8>),
    /// An EC point on a curve.
    Ec {
        /// The curve.
        curve: Curve,
        /// The point.
        point: Vec<u8>,
    },
    /// Ed25519 (RFC 8410): the 32 octets.
    Ed25519(Vec<u8>),
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublicKey::Rsa(key) => write!(f, "Rsa({} bytes)", key.len()),
            PublicKey::Ec { curve, .. } => write!(f, "Ec({curve:?})"),
            PublicKey::Ed25519(_) => write!(f, "Ed25519"),
        }
    }
}

impl PublicKey {
    /// Reads a SubjectPublicKeyInfo.
    pub fn read(spki: &base::SubjectPublicKeyInfo) -> Result<Self, CertError> {
        let oid = spki.algorithm().oid();
        let params = spki.algorithm().parameters();
        let key = spki.key();
        if oid.is(oid::RSA) {
            params.ok_or_else(|| CertError::Algorithm("RSA without NULL".into()))?.null()?;
            let mut inner = der::parse(key)?.sequence()?;
            inner.read()?.expect(tag::INTEGER)?.integer_bytes()?;
            inner.read()?.expect(tag::INTEGER)?.integer_bytes()?;
            inner.finish()?;
            return Ok(PublicKey::Rsa(key.to_vec()));
        }
        if oid.is(oid::EC_PUBLIC_KEY) {
            let curve = params.ok_or_else(|| CertError::Algorithm("EC without a curve".into()))?.oid()?;
            let curve = [(oid::P256, Curve::P256), (oid::P384, Curve::P384), (oid::P521, Curve::P521)]
                .into_iter()
                .find_map(|(dotted, curve_)| curve.is(dotted).then_some(curve_))
                .ok_or_else(|| CertError::Algorithm(curve.to_string()))?;
            return Ok(PublicKey::Ec { curve, point: key.to_vec() });
        }
        if oid.is(oid::ED25519) {
            // RFC 8410, 3: no parameters.
            if params.is_some() || key.len() != 32 {
                return Err(CertError::Algorithm("Ed25519 with parameters or of another length".into()));
            }
            return Ok(PublicKey::Ed25519(key.to_vec()));
        }
        Err(CertError::Algorithm(oid.to_string()))
    }

    /// Reads a SubjectPublicKeyInfo from DER.
    pub fn from_der(spki: &[u8]) -> Result<Self, CertError> {
        PublicKey::read(&base::SubjectPublicKeyInfo::from_der(spki)?)
    }

    /// Whether `sig` is this key's signature over `message` with `algorithm`.
    pub fn verify(&self, algorithm: SignatureAlgorithm, message: &[u8], sig: &[u8]) -> bool {
        use signature::VerificationAlgorithm;
        use {Curve::*, Hash::*, SignatureAlgorithm::*};
        let (verifier, key): (&dyn VerificationAlgorithm, &[u8]) = match (self, algorithm) {
            (PublicKey::Rsa(key), RsaPkcs1(hash)) => (
                match hash {
                    Sha256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    Sha512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                },
                key,
            ),
            (PublicKey::Rsa(key), RsaPss(hash)) => (
                match hash {
                    Sha256 => &signature::RSA_PSS_2048_8192_SHA256,
                    Sha384 => &signature::RSA_PSS_2048_8192_SHA384,
                    Sha512 => &signature::RSA_PSS_2048_8192_SHA512,
                },
                key,
            ),
            (PublicKey::Ec { curve, point }, Ecdsa(hash)) => (
                match (curve, hash) {
                    (P256, Sha256) => &signature::ECDSA_P256_SHA256_ASN1,
                    (P256, Sha384) => &signature::ECDSA_P256_SHA384_ASN1,
                    (P256, Sha512) => &signature::ECDSA_P256_SHA512_ASN1,
                    (P384, Sha256) => &signature::ECDSA_P384_SHA256_ASN1,
                    (P384, Sha384) => &signature::ECDSA_P384_SHA384_ASN1,
                    (P384, Sha512) => &signature::ECDSA_P384_SHA512_ASN1,
                    (P521, Sha256) => &signature::ECDSA_P521_SHA256_ASN1,
                    (P521, Sha384) => &signature::ECDSA_P521_SHA384_ASN1,
                    (P521, Sha512) => &signature::ECDSA_P521_SHA512_ASN1,
                },
                point,
            ),
            (PublicKey::Ed25519(key), Ed25519) => (&signature::ED25519, key),
            _ => return false,
        };
        signature::UnparsedPublicKey::new(verifier, key).verify(message, sig).is_ok()
    }
}

/// A signature algorithm this profile takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5.
    RsaPkcs1(Hash),
    /// RSASSA-PSS with MGF1 of the same hash and a salt as long as the hash.
    RsaPss(Hash),
    /// ECDSA.
    Ecdsa(Hash),
    /// Ed25519 (RFC 8410).
    Ed25519,
}

impl SignatureAlgorithm {
    /// Reads a signature's AlgorithmIdentifier: the strict profile's algorithms, and Ed25519.
    pub fn read(algorithm: &Tlv<'_>) -> Result<Self, CertError> {
        let (oid, params) = algorithm_identifier(algorithm)?;
        if oid.is(oid::ED25519) {
            if params.is_some() {
                return Err(CertError::Algorithm("Ed25519 with parameters".into()));
            }
            return Ok(SignatureAlgorithm::Ed25519);
        }
        Ok(match super::x509::SignatureAlgorithm::read(algorithm)? {
            super::x509::SignatureAlgorithm::RsaPkcs1(hash) => SignatureAlgorithm::RsaPkcs1(hash),
            super::x509::SignatureAlgorithm::RsaPss(hash) => SignatureAlgorithm::RsaPss(hash),
            super::x509::SignatureAlgorithm::Ecdsa(hash) => SignatureAlgorithm::Ecdsa(hash),
        })
    }
}

/// One subtree of a name constraint (RFC 5280, 4.2.1.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subtree {
    /// A DNS name: it and the names below it; with a leading dot, only those below.
    Dns(String),
    /// A mailbox, a host (its mailboxes) or, with a leading dot, the hosts below a domain.
    Email(String),
    /// An IP address and its mask: 8 or 32 octets.
    Ip(Vec<u8>),
    /// A directory name: the names that begin with its relative distinguished names.
    Directory(Vec<Vec<u8>>),
    /// A form not understood: its tag.
    Other(u8),
}

/// The name constraints of a CA: permitted and excluded subtrees.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameConstraints {
    /// permittedSubtrees.
    pub permitted: Vec<Subtree>,
    /// excludedSubtrees.
    pub excluded: Vec<Subtree>,
}

/// The relative distinguished names of a Name, each its encoding.
fn rdns(name: &[u8]) -> Result<Vec<Vec<u8>>, DerError> {
    Ok(der::parse(name)?.sequence()?.all()?.iter().map(|rdn| rdn.raw.to_vec()).collect())
}

fn ascii(value: &[u8]) -> Result<String, DerError> {
    std::str::from_utf8(value)
        .ok()
        .filter(|text| text.is_ascii())
        .map(str::to_ascii_lowercase)
        .ok_or(DerError::Invalid("IA5String"))
}

impl NameConstraints {
    /// Reads the extension's value. A subtree's `minimum` other than its DEFAULT 0 and any `maximum` are refused – RFC
    /// 5280 has them absent –, and so are constraints without a subtree.
    pub fn read(value: &[u8]) -> Result<Self, CertError> {
        let mut fields = der::parse(value)?.sequence()?;
        let mut subtrees = |n: u8| -> Result<Vec<Subtree>, CertError> {
            let Some(list) = fields.optional(tag::context_constructed(n))? else { return Ok(Vec::new()) };
            let mut out = Vec::new();
            let mut reader = list.contents()?;
            if reader.is_empty() {
                return Err(DerError::Invalid("GeneralSubtrees without one").into());
            }
            while !reader.is_empty() {
                let mut subtree = reader.read()?.sequence()?;
                let base = subtree.read()?;
                if !subtree.is_empty() {
                    return Err(CertError::Algorithm("a name constraint with a minimum or maximum".into()));
                }
                out.push(match base.tag {
                    t if t == tag::context(1) => Subtree::Email(ascii(base.value)?),
                    t if t == tag::context(2) => Subtree::Dns(ascii(base.value)?),
                    t if t == tag::context(7) => {
                        if !matches!(base.value.len(), 8 | 32) {
                            return Err(DerError::Invalid("iPAddress of a constraint").into());
                        }
                        Subtree::Ip(base.value.to_vec())
                    }
                    t if t == tag::context_constructed(4) => {
                        let mut inner = base.contents()?;
                        let name = inner.read()?;
                        inner.finish()?;
                        Subtree::Directory(rdns(name.raw)?)
                    }
                    t => Subtree::Other(t),
                });
            }
            Ok(out)
        };
        let permitted = subtrees(0)?;
        let excluded = subtrees(1)?;
        fields.finish()?;
        if permitted.is_empty() && excluded.is_empty() {
            return Err(DerError::Invalid("nameConstraints without a subtree").into());
        }
        Ok(NameConstraints { permitted, excluded })
    }

    /// Whether the names of `certificate` – its subject and its alternative names – lie within the constraints.
    fn allow(&self, certificate: &Certificate) -> Result<(), String> {
        let mut names: Vec<Named<'_>> = certificate.alt_names.iter().map(Named::Alt).collect();
        if let Some(rdns) = &certificate.subject_rdns
            && !rdns.is_empty()
        {
            names.push(Named::Directory(rdns));
        }
        for name in &names {
            let form = name.form();
            if self
                .permitted
                .iter()
                .chain(&self.excluded)
                .any(|subtree| matches!(subtree, Subtree::Other(t) if *t == form))
            {
                return Err(format!("a name constraint of a form not understood ({form:#04x}) and a name of it"));
            }
            let mut permitted = self.permitted.iter().filter(|subtree| subtree_form(subtree) == form).peekable();
            if permitted.peek().is_some() && !permitted.any(|subtree| name.within(subtree)) {
                return Err(format!("{name} is not permitted"));
            }
            if self.excluded.iter().filter(|subtree| subtree_form(subtree) == form).any(|subtree| name.touches(subtree))
            {
                return Err(format!("{name} is excluded"));
            }
        }
        Ok(())
    }
}

/// The tag of a subtree's form – that of the GeneralName.
fn subtree_form(subtree: &Subtree) -> u8 {
    match subtree {
        Subtree::Email(_) => tag::context(1),
        Subtree::Dns(_) => tag::context(2),
        Subtree::Ip(_) => tag::context(7),
        Subtree::Directory(_) => tag::context_constructed(4),
        Subtree::Other(t) => *t,
    }
}

/// A name a certificate carries, for name constraints.
enum Named<'a> {
    Alt(&'a AltName),
    Directory(&'a [Vec<u8>]),
}

impl fmt::Display for Named<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Named::Alt(AltName::Dns(name)) => write!(f, "the DNS name {name}"),
            Named::Alt(AltName::Email(name)) => write!(f, "the address {name}"),
            Named::Alt(AltName::Ip(_)) => write!(f, "an IP address"),
            Named::Alt(AltName::Directory(_)) | Named::Directory(_) => write!(f, "a directory name"),
            Named::Alt(AltName::Other(t)) => write!(f, "a name of the form {t:#04x}"),
        }
    }
}

/// `name` lies at or below the DNS name `constraint` – both in lower case.
fn dns_within(name: &str, constraint: &str) -> bool {
    let name = name.trim_end_matches('.');
    let constraint = constraint.trim_end_matches('.');
    if constraint.is_empty() {
        return true;
    }
    if constraint.starts_with('.') {
        return name.len() > constraint.len() && name.ends_with(constraint);
    }
    name == constraint || name.strip_suffix(constraint).is_some_and(|rest| rest.ends_with('.'))
}

impl Named<'_> {
    fn form(&self) -> u8 {
        match self {
            Named::Alt(AltName::Email(_)) => tag::context(1),
            Named::Alt(AltName::Dns(_)) => tag::context(2),
            Named::Alt(AltName::Ip(_)) => tag::context(7),
            Named::Alt(AltName::Directory(_)) | Named::Directory(_) => tag::context_constructed(4),
            Named::Alt(AltName::Other(t)) => *t,
        }
    }

    /// Whether the name lies within `subtree` (of its form).
    fn within(&self, subtree: &Subtree) -> bool {
        match (self, subtree) {
            (Named::Alt(AltName::Dns(name)), Subtree::Dns(constraint)) => dns_within(name, constraint),
            (Named::Alt(AltName::Email(address)), Subtree::Email(constraint)) => {
                let Some((local, host)) = address.rsplit_once('@') else { return false };
                match constraint.rsplit_once('@') {
                    Some((c_local, c_host)) => local == c_local && host.eq_ignore_ascii_case(c_host),
                    None if constraint.starts_with('.') => dns_within(&host.to_ascii_lowercase(), constraint),
                    None => host.eq_ignore_ascii_case(constraint),
                }
            }
            (Named::Alt(AltName::Ip(address)), Subtree::Ip(constraint)) => {
                let (network, mask) = constraint.split_at(constraint.len() / 2);
                address.len() == network.len()
                    && address.iter().zip(network).zip(mask).all(|((a, n), m)| a & m == n & m)
            }
            (Named::Alt(AltName::Directory(rdns)), Subtree::Directory(prefix)) => rdns.starts_with(prefix),
            (Named::Directory(rdns), Subtree::Directory(prefix)) => rdns.starts_with(prefix),
            _ => false,
        }
    }

    /// Whether the name may stand for one within `subtree`: [`within`](Self::within), and a wildcard that could
    /// match a name there (`*.example.org` touches `a.example.org`).
    fn touches(&self, subtree: &Subtree) -> bool {
        if self.within(subtree) {
            return true;
        }
        match (self, subtree) {
            (Named::Alt(AltName::Dns(name)), Subtree::Dns(constraint)) => match name.strip_prefix("*.") {
                // The wildcard stands for one label: a constraint of one label below the wildcard's base.
                Some(base) => constraint
                    .trim_end_matches('.')
                    .split_once('.')
                    .is_some_and(|(label, rest)| !label.is_empty() && rest == base.trim_end_matches('.')),
                None => false,
            },
            _ => false,
        }
    }
}

/// An alternative name of a certificate, as this profile reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AltName {
    /// A DNS name, in lower case.
    Dns(String),
    /// A mail address.
    Email(String),
    /// An IP address: 4 or 16 octets.
    Ip(Vec<u8>),
    /// A directory name: its relative distinguished names.
    Directory(Vec<Vec<u8>>),
    /// Another form: its tag.
    Other(u8),
}

/// A certificate read in the profile of TLS servers.
#[derive(Clone)]
pub struct Certificate {
    inner: base::Certificate,
    algorithm: SignatureAlgorithm,
    key: PublicKey,
    /// basicConstraints: `Some(path length)` for a CA.
    ca: Option<Option<u64>>,
    key_usage: Option<u16>,
    purposes: Option<Vec<Oid>>,
    alt_names: Vec<AltName>,
    constraints: Option<NameConstraints>,
    /// The subject's relative distinguished names; `None` when they could not be read (only for anchors).
    subject_rdns: Option<Vec<Vec<u8>>>,
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl Eq for Certificate {}

impl fmt::Debug for Certificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Certificate({})", self.inner.subject())
    }
}

fn alt_names(value: &[u8]) -> Result<Vec<AltName>, CertError> {
    let names = der::parse(value)?.sequence()?.all()?;
    if names.is_empty() {
        return Err(DerError::Invalid("subjectAltName without a name").into());
    }
    names
        .iter()
        .map(|name| {
            if name.tag == tag::context_constructed(4) {
                let mut inner = name.contents()?;
                let directory = inner.read()?;
                inner.finish()?;
                return Ok(AltName::Directory(rdns(directory.raw)?));
            }
            Ok(match GeneralName::read(name)? {
                GeneralName::Dns(name) => AltName::Dns(name.to_ascii_lowercase()),
                GeneralName::Email(address) => AltName::Email(address),
                GeneralName::Ip(address) => AltName::Ip(address),
                GeneralName::Uri(_) => AltName::Other(tag::context(6)),
                GeneralName::Other(t, _) => AltName::Other(t),
            })
        })
        .collect()
}

impl Certificate {
    /// Reads a certificate of a chain: version 3, an algorithm and key of the profile – the same algorithm inside
    /// and outside –, extensions none twice and none critical that is not understood.
    pub fn read(bytes: &[u8]) -> Result<Self, CertError> {
        let inner = base::Certificate::read(bytes)?;
        if inner.version() != 3 {
            return Err(CertError::Version(u64::from(inner.version())));
        }
        let algorithm = SignatureAlgorithm::read(&inner.signature_algorithm().tlv())?;
        if SignatureAlgorithm::read(&inner.tbs_algorithm().tlv())? != algorithm {
            return Err(CertError::AlgorithmMismatch);
        }
        let key = PublicKey::read(inner.public_key())?;
        let mut certificate = Certificate {
            subject_rdns: Some(rdns(inner.subject().as_der())?),
            inner,
            algorithm,
            key,
            ca: None,
            key_usage: None,
            purposes: None,
            alt_names: Vec::new(),
            constraints: None,
        };
        let mut seen: Vec<Oid> = Vec::new();
        for extension in certificate.inner.extensions().to_vec() {
            if seen.contains(&extension.oid) {
                return Err(CertError::Duplicate(extension.oid.to_string()));
            }
            seen.push(extension.oid.clone());
            let value = extension.value.as_slice();
            match extension.oid.to_string().as_str() {
                oid::BASIC_CONSTRAINTS => {
                    let constraints = base::ext::BasicConstraints::read(value)?;
                    if constraints.is_ca() {
                        certificate.ca = Some(constraints.path_length);
                    }
                }
                oid::KEY_USAGE => certificate.key_usage = Some(base::ext::key_usage(value)?),
                oid::EXT_KEY_USAGE => certificate.purposes = Some(base::ext::ext_key_usage(value)?),
                oid::SUBJECT_ALT_NAME => certificate.alt_names = alt_names(value)?,
                NAME_CONSTRAINTS => certificate.constraints = Some(NameConstraints::read(value)?),
                // Read nowhere in this profile, but harmless when critical.
                oid::SUBJECT_KEY_ID | oid::AUTHORITY_KEY_ID | oid::CRL_DISTRIBUTION_POINTS => {}
                name if extension.is_critical() => return Err(CertError::Critical(name.to_owned())),
                _ => {}
            }
        }
        Ok(certificate)
    }

    /// The encoding.
    pub fn as_der(&self) -> &[u8] {
        self.inner.as_der()
    }

    /// The subject.
    pub fn subject(&self) -> &Name {
        self.inner.subject()
    }

    /// The issuer.
    pub fn issuer(&self) -> &Name {
        self.inner.issuer()
    }

    /// The public key.
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// The alternative names.
    pub fn alt_names(&self) -> &[AltName] {
        &self.alt_names
    }

    /// The name constraints, if it carries any.
    pub fn name_constraints(&self) -> Option<&NameConstraints> {
        self.constraints.as_ref()
    }

    /// Whether `at` lies within its validity.
    pub fn valid_at(&self, at: Time) -> bool {
        self.inner.not_before() <= at && at <= self.inner.not_after()
    }

    /// Whether it is a CA by `basicConstraints`.
    pub fn is_ca(&self) -> bool {
        self.ca.is_some()
    }

    /// Whether its purposes, if it names any, include `serverAuth` (`anyExtendedKeyUsage` is not taken, as
    /// rustls-webpki did not).
    pub fn serves_tls(&self) -> bool {
        self.purposes.as_ref().is_none_or(|purposes| purposes.iter().any(|purpose| purpose.is(SERVER_AUTH)))
    }

    /// Whether its issuer and subject are the same name.
    fn self_issued(&self) -> bool {
        self.inner.subject() == self.inner.issuer()
    }

    /// Whether it names `host` (RFC 6125, 6.4; RFC 9525, 6.3): a `dNSName` equal to it, ignoring case and a final
    /// dot, or a wildcard `*.` as the whole left-most label of a name of at least two more labels, standing for one
    /// label. The common name is not looked at.
    pub fn names_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.split('.').any(str::is_empty) {
            return false;
        }
        self.alt_names.iter().any(|name| {
            let AltName::Dns(presented) = name else { return false };
            let presented = presented.trim_end_matches('.');
            match presented.strip_prefix("*.") {
                Some(base) => {
                    !base.contains('*')
                        && base.contains('.')
                        && host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == base)
                }
                None => !presented.contains('*') && presented == host,
            }
        })
    }

    /// Whether `issuer` – a CA's certificate – issued it: the names match and its key verifies the signature.
    fn issued_by(&self, issuer: &Certificate, checks: &mut usize) -> bool {
        self.issuer() == issuer.subject()
            && one_more(checks)
            && issuer.key.verify(self.algorithm, self.inner.tbs(), self.inner.signature())
    }

    /// Whether both are of one name and key: two certificates of one CA.
    fn same_ca(&self, other: &Certificate) -> bool {
        self.subject() == other.subject() && self.inner.public_key().as_der() == other.inner.public_key().as_der()
    }
}

/// What the caller vouches for: a name and a key – DANE-TA's record (RFC 7671, 5.2) –, with the constraints of the
/// certificate it came in, if any. It need not be a CA by its own extensions; its dates are not checked.
#[derive(Debug, Clone)]
pub struct Anchor {
    name: Option<Name>,
    key: PublicKey,
    constraints: Option<NameConstraints>,
    path_length: Option<u64>,
    certificate: Option<Vec<u8>>,
}

impl Anchor {
    /// The anchor of a certificate. `whole`: the caller vouches for the certificate itself (a record of selector
    /// Cert(0)) – its path length is applied as well as its name constraints, as RFC 7671, 5.2.1 asks; otherwise
    /// for its key (SPKI(1)) and only its name constraints. Its other extensions, even critical ones, do not matter.
    pub fn certificate(bytes: &[u8], whole: bool) -> Result<Self, CertError> {
        let inner = base::Certificate::read(bytes)?;
        let key = PublicKey::read(inner.public_key())?;
        let mut constraints = None;
        let mut path_length = None;
        for extension in inner.extensions() {
            if extension.is(NAME_CONSTRAINTS) {
                constraints = Some(NameConstraints::read(&extension.value)?);
            } else if extension.is(oid::BASIC_CONSTRAINTS) && whole {
                path_length = base::ext::BasicConstraints::read(&extension.value)?.path_length;
            }
        }
        Ok(Anchor {
            name: Some(inner.subject().clone()),
            key,
            constraints,
            path_length,
            certificate: Some(bytes.to_vec()),
        })
    }

    /// The anchor of a key alone (`SubjectPublicKeyInfo`, DER): it vouches for whatever certificate its key signed
    /// – RFC 7671, 5.2.3's topmost certificate, which must still be valid.
    pub fn key(spki: &[u8]) -> Result<Self, CertError> {
        Ok(Anchor {
            name: None,
            key: PublicKey::from_der(spki)?,
            constraints: None,
            path_length: None,
            certificate: None,
        })
    }

    /// The certificate it came from, if any.
    pub fn as_der(&self) -> Option<&[u8]> {
        self.certificate.as_deref()
    }

    fn issued(&self, certificate: &Certificate, checks: &mut usize) -> bool {
        self.name.as_ref().is_none_or(|name| name == certificate.issuer())
            && one_more(checks)
            && self.key.verify(certificate.algorithm, certificate.inner.tbs(), certificate.inner.signature())
    }
}

/// Why a server's chain is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TlsError {
    /// A certificate that is not one of the profile.
    #[error("{0}")]
    Certificate(#[from] CertError),
    /// A certificate not valid at the time.
    #[error("{0} is not valid at {1}")]
    NotValid(String, Time),
    /// The server's certificate is a CA.
    #[error("the server's certificate is a CA")]
    CaAsServer,
    /// A certificate's purposes do not include serving TLS.
    #[error("{0} is not for TLS servers")]
    Purpose(String),
    /// The server's certificate names none of the hosts.
    #[error("the server's certificate does not name {0}")]
    Name(String),
    /// A certificate on the way may not sign certificates.
    #[error("{0} may not sign certificates")]
    NotCa(String),
    /// A path length constraint is exceeded.
    #[error("{0} allows a shorter path")]
    PathLength(String),
    /// A name lies outside the name constraints of a CA.
    #[error("{0}: {1}")]
    NameConstraints(String, String),
    /// No chain leads to the anchor.
    #[error("no chain to the anchor")]
    NoPath,
}

/// Checks the server's certificate `leaf` for one of `hosts` at `at`, with a chain through `pool` – the other
/// certificates the server sent, in any order – to `anchor`: the leaf valid, no CA, for TLS servers and naming a
/// host; each CA on the way valid, a CA by `basicConstraints`, `keyCertSign` if it has a key usage, for TLS servers,
/// within its path length; the names below each CA and below the anchor within their name constraints. Returns the
/// chain, leaf first, the anchor not in it. The work is bounded whatever the server sends: [`MAX_POOL`] certificates
/// are looked at, [`MAX_CHECKS`] signatures checked.
pub fn verify_server(
    leaf: &Certificate,
    pool: &[Certificate],
    anchor: &Anchor,
    hosts: &[&str],
    at: Time,
) -> Result<Vec<Certificate>, TlsError> {
    if !leaf.valid_at(at) {
        return Err(TlsError::NotValid(leaf.subject().to_string(), at));
    }
    if leaf.is_ca() {
        return Err(TlsError::CaAsServer);
    }
    if !leaf.serves_tls() {
        return Err(TlsError::Purpose(leaf.subject().to_string()));
    }
    if !hosts.iter().any(|host| leaf.names_host(host)) {
        return Err(TlsError::Name(hosts.join(", ")));
    }
    let pool: Vec<&Certificate> =
        pool.iter().take(MAX_POOL).filter(|certificate| Some(certificate.as_der()) != anchor.as_der()).collect();
    let mut search = Search { checks: MAX_CHECKS, best: TlsError::NoPath };
    let mut path = vec![leaf.clone()];
    if extend(&mut path, &pool, anchor, at, &mut search) { Ok(path) } else { Err(search.best) }
}

fn check_ca(ca: &Certificate, below: usize, at: Time) -> Result<(), TlsError> {
    let name = || ca.subject().to_string();
    if !ca.valid_at(at) {
        return Err(TlsError::NotValid(name(), at));
    }
    let Some(path_length) = ca.ca else { return Err(TlsError::NotCa(name())) };
    if ca.key_usage.is_some_and(|bits| bits & key_usage::KEY_CERT_SIGN == 0) {
        return Err(TlsError::NotCa(name()));
    }
    if !ca.serves_tls() {
        return Err(TlsError::Purpose(name()));
    }
    // `below` CA certificates lie between it and the leaf.
    if path_length.is_some_and(|limit| below as u64 > limit) {
        return Err(TlsError::PathLength(name()));
    }
    Ok(())
}

/// The name constraints of every CA on `path` (leaf first) and of the anchor, over the certificates below each –
/// self-issued CAs but the last left out (RFC 5280, 6.1.3 (b)).
fn check_constraints(path: &[Certificate], anchor: &Anchor) -> Result<(), TlsError> {
    let below = |end: usize| {
        path[..end].iter().enumerate().filter(|(i, certificate)| *i == 0 || !certificate.self_issued()).map(|(_, c)| c)
    };
    for (position, ca) in path.iter().enumerate().skip(1) {
        if let Some(constraints) = &ca.constraints {
            for certificate in below(position) {
                constraints
                    .allow(certificate)
                    .map_err(|reason| TlsError::NameConstraints(ca.subject().to_string(), reason))?;
            }
        }
    }
    if let Some(constraints) = &anchor.constraints {
        for certificate in below(path.len()) {
            constraints.allow(certificate).map_err(|reason| TlsError::NameConstraints("the anchor".into(), reason))?;
        }
    }
    Ok(())
}

/// What a search for a chain has left to spend, and why it failed so far.
struct Search {
    /// How many signatures may still be checked.
    checks: usize,
    best: TlsError,
}

fn extend(
    path: &mut Vec<Certificate>,
    pool: &[&Certificate],
    anchor: &Anchor,
    at: Time,
    search: &mut Search,
) -> bool {
    let last = path.last().expect("the leaf at least").clone();
    let below = path.len() - 1;
    if anchor.issued(&last, &mut search.checks) {
        let outcome = match anchor.path_length {
            Some(limit) if below as u64 > limit => Err(TlsError::PathLength("the anchor".into())),
            _ => check_constraints(path, anchor),
        };
        match outcome {
            Ok(()) => return true,
            Err(error) => search.best = error,
        }
    }
    if path.len() > MAX_CHAIN {
        return false;
    }
    for candidate in pool {
        // A CA is on a way once, whichever of its certificates: a way through two of them has a shorter one.
        if path.contains(candidate)
            || path[1..].iter().any(|ca| ca.same_ca(candidate))
            || !last.issued_by(candidate, &mut search.checks)
        {
            continue;
        }
        if let Err(error) = check_ca(candidate, below, at) {
            search.best = error;
            continue;
        }
        path.push((*candidate).clone());
        if extend(path, pool, anchor, at, search) {
            return true;
        }
        path.pop();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(names: &[&str]) -> Certificate {
        let key = super::super::issue::KeyPair::generate(super::super::issue::Algorithm::EcdsaP256).unwrap();
        let certificate = super::super::issue::Params::new(names.iter().copied()).self_signed(&key).unwrap();
        Certificate::read(certificate.der()).unwrap()
    }

    #[test]
    fn host_names() {
        let certificate = named(&["MX.example.org", "*.mail.example.org", "*.org"]);
        assert!(certificate.names_host("mx.EXAMPLE.org."));
        assert!(certificate.names_host("a.mail.example.org"));
        assert!(!certificate.names_host("mail.example.org"));
        assert!(!certificate.names_host("b.a.mail.example.org"));
        assert!(!certificate.names_host("example.org"), "a wildcard over one label refused");
        assert!(!certificate.names_host(".mail.example.org"));
        assert!(!certificate.names_host(""));
        assert!(!certificate.names_host("mx..example.org"));
    }

    #[test]
    fn dns_constraints() {
        assert!(dns_within("mx.example.org", "example.org"));
        assert!(dns_within("example.org", "example.org"));
        assert!(!dns_within("example.org", ".example.org"));
        assert!(dns_within("mx.example.org", ".example.org"));
        assert!(!dns_within("mxexample.org", "example.org"));
        assert!(dns_within("anything", ""));
        let wildcard = AltName::Dns("*.example.org".into());
        let name = Named::Alt(&wildcard);
        assert!(name.within(&Subtree::Dns("example.org".into())));
        assert!(!name.within(&Subtree::Dns("a.example.org".into())));
        assert!(name.touches(&Subtree::Dns("a.example.org".into())), "the wildcard may stand for it");
        assert!(!name.touches(&Subtree::Dns("b.a.example.org".into())));
        assert!(!name.touches(&Subtree::Dns("example.net".into())));
    }

    #[test]
    fn other_constraints() {
        let ip = AltName::Ip(vec![192, 0, 2, 7]);
        assert!(Named::Alt(&ip).within(&Subtree::Ip(vec![192, 0, 2, 0, 255, 255, 255, 0])));
        assert!(!Named::Alt(&ip).within(&Subtree::Ip(vec![198, 51, 100, 0, 255, 255, 255, 0])));
        assert!(!Named::Alt(&ip).within(&Subtree::Ip(vec![0; 32])), "another family");
        let mail = AltName::Email("Postmaster@Mail.Example.org".into());
        assert!(Named::Alt(&mail).within(&Subtree::Email("mail.example.org".into())));
        assert!(Named::Alt(&mail).within(&Subtree::Email(".example.org".into())));
        assert!(!Named::Alt(&mail).within(&Subtree::Email("example.org".into())));
        assert!(Named::Alt(&mail).within(&Subtree::Email("Postmaster@mail.example.org".into())));
        assert!(
            !Named::Alt(&mail).within(&Subtree::Email("postmaster@mail.example.org".into())),
            "the local part's case"
        );
        let rdns = [vec![1], vec![2], vec![3]];
        assert!(Named::Directory(&rdns).within(&Subtree::Directory(vec![vec![1], vec![2]])));
        assert!(!Named::Directory(&rdns).within(&Subtree::Directory(vec![vec![2]])));
    }

    #[test]
    fn constraints_read_strictly() {
        // Neither subtree.
        assert!(NameConstraints::read(&[0x30, 0x00]).is_err());
        // permitted [0] { SEQUENCE { dNSName "a" } }.
        let one = [0x30, 0x07, 0xa0, 0x05, 0x30, 0x03, 0x82, 0x01, b'a'];
        assert_eq!(NameConstraints::read(&one).unwrap().permitted, vec![Subtree::Dns("a".into())]);
        // With a maximum [1] 3.
        let maximum = [0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x82, 0x01, b'a', 0x81, 0x01, 0x03];
        assert!(NameConstraints::read(&maximum).is_err());
        // An iPAddress of 4 octets – no mask.
        let ip = [0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x87, 0x04, 192, 0, 2, 0];
        assert!(NameConstraints::read(&ip).is_err());
        // A URI constraint is kept as a form not understood.
        let uri = [0x30, 0x07, 0xa1, 0x05, 0x30, 0x03, 0x86, 0x01, b'u'];
        assert_eq!(NameConstraints::read(&uri).unwrap().excluded, vec![Subtree::Other(0x86)]);
    }
}
