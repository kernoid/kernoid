// SPDX-License-Identifier: MIT
//! Trust (KPR 0022, 9): certificate chains of issuers and verifiers to the anchors a configuration names, checked with
//! kernoid-crypt's X.509 checks (`kernoid_crypt::pki`), and the client identifiers of OpenID4VP that name certificates
//! (`x509_hash:`, `x509_san_dns:`).

use kernoid_codec::{time::Time, x509 as base};
use kernoid_crypt::pki::x509::{Certificate, ChainError, chain};

use kernoid_crypt::jose::{JoseError, PublicKey, b64, sha256};

/// Why a chain or a certificate is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrustError {
    /// Not a certificate `kernoid_crypt::pki` takes.
    #[error("certificate: {0}")]
    Certificate(String),
    /// No chain to an anchor.
    #[error("chain: {0}")]
    Chain(#[from] ChainError),
    /// No certificates where some are required.
    #[error("no certificate")]
    Empty,
    /// A self-signed leaf.
    #[error("the leaf is self-signed")]
    SelfSigned,
    /// The leaf's key is not one JOSE or COSE can use.
    #[error("key: {0}")]
    Key(#[from] JoseError),
    /// The client identifier does not name this certificate.
    #[error("client identifier does not match the certificate")]
    ClientId,
}

/// Certificates a verifier or holder trusts for one purpose.
#[derive(Debug, Clone, Default)]
pub struct Anchors {
    certificates: Vec<Certificate>,
}

impl Anchors {
    /// Anchors from certificates in DER or PEM.
    pub fn new(certificates: &[impl AsRef<[u8]>]) -> Result<Self, TrustError> {
        let certificates = certificates
            .iter()
            .map(|c| Certificate::read_pem_or_der(c.as_ref()).map_err(|e| TrustError::Certificate(e.to_string())))
            .collect::<Result<_, _>>()?;
        Ok(Self { certificates })
    }

    /// The anchors.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Whether there is none.
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }
}

/// A leaf certificate checked to an anchor.
#[derive(Debug, Clone)]
pub struct Trusted {
    /// The leaf, first of the chain.
    pub leaf: Certificate,
    /// The chain found, leaf first, anchor last.
    pub chain: Vec<Certificate>,
    /// The leaf's key.
    pub key: PublicKey,
}

impl Trusted {
    /// The leaf's subject as text – the identity of an issuer that sent `x5c`.
    pub fn subject(&self) -> String {
        self.leaf.subject().to_string()
    }
}

/// Checks `x5c` (DER, leaf first) to one of `anchors` at `at`: the leaf must not be self-signed; the anchor need not
/// be in the list (and is not expected to be).
pub fn check_chain(x5c: &[Vec<u8>], anchors: &Anchors, at: Time) -> Result<Trusted, TrustError> {
    let mut certs = x5c.iter().map(|der| Certificate::read(der).map_err(|e| TrustError::Certificate(e.to_string())));
    let leaf = certs.next().ok_or(TrustError::Empty)??;
    let pool = certs.collect::<Result<Vec<_>, _>>()?;
    if leaf.issued_by(&leaf) {
        return Err(TrustError::SelfSigned);
    }
    let chain = chain(&leaf, &pool, anchors.certificates(), at)?;
    let key = certificate_key(&leaf)?;
    Ok(Trusted { leaf, chain, key })
}

/// The key of a certificate's SubjectPublicKeyInfo, as JOSE and COSE use it: ECDSA on P-256 or P-384 (the point on its
/// curve) or RSA.
pub fn certificate_key(certificate: &Certificate) -> Result<PublicKey, JoseError> {
    use kernoid_crypt::jose::Curve;
    use kernoid_crypt::pki::{
        der::tag,
        x509::{Curve as C, PublicKey as P},
    };
    match certificate.key() {
        P::Ec { curve, point } => PublicKey::from_point(
            match curve {
                C::P256 => Curve::P256,
                C::P384 => Curve::P384,
            },
            point,
        ),
        P::Rsa(der) => {
            let bad = |_| JoseError::Key("RSAPublicKey");
            let mut seq = kernoid_crypt::pki::der::parse(der).map_err(bad)?.sequence().map_err(bad)?;
            let mut int = || seq.read().map_err(bad)?.expect(tag::INTEGER).map_err(bad)?.integer_bytes().map_err(bad);
            let n = int()?.to_vec();
            let e = int()?.to_vec();
            PublicKey::rsa(&n, &e)
        }
    }
}

/// The `x509_hash` client identifier of a certificate: base64url of SHA-256 over its DER.
pub fn x509_hash(der: &[u8]) -> String {
    b64(sha256(der))
}

/// The DNS names of a certificate's subjectAltName.
pub fn dns_names(der: &[u8]) -> Vec<String> {
    let Ok(cert) = base::Certificate::read(der) else { return Vec::new() };
    let Some(san) = base::find(cert.extensions(), base::oid::SUBJECT_ALT_NAME) else { return Vec::new() };
    base::ext::subject_alt_names(&san.value)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|n| match n {
            base::ext::GeneralName::Dns(d) => Some(d),
            _ => None,
        })
        .collect()
}

/// Checks that an OpenID4VP client identifier with the prefix `x509_hash:` or `x509_san_dns:` names the leaf `der`.
pub fn check_client_id(client_id: &str, der: &[u8]) -> Result<(), TrustError> {
    if let Some(hash) = client_id.strip_prefix("x509_hash:") {
        return if hash == x509_hash(der) { Ok(()) } else { Err(TrustError::ClientId) };
    }
    if let Some(name) = client_id.strip_prefix("x509_san_dns:") {
        return if dns_names(der).iter().any(|n| n.eq_ignore_ascii_case(name)) {
            Ok(())
        } else {
            Err(TrustError::ClientId)
        };
    }
    Err(TrustError::ClientId)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestCa;
    use kernoid_crypt::jose::{Algorithm, SigningKey};

    #[test]
    fn chains_client_ids_and_refusals() {
        let ca = TestCa::new("Access CA");
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let leaf = ca.issue("Verifier", &key.public_key(), &["verifier.example"]);
        let anchors = Anchors::new(&[ca.certificate()]).unwrap();
        let now = Time::from_unix(1_800_000_000);
        let trusted = check_chain(std::slice::from_ref(&leaf), &anchors, now).unwrap();
        assert_eq!(trusted.key, key.public_key());
        assert_eq!(trusted.chain.len(), 2);
        // The anchor sent along is no harm; the anchor as leaf is self-signed; another CA leads nowhere.
        check_chain(&[leaf.clone(), ca.certificate().to_vec()], &anchors, now).unwrap();
        assert_eq!(check_chain(&[ca.certificate().to_vec()], &anchors, now).unwrap_err(), TrustError::SelfSigned);
        let other = Anchors::new(&[TestCa::new("Other").certificate()]).unwrap();
        assert!(matches!(check_chain(std::slice::from_ref(&leaf), &other, now), Err(TrustError::Chain(_))));
        assert_eq!(check_chain(&[], &anchors, now).unwrap_err(), TrustError::Empty);
        // Client identifiers.
        check_client_id(&format!("x509_hash:{}", x509_hash(&leaf)), &leaf).unwrap();
        check_client_id("x509_san_dns:verifier.example", &leaf).unwrap();
        assert!(check_client_id("x509_san_dns:evil.example", &leaf).is_err());
        assert!(check_client_id(&format!("x509_hash:{}", x509_hash(ca.certificate())), &leaf).is_err());
        assert!(check_client_id("redirect_uri:https://verifier.example", &leaf).is_err());
    }
}
