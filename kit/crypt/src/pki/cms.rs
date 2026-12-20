// SPDX-License-Identifier: MIT
//! CMS `SignedData` (RFC 5652, 5) with exactly one signer and signed attributes – the form of a time-stamp token
//! (RFC 3161, 2.4.2) – and the signer's certificate named by `signingCertificateV2` (RFC 5035) or
//! `signingCertificate` (RFC 2634, 5.4; SHA-1 there only identifies the certificate).

use super::{
    der::{self, DerError, Oid, Tlv, tag},
    x509::{self, CertError, Certificate, Hash, Name, SignatureAlgorithm},
};

/// The object identifiers of CMS this module knows.
pub mod oid {
    /// id-signedData.
    pub const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
    /// content-type.
    pub const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
    /// message-digest.
    pub const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
    /// id-aa-signingCertificate.
    pub const SIGNING_CERTIFICATE: &str = "1.2.840.113549.1.9.16.2.12";
    /// id-aa-signingCertificateV2.
    pub const SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";
}

/// Why a `SignedData` is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CmsError {
    /// Not DER of a `SignedData`.
    #[error("not DER: {0}")]
    Der(#[from] DerError),
    /// A certificate in it is refused, or an algorithm.
    #[error(transparent)]
    Certificate(#[from] CertError),
    /// Not a `ContentInfo` of `id-signedData`.
    #[error("not a SignedData")]
    NotSignedData,
    /// Not exactly one signer.
    #[error("{0} signers instead of one")]
    Signers(usize),
    /// Without encapsulated content.
    #[error("without content")]
    NoContent,
    /// A signed attribute missing, twice, or with more than one value.
    #[error("signed attribute {0}: missing, twice or with several values")]
    Attribute(&'static str),
    /// The content type attribute is not the content's type.
    #[error("the signed content type is not the content's")]
    ContentType,
    /// The message digest attribute is not the content's digest.
    #[error("the signed message digest is not the content's")]
    MessageDigest,
    /// The signature algorithm does not go with the digest algorithm.
    #[error("the signature's hash is not the digest algorithm")]
    Algorithm,
    /// No certificate is the one the signed attributes name.
    #[error("the signer's certificate is not there")]
    NoCertificate,
    /// The signer identifier does not name the certificate the attributes name.
    #[error("the signer identifier names another certificate")]
    SignerId,
    /// The signature does not verify with the signer's key.
    #[error("the signature is not valid")]
    Signature,
}

/// How the signer is identified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerId {
    /// By issuer and serial number.
    IssuerSerial(Name, Vec<u8>),
    /// By subject key identifier.
    KeyId(Vec<u8>),
}

/// The certificate the signed attributes name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertId {
    /// `ESSCertIDv2`: a hash over the certificate, maybe issuer and serial.
    V2 {
        /// The hash function.
        hash: Hash,
        /// The hash of the certificate.
        digest: Vec<u8>,
        /// Issuer and serial, if given.
        issuer_serial: Option<(Name, Vec<u8>)>,
    },
    /// `ESSCertID`: SHA-1 over the certificate, maybe issuer and serial.
    V1 {
        /// SHA-1 of the certificate.
        digest: Vec<u8>,
        /// Issuer and serial, if given.
        issuer_serial: Option<(Name, Vec<u8>)>,
    },
}

impl CertId {
    /// Whether it names `certificate`.
    pub fn names(&self, certificate: &Certificate) -> bool {
        let (matches, issuer_serial) = match self {
            CertId::V2 { hash, digest, issuer_serial } => (hash.digest(certificate.as_der()) == *digest, issuer_serial),
            CertId::V1 { digest, issuer_serial } => (x509::sha1(certificate.as_der()) == *digest, issuer_serial),
        };
        matches
            && issuer_serial
                .as_ref()
                .is_none_or(|(issuer, serial)| issuer == certificate.issuer() && serial == certificate.serial())
    }
}

/// A `SignedData` of one signer, read but not yet verified.
#[derive(Debug, Clone)]
pub struct SignedData {
    content_type: Oid,
    content: Vec<u8>,
    certificates: Vec<Certificate>,
    signer: SignerId,
    digest: Hash,
    attributes: Vec<u8>,
    message_digest: Vec<u8>,
    cert_id: CertId,
    algorithm: SignatureAlgorithm,
    signature: Vec<u8>,
}

/// The value of an attribute that must be there once, with one value.
fn single<'a>(attributes: &[(Oid, Vec<Tlv<'a>>)], dotted: &str, name: &'static str) -> Result<Tlv<'a>, CmsError> {
    let mut found = attributes.iter().filter(|(oid, _)| oid.is(dotted));
    match (found.next(), found.next()) {
        (Some((_, values)), None) if values.len() == 1 => Ok(values[0]),
        _ => Err(CmsError::Attribute(name)),
    }
}

fn issuer_serial(tlv: Tlv<'_>) -> Result<(Name, Vec<u8>), CmsError> {
    // IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }: one directoryName.
    let mut reader = tlv.sequence()?;
    let mut names = reader.read()?.sequence()?;
    let directory = names.expect(tag::context_constructed(4))?;
    names.finish()?;
    let mut inner = directory.contents()?;
    let name = Name::read(&inner.read()?)?;
    inner.finish()?;
    let serial = reader.expect(tag::INTEGER)?.integer_bytes()?.to_vec();
    reader.finish()?;
    Ok((name, serial))
}

/// The first certificate a `SigningCertificate(V2)` lists – the signer's (RFC 5035, 5.4).
fn cert_id(value: Tlv<'_>, v2: bool) -> Result<CertId, CmsError> {
    let mut reader = value.sequence()?;
    let mut certs = reader.read()?.sequence()?;
    let mut first = certs.read()?.sequence()?;
    let id = if v2 {
        let hash = match first.optional(tag::SEQUENCE)? {
            Some(algorithm) => {
                let hash = Hash::from_algorithm(&algorithm)?;
                // DER leaves out the DEFAULT sha256.
                if hash == Hash::Sha256 {
                    return Err(DerError::Invalid("ESSCertIDv2 with sha256 written").into());
                }
                hash
            }
            None => Hash::Sha256,
        };
        let digest = first.read()?.octets()?.to_vec();
        if digest.len() != hash.len() {
            return Err(CmsError::Attribute("signingCertificateV2"));
        }
        let issuer_serial = first.optional(tag::SEQUENCE)?.map(issuer_serial).transpose()?;
        CertId::V2 { hash, digest, issuer_serial }
    } else {
        let digest = first.read()?.octets()?.to_vec();
        if digest.len() != 20 {
            return Err(CmsError::Attribute("signingCertificate"));
        }
        let issuer_serial = first.optional(tag::SEQUENCE)?.map(issuer_serial).transpose()?;
        CertId::V1 { digest, issuer_serial }
    };
    first.finish()?;
    // Further certificates and policies may follow; only the first names the signer.
    Ok(id)
}

impl SignedData {
    /// Reads a `ContentInfo` of `id-signedData`.
    pub fn read(bytes: &[u8]) -> Result<Self, CmsError> {
        let info = der::parse(bytes)?;
        let mut reader = info.sequence()?;
        if !reader.read()?.oid()?.is(oid::SIGNED_DATA) {
            return Err(CmsError::NotSignedData);
        }
        let explicit = reader.expect(tag::context_constructed(0))?;
        reader.finish()?;
        let mut inner = explicit.contents()?;
        let signed = inner.read()?;
        inner.finish()?;

        let mut fields = signed.sequence()?;
        let version = fields.read()?.u64()?;
        // Version 3: the content is not id-data, and only X.509 certificates are read (RFC 5652, 5.1).
        if version != 3 {
            return Err(DerError::Invalid("SignedData version").into());
        }
        let digests = fields.read()?.set_of()?;
        let mut encapsulated = fields.read()?.sequence()?;
        let content_type = encapsulated.read()?.oid()?;
        let content = encapsulated.optional(tag::context_constructed(0))?.ok_or(CmsError::NoContent)?;
        encapsulated.finish()?;
        let mut content = content.contents()?;
        let octets = content.read()?.octets()?.to_vec();
        content.finish()?;

        let mut certificates = Vec::new();
        if let Some(set) = fields.optional(tag::context_constructed(0))? {
            for choice in set.contents()?.all()? {
                // Only certificates; attribute and other certificates are not read (RFC 5652, 10.2.2).
                if choice.tag == tag::SEQUENCE {
                    certificates.push(Certificate::read(choice.raw)?);
                }
            }
        }
        fields.optional(tag::context_constructed(1))?;
        let signers = fields.read()?.set_of()?;
        fields.finish()?;
        if signers.len() != 1 {
            return Err(CmsError::Signers(signers.len()));
        }

        let mut signer = signers[0].sequence()?;
        let signer_version = signer.read()?.u64()?;
        let sid = signer.read()?;
        let signer_id = match (signer_version, sid.tag) {
            (1, tag::SEQUENCE) => {
                let mut fields = sid.contents()?;
                let issuer = Name::read(&fields.read()?)?;
                let serial = fields.expect(tag::INTEGER)?.integer_bytes()?.to_vec();
                fields.finish()?;
                SignerId::IssuerSerial(issuer, serial)
            }
            (3, t) if t == tag::context(0) => SignerId::KeyId(sid.value.to_vec()),
            _ => return Err(DerError::Invalid("SignerIdentifier").into()),
        };
        let digest_tlv = signer.read()?;
        let digest = Hash::from_algorithm(&digest_tlv)?;
        if !digests.iter().any(|d| Hash::from_algorithm(d).ok() == Some(digest)) {
            return Err(CmsError::Algorithm);
        }
        let attrs = signer.expect(tag::context_constructed(0)).map_err(|_| CmsError::Attribute("signedAttrs"))?;
        let algorithm_tlv = signer.read()?;
        let (algorithm_oid, params) = x509::algorithm_identifier(&algorithm_tlv)?;
        // rsaEncryption and id-ecPublicKey stand for the key's scheme with the digest algorithm's hash (RFC 5754, 3);
        // a combined algorithm must name the digest algorithm's hash.
        let algorithm = if algorithm_oid.is(x509::oid::RSA) {
            if let Some(params) = params {
                params.null()?;
            }
            SignatureAlgorithm::RsaPkcs1(digest)
        } else if algorithm_oid.is(x509::oid::EC_PUBLIC_KEY) && params.is_none() {
            SignatureAlgorithm::Ecdsa(digest)
        } else {
            let algorithm = SignatureAlgorithm::read(&algorithm_tlv)?;
            if algorithm.hash() != digest {
                return Err(CmsError::Algorithm);
            }
            algorithm
        };
        let signature = signer.read()?.octets()?.to_vec();
        signer.optional(tag::context_constructed(1))?;
        signer.finish()?;

        let mut attributes = Vec::new();
        for attribute in attrs.set_of()? {
            let mut fields = attribute.sequence()?;
            let oid = fields.read()?.oid()?;
            let values = fields.read()?.set_of()?;
            fields.finish()?;
            if values.is_empty() || attributes.iter().any(|(seen, _): &(Oid, _)| *seen == oid) {
                return Err(CmsError::Attribute("any"));
            }
            attributes.push((oid, values));
        }
        let signed_type = single(&attributes, oid::CONTENT_TYPE, "content-type")?.oid()?;
        if signed_type != content_type {
            return Err(CmsError::ContentType);
        }
        let message_digest = single(&attributes, oid::MESSAGE_DIGEST, "message-digest")?.octets()?.to_vec();
        let cert_id = match single(&attributes, oid::SIGNING_CERTIFICATE_V2, "signingCertificateV2") {
            Ok(value) => cert_id(value, true)?,
            Err(_) if !attributes.iter().any(|(o, _)| o.is(oid::SIGNING_CERTIFICATE_V2)) => {
                cert_id(single(&attributes, oid::SIGNING_CERTIFICATE, "signingCertificate")?, false)?
            }
            Err(e) => return Err(e),
        };
        // What is signed is the attributes' DER with the tag of a SET (RFC 5652, 5.4).
        let mut signed_attributes = attrs.raw.to_vec();
        signed_attributes[0] = tag::SET;

        Ok(SignedData {
            content_type,
            content: octets,
            certificates,
            signer: signer_id,
            digest,
            attributes: signed_attributes,
            message_digest,
            cert_id,
            algorithm,
            signature,
        })
    }

    /// The type of the encapsulated content.
    pub fn content_type(&self) -> &Oid {
        &self.content_type
    }

    /// The encapsulated content – not to be believed before [`SignedData::verify`].
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// The certificates it carries.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The certificate the signed attributes name.
    pub fn cert_id(&self) -> &CertId {
        &self.cert_id
    }

    /// The signer's certificate among those it carries and `more`: the one the signed attributes name, which the
    /// signer identifier must name too.
    pub fn signer<'c>(&'c self, more: &'c [Certificate]) -> Result<&'c Certificate, CmsError> {
        let certificate =
            self.certificates.iter().chain(more).find(|c| self.cert_id.names(c)).ok_or(CmsError::NoCertificate)?;
        let named = match &self.signer {
            SignerId::IssuerSerial(issuer, serial) => issuer == certificate.issuer() && serial == certificate.serial(),
            SignerId::KeyId(id) => certificate.extensions().subject_key_id.as_ref() == Some(id),
        };
        if named { Ok(certificate) } else { Err(CmsError::SignerId) }
    }

    /// Checks the message digest and the signature with `signer`'s key.
    pub fn verify(&self, signer: &Certificate) -> Result<(), CmsError> {
        if self.digest.digest(&self.content) != self.message_digest {
            return Err(CmsError::MessageDigest);
        }
        if !signer.key().verify(self.algorithm, &self.attributes, &self.signature) {
            return Err(CmsError::Signature);
        }
        Ok(())
    }
}
