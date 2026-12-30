// SPDX-License-Identifier: AGPL-3.0-or-later
//! The DNS records of the tenants' mail domains and their DKIM keys, behind a trait: the administration of identity
//! (domains) shows them where kernoid handles mail, and is built without the mail crates where it does not
//! (KPR 0008, 9).

use std::{future::Future, pin::Pin};

/// One DNS record a mail domain needs, and whether it is published.
#[derive(Debug, Clone)]
pub struct DnsRecord {
    /// `MX`, `SPF`, `DKIM`, `DMARC` or `TLSA`.
    pub kind: String,
    pub name: String,
    /// `MX`, `TXT` or `TLSA`.
    pub record_type: String,
    pub expected: String,
    pub found: Vec<String>,
    /// `ok`, `missing` or `different`.
    pub status: String,
}

/// Why a DKIM key could not be changed.
#[derive(Debug, thiserror::Error)]
pub enum DkimFailure {
    #[error("the algorithm is rsa or ed25519")]
    UnknownAlgorithm,
    #[error("the key could not be made: {0}")]
    Failed(String),
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Checks the records of mail domains and changes their DKIM keys – kernoid-smtp's checker.
pub trait MailDns: Send + Sync + std::fmt::Debug {
    fn check<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Vec<DnsRecord>>;
    /// Starts a change of the domain's DKIM key with `algorithm` (`rsa`, `ed25519`); the new key's selector.
    fn rotate_dkim<'a>(&'a self, domain: &'a str, algorithm: &'a str) -> BoxFuture<'a, Result<String, DkimFailure>>;
}

#[cfg(feature = "data")]
impl From<kernoid_smtp::dns_check::RecordCheck> for DnsRecord {
    fn from(check: kernoid_smtp::dns_check::RecordCheck) -> Self {
        DnsRecord {
            kind: check.kind.into(),
            name: check.name,
            record_type: check.record_type.into(),
            expected: check.expected,
            found: check.found,
            status: check.status.as_str().into(),
        }
    }
}

#[cfg(feature = "data")]
impl MailDns for kernoid_smtp::dns_check::Checker {
    fn check<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Vec<DnsRecord>> {
        Box::pin(async move {
            kernoid_smtp::dns_check::Checker::check(self, domain).await.into_iter().map(DnsRecord::from).collect()
        })
    }

    fn rotate_dkim<'a>(&'a self, domain: &'a str, algorithm: &'a str) -> BoxFuture<'a, Result<String, DkimFailure>> {
        Box::pin(async move {
            let algorithm = kernoid_smtp::dkim::Algorithm::parse(algorithm).ok_or(DkimFailure::UnknownAlgorithm)?;
            kernoid_smtp::dns_check::Checker::rotate_dkim(self, domain, algorithm)
                .await
                .map_err(|error| DkimFailure::Failed(error.to_string()))
        })
    }
}

/// kernoid-smtp's checker, and the TLSA records of the certificate kernoid's mail server shows (DANE, RFC 7672): that of
/// `mail.tls`, else the one from the ACME CA, else that of `http.tls` – as `kernoid serve` chooses it.
#[cfg(feature = "data")]
#[derive(Debug)]
pub struct MailRecords {
    checker: kernoid_smtp::dns_check::Checker,
    acme: bool,
    file: Option<std::path::PathBuf>,
}

#[cfg(feature = "data")]
impl MailRecords {
    pub fn new(checker: kernoid_smtp::dns_check::Checker, config: &kernoid_config::Config) -> Self {
        let file = |tls: &Option<kernoid_runtime::Tls>| tls.as_ref().map(|tls| tls.certificate.clone());
        let mail = file(&config.mail.tls);
        Self {
            checker,
            acme: mail.is_none() && config.http.acme.is_some(),
            file: mail.or_else(|| file(&config.http.tls)),
        }
    }

    pub fn checker(&self) -> &kernoid_smtp::dns_check::Checker {
        &self.checker
    }

    /// The records of the mail host's certificate; none without one this process can read.
    async fn tlsa(&self) -> Vec<kernoid_smtp::dns_check::RecordCheck> {
        use rustls_pki_types::{CertificateDer, pem::PemObject};
        let host = &self.checker.hostname;
        let issued = match self.acme {
            true => crate::acme::issued(&self.checker.pool, host).await.unwrap_or_else(|error| {
                tracing::warn!(%host, %error, "the mail host's certificate, for its TLSA record");
                None
            }),
            false => None,
        };
        let (chain, next) = match (issued, &self.file) {
            (Some(issued), _) => (issued.chain, issued.next.map(|next| next.public_key)),
            (None, Some(file)) => {
                let read = std::fs::read(file).map_err(|error| error.to_string()).and_then(|pem| {
                    CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
                });
                match read {
                    Ok(chain) => (chain, None),
                    Err(error) => {
                        tracing::warn!(file = %file.display(), %error, "the mail host's certificate, for its TLSA record");
                        return Vec::new();
                    }
                }
            }
            (None, None) => return Vec::new(),
        };
        kernoid_smtp::dns_check::check_tlsa(&self.checker.dns, host, &chain, next.as_deref()).await
    }
}

#[cfg(feature = "data")]
impl MailDns for MailRecords {
    fn check<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Vec<DnsRecord>> {
        Box::pin(async move {
            let mut records = MailDns::check(&self.checker, domain).await;
            records.extend(self.tlsa().await.into_iter().map(DnsRecord::from));
            records
        })
    }

    fn rotate_dkim<'a>(&'a self, domain: &'a str, algorithm: &'a str) -> BoxFuture<'a, Result<String, DkimFailure>> {
        MailDns::rotate_dkim(&self.checker, domain, algorithm)
    }
}
