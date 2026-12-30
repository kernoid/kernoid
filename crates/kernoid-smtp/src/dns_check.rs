// SPDX-License-Identifier: AGPL-3.0-or-later
//! The DNS check of a tenant's mail domain (KPR 0002, 10.5): which records to publish, and whether they are. It reads
//! DNS when asked and changes nothing.

use kernoid_store::PgPool;
use hickory_resolver::proto::rr::RData;
use rustls::pki_types::CertificateDer;

use crate::{Dns, dane, dkim};

/// What kernoid suggests for DMARC.
pub const SUGGESTED_DMARC: &str = "v=DMARC1; p=quarantine";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Published as expected.
    Ok,
    /// Not published.
    Missing,
    /// Published, but not as expected.
    Different,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Different => "different",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordCheck {
    /// `MX`, `SPF`, `DKIM`, `DMARC` or `TLSA`.
    pub kind: &'static str,
    /// Where it belongs.
    pub name: String,
    /// The record type: `MX`, `TXT` or `TLSA`.
    pub record_type: &'static str,
    pub expected: String,
    pub found: Vec<String>,
    pub status: Status,
}

/// The TXT records at `name`, each joined from its strings.
pub(crate) async fn txt(dns: &Dns, name: &str) -> Vec<String> {
    let Some(resolver) = dns.resolver() else { return Vec::new() };
    match resolver.txt_lookup(format!("{name}.")).await {
        Ok(lookup) => lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => {
                    Some(txt.txt_data.iter().map(|part| String::from_utf8_lossy(part)).collect::<String>())
                }
                _ => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn words(record: &str) -> Vec<String> {
    record.split_whitespace().map(str::to_ascii_lowercase).collect()
}

/// The `p=` value of a DKIM record.
pub(crate) fn dkim_key(record: &str) -> Option<String> {
    record
        .split(';')
        .map(str::trim)
        .find_map(|tag| tag.strip_prefix("p="))
        .map(|key| key.chars().filter(|c| !c.is_whitespace()).collect())
}

/// What the administration API checks with.
pub struct Checker {
    pub dns: Dns,
    pub pool: PgPool,
    /// `smtp.hostname`.
    pub hostname: String,
    /// `smtp.spf`.
    pub spf: Option<String>,
    /// For new DKIM keys.
    pub main: kernoid_store::MainKeys,
}

impl std::fmt::Debug for Checker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checker").field("hostname", &self.hostname).finish_non_exhaustive()
    }
}

impl Checker {
    pub async fn check(&self, domain: &str) -> Vec<RecordCheck> {
        check(&self.dns, &self.pool, &self.hostname, self.spf.as_deref(), domain).await
    }

    /// Starts a change of `domain`'s DKIM key of `algorithm` (`dkim::rotate`); returns the selector to publish.
    pub async fn rotate_dkim(&self, domain: &str, algorithm: dkim::Algorithm) -> Result<String, dkim::DkimError> {
        dkim::rotate(&self.pool, &self.main, domain, algorithm).await
    }
}

/// Checks the records of `domain` against what kernoid at `hostname` needs; `spf` replaces the suggested SPF record.
pub async fn check(dns: &Dns, pool: &PgPool, hostname: &str, spf: Option<&str>, domain: &str) -> Vec<RecordCheck> {
    let mut checks = Vec::new();

    let lookup = match dns.resolver() {
        Some(resolver) => resolver.mx_lookup(format!("{domain}.")).await.ok(),
        None => None,
    };
    let exchanges: Vec<String> = match lookup {
        Some(lookup) => lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::MX(mx) => Some(mx.exchange.to_ascii().trim_end_matches('.').to_lowercase()),
                _ => None,
            })
            .collect(),
        None => Vec::new(),
    };
    let status = if exchanges.is_empty() {
        Status::Missing
    } else if exchanges.iter().any(|exchange| exchange == hostname) {
        Status::Ok
    } else {
        Status::Different
    };
    checks.push(RecordCheck {
        kind: "MX",
        name: domain.to_owned(),
        record_type: "MX",
        expected: format!("10 {hostname}."),
        found: exchanges,
        status,
    });

    let expected_spf = spf.unwrap_or("v=spf1 mx -all").to_owned();
    let spf_records: Vec<String> =
        txt(dns, domain).await.into_iter().filter(|record| record.to_ascii_lowercase().starts_with("v=spf1")).collect();
    let status = match spf_records.as_slice() {
        [] => Status::Missing,
        [record] if words(record) == words(&expected_spf) => Status::Ok,
        _ => Status::Different,
    };
    checks.push(RecordCheck {
        kind: "SPF",
        name: domain.to_owned(),
        record_type: "TXT",
        expected: expected_spf,
        found: spf_records,
        status,
    });

    // Every key that signs or is about to: a `next` key signs once its record is published.
    for key in dkim::public_records(pool, domain).await.unwrap_or_default() {
        let name = format!("{}._domainkey.{domain}", key.selector);
        let found = txt(dns, &name).await;
        let expected = key.record;
        let status = match found.as_slice() {
            [] => Status::Missing,
            records if records.iter().any(|record| dkim_key(record) == dkim_key(&expected)) => Status::Ok,
            _ => Status::Different,
        };
        checks.push(RecordCheck { kind: "DKIM", name, record_type: "TXT", expected, found, status });
    }

    let name = format!("_dmarc.{domain}");
    let found: Vec<String> = txt(dns, &name)
        .await
        .into_iter()
        .filter(|record| record.to_ascii_lowercase().starts_with("v=dmarc1"))
        .collect();
    // Any DMARC policy will do; what it says is the tenant's choice.
    let status = if found.is_empty() { Status::Missing } else { Status::Ok };
    checks.push(RecordCheck {
        kind: "DMARC",
        name,
        record_type: "TXT",
        expected: SUGGESTED_DMARC.to_owned(),
        found,
        status,
    });
    checks
}

/// Checks the TLSA records of `host` (the MX host, `smtp.hostname`), by which others' mail servers check its certificate
/// (DANE, RFC 7672): the record of the key in use, and that of the key to follow it (`next`, SubjectPublicKeyInfo in DER).
/// `chain` is what the server shows, its own certificate first. They count only in a zone signed with DNSSEC, and without
/// them mail arrives as well: `missing` is no fault. `different` is one – servers that check DANE deliver nothing.
pub async fn check_tlsa(
    dns: &Dns,
    host: &str,
    chain: &[CertificateDer<'_>],
    next: Option<&[u8]>,
) -> Vec<RecordCheck> {
    let published = dane::published(dns, host).await.unwrap_or_else(|error| {
        tracing::debug!(%host, %error, "looking up TLSA records");
        dane::Published::default()
    });
    tlsa_checks(host, chain, next, &published)
}

fn tlsa_checks(
    host: &str,
    chain: &[CertificateDer<'_>],
    next: Option<&[u8]>,
    published: &dane::Published,
) -> Vec<RecordCheck> {
    let key = chain.first().and_then(|own| kernoid_codec::x509::Certificate::read(own).ok());
    let Some(key) = key.map(|own| own.public_key().as_der().to_vec()) else { return Vec::new() };
    let record = |expected: String, status: Status| RecordCheck {
        kind: "TLSA",
        name: format!("_25._tcp.{host}"),
        record_type: "TLSA",
        expected,
        found: published.records.clone(),
        status,
    };
    // Whatever others' servers accept is right, also records of another form than the one suggested.
    let accepted =
        !published.usable.entries.is_empty() && dane::verify(&published.usable, &[host], chain).is_ok();
    let status = match published.records.is_empty() {
        true => Status::Missing,
        false if accepted => Status::Ok,
        false => Status::Different,
    };
    let mut checks = vec![record(dane::record_of_key(&key), status)];
    if let Some(next) = next {
        let expected = dane::record_of_key(next);
        let status = if published.usable.accepts_key(next) {
            Status::Ok
        } else if published.records.contains(&expected) {
            // There, but another digest counts in its place (RFC 7671, 9).
            Status::Different
        } else {
            Status::Missing
        };
        checks.push(record(expected, status));
    }
    checks
}

#[cfg(test)]
mod tests {
    use hickory_resolver::proto::rr::rdata::tlsa::{CertUsage, Matching, Selector};
    use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
    use sha2::{Digest, Sha256, Sha512};

    use super::*;

    fn key_and_chain() -> (KeyPair, Vec<CertificateDer<'static>>) {
        let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
        let certificate = Params::new(["mail.firma.de"]).self_signed(&key).unwrap();
        (key, vec![CertificateDer::from(certificate.der().to_vec())])
    }

    /// What DNS shows, from records as they are written.
    fn zone(records: &[String]) -> dane::Published {
        let mut published = dane::Published::default();
        for record in records {
            let fields: Vec<&str> = record.split(' ').collect();
            let number = |n: usize| fields[n].parse::<u8>().unwrap();
            let data = kernoid_codec::base64::hex::decode(fields[3]).unwrap();
            published.add(CertUsage::from(number(0)), Selector::from(number(1)), Matching::from(number(2)), &data);
        }
        assert_eq!(published.records, records);
        published
    }

    #[test]
    fn tlsa_records_are_right_when_others_accept_the_certificate() {
        let (key, chain) = key_and_chain();
        let (other, _) = key_and_chain();
        let (own, stale) = (dane::record_of_key(key.public_key_der()), dane::record_of_key(other.public_key_der()));
        let hex = |bytes: &[u8]| kernoid_codec::base64::hex::encode(bytes);
        assert_eq!(own, format!("3 1 1 {}", hex(&Sha256::digest(key.public_key_der()))));
        let status = |records: &[String]| {
            let checks = tlsa_checks("mail.firma.de", &chain, None, &zone(records));
            assert_eq!(checks.len(), 1);
            assert_eq!((checks[0].name.as_str(), &checks[0].expected), ("_25._tcp.mail.firma.de", &own));
            assert_eq!(checks[0].found, records);
            checks[0].status
        };
        assert_eq!(status(&[]), Status::Missing);
        assert_eq!(status(std::slice::from_ref(&own)), Status::Ok);
        assert_eq!(status(&[stale.clone(), own.clone()]), Status::Ok, "one that fits is enough");
        assert_eq!(status(std::slice::from_ref(&stale)), Status::Different);
        // Another form that fits; one that hides the right one, for a stronger digest counts; one SMTP cannot use.
        assert_eq!(status(&[format!("3 0 1 {}", hex(&Sha256::digest(&chain[0])))]), Status::Ok);
        let stronger = format!("3 1 2 {}", hex(&Sha512::digest(other.public_key_der())));
        assert_eq!(status(&[own.clone(), stronger]), Status::Different);
        assert_eq!(status(&[own.replacen('3', "1", 1)]), Status::Different);
        assert!(tlsa_checks("mail.firma.de", &[], None, &zone(&[])).is_empty(), "no certificate, nothing to publish");
    }

    #[test]
    fn the_record_of_the_next_key_is_checked_beside_the_one_in_use() {
        let (key, chain) = key_and_chain();
        let (next, _) = key_and_chain();
        let (own, following) = (dane::record_of_key(key.public_key_der()), dane::record_of_key(next.public_key_der()));
        let status = |records: &[String]| {
            let checks = tlsa_checks("mail.firma.de", &chain, Some(next.public_key_der()), &zone(records));
            assert_eq!([&checks[0].expected, &checks[1].expected], [&own, &following]);
            (checks[0].status, checks[1].status)
        };
        assert_eq!(status(&[]), (Status::Missing, Status::Missing));
        assert_eq!(status(std::slice::from_ref(&own)), (Status::Ok, Status::Missing));
        assert_eq!(status(&[own.clone(), following.clone()]), (Status::Ok, Status::Ok));
        assert_eq!(status(std::slice::from_ref(&following)), (Status::Different, Status::Ok), "too early");
        let stronger = format!("3 1 2 {}", kernoid_codec::base64::hex::encode(Sha512::digest(key.public_key_der())));
        assert_eq!(status(&[stronger, following.clone()]), (Status::Ok, Status::Different));
    }

    #[test]
    fn records_compare_by_content() {
        assert_eq!(words("v=spf1  MX -all"), words("v=spf1 mx -all"));
        assert_eq!(dkim_key("v=DKIM1; k=rsa; p=AB CD").as_deref(), Some("ABCD"));
        assert_eq!(dkim_key("v=DKIM1; k=rsa"), None);
    }
}
