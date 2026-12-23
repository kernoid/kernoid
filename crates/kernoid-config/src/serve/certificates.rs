// SPDX-License-Identifier: AGPL-3.0-or-later
//! Certificates from files that something else renews – a reverse proxy such as Caddy, or an ACME client: they are read
//! again whenever they change, so that a renewal takes effect without a restart. A file that cannot be read keeps the
//! certificate in use.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};

use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

/// How often the files are looked at.
const EVERY: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum CertificateError {
    #[error("cannot read {path}: {source}")]
    Read { path: String, source: std::io::Error },
    #[error("{0}")]
    Invalid(String),
}

/// A certificate chain and its key, both PEM, as rustls serves them.
pub fn read_certificate(certificate: &Path, key_file: &Path) -> Result<CertifiedKey, CertificateError> {
    let read = |path: &Path| {
        std::fs::read(path).map_err(|source| CertificateError::Read { path: path.display().to_string(), source })
    };
    let bad = |error: &dyn std::fmt::Display| CertificateError::Invalid(error.to_string());
    let chain = read(certificate)?;
    let chain = CertificateDer::pem_slice_iter(&chain).collect::<Result<Vec<_>, _>>().map_err(|e| bad(&e))?;
    if chain.is_empty() {
        return Err(CertificateError::Invalid(format!("no certificate in {}", certificate.display())));
    }
    let key = PrivateKeyDer::from_pem_slice(&read(key_file)?).map_err(|e| bad(&e))?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| bad(&e))?;
    let certified = CertifiedKey::new(chain, signer);
    // Half of a renewal, or the wrong file.
    if matches!(certified.keys_match(), Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch))) {
        return Err(CertificateError::Invalid(format!("{} is not the certificate's key", key_file.display())));
    }
    Ok(certified)
}

#[derive(Debug)]
pub struct FileCertificates {
    certificate: PathBuf,
    key: PathBuf,
    /// The certificate in use, and the newer of the two files' modification times it was read at.
    current: RwLock<(Arc<CertifiedKey>, Option<SystemTime>)>,
}

/// The later modification time of two files.
fn modified(certificate: &Path, key: &Path) -> Option<SystemTime> {
    let time = |path: &Path| std::fs::metadata(path).and_then(|meta| meta.modified()).ok();
    time(certificate).max(time(key))
}

impl FileCertificates {
    /// Reads the files; they must hold a certificate chain and its key now.
    pub fn load(certificate: &Path, key: &Path) -> Result<Self, CertificateError> {
        let read_at = modified(certificate, key);
        let current = Arc::new(read_certificate(certificate, key)?);
        Ok(Self { certificate: certificate.to_owned(), key: key.to_owned(), current: RwLock::new((current, read_at)) })
    }

    /// Reads the files again if they changed; whether the certificate in use changed.
    pub fn reload(&self) -> Result<bool, CertificateError> {
        let read_at = modified(&self.certificate, &self.key);
        if read_at == self.current.read().expect("not poisoned").1 {
            return Ok(false);
        }
        let certificate = Arc::new(read_certificate(&self.certificate, &self.key)?);
        *self.current.write().expect("not poisoned") = (certificate, read_at);
        Ok(true)
    }

    /// Looks at the files every minute until `shutdown`.
    pub async fn keep_fresh(self: Arc<Self>, shutdown: impl std::future::Future<Output = ()>) {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return,
                () = tokio::time::sleep(EVERY) => {}
            }
            let files = self.clone();
            match tokio::task::spawn_blocking(move || files.reload()).await {
                Ok(Ok(true)) => tracing::info!(certificate = %self.certificate.display(), "certificate reloaded"),
                Ok(Ok(false)) => {}
                // A renewal may be half written: the next look reads it whole.
                Ok(Err(error)) => tracing::warn!(%error, "reading the certificate failed; keeping the one in use"),
                Err(error) => tracing::warn!(%error, "reading the certificate failed"),
            }
        }
    }
}

impl ResolvesServerCert for FileCertificates {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().expect("not poisoned").0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_pair(directory: &Path, name: &str) -> String {
        use kernoid_crypt::pki::issue::{Algorithm, KeyPair, Params};
        let key = KeyPair::generate(Algorithm::EcdsaP256).unwrap();
        let certificate = Params::new([name]).self_signed(&key).unwrap();
        std::fs::write(directory.join("cert.pem"), certificate.pem()).unwrap();
        std::fs::write(directory.join("key.pem"), key.pkcs8_pem().as_bytes()).unwrap();
        certificate.pem()
    }

    #[test]
    fn files_are_read_again_when_they_change() {
        let directory = std::env::temp_dir().join(format!("kernoid-cert-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let (cert, key) = (directory.join("cert.pem"), directory.join("key.pem"));
        write_pair(&directory, "mail.one.example");
        let files = FileCertificates::load(&cert, &key).unwrap();
        let first = files.current.read().unwrap().0.cert[0].clone();
        assert!(!files.reload().unwrap(), "nothing changed");

        // A renewal: new files, a later time.
        std::thread::sleep(Duration::from_millis(1100));
        write_pair(&directory, "mail.two.example");
        assert!(files.reload().unwrap());
        assert_ne!(files.current.read().unwrap().0.cert[0], first);

        // A broken file keeps the certificate in use.
        std::thread::sleep(Duration::from_millis(1100));
        std::fs::write(&key, "not a key").unwrap();
        let in_use = files.current.read().unwrap().0.cert[0].clone();
        assert!(files.reload().is_err());
        assert_eq!(files.current.read().unwrap().0.cert[0], in_use);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
