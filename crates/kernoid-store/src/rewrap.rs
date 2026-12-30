// SPDX-License-Identifier: AGPL-3.0-or-later
//! Everything sealed under the main key, and sealing it again after the main key changed (KPR 0001, 6).
//!
//! What the main key seals has a [`Purpose`], and nothing is sealed without naming one ([`MainKeys::seal_secret`]).
//! Whoever keeps something sealed offers the [`Place`] it lies in; `kernoid_server::rewrap` lists the places of all
//! purposes with a `match` that does not compile while one is missing. `kernoid keys status` counts what lies there,
//! `kernoid keys rewrap` seals it again.

use futures_util::future::BoxFuture;

use crate::{crypto::SealError, keys::MainKeys};

macro_rules! purposes {
    ($($(#[$doc:meta])* $name:ident($text:literal) = $prefix:literal,)*) => {
        /// What is sealed under the main key.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Purpose { $($(#[$doc])* $name,)* }

        impl Purpose {
            pub const ALL: &'static [Purpose] = &[$(Purpose::$name,)*];

            /// How the context of everything sealed for it begins: no other purpose's does.
            pub(crate) const fn prefix(self) -> &'static [u8] {
                match self { $(Purpose::$name => $prefix,)* }
            }

            /// Its name for operators.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Purpose::$name => $text,)* }
            }
        }
    };
}

purposes! {
    /// The keys of tenants, which seal their content.
    TenantKey("tenant keys") = b"kernoid/tenant-key/v1",
    /// The secrets webhooks are signed with.
    Webhook("webhook secrets") = b"webhook:",
    /// The secrets of authenticator apps.
    Totp("TOTP secrets") = b"kernoid/totp/v1/",
    /// The keys instances sign tokens with.
    SigningKey("signing keys") = b"kernoid/signing-key/v1/",
    /// The keys instances sign and decrypt SAML with.
    SamlKey("SAML keys") = b"kernoid/saml-sp-key/v1/",
    /// The client secrets of identity providers.
    ProviderSecret("identity provider secrets") = b"kernoid identity provider secret ",
    /// What kernoid logs in with at connected services.
    ScimTarget("secrets of connected services") = b"kernoid connected service ",
    /// The keys instances sign digital credentials and requests for them with.
    CredentialKey("digital credential keys") = b"kernoid/credential-key/v1/",
    /// The keys and results of presentations of digital credentials, for minutes.
    CredentialTransaction("presentations under way") = b"kernoid/credential-transaction/v1/",
    /// The keys mail domains sign with.
    DkimKey("DKIM keys") = b"kernoid/dkim-key/v1/",
    /// The keys of TLS certificates.
    TlsKey("TLS keys") = b"kernoid/tls-key/v1/",
    /// The accounts at certificate authorities.
    AcmeAccount("ACME accounts") = b"kernoid/acme-account/v1/",
    /// The keys instances sign Web Push with.
    WebPushKey("Web Push keys") = b"kernoid web push key ",
    /// Notices to somebody without a tenant.
    Notice("notifications without a tenant") = b"notify/",
    /// The secrets of instances for keyed hashes.
    PrivacySecret("privacy secrets") = b"kernoid privacy secret v1\0",
    /// The lists of erased subjects in object storage.
    ErasedList("lists of erased subjects") = b"tenants/",
    /// The keys of subjects in a program without kernoid; in kernoid, tenant keys seal them.
    SubjectKey("subject keys") = b"kernoid subject key v1\0",
    /// What privacy stores outside the database in a program without kernoid.
    PrivacyObject("privacy objects") = b"kernoid privacy object v1\0",
}

#[derive(Debug, thiserror::Error)]
pub enum RewrapError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Crypto(#[from] SealError),
    #[error("{0}")]
    Other(String),
}

impl RewrapError {
    pub fn other(error: impl std::fmt::Display) -> Self {
        Self::Other(error.to_string())
    }
}

/// What lies in a place, by the main key that sealed it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub current: u64,
    pub previous: u64,
    /// No configured main key opens it.
    pub unknown: u64,
    /// Of `current`, what was sealed again just now.
    pub again: u64,
}

impl std::ops::AddAssign for Tally {
    fn add_assign(&mut self, other: Self) {
        self.current += other.current;
        self.previous += other.previous;
        self.unknown += other.unknown;
        self.again += other.again;
    }
}

/// Something sealed, as it was read; `key` finds it again.
#[derive(Debug, Clone)]
pub struct Sealed<K> {
    pub key: K,
    pub context: Vec<u8>,
    pub sealed: Vec<u8>,
}

/// The same secret sealed again: `new` goes where `old` is – and nowhere if something else is there by now.
#[derive(Debug, Clone)]
pub struct Again<K> {
    pub key: K,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
}

type Run = dyn Fn(MainKeys, bool) -> BoxFuture<'static, Result<Tally, RewrapError>> + Send + Sync;

/// Where things sealed for one purpose lie.
pub struct Place {
    purpose: Purpose,
    run: Box<Run>,
}

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Place").field(&self.purpose).finish()
    }
}

impl Place {
    /// Rows of a table: `read` gives all of them, `replace` puts one back sealed again and tells how many rows it changed.
    /// Both get `db`, a pool or whatever else reaches the table.
    pub fn rows<D, K, R, RF, W, WF>(db: &D, purpose: Purpose, read: R, replace: W) -> Self
    where
        D: Clone + Send + Sync + 'static,
        K: Send + 'static,
        R: Fn(D) -> RF + Clone + Send + Sync + 'static,
        RF: Future<Output = Result<Vec<Sealed<K>>, RewrapError>> + Send + 'static,
        W: Fn(D, Again<K>) -> WF + Clone + Send + Sync + 'static,
        WF: Future<Output = Result<u64, RewrapError>> + Send + 'static,
    {
        let db = db.clone();
        Self::new(purpose, move |main, again| {
            let (db, read, replace) = (db.clone(), read.clone(), replace.clone());
            async move {
                let mut tally = Tally::default();
                for Sealed { key, context, sealed } in read(db.clone()).await? {
                    match main.open_secret(&context, &sealed) {
                        Ok((_, false)) => tally.current += 1,
                        Ok((secret, true)) if again => {
                            let new = main.seal_secret(purpose, &context, &secret)?;
                            // Changed or removed meanwhile, it is not this one any more: counting again finds it.
                            let replaced = replace(db.clone(), Again { key, old: sealed, new }).await?;
                            tally.current += replaced;
                            tally.again += replaced;
                        }
                        Ok((_, true)) => tally.previous += 1,
                        Err(_) => tally.unknown += 1,
                    }
                }
                Ok(tally)
            }
        })
    }

    /// Any other place: `run` counts what lies there and, asked to, seals again what a previous main key sealed.
    pub fn new<F, FF>(purpose: Purpose, run: F) -> Self
    where
        F: Fn(MainKeys, bool) -> FF + Send + Sync + 'static,
        FF: Future<Output = Result<Tally, RewrapError>> + Send + 'static,
    {
        Self { purpose, run: Box::new(move |main, again| Box::pin(run(main, again))) }
    }

    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// Counts what lies here by the main key that sealed it.
    pub async fn count(&self, main: &MainKeys) -> Result<Tally, RewrapError> {
        (self.run)(main.clone(), false).await
    }

    /// Seals what a previous main key sealed again with the current one. What no configured key opens stays as it is and
    /// is counted.
    pub async fn seal_again(&self, main: &MainKeys) -> Result<Tally, RewrapError> {
        (self.run)(main.clone(), true).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_purpose_can_pass_for_another() {
        for (n, one) in Purpose::ALL.iter().enumerate() {
            for other in &Purpose::ALL[n + 1..] {
                let (one, other) = (one.prefix(), other.prefix());
                assert!(!one.starts_with(other) && !other.starts_with(one));
            }
        }
    }
}
