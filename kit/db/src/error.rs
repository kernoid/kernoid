// SPDX-License-Identifier: MIT
//! What can go wrong, the same for every database.

/// Why an operation failed. After any of these a transaction can only be rolled back.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Another transaction was in the way: nothing was done, the same again may go through
    /// ([`crate::transaction!`] does it).
    #[error("another transaction was in the way; try again")]
    Again,
    /// A unique index has an object with these values already.
    #[error("an object with the same values of a unique index is there already")]
    Taken,
    /// The object belongs to one that is not there.
    #[error("the object belongs to one that is not there")]
    NoOwner,
    /// A value no adapter keeps, or a statement the declaration does not allow – a mistake of the caller.
    #[error("{0}")]
    Invalid(String),
    /// The database's tables are not those the part declares: its migrations have not run, or something else is there.
    #[error("the database does not fit: {0}")]
    Schema(String),
    /// The adapter cannot do what is asked.
    #[error("{0}")]
    Unsupported(String),
    /// The database, or the way to it.
    #[error("the database: {0}")]
    Database(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl Error {
    /// An error of the database's driver.
    pub fn database(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
        Error::Database(error.into())
    }
}

/// An error that may say "again": what [`crate::transaction!`] asks of the errors of a part.
pub trait Retry {
    /// Whether the transaction failed only because another was in the way.
    fn is_again(&self) -> bool;
}

impl Retry for Error {
    fn is_again(&self) -> bool {
        matches!(self, Error::Again)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
