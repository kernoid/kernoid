// SPDX-License-Identifier: MIT
//! What goes wrong with a request.

use std::fmt;

/// Why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// The request cannot be sent as it is: its URL, a header, a body that does not have the length it was said to.
    Request,
    /// The target may not be reached by this client: not HTTPS, or not a public address.
    Refused,
    /// The name was not found, or no address of it (or the proxy) took the connection.
    Connect,
    /// The TLS handshake failed – the certificate, most often.
    Tls,
    /// A time limit passed.
    Timeout,
    /// The connection broke while the request or the answer was on its way.
    Io,
    /// The answer is not HTTP/1.1 as RFC 9112 has it, or broke off before its end.
    Protocol,
    /// A redirect that is not followed: too many, to plain HTTP, or with a body to another origin.
    Redirect,
    /// The answer is longer than the caller takes.
    TooLarge,
    /// The answer's body is not what it was read as (JSON, UTF-8).
    Decode,
    /// The answer's status is an error ([`Response::error_for_status`](crate::Response::error_for_status)).
    Status,
}

/// A failed request. Its text names the origin the request went to, never the path or the query, which may be secrets.
#[derive(Clone)]
pub struct Error {
    kind: Kind,
    origin: Option<Box<str>>,
    message: Box<str>,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn new(kind: Kind, message: impl Into<String>) -> Self {
        Error { kind, origin: None, message: message.into().into() }
    }

    /// The error with the origin it happened at, unless it has one.
    pub(crate) fn at(mut self, origin: &str) -> Self {
        self.origin.get_or_insert_with(|| origin.into());
        self
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Whether the request was never sent because it, or its target, is not allowed – trying again does not help.
    pub fn is_request(&self) -> bool {
        matches!(self.kind, Kind::Request | Kind::Refused)
    }

    pub fn is_timeout(&self) -> bool {
        self.kind == Kind::Timeout
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.origin {
            Some(origin) => write!(f, "{origin}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}({self})", self.kind)
    }
}

impl std::error::Error for Error {}
