// SPDX-License-Identifier: AGPL-3.0-or-later
//! Errors of kernoid's programs (`kernoid`, `kernoid-runner`, `kernoid-operator`): any error, with context added on
//! its way up – what a program prints when it stops. Libraries keep their own error types.
//!
//! - `{}` shows the outermost message, `{:#}` the whole chain joined by `: `.
//! - `{:?}` – what `main` prints when it returns an error – shows the message and, below `Caused by:`, the chain.
//!
//! ```
//! use kernoid_config::error::{Context, Error};
//!
//! fn port(text: &str) -> Result<u16, Error> {
//!     let port: u16 = text.parse().context("the port")?;
//!     kernoid_config::ensure!(port != 0, "the port is 0");
//!     Ok(port)
//! }
//! assert_eq!(format!("{:#}", port("x").unwrap_err()), "the port: invalid digit found in string");
//! assert_eq!(port("0").unwrap_err().to_string(), "the port is 0");
//! ```

use std::fmt::{self, Debug, Display};

/// A program's result.
pub type Result<T, E = Error> = std::result::Result<T, E>;

type Boxed = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Any error, with the chain of its causes. It is not a [`std::error::Error`] itself, so that every one converts into
/// it with `?`.
pub struct Error(Boxed);

impl Error {
    /// An error of a message alone.
    pub fn msg(message: impl Display) -> Self {
        Self(Box::new(Message(message.to_string())))
    }

    /// The error with `context` around it: `context` is shown first, the error becomes its cause.
    pub fn context(self, context: impl Display) -> Self {
        Self(Box::new(WithContext { context: context.to_string(), source: self.0 }))
    }

    /// The error and its causes, the outermost first.
    pub fn chain(&self) -> impl Iterator<Item = &(dyn std::error::Error + 'static)> {
        let first: &(dyn std::error::Error + 'static) = &*self.0;
        std::iter::successors(Some(first), |error| error.source())
    }
}

impl<E: std::error::Error + Send + Sync + 'static> From<E> for Error {
    fn from(error: E) -> Self {
        Self(Box::new(error))
    }
}

impl From<Error> for Box<dyn std::error::Error + Send + Sync + 'static> {
    fn from(error: Error) -> Self {
        error.0
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            for (n, error) in self.chain().enumerate() {
                if n > 0 {
                    f.write_str(": ")?;
                }
                write!(f, "{error}")?;
            }
            Ok(())
        } else {
            write!(f, "{}", self.0)
        }
    }
}

impl Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)?;
        let causes: Vec<_> = self.chain().skip(1).collect();
        if causes.is_empty() {
            return Ok(());
        }
        f.write_str("\n\nCaused by:")?;
        for (n, cause) in causes.iter().enumerate() {
            let text = cause.to_string();
            let mut lines = text.lines();
            if causes.len() > 1 {
                write!(f, "\n{n:>5}: {}", lines.next().unwrap_or_default())?;
                for line in lines {
                    write!(f, "\n       {line}")?;
                }
            } else {
                write!(f, "\n    {}", lines.next().unwrap_or_default())?;
                for line in lines {
                    write!(f, "\n    {line}")?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Message(String);

impl Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Message {}

#[derive(Debug)]
struct WithContext {
    context: String,
    source: Boxed,
}

impl Display for WithContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.context)
    }
}

impl std::error::Error for WithContext {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.source)
    }
}

mod sealed {
    pub trait Cause {
        fn into_error(self) -> super::Error;
    }

    impl<E: std::error::Error + Send + Sync + 'static> Cause for E {
        fn into_error(self) -> super::Error {
            super::Error::from(self)
        }
    }

    impl Cause for super::Error {
        fn into_error(self) -> super::Error {
            self
        }
    }
}

/// Context on a failed result or a missing value.
pub trait Context<T> {
    /// The error – or, for an `Option`, the absence – with `context` around it.
    fn context(self, context: impl Display) -> Result<T>;

    /// Like [`Context::context`], the context made only on failure.
    fn with_context<C: Display>(self, context: impl FnOnce() -> C) -> Result<T>;
}

impl<T, E: sealed::Cause> Context<T> for std::result::Result<T, E> {
    fn context(self, context: impl Display) -> Result<T> {
        self.map_err(|error| error.into_error().context(context))
    }

    fn with_context<C: Display>(self, context: impl FnOnce() -> C) -> Result<T> {
        self.map_err(|error| error.into_error().context(context()))
    }
}

impl<T> Context<T> for Option<T> {
    fn context(self, context: impl Display) -> Result<T> {
        self.ok_or_else(|| Error::msg(context))
    }

    fn with_context<C: Display>(self, context: impl FnOnce() -> C) -> Result<T> {
        self.ok_or_else(|| Error::msg(context()))
    }
}

/// An [`Error`] of a formatted message.
#[macro_export]
macro_rules! format_err {
    ($($message:tt)+) => {
        $crate::error::Error::msg(::std::format!($($message)+))
    };
}

/// Returns an [`Error`] of a formatted message.
#[macro_export]
macro_rules! bail {
    ($($message:tt)+) => {
        return ::std::result::Result::Err($crate::format_err!($($message)+).into())
    };
}

/// Returns an [`Error`] of a formatted message unless the condition holds.
#[macro_export]
macro_rules! ensure {
    ($condition:expr, $($message:tt)+) => {
        if !$condition {
            $crate::bail!($($message)+);
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Low;
    impl Display for Low {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("the disk is full")
        }
    }
    impl std::error::Error for Low {}

    fn failing() -> Result<()> {
        Err(Low)?
    }

    #[test]
    fn context_wraps_and_the_chain_shows_in_every_form() {
        let error = failing().context("writing the file").context("saving").unwrap_err();
        assert_eq!(error.to_string(), "saving");
        assert_eq!(format!("{error:#}"), "saving: writing the file: the disk is full");
        assert_eq!(format!("{error:?}"), "saving\n\nCaused by:\n    0: writing the file\n    1: the disk is full");
        let one = failing().context("writing the file").unwrap_err();
        assert_eq!(format!("{one:?}"), "writing the file\n\nCaused by:\n    the disk is full");
        assert_eq!(format!("{:?}", Error::msg("alone")), "alone");
        assert_eq!(error.chain().count(), 3);
    }

    #[test]
    fn options_macros_and_conversions() {
        assert_eq!(None::<u8>.context("no such instance").unwrap_err().to_string(), "no such instance");
        assert_eq!(Some(3).context("unused").unwrap(), 3);
        let lazy: Result<u8> = Err(Low).with_context(|| format!("step {}", 2));
        assert_eq!(format!("{:#}", lazy.unwrap_err()), "step 2: the disk is full");
        fn checks(value: u8) -> Result<u8> {
            crate::ensure!(value < 10, "{value} is too large");
            if value == 5 {
                crate::bail!("not {value}");
            }
            Ok(value)
        }
        assert_eq!(checks(12).unwrap_err().to_string(), "12 is too large");
        assert_eq!(checks(5).unwrap_err().to_string(), "not 5");
        assert_eq!(crate::format_err!("x{}", 1).to_string(), "x1");
        let boxed: Box<dyn std::error::Error + Send + Sync> = failing().context("outer").unwrap_err().into();
        assert_eq!(boxed.source().unwrap().to_string(), "the disk is full");
    }
}
