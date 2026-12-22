// SPDX-License-Identifier: MIT
//! Markup – text annotated with tags or marks: kernoid's one implementation of each markup language it reads, each
//! behind a feature and written from its standard, without dependencies.
//!
//! - `html` – HTML as plain text ([`html`]): for showing, quoting, previewing and searching mail; nothing is run or
//!   loaded, and the work is linear on any input.
//! - `markdown` – CommonMark 0.31.2 to HTML that is safe to show by default, or to plain text ([`markdown`]);
//!   GitHub's tables, strikethrough, autolinks and task lists as options.
//! - `xml` – a strict XML reader ([`xml`]) for documents that come from others (WebDAV bodies, SAML messages), and
//!   `escape` to write text and attribute values.
//!
//! Data formats (JSON, YAML, TOML) are not markup and are not here.

#[cfg(any(test, fuzzing))]
pub mod fuzz;
#[cfg(feature = "html")]
pub mod html;
#[cfg(feature = "markdown")]
pub mod markdown;
#[cfg(feature = "xml")]
pub mod xml;
