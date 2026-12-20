// SPDX-License-Identifier: MIT
//! Markup languages, kernoid's own, each a feature:
//!
//! - [`markdown`] (feature `markdown`): CommonMark 0.31.2 to HTML that is safe to show by default, or to plain text;
//!   GitHub's tables, strikethrough, autolinks and task lists as options.

#[cfg(feature = "markdown")]
pub mod markdown;
