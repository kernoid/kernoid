// SPDX-License-Identifier: MIT
//! Evidence packages and time stamps (kernoid's RFC 0015): a time a third party attests for a checkpoint or a head
//! (RFC 0013), and one file that carries signed events with everything needed to check them – offline, without
//! kernoid and without the keys of any space.
//!
//! - [`tsp`]: RFC 3161 time stamps with the profile of RFC 5816 – [`stamp`] asks a TSA through a [`Transport`] the
//!   caller gives and checks the reply; [`Timestamp::check`] checks a token later. The TSA is the operator's choice;
//!   none is preset.
//! - [`event`]: a time stamp kept with the log it dates, as an event of kind `kernoid_timestamp`.
//! - [`package`]: the evidence package (`.kproof`, canonical JSON) and its builder.
//! - [`verify`](fn@verify): the check of a package against what the verifier trusts, a pure function, and its
//!   [`Report`].
//! - [`der`], [`x509`], [`cms`], [`ocsp`]: kernoid's own DER, X.509, CMS and OCSP – only what a time stamp needs,
//!   written from X.690, RFC 5280, RFC 5652, RFC 3161, RFC 5816, RFC 5035, RFC 6960 and RFC 8954; signatures and hashes through aws-lc-rs.

pub mod cms;
pub mod der;
pub mod event;
pub mod ocsp;
pub mod package;
pub mod time;
pub mod tsp;
pub mod verify;
pub mod x509;

pub use event::{Stamp, TIMESTAMP, stamp_signed, target_hash, target_of};
pub use package::{FormatError, MAX_SIZE, MEDIA_TYPE, Package, PackageBuilder};
pub use time::Time;
pub use tsp::{StampError, Timestamp, TokenError, Transport, TransportError, Tsa, stamp};
pub use verify::{Fact, Failure, Lang, Need, Report, Trust, verify};
pub use x509::Certificate;
