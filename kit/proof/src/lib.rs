// SPDX-License-Identifier: MIT
//! Evidence packages and time stamps (kernoid's KPR 0015): a time a third party attests for a checkpoint or a head
//! (KPR 0013), and one file that carries signed events with everything needed to check them – offline, without
//! kernoid and without the keys of any space.
//!
//! - [`tsp`]: RFC 3161 time stamps with the profile of RFC 5816 – [`stamp`] asks a TSA through a [`Transport`] the
//!   caller gives and checks the reply; [`Timestamp::check`] checks a token later. The TSA is the operator's choice;
//!   none is preset.
//! - [`event`]: a time stamp kept with the log it dates, as an event of kind `kernoid_timestamp`.
//! - [`package`]: the evidence package (`.kproof`, canonical JSON) and its builder.
//! - [`verify`](fn@verify): the check of a package against what the verifier trusts, a pure function, and its
//!   [`Report`].
//!
//! The checks of certificates, CMS and OCSP under a time stamp are kernoid-crypt's ([`kernoid_crypt::pki`]: `x509`,
//! `cms`, `ocsp`); this crate adds RFC 3161 with RFC 5816 on top. Certificates, the times of the API ([`Time`]) and the
//! caller's [`Transport`] are kernoid-crypt's `pki` – taken from there, not re-exported here.
//!
//! [`Time`]: kernoid_crypt::pki::time::Time
//! [`Transport`]: kernoid_crypt::pki::Transport

pub mod event;
pub mod package;
pub mod tsp;
pub mod verify;

pub use event::{Stamp, TIMESTAMP, stamp_signed, target_hash, target_of};
pub use package::{FormatError, MAX_SIZE, MEDIA_TYPE, Package, PackageBuilder};
pub use tsp::{StampError, Timestamp, TokenError, Tsa, stamp};
pub use verify::{Fact, Failure, Lang, Need, Report, Trust, verify};
