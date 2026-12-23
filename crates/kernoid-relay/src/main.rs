// SPDX-License-Identifier: AGPL-3.0-or-later
//! The program `kernoid-relay`: a relay of end-to-end encrypted spaces by itself (`kernoid_relay::program`).

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    kernoid_relay::program::main("kernoid-relay", std::env::args_os().skip(1)).await
}
