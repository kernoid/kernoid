// SPDX-License-Identifier: AGPL-3.0-or-later
//! The arguments stay what scripts rely on: every command, option, default and variable of 0.9.0 is there and read the
//! same. Cases whose command got a new option or an argument that may now be left out carry it since.

use super::Cli;

#[test]
fn reads_what_0_9_0_did() {
    let outline = include_str!("testdata/outline.txt");
    let differences =
        kernoid_base::cli::differences::<Cli>("kernoid", outline, include_str!("testdata/cases-0.9.0.txt"));
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// `cargo test -p kernoid -- --ignored print_the_outline --nocapture`, for `testdata/outline.txt`.
#[test]
#[ignore = "prints"]
fn print_the_outline() {
    print!("{}", kernoid_base::cli::program::<Cli>("kernoid").outline());
}
