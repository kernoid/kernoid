// SPDX-License-Identifier: AGPL-3.0-or-later
//! The arguments stay what scripts rely on: every command, option, default and variable is there and read the
//! same.

use super::Cli;

#[test]
fn the_arguments_stay() {
    let outline = include_str!("testdata/outline.txt");
    let differences = kernoid_base::cli::differences::<Cli>("kernoid", outline, include_str!("testdata/cases.txt"));
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

/// `cargo test -p kernoid -- --ignored print_the_outline --nocapture`, for `testdata/outline.txt`.
#[test]
#[ignore = "prints"]
fn print_the_outline() {
    print!("{}", kernoid_base::cli::program::<Cli>("kernoid").outline());
}
