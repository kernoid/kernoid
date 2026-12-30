// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

/// A filter or a PATCH path of a directory.
pub fn scim(data: &[u8]) {
    crate::scim::fuzz(&String::from_utf8_lossy(data));
}

#[cfg(test)]
#[path = "../../../kit/smoke.rs"]
mod smoke;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scim_smoke() {
        smoke::run(
            &[
                b"userType eq \"Employee\" and (emails co \"example.com\" or not (emails.value ew \"b.de\"))",
                b"emails[type eq \"work\" and value co \"@b.de\"].value eq \"a\\u00e4\"",
                b"urn:ietf:params:scim:schemas:core:2.0:User:userName sw \"J\" or meta.created gt \"2011-05-13T04:42:34Z\"",
                b"members[value eq \"1\"].display",
                b"name.familyName",
            ],
            &[
                b"(", b")", b"[", b"]", b"\"", b"\\", b".", b":", b" ", b"not (", b" and ", b" or ", b" pr", b" eq ", b"a pr and ",
                b"value eq \"1\"", b"members[", b"null", b"-1e5", b"$ref", b"\xc3\xa4", b"\xf0\x9f\x98\x80",
            ],
            scim,
        );
    }
}
