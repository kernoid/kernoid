// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

use crate::proto::{
    headers,
    schema::request::{LockInfo, MkCol, PropFind, PropertyUpdate, Report},
    xml,
};

/// A request's body, read as every request there is, and its headers.
pub fn requests(data: &[u8]) {
    if let Ok(element) = xml::parse(data) {
        let _ = (element.text(), element.inner_xml());
    }
    let _ = (PropFind::parse(data), PropertyUpdate::parse(data), MkCol::parse(data));
    let _ = (LockInfo::parse(data), Report::parse(data));
    headers::fuzz(&String::from_utf8_lossy(data));
}

#[cfg(test)]
#[path = "../../../kit/smoke.rs"]
mod smoke;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_smoke() {
        smoke::run(
            &[
                b"<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/>\
                  <C:calendar-data><C:expand start=\"20260101T000000Z\" end=\"20270101T000000Z\"/></C:calendar-data></D:prop><C:filter>\
                  <C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:time-range start=\"20260101T000000Z\"/>\
                  <C:prop-filter name=\"UID\"><C:text-match collation=\"i;octet\">1</C:text-match></C:prop-filter></C:comp-filter>\
                  </C:comp-filter></C:filter></C:calendar-query>",
                b"<propertyupdate xmlns=\"DAV:\"><set><prop><displayname>x</displayname><a xmlns=\"y\"><b c=\"d\"/></a></prop></set>\
                  <remove><prop><z/></prop></remove></propertyupdate>",
                b"</a/b> (<urn:uuid:1> [\"etag\"]) (Not <urn:uuid:2>) <http://h/c>(<urn:uuid:3>)",
                b"<propfind xmlns=\"DAV:\"><allprop/><include><getetag/></include></propfind>",
            ],
            &[
                b"(", b")", b"Not ", b"[", b"]", b"<a>", b"</a>", b"<a/>", b"<C:comp-filter name=\"A\">", b"<b xmlns=\"q\">", b" x=\"y\"", b"&amp;", b"&#13;", b"<![CDATA[", b"]]>", b"<!--",
                b"-->", b"<!DOCTYPE a>", b"text", b"\r", b"\"", b"\xc3\xa4",
            ],
            requests,
        );
    }
}
