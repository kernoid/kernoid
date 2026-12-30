// SPDX-License-Identifier: AGPL-3.0-or-later
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

#[cfg(feature = "ldap")]
/// An LDAP message, framed as a session reads it; what is read is written again. Names of entries.
pub fn ldap(data: &[u8]) {
    use bytes::BytesMut;
    use tokio_util::codec::Decoder;

    use crate::ldap::{proto, tree};
    let mut buffer = BytesMut::from(data);
    while let Ok(Some(message)) = proto::Codec.decode(&mut buffer) {
        proto::encode_message(&message, &mut Vec::new());
    }
    if let Ok(message) = proto::decode_message(data) {
        proto::encode_message(&message, &mut Vec::new());
    }
    let text = String::from_utf8_lossy(data);
    let _ = (tree::normalize(&text), tree::bind_login(&text), tree::escape(&text));
}

#[cfg(feature = "saml")]
/// What services and providers send in SAML: messages in either binding, metadata, the answer to a SOAP message.
pub fn saml(data: &[u8]) {
    use jiff::Timestamp;

    use crate::saml::{self, idp, send};
    let text = String::from_utf8_lossy(data);
    let now = Timestamp::UNIX_EPOCH;
    let message = |message: &saml::SloMessage| {
        let _ = (message.is_signed(), message.verify(&[]));
        let _ = idp::read_authn_request(&message.xml);
        let _ = saml::read_logout_request(&message.xml, "https://idp.example/slo", now);
        let _ = saml::read_logout_response(&message.xml, "https://idp.example/slo");
    };
    // As a query, as the field of a form, and as the XML itself.
    if let Ok(read) = saml::read_redirect(&text) {
        message(&read);
    }
    for encoded in [text.to_string(), kernoid_codec::base64::STANDARD.encode(data)] {
        if let Ok(read) = saml::read_post(Some(&encoded), None, None) {
            message(&read);
        }
    }
    let _ = idp::read_metadata(&text);
    let _ = send::read_soap_answer(&text, "_r", "https://sp.example", &[]);
    let _ = send::Step::from_text(&text);
}

#[allow(dead_code, reason = "without the features there is nothing to run")]
#[cfg(test)]
#[path = "../../../kit/smoke.rs"]
mod smoke;

#[cfg(all(test, feature = "ldap"))]
mod tests {
    use super::*;

    #[test]
    fn ldap_smoke() {
        smoke::run(
            &[
                // A bind, and a search with a filter.
                b"\x30\x1a\x02\x01\x01\x60\x15\x02\x01\x03\x04\x09cn=alice,\x80\x05secre",
                b"\x30\x36\x02\x01\x02\x63\x31\x04\x03o=x\x0a\x01\x02\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\x00\
                  \xa0\x15\xa3\x07\x04\x02cn\x04\x01a\xa2\x0a\x87\x08mail1234\x30\x04\x04\x02cn",
                b"uid=alice\\2c x,ou=People , o=0191",
            ],
            &[
                b"\x30\x80",
                b"\x30\x84\xff\xff\xff\xff",
                b"\x30\x84\x7f\xff\xff\xff",
                b"\xa2\x80",
                b"\xa0\x00",
                b"\xa2\x02",
                b"\xa1\x04",
                b"\x04\x00",
                b"\x02\x01\x00",
                b"\x87\x01a",
                b"\x00",
                b",",
                b"\\",
                b"\\2c",
                b"=",
                b"+",
                b" ",
                b"\xc3\xa4",
            ],
            ldap,
        );
    }
}

#[cfg(all(test, feature = "saml"))]
mod saml_tests {
    use super::*;

    #[test]
    fn saml_smoke() {
        smoke::run(
            &[
                br#"<p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="_q" Version="2.0" IssueInstant="1970-01-01T00:00:00Z" AssertionConsumerServiceIndex="1" IsPassive="true"><a:Issuer>s</a:Issuer><p:NameIDPolicy Format="x"/><p:RequestedAuthnContext Comparison="minimum"><a:AuthnContextClassRef>c</a:AuthnContextClassRef></p:RequestedAuthnContext></p:AuthnRequest>"#,
                br#"<p:LogoutRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="_q" Version="2.0" IssueInstant="1970-01-01T00:00:00Z" Destination="https://idp.example/slo"><a:Issuer>s</a:Issuer><a:NameID>n</a:NameID><p:SessionIndex>1</p:SessionIndex></p:LogoutRequest>"#,
                br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><p:LogoutResponse xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_r" ID="_a"><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status></p:LogoutResponse></s:Body></s:Envelope>"#,
                br#"<m:EntityDescriptor xmlns:m="urn:oasis:names:tc:SAML:2.0:metadata" entityID="s"><m:SPSSODescriptor WantAssertionsSigned="1"><m:NameIDFormat>x</m:NameIDFormat><m:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example/a" index="1"/><m:AttributeConsumingService index="0"><m:RequestedAttribute Name="mail"/></m:AttributeConsumingService></m:SPSSODescriptor></m:EntityDescriptor>"#,
                b"SAMLRequest=s8lIzcnJVyjPL8pJAQA%3D&RelayState=a&SigAlg=x&Signature=eA%3D%3D",
                br#"{"target":"https://sp.example","field":"SAMLResponse","message":"eA==","relay_state":null}"#,
            ],
            &[
                b"<!DOCTYPE a [<!ENTITY b \"c\">]>", b"&b;", b"&#0;", b"<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"/>",
                b"ID=\"_q\"", b"65536", b"-1", b"9999-12-31T23:59:60Z", b"-0001-01-01T00:00:00Z", b"xmlns:p=\"\"", b"<![CDATA[", b"<!--", b"<",
                b">", b"\"", b"%", b"&", b"=", b"\xef\xbb\xbf", b"\xc3\xa4",
            ],
            saml,
        );
    }
}
