// SPDX-License-Identifier: MIT
//! CBOR against the examples of RFC 8949, appendix A, and what the decoder refuses.

use kernoid_codec::cbor::{Invalid, Options, Value, decode, decode_prefix, decode_with, encode};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn int(value: i128) -> Value {
    Value::Int(value)
}

fn text(value: &str) -> Value {
    Value::Text(value.into())
}

/// Appendix A's items without floats or tags: WebAuthn's profile reads them, and they encode to the same bytes.
#[test]
fn the_rfcs_examples_both_ways() {
    let cases = [
        ("00", int(0)),
        ("01", int(1)),
        ("0a", int(10)),
        ("17", int(23)),
        ("1818", int(24)),
        ("1819", int(25)),
        ("1864", int(100)),
        ("1903e8", int(1000)),
        ("1a000f4240", int(1_000_000)),
        ("1b000000e8d4a51000", int(1_000_000_000_000)),
        ("1bffffffffffffffff", int(18_446_744_073_709_551_615)),
        ("3bffffffffffffffff", int(-18_446_744_073_709_551_616)),
        ("20", int(-1)),
        ("29", int(-10)),
        ("3863", int(-100)),
        ("3903e7", int(-1000)),
        ("f4", Value::Bool(false)),
        ("f5", Value::Bool(true)),
        ("f6", Value::Null),
        ("40", Value::Bytes(vec![])),
        ("4401020304", Value::Bytes(vec![1, 2, 3, 4])),
        ("60", text("")),
        ("6161", text("a")),
        ("6449455446", text("IETF")),
        ("62225c", text("\"\\")),
        ("62c3bc", text("ü")),
        ("63e6b0b4", text("水")),
        ("64f0908591", text("\u{10151}")),
        ("80", Value::Array(vec![])),
        ("83010203", Value::Array(vec![int(1), int(2), int(3)])),
        (
            "8301820203820405",
            Value::Array(vec![int(1), Value::Array(vec![int(2), int(3)]), Value::Array(vec![int(4), int(5)])]),
        ),
        ("98190102030405060708090a0b0c0d0e0f101112131415161718181819", Value::Array((1..=25).map(int).collect())),
        ("a0", Value::Map(vec![])),
        ("a201020304", Value::Map(vec![(int(1), int(2)), (int(3), int(4))])),
        ("a26161016162820203", Value::Map(vec![(text("a"), int(1)), (text("b"), Value::Array(vec![int(2), int(3)]))])),
        ("826161a161626163", Value::Array(vec![text("a"), Value::Map(vec![(text("b"), text("c"))])])),
        (
            "a56161614161626142616361436164614461656145",
            Value::Map(
                ["a", "b", "c", "d", "e"].iter().map(|key| (text(key), text(&key.to_ascii_uppercase()))).collect(),
            ),
        ),
    ];
    for (encoded, value) in cases {
        assert_eq!(decode(&hex(encoded)).unwrap(), value, "{encoded}");
        assert_eq!(decode_with(&hex(encoded), &Options::DETERMINISTIC).unwrap(), value, "{encoded}");
        assert_eq!(encode(&value).unwrap(), hex(encoded), "{encoded}");
    }
}

/// Appendix A's floats: read in every precision, written in the shortest that keeps the value.
#[test]
fn the_rfcs_floats() {
    let cases: [(&str, f64, &str); 25] = [
        ("f90000", 0.0, "f90000"),
        ("f98000", -0.0, "f98000"),
        ("f93c00", 1.0, "f93c00"),
        ("fb3ff199999999999a", 1.1, "fb3ff199999999999a"),
        ("f93e00", 1.5, "f93e00"),
        ("f97bff", 65504.0, "f97bff"),
        ("fa47c35000", 100000.0, "fa47c35000"),
        ("fa7f7fffff", 3.4028234663852886e+38, "fa7f7fffff"),
        ("fb7e37e43c8800759c", 1.0e+300, "fb7e37e43c8800759c"),
        ("f90001", 5.960464477539063e-8, "f90001"),
        ("f90400", 0.00006103515625, "f90400"),
        ("f9c400", -4.0, "f9c400"),
        ("fbc010666666666666", -4.1, "fbc010666666666666"),
        ("f97c00", f64::INFINITY, "f97c00"),
        ("f97e00", f64::NAN, "f97e00"),
        ("f9fc00", f64::NEG_INFINITY, "f9fc00"),
        ("fa7f800000", f64::INFINITY, "f97c00"),
        ("fa7fc00000", f64::NAN, "f97e00"),
        ("faff800000", f64::NEG_INFINITY, "f9fc00"),
        ("fb7ff0000000000000", f64::INFINITY, "f97c00"),
        ("fb7ff8000000000000", f64::NAN, "f97e00"),
        ("fbfff0000000000000", f64::NEG_INFINITY, "f9fc00"),
        // Not in the appendix: a value of single precision written as double, and the smallest normal half.
        ("fb3ff8000000000000", 1.5, "f93e00"),
        ("fa38800000", 0.00006103515625, "f90400"),
        ("fa33800000", 5.960464477539063e-8, "f90001"),
    ];
    for (encoded, float, shortest) in cases {
        let Value::Float(read) = decode_with(&hex(encoded), &Options::ALL).unwrap() else { panic!("{encoded}") };
        assert!(
            read == float && read.is_sign_negative() == float.is_sign_negative() || read.is_nan() && float.is_nan()
        );
        assert_eq!(encode(&Value::Float(float)).unwrap(), hex(shortest), "{encoded}");
        let deterministic = decode_with(&hex(encoded), &Options::DETERMINISTIC);
        if encoded == shortest {
            assert!(deterministic.is_ok(), "{encoded}");
        } else {
            assert_eq!(deterministic, Err(Invalid("not the shortest float")), "{encoded}");
        }
        assert_eq!(decode(&hex(encoded)), Err(Invalid("floats are not used here")), "{encoded}");
    }
    // Between half precision's values: single precision.
    assert_eq!(encode(&Value::Float(65505.0)).unwrap(), hex("fa477fe100"));
    assert_eq!(encode(&Value::Float(1.0 / 3.0)).unwrap()[0], 0xfb);
}

/// Appendix A's tags (the bignums 2 and 3 stay tags: kernoid does not read them as numbers).
#[test]
fn the_rfcs_tags() {
    let cases = [
        ("c249010000000000000000", Value::Tag(2, Box::new(Value::Bytes(hex("010000000000000000"))))),
        ("c349010000000000000000", Value::Tag(3, Box::new(Value::Bytes(hex("010000000000000000"))))),
        ("c074323031332d30332d32315432303a30343a30305a", Value::Tag(0, Box::new(text("2013-03-21T20:04:00Z")))),
        ("c11a514b67b0", Value::Tag(1, Box::new(int(1_363_896_240)))),
        ("c1fb41d452d9ec200000", Value::Tag(1, Box::new(Value::Float(1_363_896_240.5)))),
        ("d74401020304", Value::Tag(23, Box::new(Value::Bytes(vec![1, 2, 3, 4])))),
        ("d818456449455446", Value::Tag(24, Box::new(Value::Bytes(hex("6449455446"))))),
        (
            "d82076687474703a2f2f7777772e6578616d706c652e636f6d",
            Value::Tag(32, Box::new(text("http://www.example.com"))),
        ),
    ];
    for (encoded, value) in cases {
        assert_eq!(decode_with(&hex(encoded), &Options::DETERMINISTIC).unwrap(), value, "{encoded}");
        assert_eq!(encode(&value).unwrap(), hex(encoded), "{encoded}");
        assert_eq!(decode(&hex(encoded)), Err(Invalid("tags are not used here")), "{encoded}");
    }
}

#[test]
fn maps_are_written_in_the_order_of_their_keys() {
    // COSE's labels as an authenticator lists them: 1, 3, -1, -2 – sorted by their encodings 01, 03, 20, 21.
    let key = Value::Map(vec![(int(-2), int(0)), (int(3), int(-7)), (int(-1), int(1)), (int(1), int(2))]);
    assert_eq!(encode(&key).unwrap(), hex("a40102032620012100"));
    // Shorter keys first (RFC 8949, 4.2.1: bytewise order of the encodings).
    let map = Value::Map(vec![(text("aa"), int(1)), (int(100), int(2)), (text("b"), int(3))]);
    assert_eq!(encode(&map).unwrap(), hex("a318640261620362616101"));
    let twice = Value::Map(vec![(int(1), int(1)), (int(1), int(2))]);
    assert_eq!(encode(&twice), Err(Invalid("a key twice in a map")));
    assert_eq!(encode(&int(1 << 64)), Err(Invalid("an integer beyond 64 bits")));
    assert_eq!(encode(&int(-(1 << 64) - 1)), Err(Invalid("an integer beyond 64 bits")));
}

#[test]
fn refuses_what_is_malformed_or_not_allowed() {
    for (encoded, why) in [
        // Appendix A's indefinite lengths.
        ("5f42010243030405ff", "indefinite length"),
        ("7f657374726561646d696e67ff", "indefinite length"),
        ("9fff", "indefinite length"),
        ("9f018202039f0405ffff", "indefinite length"),
        ("bf61610161629f0203ffff", "indefinite length"),
        // Appendix A's simple values besides false, true and null.
        ("f7", "simple values other than false, true and null are not used here"),
        ("f0", "simple values other than false, true and null are not used here"),
        ("f8ff", "reserved additional information"),
        ("f818", "reserved additional information"),
        ("c11a514b67b0", "tags are not used here"),
        ("f93c00", "floats are not used here"),
        ("1c", "reserved additional information"),
        ("5d", "reserved additional information"),
        ("44010203", "longer than the input"),
        ("9bffffffffffffffff", "longer than the input"),
        ("a2010201", "a key twice in a map"),
        ("62c328", "text is not UTF-8"),
        ("0000", "bytes after the item"),
        ("19", "truncated"),
        ("1b00", "truncated"),
        ("", "truncated"),
    ] {
        assert_eq!(decode(&hex(encoded)), Err(Invalid(why)), "{encoded}");
    }
    let deep = [vec![0x81; 17], vec![0x00]].concat();
    assert_eq!(decode(&deep), Err(Invalid("nested too deep")));
    assert!(decode(&[vec![0x81; 16], vec![0x00]].concat()).is_ok());
    let deep_tags = [vec![0xc1; 40], vec![0x00]].concat();
    assert_eq!(decode_with(&deep_tags, &Options::ALL), Err(Invalid("nested too deep")));
    let (value, used) = decode_prefix(&hex("0102")).unwrap();
    assert_eq!((value, used), (int(1), 1));
}

#[test]
fn the_deterministic_profile_refuses_other_encodings() {
    for (encoded, why) in [
        ("1817", "not the shortest head"),
        ("190017", "not the shortest head"),
        ("1a0000ffff", "not the shortest head"),
        ("1b00000000ffffffff", "not the shortest head"),
        ("5801ff", "not the shortest head"),
        ("a203040102", "map keys out of order"),
        ("a2616201616102", "map keys out of order"),
        ("a2616101616102", "a key twice in a map"),
        ("d9001700", "not the shortest head"),
    ] {
        assert_eq!(decode_with(&hex(encoded), &Options::DETERMINISTIC), Err(Invalid(why)), "{encoded}");
        // Other profiles read them.
        if why != "a key twice in a map" {
            assert!(decode_with(&hex(encoded), &Options::ALL).is_ok(), "{encoded}");
        }
    }
}

/// A head may announce as many elements as there are bytes left, at every level: memory for them all is not set aside,
/// and looking for a key twice does not compare each with each.
#[test]
fn large_maps_and_announcements_take_what_the_input_takes() {
    let count = 200_000u32;
    let mut map = vec![0xba];
    map.extend(count.to_be_bytes());
    for key in 0..count {
        map.push(0x1a);
        map.extend(key.to_be_bytes());
        map.push(0);
    }
    let started = std::time::Instant::now();
    assert!(decode_with(&map, &Options::ALL).is_ok());
    let twice = map.len() - 6;
    map[twice + 1..twice + 5].copy_from_slice(&[0; 4]);
    assert_eq!(decode_with(&map, &Options::ALL), Err(Invalid("a key twice in a map")));
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());

    let announced = [0x9a, 0, 0x10, 0, 0].repeat(1 << 18);
    assert!(decode_with(&announced, &Options::ALL).is_err());
}
