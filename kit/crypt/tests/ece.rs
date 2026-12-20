// SPDX-License-Identifier: MIT
//! Web Push's message encryption (`kernoid_crypt::ece`) against the examples of RFC 8188 and RFC 8291, both
//! directions, and what it refuses.

use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kernoid_crypt::ece::{self, EcdhKey, EceError, aes128gcm};

fn b64(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text.replace(' ', "")).unwrap()
}

const WATERMELON: &[u8] = b"When I grow up, I want to be a watermelon";

/// RFC 8291, Appendix A: the keys, salt and secret of the example.
struct Example {
    server: EcdhKey,
    device: EcdhKey,
    salt: [u8; 16],
    auth: Vec<u8>,
}

fn example() -> Example {
    let server = EcdhKey::from_private(&b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")).unwrap();
    assert_eq!(
        server.public_key(),
        b64("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
    );
    let device = EcdhKey::from_private(&b64("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94")).unwrap();
    assert_eq!(
        device.public_key(),
        b64("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")
    );
    Example {
        server,
        device,
        salt: b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap(),
        auth: b64("BTBZMqHH6r4Tts7J_aSIgg"),
    }
}

/// RFC 8291, Section 5: the push message of the example (header and ciphertext of Appendix A).
fn example_message() -> Vec<u8> {
    let mut message = b64(concat!(
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml",
        "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
    ));
    message.extend(b64("8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"));
    message
}

#[test]
fn encrypts_as_rfc_8291s_example() {
    let example = example();
    let body = ece::encrypt_with(example.device.public_key(), &example.auth, &example.server, example.salt, WATERMELON)
        .unwrap();
    assert_eq!(URL_SAFE_NO_PAD.encode(&body), URL_SAFE_NO_PAD.encode(example_message()));
}

#[test]
fn decrypts_rfc_8291s_example() {
    let example = example();
    assert_eq!(ece::decrypt(&example.device, &example.auth, &example_message()).unwrap(), WATERMELON);
}

#[test]
fn private_keys_are_kept_and_read_again() {
    let key = EcdhKey::generate().unwrap();
    let again = EcdhKey::from_private(&key.private_key().unwrap()).unwrap();
    assert_eq!(key.public_key(), again.public_key());
    assert_eq!(key.public_key().len(), 65);
}

#[test]
fn a_device_decrypts_what_a_server_encrypted() {
    let device = EcdhKey::generate().unwrap();
    let auth = ece::auth_secret().unwrap();
    for plaintext in [&b""[..], b"{}", &[7u8; ece::MAX_PLAINTEXT]] {
        let body = ece::encrypt(device.public_key(), &auth, plaintext).unwrap();
        assert!(body.len() <= ece::RECORD_SIZE as usize);
        assert_eq!(ece::decrypt(&device, &auth, &body).unwrap(), plaintext);
    }
    assert_ne!(
        ece::encrypt(device.public_key(), &auth, b"{}").unwrap(),
        ece::encrypt(device.public_key(), &auth, b"{}").unwrap(),
        "a new salt and key each time"
    );
}

#[test]
fn refuses_what_does_not_fit_or_is_no_key() {
    let device = EcdhKey::generate().unwrap();
    let auth = ece::auth_secret().unwrap();
    assert_eq!(ece::encrypt(device.public_key(), &auth, &[0; ece::MAX_PLAINTEXT + 1]), Err(EceError::TooLarge));
    let mut not_on_the_curve = device.public_key().to_vec();
    not_on_the_curve[64] ^= 1;
    assert_eq!(ece::encrypt(&not_on_the_curve, &auth, b"{}"), Err(EceError::Key));
    assert_eq!(ece::encrypt(&[4; 65], &auth, b"{}"), Err(EceError::Key));
    assert_eq!(EcdhKey::from_private(&[0; 32]).unwrap_err(), EceError::Key);
    assert_eq!(EcdhKey::from_private(&[0xff; 32]).unwrap_err(), EceError::Key);
}

#[test]
fn a_device_refuses_what_is_not_its_message() {
    let example = example();
    let message = example_message();
    // Another device, another secret.
    let other = EcdhKey::generate().unwrap();
    assert_eq!(ece::decrypt(&other, &example.auth, &message), Err(EceError::Decrypt));
    assert_eq!(ece::decrypt(&example.device, &[0; 16], &message), Err(EceError::Decrypt));
    // Every byte changed – but the record size, which a device may ignore for one record (RFC 8291, 4): refused.
    for index in (0..message.len()).filter(|index| !(16..20).contains(index)) {
        let mut changed = message.clone();
        changed[index] ^= 0x80;
        assert!(ece::decrypt(&example.device, &example.auth, &changed).is_err(), "byte {index}");
    }
    // Cut short or longer.
    for length in [0, 20, 21, 86, 86 + 16, message.len() - 1] {
        assert!(ece::decrypt(&example.device, &example.auth, &message[..length]).is_err(), "{length}");
    }
    let mut longer = message.clone();
    longer.push(0);
    assert!(ece::decrypt(&example.device, &example.auth, &longer).is_err());
    // A key id that is not a point.
    let ikm = [1u8; 16];
    let body = aes128gcm::seal(&ikm, [0; 16], b"a1", 4096, b"{}").unwrap();
    assert!(matches!(ece::decrypt(&example.device, &example.auth, &body), Err(EceError::Malformed(_))));
}

#[test]
fn a_push_message_is_one_record() {
    let device = EcdhKey::generate().unwrap();
    let auth = ece::auth_secret().unwrap();
    let body = ece::encrypt(device.public_key(), &auth, b"{}").unwrap();
    // The same header with a record size of 18: two records.
    let mut two = body.clone();
    two[16..20].copy_from_slice(&18u32.to_be_bytes());
    assert_eq!(ece::decrypt(&device, &auth, &two), Err(EceError::Malformed("a push message is one record")));
}

/// RFC 8188, 3.1: one record, no key id.
#[test]
fn rfc_8188_one_record() {
    let ikm = b64("yqdlZ-tYemfogSmv7Ws5PQ");
    let expected = b64("I1BsxtFttlv3u_Oo94xnmwAAEAAA-NAVub2qFgBEuQKRapoZu-IxkIva3MEB1PD-ly8Thjg");
    let salt: [u8; 16] = b64("I1BsxtFttlv3u_Oo94xnmw").try_into().unwrap();
    assert_eq!(aes128gcm::seal(&ikm, salt, b"", 4096, b"I am the walrus").unwrap(), expected);
    let header = aes128gcm::Header::read(&expected).unwrap();
    assert_eq!((header.record_size, header.key_id), (4096, &b""[..]));
    assert_eq!(aes128gcm::open(&ikm, &header).unwrap(), b"I am the walrus");
}

/// RFC 8188, 3.2: two records of 25 bytes, the first with one byte of padding, the key id "a1".
#[test]
fn rfc_8188_two_records_with_padding() {
    let ikm = b64("BO3ZVPxUlnLORbVGMpbT1Q");
    let body = b64(concat!(
        "uNCkWiNYzKTnBN9ji3-qWAAAABkCYTHOG8chz_gnvgOqdGYovxyjuqRyJFjEDyoF",
        "1Fvkj6hQPdPHI51OEUKEpgz3SsLWIqS_uA",
    ));
    let header = aes128gcm::Header::read(&body).unwrap();
    assert_eq!((header.record_size, header.key_id), (25, &b"a1"[..]));
    assert_eq!(aes128gcm::open(&ikm, &header).unwrap(), b"I am the walrus");
    // Without the last record: cut short.
    let cut = aes128gcm::Header::read(&body[..21 + 2 + 25]).unwrap();
    assert_eq!(aes128gcm::open(&ikm, &cut), Err(EceError::Malformed("the message ends before its last record")));
    // The records swapped: their nonces differ.
    let mut swapped = body[..23].to_vec();
    swapped.extend_from_slice(&body[23 + 25..]);
    swapped.extend_from_slice(&body[23..23 + 25]);
    assert!(aes128gcm::open(&ikm, &aes128gcm::Header::read(&swapped).unwrap()).is_err());
}

#[test]
fn records_of_any_size_round_trip() {
    let ikm = [9u8; 16];
    let plaintext: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
    for record_size in [18, 19, 25, 100, 1017, 1018, 4096] {
        for length in [0, 1, 7, 8, 9, 1000] {
            let body = aes128gcm::seal(&ikm, [3; 16], b"id", record_size, &plaintext[..length]).unwrap();
            let header = aes128gcm::Header::read(&body).unwrap();
            assert_eq!(aes128gcm::open(&ikm, &header).unwrap(), &plaintext[..length], "{record_size} {length}");
        }
    }
}

#[test]
fn refuses_malformed_headers() {
    assert!(aes128gcm::Header::read(&[0; 20]).is_err());
    let mut header = vec![0u8; 21];
    header[16..20].copy_from_slice(&17u32.to_be_bytes());
    assert_eq!(aes128gcm::Header::read(&header), Err(EceError::Malformed("a record size below 18")));
    header[16..20].copy_from_slice(&4096u32.to_be_bytes());
    header[20] = 5;
    assert_eq!(aes128gcm::Header::read(&header), Err(EceError::Malformed("shorter than its key id")));
    header[20] = 0;
    assert_eq!(
        aes128gcm::open(&[0; 16], &aes128gcm::Header::read(&header).unwrap()),
        Err(EceError::Malformed("no records"))
    );
    assert!(aes128gcm::seal(&[0; 16], [0; 16], b"", 17, b"x").is_err());
    assert!(aes128gcm::seal(&[0; 16], [0; 16], &[0; 256], 4096, b"x").is_err());
}

/// One record sealed by hand as RFC 8188, 2 says, with whatever plaintext – delimiter and padding included.
fn sealed_by_hand(ikm: &[u8], salt: [u8; 16], record: &[u8]) -> Vec<u8> {
    use aws_lc_rs::{aead, hmac};
    let mac = |key: &[u8], data: &[u8]| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data);
    let prk = mac(&salt, ikm);
    let cek = mac(prk.as_ref(), b"Content-Encoding: aes128gcm\0\x01");
    let nonce = mac(prk.as_ref(), b"Content-Encoding: nonce\0\x01");
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &cek.as_ref()[..16]).unwrap());
    let mut sealed = record.to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::try_assume_unique_for_key(&nonce.as_ref()[..12]).unwrap(),
        aead::Aad::empty(),
        &mut sealed,
    )
    .unwrap();
    let mut body = salt.to_vec();
    body.extend_from_slice(&4096u32.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&sealed);
    body
}

#[test]
fn delimiters_and_padding() {
    let ikm = [5u8; 16];
    let open = |record: &[u8]| {
        let body = sealed_by_hand(&ikm, [1; 16], record);
        aes128gcm::open(&ikm, &aes128gcm::Header::read(&body).unwrap())
    };
    assert_eq!(open(b"walrus\x02").unwrap(), b"walrus");
    assert_eq!(open(b"walrus\x02\0\0\0").unwrap(), b"walrus", "zeros after the delimiter are padding");
    assert_eq!(open(b"\x02").unwrap(), b"");
    assert_eq!(open(b"\0\0\0"), Err(EceError::Decrypt), "no delimiter");
    assert!(open(b"").is_err(), "no delimiter");
    assert_eq!(open(b"walrus\x03"), Err(EceError::Decrypt));
    assert_eq!(open(b"walrus\x01"), Err(EceError::Malformed("the message ends before its last record")));
    assert_eq!(open(b"walrus\x01\0"), Err(EceError::Malformed("the message ends before its last record")));
    // What `seal` writes, the same by hand.
    assert_eq!(
        aes128gcm::seal(&ikm, [1; 16], b"", 4096, b"walrus").unwrap(),
        sealed_by_hand(&ikm, [1; 16], b"walrus\x02")
    );
}
