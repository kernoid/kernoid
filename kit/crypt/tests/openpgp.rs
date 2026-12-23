// SPDX-License-Identifier: MIT
//! Keys, messages and PGP/MIME as KPR 0006 describes them – both kinds of key, signatures, protected copies, header
//! protection.

use kernoid_crypt::openpgp::{
    Error, Kind, PublicKey, SecretKey,
    compose::{self, Mailbox},
    keys::{normalize_recovery_code, recovery_code},
    message::{Decrypted, decrypt, encrypt},
    mime::{
        OBSCURED_SUBJECT, Sender, decrypt_message, decrypt_summary, encrypt_message, encrypted_summary, is_encrypted,
        sender,
    },
};

const MAIL: &[u8] = b"From: Ada <ada@example.org>\r\nTo: Bob <bob@example.org>\r\nSubject: The plan\r\n\
Date: Thu, 29 Oct 2026 10:00:00 +0000\r\nMessage-ID: <1@example.org>\r\nMIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\nMeet at noon.\r\n";

fn key(kind: Kind, address: &str) -> SecretKey {
    SecretKey::generate(kind, &[address]).unwrap()
}

#[test]
fn keys_have_the_kind_they_were_made_as() {
    let pqc = key(Kind::Pqc, "ada@example.org").public();
    let compatible = key(Kind::Compatible, "ada@example.org").public();
    assert_eq!(pqc.kind(), Some(Kind::Pqc));
    assert_eq!(compatible.kind(), Some(Kind::Compatible));
    assert_eq!(pqc.addresses(), ["ada@example.org"]);
    let parsed = PublicKey::parse(pqc.armored().unwrap().as_bytes()).unwrap();
    assert_eq!(parsed.fingerprint(), pqc.fingerprint());
    assert_eq!(pqc.fingerprint().len(), 64, "v6 fingerprints are SHA-256");
    assert_eq!(compatible.fingerprint().len(), 40);
}

#[test]
fn a_protected_copy_opens_only_with_its_passphrase() {
    let secret = key(Kind::Pqc, "ada@example.org");
    let copy = secret.protect("correct horse").unwrap();
    assert!(matches!(SecretKey::unlock(&copy, "wrong horse"), Err(Error::Unlock)));
    let unlocked = SecretKey::unlock(&copy, "correct horse").unwrap();
    assert_eq!(unlocked.fingerprint(), secret.fingerprint());
    let sealed = encrypt(b"hello", &[&secret.public()], None, false).unwrap();
    assert_eq!(decrypt(&sealed, &[&unlocked], &[]).unwrap().data, b"hello");
}

#[test]
fn messages_are_encrypted_signed_and_verified_with_both_kinds() {
    for kind in [Kind::Pqc, Kind::Compatible] {
        let ada = key(kind, "ada@example.org");
        let bob = key(kind, "bob@example.org");
        let sealed = encrypt(b"Meet at noon.", &[&bob.public()], Some(&ada), true).unwrap();
        assert!(sealed.starts_with(b"-----BEGIN PGP MESSAGE-----"));
        let opened = decrypt(&sealed, &[&bob], &[&ada.public()]).unwrap();
        assert_eq!(opened.data, b"Meet at noon.");
        assert!(opened.signed);
        assert_eq!(opened.verified_by, Some(ada.fingerprint()));
        assert!(matches!(decrypt(&sealed, &[&ada], &[]), Err(Error::Decrypt)), "{kind:?}: only the recipient");
        let stranger = key(kind, "eve@example.org");
        assert_eq!(decrypt(&sealed, &[&bob], &[&stranger.public()]).unwrap().verified_by, None);
    }
}

#[test]
fn a_message_reaches_recipients_of_both_kinds() {
    let pqc = key(Kind::Pqc, "ada@example.org");
    let compatible = key(Kind::Compatible, "bob@example.org");
    let sealed = encrypt(b"both", &[&pqc.public(), &compatible.public()], None, false).unwrap();
    assert_eq!(decrypt(&sealed, &[&pqc], &[]).unwrap().data, b"both");
    assert_eq!(decrypt(&sealed, &[&compatible], &[]).unwrap().data, b"both");
}

#[test]
fn pgp_mime_hides_the_subject_and_keeps_what_delivery_needs() {
    let bob = key(Kind::Pqc, "bob@example.org");
    let encrypted = encrypt_message(MAIL, &[&bob.public()], None).unwrap();
    let text = String::from_utf8(encrypted.clone()).unwrap();
    assert!(is_encrypted(&encrypted));
    assert!(!is_encrypted(MAIL));
    assert!(text.contains(&format!("Subject: {OBSCURED_SUBJECT}\r\n")));
    assert!(!text.contains("The plan") && !text.contains("noon"));
    for kept in ["From: Ada <ada@example.org>", "To: Bob <bob@example.org>", "Message-ID: <1@example.org>"] {
        assert!(text.contains(kept), "{kept}");
    }
    assert!(text.contains("multipart/encrypted; protocol=\"application/pgp-encrypted\""));
    assert!(!text.contains("charset=utf-8"), "the inner content type stays inside");

    let inner = String::from_utf8(decrypt_message(&encrypted, &[&bob], &[]).unwrap().data).unwrap();
    assert!(inner.contains("Subject: The plan\r\n"));
    assert!(inner.contains("Content-Type: text/plain; charset=utf-8; protected-headers=\"v1\"\r\n"));
    assert!(inner.contains(&format!("HP-Outer: Subject: {OBSCURED_SUBJECT}\r\n")));
    assert!(inner.ends_with("\r\n\r\nMeet at noon.\r\n"));
}

#[test]
fn mail_with_bare_line_feeds_is_encrypted_too() {
    let bob = key(Kind::Compatible, "bob@example.org");
    let mail = b"From: a@example.org\nSubject: Hi\n  there\n\nBody\n";
    let encrypted = encrypt_message(mail, &[&bob.public()], None).unwrap();
    let inner = String::from_utf8(decrypt_message(&encrypted, &[&bob], &[]).unwrap().data).unwrap();
    assert!(inner.starts_with("From: a@example.org\r\nSubject: Hi\r\n  there\r\n"));
    assert!(inner.ends_with("\r\n\r\nBody\n"));
}

#[test]
fn the_summary_travels_encrypted() {
    let bob = key(Kind::Pqc, "bob@example.org");
    let sealed = encrypted_summary(MAIL, &[&bob.public()]).unwrap();
    let summary = decrypt_summary(&sealed, &[&bob]).unwrap();
    assert_eq!(summary.subject.as_deref(), Some("The plan"));
    assert_eq!(summary.preview, "Meet at noon.");
    assert!(!summary.has_attachment);
}

#[test]
fn recovery_codes_read_back_as_typed() {
    let code = recovery_code();
    assert_eq!(code.len(), 39);
    assert_eq!(normalize_recovery_code(&code.to_lowercase().replace('-', " ")), code);
    assert_eq!(normalize_recovery_code("o1il-abcd"), "0111-ABCD");
}

#[test]
fn drafts_are_built_and_read_back() {
    use kernoid_crypt::openpgp::compose::{Attachment, Draft, Mailbox, build, parse, part};
    let mailbox = |name: Option<&str>, email: &str| Mailbox { name: name.map(str::to_owned), email: email.to_owned() };
    let draft = Draft {
        from: Some(mailbox(Some("Ada Lovelace"), "ada@example.org")),
        to: vec![mailbox(Some("Jürgen Müller"), "j@example.org"), mailbox(None, "bob@example.org")],
        cc: vec![mailbox(Some("Doe, John"), "john@example.org")],
        subject: "Grüße aus München – ein recht langer Betreff, der in mehrere Wörter muss".to_owned(),
        message_id: "1@example.org".to_owned(),
        in_reply_to: vec!["0@example.org".to_owned()],
        references: vec!["0@example.org".to_owned()],
        date: "Thu, 29 Oct 2026 10:00:00 +0100".to_owned(),
        text: "Hallo,\nbis bald.".to_owned(),
        html: Some("<p>Hallo,<br>bis bald.</p>".to_owned()),
        attachments: vec![Attachment {
            name: "Plan für März.txt".to_owned(),
            media_type: "text/plain".to_owned(),
            data: base64_encode(b"step one"),
        }],
        ..Draft::default()
    };
    let raw = build(&draft).unwrap();
    let text = String::from_utf8(raw.clone()).unwrap();
    assert!(text.is_ascii(), "{text}");
    assert!(text.lines().all(|line| line.len() <= 998));
    let parsed = parse(&raw).unwrap();
    assert_eq!(parsed.subject.as_deref(), Some(draft.subject.as_str()));
    assert_eq!(parsed.from, vec![mailbox(Some("Ada Lovelace"), "ada@example.org")]);
    assert_eq!(parsed.to[0], mailbox(Some("Jürgen Müller"), "j@example.org"));
    assert_eq!(parsed.cc[0], mailbox(Some("Doe, John"), "john@example.org"));
    assert_eq!(parsed.in_reply_to, ["0@example.org"]);
    assert_eq!(parsed.message_id.as_deref(), Some("1@example.org"));
    assert_eq!(parsed.text.as_deref().map(str::trim_end), Some("Hallo,\nbis bald."));
    assert!(parsed.html.unwrap().contains("<p>Hallo,"));
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].name.as_deref(), Some("Plan für März.txt"));
    assert_eq!(part(&raw, parsed.attachments[0].index).unwrap(), b"step one");

    // Encrypted and decrypted, it reads the same.
    let bob = key(Kind::Pqc, "bob@example.org");
    let encrypted = encrypt_message(&raw, &[&bob.public()], None).unwrap();
    let inner = decrypt_message(&encrypted, &[&bob], &[]).unwrap().data;
    assert_eq!(parse(&inner).unwrap().subject, parsed.subject);
    assert!(build(&Draft { from: Some(mailbox(None, "a\r\nBcc: x@y")), ..draft }).is_err());
}

fn base64_encode(data: &[u8]) -> String {
    kernoid_codec::base64::STANDARD.encode(data)
}

fn mailbox(name: &str, email: &str) -> Mailbox {
    Mailbox { name: (!name.is_empty()).then(|| name.to_owned()), email: email.to_owned() }
}

/// A signature by a key of an address of the outer `From`.
fn good() -> Decrypted {
    Decrypted { data: Vec::new(), signed: true, verified_by: Some("0123".into()) }
}

/// Encrypts `inner` signed by bob, puts `outer` in place of the `From` outside, and opens it as an app does: the
/// signature checked against bob's keys.
fn delivered(inner: &str, outer: &str) -> (Vec<Mailbox>, Sender) {
    let (ada, bob) = (key(Kind::Compatible, "ada@example.org"), key(Kind::Compatible, "bob@example.org"));
    let mail = format!("{inner}To: ada@example.org\r\nSubject: Hi\r\n\r\nPay this.\r\n");
    let sealed = String::from_utf8(encrypt_message(mail.as_bytes(), &[&ada.public()], Some(&bob)).unwrap()).unwrap();
    let sealed = format!("{outer}{}", sealed.strip_prefix(inner).unwrap());
    let outside = compose::parse(sealed.as_bytes()).unwrap().from;
    let opened = decrypt_message(sealed.as_bytes(), &[&ada], &[&bob.public()]).unwrap();
    assert!(opened.verified_by.is_some());
    let inside = compose::parse(&opened.data).unwrap().from;
    let shown = sender(&outside, &inside, &opened);
    (outside, shown)
}

#[test]
fn a_signature_does_not_vouch_for_another_sender_inside() {
    let (outside, shown) = delivered("From: The Boss <boss@example.org>\r\n", "From: Bob <bob@example.org>\r\n");
    assert_eq!(shown.from, outside, "the sender the mail was delivered from is shown");
    assert_eq!(shown.from, [mailbox("Bob", "bob@example.org")]);
    assert_eq!(shown.claimed, Some(vec![mailbox("The Boss", "boss@example.org")]));
    assert!(shown.verified, "it is Bob's signature, and Bob is shown");
}

#[test]
fn an_address_in_a_display_name_is_no_address() {
    let (_, shown) = delivered("From: \"bob@example.org\" <boss@example.org>\r\n", "From: Bob <bob@example.org>\r\n");
    assert_eq!(shown.from, [mailbox("Bob", "bob@example.org")]);
    assert_eq!(shown.claimed, Some(vec![mailbox("bob@example.org", "boss@example.org")]));
    // The other way round, the address outside is the one that counts.
    let (_, shown) = delivered("From: boss@example.org\r\n", "From: \"boss@example.org\" <bob@example.org>\r\n");
    assert_eq!(shown.from[0].email, "bob@example.org");
    assert!(shown.claimed.is_some());
}

#[test]
fn the_same_sender_inside_and_outside_is_verified() {
    let (_, shown) = delivered("From: Bob B. <Bob@Example.org>\r\n", "From: bob@example.org\r\n");
    assert_eq!(shown, Sender { from: vec![mailbox("Bob B.", "Bob@Example.org")], verified: true, claimed: None });
    let (_, shown) = delivered("", "From: Bob <bob@example.org>\r\n");
    assert_eq!(shown, Sender { from: vec![mailbox("Bob", "bob@example.org")], verified: true, claimed: None });
}

#[test]
fn a_mail_without_a_sender_outside_has_none() {
    let inner = [mailbox("The Boss", "boss@example.org")];
    for outer in [&[][..], &[mailbox("The Boss", "")]] {
        let shown = sender(outer, &inner, &good());
        assert_eq!(shown.from, outer);
        assert!(!shown.verified);
        assert_eq!(shown.claimed.as_deref(), Some(&inner[..]));
    }
    assert_eq!(sender(&[], &[], &good()), Sender { from: Vec::new(), verified: false, claimed: None });
}

#[test]
fn of_several_senders_none_is_verified() {
    let (bob, boss) = (mailbox("Bob", "bob@example.org"), mailbox("Boss", "boss@example.org"));
    let both = [boss.clone(), bob.clone()];
    let shown = sender(&both, &[bob.clone(), boss.clone()], &good());
    assert_eq!(shown, Sender { from: vec![bob.clone(), boss.clone()], verified: false, claimed: None });
    assert!(!sender(&both, &[], &good()).verified);
    // One more, or one less, is another sender.
    assert!(sender(&both, std::slice::from_ref(&boss), &good()).claimed.is_some());
    let shown = sender(std::slice::from_ref(&bob), &both, &good());
    assert_eq!((shown.from, shown.verified), (vec![bob.clone()], true));
    assert!(shown.claimed.is_some());
}

/// An entry without an address of its own is somebody the signature says nothing about, whatever its name looks like.
#[test]
fn an_entry_without_an_address_of_its_own_is_no_verified_sender() {
    let bob = mailbox("Bob", "bob@example.org");
    let boss = "The Boss <boss@example.org>";
    let mut entries: Vec<Mailbox> = ["", " ", "boss", "@example.org", "boss@", "boss@example org", "a@b\nc", "bo\0b@x"]
        .into_iter()
        .map(|email| mailbox(boss, email))
        .collect();
    // The verified address once more, under another name or the same one.
    entries.extend([mailbox(boss, "bob@example.org"), mailbox(boss, " BOB@example.org "), bob.clone()]);
    for entry in entries {
        for list in [[entry.clone(), bob.clone()], [bob.clone(), entry.clone()]] {
            let shown = sender(std::slice::from_ref(&bob), &list, &good());
            assert_eq!(shown.from, std::slice::from_ref(&bob), "{list:?}");
            assert!(shown.verified, "Bob alone is shown, and it is Bob's signature");
            assert_eq!(shown.claimed.as_deref(), Some(&list[..]));
            // Outside, nothing makes such a list verified – and no inner one is the same.
            for inner in [&[][..], std::slice::from_ref(&bob), &list] {
                let shown = sender(&list, inner, &good());
                assert_eq!((&shown.from[..], shown.verified), (&list[..], false), "{list:?} {inner:?}");
                assert_eq!(shown.claimed.is_some(), !inner.is_empty());
            }
        }
    }
    // Alone, too.
    let nobody = [mailbox(boss, "")];
    let shown = sender(std::slice::from_ref(&bob), &nobody, &good());
    assert_eq!((shown.from, shown.verified, shown.claimed), (vec![bob], true, Some(nobody.to_vec())));
    assert!(!sender(&nobody, &nobody, &good()).verified);
}

/// The same with what `compose::parse` makes of a broken `From` – it leaves out what has no address – and of groups.
#[test]
fn a_broken_from_brings_no_name_beside_the_verified_one() {
    let bob = "From: Bob <bob@example.org>\r\n";
    for from in [
        "\"The Boss <boss@example.org>\", bob@example.org",
        "The Boss, Bob <bob@example.org>",
        "The Boss <>, Bob <bob@example.org>",
        "The Boss <boss>, Bob <bob@example.org>",
        "Bob <bob@example.org>, The Boss",
        "Board: The Boss, bob@example.org;",
        "The Boss <bob@example.org>, Bob <bob@example.org>",
        "=?utf-8?q?The_Boss_=3Cboss=40example.org=3E?=, bob@example.org",
    ] {
        let broken = format!("From: {from}\r\n");
        for (inner, outer) in [(&broken[..], bob), (bob, &broken), (&broken, &broken)] {
            let (_, shown) = delivered(inner, outer);
            let boss = shown.from.iter().any(|m| m.name.as_deref().is_some_and(|name| name.contains("Boss")));
            assert!(!shown.verified || (shown.from.len() == 1 && !boss), "{inner}{outer}{shown:?}");
        }
    }
    // A group is no sender: its members are, and its name is not shown. An empty one names nobody.
    let (_, shown) = delivered("From: The Boss: bob@example.org;\r\n", bob);
    assert_eq!(shown, Sender { from: vec![mailbox("", "bob@example.org")], verified: true, claimed: None });
    let (outside, shown) = delivered("From: The Boss:;\r\n", bob);
    assert_eq!(shown, Sender { from: outside, verified: true, claimed: None });
}

#[test]
fn addresses_that_only_look_alike_differ() {
    let outer = [mailbox("", "bob@example.org")];
    // Cyrillic o, the Kelvin sign's kind of case folding, a subdomain, a tag, a trailing dot.
    for other in [
        "b\u{43e}b@example.org",
        "bob@example.or\u{ff47}",
        "bob@mail.example.org",
        "bob+x@example.org",
        "bob@example.org.",
    ] {
        let shown = sender(&outer, &[mailbox("Bob", other)], &good());
        assert_eq!(shown.from, outer, "{other}");
        assert!(shown.claimed.is_some(), "{other}");
    }
    let kelvin = sender(&[mailbox("", "k@example.org")], &[mailbox("", "\u{212a}@example.org")], &good());
    assert!(kelvin.claimed.is_some());
}

#[test]
fn without_a_signature_of_the_sender_nothing_is_verified() {
    let bob = [mailbox("Bob", "bob@example.org")];
    for opened in [
        Decrypted { data: Vec::new(), signed: false, verified_by: None },
        Decrypted { data: Vec::new(), signed: true, verified_by: None },
        Decrypted { data: Vec::new(), signed: false, verified_by: Some("0123".into()) },
    ] {
        assert!(!sender(&bob, &bob, &opened).verified);
    }
}
