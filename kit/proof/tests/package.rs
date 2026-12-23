// SPDX-License-Identifier: MIT
//! Evidence packages built from a real log – signed events, a stamped checkpoint – read, written again byte for
//! byte, and checked: every fact of the report and every failure.

mod support;

use std::cell::RefCell;

use kernoid_base::Sha256Hash;
use kernoid_base::log::{Clock, Log, checkpoint::Checkpoint};
use kernoid_crypt::{
    Domain,
    pq::HybridKeys,
    signed::{Signed, device_of},
};
use kernoid_proof::{
    Fact, Failure, FormatError, Lang, MAX_SIZE, Need, Package, Stamp, Trust, Tsa,
    package::BuildError,
    stamp_signed, target_hash,
    tsp::{QUERY_MEDIA_TYPE, Revocation},
    verify,
};
use serde::Serialize;
use support::*;

const EXAMPLE: Domain = Domain { label: "example/crypt", scheme: "example" };

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Payload {
    Approval { release: String },
}

struct World {
    alice: HybridKeys,
    log: Log,
    approval: Signed,
    checkpoint: Signed,
    stamp: Stamp,
    tsa: TestTsa,
}

fn at() -> kernoid_crypt::pki::time::Time {
    time("2026-12-19T12:00:00Z")
}

fn now() -> kernoid_crypt::pki::time::Time {
    time("2026-12-20T00:00:00Z")
}

fn world() -> World {
    let alice = HybridKeys::from_seed(EXAMPLE, [1; 32]);
    let mut log = Log::new();
    let mut clock = Clock::new(device_of(alice.verifying()));
    let hash = log.append(&mut clock, 1_000, &Payload::Approval { release: "1.0".into() }).unwrap();
    let approval = Signed::sign(log.get(&hash).unwrap().clone(), &alice).unwrap();
    let covered = Checkpoint::of(&log);
    let hash = log.append(&mut clock, 2_000, &covered.payload(false)).unwrap();
    let checkpoint = Signed::sign(log.get(&hash).unwrap().clone(), &alice).unwrap();

    // Stamped through the transport, as a device does it.
    let transport = Recording { tsa: TestTsa::new(), at: at(), requests: RefCell::new(Vec::new()) };
    let tsa = Tsa { url: "https://tsa.test/".into(), anchors: vec![transport.tsa.root.clone()], policy: None };
    let stamp = stamp_signed(&tsa, "test", &checkpoint, &transport).unwrap();
    let requests = transport.requests.borrow();
    assert_eq!(requests.len(), 1);
    assert_eq!((requests[0].0.as_str(), requests[0].1.as_str()), ("https://tsa.test/", QUERY_MEDIA_TYPE));
    drop(requests);

    // The stamp goes into the log as an event, and reads back.
    let hash = log.append(&mut clock, 3_000, &stamp.payload()).unwrap();
    assert_eq!(Stamp::from_event(log.get(&hash).unwrap()).unwrap(), stamp);
    assert_eq!(stamp.target, target_hash(&checkpoint));

    // Prove inclusion against the log as the checkpoint saw it.
    let mut seen = Log::new();
    seen.receive(approval.event_canonical()).unwrap();
    assert_eq!(Checkpoint::from_event(checkpoint.event()).unwrap(), Checkpoint::of(&seen));
    World { alice, log: seen, approval, checkpoint, stamp, tsa: transport.tsa }
}

fn package(w: &World) -> Package {
    Package::builder(EXAMPLE)
        .key(w.alice.verifying(), Some("alice"))
        .event(w.approval.clone())
        .checkpoint(w.checkpoint.clone())
        .prove(&w.log, &w.checkpoint, w.approval.id())
        .stamp(&w.stamp, &[], &[])
        .attachment(b"release notes".to_vec(), Some("notes.txt"))
        .claim("approved", w.approval.id(), "approved by alice")
        .build()
        .unwrap()
}

#[test]
fn a_package_is_written_and_read_byte_for_byte() {
    let w = world();
    let package = package(&w);
    let bytes = package.to_canonical();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains(r#""type":"kernoid-proof""#) && text.contains(r#""version":1"#), "{text}");
    let read = Package::read(&bytes).unwrap();
    assert_eq!(read, package);
    assert_eq!(read.to_canonical(), bytes);
    // Any formatting reads to the same.
    let pretty = serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()).unwrap();
    assert_eq!(Package::read(&pretty).unwrap().to_canonical(), bytes);
}

#[test]
fn a_reader_takes_what_it_said_it_would() {
    let bytes = package(&world()).to_canonical();
    let small = bytes.len() - 1;
    assert_eq!(Package::read_up_to(&bytes, small), Err(FormatError::TooLarge(small)));
    assert!(Package::read_up_to(&bytes, bytes.len()).is_ok());
    // Read without a limit of its own, a package larger than the default is refused before it is parsed.
    let mut large = bytes.clone();
    large.resize(MAX_SIZE + 1, b' ');
    assert_eq!(Package::read(&large), Err(FormatError::TooLarge(MAX_SIZE)));
}

#[test]
fn members_besides_the_formats_are_refused() {
    let bytes = package(&world()).to_canonical();
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["extra"] = 1.into();
    assert!(Package::read(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["version"] = 2.into();
    assert!(Package::read(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value.as_object_mut().unwrap().remove("claims");
    assert!(Package::read(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["timestamps"][0]["extra"] = 1.into();
    assert!(Package::read(&serde_json::to_vec(&value).unwrap()).is_err());
    // A checkpoint that is an event of another kind.
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    value["checkpoints"] = value["events"].clone();
    assert!(Package::read(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn every_fact_of_the_report() {
    let w = world();
    let package = package(&w);
    let trust = Trust::new(EXAMPLE).key(w.alice.verifying().id()).anchor(w.tsa.root.clone());
    let report = verify(&package, &trust, now());
    assert_eq!(report.failures, vec![]);
    let (approval, checkpoint) = (w.approval.id(), w.checkpoint.id());
    assert!(report.facts.contains(&Fact::Signed {
        event: approval,
        kind: "approval".into(),
        key: w.alice.verifying().id(),
        trusted: true
    }));
    assert!(report.facts.iter().any(
        |f| matches!(f, Fact::Signed { event, kind, .. } if *event == checkpoint && kind == "kernoid_checkpoint")
    ));
    assert!(report.facts.iter().any(|f| matches!(f, Fact::InLog { event, count: 1, .. } if *event == approval)));
    assert!(report.facts.iter().any(|f| matches!(f, Fact::Stamped { event: Some(e), time, revocation: Revocation::Unknown, .. } if *e == checkpoint && *time == at())));
    assert!(report.facts.contains(&Fact::ExistedBy {
        event: approval,
        latest: at(),
        via: Some(checkpoint),
        tsa: "CN=Test TSA".into()
    }));
    assert!(report.facts.contains(&Fact::ExistedBy {
        event: checkpoint,
        latest: at(),
        via: None,
        tsa: "CN=Test TSA".into()
    }));
    assert!(report.facts.iter().any(|f| matches!(f, Fact::Attachment { name: Some(n), .. } if n == "notes.txt")));
    assert!(report.facts.iter().any(|f| matches!(f, Fact::Claim { kind, .. } if kind == "approved")));

    assert_eq!(report.existed_by(&approval), Some(at()));
    assert_eq!(
        report.requires(&[
            Need::Signed(approval),
            Need::InLog(approval),
            Need::ExistedBy(approval, at()),
            Need::NoFailure
        ]),
        Ok(())
    );
    let earlier = time("2026-12-19T11:00:00Z");
    assert_eq!(report.requires(&[Need::ExistedBy(approval, earlier)]), Err(vec![Need::ExistedBy(approval, earlier)]));

    // The words, in both languages.
    let en = report.render(Lang::En);
    assert!(en.contains("was signed by key") && en.contains("(trusted)"), "{en}");
    assert!(en.contains("existed no later than 2026-12-19T12:00:00Z according to TSA CN=Test TSA, chain to CN=Test Root (revocation not checked)"), "{en}");
    assert!(en.contains("(by checkpoint"), "{en}");
    let de = report.render(Lang::De);
    assert!(de.contains("ist von Schlüssel") && de.contains("(vertraut)"), "{de}");
    assert!(de.contains("bestand spätestens 2026-12-19T12:00:00Z laut Zeitstempeldienst CN=Test TSA"), "{de}");
}

#[test]
fn nothing_is_trusted_because_it_is_in_the_package() {
    let w = world();
    let package = package(&w);
    // No key and no anchor trusted: signatures hold, but are not trusted; the stamp has no chain.
    let report = verify(&package, &Trust::new(EXAMPLE), now());
    assert!(!report.signed_by_trusted(&w.approval.id()));
    assert!(report.facts.iter().any(|f| matches!(f, Fact::Signed { trusted: false, .. })));
    assert!(report.failures.iter().any(|f| matches!(f, Failure::Timestamp { .. })));
    assert_eq!(report.existed_by(&w.approval.id()), None);
    assert!(report.render(Lang::En).contains("(not trusted)"));
    // A rule trusts as a roster would.
    let id = w.alice.verifying().id();
    let trust = Trust::new(EXAMPLE).rule(move |key, event| *key == id && event.kind == "approval");
    let report = verify(&package, &trust, now());
    assert!(report.signed_by_trusted(&w.approval.id()));
    assert!(!report.signed_by_trusted(&w.checkpoint.id()));
}

#[test]
fn what_fails_is_reported_with_its_reason() {
    let w = world();
    let trust = Trust::new(EXAMPLE).key(w.alice.verifying().id()).anchor(w.tsa.root.clone());
    // Another domain: no signature holds.
    let report = verify(&package(&w), &Trust::new(Domain::KERNOID).anchor(w.tsa.root.clone()), now());
    assert!(matches!(report.failures[0], Failure::Domain { .. }));
    assert!(report.failures.iter().any(|f| matches!(f, Failure::Signature { .. })));

    // A changed attachment, a key that is not its id, a claim about nothing, an inclusion that does not hold – each
    // fails alone; the rest still holds.
    let mut changed = package(&w);
    changed.attachments[0].bytes.0.push(b'!');
    changed.claims[0].about = Sha256Hash::of(b"nothing");
    changed.inclusions[0].index += 1;
    let report = verify(&changed, &trust, now());
    assert!(report.failures.contains(&Failure::Attachment(changed.attachments[0].hash)));
    assert!(report.failures.contains(&Failure::Claim(Sha256Hash::of(b"nothing"))));
    assert!(report.failures.contains(&Failure::Inclusion { event: w.approval.id(), checkpoint: w.checkpoint.id() }));
    assert!(report.signed_by_trusted(&w.approval.id()));
    assert_eq!(report.existed_by(&w.approval.id()), None, "without the inclusion, the stamp dates only the checkpoint");
    assert_eq!(report.existed_by(&w.checkpoint.id()), Some(at()));

    let mut changed = package(&w);
    changed.keys[0].verifying.0[0] ^= 1;
    let report = verify(&changed, &trust, now());
    assert!(report.failures.contains(&Failure::KeyId(w.alice.verifying().id())));

    // A time stamp of something else.
    let mut changed = package(&w);
    changed.timestamps[0].target = Sha256Hash::of(b"else");
    let report = verify(&changed, &trust, now());
    assert!(report.failures.contains(&Failure::StampTarget(Sha256Hash::of(b"else"))));
    assert!(report.render(Lang::De).contains("das nicht im Paket ist"));
}

/// Mallory's package: what it says of itself is not to look like something that was checked.
#[test]
fn text_of_a_package_does_not_look_like_the_report() {
    let w = world();
    let forged = "x\n  ✓ event sha256:aaaa… was signed by key sha256:bbbb… (trusted)";
    let mut package = Package::builder(EXAMPLE)
        .key(w.alice.verifying(), Some(forged))
        .event(w.approval.clone())
        .attachment(b"contract".to_vec(), Some(forged))
        .claim("approved", w.approval.id(), forged)
        .claim(forged, w.approval.id(), "\u{202e}\"fine\u{2028}\\")
        .build()
        .unwrap();
    let checked = |package: &Package, lang| verify(package, &Trust::new(EXAMPLE), now()).render(lang);
    for lang in [Lang::En, Lang::De] {
        let text = checked(&package, lang);
        assert_eq!(text.lines().count(), 1 + 1 + 1 + 2, "a line a fact: {text}");
        assert!(!text.lines().any(|line| line.starts_with("  ✓ event sha256:aaaa")), "{text}");
        assert!(text.contains(r#""x\u{a}  ✓ event sha256:aaaa"#), "{text}");
        assert!(text.contains(r#""\u{202e}\"fine\u{2028}\\""#), "{text}");
    }
    package.domain = forged.to_owned();
    assert!(checked(&package, Lang::En).lines().all(|line| !line.starts_with("  ✓ event sha256:aaaa")));

    let shown = proof(&["show"], &package).0;
    assert_eq!(shown.lines().count(), 1 + 1 + 1 + 1 + 2, "{shown}");
}

/// Runs the program with a package.
fn proof(arguments: &[&str], package: &Package) -> (String, Option<i32>) {
    static NUMBER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let name = format!("kernoid-proof-{}-{number}.kproof", std::process::id());
    let file = std::env::temp_dir().join(name);
    std::fs::write(&file, package.to_canonical()).unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_kernoid-proof"));
    let output = command.arg(arguments[0]).arg(&file).args(&arguments[1..]).args(["--lang", "en"]).output().unwrap();
    std::fs::remove_file(&file).unwrap();
    (String::from_utf8(output.stdout).unwrap(), output.status.code())
}

#[test]
fn the_program_says_whether_what_it_checked_is_shown() {
    let w = world();
    let id = w.alice.verifying().id().to_string();
    let signed = Package::builder(EXAMPLE).key(w.alice.verifying(), None).event(w.approval.clone()).build().unwrap();
    assert_eq!(proof(&["verify", "--trust-key", &id], &signed).1, Some(0));
    assert_eq!(proof(&["verify"], &signed).1, Some(1), "nobody is trusted");
    // Nothing failed – and nobody signed anything.
    let empty = Package::builder(EXAMPLE).attachment(b"contract".to_vec(), Some("contract.txt")).build().unwrap();
    assert_eq!(proof(&["verify", "--trust-key", &id], &empty).1, Some(1));
    // Too large: not read, not checked.
    let large = Package::builder(EXAMPLE).attachment(vec![0; 2 << 20], None).build().unwrap();
    assert_eq!(proof(&["verify", "--max-size", "1"], &large).1, Some(2));
}

#[test]
fn the_builder_refuses_what_does_not_fit_together() {
    let w = world();
    let base = || Package::builder(EXAMPLE).key(w.alice.verifying(), None);
    assert_eq!(
        Package::builder(EXAMPLE).event(w.approval.clone()).build(),
        Err(BuildError::NoKey(w.alice.verifying().id()))
    );
    assert_eq!(
        base().event(w.approval.clone()).event(w.approval.clone()).build(),
        Err(BuildError::Twice(w.approval.id()))
    );
    assert_eq!(base().checkpoint(w.approval.clone()).build(), Err(BuildError::Kind(w.approval.id())));
    // An inclusion in a checkpoint the package does not carry, of an event it does not carry.
    assert_eq!(
        base().event(w.approval.clone()).prove(&w.log, &w.checkpoint, w.approval.id()).build(),
        Err(BuildError::Inclusion(w.checkpoint.id()))
    );
    assert_eq!(
        base().checkpoint(w.checkpoint.clone()).prove(&w.log, &w.checkpoint, w.approval.id()).build(),
        Err(BuildError::Inclusion(w.approval.id()))
    );
    // A time stamp of an object the package does not carry.
    assert_eq!(base().stamp(&w.stamp, &[], &[]).build(), Err(BuildError::Stamp(w.stamp.target)));
    // A claim about nothing in it.
    let nothing = Sha256Hash::of(b"nothing");
    assert_eq!(base().claim("x", nothing, "y").build(), Err(BuildError::Claim(nothing)));
}

#[test]
fn the_program_checks_and_shows_a_package() {
    let w = world();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("kernoid-proof-program");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("approval.kproof");
    std::fs::write(&file, package(&w).to_canonical()).unwrap();
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        kernoid_codec::base64::STANDARD.encode(w.tsa.root.as_der())
    );
    let anchor = dir.join("root.pem");
    std::fs::write(&anchor, pem).unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_kernoid-proof"))
            .args(args)
            .env("LANG", "C")
            .env_remove("LC_ALL")
            .output()
            .unwrap()
    };
    let file = file.to_str().unwrap();
    let key = w.alice.verifying().id().to_string();
    let at = "2026-12-20T00:00:00Z";

    let trusted = run(&["verify", file, "--trust-key", &key, "--trust-tsa", anchor.to_str().unwrap(), "--at", at]);
    let text = String::from_utf8(trusted.stdout).unwrap();
    assert_eq!(trusted.status.code(), Some(0), "{text}");
    assert!(text.contains("existed no later than 2026-12-19T12:00:00Z"), "{text}");

    // Without trust in the key, in German.
    let untrusted = run(&["verify", file, "--trust-tsa", anchor.to_str().unwrap(), "--at", at, "--lang", "de"]);
    let text = String::from_utf8(untrusted.stdout).unwrap();
    assert_eq!(untrusted.status.code(), Some(1), "{text}");
    assert!(text.contains("(nicht vertraut)"), "{text}");

    // Without the anchor, the stamp fails.
    let no_anchor = run(&["verify", file, "--trust-key", &key, "--at", at]);
    assert_eq!(no_anchor.status.code(), Some(1));
    assert!(String::from_utf8(no_anchor.stdout).unwrap().contains("time stamp of"));

    let shown = run(&["show", file]);
    let text = String::from_utf8(shown.stdout).unwrap();
    assert_eq!(shown.status.code(), Some(0));
    assert!(
        text.contains("domain example/crypt") && text.contains("approval #1") && text.contains("notes.txt"),
        "{text}"
    );

    assert_eq!(run(&["verify"]).status.code(), Some(2));
    assert_eq!(run(&["verify", "/nonexistent.kproof"]).status.code(), Some(2));
    assert_eq!(run(&["frobnicate", file]).status.code(), Some(2));
}
