// SPDX-License-Identifier: MIT
//! Checking a package (KPR 0015, 3): [`verify`] is a pure function – no network, no clock but the one passed. The
//! [`Report`] lists the facts that hold, each with what it rests on, and what failed, each with its reason; a program
//! decides which facts it needs ([`Report::requires`]).

use std::{collections::BTreeSet, fmt, sync::Arc};

use kernoid_base::Sha256Hash;
use kernoid_base::log::{Event, EventHash, checkpoint::Checkpoint};
use kernoid_crypt::pki::{time::Time, x509::Certificate};
use kernoid_crypt::{Domain, pq::HybridVerifyingKey, signed::Signed};

use crate::{
    event::target_of,
    package::Package,
    tsp::{Revocation, Timestamp, TokenError},
};

/// Who decides whether a key may sign an event: the program's roster or rule set.
pub type Rule = Arc<dyn Fn(&Sha256Hash, &Event) -> bool + Send + Sync>;

/// What the verifier trusts – never anything because it is in the package.
#[derive(Clone)]
pub struct Trust {
    domain: Domain,
    keys: BTreeSet<Sha256Hash>,
    rule: Option<Rule>,
    anchors: Vec<Certificate>,
}

impl fmt::Debug for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trust")
            .field("domain", &self.domain.label)
            .field("keys", &self.keys)
            .field("rule", &self.rule.is_some())
            .field("anchors", &self.anchors)
            .finish()
    }
}

impl Trust {
    /// Nothing trusted yet; signatures checked in `domain`.
    pub fn new(domain: Domain) -> Self {
        Trust { domain, keys: BTreeSet::new(), rule: None, anchors: Vec::new() }
    }

    /// Trusts a signer's key, by its id.
    pub fn key(mut self, id: Sha256Hash) -> Self {
        self.keys.insert(id);
        self
    }

    /// Trusts a key for an event when `rule` says so – a roster, a program's rule set.
    pub fn rule(mut self, rule: impl Fn(&Sha256Hash, &Event) -> bool + Send + Sync + 'static) -> Self {
        self.rule = Some(Arc::new(rule));
        self
    }

    /// Trusts a TSA's trust anchor.
    pub fn anchor(mut self, anchor: Certificate) -> Self {
        self.anchors.push(anchor);
        self
    }

    /// The domain.
    pub fn domain(&self) -> Domain {
        self.domain
    }

    fn trusts(&self, key: &Sha256Hash, event: &Event) -> bool {
        self.keys.contains(key) || self.rule.as_ref().is_some_and(|rule| rule(key, event))
    }
}

/// A fact the report establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    /// The event was signed by the key (both halves, in the trusted domain); whether the key is trusted.
    Signed {
        /// The event's identity.
        event: EventHash,
        /// Its kind.
        kind: String,
        /// The key.
        key: Sha256Hash,
        /// Whether the verifier trusts the key for it.
        trusted: bool,
    },
    /// The event is one of a checkpoint's (or head's) events – a log of `count` events with that root.
    InLog {
        /// The event.
        event: EventHash,
        /// The checkpoint's (or head's) event.
        checkpoint: EventHash,
        /// The checkpoint's number of events.
        count: u64,
        /// The checkpoint's root.
        root: Sha256Hash,
    },
    /// A TSA attests that the target existed no later than `latest`.
    Stamped {
        /// SHA-256 over the bytes stamped.
        target: Sha256Hash,
        /// The event, when the target is a signed object of the package.
        event: Option<EventHash>,
        /// `genTime`.
        time: Time,
        /// `genTime` plus the accuracy.
        latest: Time,
        /// The TSA's certificate's subject.
        tsa: String,
        /// The subject of the trust anchor its chain ends in.
        anchor: String,
        /// What the revocation data said.
        revocation: Revocation,
    },
    /// So the event existed no later than `latest`: stamped itself (`via` none), or in a checkpoint stamped.
    ExistedBy {
        /// The event.
        event: EventHash,
        /// The time.
        latest: Time,
        /// The checkpoint (or head) whose time stamp dates it, if not its own.
        via: Option<EventHash>,
        /// The TSA.
        tsa: String,
    },
    /// The attachment's bytes are those of its hash.
    Attachment {
        /// The hash.
        hash: Sha256Hash,
        /// Its name.
        name: Option<String>,
    },
    /// A claim names something in the package; what it means is the program's.
    Claim {
        /// Its kind.
        kind: String,
        /// What it is about.
        about: Sha256Hash,
        /// Its text.
        text: String,
    },
}

/// Something that failed, with its reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The package says another domain than the verifier's: no signature can hold.
    Domain {
        /// The package's.
        package: String,
        /// The verifier's.
        trusted: String,
    },
    /// A key whose id is not SHA-256 of its bytes.
    KeyId(Sha256Hash),
    /// A signed object whose key the package does not carry.
    NoKey {
        /// The event.
        event: EventHash,
        /// The key named.
        key: Sha256Hash,
    },
    /// A signature that does not hold.
    Signature {
        /// The event.
        event: EventHash,
        /// Why.
        reason: String,
    },
    /// A checkpoint or head whose payload is none.
    Checkpoint(EventHash),
    /// An inclusion that does not hold, or names what the package does not carry.
    Inclusion {
        /// The event.
        event: EventHash,
        /// The checkpoint.
        checkpoint: EventHash,
    },
    /// A time stamp refused.
    Timestamp {
        /// Its target.
        target: Sha256Hash,
        /// Why.
        reason: TokenError,
    },
    /// A time stamp of nothing the package carries.
    StampTarget(Sha256Hash),
    /// A certificate the package carries that cannot be read.
    Certificate(String),
    /// An attachment whose bytes are not those of its hash.
    Attachment(Sha256Hash),
    /// A claim about nothing in the package.
    Claim(Sha256Hash),
}

/// What a program needs of a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Need {
    /// The event was signed by a key the verifier trusts.
    Signed(EventHash),
    /// The event is in a checkpoint's log.
    InLog(EventHash),
    /// The event existed no later than the time.
    ExistedBy(EventHash, Time),
    /// Nothing failed.
    NoFailure,
}

/// The report of [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The time the report is made for.
    pub now: Time,
    /// The facts that hold.
    pub facts: Vec<Fact>,
    /// What failed.
    pub failures: Vec<Failure>,
}

impl Report {
    /// Whether the event was signed by a trusted key.
    pub fn signed_by_trusted(&self, event: &EventHash) -> bool {
        self.facts.iter().any(|f| matches!(f, Fact::Signed { event: e, trusted: true, .. } if e == event))
    }

    /// Whether the event is in a checkpoint's log.
    pub fn in_log(&self, event: &EventHash) -> bool {
        self.facts.iter().any(|f| matches!(f, Fact::InLog { event: e, .. } if e == event))
    }

    /// The earliest time the event is shown to have existed by.
    pub fn existed_by(&self, event: &EventHash) -> Option<Time> {
        self.facts
            .iter()
            .filter_map(|f| match f {
                Fact::ExistedBy { event: e, latest, .. } if e == event => Some(*latest),
                _ => None,
            })
            .min()
    }

    /// The needs that do not hold; none means all do.
    pub fn requires(&self, needs: &[Need]) -> Result<(), Vec<Need>> {
        let missing: Vec<Need> = needs
            .iter()
            .filter(|need| match need {
                Need::Signed(event) => !self.signed_by_trusted(event),
                Need::InLog(event) => !self.in_log(event),
                Need::ExistedBy(event, at) => self.existed_by(event).is_none_or(|t| t > *at),
                Need::NoFailure => !self.failures.is_empty(),
            })
            .cloned()
            .collect();
        if missing.is_empty() { Ok(()) } else { Err(missing) }
    }
}

/// Checks everything in `package` against `trust`, for the time `now` (KPR 0015, 3): every signature, every
/// inclusion, every time stamp against its target, every attachment's hash, every claim's reference.
pub fn verify(package: &Package, trust: &Trust, now: Time) -> Report {
    let mut facts = Vec::new();
    let mut failures = Vec::new();
    if package.domain != trust.domain.label {
        failures.push(Failure::Domain { package: package.domain.clone(), trusted: trust.domain.label.to_owned() });
    }

    // Keys and signatures.
    for key in &package.keys {
        if Sha256Hash::of(&key.verifying.0) != key.id {
            failures.push(Failure::KeyId(key.id));
        }
    }
    for signed in package.signed() {
        check_signed(signed, package, trust, &mut facts, &mut failures);
    }

    // Inclusions.
    for inclusion in &package.inclusions {
        let checkpoint = package.checkpoints.iter().chain(&package.heads).find(|c| c.id() == inclusion.checkpoint);
        let read = checkpoint.map(|c| Checkpoint::from_event(c.event()));
        match read {
            Some(Ok(checkpoint))
                if package.find(&inclusion.event).is_some()
                    && checkpoint.covers(&inclusion.event, &inclusion.proof()) =>
            {
                facts.push(Fact::InLog {
                    event: inclusion.event,
                    checkpoint: inclusion.checkpoint,
                    count: checkpoint.count,
                    root: checkpoint.root,
                });
            }
            Some(Err(_)) => failures.push(Failure::Checkpoint(inclusion.checkpoint)),
            _ => failures.push(Failure::Inclusion { event: inclusion.event, checkpoint: inclusion.checkpoint }),
        }
    }

    // Time stamps.
    let mut more = Vec::new();
    for entry in &package.timestamps {
        for der in &entry.certificates {
            match Certificate::read(&der.0) {
                Ok(certificate) => more.push(certificate),
                Err(e) => failures.push(Failure::Certificate(e.to_string())),
            }
        }
    }
    for entry in &package.timestamps {
        let signed = package.stamped(&entry.target);
        let bytes = match signed {
            Some(signed) => target_of(signed),
            None => match package.attachments.iter().find(|a| a.hash == entry.target) {
                Some(attachment) => attachment.bytes.0.clone(),
                None => {
                    failures.push(Failure::StampTarget(entry.target));
                    continue;
                }
            },
        };
        let revocation: Vec<Vec<u8>> = entry.revocation.iter().map(|b| b.0.clone()).collect();
        let checked = Timestamp::read(&entry.token.0)
            .and_then(|token| token.check(&bytes, &trust.anchors, &more, &revocation, now));
        match checked {
            Ok(stamped) => {
                let event = signed.map(Signed::id);
                facts.push(Fact::Stamped {
                    target: entry.target,
                    event,
                    time: stamped.time,
                    latest: stamped.latest,
                    tsa: stamped.tsa.clone(),
                    anchor: stamped.anchor,
                    revocation: stamped.revocation,
                });
                if let Some(event) = event {
                    facts.push(Fact::ExistedBy { event, latest: stamped.latest, via: None, tsa: stamped.tsa.clone() });
                    // The events a stamped checkpoint covers existed by then too: the root was stamped, the path
                    // leads to it – whoever signed the checkpoint.
                    let covered: Vec<EventHash> = facts
                        .iter()
                        .filter_map(|f| match f {
                            Fact::InLog { event: e, checkpoint, .. } if *checkpoint == event => Some(*e),
                            _ => None,
                        })
                        .collect();
                    for covered in covered {
                        facts.push(Fact::ExistedBy {
                            event: covered,
                            latest: stamped.latest,
                            via: Some(event),
                            tsa: stamped.tsa.clone(),
                        });
                    }
                }
            }
            Err(reason) => failures.push(Failure::Timestamp { target: entry.target, reason }),
        }
    }

    // Attachments and claims.
    for attachment in &package.attachments {
        if Sha256Hash::of(&attachment.bytes.0) == attachment.hash {
            facts.push(Fact::Attachment { hash: attachment.hash, name: attachment.name.clone() });
        } else {
            failures.push(Failure::Attachment(attachment.hash));
        }
    }
    for claim in &package.claims {
        if package.names_it(&claim.about) {
            facts.push(Fact::Claim { kind: claim.kind.clone(), about: claim.about, text: claim.text.clone() });
        } else {
            failures.push(Failure::Claim(claim.about));
        }
    }
    Report { now, facts, failures }
}

fn check_signed(signed: &Signed, package: &Package, trust: &Trust, facts: &mut Vec<Fact>, failures: &mut Vec<Failure>) {
    let event = signed.id();
    let Some(key) = package.keys.iter().find(|k| k.id == *signed.key()) else {
        failures.push(Failure::NoKey { event, key: *signed.key() });
        return;
    };
    let verifying = HybridVerifyingKey(key.verifying.0.clone());
    match signed.verify(trust.domain, &verifying) {
        Ok(verified) => facts.push(Fact::Signed {
            event,
            kind: verified.kind.clone(),
            key: key.id,
            trusted: trust.trusts(&key.id, verified),
        }),
        Err(e) => failures.push(Failure::Signature { event, reason: e.to_string() }),
    }
}

/// The language of a report's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// English.
    En,
    /// German.
    De,
}

fn short(hash: &Sha256Hash) -> String {
    let text = hash.to_string();
    format!("{}…", &text[..19.min(text.len())])
}

/// Whether a character changes how the text around it is shown instead of being shown itself: line breaks and other
/// controls, what turns the direction of writing, what has no width.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Text a package or a certificate brings, on one line: nobody has checked it, and it is not to look like a line of the
/// report. Hidden characters are written as their numbers.
pub fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_hidden(c) { out.extend(c.escape_unicode()) } else { out.push(c) }
    }
    out
}

/// The same in quotation marks, so that it is seen where it begins and ends.
pub fn quoted(text: &str) -> String {
    format!("\"{}\"", one_line(&text.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// A name as programs give them (`note`, `kernoid.checkpoint`) as it is, anything else quoted.
pub fn name(text: &str) -> String {
    let is_name = !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:/@".contains(&b));
    if is_name { text.to_owned() } else { quoted(text) }
}

impl Report {
    /// The report in plain words, one line a fact or failure. What the package says itself – names, claims – is quoted,
    /// and stays on its line.
    pub fn render(&self, lang: Lang) -> String {
        let de = lang == Lang::De;
        let mut out = String::new();
        out.push_str(&if de { format!("Prüfung für {}\n", self.now) } else { format!("Checked for {}\n", self.now) });
        for fact in &self.facts {
            let line = match fact {
                Fact::Signed { event, kind, key, trusted } => {
                    let kind = name(kind);
                    let trust = match (de, trusted) {
                        (true, true) => "vertraut",
                        (true, false) => "nicht vertraut",
                        (false, true) => "trusted",
                        (false, false) => "not trusted",
                    };
                    if de {
                        format!(
                            "Ereignis {} ({kind}) ist von Schlüssel {} signiert ({trust})",
                            short(event),
                            short(key)
                        )
                    } else {
                        format!("event {} ({kind}) was signed by key {} ({trust})", short(event), short(key))
                    }
                }
                Fact::InLog { event, checkpoint, count, root } => {
                    if de {
                        format!(
                            "Ereignis {} gehört zum Log von Checkpoint {} ({count} Ereignisse, Wurzel {})",
                            short(event),
                            short(checkpoint),
                            short(root)
                        )
                    } else {
                        format!(
                            "event {} is in the log of checkpoint {} ({count} events, root {})",
                            short(event),
                            short(checkpoint),
                            short(root)
                        )
                    }
                }
                Fact::Stamped { target, latest, tsa, anchor, revocation, .. } => {
                    let (tsa, anchor) = (one_line(&tsa.to_string()), one_line(&anchor.to_string()));
                    let revocation = match (de, revocation) {
                        (true, Revocation::NotRevoked(_)) => "nicht widerrufen".to_owned(),
                        (true, Revocation::Unknown) => "Widerruf nicht geprüft".to_owned(),
                        (true, Revocation::RevokedLater(t)) => format!("widerrufen erst {t}"),
                        (false, Revocation::NotRevoked(_)) => "not revoked".to_owned(),
                        (false, Revocation::Unknown) => "revocation not checked".to_owned(),
                        (false, Revocation::RevokedLater(t)) => format!("revoked only at {t}"),
                    };
                    if de {
                        format!(
                            "{} bestand spätestens {latest} laut Zeitstempeldienst {tsa}, Kette bis {anchor} ({revocation})",
                            short(target)
                        )
                    } else {
                        format!(
                            "{} existed no later than {latest} according to TSA {tsa}, chain to {anchor} ({revocation})",
                            short(target)
                        )
                    }
                }
                Fact::ExistedBy { event, latest, via, .. } => match (de, via) {
                    (true, Some(via)) => format!(
                        "also bestand Ereignis {} spätestens {latest} (über Checkpoint {})",
                        short(event),
                        short(via)
                    ),
                    (true, None) => format!("also bestand Ereignis {} spätestens {latest}", short(event)),
                    (false, Some(via)) => {
                        format!(
                            "so event {} existed no later than {latest} (by checkpoint {})",
                            short(event),
                            short(via)
                        )
                    }
                    (false, None) => format!("so event {} existed no later than {latest}", short(event)),
                },
                Fact::Attachment { hash, name } => {
                    let name = name.as_deref().map(|n| format!(" ({})", quoted(n))).unwrap_or_default();
                    if de {
                        format!("Anhang {}{name} ist unverändert", short(hash))
                    } else {
                        format!("attachment {}{name} is intact", short(hash))
                    }
                }
                Fact::Claim { kind, about, text } => {
                    let (kind, text) = (name(kind), quoted(text));
                    if de {
                        format!("Aussage {kind} über {}: {text}", short(about))
                    } else {
                        format!("claim {kind} about {}: {text}", short(about))
                    }
                }
            };
            out.push_str("  ✓ ");
            out.push_str(&line);
            out.push('\n');
        }
        for failure in &self.failures {
            let line = match failure {
                Failure::Domain { package, trusted } => {
                    let package = name(package);
                    if de {
                        format!("das Paket ist für die Domäne {package}, geprüft wird {trusted}")
                    } else {
                        format!("the package is of domain {package}, the check of {trusted}")
                    }
                }
                Failure::KeyId(id) => {
                    if de {
                        format!("Schlüssel {} passt nicht zu seiner Kennung", short(id))
                    } else {
                        format!("key {} does not match its id", short(id))
                    }
                }
                Failure::NoKey { event, key } => {
                    if de {
                        format!("Ereignis {}: Schlüssel {} fehlt im Paket", short(event), short(key))
                    } else {
                        format!("event {}: the package lacks key {}", short(event), short(key))
                    }
                }
                Failure::Signature { event, reason } => {
                    let reason = one_line(&reason.to_string());
                    if de {
                        format!("Ereignis {}: Signatur ungültig ({reason})", short(event))
                    } else {
                        format!("event {}: signature not valid ({reason})", short(event))
                    }
                }
                Failure::Checkpoint(id) => {
                    if de {
                        format!("Checkpoint {} ist keiner", short(id))
                    } else {
                        format!("checkpoint {} is none", short(id))
                    }
                }
                Failure::Inclusion { event, checkpoint } => {
                    if de {
                        format!(
                            "Ereignis {} gehört nicht nachweislich zu Checkpoint {}",
                            short(event),
                            short(checkpoint)
                        )
                    } else {
                        format!("event {} is not shown to be in checkpoint {}", short(event), short(checkpoint))
                    }
                }
                Failure::Timestamp { target, reason } => {
                    let reason = one_line(&reason.to_string());
                    if de {
                        format!("Zeitstempel von {} abgelehnt: {reason}", short(target))
                    } else {
                        format!("time stamp of {} refused: {reason}", short(target))
                    }
                }
                Failure::StampTarget(target) => {
                    if de {
                        format!("Zeitstempel von {}, das nicht im Paket ist", short(target))
                    } else {
                        format!("time stamp of {}, which the package does not carry", short(target))
                    }
                }
                Failure::Certificate(reason) => {
                    let reason = one_line(&reason.to_string());
                    if de {
                        format!("Zertifikat nicht lesbar: {reason}")
                    } else {
                        format!("a certificate cannot be read: {reason}")
                    }
                }
                Failure::Attachment(hash) => {
                    if de {
                        format!("Anhang {} ist verändert", short(hash))
                    } else {
                        format!("attachment {} was changed", short(hash))
                    }
                }
                Failure::Claim(about) => {
                    if de {
                        format!("Aussage über {}, das nicht im Paket ist", short(about))
                    } else {
                        format!("a claim about {}, which the package does not carry", short(about))
                    }
                }
            };
            out.push_str("  ✗ ");
            out.push_str(&line);
            out.push('\n');
        }
        out
    }
}
