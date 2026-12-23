// SPDX-License-Identifier: MIT
//! Internationalised domain names, kernoid's own: UTS #46 (Unicode IDNA Compatibility Processing) with its mapping
//! table, nontransitional, and Punycode (RFC 3492, [`punycode`]) – written from the standards, tested with Unicode's
//! IdnaTestV2.txt.
//!
//! [`to_ascii`] and [`to_unicode`] are UTS #46's ToASCII and ToUnicode (sections 4, 4.1, 4.2, 4.3): map, normalize to
//! NFC, break into labels, decode `xn--` labels, check each label – NFC, hyphens, marks, statuses, STD3's ASCII
//! rules, the CONTEXTJ rules of RFC 5892, appendix A, and the Bidi rule of RFC 5893, section 2 – and, for ToASCII,
//! encode labels that are not ASCII and check the lengths of DNS. Which checks run is [`Options`]; transitional
//! processing (deprecated by UTS #46) is not offered. [`domain_to_ascii`] is the URL Standard's "domain to ASCII",
//! the profile of the mail and web: [`Options::default`].
//!
//! The tables (`tables.rs`) are generated from Unicode's files of the version Rust's `char` has, 17.0 (`tests/idna.rs`
//! writes them again with `KERNOID_CODEC_WRITE_TABLES=1`).

mod nfc;
pub mod punycode;
mod tables;

pub use nfc::nfc;

/// UTS #46's status of a code point (section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Valid,
    Ignored,
    Mapped,
    Deviation,
    Disallowed,
}

/// The Bidi_Class values RFC 5893 names (`Other` for the rest; L is the default).
#[allow(clippy::upper_case_acronyms, reason = "Unicode's names of the values")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bidi {
    L,
    R,
    AL,
    AN,
    EN,
    ES,
    CS,
    ET,
    ON,
    BN,
    NSM,
    Other,
}

/// The Joining_Type values RFC 5892's CONTEXTJ rule names (U and C for the rest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Joining {
    L,
    R,
    D,
    T,
}

/// UTS #46's flags (section 4); nontransitional processing always.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// CheckHyphens: no `-` at a label's start or end, none in its third and fourth position. Off, a label still may
    /// not begin with `xn--` after decoding.
    pub check_hyphens: bool,
    /// CheckBidi: the Bidi rule of RFC 5893 for every label of a domain name with right-to-left characters.
    pub check_bidi: bool,
    /// CheckJoiners: the CONTEXTJ rules of RFC 5892, appendix A, for ZERO WIDTH (NON-)JOINER.
    pub check_joiners: bool,
    /// UseSTD3ASCIIRules: ASCII in a label only as `a`–`z`, `0`–`9` and `-`.
    pub use_std3_ascii_rules: bool,
    /// VerifyDnsLength (ToASCII only): the name 1 to 253 octets, each label 1 to 63, no empty root label.
    pub verify_dns_length: bool,
}

impl Options {
    /// The URL Standard's "domain to ASCII" without `beStrict`: Bidi and joiners checked, hyphens, STD3's ASCII rules
    /// and lengths not.
    pub const URL: Options = Options {
        check_hyphens: false,
        check_bidi: true,
        check_joiners: true,
        use_std3_ascii_rules: false,
        verify_dns_length: false,
    };
    /// Every check on – as IdnaTestV2.txt expects it, and as the URL Standard's `beStrict`.
    pub const STRICT: Options = Options {
        check_hyphens: true,
        check_bidi: true,
        check_joiners: true,
        use_std3_ascii_rules: true,
        verify_dns_length: true,
    };
}

impl Default for Options {
    /// [`Options::URL`].
    fn default() -> Self {
        Self::URL
    }
}

/// Why a domain name failed: the first problem found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid domain name: {}", self.0)
    }
}

impl std::error::Error for Invalid {}

/// `domain` as ASCII for DNS, with [`Options::URL`] – what the `idna` crate's `domain_to_ascii` gives.
pub fn domain_to_ascii(domain: &str) -> Result<String, Invalid> {
    to_ascii(domain, &Options::URL)
}

/// UTS #46's ToASCII (section 4.2).
pub fn to_ascii(domain: &str, options: &Options) -> Result<String, Invalid> {
    let (labels, problem) = process(domain, options);
    if let Some(problem) = problem {
        return Err(problem);
    }
    let mut ascii = Vec::with_capacity(labels.len());
    for label in labels {
        if label.is_ascii() {
            ascii.push(label);
        } else {
            let encoded = punycode::encode(&label).map_err(|_| Invalid("a label Punycode cannot encode"))?;
            ascii.push(format!("xn--{encoded}"));
        }
    }
    let ascii = ascii.join(".");
    if options.verify_dns_length {
        if ascii.is_empty() || ascii.len() > 253 {
            return Err(Invalid("a name of no or more than 253 octets"));
        }
        if ascii.split('.').any(|label| label.is_empty() || label.len() > 63) {
            return Err(Invalid("a label of no or more than 63 octets"));
        }
    }
    Ok(ascii)
}

/// UTS #46's ToUnicode (section 4.3): the name as Unicode – always – and whether it was valid.
pub fn to_unicode(domain: &str, options: &Options) -> (String, Result<(), Invalid>) {
    let (labels, problem) = process(domain, options);
    (labels.join("."), problem.map_or(Ok(()), Err))
}

fn status(c: char) -> (Status, &'static str) {
    let cp = u32::from(c);
    let index = tables::STATUS.partition_point(|&(start, _, _)| start <= cp) - 1;
    let (_, status, mapping) = tables::STATUS[index];
    (status, mapping)
}

fn in_ranges<T: Copy>(table: &[(u32, u32, T)], c: char) -> Option<T> {
    let cp = u32::from(c);
    let index = table.partition_point(|&(_, end, _)| end < cp);
    table.get(index).filter(|&&(start, _, _)| start <= cp).map(|&(_, _, value)| value)
}

fn is_mark(c: char) -> bool {
    let cp = u32::from(c);
    let index = tables::MARKS.partition_point(|&(_, end)| end < cp);
    tables::MARKS.get(index).is_some_and(|&(start, _)| start <= cp)
}

fn bidi(c: char) -> Bidi {
    in_ranges(tables::BIDI, c).unwrap_or(Bidi::L)
}

/// Section 4's processing: the labels (decoded where they were Punycode) and the first problem.
fn process(domain: &str, options: &Options) -> (Vec<String>, Option<Invalid>) {
    // 1. Map.
    let mut mapped = String::with_capacity(domain.len());
    for c in domain.chars() {
        match status(c) {
            (Status::Ignored, _) => {}
            (Status::Mapped, mapping) => mapped.push_str(mapping),
            _ => mapped.push(c),
        }
    }
    // 2. Normalize; 3. break.
    let normalized = nfc::nfc(&mapped);
    let mut problem = None;
    let mut labels = Vec::new();
    // 4. Convert and validate.
    for label in normalized.split('.') {
        let mut found = |invalid: Invalid| {
            problem.get_or_insert(invalid);
        };
        if let Some(encoded) = label.strip_prefix("xn--") {
            if !encoded.is_ascii() {
                found(Invalid("a Punycode label that is not ASCII"));
                labels.push(label.to_owned());
                continue;
            }
            let decoded = match punycode::decode(encoded) {
                Ok(decoded) => decoded,
                Err(_) => {
                    found(Invalid("a Punycode label that does not decode"));
                    labels.push(label.to_owned());
                    continue;
                }
            };
            if decoded.is_empty() || decoded.is_ascii() {
                found(Invalid("a Punycode label of nothing or only ASCII"));
            }
            if let Err(invalid) = validate(&decoded, options, true) {
                found(invalid);
            }
            labels.push(decoded);
        } else {
            if let Err(invalid) = validate(label, options, false) {
                found(invalid);
            }
            labels.push(label.to_owned());
        }
    }
    // The Bidi rule, for a domain name with right-to-left characters.
    if options.check_bidi
        && problem.is_none()
        && labels.iter().any(|label| label.chars().any(|c| matches!(bidi(c), Bidi::R | Bidi::AL | Bidi::AN)))
    {
        for label in labels.iter().filter(|label| !label.is_empty()) {
            if let Err(invalid) = bidi_rule(label) {
                problem = Some(invalid);
                break;
            }
        }
    }
    (labels, problem)
}

/// The validity criteria of section 4.1 for one label (an empty one passes).
fn validate(label: &str, options: &Options, decoded: bool) -> Result<(), Invalid> {
    let Some(first) = label.chars().next() else { return Ok(()) };
    if decoded && nfc::nfc(label) != label {
        return Err(Invalid("a label not in NFC"));
    }
    if options.check_hyphens {
        if label.chars().nth(2) == Some('-') && label.chars().nth(3) == Some('-') {
            return Err(Invalid("a label with `--` in its third and fourth position"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(Invalid("a label that begins or ends with `-`"));
        }
    } else if label.starts_with("xn--") {
        return Err(Invalid("a label that begins with `xn--`"));
    }
    if label.contains('.') {
        return Err(Invalid("a label with a full stop"));
    }
    if is_mark(first) {
        return Err(Invalid("a label that begins with a combining mark"));
    }
    for c in label.chars() {
        if !matches!(status(c).0, Status::Valid | Status::Deviation) {
            return Err(Invalid("a character not valid in IDNA"));
        }
        if options.use_std3_ascii_rules && c.is_ascii() && !matches!(c, 'a'..='z' | '0'..='9' | '-') {
            return Err(Invalid("ASCII that STD3's rules do not allow"));
        }
    }
    if options.check_joiners {
        contextj(label)?;
    }
    Ok(())
}

/// RFC 5892, appendix A.1 and A.2: ZERO WIDTH NON-JOINER after a virama or between joining letters, ZERO WIDTH
/// JOINER after a virama.
fn contextj(label: &str) -> Result<(), Invalid> {
    const VIRAMA: u8 = 9;
    let chars: Vec<char> = label.chars().collect();
    for (at, &c) in chars.iter().enumerate() {
        if c != '\u{200C}' && c != '\u{200D}' {
            continue;
        }
        if at > 0 && nfc::ccc(chars[at - 1]) == VIRAMA {
            continue;
        }
        if c == '\u{200D}' {
            return Err(Invalid("ZERO WIDTH JOINER not after a virama"));
        }
        let joining = |c: char| in_ranges(tables::JOINING, c);
        let before = chars[..at].iter().rev().map(|&c| joining(c)).find(|kind| *kind != Some(Joining::T));
        let after = chars[at + 1..].iter().map(|&c| joining(c)).find(|kind| *kind != Some(Joining::T));
        let joins = matches!(before, Some(Some(Joining::L | Joining::D)))
            && matches!(after, Some(Some(Joining::R | Joining::D)));
        if !joins {
            return Err(Invalid("ZERO WIDTH NON-JOINER neither after a virama nor between joining letters"));
        }
    }
    Ok(())
}

/// RFC 5893, section 2: the six conditions of the Bidi rule for one label.
fn bidi_rule(label: &str) -> Result<(), Invalid> {
    let classes: Vec<Bidi> = label.chars().map(bidi).collect();
    let last = classes.iter().rev().find(|&&class| class != Bidi::NSM).copied();
    match classes[0] {
        Bidi::R | Bidi::AL => {
            use Bidi::*;
            if !classes.iter().all(|class| matches!(class, R | AL | AN | EN | ES | CS | ET | ON | BN | NSM)) {
                return Err(Invalid("a right-to-left label with a character the Bidi rule does not allow"));
            }
            if !matches!(last, Some(R | AL | EN | AN)) {
                return Err(Invalid("a right-to-left label that ends wrongly"));
            }
            if classes.contains(&EN) && classes.contains(&AN) {
                return Err(Invalid("a right-to-left label with European and Arabic digits"));
            }
        }
        Bidi::L => {
            use Bidi::*;
            if !classes.iter().all(|class| matches!(class, L | EN | ES | CS | ET | ON | BN | NSM)) {
                return Err(Invalid("a left-to-right label with a character the Bidi rule does not allow"));
            }
            if !matches!(last, Some(L | EN)) {
                return Err(Invalid("a left-to-right label that ends wrongly"));
            }
        }
        _ => return Err(Invalid("a label that begins with neither L, R nor AL")),
    }
    Ok(())
}
