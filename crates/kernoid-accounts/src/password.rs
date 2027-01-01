// SPDX-License-Identifier: AGPL-3.0-or-later
//! Passwords of accounts: the policy, and hashes through `kernoid_crypt::password` – Argon2id with the cost OWASP
//! recommends as a minimum (`Cost::LOGIN`: 19 MiB, 2 passes, 1 lane), as PHC strings, so that each records its own
//! cost; a hash made with another cost is replaced at the next successful login.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::{LazyLock, Mutex, OnceLock},
};

use aws_lc_rs::digest;
use kernoid_core::policy::{Level, kernoid::names};
use kernoid_crypt::password::{self as argon2id, Cost};
use kernoid_store::policies::Policies;

use crate::IdentityError;

/// Shortest password, in characters (NIST SP 800-63B asks for at least 8; kernoid asks for more).
pub const MIN_CHARS: usize = 12;
/// Longest password, in bytes – long enough for passphrases, short enough not to be a way to occupy the server.
pub const MAX_BYTES: usize = 1024;

/// Checked against when an account has no password or does not exist, so that the time an answer takes does not
/// tell whether an address exists.
static DUMMY: LazyLock<String> = LazyLock::new(|| hash_unchecked("not a password of anyone").expect("hashing works"));

pub(crate) fn check_policy(password: &str) -> Result<(), IdentityError> {
    if password.chars().count() < MIN_CHARS || password.len() > MAX_BYTES {
        return Err(IdentityError::Refused(format!(
            "a password has at least {MIN_CHARS} characters and at most {MAX_BYTES} bytes"
        )));
    }
    Ok(())
}

pub(crate) fn hash_unchecked(password: &str) -> Result<String, IdentityError> {
    argon2id::hash(password.as_bytes(), Cost::LOGIN)
        .map_err(|error| IdentityError::Refused(format!("cannot hash the password: {error}")))
}

/// What a new password of an account has to be (KPR 0027, 5.3).
#[derive(Debug, Clone)]
pub(crate) struct Rules {
    pub min_chars: usize,
    pub refuse_guessable: bool,
    /// What the person is called: names and addresses.
    pub names: Vec<String>,
    /// Who asks for more than kernoid does, for the error.
    pub origin: [Option<Level>; 2],
}

impl Rules {
    pub(crate) fn new(policies: &Policies, names: Vec<String>) -> Self {
        let length = policies.get(names::PASSWORDS_MIN_LENGTH);
        let guessable = policies.get(names::PASSWORDS_REFUSE_GUESSABLE);
        Self {
            min_chars: length.value.number().and_then(|n| usize::try_from(n).ok()).unwrap_or(MIN_CHARS).max(MIN_CHARS),
            refuse_guessable: guessable.value.flag(),
            names,
            origin: [length.origin, guessable.origin],
        }
    }

    pub(crate) fn check(&self, password: &str) -> Result<(), IdentityError> {
        check_policy(password)?;
        let refused = |policy: &str, origin, message: String| {
            Err(IdentityError::Policy { policy: policy.to_owned(), origin, message })
        };
        if password.chars().count() < self.min_chars {
            let message = format!("a password has at least {} characters here", self.min_chars);
            return refused(names::PASSWORDS_MIN_LENGTH, self.origin[0], message);
        }
        if self.refuse_guessable && guessable(password, &self.names) {
            let message = "the password is easy to guess: a name or address, something repeated or a plain sequence";
            return refused(names::PASSWORDS_REFUSE_GUESSABLE, self.origin[1], message.into());
        }
        if leaked(password) {
            return Err(IdentityError::Refused("the password is in a list of leaked passwords".into()));
        }
        Ok(())
    }

    /// Hashes `password` after checking it. Takes tens of milliseconds: call it off the async threads.
    pub(crate) fn hash(&self, password: &str) -> Result<String, IdentityError> {
        self.check(password)?;
        hash_unchecked(password)
    }
}

/// Whether a password is the person's name or address – maybe with digits or signs around it –, a short piece
/// repeated, or a sequence of the alphabet, the digits or a keyboard.
fn guessable(password: &str, names: &[String]) -> bool {
    let plain =
        |text: &str| text.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect::<String>();
    let word = plain(password);
    let bare = word.trim_matches(|c: char| c.is_numeric());
    let named = names.iter().flat_map(|name| {
        let local = name.split_once('@').map(|(local, _)| plain(local));
        [Some(plain(name)), local].into_iter().flatten()
    });
    for name in named.filter(|name| name.chars().count() >= 3) {
        if word == name || bare == name || (!word.is_empty() && word.replace(&name, "").is_empty()) {
            return true;
        }
    }
    let chars: Vec<char> = password.to_lowercase().chars().collect();
    let repeated = (1..=4).any(|unit| chars.len() > unit && chars.iter().zip(&chars[unit..]).all(|(a, b)| a == b));
    repeated || sequence(&chars)
}

fn sequence(chars: &[char]) -> bool {
    const ROWS: [&str; 5] = [
        "abcdefghijklmnopqrstuvwxyz",
        "1234567890",
        "qwertyuiopasdfghjklzxcvbnm",
        "qwertzuiopasdfghjklyxcvbnm",
        "azertyuiopqsdfghjklmwxcvbn",
    ];
    let text: String = chars.iter().collect();
    let backwards: String = chars.iter().rev().collect();
    ROWS.iter().any(|row| {
        // Around the end, too: 890123.
        let around = row.repeat(chars.len() / row.len() + 2);
        around.contains(&text) || around.contains(&backwards)
    })
}

/// A list of leaked passwords on this machine: lines of SHA-1 in hex, sorted, each maybe followed by `:` and a count –
/// the form in which such lists are given out. Nothing is asked of anybody else.
struct Leaked<F> {
    file: Mutex<F>,
    length: u64,
}

static LEAKED: OnceLock<Leaked<File>> = OnceLock::new();

/// Refuses new passwords in the list at `path` (`login.leaked_passwords`) from now on, in this process.
pub fn refuse_leaked(path: &Path) -> std::io::Result<()> {
    let file = File::open(path)?;
    let length = file.metadata()?.len();
    let list = Leaked { file: Mutex::new(file), length };
    let first = list.line_from(0)?.unwrap_or_default();
    if first.len() != 40 || !first.bytes().all(|b| b.is_ascii_hexdigit()) {
        let wrong = "not a list of SHA-1 hashes in hex, one a line";
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, wrong));
    }
    // The first list stays: a process reads its settings once.
    let _ = LEAKED.set(list);
    Ok(())
}

fn leaked(password: &str) -> bool {
    let Some(list) = LEAKED.get() else { return false };
    list.contains(password).unwrap_or_else(|error| {
        tracing::error!(%error, "the list of leaked passwords cannot be read");
        false
    })
}

impl<F: Read + Seek> Leaked<F> {
    /// The hash of the first line that begins at `at` or after it, in capitals.
    fn line_from(&self, at: u64) -> std::io::Result<Option<String>> {
        let mut file = self.file.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // From one byte before: whether a line begins at `at` shows there.
        file.seek(SeekFrom::Start(at.saturating_sub(1)))?;
        let mut piece = Vec::new();
        (&mut *file).take(256).read_to_end(&mut piece)?;
        let start = match at {
            0 => 0,
            _ => match piece.iter().position(|b| *b == b'\n') {
                Some(end) => end + 1,
                None => return Ok(None),
            },
        };
        let line = piece[start..].split(|b| matches!(b, b'\n' | b'\r' | b':')).next().unwrap_or_default();
        Ok((!line.is_empty()).then(|| String::from_utf8_lossy(line).to_uppercase()))
    }

    fn contains(&self, password: &str) -> std::io::Result<bool> {
        let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
        let wanted = kernoid_codec::base64::hex::encode(hash).to_uppercase();
        let (mut low, mut high) = (0, self.length);
        while low < high {
            let middle = low + (high - low) / 2;
            match self.line_from(middle)? {
                Some(line) if line == wanted => return Ok(true),
                Some(line) if line < wanted => low = middle + 1,
                _ => high = middle,
            }
        }
        Ok(self.line_from(low)?.is_some_and(|line| line == wanted))
    }
}

/// Hashes `password` after checking the policy of every password. Takes tens of milliseconds: call it off the async threads.
pub(crate) fn hash(password: &str) -> Result<String, IdentityError> {
    check_policy(password)?;
    hash_unchecked(password)
}

/// Whether `password` matches `hash`; with no hash, checks against a dummy and says no.
pub(crate) fn verify(hash: Option<&str>, password: &str) -> bool {
    let matches = argon2id::verify(hash.unwrap_or(DUMMY.as_str()), password.as_bytes());
    matches && hash.is_some()
}

/// Whether `hash` was made with another cost than the current one.
pub(crate) fn needs_rehash(hash: &str) -> bool {
    argon2id::needs_rehash(hash, Cost::LOGIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_verify_and_differ() {
        let first = hash("correct horse battery staple").unwrap();
        let second = hash("correct horse battery staple").unwrap();
        assert!(first.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{first}");
        assert_ne!(first, second, "every hash has its own salt");
        assert!(verify(Some(&first), "correct horse battery staple"));
        assert!(!verify(Some(&first), "correct horse battery stapl"));
        assert!(!verify(None, "not a password of anyone"), "the dummy never lets anyone in");
        assert!(!needs_rehash(&first));
    }

    #[test]
    fn old_parameters_are_rehashed() {
        let weak = argon2id::hash(b"correct horse battery staple", Cost { memory_kib: 8 * 1024, passes: 1, lanes: 1 })
            .unwrap();
        assert!(verify(Some(&weak), "correct horse battery staple"));
        assert!(needs_rehash(&weak));
        assert!(needs_rehash("not a phc string"));
    }

    #[test]
    fn what_is_easy_to_guess_is_refused() {
        let names = ["Anna Beispiel", "anna.beispiel@example.org", "abe"].map(str::to_owned);
        for weak in [
            "AnnaBeispiel",
            "anna.beispiel1",
            "Anna Beispiel!",
            "anna.beispiel@example.org",
            "abeabeabeabe",
            "aaaaaaaaaaaa",
            "abababababab",
            "123412341234",
            "123456789012",
            "abcdefghijkl",
            "lkjihgfedcba",
            "qwertzuiopas",
            "QWERTYUIOPAS",
            "098765432109",
        ] {
            assert!(guessable(weak, &names), "{weak}");
        }
        for fine in ["correct horse battery staple", "Anna mag Beispiele sehr", "zwölf Zeichen", "abcdefghijkz"] {
            assert!(!guessable(fine, &names), "{fine}");
        }
    }

    #[test]
    fn a_list_of_leaked_passwords_is_searched() {
        let hash = |text: &str| {
            let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, text.as_bytes());
            kernoid_codec::base64::hex::encode(hash).to_uppercase()
        };
        let mut lines: Vec<String> = (0..500).map(|n| format!("{}:{}", hash(&format!("leaked {n}")), n * n)).collect();
        lines.sort();
        for end in ["\n", "\r\n"] {
            let file = (lines.join(end) + end).into_bytes();
            let length = file.len() as u64;
            let list = Leaked { file: Mutex::new(std::io::Cursor::new(file)), length };
            for n in 0..500 {
                assert!(list.contains(&format!("leaked {n}")).unwrap(), "{n}");
                assert!(!list.contains(&format!("not leaked {n}")).unwrap(), "{n}");
            }
        }
    }

    #[test]
    fn policy() {
        assert!(hash("short").is_err());
        assert!(hash(&"x".repeat(MAX_BYTES + 1)).is_err());
        assert!(check_policy("zwölf Zeichen").is_ok(), "counted in characters, not bytes");
    }
}
