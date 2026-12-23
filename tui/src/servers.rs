// SPDX-License-Identifier: AGPL-3.0-or-later
//! Servers outside the domain of an address: DNS names them (`_jmap._tcp`, RFC 8620, 2.2), and DNS can be forged – the
//! certificate of whoever forged it is valid for their own host. So the person confirms such a server before the
//! password goes there, once: what was confirmed is kept as lines `<domain> <host>:<port>`.

use std::{
    io::{ErrorKind, Write},
    path::Path,
};

use kernoid_client::srv::Target;

/// Whether `host` is `domain` or a host in it.
pub fn is_within(domain: &str, host: &str) -> bool {
    let clean = |name: &str| name.trim_end_matches('.').to_ascii_lowercase();
    let (domain, host) = (clean(domain), clean(host));
    !domain.is_empty() && (host == domain || host.strip_suffix(&domain).is_some_and(|rest| rest.ends_with('.')))
}

/// Whether the password may go to `target`, which DNS names for `domain`: a host in the domain, one confirmed before
/// (kept in `file`), or one `ask` confirms now – which is kept.
pub fn is_allowed(
    domain: &str,
    target: &Target,
    file: Option<&Path>,
    ask: impl FnOnce() -> Result<bool, String>,
) -> Result<bool, String> {
    if is_within(domain, &target.host) {
        return Ok(true);
    }
    let line = format!("{} {}:{}", domain.to_ascii_lowercase(), target.host.to_ascii_lowercase(), target.port);
    let kept = match file.map(std::fs::read_to_string) {
        Some(Ok(text)) => text,
        Some(Err(error)) if error.kind() != ErrorKind::NotFound => return Err(error.to_string()),
        _ => String::new(),
    };
    if kept.lines().any(|known| known == line) {
        return Ok(true);
    }
    if !ask()? {
        return Ok(false);
    }
    if let Some(file) = file {
        let keep = || -> std::io::Result<()> {
            if let Some(directory) = file.parent() {
                std::fs::create_dir_all(directory)?;
            }
            writeln!(std::fs::OpenOptions::new().create(true).append(true).open(file)?, "{line}")
        };
        keep().map_err(|error| format!("{}: {error}", file.display()))?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str, port: u16) -> Target {
        Target { host: host.into(), port, priority: 0, weight: 0 }
    }

    #[test]
    fn hosts_in_the_domain() {
        for host in ["firma.example", "login.firma.example", "Login.Firma.Example.", "a.b.firma.example"] {
            assert!(is_within("firma.example", host), "{host}");
        }
        for host in ["evilfirma.example", "firma.example.evil.example", "example", "", "login.firma.example.com"] {
            assert!(!is_within("firma.example", host), "{host}");
        }
        assert!(!is_within("", "firma.example"));
        assert!(!is_within("", ""));
    }

    #[test]
    fn a_server_outside_the_domain_is_confirmed_once() {
        let directory = std::env::temp_dir().join(format!("kernoid-tui-servers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let file = directory.join("kernoid").join("servers");
        let never = || -> Result<bool, String> { panic!("asked") };
        let host = target("login.provider.example", 443);
        assert_eq!(is_allowed("firma.example", &target("login.firma.example", 443), Some(&file), never), Ok(true));
        assert_eq!(is_allowed("firma.example", &host, Some(&file), || Ok(false)), Ok(false));
        assert!(!file.exists(), "a no is not kept");
        assert_eq!(is_allowed("firma.example", &host, Some(&file), || Ok(true)), Ok(true));
        assert_eq!(is_allowed("Firma.example", &host, Some(&file), never), Ok(true));
        // Another host, port or domain is another question.
        for (domain, other) in [
            ("firma.example", target("evil.example", 443)),
            ("firma.example", target("login.provider.example", 8443)),
            ("other.example", host.clone()),
        ] {
            assert_eq!(is_allowed(domain, &other, Some(&file), || Ok(false)), Ok(false), "{domain} {other:?}");
        }
        assert_eq!(is_allowed("firma.example", &host, None, || Ok(false)), Ok(false));
        std::fs::remove_dir_all(directory).unwrap();
    }
}
