// SPDX-License-Identifier: AGPL-3.0-or-later
//! Which events and spans are logged: `log.filter` or `RUST_LOG`, a comma-separated list of directives.
//!
//! - `level` – the level of everything no other directive names: `trace`, `debug`, `info`, `warn`, `error` or `off`
//!   (any case), or `0` (off) to `5` (trace).
//! - `target=level` – the level of a target and of every target that starts with it (`kernoid_smtp` takes in
//!   `kernoid_smtp::outbound`); the longest matching target decides.
//! - `target` alone – every level of that target.
//!
//! Libraries that report what kernoid reports itself, or what is no fault, stay silent unless a directive names them
//! ([`Filter::from_setting_or_env`]).
//!
//! Without a matching directive nothing is logged. `info,kernoid_smtp=debug,sqlx=warn` logs `info` and above, the
//! SMTP crate from `debug`, sqlx from `warn`. Directives of spans and fields (`target[span{field}]=level`) are not
//! supported and refused.

use std::fmt;

use tracing_core::{Level, LevelFilter};

/// Targets that only a directive of their own lets log: `hickory_net` writes whole DNS answers as warnings and errors
/// where a name server does no DNSSEC, `rustls_platform_verifier` an error for each certificate it refuses, without
/// saying whose. kernoid says both in a line of its own, with what it means and for which host.
const QUIET: [&str; 2] = ["hickory_net::dnssec", "rustls_platform_verifier"];

/// A parsed filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Targets with their level, the longest first.
    targets: Vec<(String, LevelFilter)>,
    /// The level of everything else; off without one.
    default: LevelFilter,
}

/// A directive that cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterError(String);

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FilterError {}

fn level(text: &str) -> Option<LevelFilter> {
    Some(match text.to_ascii_lowercase().as_str() {
        "off" | "0" => LevelFilter::OFF,
        "error" | "1" => LevelFilter::ERROR,
        "warn" | "2" => LevelFilter::WARN,
        "info" | "3" => LevelFilter::INFO,
        "debug" | "4" => LevelFilter::DEBUG,
        "trace" | "5" => LevelFilter::TRACE,
        _ => return None,
    })
}

fn is_target(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '-' | '.'))
}

impl Filter {
    /// Everything of `level` and above.
    pub fn level(level: LevelFilter) -> Self {
        Self { targets: Vec::new(), default: level }
    }

    /// Reads the directives of `text`.
    pub fn parse(text: &str) -> Result<Self, FilterError> {
        let mut filter = Self { targets: Vec::new(), default: LevelFilter::OFF };
        for directive in text.split(',').map(str::trim).filter(|d| !d.is_empty()) {
            if directive.contains(['[', ']', '{', '}']) {
                return Err(FilterError(format!("{directive:?}: filters of spans and fields are not supported")));
            }
            match directive.split_once('=') {
                Some((target, value)) => {
                    let target = target.trim();
                    let Some(value) = level(value.trim()) else {
                        return Err(FilterError(format!("{directive:?}: {value:?} is not a level")));
                    };
                    if !is_target(target) {
                        return Err(FilterError(format!("{directive:?}: {target:?} is not a target")));
                    }
                    filter.set(target, value);
                }
                None => match level(directive) {
                    Some(value) => filter.default = value,
                    None if is_target(directive) => filter.set(directive, LevelFilter::TRACE),
                    None => return Err(FilterError(format!("{directive:?} is neither a level nor a target"))),
                },
            }
        }
        filter.sort();
        Ok(filter)
    }

    fn sort(&mut self) {
        self.targets.sort_by_key(|(target, _)| std::cmp::Reverse(target.len()));
    }

    /// The same filter with [`QUIET`] switched off, where no directive is about them.
    fn quiet(mut self) -> Self {
        for target in QUIET {
            if !self.targets.iter().any(|(named, _)| target.starts_with(named) || named.starts_with(target)) {
                self.set(target, LevelFilter::OFF);
            }
        }
        self.sort();
        self
    }

    fn set(&mut self, target: &str, level: LevelFilter) {
        match self.targets.iter_mut().find(|(t, _)| t == target) {
            Some((_, existing)) => *existing = level,
            None => self.targets.push((target.to_owned(), level)),
        }
    }

    /// `log.filter` if set; otherwise `RUST_LOG`, if it is set and valid; otherwise `info` – each without the
    /// libraries that say nothing kernoid does not say better, unless it names them.
    pub fn from_setting_or_env(setting: Option<&str>) -> Result<Self, FilterError> {
        let filter = match setting {
            Some(text) => Self::parse(text)?,
            None => std::env::var("RUST_LOG")
                .ok()
                .filter(|text| !text.trim().is_empty())
                .and_then(|text| Self::parse(&text).ok())
                .unwrap_or(Self::level(LevelFilter::INFO)),
        };
        Ok(filter.quiet())
    }

    /// Whether something of `target` at `level` is logged.
    pub fn enabled(&self, target: &str, level: &Level) -> bool {
        let allowed = self.targets.iter().find(|(t, _)| target.starts_with(t.as_str())).map_or(self.default, |t| t.1);
        allowed >= *level
    }

    /// The most verbose level any directive allows.
    pub fn max_level(&self) -> LevelFilter {
        self.targets.iter().map(|(_, level)| *level).fold(self.default, std::cmp::max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_targets_and_the_longest_match() {
        let filter = Filter::parse("info, kernoid_smtp=debug,kernoid_smtp::dns=off,sqlx=WARN,hyper").unwrap();
        assert!(filter.enabled("kernoid", &Level::INFO));
        assert!(!filter.enabled("kernoid", &Level::DEBUG));
        assert!(filter.enabled("kernoid_smtp::outbound", &Level::DEBUG));
        assert!(!filter.enabled("kernoid_smtp::outbound", &Level::TRACE));
        assert!(!filter.enabled("kernoid_smtp::dns", &Level::ERROR));
        assert!(!filter.enabled("sqlx::query", &Level::INFO));
        assert!(filter.enabled("sqlx::query", &Level::WARN));
        assert!(filter.enabled("hyper::proto", &Level::TRACE));
        assert_eq!(filter.max_level(), LevelFilter::TRACE);
        // The last directive of a target or of the default wins.
        let filter = Filter::parse("debug,a=info,warn,a=error").unwrap();
        assert!(filter.enabled("b", &Level::WARN) && !filter.enabled("b", &Level::INFO));
        assert!(filter.enabled("a", &Level::ERROR) && !filter.enabled("a", &Level::WARN));
        assert_eq!(filter.max_level(), LevelFilter::WARN);
        // Numbers.
        let filter = Filter::parse("2,x=5,y=0").unwrap();
        assert!(filter.enabled("z", &Level::WARN) && !filter.enabled("z", &Level::INFO));
        assert!(filter.enabled("x", &Level::TRACE) && !filter.enabled("y", &Level::ERROR));
    }

    #[test]
    fn without_a_default_only_named_targets_log() {
        let filter = Filter::parse("kernoid=debug").unwrap();
        assert!(filter.enabled("kernoid_server", &Level::DEBUG));
        assert!(!filter.enabled("tower_http", &Level::ERROR));
        assert_eq!(Filter::parse("").unwrap().max_level(), LevelFilter::OFF);
    }

    #[test]
    fn what_it_refuses() {
        for bad in ["kernoid=loud", "info,[request]=debug", "kernoid[span{id=1}]", "a b", "=info", "x=1=2"] {
            assert!(Filter::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_setting_comes_before_the_environment() {
        let filter = Filter::from_setting_or_env(Some("warn")).unwrap();
        assert!(filter.enabled("kernoid", &Level::WARN) && !filter.enabled("kernoid", &Level::INFO));
        assert!(Filter::from_setting_or_env(Some("kernoid=loud")).is_err());
    }

    #[test]
    fn noisy_libraries_log_only_when_named() {
        let logs = |filter: &str, target: &str| {
            Filter::from_setting_or_env(Some(filter)).unwrap().enabled(target, &Level::ERROR)
        };
        let (dnssec, verifier) = ("hickory_net::dnssec", "rustls_platform_verifier::verification::others");
        for filter in ["info", "debug,kernoid_smtp=trace"] {
            assert!(!logs(filter, dnssec) && !logs(filter, verifier), "{filter}");
            assert!(logs(filter, "hickory_net::udp") && logs(filter, "kernoid_smtp::outbound"), "{filter}");
        }
        assert!(logs("info,hickory_net=warn", dnssec) && !logs("info,hickory_net=warn", verifier));
        assert!(logs("info,rustls_platform_verifier=error", verifier));
    }
}
