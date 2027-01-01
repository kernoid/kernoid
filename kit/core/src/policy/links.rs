// SPDX-License-Identifier: MIT
//! What a link to files may do by the rules (KPR 0027, 5.1): one that is made ([`LinkPolicy::admit`]), and one that is
//! opened ([`LinkPolicy::open`]) – whoever serves it asks then, with the rules in force then, also for links made on a
//! device that did not know them. Times are seconds since 1970.

use super::{Effective, Level, kernoid::names};

const DAY: i64 = 24 * 60 * 60;

/// The rules of links in force at a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPolicy {
    pub allowed: bool,
    pub expiry_required: bool,
    pub max_days: Option<u32>,
    pub password_required: bool,
    /// Files may be saved.
    pub download: bool,
    /// Files may be added.
    pub drop_box: bool,
}

/// What a link is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub created: i64,
    pub expires: Option<i64>,
    pub password: bool,
    /// See what it names.
    pub read: bool,
    /// Save what can be seen.
    pub download: bool,
    /// Add files.
    pub add: bool,
}

/// What an open link lets people do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Open {
    pub read: bool,
    pub download: bool,
    pub add: bool,
    /// When it ends, by its maker or the rules.
    pub expires: Option<i64>,
}

/// Why a link is not made, or closed: the policy that says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Closed {
    #[error("links are not allowed")]
    NotAllowed,
    #[error("a link needs a password")]
    Password,
    #[error("a link needs an end")]
    Expiry,
    #[error("a link lasts at most {0} days")]
    TooLong(u32),
    #[error("links may not let people save files")]
    Download,
    #[error("links may not let people add files")]
    DropBox,
    /// Its own end, not a rule.
    #[error("the link has ended")]
    Ended,
}

impl Closed {
    /// The policy's name.
    pub fn policy(self) -> Option<&'static str> {
        Some(match self {
            Closed::NotAllowed => names::LINKS_ALLOWED,
            Closed::Password => names::LINKS_PASSWORD_REQUIRED,
            Closed::Expiry => names::LINKS_EXPIRY_REQUIRED,
            Closed::TooLong(_) => names::LINKS_MAX_DAYS,
            Closed::Download => names::LINKS_DOWNLOAD,
            Closed::DropBox => names::LINKS_DROP_BOX,
            Closed::Ended => return None,
        })
    }
}

impl LinkPolicy {
    /// From what holds for each of the policies of links, by name.
    pub fn from_effective(effective: impl Fn(&str) -> Effective) -> Self {
        let flag = |name| effective(name).value.flag();
        LinkPolicy {
            allowed: flag(names::LINKS_ALLOWED),
            expiry_required: flag(names::LINKS_EXPIRY_REQUIRED),
            max_days: effective(names::LINKS_MAX_DAYS).value.number().map(|d| u32::try_from(d).unwrap_or(u32::MAX)),
            password_required: flag(names::LINKS_PASSWORD_REQUIRED),
            download: flag(names::LINKS_DOWNLOAD),
            drop_box: flag(names::LINKS_DROP_BOX),
        }
    }

    fn latest(&self, created: i64) -> Option<i64> {
        self.max_days.map(|days| created.saturating_add(i64::from(days) * DAY))
    }

    /// Whether `link` may be made; with its end, which is the latest allowed where it names none.
    pub fn admit(&self, link: Link) -> Result<Link, Closed> {
        if !self.allowed {
            return Err(Closed::NotAllowed);
        }
        if self.password_required && !link.password {
            return Err(Closed::Password);
        }
        if link.add && !self.drop_box {
            return Err(Closed::DropBox);
        }
        if link.read && link.download && !self.download {
            return Err(Closed::Download);
        }
        if self.expiry_required && link.expires.is_none() {
            return Err(Closed::Expiry);
        }
        let latest = self.latest(link.created);
        match (link.expires, latest, self.max_days) {
            // A minute more: clocks differ, and "30 days from now" was said a moment ago.
            (Some(expires), Some(latest), Some(days)) if expires > latest.saturating_add(60) => {
                Err(Closed::TooLong(days))
            }
            (expires, latest, _) => Ok(Link { expires: expires.or(latest), ..link }),
        }
    }

    /// What `link` lets people do at `now`, by the rules in force now.
    pub fn open(&self, link: &Link, now: i64) -> Result<Open, Closed> {
        if !self.allowed {
            return Err(Closed::NotAllowed);
        }
        if self.password_required && !link.password {
            return Err(Closed::Password);
        }
        let latest = self.latest(link.created);
        if self.expiry_required && link.expires.is_none() && latest.is_none() {
            return Err(Closed::Expiry);
        }
        let expires = match (link.expires, latest) {
            (Some(own), Some(latest)) => Some(own.min(latest)),
            (own, latest) => own.or(latest),
        };
        if expires.is_some_and(|expires| expires <= now) {
            let own = link.expires.is_some_and(|own| own <= now);
            return Err(if own { Closed::Ended } else { Closed::TooLong(self.max_days.unwrap_or_default()) });
        }
        let add = link.add && self.drop_box;
        if !link.read && !add {
            return Err(Closed::DropBox);
        }
        Ok(Open { read: link.read, download: link.read && link.download && self.download, add, expires })
    }
}

/// How a change of the rules meets the links there are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Touched {
    /// Open now, closed then.
    pub closed: u64,
    /// End earlier.
    pub shortened: u64,
    /// May do less: no longer save, or add.
    pub narrowed: u64,
    /// Closed now, open then.
    pub opened: u64,
}

impl Touched {
    /// Counts one link.
    pub fn count(&mut self, link: &Link, before: &LinkPolicy, after: &LinkPolicy, now: i64) {
        match (before.open(link, now), after.open(link, now)) {
            (Ok(_), Err(_)) => self.closed += 1,
            (Err(_), Ok(_)) => self.opened += 1,
            (Ok(before), Ok(after)) => {
                let end = |open: &Open| open.expires.unwrap_or(i64::MAX);
                self.shortened += u64::from(end(&after) < end(&before));
                self.narrowed += u64::from((before.download && !after.download) || (before.add && !after.add));
            }
            (Err(_), Err(_)) => {}
        }
    }
}

/// Which level a closed link is closed by, from what holds for each policy.
pub fn origin(closed: Closed, effective: impl Fn(&str) -> Effective) -> Option<Level> {
    closed.policy().and_then(|policy| effective(policy).origin)
}
