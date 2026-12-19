// SPDX-License-Identifier: MIT
//! Requests of a subject (KPR 0020, 5): their kinds, when they are due, and the states an erasure goes through.

use std::{collections::BTreeMap, fmt, str::FromStr};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

const DAY: i64 = 24 * 60 * 60;

/// The grace period of an erasure when the tenant sets none, in days (KPR 0020, 5.3; OPEN: not measured).
pub const DEFAULT_GRACE_DAYS: u32 = 14;
/// How long the download link of an export works when the tenant sets nothing, in days (OPEN: not measured).
pub const DEFAULT_LINK_DAYS: u32 = 7;
/// How many days before a request is due the administrators are warned.
pub const DEFAULT_WARN_DAYS: u32 = 3;

/// What a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Everything kept about the subject, as an archive.
    Export,
    /// The subject's data removed, or made unreadable for good.
    Erase,
    /// Kept, but no longer used.
    Restrict,
    /// Used again.
    Release,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Export, Kind::Erase, Kind::Restrict, Kind::Release];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Export => "export",
            Kind::Erase => "erase",
            Kind::Restrict => "restrict",
            Kind::Release => "release",
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Kind {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        Kind::ALL.into_iter().find(|kind| kind.as_str() == text).ok_or_else(|| format!("unknown request kind {text}"))
    }
}

/// The settings of a tenant for requests: by when each kind is due, the grace period of an erasure, how long an
/// export's link works.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Periods {
    /// Days from the request until it is due, per kind; a kind without one has no due date.
    #[serde(default)]
    pub due_days: BTreeMap<Kind, u32>,
    /// Days in which an erasure can still be withdrawn (0 allowed).
    pub grace_days: u32,
    /// Days an export's download link works.
    pub link_days: u32,
    /// Days before the due date the administrators are warned.
    pub warn_days: u32,
}

impl Default for Periods {
    fn default() -> Self {
        Periods {
            due_days: BTreeMap::new(),
            grace_days: DEFAULT_GRACE_DAYS,
            link_days: DEFAULT_LINK_DAYS,
            warn_days: DEFAULT_WARN_DAYS,
        }
    }
}

fn after(start: Timestamp, count: u32) -> Timestamp {
    start.saturating_add(SignedDuration::from_secs(i64::from(count) * DAY)).unwrap_or(Timestamp::MAX)
}

impl Periods {
    /// When a request of `kind` made at `requested` is due; none when the tenant set no period for the kind.
    pub fn due(&self, kind: Kind, requested: Timestamp) -> Option<Timestamp> {
        self.due_days.get(&kind).map(|count| after(requested, *count))
    }

    /// When the grace period of an erasure that entered it at `since` ends.
    pub fn grace_ends(&self, since: Timestamp) -> Timestamp {
        after(since, self.grace_days)
    }

    /// When an export's link made at `made` expires.
    pub fn link_expires(&self, made: Timestamp) -> Timestamp {
        after(made, self.link_days)
    }

    /// Where an open request stands against its due date.
    pub fn standing(&self, due: Option<Timestamp>, now: Timestamp) -> Standing {
        match due {
            None => Standing::OnTime,
            Some(due) if now >= due => Standing::Overdue,
            Some(due)
                if now
                    >= due
                        .saturating_sub(SignedDuration::from_secs(i64::from(self.warn_days) * DAY))
                        .unwrap_or(Timestamp::MIN) =>
            {
                Standing::DueSoon
            }
            Some(_) => Standing::OnTime,
        }
    }
}

/// Where an open request stands against its due date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    OnTime,
    /// Within the warning period: the administrators are told.
    DueSoon,
    /// Past its due date: shown to the administrators.
    Overdue,
}

/// The states of a request (KPR 0020, 5.3). An export, a restriction and a release go `Requested` → `Working` →
/// `Done`; an erasure:
///
/// ```text
/// requested → checked → waiting (grace) → erasing → done
///                     ↘ restricted (hold) → erasing (when the hold ends) → done
///           ↘ withdrawn (during waiting)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Requested,
    /// Every holder reported what is under a hold.
    Checked,
    /// The grace period: the request can be withdrawn.
    Waiting,
    /// Held data restricted until the hold ends.
    Restricted,
    /// The holders erase; repeated until each has finished.
    Erasing,
    /// An export, restriction or release being carried out.
    Working,
    Done,
    Withdrawn,
}

impl State {
    pub const ALL: [State; 8] = [
        State::Requested,
        State::Checked,
        State::Waiting,
        State::Restricted,
        State::Erasing,
        State::Working,
        State::Done,
        State::Withdrawn,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            State::Requested => "requested",
            State::Checked => "checked",
            State::Waiting => "waiting",
            State::Restricted => "restricted",
            State::Erasing => "erasing",
            State::Working => "working",
            State::Done => "done",
            State::Withdrawn => "withdrawn",
        }
    }

    /// Whether nothing follows.
    pub fn is_final(self) -> bool {
        matches!(self, State::Done | State::Withdrawn)
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for State {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        State::ALL.into_iter().find(|state| state.as_str() == text).ok_or_else(|| format!("unknown state {text}"))
    }
}

/// Whether a request of `kind` may go from `from` to `to`.
pub fn may_move(kind: Kind, from: State, to: State) -> bool {
    use State::*;
    match kind {
        Kind::Erase => matches!(
            (from, to),
            (Requested, Checked)
                | (Requested, Withdrawn)
                | (Checked, Waiting)
                | (Checked, Withdrawn)
                | (Waiting, Withdrawn)
                | (Waiting, Erasing)
                | (Waiting, Restricted)
                | (Restricted, Erasing)
                | (Erasing, Restricted)
                | (Erasing, Done)
        ),
        Kind::Export | Kind::Restrict | Kind::Release => {
            matches!((from, to), (Requested, Working) | (Requested, Withdrawn) | (Working, Done))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + day * DAY).unwrap()
    }

    #[test]
    fn due_dates_and_warnings() {
        let mut periods = Periods::default();
        periods.due_days.insert(Kind::Erase, 30);
        assert_eq!(periods.due(Kind::Erase, at(0)), Some(at(30)));
        assert_eq!(periods.due(Kind::Export, at(0)), None);
        assert_eq!(periods.standing(Some(at(30)), at(26)), Standing::OnTime);
        assert_eq!(periods.standing(Some(at(30)), at(27)), Standing::DueSoon);
        assert_eq!(periods.standing(Some(at(30)), at(30)), Standing::Overdue);
        assert_eq!(periods.standing(None, at(1000)), Standing::OnTime);
        assert_eq!(periods.grace_ends(at(1)), at(15));
        assert_eq!(periods.link_expires(at(1)), at(8));
    }

    #[test]
    fn an_erasure_moves_only_as_drawn() {
        use State::*;
        for (from, to) in [
            (Requested, Checked),
            (Checked, Waiting),
            (Waiting, Erasing),
            (Waiting, Restricted),
            (Restricted, Erasing),
            (Erasing, Done),
            (Waiting, Withdrawn),
        ] {
            assert!(may_move(Kind::Erase, from, to), "{from} → {to}");
        }
        for (from, to) in [(Requested, Erasing), (Done, Erasing), (Erasing, Withdrawn), (Restricted, Withdrawn)] {
            assert!(!may_move(Kind::Erase, from, to), "{from} → {to}");
        }
        assert!(may_move(Kind::Export, Requested, Working));
        assert!(!may_move(Kind::Export, Requested, Checked));
    }

    #[test]
    fn names_read_back() {
        for kind in Kind::ALL {
            assert_eq!(kind.as_str().parse::<Kind>(), Ok(kind));
        }
        for state in State::ALL {
            assert_eq!(state.as_str().parse::<State>(), Ok(state));
        }
    }
}
