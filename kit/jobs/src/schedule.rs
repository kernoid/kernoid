// SPDX-License-Identifier: MIT
//! Schedules and the runs they owe (KPR 0018, 2.2): a cron expression in a time zone, or one instant, with a policy for
//! runs missed while nothing ran.

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

use crate::cron::Cron;

/// When a schedule runs.
#[derive(Debug, Clone, PartialEq)]
pub enum When {
    /// Every match of the expression, in civil time of the zone.
    Cron { cron: Cron, zone: TimeZone },
    /// Once.
    At(Timestamp),
}

/// What happens to runs missed while nothing ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "policy")]
pub enum Missed {
    /// Every missed run, up to `at_most` – the oldest dropped first.
    All { at_most: u32 },
    /// One run for all missed ones, at the newest instant.
    #[default]
    Once,
    /// None; the schedule waits for its next run.
    Skip,
}

impl Missed {
    /// The form kept in a database: `all:<n>`, `once`, `skip`.
    pub fn to_text(self) -> String {
        match self {
            Missed::All { at_most } => format!("all:{at_most}"),
            Missed::Once => "once".to_owned(),
            Missed::Skip => "skip".to_owned(),
        }
    }

    pub fn from_text(text: &str) -> Option<Missed> {
        match text {
            "once" => Some(Missed::Once),
            "skip" => Some(Missed::Skip),
            _ => text.strip_prefix("all:")?.parse().ok().map(|at_most| Missed::All { at_most }),
        }
    }
}

/// A schedule: when it runs and what becomes of missed runs.
#[derive(Debug, Clone, PartialEq)]
pub struct Schedule {
    pub when: When,
    pub missed: Missed,
}

impl Schedule {
    pub fn cron(cron: Cron, zone: TimeZone) -> Schedule {
        Schedule { when: When::Cron { cron, zone }, missed: Missed::default() }
    }

    pub fn at(at: Timestamp) -> Schedule {
        Schedule { when: When::At(at), missed: Missed::default() }
    }

    pub fn missed(mut self, missed: Missed) -> Schedule {
        self.missed = missed;
        self
    }

    /// The first run strictly after `after`.
    pub fn next(&self, after: Timestamp) -> Option<Timestamp> {
        match &self.when {
            When::Cron { cron, zone } => cron.next(after, zone),
            When::At(at) => (*at > after).then_some(*at),
        }
    }
}

/// How many runs of one window are looked at, at most – a guard against an expression of every second missed for
/// years.
const WINDOW_LIMIT: usize = 100_000;

/// The runs a schedule owes at `now`, oldest first: those after `last` and not after `now`, as its policy for missed
/// runs keeps them. `last` is the last run made – or, for a schedule that has made none, the moment it was made; a cron
/// schedule without either owes nothing yet, an instant owes its run once it is due.
///
/// A run is *missed* when a newer one is due as well: one due run alone is made under every policy.
pub fn due_runs(schedule: &Schedule, last: Option<Timestamp>, now: Timestamp) -> Vec<Timestamp> {
    match &schedule.when {
        When::At(at) => {
            let due = *at <= now && last.is_none_or(|last| *at > last);
            if due { vec![*at] } else { Vec::new() }
        }
        When::Cron { .. } => {
            let Some(last) = last else { return Vec::new() };
            let keep = match schedule.missed {
                Missed::All { at_most } => at_most.max(1) as usize,
                Missed::Once | Missed::Skip => 1,
            };
            let newest = newest_runs(schedule, last, now, keep);
            match schedule.missed {
                // Skip: only a run that is the one due now – none older – is made.
                Missed::Skip if newest.len() == 1 && schedule.next(last) == newest.first().copied() => newest,
                Missed::Skip => Vec::new(),
                _ => newest,
            }
        }
    }
}

/// The newest `keep` runs in `(last, now]`, oldest first: windows reaching back from `now`, growing until they hold
/// enough runs or reach `last`.
fn newest_runs(schedule: &Schedule, last: Timestamp, now: Timestamp, keep: usize) -> Vec<Timestamp> {
    if now <= last {
        return Vec::new();
    }
    let mut span = SignedDuration::from_secs(60);
    loop {
        let from = now.checked_sub(span).map_or(last, |from| from.max(last));
        let mut runs = std::collections::VecDeque::with_capacity(keep);
        let mut cursor = from;
        let mut seen = 0;
        while let Some(run) = schedule.next(cursor) {
            if run > now || seen > WINDOW_LIMIT {
                break;
            }
            if runs.len() == keep {
                runs.pop_front();
            }
            runs.push_back(run);
            cursor = run;
            seen += 1;
        }
        if runs.len() >= keep || from == last {
            return runs.into();
        }
        span = span.checked_mul(8).unwrap_or(SignedDuration::MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> Timestamp {
        text.parse().expect("timestamp")
    }

    fn hourly() -> Schedule {
        Schedule::cron(Cron::parse("@hourly").expect("parses"), TimeZone::UTC)
    }

    fn texts(runs: Vec<Timestamp>) -> Vec<String> {
        runs.into_iter().map(|run| run.to_string()).collect()
    }

    #[test]
    fn nothing_owed_before_the_first_run() {
        assert!(due_runs(&hourly(), Some(at("2026-01-01T10:00:00Z")), at("2026-01-01T10:59:59Z")).is_empty());
        assert!(due_runs(&hourly(), None, at("2026-01-01T10:59:59Z")).is_empty());
    }

    #[test]
    fn one_due_run_is_made_under_every_policy() {
        for missed in [Missed::Once, Missed::Skip, Missed::All { at_most: 5 }] {
            let schedule = hourly().missed(missed);
            assert_eq!(
                texts(due_runs(&schedule, Some(at("2026-01-01T10:00:00Z")), at("2026-01-01T11:00:00Z"))),
                ["2026-01-01T11:00:00Z"],
                "{missed:?}"
            );
        }
    }

    #[test]
    fn missed_runs_by_policy() {
        let (last, now) = (Some(at("2026-01-01T10:00:00Z")), at("2026-01-01T14:30:00Z"));
        assert_eq!(texts(due_runs(&hourly().missed(Missed::Once), last, now)), ["2026-01-01T14:00:00Z"]);
        assert!(due_runs(&hourly().missed(Missed::Skip), last, now).is_empty());
        assert_eq!(
            texts(due_runs(&hourly().missed(Missed::All { at_most: 10 }), last, now)),
            ["2026-01-01T11:00:00Z", "2026-01-01T12:00:00Z", "2026-01-01T13:00:00Z", "2026-01-01T14:00:00Z"]
        );
        // The oldest dropped first.
        assert_eq!(
            texts(due_runs(&hourly().missed(Missed::All { at_most: 2 }), last, now)),
            ["2026-01-01T13:00:00Z", "2026-01-01T14:00:00Z"]
        );
    }

    #[test]
    fn a_long_outage_of_a_frequent_schedule_is_cheap() {
        let every_second = Schedule::cron(Cron::parse("* * * * * *").expect("parses"), TimeZone::UTC);
        let (last, now) = (Some(at("2020-01-01T00:00:00Z")), at("2026-01-01T00:00:00Z"));
        assert_eq!(texts(due_runs(&every_second, last, now)), ["2026-01-01T00:00:00Z"]);
        let yearly = Schedule::cron(Cron::parse("@yearly").expect("parses"), TimeZone::UTC);
        assert_eq!(
            texts(due_runs(&yearly.missed(Missed::All { at_most: 3 }), last, now)),
            ["2024-01-01T00:00:00Z", "2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z"]
        );
    }

    #[test]
    fn an_instant_runs_once() {
        let once = Schedule::at(at("2026-01-01T12:00:00Z"));
        assert!(due_runs(&once, None, at("2026-01-01T11:59:59Z")).is_empty());
        assert_eq!(texts(due_runs(&once, None, at("2026-01-02T00:00:00Z"))), ["2026-01-01T12:00:00Z"]);
        assert!(due_runs(&once, Some(at("2026-01-01T12:00:00Z")), at("2026-01-02T00:00:00Z")).is_empty());
        // Made before its instant: due once the instant came.
        assert_eq!(
            texts(due_runs(&once, Some(at("2026-01-01T00:00:00Z")), at("2026-01-02T00:00:00Z"))),
            ["2026-01-01T12:00:00Z"]
        );
    }

    #[test]
    fn missed_as_text() {
        for missed in [Missed::Once, Missed::Skip, Missed::All { at_most: 7 }] {
            assert_eq!(Missed::from_text(&missed.to_text()), Some(missed));
        }
        assert_eq!(Missed::from_text("all:x"), None);
    }
}
