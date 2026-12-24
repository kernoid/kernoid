// SPDX-License-Identifier: AGPL-3.0-or-later
//! What happens to a notice, as pure functions (KPR 0019, 1.3 and 2): the preferences of a recipient taken together
//! from their layers ([`effective`]), quiet hours and collection times in the recipient's time zone, and
//! [`decide`]. No I/O and no clock: every function is given `now`.
//!
//! Settled while building it: collections are of mail – a push says only that the inbox changed, so it waits for the
//! end of quiet hours but is never collected.

use std::collections::{BTreeMap, BTreeSet};

use jiff::{
    Timestamp, ToSpan,
    civil::{Date, DateTime, Time, Weekday},
    tz::TimeZone,
};
use serde::{Deserialize, Serialize};

/// How urgent a notice is (KPR 0019, 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Urgency {
    Low,
    Normal,
    High,
    Urgent,
}

impl Urgency {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "low" => Some(Self::Low),
            "normal" => Some(Self::Normal),
            "high" => Some(Self::High),
            "urgent" => Some(Self::Urgent),
            _ => None,
        }
    }
}

/// A channel a notice goes through. The inbox is always one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Inbox,
    Push,
    Mail,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Push => "push",
            Self::Mail => "mail",
        }
    }
}

/// A day of the week, for weekly collections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Day {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

impl Day {
    fn weekday(self) -> Weekday {
        match self {
            Self::Monday => Weekday::Monday,
            Self::Tuesday => Weekday::Tuesday,
            Self::Wednesday => Weekday::Wednesday,
            Self::Thursday => Weekday::Thursday,
            Self::Friday => Weekday::Friday,
            Self::Saturday => Weekday::Saturday,
            Self::Sunday => Weekday::Sunday,
        }
    }
}

/// When mail goes: at once, or collected into one mail (KPR 0019, 1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "every", rename_all = "lowercase")]
pub enum Cadence {
    Now,
    Hourly,
    Daily { at: Time },
    Weekly { day: Day, at: Time },
}

/// Quiet hours: a span of local time, which may cross midnight; a span from a time to the same time is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quiet {
    pub start: Time,
    pub end: Time,
}

/// One layer of preferences – a kind's default, a tenant's, the recipient's own: what it does not say, the layer
/// before it says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Setting {
    /// The channels besides the inbox, which is always on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<BTreeSet<Channel>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Cadence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet: Option<Quiet>,
    /// An IANA time zone for quiet hours and collections; UTC when none or unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    /// Tenants only: the recipient may add channels but not switch these off – where the kind allows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mandatory: Option<bool>,
    /// Tenants only: whether mail shows the title and text of notices that are not sealed (on by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_text: Option<bool>,
}

/// The longest name of a kind or a program.
pub const MAX_NAME: usize = 100;

/// Whether `name` may name a kind: lowercase letters, digits, `.`, `_` and `-`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// A kind of notice as its program declares it (KPR 0019, 1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KindSpec {
    pub name: String,
    /// What people choose it by, by language – then at least `en` –, such as "Approvals waiting for you". Without one
    /// they see `name`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub title: BTreeMap<String, String>,
    /// The default channels besides the inbox.
    #[serde(default)]
    pub channels: BTreeSet<Channel>,
    #[serde(default = "now")]
    pub delivery: Cadence,
    #[serde(default = "normal")]
    pub urgency: Urgency,
    /// Whether a tenant may make it mandatory.
    #[serde(default)]
    pub may_be_mandatory: bool,
    /// A security kind: always by mail, never switched off. Only kernoid's own and kernoid-auth's may be.
    #[serde(default)]
    pub security: bool,
    /// The text of collected notices by language – at least `en` –, with `{n}` for their number.
    pub group: BTreeMap<String, String>,
}

fn now() -> Cadence {
    Cadence::Now
}

fn normal() -> Urgency {
    Urgency::Normal
}

impl KindSpec {
    /// What is wrong with it, if anything.
    pub fn check(&self) -> Result<(), String> {
        if !valid_name(&self.name) {
            return Err(format!("{:?} is not a name of a kind", self.name));
        }
        if !self.group.contains_key("en") {
            return Err(format!("the kind {} has no group text in English", self.name));
        }
        if self.group.len() > 50 || self.group.iter().any(|(language, text)| language.len() > 35 || text.len() > 500) {
            return Err(format!("the group texts of {} are too long", self.name));
        }
        if self.title.is_empty() {
            return Ok(());
        }
        if !self.title.contains_key("en") {
            return Err(format!("the kind {} has a title, but none in English", self.name));
        }
        let unfit = |(language, text): (&String, &String)| {
            language.len() > 35 || text.trim().is_empty() || text.len() > 200 || text.contains(char::is_control)
        };
        if self.title.len() > 50 || self.title.iter().any(unfit) {
            return Err(format!("the titles of {} are empty, too long or not one line", self.name));
        }
        Ok(())
    }

    /// The group text in the first of `languages` it has, else English, with `{n}` replaced.
    pub fn group_text(&self, languages: &[String], n: usize) -> String {
        let text = languages
            .iter()
            .find_map(|language| self.group.get(language))
            .or_else(|| self.group.get("en"))
            .map_or("", String::as_str);
        text.replace("{n}", &n.to_string())
    }
}

/// The preferences that hold for one recipient and kind.
#[derive(Debug, Clone, PartialEq)]
pub struct Effective {
    /// The channels besides the inbox.
    pub channels: BTreeSet<Channel>,
    pub delivery: Cadence,
    pub quiet: Option<Quiet>,
    pub zone: TimeZone,
    /// The tenant made the kind mandatory.
    pub mandatory: bool,
    /// The channels the recipient cannot switch off: the tenant's where it made the kind mandatory, else none.
    pub required: BTreeSet<Channel>,
    pub security: bool,
    /// Whether mail may show the text of notices that are not sealed.
    pub mail_text: bool,
}

/// The preferences of a kind for a recipient, from the kind's defaults, the tenant's layers and the recipient's own –
/// each list from the most general (every program) to the most specific (this kind).
pub fn effective(kind: &KindSpec, tenant: &[&Setting], own: &[&Setting]) -> Effective {
    let mut channels = kind.channels.clone();
    let mut delivery = kind.delivery;
    let mut quiet = None;
    let mut zone = None;
    let mut mandatory = false;
    let mut mail_text = true;
    for layer in tenant {
        if let Some(chosen) = &layer.channels {
            channels = chosen.clone();
        }
        delivery = layer.delivery.unwrap_or(delivery);
        quiet = layer.quiet.or(quiet);
        zone = layer.time_zone.clone().or(zone);
        if kind.may_be_mandatory {
            mandatory = layer.mandatory.unwrap_or(mandatory);
        }
        mail_text = layer.mail_text.unwrap_or(mail_text);
    }
    let required = if mandatory { channels.clone() } else { BTreeSet::new() };
    for layer in own {
        if let Some(chosen) = &layer.channels {
            channels = chosen.clone();
        }
        delivery = layer.delivery.unwrap_or(delivery);
        quiet = layer.quiet.or(quiet);
        zone = layer.time_zone.clone().or(zone);
    }
    channels.extend(required.iter().copied());
    channels.remove(&Channel::Inbox);
    let zone = zone.and_then(|name| kernoid_jobs::time_zone(&name)).unwrap_or(TimeZone::UTC);
    let quiet = quiet.filter(|quiet| quiet.start != quiet.end);
    Effective { channels, delivery, quiet, zone, mandatory, required, security: kind.security, mail_text }
}

/// When a delivery goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    Now,
    /// Collected into the mail of this collection time.
    Collect(Timestamp),
    /// At the end of quiet hours.
    AfterQuiet(Timestamp),
}

impl When {
    /// The time it is due.
    pub fn due(self, now: Timestamp) -> Timestamp {
        match self {
            Self::Now => now,
            Self::Collect(at) | Self::AfterQuiet(at) => at,
        }
    }
}

/// What happens to a notice now; the inbox always has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Plan {
    pub push: Option<When>,
    pub mail: Option<When>,
}

/// What the plan needs of a notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoticeHead {
    pub urgency: Urgency,
    pub expires: Option<Timestamp>,
}

/// What happens to a notice now (KPR 0019, 2).
pub fn decide(notice: &NoticeHead, prefs: &Effective, now: Timestamp) -> Plan {
    if notice.expires.is_some_and(|expires| expires <= now) {
        return Plan::default();
    }
    let urgent = notice.urgency == Urgency::Urgent;
    let quiet = |at: Timestamp| match prefs.quiet {
        Some(quiet) if !urgent => quiet_end(&quiet, &prefs.zone, at),
        _ => None,
    };
    let push = prefs.channels.contains(&Channel::Push).then(|| quiet(now).map_or(When::Now, When::AfterQuiet));
    let mail = if prefs.security || urgent {
        // A security kind goes by mail at once, whatever was chosen; an urgent notice passes quiet hours and collections.
        (prefs.security || prefs.channels.contains(&Channel::Mail)).then_some(When::Now)
    } else if prefs.channels.contains(&Channel::Mail) {
        Some(match next_collection(prefs.delivery, &prefs.zone, now) {
            None => quiet(now).map_or(When::Now, When::AfterQuiet),
            Some(at) => When::Collect(quiet(at).unwrap_or(at)),
        })
    } else {
        None
    };
    Plan { push, mail }
}

/// `date` at `time` in `zone`: a time in a gap of daylight saving time moves forward, one that occurs twice is the
/// earlier.
fn local(date: Date, time: Time, zone: &TimeZone) -> Option<Timestamp> {
    DateTime::from_parts(date, time).to_zoned_datetime(zone.clone()).ok().map(|zoned| zoned.timestamp())
}

/// The next collection after `now`, or none for mail that goes at once.
pub fn next_collection(cadence: Cadence, zone: &TimeZone, now: Timestamp) -> Option<Timestamp> {
    let here = now.to_zoned_datetime(zone.clone());
    let today = here.date();
    let candidates: Vec<Timestamp> = match cadence {
        Cadence::Now => return None,
        Cadence::Hourly => {
            let hour = Time::new(here.hour(), 0, 0, 0).ok()?;
            let start = local(today, hour, zone)?;
            return start.checked_add(1.hour()).ok();
        }
        Cadence::Daily { at } => {
            (0..=2).filter_map(|n| today.checked_add(n.days()).ok()).filter_map(|d| local(d, at, zone)).collect()
        }
        Cadence::Weekly { day, at } => (0..=8)
            .filter_map(|n| today.checked_add(n.days()).ok())
            .filter(|d| d.weekday() == day.weekday())
            .filter_map(|d| local(d, at, zone))
            .collect(),
    };
    candidates.into_iter().find(|at| *at > now)
}

/// Whether local `time` is in `quiet`.
fn in_quiet(quiet: &Quiet, time: Time) -> bool {
    if quiet.start < quiet.end {
        quiet.start <= time && time < quiet.end
    } else {
        time >= quiet.start || time < quiet.end
    }
}

/// The end of the quiet hours `at` lies in, or none if it lies in none.
pub fn quiet_end(quiet: &Quiet, zone: &TimeZone, at: Timestamp) -> Option<Timestamp> {
    if quiet.start == quiet.end {
        return None;
    }
    let here = at.to_zoned_datetime(zone.clone());
    let time = here.time();
    if !in_quiet(quiet, time) {
        return None;
    }
    let day = if quiet.start > quiet.end && time >= quiet.start { here.date().tomorrow().ok()? } else { here.date() };
    local(day, quiet.end, zone).filter(|end| *end > at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::time;

    fn kind(channels: &[Channel]) -> KindSpec {
        KindSpec {
            name: "approval.waiting".into(),
            title: BTreeMap::new(),
            channels: channels.iter().copied().collect(),
            delivery: Cadence::Now,
            urgency: Urgency::Normal,
            may_be_mandatory: true,
            security: false,
            group: [("en".to_owned(), "{n} approvals are waiting".to_owned())].into(),
        }
    }

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn head(urgency: Urgency) -> NoticeHead {
        NoticeHead { urgency, expires: None }
    }

    fn berlin() -> String {
        "Europe/Berlin".into()
    }

    fn set(channels: &[Channel]) -> Setting {
        Setting { channels: Some(channels.iter().copied().collect()), ..Setting::default() }
    }

    #[test]
    fn layers_fall_back_and_the_inbox_is_always_there() {
        let kind = kind(&[Channel::Push, Channel::Mail]);
        assert_eq!(effective(&kind, &[], &[]).channels, [Channel::Push, Channel::Mail].into());
        let tenant = set(&[Channel::Mail]);
        assert_eq!(effective(&kind, &[&tenant], &[]).channels, [Channel::Mail].into());
        let own = set(&[Channel::Inbox, Channel::Push]);
        let prefs = effective(&kind, &[&tenant], &[&own]);
        assert_eq!(prefs.channels, [Channel::Push].into());
        assert!(!prefs.mandatory);
        // A more specific layer of the recipient wins over a general one.
        let general = Setting { delivery: Some(Cadence::Hourly), ..Setting::default() };
        let specific = Setting { delivery: Some(Cadence::Now), ..Setting::default() };
        assert_eq!(effective(&kind, &[], &[&general, &specific]).delivery, Cadence::Now);
    }

    #[test]
    fn mandatory_channels_cannot_be_switched_off() {
        let kind = kind(&[Channel::Mail]);
        let tenant = Setting { mandatory: Some(true), ..set(&[Channel::Mail]) };
        let own = set(&[Channel::Push]);
        let prefs = effective(&kind, &[&tenant], &[&own]);
        assert!(prefs.mandatory);
        assert_eq!(prefs.channels, [Channel::Push, Channel::Mail].into());
        // Only where the kind allows it.
        let free = KindSpec { may_be_mandatory: false, ..kind };
        assert_eq!(effective(&free, &[&tenant], &[&own]).channels, [Channel::Push].into());
    }

    #[test]
    fn unknown_zones_are_utc_and_empty_quiet_hours_none() {
        let own = Setting {
            time_zone: Some("Mars/Olympus".into()),
            quiet: Some(Quiet { start: time(8, 0, 0, 0), end: time(8, 0, 0, 0) }),
            ..Setting::default()
        };
        let prefs = effective(&kind(&[]), &[], &[&own]);
        assert_eq!(prefs.zone, TimeZone::UTC);
        assert_eq!(prefs.quiet, None);
    }

    #[test]
    fn every_urgency_at_once_without_quiet_hours() {
        let prefs = effective(&kind(&[Channel::Push, Channel::Mail]), &[], &[]);
        for urgency in [Urgency::Low, Urgency::Normal, Urgency::High, Urgency::Urgent] {
            let plan = decide(&head(urgency), &prefs, at("2026-12-19T10:00:00Z"));
            assert_eq!(plan, Plan { push: Some(When::Now), mail: Some(When::Now) }, "{urgency:?}");
        }
        let none = effective(&kind(&[]), &[], &[]);
        assert_eq!(decide(&head(Urgency::Urgent), &none, at("2026-12-19T10:00:00Z")), Plan::default());
    }

    #[test]
    fn quiet_hours_across_midnight() {
        let own = Setting {
            quiet: Some(Quiet { start: time(22, 0, 0, 0), end: time(7, 0, 0, 0) }),
            time_zone: Some(berlin()),
            ..Setting::default()
        };
        let prefs = effective(&kind(&[Channel::Push, Channel::Mail]), &[], &[&own]);
        // 23:30 in Berlin (winter, +01:00): until 07:00 the next morning.
        let plan = decide(&head(Urgency::High), &prefs, at("2026-12-19T22:30:00Z"));
        let end = at("2026-12-20T06:00:00Z");
        assert_eq!(plan, Plan { push: Some(When::AfterQuiet(end)), mail: Some(When::AfterQuiet(end)) });
        // 05:00 in Berlin: until 07:00 the same morning.
        let plan = decide(&head(Urgency::Normal), &prefs, at("2026-12-20T04:00:00Z"));
        assert_eq!(plan.push, Some(When::AfterQuiet(end)));
        // 07:00 sharp is over.
        assert_eq!(decide(&head(Urgency::Normal), &prefs, end).push, Some(When::Now));
        // Urgent passes them.
        let plan = decide(&head(Urgency::Urgent), &prefs, at("2026-12-19T22:30:00Z"));
        assert_eq!(plan, Plan { push: Some(When::Now), mail: Some(When::Now) });
    }

    #[test]
    fn quiet_hours_across_a_change_of_daylight_saving_time() {
        let own = Setting {
            quiet: Some(Quiet { start: time(22, 0, 0, 0), end: time(7, 0, 0, 0) }),
            time_zone: Some(berlin()),
            ..Setting::default()
        };
        let prefs = effective(&kind(&[Channel::Push]), &[], &[&own]);
        // Spring: 23:00 on 28 March is +01:00, 07:00 on 29 March is +02:00.
        let plan = decide(&head(Urgency::Normal), &prefs, at("2026-03-28T22:00:00Z"));
        assert_eq!(plan.push, Some(When::AfterQuiet(at("2026-03-29T05:00:00Z"))));
        // Autumn: 23:00 on 24 October is +02:00, 07:00 on 25 October is +01:00.
        let plan = decide(&head(Urgency::Normal), &prefs, at("2026-10-24T21:00:00Z"));
        assert_eq!(plan.push, Some(When::AfterQuiet(at("2026-10-25T06:00:00Z"))));
        // Quiet hours ending in the gap (02:30 does not exist on 29 March) end when the clock jumps.
        let gap = Setting {
            quiet: Some(Quiet { start: time(1, 0, 0, 0), end: time(2, 30, 0, 0) }),
            time_zone: Some(berlin()),
            ..Setting::default()
        };
        let prefs = effective(&kind(&[Channel::Push]), &[], &[&gap]);
        let plan = decide(&head(Urgency::Normal), &prefs, at("2026-03-29T00:30:00Z"));
        assert_eq!(plan.push, Some(When::AfterQuiet(at("2026-03-29T01:30:00Z"))));
    }

    #[test]
    fn collections() {
        let zone = TimeZone::get("Europe/Berlin").unwrap();
        let now = at("2026-12-19T10:20:00Z"); // 11:20 in Berlin, a Saturday
        assert_eq!(next_collection(Cadence::Now, &zone, now), None);
        assert_eq!(next_collection(Cadence::Hourly, &zone, now), Some(at("2026-12-19T11:00:00Z")));
        let daily = Cadence::Daily { at: time(8, 0, 0, 0) };
        assert_eq!(next_collection(daily, &zone, now), Some(at("2026-12-20T07:00:00Z")));
        let evening = Cadence::Daily { at: time(18, 0, 0, 0) };
        assert_eq!(next_collection(evening, &zone, now), Some(at("2026-12-19T17:00:00Z")));
        let monday = Cadence::Weekly { day: Day::Monday, at: time(8, 0, 0, 0) };
        assert_eq!(next_collection(monday, &zone, now), Some(at("2026-12-21T07:00:00Z")));
        let saturday = Cadence::Weekly { day: Day::Saturday, at: time(8, 0, 0, 0) };
        assert_eq!(next_collection(saturday, &zone, now), Some(at("2026-12-26T07:00:00Z")));
        // Across daylight saving time: 08:00 is +02:00 after the change.
        assert_eq!(next_collection(daily, &zone, at("2026-03-28T12:00:00Z")), Some(at("2026-03-29T06:00:00Z")));
    }

    #[test]
    fn collected_mail_waits_for_its_time_and_quiet_hours() {
        let own = Setting {
            channels: Some([Channel::Mail].into()),
            delivery: Some(Cadence::Daily { at: time(6, 0, 0, 0) }),
            quiet: Some(Quiet { start: time(22, 0, 0, 0), end: time(7, 0, 0, 0) }),
            time_zone: Some(berlin()),
            ..Setting::default()
        };
        let prefs = effective(&kind(&[]), &[], &[&own]);
        // The collection at 06:00 lies in quiet hours: it moves to 07:00.
        let plan = decide(&head(Urgency::Normal), &prefs, at("2026-12-19T10:00:00Z"));
        assert_eq!(plan, Plan { push: None, mail: Some(When::Collect(at("2026-12-20T06:00:00Z"))) });
        // Urgent passes the collection.
        assert_eq!(decide(&head(Urgency::Urgent), &prefs, at("2026-12-19T10:00:00Z")).mail, Some(When::Now));
    }

    #[test]
    fn security_kinds_go_by_mail_at_once() {
        let security = KindSpec { security: true, ..kind(&[]) };
        let own = Setting {
            channels: Some(BTreeSet::new()),
            delivery: Some(Cadence::Hourly),
            quiet: Some(Quiet { start: time(0, 0, 0, 0), end: time(23, 59, 0, 0) }),
            ..Setting::default()
        };
        let prefs = effective(&security, &[], &[&own]);
        assert_eq!(
            decide(&head(Urgency::Low), &prefs, at("2026-12-19T10:00:00Z")),
            Plan { push: None, mail: Some(When::Now) }
        );
    }

    #[test]
    fn expired_notices_go_nowhere() {
        let prefs = effective(&kind(&[Channel::Push, Channel::Mail]), &[], &[]);
        let expired = NoticeHead { urgency: Urgency::Urgent, expires: Some(at("2026-12-19T09:00:00Z")) };
        assert_eq!(decide(&expired, &prefs, at("2026-12-19T10:00:00Z")), Plan::default());
    }

    #[test]
    fn kinds_are_checked_and_grouped() {
        let mut spec = kind(&[]);
        assert!(spec.check().is_ok());
        assert_eq!(spec.group_text(&["de".into()], 3), "3 approvals are waiting");
        spec.group.insert("de".into(), "{n} Freigaben warten".into());
        assert_eq!(spec.group_text(&["de".into(), "en".into()], 3), "3 Freigaben warten");
        spec.group.remove("en");
        assert!(spec.check().is_err());
        assert!(!valid_name("Approval Waiting"));
    }

    #[test]
    fn settings_read_as_json() {
        let setting: Setting = serde_json::from_value(serde_json::json!({
            "channels": ["push"],
            "delivery": { "every": "weekly", "day": "monday", "at": "08:00" },
            "quiet": { "start": "22:00", "end": "07:00" },
            "timeZone": "Europe/Berlin",
        }))
        .unwrap();
        assert_eq!(setting.delivery, Some(Cadence::Weekly { day: Day::Monday, at: time(8, 0, 0, 0) }));
        assert!(serde_json::from_value::<Setting>(serde_json::json!({ "colour": "red" })).is_err());
    }
}
