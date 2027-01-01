// SPDX-License-Identifier: MIT
use serde_json::json;

use super::{
    kernoid::names::*,
    links::{Closed, Link, LinkPolicy, Touched},
    *,
};

const LEVELS: [Level; 3] = Level::ALL;

/// Values of each kind, enough to meet every case.
fn samples(declaration: &Declaration) -> Vec<Setting> {
    let values = match &declaration.kind {
        Kind::Allowed | Kind::Required => vec![json!(true), json!(false)],
        Kind::AtMost { least, most, .. } => vec![json!(null), json!(least), json!((least + most) / 2), json!(most)],
        Kind::AtLeast { least, most, .. } => vec![json!(least), json!((least + most) / 2), json!(most)],
        Kind::OneOf { words } => words.iter().map(|word| json!(word)).collect(),
        Kind::Blocked { .. } => vec![json!([]), json!([".exe"]), json!([".exe", "video/*"]), json!([".js"])],
        Kind::Only { words } => vec![json!(words), json!([words[0]]), json!([words[1]]), json!([words[0], words[1]])],
    };
    values.iter().map(|value| declaration.kind.read(value).unwrap()).collect()
}

#[test]
fn a_level_below_never_loosens() {
    for declaration in kernoid::declarations() {
        let samples = samples(declaration);
        for a in &samples {
            for b in &samples {
                for c in &samples {
                    let all = [(LEVELS[0], a.clone()), (LEVELS[1], b.clone()), (LEVELS[2], c.clone())];
                    for (n, level) in LEVELS.iter().enumerate().skip(1) {
                        let above = declaration.above(&all, *level);
                        let here = declaration.resolve(&all[..=n]);
                        let bounded = declaration.kind.stricter(&above.value, &here.value);
                        assert_eq!(bounded, here.value, "{}: {all:?}", declaration.name);
                        // The origin is a level that set it, and the same settings in another order say the same.
                        assert!(here.origin.is_none_or(|origin| origin <= *level));
                    }
                    let mut turned = all.to_vec();
                    turned.reverse();
                    assert_eq!(declaration.resolve(&all), declaration.resolve(&turned));
                }
            }
        }
    }
}

#[test]
fn what_is_admitted_is_what_holds() {
    for declaration in kernoid::declarations() {
        for above in samples(declaration) {
            for value in samples(declaration) {
                let operator = [(Level::Operator, above.clone())];
                let Ok(setting) = declaration.admit(&operator, Level::Tenant, &value.to_json()) else { continue };
                let both = [operator[0].clone(), (Level::Tenant, setting.clone())];
                let holds = declaration.resolve(&both).value;
                if matches!(declaration.kind, Kind::Blocked { .. }) {
                    assert!(setting.words().is_subset(&holds.words()));
                } else {
                    assert_eq!(holds, setting, "{}", declaration.name);
                }
            }
        }
    }
}

#[test]
fn the_operator_alone_loosens_the_default() {
    let active = kernoid::declaration(FILES_ACTIVE_CONTENT).unwrap();
    let refused = active.admit(&[], Level::Tenant, &json!("show")).unwrap_err();
    assert_eq!(refused, PolicyError::Looser { level: None, value: json!("download") });
    let show = active.admit(&[], Level::Operator, &json!("show")).unwrap();
    let operator = [(Level::Operator, show)];
    assert!(active.admit(&operator, Level::Tenant, &json!("show")).is_ok());
    assert_eq!(active.resolve(&operator).origin, Some(Level::Operator));

    // Stricter above for a while: what the tenant set is bounded, and comes back.
    let days = kernoid::declaration(LINKS_MAX_DAYS).unwrap();
    let tenant = (Level::Tenant, Setting::Number(Some(60)));
    let strict = days.resolve(&[(Level::Operator, Setting::Number(Some(7))), tenant.clone()]);
    assert_eq!((strict.value, strict.origin), (Setting::Number(Some(7)), Some(Level::Operator)));
    let loose = days.resolve(&[tenant]);
    assert_eq!((loose.value, loose.origin), (Setting::Number(Some(60)), Some(Level::Tenant)));
}

#[test]
fn values_are_read_strictly() {
    let read = |name: &str, value: Value| kernoid::declaration(name).unwrap().kind.read(&value);
    assert!(read(LINKS_ALLOWED, json!("true")).is_err());
    assert!(read(LINKS_MAX_DAYS, json!(0)).is_err());
    assert!(read(LINKS_MAX_DAYS, json!(-1)).is_err());
    assert!(read(LINKS_MAX_DAYS, json!(1.5)).is_err());
    assert!(read(LINKS_MAX_DAYS, json!(null)).is_ok());
    assert!(read(PASSWORDS_MIN_LENGTH, json!(null)).is_err());
    assert!(read(PASSWORDS_MIN_LENGTH, json!(8)).is_err());
    assert!(read(FILES_ACTIVE_CONTENT, json!("run")).is_err());
    assert!(read(LOGIN_METHODS, json!([])).is_err());
    assert!(read(LOGIN_METHODS, json!(["fax"])).is_err());
    assert!(read(UPLOADS_BLOCKED_TYPES, json!(["exe"])).is_err());
    assert_eq!(read(UPLOADS_BLOCKED_TYPES, json!([" .EXE"])).unwrap().to_json(), json!([".exe"]));
    let place = kernoid::declaration(SESSIONS_MAX_HOURS).unwrap().admit(&[], Level::Place, &json!(1));
    assert_eq!(place, Err(PolicyError::Level(Level::Place)));
}

#[test]
fn kernoids_own_are_declared_well() {
    for declaration in kernoid::declarations() {
        assert!(declaration.kind.read(&declaration.default).is_ok(), "{}", declaration.name);
        let area = declaration.name.split('.').next().unwrap();
        assert!(kernoid::AREAS.contains(&area), "{area}");
        for texts in [&declaration.title, &declaration.about] {
            assert!(texts.contains_key("en") && texts.contains_key("de"), "{}", declaration.name);
        }
        let json = serde_json::to_value(declaration).unwrap();
        assert_eq!(&serde_json::from_value::<Declaration>(json).unwrap(), declaration);
    }
}

#[test]
fn programs_declare_their_own_only() {
    let texts = BTreeMap::from([("en".to_owned(), "Guests".to_owned())]);
    let good = Declaration {
        name: "aktujo.guests.comment".into(),
        kind: Kind::Allowed,
        default: json!(true),
        levels: LEVELS.into(),
        title: texts.clone(),
        about: texts,
    };
    assert_eq!(good.check("aktujo"), Ok(()));
    assert!(good.check("other").is_err());
    let with = |change: &dyn Fn(&mut Declaration)| {
        let mut changed = good.clone();
        change(&mut changed);
        changed.check("aktujo")
    };
    assert!(with(&|d| d.name = "aktujo".into()).is_err());
    assert!(with(&|d| d.name = "aktujo.Guests".into()).is_err());
    assert!(with(&|d| d.name = "aktujo.a.b.c".into()).is_err());
    assert!(with(&|d| d.default = json!(3)).is_err());
    assert!(with(&|d| d.levels.clear()).is_err());
    assert!(with(&|d| _ = d.title.remove("en")).is_err());
    assert!(with(&|d| d.about = BTreeMap::from([("en".into(), "x".repeat(MAX_TEXT + 1))])).is_err());
    assert!(with(&|d| d.kind = Kind::OneOf { words: vec!["a".into(), "a".into()] }).is_err());
    let links = Declaration { name: "links.more".into(), ..good.clone() };
    assert!(links.check("links").is_err(), "kernoid's areas are no program's");
}

const OPEN: LinkPolicy = LinkPolicy {
    allowed: true,
    expiry_required: false,
    max_days: None,
    password_required: false,
    download: true,
    drop_box: true,
};
const DAY: i64 = 86_400;
const LINK: Link = Link { created: 0, expires: None, password: false, read: true, download: true, add: false };

#[test]
fn links_as_they_are_made() {
    assert_eq!(OPEN.admit(LINK), Ok(LINK));
    assert_eq!(LinkPolicy { allowed: false, ..OPEN }.admit(LINK), Err(Closed::NotAllowed));
    assert_eq!(LinkPolicy { password_required: true, ..OPEN }.admit(LINK), Err(Closed::Password));
    assert_eq!(LinkPolicy { expiry_required: true, max_days: Some(3), ..OPEN }.admit(LINK), Err(Closed::Expiry));
    assert_eq!(LinkPolicy { download: false, ..OPEN }.admit(LINK), Err(Closed::Download));
    assert!(LinkPolicy { download: false, ..OPEN }.admit(Link { download: false, ..LINK }).is_ok());
    assert_eq!(LinkPolicy { drop_box: false, ..OPEN }.admit(Link { add: true, ..LINK }), Err(Closed::DropBox));
    let week = LinkPolicy { max_days: Some(7), ..OPEN };
    assert_eq!(week.admit(LINK).unwrap().expires, Some(7 * DAY), "the latest end, where none is named");
    assert!(week.admit(Link { expires: Some(7 * DAY), ..LINK }).is_ok());
    assert_eq!(week.admit(Link { expires: Some(8 * DAY), ..LINK }), Err(Closed::TooLong(7)));
}

#[test]
fn links_follow_the_rules_when_they_are_opened() {
    let now = 10 * DAY;
    assert!(OPEN.open(&LINK, now).is_ok());
    assert_eq!(OPEN.open(&Link { expires: Some(now), ..LINK }, now), Err(Closed::Ended));
    assert_eq!(LinkPolicy { allowed: false, ..OPEN }.open(&LINK, now), Err(Closed::NotAllowed));
    assert_eq!(LinkPolicy { password_required: true, ..OPEN }.open(&LINK, now), Err(Closed::Password));
    assert_eq!(LinkPolicy { expiry_required: true, ..OPEN }.open(&LINK, now), Err(Closed::Expiry));
    let week = LinkPolicy { max_days: Some(7), ..OPEN };
    assert_eq!(week.open(&LINK, now), Err(Closed::TooLong(7)));
    assert_eq!(week.open(&LINK, DAY).unwrap().expires, Some(7 * DAY));
    let month = LinkPolicy { max_days: Some(30), expiry_required: true, ..OPEN };
    assert_eq!(month.open(&LINK, now).unwrap().expires, Some(30 * DAY));
    assert_eq!(month.open(&Link { expires: Some(12 * DAY), ..LINK }, now).unwrap().expires, Some(12 * DAY));

    let both = Link { add: true, ..LINK };
    let shut = LinkPolicy { drop_box: false, download: false, ..OPEN }.open(&both, now).unwrap();
    assert!(shut.read && !shut.add && !shut.download);
    let drop_box = Link { add: true, read: false, ..LINK };
    assert_eq!(LinkPolicy { drop_box: false, ..OPEN }.open(&drop_box, now), Err(Closed::DropBox));
    assert!(!OPEN.open(&drop_box, now).unwrap().download, "what is not seen is not saved");
}

#[test]
fn a_change_is_counted_before_it_is_made() {
    let after = LinkPolicy { max_days: Some(30), password_required: true, drop_box: false, ..OPEN };
    let mut touched = Touched::default();
    let guarded = Link { password: true, ..LINK };
    for link in [LINK, guarded, Link { add: true, expires: Some(20 * DAY), ..guarded }] {
        touched.count(&link, &OPEN, &after, 10 * DAY);
    }
    assert_eq!(touched, Touched { closed: 1, shortened: 1, narrowed: 1, opened: 0 });
    let mut back = Touched::default();
    back.count(&LINK, &after, &OPEN, 10 * DAY);
    assert_eq!(back.opened, 1);
}
