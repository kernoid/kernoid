// SPDX-License-Identifier: MIT
//! kernoid's own policies (KPR 0027, 5).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use serde_json::{Value, json};

use super::{Declaration, Format, Kind, Level, Unit};

/// The first parts of kernoid's names, which no program takes.
pub const AREAS: [&str; 9] =
    ["links", "files", "uploads", "sessions", "passwords", "login", "app_passwords", "mail", "kernoid"];

/// The names.
pub mod names {
    pub const LINKS_ALLOWED: &str = "links.allowed";
    pub const LINKS_EXPIRY_REQUIRED: &str = "links.expiry_required";
    pub const LINKS_MAX_DAYS: &str = "links.max_days";
    pub const LINKS_PASSWORD_REQUIRED: &str = "links.password_required";
    pub const LINKS_DOWNLOAD: &str = "links.download";
    pub const LINKS_DROP_BOX: &str = "links.drop_box";
    pub const FILES_ACTIVE_CONTENT: &str = "files.active_content";
    pub const UPLOADS_MAX_BYTES: &str = "uploads.max_bytes";
    pub const UPLOADS_BLOCKED_TYPES: &str = "uploads.blocked_types";
    pub const SESSIONS_MAX_HOURS: &str = "sessions.max_hours";
    pub const SESSIONS_IDLE_MINUTES: &str = "sessions.idle_minutes";
    pub const PASSWORDS_MIN_LENGTH: &str = "passwords.min_length";
    pub const PASSWORDS_REFUSE_GUESSABLE: &str = "passwords.refuse_guessable";
    pub const LOGIN_METHODS: &str = "login.methods";
    pub const LOGIN_SECOND_FACTOR: &str = "login.second_factor";
    pub const APP_PASSWORDS_ALLOWED: &str = "app_passwords.allowed";
    pub const MAIL_FORWARDING: &str = "mail.forwarding";
}

/// The words of `files.active_content`.
pub const SHOW: &str = "show";
pub const DOWNLOAD: &str = "download";
pub const HIDE: &str = "hide";

/// The words of `login.methods`.
pub const PASSWORD: &str = "password";
pub const PASSKEY: &str = "passkey";
pub const PROVIDER: &str = "provider";
pub const CREDENTIAL: &str = "credential";

const EVERYWHERE: &[Level] = &Level::ALL;
const ABOVE: &[Level] = &[Level::Operator, Level::Tenant];

fn policy(name: &str, levels: &[Level], kind: Kind, default: Value, en: [&str; 2], de: [&str; 2]) -> Declaration {
    let texts = |n: usize| BTreeMap::from([("en".to_owned(), en[n].to_owned()), ("de".to_owned(), de[n].to_owned())]);
    Declaration {
        name: name.to_owned(),
        kind,
        default,
        levels: levels.iter().copied().collect::<BTreeSet<_>>(),
        title: texts(0),
        about: texts(1),
    }
}

fn words(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

static ALL: LazyLock<Vec<Declaration>> = LazyLock::new(|| {
    use names::*;
    let methods = [PASSWORD, PASSKEY, PROVIDER, CREDENTIAL];
    vec![
        policy(
            LINKS_ALLOWED,
            EVERYWHERE,
            Kind::Allowed,
            json!(true),
            [
                "Public links",
                "People can open files with a link, without an account. Switched off, existing links are closed, not removed.",
            ],
            [
                "Öffentliche Links",
                "Dateien lassen sich per Link ohne Konto öffnen. Ausgeschaltet sind bestehende Links geschlossen, aber nicht gelöscht.",
            ],
        ),
        policy(
            LINKS_EXPIRY_REQUIRED,
            EVERYWHERE,
            Kind::Required,
            json!(false),
            [
                "Links need an end",
                "Whoever makes a link says until when it works. Existing links without an end are closed unless a longest duration is set.",
            ],
            [
                "Links brauchen ein Ablaufdatum",
                "Wer einen Link erstellt, gibt an, bis wann er gilt. Bestehende Links ohne Ablauf sind geschlossen, sofern keine Höchstdauer festgelegt ist.",
            ],
        ),
        policy(
            LINKS_MAX_DAYS,
            EVERYWHERE,
            Kind::AtMost { unit: Unit::Days, least: 1, most: 3650 },
            Value::Null,
            [
                "Longest duration of links",
                "A link ends at the latest so many days after it was made. This holds for existing links too.",
            ],
            [
                "Höchstdauer von Links",
                "Ein Link endet spätestens so viele Tage nach seiner Erstellung. Das gilt auch für bestehende Links.",
            ],
        ),
        policy(
            LINKS_PASSWORD_REQUIRED,
            EVERYWHERE,
            Kind::Required,
            json!(false),
            ["Links need a password", "Every link asks for a password. Existing links without one are closed."],
            [
                "Links brauchen ein Passwort",
                "Jeder Link fragt nach einem Passwort. Bestehende Links ohne Passwort sind geschlossen.",
            ],
        ),
        policy(
            LINKS_DOWNLOAD,
            EVERYWHERE,
            Kind::Allowed,
            json!(true),
            [
                "Saving files through links",
                "Switched off, people with a link see only what a browser shows. It makes copies harder, not impossible: what a browser shows can be kept.",
            ],
            [
                "Herunterladen über Links",
                "Ausgeschaltet sehen Personen mit Link nur, was ein Browser anzeigt. Das erschwert Kopien, verhindert sie aber nicht: Was ein Browser anzeigt, lässt sich auch behalten.",
            ],
        ),
        policy(
            LINKS_DROP_BOX,
            EVERYWHERE,
            Kind::Allowed,
            json!(true),
            [
                "Adding files through links",
                "Links can let people put files into a folder. Switched off, existing links no longer take files; what came in stays.",
            ],
            [
                "Dateien über Links ablegen",
                "Links können es erlauben, Dateien in einen Ordner zu legen. Ausgeschaltet nehmen bestehende Links nichts mehr an; bereits Abgelegtes bleibt.",
            ],
        ),
        policy(
            FILES_ACTIVE_CONTENT,
            EVERYWHERE,
            Kind::OneOf { words: words(&[SHOW, DOWNLOAD, HIDE]) },
            json!(DOWNLOAD),
            [
                "Files that can carry programs",
                "HTML, SVG and other XML: shown in a cleaned copy, only saved, or not given to people with a link. Files of other types are not affected.",
            ],
            [
                "Dateien, die Programme enthalten können",
                "HTML, SVG und anderes XML: als bereinigte Fassung anzeigen, nur herunterladen oder Personen mit Link nicht geben. Andere Dateitypen sind nicht betroffen.",
            ],
        ),
        policy(
            UPLOADS_MAX_BYTES,
            EVERYWHERE,
            Kind::AtMost { unit: Unit::Bytes, least: 1, most: 1 << 50 },
            Value::Null,
            [
                "Largest file",
                "Larger files are not taken. Files already there stay. Attachments of mail are not affected.",
            ],
            [
                "Größte Datei",
                "Größere Dateien werden nicht angenommen. Vorhandene Dateien bleiben. Mail-Anhänge sind nicht betroffen.",
            ],
        ),
        policy(
            UPLOADS_BLOCKED_TYPES,
            EVERYWHERE,
            Kind::Blocked { format: Some(Format::FileTypes) },
            json!([]),
            [
                "Blocked file types",
                "Files with these endings or media types are not taken. It goes by name and type, not by content: somebody who renames a file gets it in.",
            ],
            [
                "Gesperrte Dateitypen",
                "Dateien mit diesen Endungen oder Medientypen werden nicht angenommen. Es zählen Name und Typ, nicht der Inhalt: Wer eine Datei umbenennt, bekommt sie hinein.",
            ],
        ),
        policy(
            SESSIONS_MAX_HOURS,
            ABOVE,
            Kind::AtMost { unit: Unit::Hours, least: 1, most: 720 },
            json!(720),
            [
                "Longest login",
                "So long after logging in, people log in again. Apps and programs with a login of their own are not affected.",
            ],
            [
                "Längste Anmeldung",
                "Nach dieser Zeit melden sich alle neu an. Apps und Programme mit eigener Anmeldung sind nicht betroffen.",
            ],
        ),
        policy(
            SESSIONS_IDLE_MINUTES,
            ABOVE,
            Kind::AtMost { unit: Unit::Minutes, least: 5, most: 43_200 },
            Value::Null,
            [
                "Logout when idle",
                "A login nobody used for so long ends. An open web app that looks for news counts as use.",
            ],
            [
                "Abmeldung bei Untätigkeit",
                "Eine Anmeldung, die so lange niemand benutzt hat, endet. Eine geöffnete Web-App, die nach Neuem sieht, zählt als Benutzung.",
            ],
        ),
        policy(
            PASSWORDS_MIN_LENGTH,
            ABOVE,
            Kind::AtLeast { unit: Unit::Characters, least: 12, most: 128 },
            json!(12),
            ["Shortest password", "Holds for new passwords. Existing ones keep working until they are changed."],
            ["Kürzestes Passwort", "Gilt für neue Passwörter. Bestehende gelten weiter, bis sie geändert werden."],
        ),
        policy(
            PASSWORDS_REFUSE_GUESSABLE,
            ABOVE,
            Kind::Required,
            json!(true),
            [
                "Refuse passwords that are easy to guess",
                "New passwords must not be the person's own name or address, one character repeated or a plain sequence.",
            ],
            [
                "Leicht zu erratende Passwörter ablehnen",
                "Neue Passwörter dürfen nicht der eigene Name oder die eigene Adresse sein, kein wiederholtes Zeichen und keine einfache Folge.",
            ],
        ),
        policy(
            LOGIN_METHODS,
            ABOVE,
            Kind::Only { words: words(&methods) },
            json!(methods),
            ["Ways to log in", "Other ways are refused at the next login. Existing logins go on."],
            [
                "Anmeldewege",
                "Andere Wege werden bei der nächsten Anmeldung abgelehnt. Bestehende Anmeldungen laufen weiter.",
            ],
        ),
        policy(
            LOGIN_SECOND_FACTOR,
            ABOVE,
            Kind::Required,
            json!(false),
            [
                "Everybody needs a second factor",
                "Who has none sets one up at the next login, within the period of grace. A passkey counts as both factors.",
            ],
            [
                "Zweiter Faktor für alle",
                "Wer keinen hat, richtet ihn bei der nächsten Anmeldung ein, innerhalb der Schonfrist. Ein Passkey zählt als beide Faktoren.",
            ],
        ),
        policy(
            APP_PASSWORDS_ALLOWED,
            ABOVE,
            Kind::Allowed,
            json!(true),
            [
                "App passwords",
                "Programs such as mail clients can log in with a password of their own, without a second factor. Switched off, existing ones stop working but are not removed.",
            ],
            [
                "App-Passwörter",
                "Programme wie Mail-Clients können sich mit einem eigenen Passwort ohne zweiten Faktor anmelden. Ausgeschaltet gelten bestehende nicht mehr, werden aber nicht gelöscht.",
            ],
        ),
        policy(
            MAIL_FORWARDING,
            ABOVE,
            Kind::Allowed,
            json!(true),
            [
                "Automatic forwarding to other organisations",
                "Mail scripts can pass mail on to addresses outside. Switched off, such mail stays in the mailbox. What people send themselves is not affected.",
            ],
            [
                "Automatische Weiterleitung nach außen",
                "Mail-Skripte können Mail an fremde Adressen weiterleiten. Ausgeschaltet bleibt solche Mail im Postfach. Was Menschen selbst versenden, ist nicht betroffen.",
            ],
        ),
    ]
});

/// All of them, in the order they are shown.
pub fn declarations() -> &'static [Declaration] {
    &ALL
}

/// One, by its name.
pub fn declaration(name: &str) -> Option<&'static Declaration> {
    ALL.iter().find(|declaration| declaration.name == name)
}
