// SPDX-License-Identifier: MIT
//! Arguments of a program as `commands!` describes them: what is read, what is refused, what help says.

use std::{ffi::OsString, path::PathBuf};

use kernoid_base::cli::{self, Stop};

kernoid_base::commands! {
    /// Tends a garden.
    ///
    /// Everything about plants.
    pub struct Garden {
        /// The settings file.
        #[arg(long, short = 'c', env = "GARDEN_CONFIG", global)]
        config: Option<PathBuf>,
        #[arg(command)]
        command: Command,
    }
}

kernoid_base::commands! {
    pub enum Command {
        /// Water everything.
        Water,
        /// Plant something.
        Plant {
            /// What to plant.
            name: String,
            #[arg(long, default = "1")]
            count: u8,
            #[arg(long = "label")]
            labels: Vec<String>,
            #[arg(long, short = 'd')]
            deep: bool,
            #[arg(long, short = 'q')]
            quick: bool,
            #[arg(long, requires = "bed")]
            row: Option<u32>,
            #[arg(long, conflicts = "pot")]
            bed: Option<String>,
            #[arg(long)]
            pot: Option<String>,
        },
        /// Who may come in.
        Gate(GateCommand),
        ReadSign { file: PathBuf, more: Vec<PathBuf> },
        SetLight {
            #[arg(long, set)]
            on: bool,
            #[arg(long, set, default = "true")]
            warm: bool,
            #[arg(long, values = &["red", "green"], delimiter = ',')]
            colours: Vec<String>,
        },
    }
}

kernoid_base::commands! {
    /// Nested.
    pub enum GateCommand {
        /// Let someone in.
        Open {
            #[arg(flatten)]
            who: Who,
            #[arg(long = "reason", required)]
            reasons: Vec<String>,
        },
        Code {
            #[arg(long, secret, env = "GARDEN_CODE")]
            code: u32,
        },
    }
}

kernoid_base::commands! {
    #[one_of(person, group)]
    pub struct Who {
        #[arg(long)]
        person: Option<u32>,
        #[arg(long)]
        group: Option<u32>,
    }
}

fn with(env: &[(&str, &str)], args: &[&str]) -> Result<Garden, Stop> {
    cli::read("garden", "1.2.3", args, |name| {
        env.iter().find(|(known, _)| *known == name).map(|(_, value)| OsString::from(value))
    })
}

fn read(args: &[&str]) -> Garden {
    with(&[], args).unwrap_or_else(|stop| panic!("{args:?}: {}", stop.text))
}

fn refused(args: &[&str]) -> String {
    let stop = with(&[], args).expect_err(&format!("{args:?} is refused"));
    assert_eq!(stop.code, 2, "{args:?}: {}", stop.text);
    stop.text
}

fn debug(args: &[&str]) -> String {
    format!("{:?}", read(args).command)
}

#[test]
fn options_and_positionals_in_any_order() {
    let expected = "Plant { name: \"rose\", count: 3, labels: [\"a\", \"b\"], deep: true, quick: true, row: None, \
                    bed: None, pot: None }";
    for args in [
        &["plant", "rose", "--count", "3", "--label", "a", "--label=b", "-dq"][..],
        &["plant", "--count=3", "--label=a", "--label", "b", "-q", "--deep", "rose"],
        &["plant", "--count=3", "--label=a", "--label=b", "-qd", "--", "rose"],
    ] {
        assert_eq!(debug(args), expected);
    }
}

#[test]
fn values_that_look_like_options() {
    assert!(debug(&["plant", "--", "--rose"]).contains("name: \"--rose\""));
    assert!(debug(&["plant", "-"]).contains("name: \"-\""));
    assert!(debug(&["plant", "x", "--pot=-5"]).contains("pot: Some(\"-5\")"));
    assert!(debug(&["plant", "x", "--pot=a=b"]).contains("pot: Some(\"a=b\")"));
    assert!(debug(&["plant", "x", "--pot="]).contains("pot: Some(\"\")"));
    assert!(refused(&["plant", "x", "--pot", "-5"]).contains("'--pot=…'"));
    assert!(refused(&["plant", "x", "--pot"]).contains("a value is required for '--pot <POT>'"));
    assert!(refused(&["plant", "x", "--deep=yes"]).contains("'--deep' takes no value"));
}

#[test]
fn the_programs_own_options_work_at_every_level() {
    for args in [
        &["-c", "a.toml", "water"][..],
        &["-ca.toml", "water"],
        &["water", "--config=a.toml"],
        &["gate", "-c=a.toml", "code", "--code", "5"],
        &["gate", "code", "--code", "5", "--config", "a.toml"],
    ] {
        assert_eq!(read(args).config, Some("a.toml".into()), "{args:?}");
    }
    let env = [("GARDEN_CONFIG", "env.toml")];
    assert_eq!(with(&env, &["water"]).unwrap().config, Some("env.toml".into()));
    assert_eq!(with(&env, &["water", "-c", "a.toml"]).unwrap().config, Some("a.toml".into()));
    assert_eq!(with(&[("GARDEN_CONFIG", "")], &["water"]).unwrap().config, None);
}

/// A part of a program with arguments of its own: `yard garden …`.
#[test]
fn a_programs_name_may_have_a_space() {
    let read = |args: &[&str]| cli::read::<Garden>("yard garden", "1.2.3", args.to_vec(), |_| None);
    for args in [["-c", "/x", "water"], ["water", "-c", "/x"]] {
        assert_eq!(read(&args).unwrap().config, Some(PathBuf::from("/x")));
    }
    assert!(read(&["--help"]).unwrap_err().text.contains("yard garden"));
    assert!(read(&["--version"]).unwrap_err().text.contains("1.2.3"));
}

#[test]
fn what_belongs_together() {
    assert!(debug(&["plant", "x", "--row", "2", "--bed", "b"]).contains("row: Some(2)"));
    assert!(refused(&["plant", "x", "--row", "2"]).contains("not provided:\n  --bed <BED>"));
    assert!(
        refused(&["plant", "x", "--pot", "a", "--bed", "b"])
            .contains("'--bed <BED>' cannot be used with '--pot <POT>'")
    );
    assert_eq!(
        debug(&["gate", "open", "--person", "1", "--reason", "r"]),
        "Gate(Open { who: Who { person: Some(1), group: None }, reasons: [\"r\"] })"
    );
    assert!(refused(&["gate", "open", "--reason", "r"]).contains("<--person <PERSON>|--group <GROUP>>"));
    assert!(refused(&["gate", "open", "--person", "1", "--group", "2", "--reason", "r"]).contains("cannot be used"));
    assert!(refused(&["gate", "open", "--person", "1"]).contains("--reason <REASON>"));
    assert!(refused(&["plant"]).contains("not provided:\n  <NAME>"));
    assert!(refused(&["plant", "x", "--count", "1", "--count", "2"]).contains("multiple times"));
    assert!(refused(&["plant", "x", "-dd"]).contains("multiple times"));
}

#[test]
fn values_have_types() {
    assert_eq!(debug(&["set-light", "--on", "false"]), "SetLight { on: false, warm: true, colours: [] }");
    assert_eq!(
        debug(&["set-light", "--on=true", "--warm=false", "--colours", "red,green", "--colours=red"]),
        "SetLight { on: true, warm: false, colours: [\"red\", \"green\", \"red\"] }"
    );
    assert!(refused(&["set-light", "--on"]).contains("a value is required"));
    assert!(refused(&["set-light", "--on", "yes"]).contains("invalid value 'yes' for '--on <ON>'"));
    assert!(refused(&["set-light", "--on", "true", "--colours", "red,blue"]).contains("'blue'"));
    assert!(refused(&["plant", "x", "--count", "300"]).contains("invalid value '300' for '--count <COUNT>'"));
    assert!(refused(&["read-sign", ""]).contains("an empty path"));
    assert_eq!(debug(&["read-sign", "a", "b", "c"]), "ReadSign { file: \"a\", more: [\"b\", \"c\"] }");
}

/// Paths are what the system allows, not only UTF-8; text is UTF-8.
#[cfg(unix)]
#[test]
fn paths_need_not_be_utf_8() {
    use std::os::unix::ffi::OsStringExt;
    let bytes = |text: &[u8]| OsString::from_vec(text.to_vec());
    let read = |args: Vec<OsString>| cli::read::<Garden>("garden", "1", args, |_| None);
    let garden = read(vec![bytes(b"--config=\xff.toml"), "read-sign".into(), bytes(b"a\xfe")]).unwrap();
    assert_eq!(garden.config, Some(bytes(b"\xff.toml").into()));
    assert!(matches!(garden.command, Command::ReadSign { file, .. } if file == bytes(b"a\xfe")));
    let garden = read(vec![bytes(b"-c\xff"), "water".into()]).unwrap();
    assert_eq!(garden.config, Some(bytes(b"\xff").into()));
    assert!(read(vec!["plant".into(), bytes(b"\xff")]).unwrap_err().text.contains("not UTF-8"));
    // Neither panics nor finds an option.
    assert_eq!(read(vec![bytes(b"--\xff=\xfe"), "water".into()]).unwrap_err().code, 2);
    assert_eq!(read(vec![bytes(b"-\xff"), "water".into()]).unwrap_err().code, 2);
}

#[test]
fn errors_help_and_keep_secrets() {
    assert!(refused(&["watr"]).contains("a similar command exists: 'water'"));
    assert!(refused(&["gaet", "open"]).contains("'gate'"));
    assert!(!refused(&["zzz"]).contains("tip"));
    let text = refused(&["plant", "x", "--cuont", "3"]);
    assert!(text.contains("'--count'") && text.contains("Usage: garden plant [OPTIONS] <NAME>"), "{text}");
    // A password in the wrong place is not repeated.
    for args in [
        &["plant", "rose", "hunter2"][..],
        &["plant", "rose", "--pasword=hunter2"],
        &["water", "hunter2"],
        &["gate", "code", "--code", "hunter2"],
    ] {
        let text = refused(args);
        assert!(!text.contains("hunter2"), "{text}");
    }
    let stop = with(&[("GARDEN_CODE", "hunter2")], &["gate", "code"]).unwrap_err();
    assert!(!stop.text.contains("hunter2") && stop.text.contains("--code <CODE>"), "{}", stop.text);
}

#[test]
fn help_and_version() {
    let help = |args: &[&str]| {
        let stop = with(&[("GARDEN_CONFIG", "private")], args).unwrap_err();
        assert_eq!(stop.code, 0, "{}", stop.text);
        stop.text
    };
    let expected = "\
Tends a garden.

Everything about plants.

Usage: garden [OPTIONS] <COMMAND>

Commands:
  water      Water everything.
  plant      Plant something.
  gate       Who may come in.
  read-sign
  set-light
  help       Print the help of a command

Options:
  -c, --config <CONFIG>  The settings file. [env: GARDEN_CONFIG]
  -h, --help             Print help
  -V, --version          Print the version
";
    assert_eq!(help(&["--help"]), expected);
    assert_eq!(help(&["help"]), expected);
    let plant = help(&["plant", "-h"]);
    assert_eq!(plant, help(&["help", "plant"]));
    assert!(plant.contains("Usage: garden plant [OPTIONS] <NAME>\n"), "{plant}");
    assert!(plant.contains("  <NAME>  What to plant.\n") && plant.contains("[default: 1]"), "{plant}");
    assert!(plant.contains("-c, --config") && !plant.contains("--version"), "{plant}");
    assert!(!plant.contains("private"));
    let open = help(&["gate", "open", "--help"]);
    assert!(
        open.contains("Usage: garden gate open --reason <REASON>... <--person <PERSON>|--group <GROUP>>"),
        "{open}"
    );
    assert_eq!(help(&["-V"]), "garden 1.2.3\n");
    assert_eq!(help(&["--version"]), "garden 1.2.3\n");
    assert!(refused(&["water", "--version"]).contains("unexpected option"));
    // A program called with nothing shows its help, as an error.
    assert_eq!(refused(&[]), expected);
    assert!(refused(&["gate"]).contains("Usage: garden gate <COMMAND>"));
}
