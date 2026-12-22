// SPDX-License-Identifier: MIT
//! The arguments of a program (feature `cli`): nested subcommands, options and positional arguments read into the
//! program's own types, with help, errors and suggestions. No dependency and no procedural macro.
//!
//! [`commands!`](crate::commands) turns a description into a type. A command is an enum's variant: its fields are its
//! arguments, the documentation is its help, and the handler matches on the variant – so a new command is a variant
//! and its arm, and the compiler asks for the arm.
//!
//! ```
//! use std::path::PathBuf;
//!
//! kernoid_base::commands! {
//!     /// Keeps notes.
//!     pub struct Notes {
//!         /// The settings file.
//!         #[arg(long, short = 'c', env = "NOTES_CONFIG", global)]
//!         config: Option<PathBuf>,
//!         #[arg(command)]
//!         command: Command,
//!     }
//! }
//!
//! kernoid_base::commands! {
//!     pub enum Command {
//!         /// Add a note.
//!         Add {
//!             /// What it says.
//!             text: String,
//!             #[arg(long = "tag")]
//!             tags: Vec<String>,
//!         },
//!         /// The newest notes.
//!         List {
//!             #[arg(long, default = "20")]
//!             limit: u32,
//!         },
//!     }
//! }
//!
//! let notes: Notes = kernoid_base::cli::read("notes", "1.0", ["add", "milk", "--tag=shop"], |_| None).unwrap();
//! assert!(matches!(notes.command, Command::Add { ref tags, .. } if tags == &["shop"]));
//! ```
//!
//! **Fields.** Without `#[arg(…)]`, or without `long` and `short`, a field is a positional argument. Its type says
//! the rest: `T` must be given (unless it has a default), `Option<T>` may be, `Vec<T>` may be repeated, `bool` is a
//! switch. `T` is anything with `FromStr`; a `PathBuf` takes any bytes the system allows.
//!
//! | In `#[arg(…)]` | |
//! |---|---|
//! | `long`, `long = "name"`, `short = 'n'` | an option, named like the field unless said |
//! | `env = "NAME"` | read from the environment when not given; an empty variable counts as not set |
//! | `default = "text"` | the value when not given |
//! | `required` | a `Vec` needs at least one |
//! | `set` | a `bool` that is given as `true` or `false` |
//! | `delimiter = ','` | one value may hold several |
//! | `values = &["a", "b"]` | the only values allowed |
//! | `requires = "other"`, `conflicts = "other"` | other fields of the command that must, or must not, be given too |
//! | `global` | understood after every subcommand (only in the program's own struct) |
//! | `secret` | its value never appears in an error |
//! | `command` | the field is the program's subcommand |
//! | `flatten` | the field is a struct whose fields belong to this command |
//!
//! `#[one_of(a, b)]` on a struct: exactly one of these fields must be given.
//!
//! What a person typed in the wrong place may be a password: an argument that is not expected is counted in the error,
//! not repeated.

use std::{
    any::{Any, TypeId},
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fmt::{Display, Write as _},
    marker::PhantomData,
    path::PathBuf,
    process::ExitCode,
    str::FromStr,
};

/// The width help is wrapped at.
const WIDTH: usize = 100;
/// The widest column of names beside their help.
const COLUMN: usize = 44;

/// The end of the program before it began: help or the version asked for (0), or arguments it cannot use (2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    /// What to print: to standard output for 0, to standard error otherwise.
    pub text: String,
    /// The exit code.
    pub code: u8,
}

impl Stop {
    /// Prints the text where it belongs; a closed pipe is no error.
    pub fn print(&self) -> ExitCode {
        use std::io::Write;
        let _ = if self.code == 0 {
            std::io::stdout().write_all(self.text.as_bytes())
        } else {
            std::io::stderr().write_all(self.text.as_bytes())
        };
        ExitCode::from(self.code)
    }
}

/// Reads the arguments and environment of this process; prints and exits for help, the version and errors.
pub fn parse<T: Arguments>(name: &str, version: &str) -> T {
    match read(name, version, std::env::args_os().skip(1), |name| std::env::var_os(name)) {
        Ok(read) => read,
        Err(stop) => {
            stop.print();
            std::process::exit(stop.code.into())
        }
    }
}

/// Reads `arguments` (without the program's name), with `environment` to look variables up.
pub fn read<T: Arguments>(
    name: &str,
    version: &str,
    arguments: impl IntoIterator<Item = impl Into<OsString>>,
    environment: impl Fn(&str) -> Option<OsString>,
) -> Result<T, Stop> {
    let program = program::<T>(name);
    let mut arguments = arguments.into_iter().map(Into::into);
    let mut reader =
        Reader { name, version, arguments: &mut arguments, environment: &environment, globals: Vec::new() };
    let matches = reader.command(&program, name, &[])?;
    T::read(&matches).map_err(|error| usage_error(&program, name, &error))
}

/// The description of a program: for documentation and tests.
pub fn program<T: Arguments>(name: &str) -> Command {
    T::describe(Command::new(name, &[T::ABOUT].concat()))
}

/// For a program's tests: where it differs from its kept `outline` ([`Command::outline`]) and `cases`. A case is a line
/// with the arguments, separated by spaces (`''` for an empty one), a tab, and what they are read as (`{:?}`) or
/// `exit` and the code; lines that begin with `#` are comments. No environment variable is set.
pub fn differences<T: Arguments + std::fmt::Debug>(name: &str, outline: &str, cases: &str) -> Vec<String> {
    let lines = |text: &str| -> Vec<String> {
        text.lines().filter(|line| !line.starts_with('#')).map(ToOwned::to_owned).collect()
    };
    let (kept, now) = (lines(outline), lines(&program::<T>(name).outline()));
    let mut differences: Vec<String> = kept
        .iter()
        .zip(&now)
        .filter(|(kept, now)| kept != now)
        .take(1)
        .map(|(kept, now)| format!("the outline says {kept:?}, the program {now:?}"))
        .collect();
    if differences.is_empty() && kept.len() != now.len() {
        differences.push(format!("the outline has {} lines, the program {}", kept.len(), now.len()));
    }
    for line in lines(cases) {
        let (arguments, expected) = line.split_once('\t').unwrap_or((&line, ""));
        let arguments = arguments.split(' ').filter(|a| !a.is_empty()).map(|a| if a == "''" { "" } else { a });
        let read = match read::<T>(name, "0", arguments, |_| None) {
            Ok(read) => format!("{read:?}"),
            Err(stop) => format!("exit {}", stop.code),
        };
        if read != expected {
            differences.push(format!("{line}\n    now: {read}"));
        }
    }
    differences
}

/// A struct whose fields are arguments. Implemented by [`commands!`](crate::commands).
pub trait Arguments: Sized {
    #[doc(hidden)]
    const ABOUT: &'static [&'static str];
    #[doc(hidden)]
    fn describe(command: Command) -> Command;
    #[doc(hidden)]
    fn read(matches: &Matches) -> Result<Self, String>;
}

/// An enum whose variants are subcommands. Implemented by [`commands!`](crate::commands).
pub trait Subcommands: Sized {
    #[doc(hidden)]
    fn describe() -> Vec<Command>;
    #[doc(hidden)]
    fn read(matches: &Matches) -> Result<Self, String>;
}

/// A command: its name, its help, its arguments or its subcommands.
#[derive(Debug, Clone)]
pub struct Command {
    pub name: String,
    /// Paragraphs; the first is shown in the list of commands.
    pub help: Vec<String>,
    pub args: Vec<Arg>,
    /// Groups of ids of which exactly one must be given.
    pub one_of: Vec<Vec<&'static str>>,
    pub subcommands: Vec<Command>,
}

/// An argument of a command.
#[derive(Debug, Clone)]
pub struct Arg {
    /// The field.
    pub id: &'static str,
    pub help: Vec<String>,
    pub long: Option<String>,
    pub short: Option<char>,
    pub env: Option<&'static str>,
    pub default: Option<&'static str>,
    pub values: Option<&'static [&'static str]>,
    pub requires: Vec<&'static str>,
    pub conflicts: Vec<&'static str>,
    pub delimiter: Option<char>,
    pub required: bool,
    /// Takes no value: given or not.
    pub switch: bool,
    pub repeated: bool,
    pub global: bool,
    pub secret: bool,
    set: bool,
    check: fn(&OsStr) -> Result<(), String>,
}

/// The paragraphs of documentation lines.
fn paragraphs(lines: &[&str]) -> Vec<String> {
    let mut all = vec![String::new()];
    for line in lines.iter().map(|line| line.trim()) {
        let last = all.last_mut().expect("never empty");
        if line.is_empty() {
            all.push(String::new());
        } else {
            if !last.is_empty() {
                last.push(' ');
            }
            last.push_str(line);
        }
    }
    all.retain(|paragraph| !paragraph.is_empty());
    all
}

/// `AppPassword`, `app_password` → `app-password`.
fn kebab(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c == '_' {
            out.push('-');
        } else if c.is_uppercase() {
            if !out.is_empty() {
                out.push('-');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

impl Command {
    /// A command by its name or its variant's.
    pub fn new(name: &str, help: &[&str]) -> Self {
        Self {
            name: kebab(name),
            help: paragraphs(help),
            args: Vec::new(),
            one_of: Vec::new(),
            subcommands: Vec::new(),
        }
    }

    #[must_use]
    pub fn arg(mut self, arg: Arg) -> Self {
        self.args.push(arg);
        self
    }

    #[must_use]
    pub fn one_of(mut self, ids: &[&'static str]) -> Self {
        self.one_of.push(ids.to_vec());
        self
    }

    #[must_use]
    pub fn subcommands(mut self, subcommands: Vec<Command>) -> Self {
        self.subcommands = subcommands;
        self
    }

    /// The interface as text, a line per command and argument: a program keeps it as test data ([`differences`]), so
    /// that no command, option, default or variable goes or changes unnoticed.
    pub fn outline(&self) -> String {
        fn walk(command: &Command, path: &str, out: &mut String) {
            let _ = writeln!(out, "{}", if path.is_empty() { "(program)" } else { path });
            for arg in &command.args {
                let _ = match &arg.long {
                    Some(long) => write!(out, "  --{long}"),
                    None => write!(out, "  <{}>", arg.id),
                };
                for (said, text) in [
                    (arg.short.is_some(), format!(" -{}", arg.short.unwrap_or_default())),
                    (arg.required, " required".into()),
                    (arg.switch, " switch".into()),
                    (arg.repeated, " repeated".into()),
                    (arg.delimiter.is_some(), format!(" delimiter={}", arg.delimiter.unwrap_or_default())),
                    (arg.env.is_some(), format!(" env={}", arg.env.unwrap_or_default())),
                    (arg.default.is_some(), format!(" default={}", arg.default.unwrap_or_default())),
                ] {
                    if said {
                        out.push_str(&text);
                    }
                }
                out.push('\n');
            }
            for sub in &command.subcommands {
                walk(sub, format!("{path} {}", sub.name).trim_start(), out);
            }
        }
        let mut out = String::new();
        walk(self, "", &mut out);
        out
    }

    fn find(&self, id: &str) -> &Arg {
        self.args.iter().find(|arg| arg.id == id).unwrap_or_else(|| panic!("{} has no argument {id}", self.name))
    }

    /// The help of the command called as `path`; `globals` are the program's own options.
    fn help(&self, path: &str, globals: &[Arg], version: bool) -> String {
        let mut out = String::new();
        for paragraph in &self.help {
            wrap(&mut out, paragraph, 0);
            out.push('\n');
        }
        let _ = writeln!(out, "{}", self.usage(path));
        if !self.subcommands.is_empty() {
            let mut rows: Vec<(String, String)> = self
                .subcommands
                .iter()
                .map(|command| (command.name.clone(), command.help.first().cloned().unwrap_or_default()))
                .collect();
            rows.push(("help".into(), "Print the help of a command".into()));
            table(&mut out, "Commands", &rows);
        }
        let positional: Vec<_> =
            self.args.iter().filter(|a| a.is_positional()).map(|a| (a.label(), a.described())).collect();
        table(&mut out, "Arguments", &positional);
        let mut options: Vec<_> = self
            .args
            .iter()
            .chain(globals)
            .filter(|a| !a.is_positional())
            .map(|a| {
                let short = a.short.map_or_else(|| "    ".to_owned(), |c| format!("-{c}, "));
                (format!("{short}{}", a.label()), a.described())
            })
            .collect();
        options.push(("-h, --help".into(), "Print help".into()));
        if version {
            options.push(("-V, --version".into(), "Print the version".into()));
        }
        table(&mut out, "Options", &options);
        out
    }

    fn usage(&self, path: &str) -> String {
        let mut out = format!("Usage: {path}");
        let grouped = |id: &str| self.one_of.iter().flatten().any(|other| *other == id);
        if self.args.iter().any(|a| !a.is_positional() && !a.required && !grouped(a.id)) {
            out.push_str(" [OPTIONS]");
        }
        for arg in self.args.iter().filter(|a| !a.is_positional() && a.required) {
            let _ = write!(out, " {}{}", arg.label(), if arg.repeated { "..." } else { "" });
        }
        for group in &self.one_of {
            let labels: Vec<_> = group.iter().map(|id| self.find(id).label()).collect();
            let _ = write!(out, " <{}>", labels.join("|"));
        }
        for arg in self.args.iter().filter(|a| a.is_positional()) {
            let _ = match (arg.required, arg.repeated) {
                (true, false) => write!(out, " {}", arg.label()),
                (true, true) => write!(out, " {}...", arg.label()),
                (false, repeated) => write!(out, " [{}]{}", arg.value_name(), if repeated { "..." } else { "" }),
            };
        }
        if !self.subcommands.is_empty() {
            out.push_str(" <COMMAND>");
        }
        out
    }
}

/// Writes `text` wrapped, every line after the first indented; ends with a line break.
fn wrap(out: &mut String, text: &str, indent: usize) {
    let mut width = indent;
    for (i, word) in text.split_whitespace().enumerate() {
        let length = word.chars().count();
        if i > 0 && width + 1 + length > WIDTH {
            let _ = write!(out, "\n{:indent$}", "");
            width = indent;
        } else if i > 0 {
            out.push(' ');
            width += 1;
        }
        out.push_str(word);
        width += length;
    }
    out.push('\n');
}

fn table(out: &mut String, title: &str, rows: &[(String, String)]) {
    if rows.is_empty() {
        return;
    }
    let _ = write!(out, "\n{title}:\n");
    let length = |name: &str| name.chars().count();
    let column = rows.iter().map(|(name, _)| length(name)).filter(|n| *n <= COLUMN).max().unwrap_or(0);
    for (name, help) in rows {
        let _ = write!(out, "  {name}");
        if help.is_empty() {
            out.push('\n');
            continue;
        }
        if length(name) > column {
            let _ = write!(out, "\n{:column$}    ", "");
        } else {
            let _ = write!(out, "{:1$}", "", column - length(name) + 2);
        }
        wrap(out, help, column + 4);
    }
}

fn anything(_: &OsStr) -> Result<(), String> {
    Ok(())
}

impl Arg {
    /// An argument for the field `id`, positional until it gets a name.
    pub fn new(id: &'static str, help: &[&str]) -> Self {
        Self {
            id,
            help: paragraphs(help),
            long: None,
            short: None,
            env: None,
            default: None,
            values: None,
            requires: Vec::new(),
            conflicts: Vec::new(),
            delimiter: None,
            required: false,
            switch: false,
            repeated: false,
            global: false,
            secret: false,
            set: false,
            check: anything,
        }
    }

    fn is_positional(&self) -> bool {
        self.long.is_none() && self.short.is_none()
    }

    fn value_name(&self) -> String {
        self.long.as_deref().unwrap_or(self.id).replace('-', "_").to_uppercase()
    }

    /// `--name <NAME>`, `--switch`, `<NAME>`.
    fn label(&self) -> String {
        let name = match (&self.long, self.short) {
            (Some(long), _) => format!("--{long}"),
            (None, Some(short)) => format!("-{short}"),
            (None, None) => return format!("<{}>", self.value_name()),
        };
        if self.switch { name } else { format!("{name} <{}>", self.value_name()) }
    }

    fn described(&self) -> String {
        let mut out = self.help.join(" ");
        let mut note = |text: String| {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&text);
        };
        if let Some(values) = self.values {
            note(format!("[one of: {}]", values.join(", ")));
        }
        if let Some(env) = self.env {
            note(format!("[env: {env}]"));
        }
        if let Some(default) = self.default {
            note(format!("[default: {default}]"));
        }
        out
    }
}

/// What `#[arg(…)]` may hold: each word a method.
#[doc(hidden)]
impl Arg {
    #[must_use]
    pub fn long(mut self, name: impl Into<Option<&'static str>>) -> Self {
        self.long = Some(name.into().map_or_else(|| kebab(self.id), str::to_owned));
        self
    }

    #[must_use]
    pub fn short(mut self, name: char) -> Self {
        self.short = Some(name);
        self
    }

    #[must_use]
    pub fn env(mut self, name: &'static str) -> Self {
        self.env = Some(name);
        self
    }

    #[must_use]
    pub fn default(mut self, value: &'static str) -> Self {
        self.default = Some(value);
        self
    }

    #[must_use]
    pub fn values(mut self, values: &'static [&'static str]) -> Self {
        self.values = Some(values);
        self
    }

    #[must_use]
    pub fn requires(mut self, id: &'static str) -> Self {
        self.requires.push(id);
        self
    }

    #[must_use]
    pub fn conflicts(mut self, id: &'static str) -> Self {
        self.conflicts.push(id);
        self
    }

    #[must_use]
    pub fn delimiter(mut self, delimiter: char) -> Self {
        self.delimiter = Some(delimiter);
        self
    }

    #[must_use]
    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    #[must_use]
    pub fn set(mut self) -> Self {
        self.set = true;
        self
    }

    #[must_use]
    pub fn global(mut self) -> Self {
        self.global = true;
        self
    }

    #[must_use]
    pub fn secret(mut self) -> Self {
        self.secret = true;
        self
    }
}

/// What was given, by the ids of the arguments.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct Matches {
    values: BTreeMap<&'static str, Vec<OsString>>,
    subcommand: Option<(String, Box<Matches>)>,
}

impl Matches {
    /// The subcommand's variant, if it is `variant`.
    pub fn is(&self, variant: &str) -> Option<&Matches> {
        self.subcommand.as_ref().filter(|(name, _)| *name == kebab(variant)).map(|(_, matches)| &**matches)
    }

    fn get(&self, id: &str) -> &[OsString] {
        self.values.get(id).map_or(&[], Vec::as_slice)
    }
}

fn value<T: FromStr<Err: Display> + 'static>(raw: &OsStr) -> Result<T, String> {
    if TypeId::of::<T>() == TypeId::of::<PathBuf>() {
        if raw.is_empty() {
            return Err("an empty path".into());
        }
        let path: Box<dyn Any> = Box::new(PathBuf::from(raw));
        return Ok(*path.downcast::<T>().expect("the same type"));
    }
    raw.to_str().ok_or("not UTF-8")?.parse().map_err(|error: T::Err| error.to_string())
}

fn check<T: FromStr<Err: Display> + 'static>(raw: &OsStr) -> Result<(), String> {
    value::<T>(raw).map(drop)
}

/// The type of a field: which of [`One`], [`Optional`] and [`Many`] applies says what the argument is.
#[doc(hidden)]
#[derive(Debug)]
pub struct Of<T>(PhantomData<T>);

impl<T> Of<T> {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

#[doc(hidden)]
pub trait One<T> {
    fn describe(self, arg: Arg) -> Arg;
    fn read(self, matches: &Matches, id: &str) -> Result<T, String>;
}

impl<T: FromStr<Err: Display> + 'static> One<T> for Of<T> {
    fn describe(self, mut arg: Arg) -> Arg {
        arg.check = check::<T>;
        arg.switch = TypeId::of::<T>() == TypeId::of::<bool>() && !arg.set;
        arg.required = !arg.switch && arg.default.is_none();
        arg
    }

    fn read(self, matches: &Matches, id: &str) -> Result<T, String> {
        match matches.get(id).first() {
            Some(raw) => value(raw),
            // Only a switch may be missing here.
            None => value(OsStr::new("false")),
        }
    }
}

#[doc(hidden)]
pub trait Optional<T> {
    fn describe(self, arg: Arg) -> Arg;
    fn read(self, matches: &Matches, id: &str) -> Result<Option<T>, String>;
}

impl<T: FromStr<Err: Display> + 'static> Optional<T> for Of<Option<T>> {
    fn describe(self, mut arg: Arg) -> Arg {
        arg.check = check::<T>;
        arg
    }

    fn read(self, matches: &Matches, id: &str) -> Result<Option<T>, String> {
        matches.get(id).first().map(|raw| value(raw)).transpose()
    }
}

#[doc(hidden)]
pub trait Many<T> {
    fn describe(self, arg: Arg) -> Arg;
    fn read(self, matches: &Matches, id: &str) -> Result<Vec<T>, String>;
}

impl<T: FromStr<Err: Display> + 'static> Many<T> for Of<Vec<T>> {
    fn describe(self, mut arg: Arg) -> Arg {
        arg.check = check::<T>;
        arg.repeated = true;
        arg
    }

    fn read(self, matches: &Matches, id: &str) -> Result<Vec<T>, String> {
        matches.get(id).iter().map(|raw| value(raw)).collect()
    }
}

struct Reader<'a> {
    /// The program's, as help shows it: it may have a space (`program part`).
    name: &'a str,
    version: &'a str,
    arguments: &'a mut dyn Iterator<Item = OsString>,
    environment: &'a dyn Fn(&str) -> Option<OsString>,
    /// Values of the program's own options given after a subcommand.
    globals: Vec<(&'static str, OsString)>,
}

fn usage_error(command: &Command, path: &str, message: &str) -> Stop {
    let usage = command.usage(path);
    Stop { text: format!("error: {message}\n\n{usage}\n\nFor more information, try '--help'.\n"), code: 2 }
}

/// The rest of an argument from the byte `at`, which follows an ASCII character.
#[cfg(unix)]
fn rest(raw: &OsStr, at: usize) -> Option<OsString> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(&raw.as_bytes()[at..]).to_owned())
}

#[cfg(not(unix))]
fn rest(raw: &OsStr, at: usize) -> Option<OsString> {
    raw.to_str().map(|text| text[at..].into())
}

fn is_option(raw: &OsStr) -> bool {
    raw.as_encoded_bytes().starts_with(b"-") && raw != "-"
}

/// The name closest to what was typed, if it is close.
fn closest<'a>(typed: &str, names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let allowed = (typed.chars().count() / 3).clamp(1, 3);
    names
        .map(|name| (distance(typed, name), name))
        .filter(|(distance, name)| *distance <= allowed || (typed.len() > 2 && name.starts_with(typed)))
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, name)| name)
}

/// Insertions, deletions, replacements and swaps of neighbours between two words.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut rows = vec![vec![0; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            rows[i][j] = if i == 0 || j == 0 {
                i + j
            } else {
                let mut best = (rows[i - 1][j] + 1)
                    .min(rows[i][j - 1] + 1)
                    .min(rows[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]));
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    best = best.min(rows[i - 2][j - 2] + 1);
                }
                best
            };
        }
    }
    rows[a.len()][b.len()]
}

impl Reader<'_> {
    /// Reads the arguments of one command, and of the subcommand they lead to.
    fn command(&mut self, command: &Command, path: &str, globals: &[Arg]) -> Result<Matches, Stop> {
        let root = path == self.name;
        let own_globals: Vec<Arg> = command.args.iter().filter(|a| a.global).cloned().collect();
        let error = |message: &str| usage_error(command, path, message);
        let help = |code| Stop { text: command.help(path, globals, root), code };
        let mut matches = Matches::default();
        let mut positional = command.args.iter().filter(|a| a.is_positional()).peekable();
        let (mut raw_only, mut count) = (false, 0);
        while let Some(raw) = self.arguments.next() {
            if !raw_only && raw == "--" {
                raw_only = true;
                continue;
            }
            if raw_only || !is_option(&raw) {
                if !command.subcommands.is_empty() {
                    let name = raw.to_string_lossy();
                    if name == "help" {
                        return Err(self.help_of(command, path, globals, root));
                    }
                    let Some(found) = command.subcommands.iter().find(|c| c.name == *name) else {
                        let names = command.subcommands.iter().map(|c| c.name.as_str());
                        let hint = closest(&name, names)
                            .map(|name| format!("\n\n  tip: a similar command exists: '{name}'"))
                            .unwrap_or_default();
                        return Err(error(&format!("unrecognized subcommand '{name}'{hint}")));
                    };
                    let below = if root { own_globals.as_slice() } else { globals };
                    let path = format!("{path} {}", found.name);
                    let inner = self.command(found, &path, below)?;
                    matches.subcommand = Some((found.name.clone(), Box::new(inner)));
                    break;
                }
                count += 1;
                let Some(arg) = positional.peek().copied() else {
                    let takes = match command.args.iter().filter(|a| a.is_positional()).count() {
                        0 => "takes none".to_owned(),
                        1 => "takes one".to_owned(),
                        n => format!("takes {n}"),
                    };
                    return Err(error(&format!("unexpected argument number {count}: the command {takes}")));
                };
                if !arg.repeated {
                    positional.next();
                }
                add(&mut matches, arg, raw);
                continue;
            }
            self.option(command, path, globals, &raw, &mut matches, &help)?;
        }
        if !command.subcommands.is_empty() && matches.subcommand.is_none() {
            return Err(help(2));
        }
        if root {
            for (id, value) in std::mem::take(&mut self.globals) {
                matches.values.insert(id, vec![value]);
            }
        }
        self.complete(command, &mut matches).map_err(|message| error(&message))?;
        Ok(matches)
    }

    /// `help [COMMAND]…`
    fn help_of(&mut self, command: &Command, path: &str, globals: &[Arg], root: bool) -> Stop {
        let own: Vec<Arg> = command.args.iter().filter(|a| a.global).cloned().collect();
        let below = if root { own.as_slice() } else { globals };
        let (mut at, mut path) = (command, path.to_owned());
        for name in &mut *self.arguments {
            let Some(found) = at.subcommands.iter().find(|c| name == *c.name) else {
                return usage_error(at, &path, &format!("unrecognized subcommand '{}'", name.to_string_lossy()));
            };
            let _ = write!(path, " {}", found.name);
            at = found;
        }
        let top = std::ptr::eq(at, command);
        Stop { text: at.help(&path, if top { globals } else { below }, root && top), code: 0 }
    }

    /// One argument that begins with `-`: a long option, or short ones.
    fn option(
        &mut self,
        command: &Command,
        path: &str,
        globals: &[Arg],
        raw: &OsStr,
        matches: &mut Matches,
        help: &dyn Fn(u8) -> Stop,
    ) -> Result<(), Stop> {
        let error = |message: &str| usage_error(command, path, message);
        let known = || command.args.iter().chain(globals).filter(|a| !a.is_positional());
        let root = path == self.name;
        let bytes = raw.as_encoded_bytes();
        // Names are ASCII; what follows them is the value, in whatever bytes.
        if bytes.starts_with(b"--") {
            let end = bytes.iter().position(|b| *b == b'=').unwrap_or(bytes.len());
            let name = String::from_utf8_lossy(&bytes[2..end]).into_owned();
            let inline = (end < bytes.len())
                .then(|| rest(raw, end + 1).ok_or_else(|| error(&format!("the value of '--{name}' is not UTF-8"))))
                .transpose()?;
            if name == "help" {
                return Err(help(0));
            }
            if name == "version" && root {
                return Err(self.version(path));
            }
            let Some(arg) = known().find(|a| a.long.as_deref() == Some(&name)) else {
                let hint = closest(&name, known().filter_map(|a| a.long.as_deref()))
                    .map(|name| format!("\n\n  tip: a similar option exists: '--{name}'"))
                    .unwrap_or_default();
                return Err(error(&format!("unexpected option '--{name}'{hint}")));
            };
            return self.take(arg, inline, globals, matches).map_err(|message| error(&message));
        }
        let mut at = 1;
        while at < bytes.len() {
            let letter = char::from(bytes[at]);
            at += 1;
            if letter == 'h' {
                return Err(help(0));
            }
            if letter == 'V' && root {
                return Err(self.version(path));
            }
            let Some(arg) = known().find(|a| a.short == Some(letter)) else {
                // Not the letter alone when it is none: it may be the start of a password.
                let what = if letter.is_ascii_alphabetic() { format!(" '-{letter}'") } else { String::new() };
                return Err(error(&format!("unexpected option{what}")));
            };
            if arg.switch {
                self.take(arg, None, globals, matches).map_err(|message| error(&message))?;
                continue;
            }
            let from = if bytes.get(at) == Some(&b'=') { at + 1 } else { at };
            let inline = (at < bytes.len())
                .then(|| rest(raw, from).ok_or_else(|| error(&format!("the value of '-{letter}' is not UTF-8"))))
                .transpose()?;
            return self.take(arg, inline, globals, matches).map_err(|message| error(&message));
        }
        Ok(())
    }

    fn version(&self, path: &str) -> Stop {
        Stop { text: format!("{path} {}\n", self.version), code: 0 }
    }

    /// Takes an option's value: what followed `=`, or the next argument.
    fn take(
        &mut self,
        arg: &Arg,
        inline: Option<OsString>,
        globals: &[Arg],
        matches: &mut Matches,
    ) -> Result<(), String> {
        let label = arg.label();
        let raw = match (arg.switch, inline) {
            (true, Some(_)) => return Err(format!("'{label}' takes no value")),
            (true, None) => "true".into(),
            (false, Some(raw)) => raw,
            (false, None) => match self.arguments.next() {
                Some(raw) if !is_option(&raw) => raw,
                Some(_) => {
                    let name = label.split(' ').next().unwrap_or_default();
                    return Err(format!(
                        "a value is required for '{label}'; write one that begins with '-' as '{name}=…'"
                    ));
                }
                None => return Err(format!("a value is required for '{label}'")),
            },
        };
        if globals.iter().any(|global| global.id == arg.id) {
            self.globals.push((arg.id, raw));
            return Ok(());
        }
        if !arg.repeated && matches.values.contains_key(arg.id) {
            return Err(format!("'{label}' cannot be used multiple times"));
        }
        add(matches, arg, raw);
        Ok(())
    }

    /// Fills in the environment and the defaults, and checks what belongs together and every value.
    fn complete(&self, command: &Command, matches: &mut Matches) -> Result<(), String> {
        for arg in &command.args {
            if let Some(name) = arg.env.filter(|_| !matches.values.contains_key(arg.id))
                && let Some(raw) = (self.environment)(name).filter(|raw| !raw.is_empty())
            {
                add(matches, arg, raw);
            }
        }
        let given = |id: &str| matches.values.contains_key(id);
        let mut missing: Vec<String> = Vec::new();
        for arg in &command.args {
            if !given(arg.id) {
                if arg.required {
                    missing.push(arg.label());
                }
                continue;
            }
            if let Some(other) = arg.conflicts.iter().find(|id| given(id)) {
                return Err(format!("'{}' cannot be used with '{}'", arg.label(), command.find(other).label()));
            }
            for other in arg.requires.iter().filter(|id| !given(id)).map(|id| command.find(id).label()) {
                if !missing.contains(&other) {
                    missing.push(other);
                }
            }
        }
        for group in &command.one_of {
            let labels = |ids: &mut dyn Iterator<Item = &&'static str>| {
                ids.map(|id| command.find(id).label()).collect::<Vec<_>>()
            };
            match group.iter().filter(|id| given(id)).count() {
                0 => missing.push(format!("<{}>", labels(&mut group.iter()).join("|"))),
                1 => {}
                _ => {
                    let labels = labels(&mut group.iter().filter(|id| given(id)));
                    return Err(format!("'{}' cannot be used with '{}'", labels[0], labels[1]));
                }
            }
        }
        if !missing.is_empty() {
            return Err(format!("the following required arguments were not provided:\n  {}", missing.join("\n  ")));
        }
        for arg in &command.args {
            if let Some(default) = arg.default.filter(|_| !matches.values.contains_key(arg.id)) {
                add(matches, arg, default.into());
            }
            for raw in matches.get(arg.id) {
                let allowed = arg.values.is_none_or(|values| values.iter().any(|value| raw == *value));
                let result = if allowed {
                    (arg.check)(raw)
                } else {
                    Err(format!("one of: {}", arg.values.unwrap_or_default().join(", ")))
                };
                if let Err(reason) = result {
                    // The reason may repeat the value.
                    return Err(if arg.secret {
                        format!("invalid value for '{}'", arg.label())
                    } else {
                        format!("invalid value '{}' for '{}': {reason}", raw.to_string_lossy(), arg.label())
                    });
                }
            }
        }
        Ok(())
    }
}

fn add(matches: &mut Matches, arg: &Arg, raw: OsString) {
    let values = matches.values.entry(arg.id).or_default();
    match (arg.delimiter, raw.to_str()) {
        (Some(delimiter), Some(text)) => values.extend(text.split(delimiter).map(OsString::from)),
        _ => values.push(raw),
    }
}

/// Describes a program's arguments as a struct, or its subcommands as an enum; see [`cli`](crate::cli).
#[macro_export]
macro_rules! commands {
    (
        $(#[doc = $about:expr])*
        $(#[one_of($($one:ident),+ $(,)?)])?
        $vis:vis struct $name:ident {
            $(
                $(#[doc = $help:expr])*
                $(#[arg($($arg:tt)*)])?
                $fvis:vis $field:ident: $ty:ty
            ),* $(,)?
        }
    ) => {
        $(#[doc = $about])*
        #[derive(Debug)]
        $vis struct $name { $( $(#[doc = $help])* $fvis $field: $ty, )* }

        impl $crate::cli::Arguments for $name {
            const ABOUT: &'static [&'static str] = &[$($about),*];
            fn describe(command: $crate::cli::Command) -> $crate::cli::Command {
                $( let command = $crate::commands!(@describe command ($($($arg)*)?) $field ($ty) [$($help),*]); )*
                $( let command = command.one_of(&[$(stringify!($one)),+]); )?
                command
            }
            fn read(matches: &$crate::cli::Matches) -> ::std::result::Result<Self, ::std::string::String> {
                Ok(Self { $( $field: $crate::commands!(@read matches ($($($arg)*)?) $field ($ty)), )* })
            }
        }
    };
    (
        $(#[doc = $about:expr])*
        $vis:vis enum $name:ident {
            $(
                $(#[doc = $command:expr])*
                $variant:ident
                $( ( $sub:ty ) )?
                $( {
                    $(
                        $(#[doc = $help:expr])*
                        $(#[arg($($arg:tt)*)])?
                        $field:ident: $ty:ty
                    ),* $(,)?
                } )?
            ),* $(,)?
        }
    ) => {
        $(#[doc = $about])*
        #[derive(Debug)]
        $vis enum $name { $( $(#[doc = $command])* $variant $( ($sub) )? $( { $( $(#[doc = $help])* $field: $ty ),* } )? ),* }

        impl $crate::cli::Subcommands for $name {
            fn describe() -> ::std::vec::Vec<$crate::cli::Command> {
                ::std::vec![$({
                    let command = $crate::cli::Command::new(stringify!($variant), &[$($command),*]);
                    $( let command = command.subcommands(<$sub as $crate::cli::Subcommands>::describe()); )?
                    $( $( let command =
                        $crate::commands!(@describe command ($($($arg)*)?) $field ($ty) [$($help),*]); )* )?
                    command
                }),*]
            }
            fn read(matches: &$crate::cli::Matches) -> ::std::result::Result<Self, ::std::string::String> {
                $(
                    if let Some(_matches) = matches.is(stringify!($variant)) {
                        return Ok(Self::$variant
                            $( (<$sub as $crate::cli::Subcommands>::read(_matches)?) )?
                            $( { $( $field: $crate::commands!(@read _matches ($($($arg)*)?) $field ($ty)), )* } )?
                        );
                    }
                )*
                Err("no command".into())
            }
        }
    };

    (@describe $command:ident (command) $field:ident ($ty:ty) $help:tt) => {
        $command.subcommands(<$ty as $crate::cli::Subcommands>::describe())
    };
    (@describe $command:ident (flatten) $field:ident ($ty:ty) $help:tt) => {
        <$ty as $crate::cli::Arguments>::describe($command)
    };
    (@describe $command:ident ($($key:ident $(= $value:expr)?),* $(,)?) $field:ident ($ty:ty) [$($help:expr),*]) => {{
        #[allow(unused_imports)]
        use $crate::cli::{Many as _, One as _, Optional as _};
        let arg = $crate::cli::Arg::new(stringify!($field), &[$($help),*]);
        $( let arg = $crate::commands!(@set arg $key $($value)?); )*
        $command.arg($crate::cli::Of::<$ty>::new().describe(arg))
    }};
    (@set $arg:ident long) => { $arg.long(None) };
    (@set $arg:ident $key:ident $($value:expr)?) => { $arg.$key($($value)?) };

    (@read $matches:ident (command) $field:ident ($ty:ty)) => {
        <$ty as $crate::cli::Subcommands>::read($matches)?
    };
    (@read $matches:ident (flatten) $field:ident ($ty:ty)) => {
        <$ty as $crate::cli::Arguments>::read($matches)?
    };
    (@read $matches:ident ($($arg:tt)*) $field:ident ($ty:ty)) => {{
        #[allow(unused_imports)]
        use $crate::cli::{Many as _, One as _, Optional as _};
        $crate::cli::Of::<$ty>::new().read($matches, stringify!($field))?
    }};
}
