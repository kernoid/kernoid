// SPDX-License-Identifier: MIT
//! The program `kernoid-proof` (KPR 0015, 4): checks an evidence package offline and prints the report in plain
//! words, or lists what a package holds.
//!
//! ```text
//! kernoid-proof verify <file> [--trust-key <id>]… [--trust-tsa <certificate>]… [--domain <label>] [--at <time>]
//! kernoid-proof show <file>
//! ```
//!
//! Both take `--max-size <MiB>` for packages larger than 256 MiB.
//!
//! `verify` exits with 0 when nothing failed, the package has events and a trusted key signed every one of them, with 1
//! otherwise, with 2 when it cannot run (arguments, files). The words are German when `LANG` (or `LC_ALL`) starts
//! with `de`, English otherwise; `--lang de|en` decides.

use std::{
    io::Read as _,
    path::{Path, PathBuf},
    process::ExitCode,
};

use kernoid_base::log::checkpoint::Checkpoint;
use kernoid_crypt::Domain;
use kernoid_crypt::pki::{time::Time, x509::Certificate};
use kernoid_proof::verify::{name, one_line, quoted};
use kernoid_proof::{Lang, Package, Timestamp, Trust, verify};

kernoid_base::commands! {
    /// Checks an evidence package offline, or lists what it holds.
    struct Args {
        #[arg(command)]
        command: Command,
    }
}

kernoid_base::commands! {
    enum Command {
        /// Check a package and print the report.
        Verify {
            /// The package.
            file: PathBuf,
            /// The id of a key whose signatures count.
            #[arg(long = "trust-key")]
            keys: Vec<String>,
            /// The certificate of a time stamp authority to trust, as PEM or DER.
            #[arg(long = "trust-tsa")]
            anchors: Vec<PathBuf>,
            /// The program's domain label; the package's unless given.
            #[arg(long)]
            domain: Option<String>,
            /// The time to check at (RFC 3339, UTC); now unless given.
            #[arg(long)]
            at: Option<String>,
            #[arg(flatten)]
            reading: Reading,
        },
        /// List what a package holds.
        Show {
            /// The package.
            file: PathBuf,
            #[arg(flatten)]
            reading: Reading,
        },
    }
}

kernoid_base::commands! {
    /// How a package is read and spoken about.
    struct Reading {
        /// The largest package to read, in MiB.
        #[arg(long, default = "256")]
        max_size: usize,
        /// The language of the words; else the environment's.
        #[arg(long, values = &["de", "en"])]
        lang: Option<String>,
    }
}

impl Reading {
    fn package(&self, file: &Path) -> Result<Package, String> {
        let most = self.max_size.checked_mul(1 << 20).ok_or("--max-size is too large")?;
        // One byte more than is allowed says that it is too large; the rest is not read.
        let mut bytes = Vec::new();
        std::fs::File::open(file)
            .and_then(|open| open.take((most as u64).saturating_add(1)).read_to_end(&mut bytes))
            .map_err(|e| format!("{}: {e}", file.display()))?;
        Package::read_up_to(&bytes, most).map_err(|e| format!("{}: {e}", file.display()))
    }

    fn lang(&self) -> Lang {
        let environment = || {
            let set = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
            set("LC_ALL").or_else(|| set("LANG")).unwrap_or_default()
        };
        if self.lang.clone().unwrap_or_else(environment).starts_with("de") { Lang::De } else { Lang::En }
    }
}

fn main() -> ExitCode {
    // Without arguments: the help, as if asked for.
    let mut arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.is_empty() {
        arguments.push("--help".into());
    }
    let read = kernoid_base::cli::read("kernoid-proof", env!("CARGO_PKG_VERSION"), arguments, |v| std::env::var_os(v));
    let args: Args = match read {
        Ok(args) => args,
        Err(stop) => return stop.print(),
    };
    let result = match &args.command {
        Command::Verify { file, keys, anchors, domain, at, reading } => reading
            .package(file)
            .and_then(|package| check(&package, keys, anchors, domain.as_deref(), at.as_deref(), reading.lang())),
        Command::Show { file, reading } => reading.package(file).map(|package| {
            print!("{}", show(&package, reading.lang()));
            ExitCode::SUCCESS
        }),
    };
    result.unwrap_or_else(|e| {
        eprintln!("kernoid-proof: {e}");
        ExitCode::from(2)
    })
}

fn check(
    package: &Package,
    keys: &[String],
    anchors: &[PathBuf],
    domain: Option<&str>,
    at: Option<&str>,
    lang: Lang,
) -> Result<ExitCode, String> {
    // A domain is a label of the program; the program here names it, or takes the package's.
    let label: &'static str = Box::leak(domain.unwrap_or(&package.domain).to_owned().into_boxed_str());
    let mut trust = Trust::new(Domain { label, scheme: label });
    for key in keys {
        trust = trust.key(key.parse().map_err(|_| format!("not a key id: {key}"))?);
    }
    for path in anchors {
        let name = path.display();
        let bytes = std::fs::read(path).map_err(|e| format!("{name}: {e}"))?;
        trust = trust.anchor(Certificate::read_pem_or_der(&bytes).map_err(|e| format!("{name}: {e}"))?);
    }
    let now = match at {
        Some(text) => Time::parse_rfc3339(text).ok_or_else(|| format!("not a time in RFC 3339, UTC: {text}"))?,
        None => Time::now(),
    };
    let report = verify(package, &trust, now);
    print!("{}", report.render(lang));
    // One without events says nothing anybody signed.
    let all_trusted = !package.events.is_empty() && package.events.iter().all(|e| report.signed_by_trusted(&e.id()));
    Ok(if report.failures.is_empty() && all_trusted { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn show(package: &Package, lang: Lang) -> String {
    let de = lang == Lang::De;
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    line(format!("{} {}", if de { "Domäne" } else { "domain" }, name(&package.domain)));
    for key in &package.keys {
        let label = key.label.as_deref().map(|l| format!(" ({})", quoted(l))).unwrap_or_default();
        line(format!("{} {}{label}", if de { "Schlüssel" } else { "key" }, key.id));
    }
    for signed in &package.events {
        let event = signed.event();
        line(format!(
            "{} {} {} #{} {} {}",
            if de { "Ereignis" } else { "event" },
            signed.id(),
            name(&event.kind),
            event.seq,
            if de { "von" } else { "by" },
            signed.key()
        ));
    }
    for (name_de, name_en, list) in
        [("Checkpoint", "checkpoint", &package.checkpoints), ("Kopf", "head", &package.heads)]
    {
        for signed in list {
            let what = Checkpoint::from_event(signed.event())
                .map(|c| {
                    format!(
                        "{} {}, {} {}",
                        c.count,
                        if de { "Ereignisse" } else { "events" },
                        if de { "Wurzel" } else { "root" },
                        c.root
                    )
                })
                .unwrap_or_else(|e| one_line(&e.to_string()));
            line(format!("{} {} ({what})", if de { name_de } else { name_en }, signed.id()));
        }
    }
    for inclusion in &package.inclusions {
        line(format!("{} {} → {}", if de { "Einschluss" } else { "inclusion" }, inclusion.event, inclusion.checkpoint));
    }
    for entry in &package.timestamps {
        let what = match Timestamp::read(&entry.token.0) {
            Ok(token) => {
                let signer = token.certificates().first().map(|c| c.subject().to_string()).unwrap_or_default();
                format!("{} {}", token.info().gen_time, one_line(&signer))
            }
            Err(e) => one_line(&e.to_string()),
        };
        line(format!("{} {} ({what})", if de { "Zeitstempel" } else { "time stamp" }, entry.target));
    }
    for attachment in &package.attachments {
        let name = attachment.name.as_deref().map(|n| format!(" {}", quoted(n))).unwrap_or_default();
        line(format!(
            "{} {}{name} ({} bytes)",
            if de { "Anhang" } else { "attachment" },
            attachment.hash,
            attachment.bytes.0.len()
        ));
    }
    for claim in &package.claims {
        line(format!(
            "{} {} {}: {}",
            if de { "Aussage" } else { "claim" },
            name(&claim.kind),
            claim.about,
            quoted(&claim.text)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(arguments: &[&str]) -> Result<Args, u8> {
        kernoid_base::cli::read("kernoid-proof", "0", arguments, |_| None).map_err(|stop| stop.code)
    }

    #[test]
    fn reads_its_arguments() {
        let all =
            ["verify", "p", "--trust-key", "k", "--trust-key=l", "--trust-tsa", "c", "--domain", "d", "--at", "t"];
        let Command::Verify { keys, anchors, reading, .. } = read(&all).unwrap().command else { panic!() };
        assert_eq!((keys.len(), anchors.len()), (2, 1));
        assert_eq!(reading.max_size << 20, kernoid_proof::MAX_SIZE);
        assert!(matches!(read(&["show", "p", "--lang", "de"]).unwrap().command,
            Command::Show { reading, .. } if reading.lang() == Lang::De));
        // Listing trusts nobody, so it takes no trust.
        for refused in [&["show", "p", "--trust-key", "k"][..], &["show"], &["show", "p", "--lang", "fr"], &["p"]] {
            assert_eq!(read(refused).unwrap_err(), 2, "{refused:?}");
        }
    }
}
