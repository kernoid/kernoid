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
//! `verify` exits with 0 when nothing failed and every event of the package was signed by a trusted key, with 1
//! otherwise, with 2 when it cannot run (arguments, files). The words are German when `LANG` (or `LC_ALL`) starts
//! with `de`, English otherwise; `--lang de|en` decides.

use std::process::ExitCode;

use kernoid_base::log::checkpoint::Checkpoint;
use kernoid_crypt::Domain;
use kernoid_crypt::pki::{time::Time, x509::Certificate};
use kernoid_proof::{Lang, Package, Timestamp, Trust, verify};

const USAGE: &str = "usage:
  kernoid-proof verify <file> [--trust-key <id>]... [--trust-tsa <certificate>]... [--domain <label>] [--at <time>] [--max-size <MiB>] [--lang de|en]
  kernoid-proof show <file> [--max-size <MiB>] [--lang de|en]";

struct Args {
    command: String,
    file: String,
    keys: Vec<String>,
    anchors: Vec<String>,
    domain: Option<String>,
    at: Option<String>,
    max_size: usize,
    lang: Lang,
}

fn lang_of_environment() -> Lang {
    let lang = std::env::var("LC_ALL").ok().filter(|v| !v.is_empty()).or_else(|| std::env::var("LANG").ok());
    if lang.is_some_and(|l| l.starts_with("de")) { Lang::De } else { Lang::En }
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let command = args.next().ok_or("no command")?;
    if command != "verify" && command != "show" {
        return Err(format!("unknown command {command:?}"));
    }
    let mut parsed = Args {
        command,
        file: String::new(),
        keys: Vec::new(),
        anchors: Vec::new(),
        domain: None,
        at: None,
        max_size: kernoid_proof::MAX_SIZE,
        lang: lang_of_environment(),
    };
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--trust-key" => parsed.keys.push(value()?),
            "--trust-tsa" => parsed.anchors.push(value()?),
            "--domain" => parsed.domain = Some(value()?),
            "--at" => parsed.at = Some(value()?),
            "--max-size" => {
                let mib: usize = value()?.parse().map_err(|_| "--max-size takes a number of MiB".to_owned())?;
                parsed.max_size = mib.checked_mul(1 << 20).ok_or("--max-size is too large")?;
            }
            "--lang" => {
                parsed.lang = match value()?.as_str() {
                    "de" => Lang::De,
                    "en" => Lang::En,
                    other => return Err(format!("unknown language {other:?}")),
                }
            }
            _ if arg.starts_with("--") => return Err(format!("unknown option {arg}")),
            _ if parsed.file.is_empty() => parsed.file = arg,
            _ => return Err(format!("more than one file: {arg}")),
        }
    }
    if parsed.file.is_empty() {
        return Err("no file".into());
    }
    if parsed.command == "show" && (!parsed.keys.is_empty() || !parsed.anchors.is_empty() || parsed.at.is_some()) {
        return Err("show takes no trust".into());
    }
    Ok(parsed)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    match args.peek().map(String::as_str) {
        Some("--help" | "-h") | None => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("--version" | "-V") => {
            println!("kernoid-proof {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    let args = match parse(args) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("kernoid-proof: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("kernoid-proof: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &Args) -> Result<ExitCode, String> {
    let bytes = std::fs::read(&args.file).map_err(|e| format!("{}: {e}", args.file))?;
    let package = Package::read_up_to(&bytes, args.max_size).map_err(|e| format!("{}: {e}", args.file))?;
    if args.command == "show" {
        print!("{}", show(&package, args.lang));
        return Ok(ExitCode::SUCCESS);
    }
    // A domain is a label of the program; the program here names it, or takes the package's.
    let label: &'static str = Box::leak(args.domain.clone().unwrap_or_else(|| package.domain.clone()).into_boxed_str());
    let mut trust = Trust::new(Domain { label, scheme: label });
    for key in &args.keys {
        trust = trust.key(key.parse().map_err(|_| format!("not a key id: {key}"))?);
    }
    for path in &args.anchors {
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        trust = trust.anchor(Certificate::read_pem_or_der(&bytes).map_err(|e| format!("{path}: {e}"))?);
    }
    let now = match &args.at {
        Some(text) => Time::parse_rfc3339(text).ok_or_else(|| format!("not a time in RFC 3339, UTC: {text}"))?,
        None => Time::now(),
    };
    let report = verify(&package, &trust, now);
    print!("{}", report.render(args.lang));
    let all_trusted = package.events.iter().all(|e| report.signed_by_trusted(&e.id()));
    Ok(if report.failures.is_empty() && all_trusted { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn show(package: &Package, lang: Lang) -> String {
    let de = lang == Lang::De;
    let mut out = String::new();
    let mut line = |text: String| {
        out.push_str(&text);
        out.push('\n');
    };
    line(format!("{} {}", if de { "Domäne" } else { "domain" }, package.domain));
    for key in &package.keys {
        let label = key.label.as_deref().map(|l| format!(" ({l})")).unwrap_or_default();
        line(format!("{} {}{label}", if de { "Schlüssel" } else { "key" }, key.id));
    }
    for signed in &package.events {
        let event = signed.event();
        line(format!(
            "{} {} {} #{} {} {}",
            if de { "Ereignis" } else { "event" },
            signed.id(),
            event.kind,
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
                .unwrap_or_else(|e| e.to_string());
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
                format!("{} {signer}", token.info().gen_time)
            }
            Err(e) => e.to_string(),
        };
        line(format!("{} {} ({what})", if de { "Zeitstempel" } else { "time stamp" }, entry.target));
    }
    for attachment in &package.attachments {
        let name = attachment.name.as_deref().map(|n| format!(" {n}")).unwrap_or_default();
        line(format!(
            "{} {}{name} ({} bytes)",
            if de { "Anhang" } else { "attachment" },
            attachment.hash,
            attachment.bytes.0.len()
        ));
    }
    for claim in &package.claims {
        line(format!("{} {} {}: {}", if de { "Aussage" } else { "claim" }, claim.kind, claim.about, claim.text));
    }
    out
}
