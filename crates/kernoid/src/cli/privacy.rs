// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid privacy`: requests about what is kept of an account, holds, retention, periods and consents (KPR 0020). The
//! worker carries requests on, every five minutes.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use futures_util::StreamExt;
use jiff::Timestamp;
use kernoid_accounts::{IdentityError, account::AccountInfo};
use kernoid_config::{
    Config, bail, ensure,
    error::{self, Context},
};
use kernoid_platform::privacy::{Covers, Hold, Kind, Privacy, Rule};
use kernoid_server::{privacy as rules, stores::Stores};
use kernoid_store::events::EventStore;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use super::{Days, OPERATOR};

kernoid_base::commands! {
    pub(crate) enum PrivacyCommand {
        /// The kinds of data kernoid keeps about people, why and for how long.
        Kinds,
        /// The requests of a tenant, newest first.
        Requests {
            tenant: Uuid,
            /// Only what is neither done nor withdrawn.
            #[arg(long)]
            open: bool,
        },
        /// Ask for something about an account: export, erase, restrict or release. An erasure cannot be undone after its
        /// grace period.
        Request { account: Uuid, kind: String },
        /// Withdraw a request that has not begun to do anything final.
        Withdraw { request: Uuid },
        /// Write the archive of a finished export into a new file.
        Export { request: Uuid, file: PathBuf },
        /// The records of a tenant's finished erasures.
        Erasures { tenant: Uuid },
        /// The holds in force in a tenant.
        Holds { tenant: Uuid },
        /// Set a hold: nothing it covers is erased or deleted for good until it ends.
        Hold {
            tenant: Uuid,
            /// Everything kept about this account.
            #[arg(long, conflicts = "kind")]
            account: Option<Uuid>,
            /// Everything of this kind in the tenant.
            #[arg(long, conflicts = "object")]
            kind: Option<String>,
            /// One object and what is in it, by its id: a message, thread, mailbox, file, folder, vault, calendar, task list,
            /// address book, an entry of one, or a space.
            #[arg(long, conflicts = "account")]
            object: Option<String>,
            #[arg(long)]
            reason: String,
            /// When it ends by itself (RFC 3339); without it, when it is lifted.
            #[arg(long)]
            end: Option<Timestamp>,
        },
        /// Lift a hold.
        Lift { tenant: Uuid, hold: Uuid },
        /// Print the lists of erased subjects, to keep them before an older copy of the object storage is restored. They
        /// name nobody.
        ErasedList,
        /// After restoring a backup, before `kernoid migrate`: put the lists `erased-list` printed back, read from standard
        /// input, so that who was erased since the backup is erased again.
        PutBackErasedList,
        /// After restoring a backup, before `kernoid migrate`: take an account or a tenant – with its people – off the list of
        /// erased subjects, so that it is not erased again. Nothing else may run meanwhile.
        BringBack { id: Uuid },
        /// How long kinds of data are kept: shown, or set for one kind (`--minimum`, `--maximum`; `none` for no such rule).
        Retention {
            tenant: Uuid,
            kind: Option<String>,
            #[arg(long)]
            minimum: Option<Days>,
            #[arg(long)]
            maximum: Option<Days>,
        },
        /// The periods of requests, in days: shown, or set.
        Periods {
            tenant: Uuid,
            /// How long an erasure can be withdrawn; 0: it begins at once.
            #[arg(long)]
            grace: Option<u32>,
            /// How long an export can be fetched.
            #[arg(long)]
            link: Option<u32>,
            /// How long before its due date a request is due soon.
            #[arg(long)]
            warn: Option<u32>,
            /// By when an export is due, or `none`.
            #[arg(long)]
            export_due: Option<Days>,
            /// By when an erasure is due, or `none`.
            #[arg(long)]
            erase_due: Option<Days>,
        },
        /// What people may ask for themselves: shown, or with --erasure set whether they may ask for their own erasure.
        OwnRequests {
            tenant: Uuid,
            #[arg(long)]
            erasure: Option<bool>,
        },
        /// The versions of a tenant's consent texts.
        Texts { tenant: Uuid },
        /// Publish a consent text, or its next version, from a file per language.
        Publish {
            tenant: Uuid,
            text: String,
            /// `<language>=<file>`; may be given several times.
            #[arg(long)]
            file: Vec<String>,
            /// A kind of data or a purpose it covers; may be given several times.
            #[arg(long)]
            covers: Vec<String>,
        },
        /// What an account agreed to and withdrew, oldest first.
        Consents { account: Uuid },
        /// Record that an account agreed to a version of a text, or withdrew (`--withdrawn`).
        Consent {
            account: Uuid,
            text: String,
            version: u32,
            #[arg(long)]
            withdrawn: bool,
            /// Who decided for the account, if it was someone else.
            #[arg(long)]
            by: Option<String>,
        },
    }
}

fn time(at: Option<Timestamp>) -> String {
    at.map_or_else(|| "-".to_owned(), |at| at.to_string())
}

pub(crate) async fn run(config: &Arc<Config>, command: PrivacyCommand) -> error::Result<()> {
    let stores = Stores::open(config.clone()).await?;
    let (privacy, identity) = (stores.privacy()?, stores.identity());
    let person = async |account: Uuid| -> error::Result<AccountInfo> {
        let found = identity.account(account).await?;
        ensure!(!(found.shared || found.drive || found.service), "{account} is not the account of a person");
        ensure!(!found.removed, "{account} was erased");
        Ok(found)
    };
    let now = Timestamp::now();
    match command {
        PrivacyCommand::Kinds => {
            for (_, kinds) in privacy.inventory() {
                for kind in kinds {
                    println!("{}\t{}\t{}", kind.kind, kind.purpose, kind.retention);
                }
            }
        }
        PrivacyCommand::Requests { tenant, open } => {
            let instance = identity.tenant_instance(tenant).await?;
            for request in privacy.requests(instance, tenant).await? {
                if open && request.state.is_final() {
                    continue;
                }
                println!(
                    "{}\t{}\t{}\t{}\tsince {}\tdue {}\tgrace until {}\theld until {}\t{}",
                    request.id,
                    request.kind,
                    request.state,
                    request.subject,
                    request.state_since,
                    time(request.due),
                    time(request.grace_ends),
                    time(request.held_until),
                    request.last_error.as_deref().unwrap_or("-")
                );
            }
        }
        PrivacyCommand::Request { account, kind } => {
            let kind: Kind = kind.parse().map_err(error::Error::msg)?;
            let account = person(account).await?;
            let subject = account.id.to_string();
            let id = privacy.request(account.instance, account.tenant, &subject, kind, OPERATOR, now).await?;
            kernoid_server::removal::carry_on(&stores.db).await;
            println!("{id}");
            if kind == Kind::Erase {
                let periods = privacy.periods(account.instance, account.tenant).await?;
                match periods.grace_days {
                    0 => eprintln!("the tenant has no grace period: it begins at once and cannot be withdrawn"),
                    days => eprintln!("it can be withdrawn for {days} days; after that the data is gone for good"),
                }
            }
        }
        PrivacyCommand::Withdraw { request } => {
            let found = privacy.request_view(request).await?;
            let instance = identity.tenant_instance(found.owner).await?;
            privacy.withdraw(instance, found.owner, request, OPERATOR).await?;
        }
        PrivacyCommand::Export { request, file } => {
            let export = privacy.export_file(request, now).await?;
            let instance = identity.tenant_instance(export.owner).await?;
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut out = options.open(&file).await.with_context(|| format!("creating {}", file.display()))?;
            privacy.collected(instance, export.owner, request, OPERATOR).await?;
            let mut parts = std::pin::pin!(privacy.read_export(&export)?);
            while let Some(part) = parts.next().await {
                out.write_all(&part?).await?;
            }
            out.sync_all().await?;
            println!("{} bytes; the manifest's SHA-256 is {}", export.size, export.manifest);
        }
        PrivacyCommand::Erasures { tenant } => {
            let instance = identity.tenant_instance(tenant).await?;
            for record in privacy.records(instance, tenant).await? {
                let held: Vec<String> = record.held.iter().map(|held| held.kind.clone()).collect();
                println!(
                    "{}\t{}\t{}\terased {}\theld {}",
                    record.request,
                    record.done,
                    record.subject_hash,
                    record.erased.join(","),
                    if held.is_empty() { "-".to_owned() } else { held.join(",") }
                );
            }
        }
        PrivacyCommand::Holds { tenant } => {
            let instance = identity.tenant_instance(tenant).await?;
            for hold in privacy.holds(instance, tenant, now).await? {
                let covers = match hold.hold.covers {
                    Covers::Subject(account) => format!("account {account}"),
                    Covers::Kind(kind) => format!("kind {kind}"),
                    Covers::Object(object) => match hold.object_kind {
                        Some(kind) => format!("object {object} ({kind})"),
                        None => format!("object {object}"),
                    },
                };
                println!("{}\t{covers}\tuntil {}\t{}", hold.id, time(hold.hold.end), hold.hold.reason);
            }
        }
        PrivacyCommand::Hold { tenant, account, kind, object, reason, end } => {
            let instance = identity.tenant_instance(tenant).await?;
            let covers = match (account, kind, object) {
                (Some(account), ..) => {
                    ensure!(person(account).await?.tenant == tenant, "{account} is not of this tenant");
                    Covers::Subject(account.to_string())
                }
                (None, Some(kind), _) => {
                    let known =
                        privacy.inventory().iter().any(|(_, kinds)| kinds.iter().any(|known| known.kind == kind));
                    ensure!(known, "nothing kept here is of the kind {kind:?}; see `kernoid privacy kinds`");
                    Covers::Kind(kind)
                }
                (None, None, Some(object)) => {
                    let found = privacy.kind_of(tenant, &object).await?;
                    ensure!(found.is_some(), "nothing in this tenant that a hold can name has the id {object}");
                    Covers::Object(object)
                }
                (None, None, None) => bail!("one of --account, --kind and --object"),
            };
            ensure!(end.is_none_or(|end| end > now), "the end of the hold is over");
            println!("{}", privacy.set_hold(instance, tenant, &Hold { covers, reason, end }, OPERATOR).await?);
        }
        PrivacyCommand::Lift { tenant, hold } => {
            let instance = identity.tenant_instance(tenant).await?;
            let holds = privacy.holds(instance, tenant, now).await?;
            ensure!(holds.iter().any(|held| held.id == hold), "no such hold in this tenant");
            privacy.lift_hold(instance, tenant, hold, OPERATOR).await?;
            kernoid_server::removal::carry_on(&stores.db).await;
        }
        PrivacyCommand::ErasedList => {
            let mut lists = BTreeMap::new();
            for instance in identity.instances().await? {
                if let Some(list) = privacy.erased_list(instance.id).await? {
                    lists.insert(instance.id, list);
                }
            }
            println!("{}", serde_json::to_string(&lists)?);
        }
        PrivacyCommand::PutBackErasedList => {
            // The last line is the list; the log may have written before it.
            let kept = std::io::read_to_string(std::io::stdin().lock()).context("reading standard input")?;
            let lists: BTreeMap<Uuid, serde_json::Value> =
                serde_json::from_str(kept.trim_end().lines().last().unwrap_or_default())
                    .context("standard input is not what `kernoid privacy erased-list` prints")?;
            // The backup may have been restored with an older schema.
            kernoid_store::migrate(&config.database).await.context("migrating the database")?;
            let known: Vec<Uuid> = identity.instances().await?.into_iter().map(|instance| instance.id).collect();
            for (instance, list) in &lists {
                if known.contains(instance) {
                    let subjects = privacy.put_back_erased_list(*instance, list).await?;
                    println!("{instance}\t{subjects} erased subjects");
                } else {
                    println!("{instance}\tnot in this backup: left out");
                }
            }
        }
        PrivacyCommand::BringBack { id } => {
            // The backup may have been restored with an older schema.
            kernoid_store::migrate(&config.database).await.context("migrating the database")?;
            // The role kernoid runs as adds to the list only.
            let owner = kernoid_store::connect_owner(&config.database).await.context("connecting as the owner")?;
            let list = Privacy::new(EventStore::new(owner), stores.main_keys.clone()).with_blobs(stores.blobs.clone());
            let taken = match identity.account(id).await {
                Ok(account) => {
                    list.bring_back(account.instance, account.tenant, Some(&id.to_string()), OPERATOR).await?
                }
                Err(IdentityError::NotFound(_)) => {
                    let instance = identity.tenant_instance(id).await.context("neither an account nor a tenant")?;
                    list.bring_back(instance, id, None, OPERATOR).await?
                }
                Err(error) => return Err(error.into()),
            };
            println!("{taken} taken off the list of erased subjects; `kernoid migrate` leaves them alone now");
        }
        PrivacyCommand::Retention { tenant, kind, minimum, maximum } => {
            let instance = identity.tenant_instance(tenant).await?;
            let all = rules::retention_rules(&identity, &privacy, instance, tenant).await?;
            match kind {
                None if minimum.is_some() || maximum.is_some() => bail!("which kind?"),
                Some(kind) if minimum.is_some() || maximum.is_some() => {
                    let old = all.iter().find(|rule| rule.kind == kind);
                    let rule = Rule {
                        minimum_days: minimum.map_or(old.and_then(|rule| rule.minimum_days), |days| days.0),
                        maximum_days: maximum.map_or(old.and_then(|rule| rule.maximum_days), |days| days.0),
                        kind,
                    };
                    rules::set_retention_rule(&identity, &privacy, instance, tenant, &rule, OPERATOR).await?;
                }
                kind => {
                    let days =
                        |days: Option<u32>| days.map_or_else(|| "none".to_owned(), |days| format!("{days} days"));
                    for rule in all.iter().filter(|rule| kind.as_ref().is_none_or(|kind| *kind == rule.kind)) {
                        println!(
                            "{}\tminimum {}\tmaximum {}",
                            rule.kind,
                            days(rule.minimum_days),
                            days(rule.maximum_days)
                        );
                    }
                }
            }
        }
        PrivacyCommand::Periods { tenant, grace, link, warn, export_due, erase_due } => {
            let instance = identity.tenant_instance(tenant).await?;
            let mut periods = privacy.periods(instance, tenant).await?;
            let old = periods.clone();
            periods.grace_days = grace.unwrap_or(periods.grace_days);
            periods.link_days = link.unwrap_or(periods.link_days);
            periods.warn_days = warn.unwrap_or(periods.warn_days);
            for (kind, due) in [(Kind::Export, export_due), (Kind::Erase, erase_due)] {
                match due {
                    Some(Days(Some(days))) => _ = periods.due_days.insert(kind, days),
                    Some(Days(None)) => _ = periods.due_days.remove(&kind),
                    None => {}
                }
            }
            if periods != old {
                rules::check_periods(&periods).map_err(error::Error::msg)?;
                privacy.set_periods(instance, tenant, &periods, OPERATOR).await?;
                if periods.grace_days == 0 && old.grace_days != 0 {
                    eprintln!("from now on an erasure begins at once and cannot be withdrawn");
                }
            }
            println!(
                "grace {} days, link {} days, warned {} days before",
                periods.grace_days, periods.link_days, periods.warn_days
            );
            for (kind, days) in &periods.due_days {
                println!("{kind} due after {days} days");
            }
        }
        PrivacyCommand::OwnRequests { tenant, erasure } => {
            let instance = identity.tenant_instance(tenant).await?;
            if let Some(allowed) = erasure {
                privacy.set_own_erasure(instance, tenant, allowed, OPERATOR).await?;
            }
            let allowed = privacy.own_erasure(instance, tenant).await?;
            println!("export allowed, erasure {}", if allowed { "allowed" } else { "off" });
        }
        PrivacyCommand::Texts { tenant } => {
            let instance = identity.tenant_instance(tenant).await?;
            for text in privacy.consent_texts(instance, tenant).await? {
                let languages: Vec<&str> = text.texts.keys().map(String::as_str).collect();
                println!("{}\t{}\t{}\tcovers {}", text.id, text.version, languages.join(","), text.covers.join(","));
            }
        }
        PrivacyCommand::Publish { tenant, text, file, covers } => {
            let instance = identity.tenant_instance(tenant).await?;
            let mut texts = BTreeMap::new();
            for file in file {
                let (language, path) = file.split_once('=').context("a file is given as <language>=<file>")?;
                let content = tokio::fs::read_to_string(path).await.with_context(|| format!("reading {path}"))?;
                texts.insert(language.to_owned(), content);
            }
            println!("{}", privacy.publish_consent_text(instance, tenant, &text, texts, covers, OPERATOR).await?);
        }
        PrivacyCommand::Consents { account } => {
            let account = person(account).await?;
            for decision in privacy.consents(account.instance, &account.id.to_string()).await? {
                println!(
                    "{}\t{}\t{}\t{}\tby {}",
                    decision.at,
                    decision.text,
                    decision.version,
                    if decision.given { "given" } else { "withdrawn" },
                    decision.by.as_deref().unwrap_or("the account")
                );
            }
        }
        PrivacyCommand::Consent { account, text, version, withdrawn, by } => {
            let account = person(account).await?;
            let subject = account.id.to_string();
            let (instance, tenant, by) = (account.instance, account.tenant, by.as_deref());
            privacy.decide_consent(instance, tenant, &subject, &text, version, !withdrawn, by, OPERATOR).await?;
        }
    }
    Ok(())
}
