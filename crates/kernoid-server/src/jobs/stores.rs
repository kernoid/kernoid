// SPDX-License-Identifier: AGPL-3.0-or-later
//! The background work of what an installation stores ([`Stores`]): each store looks after itself on a schedule of its
//! own – journals, retention, search indexes –, removed objects go for all of them together, and held emails and
//! notifications are jobs of their own, added when they are made (KPR 0018, 3.4). [`all`] is what the services of the
//! configuration need.
//!
//! **During an upgrade** a worker of 0.9 may still run: it does the work of every store under the schedule
//! `kernoid.mail.housekeeping` and an advisory lock, sends held emails and notifications in loops, and ignores kinds
//! it does not know. All of that may happen twice at once without harm – rows are taken under locks or conditions –,
//! only mail's housekeeping, the longest, still takes the lock.

use kernoid_platform::jobs::Queue;
use kernoid_platform::jobs::kernoid_jobs::Outcome;
use kernoid_platform::jobs::worker::{Handlers, JobContext};
use kernoid_platform::notify::{self, Notify};
use kernoid_platform::privacy::Privacy;

use super::{Round, Work};
use crate::stores::{StartError, Stores};

/// The kinds – and names of the schedules – of the stores' work.
pub const GARBAGE: &str = "kernoid.storage.garbage";
pub const PRIVACY_REQUESTS: &str = "kernoid.privacy.requests";
pub const LIMITS: &str = "kernoid.limits.housekeeping";
pub const NOTIFICATIONS: &str = "kernoid.notify.housekeeping";
pub const NOTIFICATIONS_LEFT: &str = "kernoid.notify.left_behind";
#[cfg(feature = "data")]
pub const MAIL_HOUSEKEEPING: &str = "kernoid.mail.housekeeping";
#[cfg(feature = "data")]
pub const HELD_LEFT: &str = "kernoid.mail.held_left_behind";
#[cfg(feature = "data")]
pub const CALENDARS_HOUSEKEEPING: &str = "kernoid.calendars.housekeeping";
#[cfg(feature = "data")]
pub const TASK_ALERTS: &str = "kernoid.tasks.alerts";
#[cfg(feature = "data")]
pub const FILES_HOUSEKEEPING: &str = "kernoid.files.housekeeping";
#[cfg(feature = "data")]
pub const STORED_FILE_SCANS: &str = "kernoid.files.scan_stored";
#[cfg(feature = "data")]
pub const LINK_NOTICES: &str = "kernoid.files.link_notices";
#[cfg(feature = "data")]
pub const DKIM_KEYS: &str = "kernoid.smtp.dkim_keys";
#[cfg(feature = "relay")]
pub const RELAY_HOUSEKEEPING: &str = "kernoid.relay.housekeeping";

/// The work of the stores and services of `stores.config`; `notify` is the process's notifications, if they are on.
pub fn all(stores: &Stores, notify: Option<&Notify>) -> Result<Work, StartError> {
    let mut work = garbage(stores).and(limits(stores)).and(privacy(stores, stores.privacy()?));
    if let Some(notify) = notify {
        work = work.and(notifications(notify));
    }
    work = work.and(crate::webhooks::work(stores, notify)?);
    #[cfg(feature = "data")]
    {
        let services = stores.config.services;
        work = work.and(mail(stores)).and(calendars(stores)).and(files(stores));
        if services.files && (services.mail || notify.is_some()) {
            work = work.and(link_notices(stores, notify));
        }
        if services.calendars {
            work = work.and(task_alerts(stores, notify));
        }
    }
    #[cfg(feature = "relay")]
    if stores.config.services.relay {
        work = work.and(relay(stores.relay()?));
    }
    Ok(work)
}

/// Removes the objects no store refers to any more.
pub fn garbage(stores: &Stores) -> Work {
    let (db, blobs) = (stores.db.clone(), stores.blobs.clone());
    Work::new().every(GARBAGE, "2-59/10 * * * *", move |job| {
        let (db, blobs) = (db.clone(), blobs.clone());
        async move {
            let mut round = Round::new(&job);
            let collect = |limit| kernoid_store::garbage::collect(&db, &blobs, limit);
            let objects = round.drain("removing objects", None, collect).await;
            if objects > 0 {
                tracing::info!(objects, "objects removed");
            }
            round.end()
        }
    })
}

/// Removes the counts whose time is over (KPR 0021, 5).
pub fn limits(stores: &Stores) -> Work {
    let limits = stores.limits().limits;
    Work::new().every(LIMITS, "* * * * *", move |_| {
        let limits = limits.clone();
        async move {
            match limits.clean_up().await {
                Ok(_) => Outcome::Done,
                Err(error) => Outcome::error(format!("cleaning up limits: {error}")),
            }
        }
    })
}

/// Carries the privacy requests as far as they go now (KPR 0020, 4.1), through every holder, and clears deleted tenants. A
/// new request, a hold that is lifted and a deletion add a job of the same kind, so that they need not wait for the
/// schedule ([`crate::removal`]). `privacy` has every holder: [`Stores::privacy`], in a program with its own.
pub fn privacy(stores: &Stores, privacy: Privacy) -> Work {
    let stores = stores.clone();
    Work::new().every(PRIVACY_REQUESTS, "*/5 * * * *", move |_| {
        let (stores, privacy) = (stores.clone(), privacy.clone());
        async move {
            match crate::removal::run(&stores, &privacy).await {
                Ok(progress) => {
                    if progress.moved + progress.failed > 0 {
                        tracing::info!(?progress, "privacy requests");
                    }
                    Outcome::Done
                }
                Err(error) => Outcome::error(format!("privacy requests: {error}")),
            }
        }
    })
}

/// Delivers notifications as they are due (KPR 0019, 2), every minute those left without a job, and removes old ones
/// every hour.
pub fn notifications(notify: &Notify) -> Work {
    fn delivered(result: notify::Result<notify::Round>) -> Outcome {
        match result {
            Ok(round) => {
                if round.pushed + round.mailed + round.collections + round.failed > 0 {
                    tracing::info!(?round, "notifications delivered");
                }
                Outcome::Done
            }
            Err(error) => Outcome::error(format!("delivering notifications: {error}")),
        }
    }
    let (one, left, old) = (notify.clone(), notify.clone(), notify.clone());
    Work::new()
        .handling(Handlers::new().on(notify::DELIVER, move |_: JobContext, payload| {
            let notify = one.clone();
            async move { delivered(notify.deliver_job(payload).await) }
        }))
        .every(NOTIFICATIONS_LEFT, "* * * * *", move |_| {
            let notify = left.clone();
            async move { delivered(notify.deliver_due(jiff::Timestamp::now()).await) }
        })
        .every(NOTIFICATIONS, "@hourly", move |_| {
            let notify = old.clone();
            async move {
                match notify.clean_up(jiff::Timestamp::now()).await {
                    Ok(_) => Outcome::Done,
                    Err(error) => Outcome::error(format!("cleaning up notifications: {error}")),
                }
            }
        })
}

/// The queue in the installation's database.
pub fn queue(stores: &Stores) -> Queue {
    Queue::new(stores.db.clone())
}

#[cfg(feature = "relay")]
fn relay(relay: kernoid_relay::Relay) -> Work {
    Work::new().every(RELAY_HOUSEKEEPING, "7-59/10 * * * *", move |job| {
        let relay = relay.clone();
        async move {
            let mut round = Round::new(&job);
            // Spaces of vaults destroyed in the file store (KPR 0006, 10).
            round
                .drain("removing the spaces of destroyed vaults", None, |limit| relay.remove_destroyed_vaults(limit))
                .await;
            round.end()
        }
    })
}

#[cfg(feature = "data")]
pub use data::*;

#[cfg(feature = "data")]
mod data {
    use std::{sync::Arc, time::Duration};

    use kernoid_accounts::Identity;
    use kernoid_mail::{HELD_SUBMISSION, Mail};
    use kernoid_smtp::Dns;

    use super::*;

    /// The longest one run encrypts, or indexes: what is left waits for the next.
    const LONG: Option<Duration> = Some(Duration::from_secs(300));

    /// Before when changes leave the journals (`mail.changes_kept_days`).
    fn kept_since(days: u32) -> jiff::Timestamp {
        jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24 * i64::from(days))
    }

    /// Mail: the journal, uploads, retention, encryption of stored mail and the search index every ten minutes; held
    /// emails at their time.
    pub fn mail(stores: &Stores) -> Work {
        let (mail, days) = (stores.mail(), stores.config.mail.changes_kept_days);
        let work = Work::new().every(MAIL_HOUSEKEEPING, "*/10 * * * *", move |job| {
            let mail = mail.clone();
            async move { mail_housekeeping(&job, &mail, days).await }
        });
        if stores.config.services.mail { work.and(held(stores.mail())) } else { work }
    }

    async fn mail_housekeeping(job: &JobContext, mail: &Mail, days: u32) -> Outcome {
        let lock = match kernoid_store::lock::Lock::try_take(mail.pool(), "mail housekeeping").await {
            Ok(Some(lock)) => lock,
            Ok(None) => return Outcome::Done,
            Err(error) => return Outcome::error(format!("the mail housekeeping lock: {error}")),
        };
        let mut round = Round::new(job);
        let before = kept_since(days);
        let pruned = round.drain("pruning the mail journal", None, |limit| mail.prune_changes(before, limit)).await;
        round.note("removing expired uploads", mail.prune_uploads().await);
        // Retention (KPR 0002, 13.2): Trash and Junk emptied after the tenants' days.
        let expired = round.drain("applying mail retention", None, |limit| mail.apply_retention(limit)).await;
        // What was delivered longer ago than a delivery is tried again (KPR 0002, 9.4).
        round.drain("forgetting old deliveries", None, |limit| mail.forget_deliveries(limit)).await;
        // Mail stored before its account switched encryption on (KPR 0006, 5.2).
        let encrypted = round.drain("encrypting stored mail", LONG, |limit| mail.encrypt_stored(limit)).await;
        // Emails stored before the search index (KPR 0002, 13.1).
        let indexed = round.drain("indexing mail for search", LONG, |limit| mail.index_pending(limit)).await;
        if pruned + expired + encrypted + indexed > 0 {
            tracing::info!(journal_rows = pruned, expired, encrypted, indexed, "mail housekeeping");
        }
        if let Err(error) = lock.release().await {
            tracing::warn!(%error, "releasing the mail housekeeping lock");
        }
        round.end()
    }

    /// Sends held emails (RFC 8621, 7) when their time has come: each has a job; every minute those left without one –
    /// held by a process of 0.9, or given up by their job.
    fn held(mail: Mail) -> Work {
        let left = mail.clone();
        Work::new()
            .handling(Handlers::new().on(HELD_SUBMISSION, move |_: JobContext, payload: serde_json::Value| {
                let mail = mail.clone();
                async move {
                    let id = payload.get("submission").and_then(|id| id.as_str()).and_then(|id| id.parse().ok());
                    let Some(id) = id else { return Outcome::fail_for_good("no submission in the payload") };
                    match mail.release(id).await {
                        Ok(_) => Outcome::Done,
                        Err(error) => Outcome::error(format!("sending a held email: {error}")),
                    }
                }
            }))
            .every(HELD_LEFT, "* * * * *", move |job| {
                let mail = left.clone();
                async move {
                    let mut round = Round::new(&job);
                    let sent = round.drain("sending held emails", None, |limit| mail.release_held(limit)).await;
                    if sent > 0 {
                        tracing::info!(sent, "held emails sent that had no job");
                    }
                    round.end()
                }
            })
    }

    /// Calendars and contacts: the journal, which ages out with the mail's (KPR 0004, 2), and notifications of
    /// scheduling and of task lists after 30 days (KPR 0004, 6 and 16), what guests kept about tasks when the grant
    /// has ended (14), and attachments nothing names any more (20).
    pub fn calendars(stores: &Stores) -> Work {
        let (db, days) = (stores.db.clone(), stores.config.mail.changes_kept_days);
        let groupware = stores.groupware();
        Work::new().every(CALENDARS_HOUSEKEEPING, "4-59/10 * * * *", move |job| {
            let (db, groupware) = (db.clone(), groupware.clone());
            async move {
                let mut round = Round::new(&job);
                let before = kept_since(days);
                let prune = |limit| kernoid_groupware::prune_changes(&db, before, limit);
                round.drain("pruning the calendar and contacts journal", None, prune).await;
                let remove = |limit| groupware.prune_notifications(limit);
                round.drain("removing old calendar notifications", None, remove).await;
                let remove = |limit| groupware.prune_task_notifications(limit);
                round.drain("removing old task notifications", None, remove).await;
                let remove = |limit| kernoid_groupware::prune_personal(&db, limit);
                round.drain("removing what people kept about tasks no longer shared with them", None, remove).await;
                let tidy = |limit| groupware.tidy_attachments(limit);
                round.drain("tidying attachments", None, tidy).await;
                round.end()
            }
        })
    }

    /// The alerts of tasks (KPR 0004, 15), each minute, and their pushes.
    pub fn task_alerts(stores: &Stores, notify: Option<&Notify>) -> Work {
        use crate::task_alerts::{PUSH_ALERT, TaskAlerts, push};
        let services = stores.config.services;
        let callers = crate::jmap::Callers::new(Identity::new(stores.events.clone()), services);
        let queue = queue(stores);
        let alerts = TaskAlerts::new(stores.groupware(), queue.clone(), callers, notify.cloned(), services.jmap());
        let mut work = Work::new().every(TASK_ALERTS, "* * * * *", move |job| {
            let (alerts, queue) = (alerts.clone(), queue.clone());
            async move {
                // By the clock of the database, as the changes of tasks are.
                let now = match queue.now().await {
                    Ok(now) => now,
                    Err(error) => return Outcome::error(format!("the time: {error}")),
                };
                let mut round = Round::new(&job);
                let some = |limit: i64| alerts.set_off(now, limit);
                round.drain_by(100, "setting off the alerts of tasks", LONG, some).await;
                round.end()
            }
        });
        if services.jmap() {
            let web_push = stores.web_push();
            work = work.handling(Handlers::new().on(PUSH_ALERT, move |_: JobContext, payload: serde_json::Value| {
                let web_push = web_push.clone();
                async move {
                    match push(&web_push, &payload).await {
                        Ok(()) => Outcome::Done,
                        Err(error) => Outcome::error(format!("pushing the alert of a task: {error}")),
                    }
                }
            }));
        }
        work
    }

    /// Files: the journal (KPR 0005, 7), trashes emptied after the tenants' days (4), the text of contents indexed (8)
    /// – and, with a scanner, stored contents scanned.
    pub fn files(stores: &Stores) -> Work {
        let (files, db, days) = (stores.files(), stores.db.clone(), stores.config.mail.changes_kept_days);
        let mut work = Work::new().every(FILES_HOUSEKEEPING, "5-59/10 * * * *", move |job| {
            let (files, db) = (files.clone(), db.clone());
            async move {
                let mut round = Round::new(&job);
                let before = kept_since(days);
                round
                    .drain("pruning the files journal", None, |limit| kernoid_files::prune_changes(&db, before, limit))
                    .await;
                let empty = |limit| files.apply_trash_retention(limit);
                let emptied = round.drain("emptying file trashes", None, empty).await;
                // What removed drives held.
                round.drain("clearing removed drives", None, |limit| files.clear_removed(limit)).await;
                let indexed = round.drain("indexing files for search", LONG, |limit| files.index_pending(limit)).await;
                if emptied + indexed > 0 {
                    tracing::info!(emptied, indexed, "file trashes and search index");
                }
                round.end()
            }
        });
        if stores.config.services.files && stores.blobs.scanner().is_some() {
            let files = stores.files();
            work = work.every(STORED_FILE_SCANS, "*/5 * * * *", move |job| {
                let files = files.clone();
                async move { scan_stored(&job, &files).await }
            });
        }
        work
    }

    /// Scans stored files of tenants with the scanning module (`kernoid_files::scan`): rounds while there is work, for
    /// four minutes at most; several workers share the contents.
    async fn scan_stored(job: &JobContext, files: &kernoid_files::Files) -> Outcome {
        const BATCH: i64 = 20;
        let until = std::time::Instant::now() + Duration::from_secs(240);
        loop {
            match files.scan_stored(BATCH).await {
                Ok(round) => {
                    if round.infected + round.unreadable + round.unscanned > 0 {
                        tracing::info!(?round, "scanned stored files");
                    }
                    // Nothing more, or the scanner not answering: the next run.
                    let more = round.claimed as i64 == BATCH && round.unscanned == 0;
                    if !more || job.is_cancelled() || std::time::Instant::now() > until {
                        return Outcome::Done;
                    }
                }
                Err(error) => return Outcome::error(format!("scanning stored files: {error}")),
            }
        }
    }

    /// Tells the makers of links what came in through them (`file_links`): as notifications, or – without them – mail.
    pub fn link_notices(stores: &Stores, notify: Option<&Notify>) -> Work {
        let identity = Identity::new(stores.events.clone());
        let mail = stores.config.services.mail.then(|| stores.mail());
        let hostname = stores.config.smtp.as_ref().map(|smtp| smtp.hostname.clone());
        let notify = notify.cloned();
        Work::new().every(LINK_NOTICES, "* * * * *", move |_| {
            let (identity, mail, notify, hostname) = (identity.clone(), mail.clone(), notify.clone(), hostname.clone());
            async move {
                use crate::file_links::{NOTICE_AFTER_QUIET as QUIET, notice_arrivals, notify_arrivals};
                let sent = match (&notify, &mail) {
                    (Some(notify), _) => notice_arrivals(&identity, notify, QUIET).await,
                    (None, Some(mail)) => notify_arrivals(&identity, mail, hostname.as_deref(), QUIET).await,
                    (None, None) => return Outcome::Done,
                };
                match sent {
                    Ok(sent) => {
                        if sent > 0 {
                            tracing::info!(sent, "notices of files added through links");
                        }
                        Outcome::Done
                    }
                    Err(error) => Outcome::error(format!("notices of files added through links: {error}")),
                }
            }
        })
    }

    /// DKIM keys of the tenants' domains (KPR 0002, 10.3): made, and signing once `dns` shows their records.
    pub fn dkim_keys(stores: &Stores, dns: Arc<Dns>) -> Work {
        let (db, main_keys) = (stores.db.clone(), stores.main_keys.clone());
        Work::new().every(DKIM_KEYS, "*/5 * * * *", move |job| {
            let (db, main_keys, dns) = (db.clone(), main_keys.clone(), dns.clone());
            async move {
                let mut round = Round::new(&job);
                // Several workers may make a key for the same domain at once; the first one stays (ON CONFLICT).
                let made = round.note("making DKIM keys", kernoid_smtp::dkim::ensure_keys(&db, &main_keys).await);
                let activated =
                    round.note("activating DKIM keys", kernoid_smtp::dkim::activate_published(&db, &dns).await);
                let (made, activated) = (made.unwrap_or(0), activated.unwrap_or(0));
                if made + activated > 0 {
                    tracing::info!(made, activated, "DKIM keys");
                }
                round.end()
            }
        })
    }
}
