// SPDX-License-Identifier: AGPL-3.0-or-later
//! The role `worker`: kernoid's background work as jobs of the queue (KPR 0018, 3.4; `kernoid_server::jobs`), and what
//! runs beside it in loops of its own – outgoing mail, Web Push, the modules' jobs.

use std::sync::Arc;

use kernoid_accounts::Identity;
use kernoid_config::error::{self, Context};
use kernoid_config::format_err;
use kernoid_server::jobs::{self, IdentityWork};

use crate::serve::Process;

pub(crate) async fn start(process: &mut Process) -> error::Result<()> {
    let stores = process.stores.clone();
    let config = stores.config.clone();
    let identity = IdentityWork {
        identity: Identity::new(stores.events.clone()),
        oidc: process.oidc.clone(),
        db: stores.db.clone(),
        config: config.oidc.clone(),
        orderer: process.orderer.take(),
    };
    let mut work = identity.work().and(jobs::stores::all(&stores, process.notify.as_ref())?);
    match &config.smtp {
        Some(smtp) => {
            let dns = || kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS for sending: {error}"));
            work = work.and(jobs::stores::dkim_keys(&stores, Arc::new(dns()?)));
            let outbound = kernoid_smtp::outbound::Outbound::new(
                kernoid_smtp::outbound::OutboundSettings::from_config(smtp, &config.outbound),
                stores.mail(),
                dns()?,
                Some(stores.main_keys.clone()),
            );
            let stop = process.shutdown.clone();
            process.spawn(async move { outbound.run(stop).await });
        }
        None => tracing::info!("no [smtp] in the configuration: not sending mail"),
    }
    if config.services.jmap() {
        // Web Push: the worker listens to changes itself – it may run without the role api.
        let events = kernoid_store::feed::Feed::default();
        let (heard, db, stop) = (events.clone(), stores.db.clone(), process.shutdown.clone());
        process.spawn(async move { heard.listen(db, stop).await });
        let (pusher, jmap, stop) = (stores.web_push(), stores.jmap(process.notify.as_ref()), process.shutdown.clone());
        let callers = kernoid_server::Callers::new(stores.identity(), config.services);
        process.spawn(async move { pusher.run(events, jmap, callers, stop).await });
    }
    // As `kernoid migrate` does after a restore; without object storage the work goes on, and the next start asks again.
    match kernoid_server::removal::after_restore(&stores, &stores.privacy()?).await {
        Ok(0) => {}
        Ok(subjects) => tracing::warn!(subjects, "subjects erased after the backup was taken are erased again"),
        Err(error) => tracing::error!(%error, "the list of erased subjects could not be applied"),
    }
    let running = work.start(jobs::stores::queue(&stores), process.shutdown.clone()).await;
    process.spawn(running.context("the schedules of kernoid's work")?);
    for (module, job) in process.modules.jobs(process.module_context()) {
        let stop = process.shutdown.child_token();
        process.tasks.spawn(async move { job(stop).await.map_err(|error| format_err!("module {module}: {error}")) });
    }
    Ok(())
}
