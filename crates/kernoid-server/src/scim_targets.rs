// SPDX-License-Identifier: AGPL-3.0-or-later
//! The work of connected services (KPR 0023, 9): the projection that marks what changed, the job that works on one
//! service, and the notice when one needs its administrators. What is sent is `kernoid_passport::provisioning`'s.

use std::{collections::BTreeMap, time::Duration};

use kernoid_accounts::{Identity, role::Permission, webhooks::WebhookOwner};
use kernoid_passport::{
    OidcError,
    provisioning::{
        Provisioning,
        marks::{Marks, SYNC},
        settings::TargetState,
        sync::{STOPPED, Stopped, Why},
    },
};
use kernoid_platform::{
    jobs::{
        kernoid_jobs::Outcome,
        worker::{Handlers, JobContext},
    },
    notify::{NewContent, NewNotice, Notify, Texts},
};
use kernoid_store::events::projection::Runner;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{jobs::Work, stores::Stores};

/// The names of the schedules.
pub const LEFT: &str = "kernoid.scim.due";
pub const HOUSEKEEPING: &str = "kernoid.scim.housekeeping";
/// Services one process works on at a time: each may take minutes, and holds a connection to the database.
const AT_ONCE: usize = 3;

pub fn work(stores: &Stores, notify: Option<&Notify>) -> Work {
    let (oidc, identity) = (stores.oidc(), stores.identity());
    let provisioning = Provisioning::new(oidc.clone());
    let (due, old) = (provisioning.clone(), provisioning.clone());
    let (db, marks, notify) = (stores.db.clone(), provisioning.marks(), notify.cloned());
    let handlers = Handlers::new()
        .on_with_limit(SYNC, AT_ONCE, move |job: JobContext, payload: serde_json::Value| {
            let provisioning = provisioning.clone();
            async move {
                let target = payload.get("target").and_then(serde_json::Value::as_str);
                let Some(target) = target.and_then(|target| Uuid::parse_str(target).ok()) else {
                    return Outcome::fail_for_good("no connected service in the payload");
                };
                match provisioning.run(target, &|| job.is_cancelled()).await {
                    Ok(()) => Outcome::Done,
                    Err(error) => Outcome::error(format!("a connected service: {error}")),
                }
            }
        })
        .on(STOPPED, move |_: JobContext, payload: serde_json::Value| {
            let (oidc, identity, notify) = (oidc.clone(), identity.clone(), notify.clone());
            async move {
                let Ok(stopped) = serde_json::from_value::<Stopped>(payload) else {
                    return Outcome::fail_for_good("no connected service in the payload");
                };
                match tell(&oidc, &identity, notify.as_ref(), stopped).await {
                    Ok(()) => Outcome::Done,
                    Err(error) => Outcome::error(format!("telling of a connected service: {error}")),
                }
            }
        });
    Work::new()
        .handling(handlers)
        .every(LEFT, "* * * * *", move |_| {
            let provisioning = due.clone();
            async move {
                match provisioning.due().await {
                    Ok(_) => Outcome::Done,
                    Err(error) => Outcome::error(format!("connected services that are due: {error}")),
                }
            }
        })
        .every(HOUSEKEEPING, "41 * * * *", move |_| {
            let provisioning = old.clone();
            async move {
                match provisioning.clean_up().await {
                    Ok(_) => Outcome::Done,
                    Err(error) => Outcome::error(format!("cleaning up connected services: {error}")),
                }
            }
        })
        .beside(move |stop| project(db, marks, stop))
}

/// Keeps the projection running until `stop`.
async fn project(db: kernoid_store::PgPool, marks: Marks, stop: CancellationToken) {
    while !stop.is_cancelled() {
        let stopped = stop.clone();
        let runner = Runner::new(db.clone(), marks.clone());
        if let Err(error) = runner.run(async move { stopped.cancelled().await }).await {
            tracing::warn!(%error, "marking what connected services are to have; trying again");
            tokio::select! {
                () = stop.cancelled() => {}
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    }
}

/// Tells those who may change a connected service that it needs them.
async fn tell(
    oidc: &kernoid_passport::Oidc,
    identity: &Identity,
    notify: Option<&Notify>,
    stopped: Stopped,
) -> Result<(), OidcError> {
    let Some(service) = oidc.known_scim_target(stopped.target).await? else { return Ok(()) };
    // It recovered, or somebody saw to it.
    let still = match stopped.why {
        Why::Failing => service.state == TargetState::Failing,
        Why::Held => service.state == TargetState::Held,
    };
    let (Some(notify), true) = (notify, still) else { return Ok(()) };
    let host = url::Url::parse(&service.settings.base_url).ok();
    let host = host.and_then(|url| url.host_str().map(str::to_owned)).unwrap_or_default();
    let (name, accounts) = (&service.settings.name, service.counts.to_remove);
    let texts = match stopped.why {
        Why::Failing => [
            (
                "en",
                format!("Connected service “{name}” cannot be reached"),
                format!(
                    "Nothing went through to {host} for three days. Accounts that were deactivated or removed here may still \
                     be active there. kernoid goes on trying; look at its address and its secret."
                ),
            ),
            (
                "de",
                format!("Angebundener Dienst „{name}“ nicht erreichbar"),
                format!(
                    "Seit drei Tagen kommt nichts bei {host} an. Konten, die hier deaktiviert oder entfernt wurden, können \
                     dort noch aktiv sein. kernoid versucht es weiter; prüfen Sie Adresse und Zugangsdaten."
                ),
            ),
        ],
        Why::Held => [
            (
                "en",
                format!("Connected service “{name}” waits for you"),
                format!(
                    "{accounts} accounts would be removed at {host}, more than its limit. They stay there until you confirm \
                     it, or give them back to the service."
                ),
            ),
            (
                "de",
                format!("Angebundener Dienst „{name}“ wartet auf Sie"),
                format!(
                    "{accounts} Konten würden bei {host} entfernt, mehr als die eingestellte Grenze. Sie bleiben dort, bis \
                     Sie das bestätigen oder die Konten dem Dienst wieder zuweisen."
                ),
            ),
        ],
    };
    let texts: BTreeMap<_, _> = texts
        .into_iter()
        .map(|(language, title, text)| {
            let title = crate::notify::cut(title, kernoid_platform::notify::MAX_TITLE);
            (language.to_owned(), Texts { title, text, actions: Vec::new() })
        })
        .collect();
    let owner = WebhookOwner::Tenant(service.tenant);
    for account in identity.people_with(owner, Permission::ProvisioningManage).await? {
        let notice = NewNotice {
            recipient: account.to_string(),
            program: kernoid_platform::notify::KERNOID.to_owned(),
            kind: crate::notify::SERVICE_STOPPED.to_owned(),
            subject: format!("scim_target:{}", service.id),
            urgency: None,
            content: NewContent::Texts { texts: texts.clone(), link: None },
            expires: None,
        };
        if let Err(error) = notify.send_now(notice).await {
            tracing::warn!(%error, %account, "a notice of a connected service");
        }
    }
    Ok(())
}
