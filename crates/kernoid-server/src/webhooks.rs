// SPDX-License-Identifier: AGPL-3.0-or-later
//! Sending webhooks (KPR 0024, 3): the projection that queues public events for them, the jobs that send them – under
//! the rules for requests to addresses administrators give (KPR 0024, 9) –, and the notice when a receiver takes
//! nothing any more. Who sets webhooks is `kernoid_accounts::webhooks`, what is kept of them
//! `kernoid_platform::webhooks`.

use std::{collections::BTreeMap, time::Duration};

use jiff::{Timestamp, fmt::rfc2822};
use kernoid_accounts::{
    Identity, IdentityError,
    webhooks::{WebhookOwner, WebhookProjection},
};
use kernoid_crypt::webhook::{ID_HEADER, SIGNATURE_HEADER, TIMESTAMP_HEADER};
use kernoid_http::Kind;
use kernoid_passport::outbound::{Reach, client_for_webhooks};
use kernoid_platform::{
    jobs::{
        kernoid_jobs::Outcome,
        worker::{BoxFuture, Handlers, JobContext},
    },
    notify::{NewContent, NewNotice, Notify, Texts},
    webhooks::{self, Answer, Outgoing, Paused, Sender, Why},
};
use kernoid_store::events::projection::Runner;
use tokio_util::sync::CancellationToken;

use crate::{
    jobs::{Round, Work},
    stores::{StartError, Stores},
};

/// How long a receiver has to answer.
const TIMEOUT: Duration = Duration::from_secs(15);
/// The names of the schedules.
pub const LEFT: &str = "kernoid.webhooks.due";
pub const HOUSEKEEPING: &str = "kernoid.webhooks.housekeeping";

/// Sends webhooks over HTTPS to public addresses, or as far as `[outbound]` lets it; no redirect is followed.
#[derive(Debug, Clone)]
pub struct HttpSender {
    client: kernoid_http::Client,
}

impl HttpSender {
    pub fn new(reach: Reach) -> Self {
        Self { client: client_for_webhooks(reach, TIMEOUT) }
    }
}

impl Sender for HttpSender {
    fn send<'a>(&'a self, request: &'a Outgoing) -> BoxFuture<'a, Result<Answer, &'static str>> {
        Box::pin(async move {
            let sent = self
                .client
                .post(request.url.as_str())
                .header("content-type", "application/json")
                .header(ID_HEADER, &request.id)
                .header(TIMESTAMP_HEADER, request.timestamp.to_string())
                .header(SIGNATURE_HEADER, &request.signature)
                .body(request.body.clone())
                .send()
                .await;
            // Only the status and one header of the answer are read.
            match sent {
                Ok(answer) => Ok(Answer {
                    status: answer.status().as_u16(),
                    retry_after: answer.headers().get("retry-after").and_then(|value| pause(value, Timestamp::now())),
                }),
                Err(error) => Err(word(error.kind())),
            }
        })
    }
}

/// `Retry-After` (RFC 9110, 10.2.3): seconds, or a date.
fn pause(value: &str, now: Timestamp) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse() {
        return Some(Duration::from_secs(seconds));
    }
    let date = rfc2822::DateTimeParser::new().parse_timestamp(value).ok()?;
    Duration::try_from(date.duration_since(now)).ok()
}

/// The word for the log.
fn word(kind: Kind) -> &'static str {
    match kind {
        Kind::Request => "request",
        Kind::Refused => "refused",
        Kind::Connect => "connect",
        Kind::Tls => "tls",
        Kind::Timeout => "timeout",
        Kind::Redirect => "redirect",
        Kind::Protocol => "protocol",
        _ => "io",
    }
}

/// The work of webhooks: queueing what happened, sending it, telling when a receiver takes nothing, removing old
/// deliveries.
pub fn work(stores: &Stores, notify: Option<&Notify>) -> Result<Work, StartError> {
    let identity = stores.identity();
    let hooks = identity.webhooks()?;
    let sender = HttpSender::new(stores.reach());
    let (projection, db) = (WebhookProjection::new(hooks.clone()), stores.db.clone());
    let (due, old, notify) = (hooks.clone(), hooks.clone(), notify.cloned());
    let handlers = Handlers::new()
        .on(webhooks::DELIVER, move |_: JobContext, payload: serde_json::Value| {
            let (hooks, sender) = (hooks.clone(), sender.clone());
            async move {
                match hooks.deliver_job(&payload, &sender).await {
                    Ok(_) => Outcome::Done,
                    Err(error) => Outcome::error(format!("sending webhooks: {error}")),
                }
            }
        })
        .on(webhooks::PAUSED, move |_: JobContext, payload: serde_json::Value| {
            let (identity, notify) = (identity.clone(), notify.clone());
            async move {
                let Ok(paused) = serde_json::from_value::<Paused>(payload) else {
                    return Outcome::fail_for_good("no paused webhook in the payload");
                };
                match tell(&identity, notify.as_ref(), paused).await {
                    Ok(()) => Outcome::Done,
                    Err(error) => Outcome::error(format!("telling of a paused webhook: {error}")),
                }
            }
        });
    Ok(Work::new()
        .handling(handlers)
        .every(LEFT, "* * * * *", move |_| {
            let hooks = due.clone();
            async move {
                match hooks.due().await {
                    Ok(_) => Outcome::Done,
                    Err(error) => Outcome::error(format!("webhooks that are due: {error}")),
                }
            }
        })
        .every(HOUSEKEEPING, "23 * * * *", move |job| {
            let hooks = old.clone();
            async move {
                let mut round = Round::new(&job);
                let remove = |limit: i64| hooks.clean_up(u32::try_from(limit).unwrap_or(u32::MAX));
                round.drain("removing old webhook deliveries", None, remove).await;
                round.end()
            }
        })
        .beside(move |stop| project(db, projection, stop)))
}

/// Keeps the projection running until `stop`.
async fn project(db: kernoid_store::PgPool, projection: WebhookProjection, stop: CancellationToken) {
    while !stop.is_cancelled() {
        let stopped = stop.clone();
        let runner = Runner::new(db.clone(), projection.clone());
        if let Err(error) = runner.run(async move { stopped.cancelled().await }).await {
            tracing::warn!(%error, "queueing events for webhooks; trying again");
            tokio::select! {
                () = stop.cancelled() => {}
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    }
}

/// Tells those who may change a webhook that nothing is sent to it any more.
async fn tell(identity: &Identity, notify: Option<&Notify>, paused: Paused) -> Result<(), IdentityError> {
    // Removed or switched on again since: nothing to tell.
    let Some((owner, webhook)) = identity.webhook_with_owner(paused.endpoint).await? else { return Ok(()) };
    if webhook.state == webhooks::State::On {
        return Ok(());
    }
    tracing::warn!(webhook = %webhook.id, owner = %owner.id(), why = ?paused.why, "nothing is sent to a webhook any more");
    let Some(notify) = notify else { return Ok(()) };
    let host = url::Url::parse(&webhook.url).ok().and_then(|url| url.host_str().map(str::to_owned)).unwrap_or_default();
    let whose = match owner {
        WebhookOwner::Tenant(_) => ("your organisation", "Ihrer Organisation", "Twojej organizacji"),
        WebhookOwner::Instance(_) => ("the instance", "der Instanz", "instancji"),
    };
    let name = &webhook.name;
    let (en, de, pl) = match paused.why {
        Why::Failing => (
            format!(
                "{host} did not take any of the events sent to it, so kernoid stopped sending. Events are still collected \
                 for up to 30 days; switch the webhook on again once its receiver works."
            ),
            format!(
                "{host} hat keines der gesendeten Ereignisse angenommen, deshalb sendet kernoid nichts mehr. Ereignisse \
                 werden bis zu 30 Tage weiter gesammelt; schalten Sie den Webhook wieder ein, sobald der Empfänger \
                 funktioniert."
            ),
            format!(
                "Serwer {host} nie przyjął żadnego z wysłanych zdarzeń, więc kernoid zatrzymał wysyłanie. Zdarzenia są \
                 nadal zbierane przez maksymalnie 30 dni; włącz webhook ponownie, gdy jego odbiorca zacznie działać."
            ),
        ),
        Why::Gone => (
            format!("{host} answered that it is gone for good (410), so kernoid switched the webhook off."),
            format!("{host} hat geantwortet, dass es ihn nicht mehr gibt (410), deshalb ist der Webhook jetzt aus."),
            format!(
                "Serwer {host} odpowiedział, że zasób został trwale usunięty (410), więc kernoid wyłączył webhook."
            ),
        ),
    };
    let texts = BTreeMap::from([
        ("en", (format!("Webhook “{name}” of {} has stopped", whose.0), en)),
        ("de", (format!("Webhook „{name}“ {} sendet nicht mehr", whose.1), de)),
        ("pl", (format!("Webhook „{name}” ({}) przestał wysyłać", whose.2), pl)),
    ]);
    let texts: BTreeMap<_, _> = texts
        .into_iter()
        .map(|(language, (title, text))| {
            let title = crate::notify::cut(title, kernoid_platform::notify::MAX_TITLE);
            (language.to_owned(), Texts { title, text, actions: Vec::new() })
        })
        .collect();
    for account in identity.webhook_administrators(owner).await? {
        let notice = NewNotice {
            recipient: account.to_string(),
            program: kernoid_platform::notify::KERNOID.to_owned(),
            kind: crate::notify::WEBHOOK_PAUSED.to_owned(),
            subject: format!("webhook:{}", webhook.id),
            urgency: None,
            content: NewContent::Texts { texts: texts.clone(), link: None },
            expires: None,
        };
        if let Err(error) = notify.send_now(notice).await {
            tracing::warn!(%error, %account, "a notice of a paused webhook");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_is_seconds_or_a_date() {
        let now = "2026-12-22T12:00:00Z".parse().unwrap();
        assert_eq!(pause(" 120 ", now), Some(Duration::from_secs(120)));
        assert_eq!(pause("Tue, 22 Dec 2026 12:01:00 GMT", now), Some(Duration::from_secs(60)));
        for nothing in ["Tue, 22 Dec 2026 11:59:00 GMT", "soon", "-1", ""] {
            assert_eq!(pause(nothing, now), None, "{nothing}");
        }
    }
}
