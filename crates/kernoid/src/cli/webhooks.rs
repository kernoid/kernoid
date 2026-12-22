// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid webhooks`: which services outside hear of a tenant's or the instance's administration (KPR 0024, 3).

use std::time::Duration;

use kernoid_accounts::{
    Identity, IdentityError,
    page::Page,
    webhooks::{TYPES, WebhookOwner, WebhookSettings, WebhookUpdate, chosen_secret},
};
use kernoid_config::{
    Config,
    error::{self, Context},
};
use kernoid_platform::webhooks::{DeliveryState, Endpoint};
use uuid::Uuid;

use super::{OPERATOR, identity, oidc, read_password};

kernoid_base::commands! {
    pub(crate) enum WebhooksCommand {
        /// The types of events webhooks are sent.
        Types,
        /// The webhooks of a tenant or of an instance.
        List {
            /// The tenant's or the instance's id.
            owner: Uuid,
        },
        /// Make a webhook; prints its id and its secret, which is not shown again.
        Add {
            /// The id of the tenant or the instance it hears of; an instance's webhook hears of all its tenants, too.
            owner: Uuid,
            name: String,
            /// HTTPS, to a public address.
            url: String,
            /// A type it is sent, or * for all; repeat for several.
            #[arg(long = "event", required)]
            events: Vec<String>,
            /// Send nothing until it is switched on.
            #[arg(long)]
            off: bool,
            /// Read the secret from standard input instead – `whsec_` and base64 of 32 to 64 random bytes – and print the
            /// id alone.
            #[arg(long)]
            stdin: bool,
        },
        /// Change a webhook; what is left out stays.
        Set {
            webhook: Uuid,
            #[arg(long)]
            name: Option<String>,
            #[arg(long)]
            url: Option<String>,
            /// The types it is sent from now on, or * for all; repeat for several.
            #[arg(long = "event")]
            events: Vec<String>,
        },
        /// Send to a webhook again, also after it was failing: it goes on where it stopped.
        On {
            webhook: Uuid,
        },
        Off {
            webhook: Uuid,
        },
        /// Give a webhook a new secret and print it; the former one goes on signing beside it for a while.
        NewSecret {
            webhook: Uuid,
            /// How many hours the former secret goes on signing: at most 720, 0 for none.
            #[arg(long, default = "24")]
            overlap: u32,
            /// Read the secret from standard input instead, and print nothing.
            #[arg(long)]
            stdin: bool,
        },
        /// Remove a webhook with the log of its deliveries.
        Remove {
            webhook: Uuid,
        },
        /// Send a webhook.test; the worker sends it, the deliveries say what came of it.
        Test {
            webhook: Uuid,
        },
        /// The deliveries of the last 30 days, newest first.
        Deliveries {
            webhook: Uuid,
            /// Only the ones in this state: waiting, delivered, failed.
            #[arg(long)]
            state: Option<String>,
            #[arg(long, default = "50")]
            limit: u32,
        },
        /// Send a delivery that ended once more, with the same webhook-id.
        Redeliver {
            webhook: Uuid,
            delivery: Uuid,
        },
    }
}

pub(crate) async fn run(config: &Config, command: WebhooksCommand) -> error::Result<()> {
    if let WebhooksCommand::Types = command {
        TYPES.iter().for_each(|name| println!("{name}"));
        return Ok(());
    }
    let identity = &identity(config).await?;
    match command {
        WebhooksCommand::Types => {}
        WebhooksCommand::List { owner } => {
            for webhook in identity.webhooks_of(owner_of(identity, owner).await?).await? {
                let since = webhook.failing_since.map(|at| format!("  failing since {at}")).unwrap_or_default();
                println!(
                    "{}  {:<7}  {}  {}  [{}]{since}",
                    webhook.id,
                    webhook.state.as_str(),
                    webhook.name,
                    webhook.url,
                    webhook.events.join(", ")
                );
            }
        }
        WebhooksCommand::Add { owner, name, url, events, off, stdin } => {
            check(config, &url).await?;
            let owner = owner_of(identity, owner).await?;
            let settings = WebhookSettings { name, url, events };
            if stdin {
                let secret = chosen_secret(&read_password("Secret: ")?)?;
                println!("{}", identity.add_webhook_with(owner, settings, !off, &secret, OPERATOR).await?);
                return Ok(());
            }
            let (id, secret) = identity.add_webhook(owner, settings, !off, OPERATOR).await?;
            println!("{id}");
            println!("{}", secret.as_str());
        }
        WebhooksCommand::Set { webhook, name, url, events } => {
            let (owner, _) = known(identity, webhook).await?;
            if let Some(url) = &url {
                check(config, url).await?;
            }
            let events = (!events.is_empty()).then_some(events);
            let update = WebhookUpdate { name, url, events, on: None };
            identity.update_webhook(owner, webhook, &update, OPERATOR).await?;
        }
        WebhooksCommand::On { webhook } => switch(identity, webhook, true).await?,
        WebhooksCommand::Off { webhook } => switch(identity, webhook, false).await?,
        WebhooksCommand::NewSecret { webhook, overlap, stdin } => {
            let (owner, _) = known(identity, webhook).await?;
            let overlap = Duration::from_secs(60 * 60 * u64::from(overlap));
            if stdin {
                let secret = chosen_secret(&read_password("Secret: ")?)?;
                identity.change_webhook_secret_to(owner, webhook, &secret, overlap, OPERATOR).await?;
                return Ok(());
            }
            println!("{}", identity.change_webhook_secret(owner, webhook, overlap, OPERATOR).await?.as_str());
        }
        WebhooksCommand::Remove { webhook } => {
            let (owner, _) = known(identity, webhook).await?;
            identity.remove_webhook(owner, webhook, OPERATOR).await?;
        }
        WebhooksCommand::Test { webhook } => {
            let (owner, _) = known(identity, webhook).await?;
            println!("{}", identity.test_webhook(owner, webhook, None).await?);
        }
        WebhooksCommand::Deliveries { webhook, state, limit } => {
            let state = match state {
                Some(state) => Some(DeliveryState::parse(&state).context("a state is waiting, delivered or failed")?),
                None => None,
            };
            let (owner, _) = known(identity, webhook).await?;
            let page = Page::new(Some(limit), None)?;
            for delivery in identity.webhook_deliveries(owner, webhook, state, &page).await?.items {
                let answer = match (delivery.status, delivery.error) {
                    (Some(status), _) => status.to_string(),
                    (None, Some(error)) => error,
                    (None, None) => "-".to_owned(),
                };
                println!(
                    "{}  {}  {:<9}  {:>2} attempt(s)  {:<10}  {}",
                    delivery.id,
                    delivery.created_at,
                    delivery.state.as_str(),
                    delivery.attempts,
                    answer,
                    delivery.event
                );
            }
        }
        WebhooksCommand::Redeliver { webhook, delivery } => {
            let (owner, _) = known(identity, webhook).await?;
            identity.redeliver_webhook(owner, webhook, delivery).await?;
        }
    }
    Ok(())
}

/// Whether kernoid may send to `url` at all (KPR 0024, 9).
async fn check(config: &Config, url: &str) -> error::Result<()> {
    Ok(oidc(config).await?.check_outbound(url)?)
}

async fn owner_of(identity: &Identity, id: Uuid) -> error::Result<WebhookOwner> {
    match identity.tenant_instance(id).await {
        Ok(_) => return Ok(WebhookOwner::Tenant(id)),
        Err(IdentityError::NotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    let instance = identity.instances().await?.into_iter().any(|instance| instance.id == id);
    kernoid_config::ensure!(instance, "there is no tenant and no instance {id}");
    Ok(WebhookOwner::Instance(id))
}

async fn known(identity: &Identity, webhook: Uuid) -> error::Result<(WebhookOwner, Endpoint)> {
    identity.webhook_with_owner(webhook).await?.context("no such webhook")
}

async fn switch(identity: &Identity, webhook: Uuid, on: bool) -> error::Result<()> {
    let (owner, _) = known(identity, webhook).await?;
    let update = WebhookUpdate { on: Some(on), ..WebhookUpdate::default() };
    Ok(identity.update_webhook(owner, webhook, &update, OPERATOR).await?)
}
