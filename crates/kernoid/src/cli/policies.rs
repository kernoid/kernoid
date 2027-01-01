// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid policies`: what an administration allows, for the whole instance, a tenant or a place of it (KPR 0027).

use kernoid_accounts::{
    page::Page,
    policies::{Place, PolicyScope},
};
use kernoid_config::Config;
use kernoid_runtime::{bail, error};
use serde_json::Value;
use uuid::Uuid;

use super::{OPERATOR, identity};

kernoid_runtime::commands! {
    pub(crate) enum PoliciesCommand {
        /// The policies, what is set here, what holds and who made it so.
        List {
            /// The instance or the tenant.
            of: Uuid,
            /// One file store or space of the tenant: store:<id of the account or drive> or space:<id>.
            #[arg(long)]
            place: Option<String>,
        },
        /// Set a policy of the instance or the tenant. A tenant can only be stricter than its instance.
        Set {
            /// The instance or the tenant.
            of: Uuid,
            /// One file store or space of the tenant: store:<id> or space:<id>.
            #[arg(long)]
            place: Option<String>,
            /// Such as links.max_days.
            name: String,
            /// true or false, a number, `none` for no bound, a word, or words separated by commas.
            value: String,
        },
        /// Take a setting back: what holds above holds.
        Remove {
            /// The instance or the tenant.
            of: Uuid,
            /// One file store or space of the tenant: store:<id> or space:<id>.
            #[arg(long)]
            place: Option<String>,
            name: String,
        },
        /// What a setting would mean, without making it: how many links it would close, shorten or narrow.
        Preview {
            /// The instance or the tenant.
            of: Uuid,
            /// One file store or space of the tenant: store:<id> or space:<id>.
            #[arg(long)]
            place: Option<String>,
            name: String,
            value: String,
        },
        /// Every link into the files of a tenant's people and drives, and whether it opens.
        Links { tenant: Uuid },
        /// What could be stronger in a tenant, and who has a role there.
        Security { tenant: Uuid },
    }
}

/// A value as it is typed: JSON where it is, `none`, or words.
fn value(text: &str, set: bool) -> Value {
    match text {
        "none" => Value::Null,
        text if set => text.split(',').map(str::trim).filter(|word| !word.is_empty()).collect(),
        text => serde_json::from_str(text).unwrap_or_else(|_| text.into()),
    }
}

async fn scope(identity: &kernoid_accounts::Identity, of: Uuid, place: Option<&str>) -> error::Result<PolicyScope> {
    let place = place.map(str::parse::<Place>).transpose();
    let Ok(place) = place else { bail!("a place is store:<id> or space:<id>") };
    if identity.instances().await?.iter().any(|instance| instance.id == of) {
        if place.is_some() {
            bail!("a place is a tenant's, not the instance's");
        }
        return Ok(PolicyScope::Instance(of));
    }
    Ok(PolicyScope::Tenant(of, place))
}

/// The value typed for a policy, as its kind takes it.
async fn typed(
    identity: &kernoid_accounts::Identity,
    scope: PolicyScope,
    name: &str,
    text: &str,
) -> error::Result<Value> {
    let states = identity.policy_states(scope).await?;
    let Some(policy) = states.into_iter().find(|policy| policy.declaration.name == name) else {
        bail!("there is no policy {name} here");
    };
    Ok(value(text, policy.declaration.default.is_array()))
}

pub(crate) async fn run(config: &Config, command: PoliciesCommand) -> error::Result<()> {
    let identity = identity(config).await?;
    match command {
        PoliciesCommand::List { of, place } => {
            let scope = scope(&identity, of, place.as_deref()).await?;
            for policy in identity.policy_states(scope).await? {
                let set = policy.set.map_or_else(|| "-".to_owned(), |set| set.to_string());
                let by = policy.effective.origin.map_or("default", |level| level.as_str());
                println!("{}\t{set}\t{}\t{by}", policy.declaration.name, policy.effective.value.to_json());
            }
        }
        PoliciesCommand::Set { of, place, name, value } => {
            let scope = scope(&identity, of, place.as_deref()).await?;
            let value = typed(&identity, scope, &name, &value).await?;
            identity.set_policy(scope, &name, Some(&value), OPERATOR).await?;
        }
        PoliciesCommand::Remove { of, place, name } => {
            let scope = scope(&identity, of, place.as_deref()).await?;
            identity.set_policy(scope, &name, None, OPERATOR).await?;
        }
        PoliciesCommand::Preview { of, place, name, value } => {
            let scope = scope(&identity, of, place.as_deref()).await?;
            let value = typed(&identity, scope, &name, &value).await?;
            let preview = identity.preview_policy(scope, &name, Some(&value)).await?;
            println!("{} -> {}", preview.before.value.to_json(), preview.after.value.to_json());
            if let Some(links) = preview.links {
                println!(
                    "links: {} closed, {} ending earlier, {} doing less, {} opened",
                    links.closed, links.shortened, links.narrowed, links.opened
                );
            }
        }
        PoliciesCommand::Links { tenant } => {
            for link in identity.tenant_links(tenant, &Page::all()).await?.items {
                let state = match link.now {
                    Ok(now) => now.expires.map_or_else(
                        || "open".to_owned(),
                        |ends| match jiff::Timestamp::from_second(ends) {
                            Ok(ends) => format!("open until {ends}"),
                            Err(_) => "open".to_owned(),
                        },
                    ),
                    Err(closed) => format!("closed: {closed}"),
                };
                println!("{}\t{}\t{}\t{state}", link.id, link.owner, link.name.as_deref().unwrap_or("-"));
            }
        }
        PoliciesCommand::Security { tenant } => {
            let overview = identity.security_overview(tenant).await?;
            for hint in overview.hints {
                println!("{}\t{}\t{}", hint.kind.as_str(), hint.count, hint.kind.policy().unwrap_or("-"));
            }
            for admin in overview.administrators {
                let factor = if admin.second_factor { "second factor" } else { "no second factor" };
                println!("{}\t{}\t{factor}", admin.account, admin.roles.join(","));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::value;

    #[test]
    fn values_as_they_are_typed() {
        assert_eq!(value("none", false), json!(null));
        assert_eq!(value("30", false), json!(30));
        assert_eq!(value("true", false), json!(true));
        assert_eq!(value("hide", false), json!("hide"));
        assert_eq!(value(".exe, video/*", true), json!([".exe", "video/*"]));
    }
}
