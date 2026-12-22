// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid instance`: identity providers with their own domains (KPR 0001).

use kernoid_accounts::role::Role as AccessRole;
use kernoid_config::{
    Config,
    error::{self, Context},
};
use uuid::Uuid;

use super::{OPERATOR, PrincipalArgs, domain, identity};

kernoid_base::commands! {
    pub(crate) enum InstanceCommand {
        /// Create an instance reached under DOMAIN.
        Add {
            #[arg(long)]
            name: String,
            #[arg(long)]
            domain: String,
        },
        List,
        Rename {
            instance: Uuid,
            name: String,
        },
        /// The tenant where people without an address of a tenant register (KPR 0003); `none`: nowhere. Without TENANT,
        /// shows it.
        RegistrationTenant {
            instance: Uuid,
            tenant: Option<String>,
        },
        /// Reach the instance under another domain as well.
        AddDomain {
            instance: Uuid,
            domain: String,
        },
        RemoveDomain {
            instance: Uuid,
            domain: String,
        },
        /// The domain links and the issuer use.
        SetPrimary {
            instance: Uuid,
            domain: String,
        },
        /// Send logins to a login UI of the instance's own (an HTTPS URL); without URL, back to kernoid's.
        SetLoginUi {
            instance: Uuid,
            url: Option<String>,
        },
        /// Bind passkeys to another RP ID (a domain of the instance or a parent of one); passkeys under the former stop
        /// working.
        SetPasskeyRpId {
            instance: Uuid,
            rp_id: String,
        },
        /// Define an instance role of the instance's own: instance permissions apply at the instance, tenant permissions
        /// in every tenant.
        DefineRole {
            instance: Uuid,
            role: String,
            #[arg(long = "permission", required)]
            permissions: Vec<String>,
        },
        DeleteRole {
            instance: Uuid,
            role: String,
        },
        /// Assign an instance role to an account or group of a tenant of INSTANCE – e.g. the first `instance_admin`.
        Grant {
            instance: Uuid,
            #[arg(flatten)]
            principal: PrincipalArgs,
            /// instance_admin, instance_auditor or one of the instance's own.
            #[arg(long)]
            role: String,
        },
        /// Take an instance role back; the last `instance_admin` assignment stays.
        Revoke {
            instance: Uuid,
            #[arg(flatten)]
            principal: PrincipalArgs,
            #[arg(long)]
            role: String,
        },
        /// List who holds which instance role.
        Roles {
            instance: Uuid,
        },
    }
}

pub(crate) async fn run(config: &Config, command: InstanceCommand) -> error::Result<()> {
    let identity = identity(config).await?;
    match command {
        InstanceCommand::Add { name, domain: name_of_domain } => {
            let id = identity.add_instance(&name, &domain(&name_of_domain)?, OPERATOR).await?;
            println!("{id}");
        }
        InstanceCommand::List => {
            for instance in identity.instances().await? {
                println!("{}  {}  {}", instance.id, instance.primary_domain, instance.name);
            }
        }
        InstanceCommand::Rename { instance, name } => identity.rename_instance(instance, &name, OPERATOR).await?,
        InstanceCommand::RegistrationTenant { instance, tenant: None } => {
            let tenant = identity.instance_registration_tenant(instance).await?;
            println!("{}", tenant.map_or_else(|| "none".to_owned(), |tenant| tenant.to_string()));
        }
        InstanceCommand::RegistrationTenant { instance, tenant: Some(tenant) } => {
            let tenant = if tenant == "none" { None } else { Some(tenant.parse().context("a tenant id or `none`")?) };
            identity.set_registration_tenant(instance, tenant, OPERATOR).await?;
        }
        InstanceCommand::AddDomain { instance, domain: name } => {
            identity.add_instance_domain(instance, &domain(&name)?, OPERATOR).await?;
        }
        InstanceCommand::RemoveDomain { instance, domain: name } => {
            identity.remove_instance_domain(instance, &domain(&name)?, OPERATOR).await?;
        }
        InstanceCommand::SetPrimary { instance, domain: name } => {
            identity.set_primary_domain(instance, &domain(&name)?, OPERATOR).await?;
        }
        InstanceCommand::SetLoginUi { instance, url } => {
            identity.set_login_ui(instance, url.as_deref(), OPERATOR).await?;
        }
        InstanceCommand::SetPasskeyRpId { instance, rp_id } => {
            identity.set_passkey_rp_id(instance, &domain(&rp_id)?, OPERATOR).await?;
        }
        InstanceCommand::DefineRole { instance, role, permissions } => {
            let permissions = permissions.iter().map(|name| name.parse()).collect::<Result<_, _>>()?;
            identity.define_instance_role(instance, &AccessRole::parse(&role)?, &permissions, OPERATOR).await?;
        }
        InstanceCommand::DeleteRole { instance, role } => {
            identity.delete_instance_role(instance, &AccessRole::parse(&role)?, OPERATOR).await?;
        }
        InstanceCommand::Grant { instance, principal, role } => {
            identity.grant_instance_role(instance, principal.principal(), &AccessRole::parse(&role)?, OPERATOR).await?;
        }
        InstanceCommand::Revoke { instance, principal, role } => {
            identity
                .revoke_instance_role(instance, principal.principal(), &AccessRole::parse(&role)?, OPERATOR)
                .await?;
        }
        InstanceCommand::Roles { instance } => {
            for assignment in identity.instance_role_assignments(instance).await? {
                let principal = assignment.principal;
                println!("{:<20} {:<8} {}", assignment.role, principal.kind(), principal.id());
            }
        }
    }
    Ok(())
}
