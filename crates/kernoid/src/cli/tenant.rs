// SPDX-License-Identifier: AGPL-3.0-or-later
//! `kernoid tenant`: organisations, their domains, policies and roles (KPR 0001).

use kernoid_accounts::{CHALLENGE_LABEL, DnsResolver, role::Role as AccessRole};
use kernoid_config::Config;
use kernoid_runtime::error::{self, Context};
use kernoid_runtime::{bail, format_err};
use kernoid_server::{
    mail_dns::{MailDns, MailRecords},
    removal,
    stores::Stores,
};
use std::sync::Arc;
use uuid::Uuid;

use super::{Days, OPERATOR, PrincipalArgs, Quota, domain, identity, main_keys};
use crate::MODULES;

kernoid_runtime::commands! {
    pub(crate) enum TenantCommand {
        /// Create a tenant in INSTANCE.
        Add {
            instance: Uuid,
            #[arg(long)]
            name: String,
        },
        List {
            instance: Uuid,
        },
        Rename {
            tenant: Uuid,
            name: String,
        },
        Deactivate {
            tenant: Uuid,
        },
        Reactivate {
            tenant: Uuid,
        },
        /// Delete a deactivated tenant for good, with everything it owns. Its domains are free at once; the worker
        /// erases what its accounts kept.
        Remove {
            tenant: Uuid,
            /// Also one that holds active accounts, drives or projects; they go with it.
            #[arg(long)]
            with_content: bool,
        },
        /// The tenant's mail domains, whether they are verified, and the DNS record of each.
        Domains {
            tenant: Uuid,
        },
        /// Claim a mail domain; prints the DNS record that proves it.
        AddDomain {
            tenant: Uuid,
            domain: String,
        },
        /// Look up the DNS record and mark the domain verified.
        VerifyDomain {
            tenant: Uuid,
            domain: String,
            /// Mark it verified without asking DNS – for internal domains or domains checked otherwise.
            #[arg(long)]
            trust: bool,
        },
        RemoveDomain {
            tenant: Uuid,
            domain: String,
        },
        /// The mail quota of every account without its own, in bytes; `none` for no limit.
        MailQuota {
            tenant: Uuid,
            bytes: Quota,
        },
        /// The files quota of every account without its own, in bytes; `none` for no limit.
        FilesQuota {
            tenant: Uuid,
            bytes: Quota,
        },
        /// How the tenant's accounts log in: with usernames, with their verified contact address.
        LoginPolicy {
            tenant: Uuid,
            #[arg(long, set)]
            usernames: bool,
            #[arg(long, set)]
            email_login: bool,
            /// Whether accounts may ask for a link to their confirmed contact address to set a new password.
            #[arg(long, set, default = "false")]
            password_reset: bool,
        },
        /// Whether people may register with the tenant, and on which of its domains they may take an address.
        Registration {
            tenant: Uuid,
            #[arg(long, set)]
            allowed: bool,
            #[arg(long = "domain")]
            domains: Vec<String>,
        },
        /// Who gets a service (`mail`, `calendars`, `files`) when an account is created – `none`, `native` or `all`, for
        /// `calendars` also `with_mail` (the default) – and whether it needs approval.
        ServicePolicy {
            tenant: Uuid,
            service: String,
            #[arg(long)]
            assign: String,
            #[arg(long)]
            approval: bool,
        },
        /// How many days emails stay in the accounts' Trash and Junk; `none` keeps them.
        MailRetention {
            tenant: Uuid,
            #[arg(long)]
            trash_days: Days,
            #[arg(long)]
            junk_days: Days,
        },
        /// How many days what is in the accounts' file trash stays; `none` keeps it.
        FilesRetention {
            tenant: Uuid,
            #[arg(long)]
            trash_days: Days,
        },
        /// The language of the emails kernoid writes to accounts that chose none: en, de; `none` for English.
        Language {
            tenant: Uuid,
            language: String,
        },
        /// What the tenant's accounts may encrypt end to end (KPR 0006, 8): each allowed, required or forbidden.
        E2ePolicy {
            tenant: Uuid,
            #[arg(long, default = "allowed")]
            mail: String,
            #[arg(long, default = "allowed")]
            vaults: String,
            #[arg(long, default = "allowed")]
            collections: String,
            /// Every account's secret key recoverable with the tenant's recovery key (set it first).
            #[arg(long, set, default = "false")]
            recovery: bool,
        },
        /// Set the tenant's recovery key: an OpenPGP public key (armored or binary) on standard input; its secret key
        /// stays with the administrators.
        RecoveryKey {
            tenant: Uuid,
        },
        /// Switch a module on or off for the tenant.
        Module {
            tenant: Uuid,
            module: String,
            #[arg(long, set)]
            enabled: bool,
        },
        /// The installation's services the tenant gets; with SERVICE and --enabled, switch one on or off (KPR 0008, 4).
        Service {
            tenant: Uuid,
            /// `mail`, `calendars`, `files` or `relay`.
            service: Option<String>,
            #[arg(long, set, requires = "service")]
            enabled: Option<bool>,
        },
        /// Require (or stop requiring) a second factor for logins to applications by the tenant's accounts.
        RequireMfa {
            tenant: Uuid,
            #[arg(long, set)]
            required: bool,
        },
        /// Let accounts without a second factor log in without one for DAYS after the requirement (or the account)
        /// began.
        MfaGrace {
            tenant: Uuid,
            days: u32,
        },
        /// Assign a role to an account or group of the tenant – e.g. the first `tenant_admin`.
        Grant {
            tenant: Uuid,
            #[arg(flatten)]
            principal: PrincipalArgs,
            /// tenant_admin, user_manager, application_manager or auditor.
            #[arg(long)]
            role: String,
        },
        /// Take a role back; the last `tenant_admin` assignment stays.
        Revoke {
            tenant: Uuid,
            #[arg(flatten)]
            principal: PrincipalArgs,
            #[arg(long)]
            role: String,
        },
        /// List who holds which role.
        Roles {
            tenant: Uuid,
        },
        /// The DNS records the tenant's mail domains need (MX, SPF, DKIM, DMARC, TLSA) and whether they are published.
        MailDns {
            tenant: Uuid,
        },
        /// Starts a change of a mail domain's DKIM key: a new key, signing once DNS shows its record.
        DkimRotate {
            tenant: Uuid,
            #[arg(long)]
            domain: String,
            /// `rsa` or `ed25519`.
            #[arg(long, default = "rsa")]
            algorithm: String,
        },
    }
}

pub(crate) async fn run(config: &Config, command: TenantCommand) -> error::Result<()> {
    let identity = identity(config).await?;
    let instance_of = async |tenant| identity.tenant_instance(tenant).await;
    match command {
        TenantCommand::Add { instance, name } => println!("{}", identity.add_tenant(instance, &name, OPERATOR).await?),
        TenantCommand::List { instance } => {
            for tenant in identity.tenants(instance).await? {
                println!("{}  {}  {}", tenant.id, if tenant.active { "active  " } else { "inactive" }, tenant.name);
            }
        }
        TenantCommand::Rename { tenant, name } => {
            identity.rename_tenant(instance_of(tenant).await?, tenant, &name, OPERATOR).await?;
        }
        TenantCommand::RequireMfa { tenant, required } => {
            identity.set_tenant_mfa_required(instance_of(tenant).await?, tenant, required, OPERATOR).await?;
        }
        TenantCommand::MfaGrace { tenant, days } => {
            identity.set_tenant_mfa_grace(instance_of(tenant).await?, tenant, days, OPERATOR).await?;
        }
        TenantCommand::Deactivate { tenant } => {
            identity.set_tenant_active(instance_of(tenant).await?, tenant, false, OPERATOR).await?;
        }
        TenantCommand::Reactivate { tenant } => {
            identity.set_tenant_active(instance_of(tenant).await?, tenant, true, OPERATOR).await?;
        }
        TenantCommand::Remove { tenant, with_content } => {
            let stores = Stores::open(Arc::new(config.clone())).await?;
            let (identity, privacy, open_for) = (stores.identity(), stores.privacy()?, stores.open_tenant()?);
            removal::remove_tenant(&identity, &privacy, open_for, tenant, with_content, OPERATOR).await?;
        }
        TenantCommand::Domains { tenant } => {
            for claim in identity.tenant_domains(tenant).await? {
                let state = if claim.verified { "verified" } else { "claimed" };
                let record =
                    format!("{CHALLENGE_LABEL}.{}. TXT \"kernoid-verification={}\"", claim.domain, claim.token);
                println!("{}  {state}  {record}", claim.domain);
            }
        }
        TenantCommand::AddDomain { tenant, domain: name } => {
            let domain = domain(&name)?;
            let token = identity.add_tenant_domain(instance_of(tenant).await?, tenant, &domain, OPERATOR).await?;
            println!("Publish this DNS record, then run `kernoid tenant verify-domain {tenant} {domain}`:");
            println!("{CHALLENGE_LABEL}.{domain}. TXT \"kernoid-verification={token}\"");
        }
        TenantCommand::VerifyDomain { tenant, domain: name, trust } => {
            let domain = domain(&name)?;
            let instance = instance_of(tenant).await?;
            if trust {
                identity.trust_tenant_domain(instance, tenant, &domain, OPERATOR).await?;
            } else {
                let dns = DnsResolver::from_system().map_err(error::Error::msg)?;
                identity.verify_tenant_domain(instance, tenant, &domain, &dns, OPERATOR).await?;
            }
            println!("{domain} is verified");
        }
        TenantCommand::RemoveDomain { tenant, domain: name } => {
            identity.remove_tenant_domain(instance_of(tenant).await?, tenant, &domain(&name)?, OPERATOR).await?;
        }
        TenantCommand::MailQuota { tenant, bytes } => {
            identity.set_default_mail_quota(tenant, bytes.0, OPERATOR).await?
        }
        TenantCommand::FilesQuota { tenant, bytes } => {
            identity.set_default_files_quota(tenant, bytes.0, OPERATOR).await?
        }
        TenantCommand::LoginPolicy { tenant, usernames, email_login, password_reset } => {
            let policy = kernoid_accounts::tenant::LoginPolicy { usernames, email_login, password_reset };
            identity.set_login_policy(tenant, policy, OPERATOR).await?;
        }
        TenantCommand::Registration { tenant, allowed, domains } => {
            let domains = domains.iter().map(|name| domain(name)).collect::<error::Result<Vec<_>>>()?;
            identity.set_registration(tenant, allowed, &domains, OPERATOR).await?;
        }
        TenantCommand::ServicePolicy { tenant, service, assign, approval } => {
            use kernoid_accounts::services::{Assign, Service, ServicePolicy};
            let rule = ServicePolicy { assign: Assign::parse(&assign)?, approval };
            identity.set_service_policy(tenant, Service::parse(&service)?, rule, OPERATOR).await?;
        }
        TenantCommand::MailRetention { tenant, trash_days, junk_days } => {
            identity.set_mail_retention(tenant, trash_days.0, junk_days.0, OPERATOR).await?;
        }
        TenantCommand::FilesRetention { tenant, trash_days } => {
            identity.set_files_retention(tenant, trash_days.0, OPERATOR).await?;
        }
        TenantCommand::Language { tenant, language } => {
            identity
                .set_tenant_language(tenant, Some(language.as_str()).filter(|code| *code != "none"), OPERATOR)
                .await?;
        }
        TenantCommand::E2ePolicy { tenant, mail, vaults, collections, recovery } => {
            let rule = |value: &str| {
                kernoid_accounts::tenant::E2eRule::parse(value)
                    .ok_or_else(|| format_err!("{value}: a rule is allowed, required or forbidden"))
            };
            let policy = kernoid_accounts::tenant::E2ePolicy {
                mail: rule(&mail)?,
                vaults: rule(&vaults)?,
                collections: rule(&collections)?,
                recovery,
            };
            identity.set_e2e_policy(tenant, policy, OPERATOR).await?;
        }
        TenantCommand::RecoveryKey { tenant } => {
            let mut key = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut key).context("reading standard input")?;
            println!("{}", identity.set_recovery_key(tenant, &key, OPERATOR).await?);
        }
        TenantCommand::Module { tenant, module, enabled } => {
            let known: Vec<&str> = MODULES.iter().map(|module| module.name()).collect();
            identity.set_tenant_module(instance_of(tenant).await?, tenant, &module, enabled, &known, OPERATOR).await?;
        }
        TenantCommand::Service { tenant, service, enabled } => {
            if let (Some(service), Some(enabled)) = (&service, enabled) {
                identity.switch_tenant_service(tenant, service, enabled, OPERATOR).await?;
            }
            let off = identity.tenant_services_off(tenant).await?;
            for name in kernoid_accounts::services::TENANT_SERVICES {
                if service.as_deref().is_none_or(|service| service == name) {
                    let state = if off.iter().any(|service| service == name) { "off" } else { "on" };
                    println!("{name}\t{state}");
                }
            }
        }
        TenantCommand::Grant { tenant, principal, role } => {
            identity.grant_role(tenant, principal.principal(), &AccessRole::parse(&role)?, OPERATOR).await?;
        }
        TenantCommand::Revoke { tenant, principal, role } => {
            identity.revoke_role(tenant, principal.principal(), &AccessRole::parse(&role)?, OPERATOR).await?;
        }
        TenantCommand::Roles { tenant } => {
            for assignment in identity.role_assignments(tenant).await? {
                let principal = assignment.principal;
                println!("{:<20} {:<8} {}", assignment.role, principal.kind(), principal.id());
            }
        }
        TenantCommand::DkimRotate { tenant, domain, algorithm } => {
            let checker =
                mail_dns_checker(config).await?.context("no [smtp] in the configuration: kernoid handles no mail")?;
            let algorithm =
                kernoid_smtp::dkim::Algorithm::parse(&algorithm).context("the algorithm is rsa or ed25519")?;
            let domain = self::domain(&domain)?;
            let instance = identity.tenant_instance(tenant).await?;
            let state = identity.tenant(instance, tenant).await?.state;
            if !state.domains.get(&domain).is_some_and(|claim| claim.verified) {
                bail!("{domain} is not a verified domain of the tenant");
            }
            let selector = checker.checker().rotate_dkim(domain.as_str(), algorithm).await?;
            println!("publish {selector}._domainkey.{domain}; `kernoid tenant mail-dns` shows the record");
        }
        TenantCommand::MailDns { tenant } => {
            let checker =
                mail_dns_checker(config).await?.context("no [smtp] in the configuration: kernoid handles no mail")?;
            let instance = identity.tenant_instance(tenant).await?;
            for (domain, claim) in identity.tenant(instance, tenant).await?.state.domains {
                if !claim.verified {
                    continue;
                }
                println!("{domain}");
                for check in checker.check(domain.as_str()).await {
                    println!("  {:<6} {:<9} {:<40} {}", check.kind, check.status, check.name, check.expected);
                    for found in &check.found {
                        println!("  {:<6} {:<9} {:<40} found: {found}", "", "", "");
                    }
                }
            }
        }
    }
    Ok(())
}

/// The DNS check of mail domains, when `[smtp]` is configured.
pub(crate) async fn mail_dns_checker(config: &Config) -> error::Result<Option<MailRecords>> {
    let Some(smtp) = &config.smtp else { return Ok(None) };
    let pool = kernoid_store::connect(&config.database).await.context("connecting to PostgreSQL")?;
    let dns = kernoid_smtp::Dns::from_system().map_err(|error| format_err!("DNS: {error}"))?;
    let checker = kernoid_smtp::dns_check::Checker {
        dns,
        pool,
        hostname: smtp.hostname.trim_end_matches('.').to_lowercase(),
        spf: smtp.spf.clone(),
        main: main_keys(config)?,
    };
    Ok(Some(MailRecords::new(checker, config)))
}
