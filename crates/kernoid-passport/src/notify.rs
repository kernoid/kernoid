// SPDX-License-Identifier: AGPL-3.0-or-later
//! Programs sending notices through kernoid (KPR 0019, 4 and Security considerations): a program is a project; it sends
//! with the token of a service account holding the project's role [`NOTIFY_ROLE`] (KPR 0023, 5), may send only to
//! active accounts of the project's tenant or of tenants that granted the project, and may link only to the hosts of
//! its applications' redirect URIs.

use std::collections::BTreeSet;

use kernoid_accounts::InstanceInfo;
use uuid::Uuid;

use crate::{Oidc, OidcError, Result, internal};

/// The project role a service account needs to send the project's notices.
pub const NOTIFY_ROLE: &str = "notify";

/// A program, logged in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sender {
    pub instance: Uuid,
    /// The service account sending.
    pub account: Uuid,
    pub project: Uuid,
    /// The project's tenant.
    pub tenant: Uuid,
    /// The project's name, as mail shows it.
    pub name: String,
    /// The hosts its notices may link to: those of its applications' redirect URIs.
    pub hosts: BTreeSet<String>,
}

impl Sender {
    /// The program's name in `kernoid_platform::notify`: the project's id.
    pub fn program(&self) -> String {
        self.project.to_string()
    }

    /// Whether `link` is https on one of the program's hosts.
    pub fn may_link(&self, link: &str) -> bool {
        let Some(rest) = link.strip_prefix("https://") else { return false };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            return false;
        }
        let host = authority.rsplit_once(':').map_or(authority, |(host, _)| host).to_ascii_lowercase();
        self.hosts.contains(&host)
    }
}

impl Oidc {
    /// The program a service account's token sends for: the token's project, if the account holds its role
    /// [`NOTIFY_ROLE`] now.
    pub async fn notify_sender(&self, instance: &InstanceInfo, token: &str) -> Result<Sender> {
        self.program(instance, token, NOTIFY_ROLE).await
    }

    /// The program of a service account's token, if the account holds `role` of its project now.
    pub async fn program(&self, instance: &InstanceInfo, token: &str, role: &str) -> Result<Sender> {
        let token = self.verify_service_token(instance, token).await?;
        if !token.has_role(role) {
            return Err(OidcError::InvalidClient);
        }
        let project = token.project;
        let row = sqlx::query!("SELECT tenant_id, name FROM projects WHERE id = $1", project)
            .fetch_optional(self.pool())
            .await
            .map_err(internal)?
            .ok_or(OidcError::InvalidClient)?;
        let uris = sqlx::query_scalar!(
            "SELECT unnest(redirect_uris) AS \"uri!\" FROM applications WHERE project_id = $1 AND active",
            project
        )
        .fetch_all(self.pool())
        .await
        .map_err(internal)?;
        let hosts = uris
            .iter()
            .filter_map(|uri| url::Url::parse(uri).ok())
            .filter(|url| url.scheme() == "https")
            .filter_map(|url| url.host_str().map(str::to_ascii_lowercase))
            .collect();
        Ok(Sender {
            instance: instance.id,
            account: token.account,
            project,
            tenant: row.tenant_id,
            name: row.name,
            hosts,
        })
    }

    /// Whether the program is one of `tenant`: the project's own, or one that was granted it.
    pub async fn may_serve(&self, program: &Sender, tenant: Uuid) -> Result<bool> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM tenants t WHERE t.id = $1 AND t.active AND t.instance_id = $2
                   AND (t.id = $3 OR EXISTS (SELECT 1 FROM project_grants g WHERE g.project_id = $4 AND g.tenant_id = t.id))
               ) AS "found!""#,
            tenant,
            program.instance,
            program.tenant,
            program.project,
        )
        .fetch_one(self.pool())
        .await
        .map_err(internal)
    }

    /// Whether the program may send to `account`: an active account of the instance whose tenant is the project's or
    /// granted it.
    pub async fn may_notify(&self, sender: &Sender, account: Uuid) -> Result<bool> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM accounts a JOIN tenants t ON t.id = a.tenant_id
                 WHERE a.id = $1 AND a.active AND t.active AND t.instance_id = $2
                   AND (a.tenant_id = $3
                        OR EXISTS (SELECT 1 FROM project_grants g WHERE g.project_id = $4 AND g.tenant_id = a.tenant_id))
               ) AS "found!""#,
            account,
            sender.instance,
            sender.tenant,
            sender.project,
        )
        .fetch_one(self.pool())
        .await
        .map_err(internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_only_to_the_programs_hosts() {
        let sender = Sender {
            instance: Uuid::nil(),
            account: Uuid::nil(),
            project: Uuid::nil(),
            tenant: Uuid::nil(),
            name: "Approvals".into(),
            hosts: ["approvals.firma.example".to_owned()].into(),
        };
        assert!(sender.may_link("https://approvals.firma.example/x/1"));
        assert!(sender.may_link("https://Approvals.firma.example:8443/x"));
        assert!(!sender.may_link("http://approvals.firma.example/x"));
        assert!(!sender.may_link("https://evil.example/x"));
        assert!(!sender.may_link("https://approvals.firma.example@evil.example/x"));
        assert!(!sender.may_link("https://approvals.firma.example.evil.example/"));
    }
}
