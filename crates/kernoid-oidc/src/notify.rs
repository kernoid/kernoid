// SPDX-License-Identifier: AGPL-3.0-or-later
//! Programs sending notices through kernoid (RFC 0019, 2.1 and 9): a program is a project; it logs in as one of the
//! project's confidential applications (its client id and secret), may send only to active accounts of the project's
//! tenant or of tenants that granted the project, and may link only to the hosts of its applications' redirect URIs.
//!
//! **OPEN:** service accounts with the right `notify` in their project (RFC 0001, 7.5) – kernoid has no service
//! accounts yet; until it has, a confidential application of the project stands for one.

use std::collections::BTreeSet;

use uuid::Uuid;

use crate::{Oidc, OidcError, Result, application::Kind, internal};

/// A program, logged in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sender {
    pub instance: Uuid,
    pub project: Uuid,
    /// The project's tenant.
    pub tenant: Uuid,
    /// The project's name, as mail shows it.
    pub name: String,
    /// The hosts its notices may link to: those of its applications' redirect URIs.
    pub hosts: BTreeSet<String>,
}

impl Sender {
    /// The program's name in kernoid-notify: the project's id.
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
    /// The program a confidential application of a project logs in as.
    pub async fn notify_sender(&self, instance: Uuid, client_id: &str, secret: Option<&str>) -> Result<Sender> {
        let application = self.authenticate_client(instance, client_id, secret).await?;
        let (Kind::Confidential, Some(project)) = (application.kind, application.project) else {
            return Err(OidcError::InvalidClient);
        };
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
        Ok(Sender { instance, project, tenant: row.tenant_id, name: row.name, hosts })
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
