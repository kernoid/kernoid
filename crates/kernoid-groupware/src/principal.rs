// SPDX-License-Identifier: AGPL-3.0-or-later
//! Accounts as calendar users (KPR 0004, 8.1): name and addresses for DAV principals and scheduling, read from the
//! identity read models.

use kernoid_mail::without_subaddress;
use uuid::Uuid;

use crate::{Groupware, GroupwareError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalInfo {
    pub id: Uuid,
    pub tenant: Uuid,
    pub display_name: String,
    /// The account's addresses, the primary one first, lower case.
    pub addresses: Vec<String>,
    /// It has the service `mail`, and the installation runs it: what carries invitations (KPR 0004, 7).
    pub mail: bool,
    /// The language of the emails kernoid writes for it (`kernoid_accounts::language`): its own, its tenant's, or
    /// English.
    pub language: String,
}

impl PrincipalInfo {
    /// The addresses it is invited and invites with: none without mail.
    pub fn calendar_addresses(&self) -> &[String] {
        if self.mail { &self.addresses } else { &[] }
    }
}

impl Groupware {
    /// An active account as a calendar user.
    pub async fn principal(&self, account: Uuid) -> Result<PrincipalInfo> {
        let row = sqlx::query!(
            r#"SELECT a.tenant_id, a.display_name, coalesce(a.language, t.language, 'en') AS "language!",
                      (EXISTS (SELECT 1 FROM account_services s
                               WHERE s.account_id = a.id AND s.service = 'mail' AND s.state = 'on')
                       AND NOT 'mail' = ANY(t.services_off)) AS "mail!",
                      coalesce(array_agg(lower(d.address) ORDER BY d.is_primary DESC, d.address)
                               FILTER (WHERE d.address IS NOT NULL), '{}') AS "addresses!"
               FROM accounts a JOIN tenants t ON t.id = a.tenant_id LEFT JOIN addresses d ON d.account_id = a.id
               WHERE a.id = $1 AND a.active
               GROUP BY a.id, t.language, t.services_off"#,
            account,
        )
        .fetch_optional(self.pool())
        .await?
        .ok_or(GroupwareError::NotFound("the account"))?;
        Ok(PrincipalInfo {
            id: account,
            tenant: row.tenant_id,
            display_name: row.display_name,
            addresses: row.addresses,
            mail: row.mail && self.mail().served(),
            language: row.language,
        })
    }

    /// Every address of the active account that has `address`: whoever writes from one of them is the same person.
    pub(crate) async fn addresses_beside(&self, address: &str) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar!(
            r#"SELECT lower(other.address) AS "address!"
               FROM addresses one JOIN accounts a ON a.id = one.account_id JOIN addresses other ON other.account_id = a.id
               WHERE lower(one.address) = lower($1) AND a.active"#,
            address,
        )
        .fetch_all(self.pool())
        .await?)
    }

    /// Whether one of `invited` – addresses as a message writes them – is the account's: its own, or that of a group it is
    /// a member of now. Subaddresses (`name+detail@`) are those of the address they belong to, as in mail.
    pub(crate) async fn is_named(&self, account: Uuid, invited: &[String]) -> Result<bool> {
        let invited: Vec<String> = invited.iter().map(|address| without_subaddress(address.trim())).collect();
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM addresses d
                              WHERE lower(d.address) = ANY($2)
                                AND (d.account_id = $1
                                     OR d.group_id IN (SELECT group_id FROM group_members WHERE account_id = $1)))
                      AS "named!""#,
            account,
            &invited,
        )
        .fetch_one(self.pool())
        .await?)
    }

    /// The active accounts with calendars of a tenant whose name or address contains `text` (DAV
    /// `principal-property-search`), at most `limit`. Who has no address here is found by what JMAP's principals show in
    /// its place (KPR 0003, 2): the username, else the contact address – a contact address behind either stays unseen.
    pub async fn search_principals(&self, tenant: Uuid, text: &str, limit: i64) -> Result<Vec<PrincipalInfo>> {
        let pattern = format!("%{}%", text.to_lowercase().replace(['%', '_', '\\'], ""));
        let ids = sqlx::query_scalar!(
            r#"SELECT a.id FROM accounts a
               WHERE a.tenant_id = $1 AND a.active
                 AND EXISTS (SELECT 1 FROM account_services s WHERE s.account_id = a.id AND s.service = 'calendars' AND s.state = 'on')
                 AND (lower(a.display_name) LIKE $2
                      OR (a.primary_address IS NULL AND lower(coalesce(a.username, a.email)) LIKE $2)
                      OR EXISTS (SELECT 1 FROM addresses d WHERE d.account_id = a.id AND lower(d.address) LIKE $2))
               ORDER BY a.display_name, a.id LIMIT $3"#,
            tenant,
            pattern,
            limit,
        )
        .fetch_all(self.pool())
        .await?;
        let mut principals = Vec::with_capacity(ids.len());
        for id in ids {
            principals.push(self.principal(id).await?);
        }
        Ok(principals)
    }

    /// The active account with calendars in `tenant` that has `address` – or, without an address here, is known by it: a
    /// contact address it confirmed (nobody else in the instance has it then).
    pub async fn account_by_address(&self, tenant: Uuid, address: &str) -> Result<Option<Uuid>> {
        Ok(sqlx::query_scalar!(
            "SELECT a.id FROM accounts a
             WHERE a.tenant_id = $2 AND a.active
               AND (EXISTS (SELECT 1 FROM addresses d WHERE d.account_id = a.id AND lower(d.address) = $1)
                    OR (a.primary_address IS NULL AND a.username IS NULL AND a.email_verified AND lower(a.email) = $1))
               AND EXISTS (SELECT 1 FROM account_services s WHERE s.account_id = a.id AND s.service = 'calendars' AND s.state = 'on')",
            address.to_lowercase(),
            tenant,
        )
        .fetch_optional(self.pool())
        .await?)
    }
}
