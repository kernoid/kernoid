// SPDX-License-Identifier: AGPL-3.0-or-later
//! What kernoid tells other services of a person (KPR 0023, 7.4): the sources an administrator chooses from, the same
//! for the attributes of a SAML assertion and for what is provisioned with SCIM.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Identity, IdentityError, Result};

/// The longest fixed text.
pub const MAX_FIXED: usize = 500;

/// Where a value comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    AccountId,
    /// What the account logs in with: its address, else its username, else its verified contact address.
    Login,
    Username,
    /// The primary address, or a contact address that was verified; never another.
    Email,
    DisplayName,
    GivenName,
    FamilyName,
    Language,
    /// The directory's identifier.
    ExternalId,
    /// The names of the account's groups.
    Groups,
    /// The account's roles in the application's project; none where there is no project.
    Roles,
    /// A text the administrator set.
    Fixed(String),
}

impl Source {
    /// Every source but the fixed text.
    pub const NAMED: [Self; 11] = [
        Self::AccountId,
        Self::Login,
        Self::Username,
        Self::Email,
        Self::DisplayName,
        Self::GivenName,
        Self::FamilyName,
        Self::Language,
        Self::ExternalId,
        Self::Groups,
        Self::Roles,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AccountId => "account_id",
            Self::Login => "login",
            Self::Username => "username",
            Self::Email => "email",
            Self::DisplayName => "display_name",
            Self::GivenName => "given_name",
            Self::FamilyName => "family_name",
            Self::Language => "language",
            Self::ExternalId => "external_id",
            Self::Groups => "groups",
            Self::Roles => "roles",
            Self::Fixed(_) => "fixed",
        }
    }

    /// The fixed text, if it is one.
    pub fn fixed(&self) -> Option<&str> {
        match self {
            Self::Fixed(text) => Some(text),
            _ => None,
        }
    }

    /// A source by its name; `fixed` is the text for the source of that name, and for no other.
    pub fn parse(name: &str, fixed: Option<&str>) -> Result<Self> {
        let refused = |reason: String| IdentityError::Refused(reason);
        match (name, fixed) {
            ("fixed", Some(text)) if (1..=MAX_FIXED).contains(&text.len()) && !text.chars().any(char::is_control) => {
                Ok(Self::Fixed(text.to_owned()))
            }
            ("fixed", _) => {
                Err(refused(format!("a fixed value has 1 to {MAX_FIXED} bytes without control characters")))
            }
            (_, Some(_)) => Err(refused("only the source fixed has a value of its own".into())),
            (name, None) => Self::NAMED
                .into_iter()
                .find(|source| source.as_str() == name)
                .ok_or_else(|| refused(format!("there is no source {name:?}"))),
        }
    }

    /// Whether it may have several values.
    pub fn is_list(&self) -> bool {
        matches!(self, Self::Groups | Self::Roles)
    }
}

/// A person as other services may be told of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub id: Uuid,
    pub tenant: Uuid,
    pub active: bool,
    pub login: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub display_name: String,
    pub language: Option<String>,
    pub external_id: Option<String>,
    pub groups: Vec<String>,
}

impl Person {
    /// The values of a source; empty: there is none. `roles` are those the receiver may hear of.
    pub fn values(&self, source: &Source, roles: &[String]) -> Vec<String> {
        let one =
            |value: Option<&str>| value.filter(|value| !value.is_empty()).map(str::to_owned).into_iter().collect();
        match source {
            Source::AccountId => vec![self.id.to_string()],
            Source::Login => one(self.login.as_deref()),
            Source::Username => one(self.username.as_deref()),
            Source::Email => one(self.email.as_deref()),
            Source::DisplayName => one(Some(&self.display_name)),
            Source::GivenName => one(split_name(&self.display_name).0),
            Source::FamilyName => one(Some(split_name(&self.display_name).1)),
            Source::Language => one(self.language.as_deref()),
            Source::ExternalId => one(self.external_id.as_deref()),
            Source::Groups => self.groups.clone(),
            Source::Roles => roles.to_vec(),
            Source::Fixed(text) => vec![text.clone()],
        }
    }
}

/// A display name as given name and surname: its last word, and what is before it. kernoid keeps one name only.
pub fn split_name(name: &str) -> (Option<&str>, &str) {
    let name = name.trim();
    match name.rsplit_once(char::is_whitespace) {
        Some((given, family)) => (Some(given.trim_end()), family),
        None => (None, name),
    }
}

impl Identity {
    /// The people among `accounts`, whatever their tenants, in the order of their ids. Those that are erased, and
    /// mailboxes, drives and service accounts, are not among them.
    pub async fn people(&self, accounts: &[Uuid]) -> Result<Vec<Person>> {
        let rows = sqlx::query!(
            r#"SELECT a.id, a.tenant_id, a.active, a.primary_address, a.username, a.display_name, a.language,
                      a.external_id, CASE WHEN a.email_verified THEN a.email END AS contact,
                      ARRAY(SELECT g.name FROM group_members m JOIN groups g ON g.id = m.group_id
                            WHERE m.account_id = a.id ORDER BY g.name, g.id) AS "groups!"
               FROM accounts a
               WHERE a.id = ANY($1) AND a.kind = 'person' AND a.removed_at IS NULL ORDER BY a.id"#,
            accounts,
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| Person {
                id: row.id,
                tenant: row.tenant_id,
                active: row.active,
                login: row.primary_address.clone().or_else(|| row.username.clone()).or_else(|| row.contact.clone()),
                email: row.primary_address.or(row.contact),
                username: row.username,
                display_name: row.display_name,
                language: row.language,
                external_id: row.external_id,
                groups: row.groups,
            })
            .collect())
    }

    /// One person.
    pub async fn person(&self, account: Uuid) -> Result<Person> {
        self.people(&[account]).await?.pop().ok_or(IdentityError::NotFound("the account"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_split_at_their_last_word() {
        assert_eq!(split_name("Ada Augusta  Lovelace "), (Some("Ada Augusta"), "Lovelace"));
        assert_eq!(split_name("Ada"), (None, "Ada"));
        assert_eq!(split_name(""), (None, ""));
    }

    #[test]
    fn sources_have_names() {
        for source in Source::NAMED {
            assert_eq!(Source::parse(source.as_str(), None).unwrap(), source);
            assert!(Source::parse(source.as_str(), Some("x")).is_err());
            assert_eq!(serde_json::to_value(&source).unwrap(), source.as_str());
        }
        assert_eq!(Source::parse("fixed", Some("x")).unwrap(), Source::Fixed("x".into()));
        for (name, text) in [("fixed", None), ("fixed", Some("")), ("fixed", Some("a\nb")), ("password", None)] {
            assert!(Source::parse(name, text).is_err(), "{name}");
        }
    }
}
