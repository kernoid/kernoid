// SPDX-License-Identifier: AGPL-3.0-or-later
//! The policies in force (KPR 0027): what the operator, a tenant and a place of it set, read from `policies` and put
//! together by `kernoid_core::policy` – for every crate that keeps to them. Setting them is kernoid-accounts'.

use std::{collections::BTreeMap, fmt, str::FromStr};

use kernoid_core::policy::{Declaration, Effective, Level, Setting, kernoid, links::LinkPolicy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgExecutor;
use uuid::Uuid;

/// A part of a tenant with settings of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Place {
    /// The files of an account or a drive.
    Store(Uuid),
    /// A space the tenant's relay keeps.
    Space(Uuid),
}

impl Place {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Store(_) => "store",
            Self::Space(_) => "space",
        }
    }

    pub fn id(self) -> Uuid {
        match self {
            Self::Store(id) | Self::Space(id) => id,
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.kind(), self.id())
    }
}

impl FromStr for Place {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || "a place is store:<id> or space:<id>".to_owned();
        let (kind, id) = text.split_once(':').ok_or_else(wrong)?;
        let id = Uuid::parse_str(id).map_err(|_| wrong())?;
        match kind {
            "store" => Ok(Self::Store(id)),
            "space" => Ok(Self::Space(id)),
            _ => Err(wrong()),
        }
    }
}

/// What the levels set that bound one place, one tenant or the instance itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policies(BTreeMap<String, Vec<(Level, Value)>>);

/// A row of `policies`.
struct Set {
    policy: String,
    value: Value,
    tenant: bool,
    place: bool,
}

impl FromIterator<Set> for Policies {
    fn from_iter<T: IntoIterator<Item = Set>>(rows: T) -> Self {
        let mut policies = Self::default();
        for row in rows {
            let level = match (row.tenant, row.place) {
                (false, _) => Level::Operator,
                (true, false) => Level::Tenant,
                (true, true) => Level::Place,
            };
            policies.put(row.policy, level, row.value);
        }
        policies
    }
}

impl Policies {
    /// What holds in `instance` – for `tenant`, and there at `place`.
    pub async fn load(
        executor: impl PgExecutor<'_>,
        instance: Uuid,
        tenant: Option<Uuid>,
        place: Option<Place>,
    ) -> sqlx::Result<Self> {
        let rows = sqlx::query_as!(
            Set,
            r#"SELECT policy, value, tenant_id IS NOT NULL AS "tenant!", place_id IS NOT NULL AS "place!" FROM policies
               WHERE instance_id = $1 AND (tenant_id IS NULL OR tenant_id = $2)
                 AND (place_id IS NULL OR (place_kind = $3 AND place_id = $4))"#,
            instance,
            tenant,
            place.map(Place::kind),
            place.map(Place::id),
        )
        .fetch_all(executor)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// What holds for a tenant, and there at `place`.
    pub async fn of_tenant(executor: impl PgExecutor<'_>, tenant: Uuid, place: Option<Place>) -> sqlx::Result<Self> {
        let rows = sqlx::query_as!(
            Set,
            r#"SELECT p.policy, p.value, p.tenant_id IS NOT NULL AS "tenant!", p.place_id IS NOT NULL AS "place!"
               FROM tenants t JOIN policies p ON p.instance_id = t.instance_id
               WHERE t.id = $1 AND (p.tenant_id IS NULL OR p.tenant_id = t.id)
                 AND (p.place_id IS NULL OR (p.place_kind = $2 AND p.place_id = $3))"#,
            tenant,
            place.map(Place::kind),
            place.map(Place::id),
        )
        .fetch_all(executor)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// What holds for the files of an account or a drive.
    pub async fn of_store(executor: impl PgExecutor<'_>, account: Uuid) -> sqlx::Result<Self> {
        let rows = sqlx::query_as!(
            Set,
            r#"SELECT p.policy, p.value, p.tenant_id IS NOT NULL AS "tenant!", p.place_id IS NOT NULL AS "place!"
               FROM accounts a JOIN tenants t ON t.id = a.tenant_id JOIN policies p ON p.instance_id = t.instance_id
               WHERE a.id = $1 AND (p.tenant_id IS NULL OR p.tenant_id = t.id)
                 AND (p.place_id IS NULL OR (p.place_kind = 'store' AND p.place_id = a.id))"#,
            account,
        )
        .fetch_all(executor)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// Takes in what a level set, in place of what it had set.
    pub fn put(&mut self, policy: String, level: Level, value: Value) {
        let set = self.0.entry(policy).or_default();
        set.retain(|(of, _)| *of != level);
        set.push((level, value));
    }

    /// Takes out what a level set.
    pub fn take(&mut self, policy: &str, level: Level) {
        if let Some(set) = self.0.get_mut(policy) {
            set.retain(|(of, _)| *of != level);
        }
    }

    /// What `level` set itself.
    pub fn at(&self, policy: &str, level: Level) -> Option<&Value> {
        self.0.get(policy)?.iter().find(|(of, _)| *of == level).map(|(_, value)| value)
    }

    /// What the levels set for a policy. A value its declaration does not read – a program declared it anew – counts as
    /// not set.
    pub fn settings(&self, declaration: &Declaration) -> Vec<(Level, Setting)> {
        let set = self.0.get(&declaration.name).map(Vec::as_slice).unwrap_or_default();
        let settings = set.iter().filter_map(|(level, value)| match declaration.kind.read(value) {
            Ok(setting) => Some((*level, setting)),
            Err(error) => {
                tracing::warn!(policy = declaration.name, %level, %error, "a setting is not read");
                None
            }
        });
        settings.collect()
    }

    /// What holds for a policy.
    pub fn of(&self, declaration: &Declaration) -> Effective {
        declaration.resolve(&self.settings(declaration))
    }

    /// What holds for one of kernoid's own policies ([`kernoid::names`]).
    ///
    /// # Panics
    ///
    /// If kernoid declares none of this name.
    pub fn get(&self, name: &str) -> Effective {
        self.of(kernoid::declaration(name).expect("one of kernoid's own policies"))
    }

    /// Whether a yes-or-no policy of kernoid's is at yes.
    pub fn is(&self, name: &str) -> bool {
        self.get(name).value.flag()
    }

    /// What links may do.
    pub fn links(&self) -> LinkPolicy {
        LinkPolicy::from_effective(|name| self.get(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_written_and_read() {
        let id = Uuid::from_u128(7);
        for place in [Place::Store(id), Place::Space(id)] {
            assert_eq!(place.to_string().parse(), Ok(place));
            let json = serde_json::to_value(place).unwrap();
            assert_eq!(serde_json::from_value::<Place>(json).unwrap(), place);
        }
        assert!("store".parse::<Place>().is_err() && "drive:7".parse::<Place>().is_err());
    }

    #[test]
    fn what_is_set_bounds_what_holds() {
        let mut policies = Policies::default();
        assert!(policies.links().allowed && policies.links().max_days.is_none());
        policies.put("links.max_days".into(), Level::Operator, 30.into());
        policies.put("links.max_days".into(), Level::Place, 7.into());
        policies.put("links.allowed".into(), Level::Tenant, "nonsense".into());
        assert_eq!(policies.links().max_days, Some(7));
        assert!(policies.links().allowed, "what is not read is not set");
        policies.take("links.max_days", Level::Place);
        assert_eq!(policies.links().max_days, Some(30));
        assert_eq!(policies.at("links.max_days", Level::Operator), Some(&30.into()));
    }
}
