// SPDX-License-Identifier: MIT
//! The bridge to kernoid's identity (KPR 0016, 11): a logged-in account's tenant and project roles as tuples given for
//! one question – never copied into a store.
//!
//! For an account `<id>` of tenant `<tenant>` with role `<role>` in project `<project>`:
//!
//! - `kernoid_role:<project>/<role>#holder@user:<id>`
//! - `kernoid_tenant:<tenant>#member@user:<id>`
//!
//! A schema that uses them defines the two types (the user's type is the program's):
//!
//! ```text
//! type kernoid_role { relation holder: user }
//! type kernoid_tenant { relation member: user }
//! type repo { relation reader: user | kernoid_role#holder }
//! ```
//!
//! and writes `repo:x#reader@kernoid_role:<project>/<role>#holder` once. The values come only from a verified token
//! or a session the program holds – kernoid-auth's `Principal` (`subject`, `tenant`, `roles`) –, never from a
//! request's body; each tuple names the token's issuer and time, and so does a proof that uses one. (The kit cannot
//! depend on kernoid-auth, a server crate: the program passes the principal's values.)

use kernoid_base::ParseError;

use crate::{
    model::{Actor, Context, Object, Stored, Subject, Tuple},
    time::Timestamp,
};

/// The type of project roles.
pub const ROLE_TYPE: &str = "kernoid_role";
/// The relation of a role's holders.
pub const ROLE_RELATION: &str = "holder";
/// The type of tenants.
pub const TENANT_TYPE: &str = "kernoid_tenant";
/// The relation of a tenant's members.
pub const TENANT_RELATION: &str = "member";

/// What a verified login says about an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal<'a> {
    /// The program's type of users, e.g. `user`.
    pub user_type: &'a str,
    /// The account's id.
    pub subject: &'a str,
    /// The account's tenant.
    pub tenant: Option<&'a str>,
    /// The project the roles are of.
    pub project: &'a str,
    /// Its roles in the project.
    pub roles: &'a [&'a str],
    /// Who issued the token or session.
    pub issuer: &'a str,
    /// When.
    pub issued: Timestamp,
}

/// The contextual tuples of a principal, for [`crate::WithContext`].
pub fn contextual(principal: &Principal<'_>) -> Result<Vec<Stored>, ParseError> {
    let user = Subject::Object(Object::new(principal.user_type, principal.subject)?);
    let context = Context { issuer: principal.issuer.to_owned(), issued: principal.issued };
    let stored = |object: Object, relation: &str| -> Result<Stored, ParseError> {
        Ok(Stored {
            tuple: Tuple::new(object, relation.parse()?, user.clone()),
            added: None,
            removed: None,
            granted_by: Actor::System,
            signed: None,
            context: Some(context.clone()),
        })
    };
    let mut out = Vec::new();
    for role in principal.roles {
        out.push(stored(Object::new(ROLE_TYPE, &format!("{}/{role}", principal.project))?, ROLE_RELATION)?);
    }
    if let Some(tenant) = principal.tenant {
        out.push(stored(Object::new(TENANT_TYPE, tenant)?, TENANT_RELATION)?);
    }
    Ok(out)
}
