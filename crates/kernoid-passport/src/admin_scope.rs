// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tokens with which a service account administers (KPR 0024, 6), at the OAuth 2.0 endpoints: the scope of the client
//! credentials grant, introspection and revocation. What such a token allows is decided in
//! [`kernoid_accounts::admin_token`] and [`kernoid_accounts::role`], from the account's roles at every request.

use std::collections::BTreeSet;

use kernoid_accounts::{
    IdentityError, InstanceInfo, admin_token,
    role::{Permission, Restriction},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{Oidc, OidcError, Result, TENANT_CLAIM, TokenResponse};

/// The scope that asks for a token to administer with.
pub const ADMIN_SCOPE: &str = "urn:kernoid:admin";
/// Restricts the token to one tenant: `urn:kernoid:admin:tenant:<id>`, at most once.
pub const ADMIN_TENANT_SCOPE: &str = "urn:kernoid:admin:tenant:";
/// Restricts the token to permissions: `urn:kernoid:admin:permission:<name>`, once for each.
pub const ADMIN_PERMISSION_SCOPE: &str = "urn:kernoid:admin:permission:";

/// What a scope asks for, if it asks to administer. Anything it does not know is refused, never ignored: a
/// restriction misspelt must not give an unrestricted token.
pub(crate) fn restriction(scope: Option<&str>) -> Result<Option<Restriction>> {
    let scopes: Vec<&str> = scope.unwrap_or_default().split_whitespace().collect();
    if !scopes.iter().any(|scope| scope.starts_with(ADMIN_SCOPE)) {
        return Ok(None);
    }
    let mut administers = false;
    let mut restriction = Restriction::default();
    let mut permissions = BTreeSet::new();
    for scope in scopes {
        if scope == ADMIN_SCOPE && !administers {
            administers = true;
        } else if let Some(tenant) = scope.strip_prefix(ADMIN_TENANT_SCOPE)
            && restriction.tenant.is_none()
        {
            restriction.tenant = Some(Uuid::parse_str(tenant).map_err(|_| OidcError::InvalidScope)?);
        } else if let Some(name) = scope.strip_prefix(ADMIN_PERMISSION_SCOPE) {
            permissions.insert(name.parse::<Permission>().map_err(|_| OidcError::InvalidScope)?);
        } else {
            return Err(OidcError::InvalidScope);
        }
    }
    if !administers {
        return Err(OidcError::InvalidScope);
    }
    restriction.permissions = (!permissions.is_empty()).then_some(permissions);
    Ok(Some(restriction))
}

/// The scope a restriction stands for, in one form.
fn scope(restriction: &Restriction) -> String {
    let mut scope = ADMIN_SCOPE.to_owned();
    if let Some(tenant) = restriction.tenant {
        scope.push_str(&format!(" {ADMIN_TENANT_SCOPE}{tenant}"));
    }
    for permission in restriction.permissions.iter().flatten() {
        scope.push_str(&format!(" {ADMIN_PERMISSION_SCOPE}{permission}"));
    }
    scope
}

impl Oidc {
    pub(crate) async fn admin_credentials(
        &self,
        instance: &InstanceInfo,
        client_id: &str,
        secret: &str,
        restriction: Restriction,
    ) -> Result<TokenResponse> {
        let scope = scope(&restriction);
        let issued = match self.identity.issue_admin_token(instance.id, client_id, secret, restriction).await {
            Ok(issued) => issued,
            Err(IdentityError::InvalidCredentials) => return Err(OidcError::InvalidClient),
            Err(IdentityError::Refused(reason)) => return Err(OidcError::InvalidGrant(reason)),
            // A tenant the account may not know of, and one that does not exist, look alike.
            Err(IdentityError::NotFound(_)) => return Err(OidcError::InvalidScope),
            Err(error) => return Err(error.into()),
        };
        Ok(TokenResponse {
            access_token: issued.token,
            token_type: "Bearer",
            expires_in: issued.expires_in.as_secs(),
            id_token: None,
            refresh_token: None,
            scope,
        })
    }

    /// The service account a caller of the introspection and revocation endpoints is, if it says it is one – by a
    /// secret of a service account; an application's never starts like one.
    pub(crate) async fn service_caller(
        &self,
        instance: &InstanceInfo,
        client_id: &str,
        secret: Option<&str>,
    ) -> Result<Option<Uuid>> {
        let Some(secret) = secret.filter(|secret| secret.starts_with(kernoid_accounts::service::SECRET_PREFIX)) else {
            return Ok(None);
        };
        match self.identity.authenticate_service(instance.id, client_id, secret).await {
            Ok(principal) => Ok(Some(principal.account)),
            Err(IdentityError::InvalidCredentials) => Err(OidcError::InvalidClient),
            Err(error) => Err(error.into()),
        }
    }

    /// Introspection of a token to administer, by the service account it was issued to; any other is inactive.
    pub(crate) async fn introspect_admin(&self, instance: &InstanceInfo, caller: Uuid, token: &str) -> Result<Value> {
        let Some(token) = self.identity.admin_token(instance.id, token).await?.filter(|token| token.account == caller)
        else {
            return Ok(json!({ "active": false }));
        };
        let issuer = self.issuer(&instance.primary_domain);
        let mut answer = json!({
            "active": true,
            "scope": scope(&token.restriction),
            "client_id": token.account.to_string(),
            "sub": token.account.to_string(),
            "aud": issuer,
            "iss": issuer,
            "iat": token.issued_at.as_second(),
            "exp": token.expires_at.as_second(),
            "token_type": "Bearer",
        });
        answer[TENANT_CLAIM] = Value::String(token.tenant.to_string());
        Ok(answer)
    }
}

/// Whether a token was issued to administer: such a token is never taken for another kind.
pub fn is_admin_token(token: &str) -> bool {
    token.starts_with(admin_token::PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_restrict_or_are_refused() {
        let tenant = Uuid::now_v7();
        assert_eq!(restriction(Some("urn:kernoid:project:id:x")).unwrap(), None);
        assert_eq!(restriction(None).unwrap(), None);
        assert_eq!(restriction(Some(ADMIN_SCOPE)).unwrap(), Some(Restriction::default()));
        let full = format!("{ADMIN_SCOPE} {ADMIN_TENANT_SCOPE}{tenant} {ADMIN_PERMISSION_SCOPE}accounts.manage");
        let asked = restriction(Some(&full)).unwrap().unwrap();
        assert_eq!(asked.tenant, Some(tenant));
        assert_eq!(asked.permissions, Some([Permission::AccountsManage].into()));
        assert_eq!(scope(&asked), full);
        for refused in [
            // The restriction without the scope, a project beside it, unknown names, two tenants, a trailing word.
            format!("{ADMIN_TENANT_SCOPE}{tenant}"),
            format!("{ADMIN_SCOPE} urn:kernoid:project:id:{tenant}"),
            format!("{ADMIN_SCOPE} openid"),
            format!("{ADMIN_SCOPE} {ADMIN_PERMISSION_SCOPE}everything"),
            format!("{ADMIN_SCOPE} {ADMIN_TENANT_SCOPE}all"),
            format!("{ADMIN_SCOPE} {ADMIN_TENANT_SCOPE}{tenant} {ADMIN_TENANT_SCOPE}{tenant}"),
            format!("{ADMIN_SCOPE} {ADMIN_SCOPE}"),
            "urn:kernoid:administrator".to_owned(),
        ] {
            assert!(matches!(restriction(Some(&refused)), Err(OidcError::InvalidScope)), "{refused}");
        }
    }
}
