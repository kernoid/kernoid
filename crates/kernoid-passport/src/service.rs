// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tokens of service accounts (KPR 0023, 5): OAuth 2.0's client credentials grant (RFC 6749, 4.4) for one project,
//! answered with an access token alone – a JWT (RFC 9068) whose audience is the project and its applications, so that
//! a program checking tokens with kernoid-auth takes it as for itself. kernoid's own uses check it with
//! [`Oidc::verify_service_token`], which looks the account and its roles up again.

use std::collections::BTreeSet;

use jiff::Timestamp;
use kernoid_accounts::{IdentityError, InstanceInfo};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::{
    Oidc, OidcError, ROLES_CLAIM, Result, TENANT_CLAIM, TokenRequest, TokenResponse, jwt, lifetime, random_secret,
};

/// The scope that names the project a service account's token is for: `urn:kernoid:project:id:<project>`.
pub const PROJECT_SCOPE: &str = "urn:kernoid:project:id:";
/// The claim of a service account's token that names its project.
pub const PROJECT_CLAIM: &str = kernoid_auth::relying::KERNOID_PROJECT_CLAIM;
/// The grant type.
pub const CLIENT_CREDENTIALS: &str = "client_credentials";

/// A service account's token, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceToken {
    pub account: Uuid,
    pub tenant: Uuid,
    pub project: Uuid,
    /// The account's roles in the project, as they are now.
    pub roles: BTreeSet<String>,
}

impl ServiceToken {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.contains(role)
    }
}

fn invalid_token() -> OidcError {
    OidcError::InvalidGrant("the token is not valid".into())
}

fn project_of(scope: Option<&str>) -> Result<Uuid> {
    let scope = scope.ok_or_else(|| OidcError::InvalidRequest(format!("scope {PROJECT_SCOPE}<project> is missing")))?;
    let mut projects = scope.split_whitespace().map(|scope| scope.strip_prefix(PROJECT_SCOPE));
    match (projects.next(), projects.next()) {
        (Some(Some(project)), None) => Uuid::parse_str(project).map_err(|_| OidcError::InvalidScope),
        _ => Err(OidcError::InvalidScope),
    }
}

impl Oidc {
    /// The token endpoint's client credentials grant: a service account's id and secret for a token of one project.
    pub(crate) async fn client_credentials(
        &self,
        instance: &InstanceInfo,
        request: &TokenRequest,
    ) -> Result<TokenResponse> {
        let client_id = request.client_id.as_deref().ok_or(OidcError::InvalidClient)?;
        let secret = request.client_secret.as_deref().ok_or(OidcError::InvalidClient)?;
        if let Some(restriction) = crate::admin_scope::restriction(request.scope.as_deref())? {
            return self.admin_credentials(instance, client_id, secret, restriction).await;
        }
        let principal = match self.identity.authenticate_service(instance.id, client_id, secret).await {
            Ok(principal) => principal,
            Err(IdentityError::InvalidCredentials) => return Err(OidcError::InvalidClient),
            Err(error) => return Err(error.into()),
        };
        let project = project_of(request.scope.as_deref())?;
        let roles = self.service_roles(principal.tenant, principal.account, project).await?;
        let info = self.identity.project(project).await?;

        let applications =
            sqlx::query_scalar!("SELECT id FROM applications WHERE project_id = $1 AND active ORDER BY id", project)
                .fetch_all(self.pool())
                .await
                .map_err(crate::internal)?;
        let mut audience = vec![Value::String(project.to_string())];
        audience.extend(applications.into_iter().map(|id| Value::String(id.to_string())));
        let scope = format!("{PROJECT_SCOPE}{project}");
        let now = Timestamp::now().as_second();
        let mut claims = json!({
            "iss": self.issuer(&instance.primary_domain),
            "sub": principal.account.to_string(),
            "client_id": principal.account.to_string(),
            "aud": audience,
            "iat": now,
            "exp": now + lifetime::ACCESS_TOKEN.as_secs() as i64,
            "jti": random_secret("")?,
            "scope": scope,
        });
        claims[TENANT_CLAIM] = Value::String(principal.tenant.to_string());
        claims[PROJECT_CLAIM] = Value::String(info.id.to_string());
        claims[ROLES_CLAIM] = self.service_roles_claim(principal.tenant, &roles).await?;
        let (kid, key) = self.signer(instance.id).await?;
        Ok(TokenResponse {
            access_token: jwt::sign_typed(&key, &kid, "at+jwt", &claims)?,
            token_type: "Bearer",
            expires_in: lifetime::ACCESS_TOKEN.as_secs(),
            id_token: None,
            refresh_token: None,
            scope,
        })
    }

    /// The roles of a service account in a project it may use: the project is its tenant's or granted to it, and a
    /// project that checks roles wants one.
    async fn service_roles(&self, tenant: Uuid, account: Uuid, project: Uuid) -> Result<BTreeSet<String>> {
        if self.identity.project_access(tenant, project).await.is_err() {
            return Err(OidcError::InvalidScope);
        }
        let info = self.identity.project(project).await?;
        let roles = self.identity.account_project_roles(project, account).await?;
        if info.role_check && roles.is_empty() {
            return Err(OidcError::InvalidGrant("the account has no role in the project".into()));
        }
        Ok(roles)
    }

    /// Introspection of a service account's token for a project, for a caller `related` to it: the account and its
    /// roles as they are now. `None` if it is no such token or not the caller's business.
    pub(crate) async fn introspect_service(
        &self,
        instance: &InstanceInfo,
        token: &str,
        related: impl Fn(&ServiceToken) -> bool,
    ) -> Result<Option<Value>> {
        let Some(claims) = self.service_claims(instance, token).await? else { return Ok(None) };
        let found = match self.service_of(&claims).await {
            Ok(found) if related(&found) => found,
            Ok(_) | Err(OidcError::InvalidGrant(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut answer = json!({ "active": true, "token_type": "Bearer" });
        for claim in ["iss", "sub", "client_id", "aud", "iat", "exp", "jti", "scope", TENANT_CLAIM, PROJECT_CLAIM] {
            answer[claim] = claims[claim].clone();
        }
        answer[ROLES_CLAIM] = self.service_roles_claim(found.tenant, &found.roles).await?;
        Ok(Some(answer))
    }

    /// kernoid's claim with the roles of a service account.
    async fn service_roles_claim(&self, tenant: Uuid, roles: &BTreeSet<String>) -> Result<Value> {
        let name = sqlx::query_scalar!("SELECT name FROM tenants WHERE id = $1", tenant)
            .fetch_one(self.pool())
            .await
            .map_err(crate::internal)?;
        Ok(roles.iter().map(|role| (role.clone(), json!({ tenant.to_string(): name }))).collect::<Map<_, _>>().into())
    }

    /// A service account's token of this instance: signed by one of its keys, an access token, not expired, its
    /// account an active service account that may still use the project – with the roles it holds now.
    pub async fn verify_service_token(&self, instance: &InstanceInfo, token: &str) -> Result<ServiceToken> {
        match self.service_claims(instance, token).await? {
            Some(claims) => {
                let token = self.service_of(&claims).await?;
                kernoid_accounts::recognised::mark();
                Ok(token)
            }
            None => Err(invalid_token()),
        }
    }

    /// The claims of an access token this instance signed that has not expired.
    async fn service_claims(&self, instance: &InstanceInfo, token: &str) -> Result<Option<Value>> {
        let Some(kid) = jwt::key_id(token) else { return Ok(None) };
        let Some(jwk) = sqlx::query_scalar!(
            "SELECT public_jwk FROM signing_keys WHERE instance_id = $1 AND kid = $2",
            instance.id,
            kid,
        )
        .fetch_optional(self.pool())
        .await
        .map_err(crate::internal)?
        else {
            return Ok(None);
        };
        let Some(claims) = jwt::verify_typed(&jwk, token, "at+jwt") else { return Ok(None) };
        let issuer = self.issuer(&instance.primary_domain);
        let valid = jwt::check_own(&claims, &issuer, jwt::Expiry::Checked, Timestamp::now().as_second());
        Ok(valid.then_some(claims))
    }

    /// Whom the claims of such a token name: an active service account that may still use the project.
    async fn service_of(&self, claims: &Value) -> Result<ServiceToken> {
        let invalid = invalid_token;
        let uuid = |name: &str| claims[name].as_str().and_then(|value| Uuid::parse_str(value).ok());
        let (Some(account), Some(project)) = (uuid("sub"), uuid(PROJECT_CLAIM)) else { return Err(invalid()) };
        if uuid("client_id") != Some(account) {
            return Err(invalid());
        }
        let tenant = self.identity.active_service(account).await?.ok_or_else(invalid)?;
        let roles = match self.service_roles(tenant, account, project).await {
            Ok(roles) => roles,
            Err(OidcError::InvalidScope | OidcError::InvalidGrant(_)) => return Err(invalid()),
            Err(error) => return Err(error),
        };
        Ok(ServiceToken { account, tenant, project, roles })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_project_per_token() {
        let project = Uuid::now_v7();
        assert_eq!(project_of(Some(&format!("{PROJECT_SCOPE}{project}"))).unwrap(), project);
        assert!(project_of(None).is_err());
        assert!(project_of(Some("openid")).is_err());
        assert!(project_of(Some(&format!("{PROJECT_SCOPE}{project} {PROJECT_SCOPE}{project}"))).is_err());
        assert!(project_of(Some(&format!("{PROJECT_SCOPE}{project} openid"))).is_err());
        assert!(project_of(Some(&format!("{PROJECT_SCOPE}not-a-uuid"))).is_err());
    }
}
