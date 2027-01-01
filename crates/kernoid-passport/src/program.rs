// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a program may read of its own project (KPR 0001, 7.9): who holds which role in it, with the token of a service
//! account to which the project's role [`ACCESS_READ_ROLE`] was given. The project is the token's, never named in the
//! request, and the accounts are those of the service account's tenant.

use kernoid_accounts::{
    InstanceInfo,
    page::{Page, Paged},
    project::{ACCESS_EMAIL_ROLE, ACCESS_READ_ROLE, ProjectMember},
};

use crate::{Oidc, OidcError, Result};

impl Oidc {
    /// A page of the accounts that hold roles in the project of a service account's token. `None`: the token is valid,
    /// but the role that allows it was not given to the account itself. Both are looked up at every call.
    pub async fn program_access(
        &self,
        instance: &InstanceInfo,
        token: &str,
        page: &Page,
    ) -> Result<Option<Paged<ProjectMember>>> {
        let token = self.verify_service_token(instance, token).await?;
        // Not through a group: whoever adds a program to a group would let it read without saying so.
        let held = self.identity.own_project_roles(token.project, token.account).await.map_err(OidcError::from)?;
        if !held.contains(ACCESS_READ_ROLE) {
            return Ok(None);
        }
        let emails = held.contains(ACCESS_EMAIL_ROLE);
        Ok(Some(self.identity.project_members(token.project, token.tenant, emails, page).await?))
    }
}
