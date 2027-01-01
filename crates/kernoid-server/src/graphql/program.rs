// SPDX-License-Identifier: AGPL-3.0-or-later
//! What a program reads of its own project in GraphQL – the same checks as `crate::program`'s route.

use async_graphql::{Context, Object};

use super::{instance, notify::ProgramToken, paged};
use crate::{
    AppState,
    admin::List,
    program::{ProgramMemberView, members},
};

#[derive(Debug, Default)]
pub struct ProgramQuery;

#[Object]
impl ProgramQuery {
    /// Who holds which role in the program's own project (a service account's token for the project; needs the project
    /// role `kernoid.access.read`, for people's addresses `kernoid.access.email`, given to the service account itself).
    async fn program_access(
        &self,
        context: &Context<'_>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> async_graphql::Result<List<ProgramMemberView>> {
        let page = paged(limit, cursor.as_deref())?;
        let state = context.data::<AppState>()?;
        let token = context.data_opt::<ProgramToken>().and_then(|token| token.0.as_deref());
        Ok(List::of(members(state, &instance(context)?, token, &page).await?))
    }
}
