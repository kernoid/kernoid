// SPDX-License-Identifier: AGPL-3.0-or-later
//! kernoid's `FileLink/get` and `FileLink/set` (KPR 0005, 11.3): links to nodes, for people without an account.

use jiff::Timestamp;
use kernoid_accounts::{Identity, IdentityError, file_link::LinkRights};
use kernoid_core::policy::links::Closed;
use kernoid_files::{Rights, View};
use serde_json::{Value, json};
use uuid::Uuid;

use super::utc;
use crate::{
    method::{Object, Set, SetError},
    request::{Context, MethodError, MethodResult},
};

impl Context<'_> {
    fn links(&self) -> Result<Identity, MethodError> {
        self.jmap.identity.clone().ok_or_else(|| MethodError::new("unknownMethod", "no links here"))
    }

    /// The links to nodes the caller may share – all of them, those of `nodeId`, or those of `ids`. Tokens are shown
    /// only when a link is made. `rules` says what the administration allows links here (KPR 0027, 5.1), for whoever
    /// makes one.
    pub async fn file_link_get(&self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let node = match args.get("nodeId") {
            Some(Value::String(id)) => Some(self.id(id).ok_or_else(|| MethodError::invalid("no such node"))?),
            _ => None,
        };
        let view = files.view(access).await?;
        let identity = self.links()?;
        let rules = Box::pin(identity.link_policies(owner)).await.map_err(MethodError::server_fail)?.links();
        let mut links = identity.file_links(owner, node).await.map_err(MethodError::server_fail)?;
        links.retain(|link| view.rights(link.node).contains(Rights::SHARE));
        let found = self.get(&args)?.choose(
            &links,
            |link| link.id.to_string(),
            |link| {
                json!({
                    "id": link.id.to_string(),
                    "nodeId": link.node.to_string(),
                    "expires": link.expires_at.map_or(Value::Null, utc),
                    "hasPassword": link.password,
                    "mayRead": link.rights.read,
                    "mayAdd": link.rights.add,
                    "mayDownload": link.rights.download,
                    "created": utc(link.created_at),
                    // By the rules in force (KPR 0027, 5.1): whether it opens, and until when.
                    "open": link.now.is_ok(),
                    "closedBy": link.now.err().and_then(Closed::policy),
                    "ends": link.now.ok().and_then(|now| now.expires).map_or(Value::Null, |ends| {
                        Timestamp::from_second(ends).map_or(Value::Null, utc)
                    }),
                })
            },
        );
        let rules = json!({
            "allowed": rules.allowed, "expiryRequired": rules.expiry_required, "maxDays": rules.max_days,
            "passwordRequired": rules.password_required, "mayDownload": rules.download, "mayAdd": rules.drop_box,
        });
        found.stateless("FileLink/get", owner).map(|mut answers| {
            for (_, answer) in &mut answers {
                answer["rules"] = rules.clone();
            }
            answers
        })
    }

    /// Makes links (`nodeId`, `mayRead`, `mayDownload`, `mayAdd`, `expires`, `password`) to nodes the caller may share – never letting
    /// people do more than the caller may – each created link answers its `id` and its `token`, shown this once – and
    /// destroys them. Links are not updated.
    pub async fn file_link_set(&mut self, args: Object) -> MethodResult {
        let (owner, files, access) = self.file_store(&args).await?;
        let identity = self.links()?;
        let who = format!("account:{}", self.caller.account);
        let view = files.view(access).await?;
        let mut set = Set::stateless(&args, owner)?;
        for (creation, object) in set.creates() {
            let result = self.add_link(&identity, owner, &view, &object, &who).await;
            set.created(&mut self.created, creation, result);
        }
        set.refuse_updates(&SetError::forbidden("links are made anew, not changed"));
        let destroys = set.destroys();
        if !destroys.is_empty() {
            let links = identity.file_links(owner, None).await.map_err(MethodError::server_fail)?;
            for id in destroys {
                let result = async {
                    let link = self.id(&id).and_then(|id| links.iter().find(|link| link.id == id));
                    let link = link.ok_or_else(SetError::not_found)?;
                    if !view.rights(link.node).contains(Rights::SHARE) {
                        return Err(SetError::forbidden("removing a link needs mayShare"));
                    }
                    identity.remove_file_link(owner, link.id, &who).await.map_err(|_| SetError::not_found())
                };
                let result = result.await;
                set.destroyed(id, result);
            }
        }
        set.finish_stateless("FileLink/set")
    }

    async fn add_link(
        &self,
        identity: &Identity,
        owner: Uuid,
        view: &View,
        object: &Object,
        who: &str,
    ) -> Result<Value, SetError> {
        SetError::only(object, &["nodeId", "mayRead", "mayDownload", "mayAdd", "expires", "password"])?;
        let node = object
            .get("nodeId")
            .and_then(Value::as_str)
            .and_then(|id| self.id(id))
            .ok_or_else(|| SetError::invalid("nodeId names a node"))?;
        if !view.rights(node).contains(Rights::SHARE) {
            return Err(SetError::forbidden("a link needs mayShare"));
        }
        let flag = |name: &str, default: bool| match object.get(name) {
            None => Ok(default),
            Some(Value::Bool(value)) => Ok(*value),
            Some(_) => Err(SetError::invalid(format!("{name} is a boolean"))),
        };
        // Who does not say gets what the rules allow.
        let download = match object.get("mayDownload") {
            None => {
                Box::pin(identity.link_policies(owner))
                    .await
                    .map_err(|error| SetError::internal(&error))?
                    .links()
                    .download
            }
            Some(_) => flag("mayDownload", true)?,
        };
        let rights = LinkRights { read: flag("mayRead", true)?, download, add: flag("mayAdd", false)? };
        if rights.read && !view.rights(node).contains(Rights::READ) {
            return Err(SetError::forbidden("a link that reads needs mayRead"));
        }
        if rights.add && !view.rights(node).contains(Rights::ADD) {
            return Err(SetError::forbidden("a link that adds needs mayAddChildren"));
        }
        let expires = match object.get("expires") {
            None | Some(Value::Null) => None,
            Some(date) => {
                Some(super::parse_date(date).ok_or_else(|| SetError::invalid("expires is a UTCDate or null"))?)
            }
        };
        let password = match object.get("password") {
            None | Some(Value::Null) => None,
            Some(Value::String(password)) => Some(password.as_str()),
            Some(_) => return Err(SetError::invalid("password is a string or null")),
        };
        let (id, token) =
            identity.add_file_link(owner, node, rights, expires, password, who).await.map_err(|error| match error {
                IdentityError::NotFound(_) => SetError::invalid("nodeId names a node"),
                IdentityError::Refused(reason) => SetError::invalid(reason),
                IdentityError::Policy { policy, origin, message } => SetError::policy(&policy, origin, &message),
                other => SetError::internal(&other),
            })?;
        Ok(json!({ "id": id.to_string(), "token": token }))
    }
}
