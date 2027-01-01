// SPDX-License-Identifier: AGPL-3.0-or-later
//! One-time links to set a password. Two ways lead to one:
//!
//! - **Issued** (KPR 0001, 3.1): the operator makes one – the first administrator's comes from
//!   [`bootstrap`](crate::bootstrap) – or an administrator has one sent to the account's confirmed contact address. Good
//!   for 24 hours.
//! - **Requested** (KPR 0003, 14): somebody at the login page names the account, and its confirmed contact address
//!   receives the link. Good for half an hour. Off until the tenant switches it on (`tenant.login_policy_set`), because
//!   from then on whoever reads that mailbox can set the password. Asking tells nothing: whatever the name, the answer is
//!   the same and comes before anything is looked up; the caller runs [`Identity::request_password_link`] after
//!   answering. Only accounts of people that have a password already get one, so it adds no new way in.
//!
//! No link is sent to an address whose mail the account itself reads in kernoid – its own addresses, lists it is on,
//! mailboxes shared with it: an app that may read the account's mail would set its password.
//!
//! An account has at most one of each; a new one takes the place of the earlier one of its kind, so that asking, which
//! anybody can do, ends no issued link. Every link ends with a change of the password or the contact address and when
//! the account is deactivated. Using one logs nobody in: every session of the account ends, and a second factor stays
//! and is asked for at the next login.

use std::net::IpAddr;

use jiff::{SignedDuration, Timestamp};
use jiff_sqlx::ToSqlx;
use kernoid_store::events::{Error, Event, InlineFuture, inline};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Identity, IdentityError, Result,
    account::{Account, AccountEvent, AccountInfo, Keep, address_error, existing, project, with_login},
    role::Admin,
    throttle::{Outcome, address_key, name_key},
    token::{self, Token},
};

/// The prefix of a link's token, so that a leaked one is recognised.
pub const LINK_PREFIX: &str = "kpl1.";
/// How long an issued link is good for.
pub const LIFETIME: SignedDuration = SignedDuration::from_hours(24);
/// How long a requested one is.
pub const REQUESTED_LIFETIME: SignedDuration = SignedDuration::from_mins(30);
/// Wrong tokens – and, counted apart, requests – from one client address within the failure window (KPR 0003, 11).
const PER_ADDRESS: i32 = 10;
/// Links sent for one account within the failure window; more are asked for in vain.
const PER_ACCOUNT: i32 = 3;
/// Who the event of a password set through a link names.
pub const CREATOR: &str = "password-link";

/// A link just made; the token is shown once.
#[derive(Debug, Clone)]
pub struct PasswordLink {
    pub token: Token,
    pub expires_at: Timestamp,
}

/// A link to send to the account's contact address.
#[derive(Debug, Clone)]
pub struct LinkToSend {
    pub account: Uuid,
    pub tenant: Uuid,
    pub email: String,
    /// The language to write in.
    pub language: String,
    pub link: PasswordLink,
}

impl PasswordLink {
    /// A new one – with `token`, if it was made beforehand.
    pub(crate) fn new(token: Option<Token>) -> Result<Self> {
        let token = token.map_or_else(|| Token::generate(LINK_PREFIX), Ok)?;
        Ok(Self { token, expires_at: Timestamp::now() + LIFETIME })
    }

    pub(crate) fn event(&self) -> AccountEvent {
        AccountEvent::PasswordLinkMade { expires_at: self.expires_at }
    }

    /// Where the link leads, given where logins happen (`Oidc::login_url`). The token is in the fragment, which
    /// browsers send to no server and no log.
    pub fn url(&self, login_url: &str) -> String {
        format!("{login_url}/password#{}", self.token.expose())
    }
}

/// Keeps a link's hash, in place of an earlier link of its kind.
pub(crate) async fn store(
    connection: &mut PgConnection,
    account: Uuid,
    requested: bool,
    hash: &[u8],
    expires_at: Timestamp,
) -> std::result::Result<(), Error> {
    sqlx::query!(
        "INSERT INTO password_links (account_id, requested, token_hash, expires_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (account_id, requested)
         DO UPDATE SET token_hash = excluded.token_hash, expires_at = excluded.expires_at, created_at = now()",
        account,
        requested,
        hash,
        expires_at.to_sqlx(),
    )
    .execute(&mut *connection)
    .await?;
    Ok(())
}

pub(crate) async fn remove(connection: &mut PgConnection, account: Uuid) -> std::result::Result<(), Error> {
    sqlx::query!("DELETE FROM password_links WHERE account_id = $1", account).execute(&mut *connection).await?;
    Ok(())
}

/// Uses a link up: of two requests with the same link, one finds it.
pub(crate) async fn consume(connection: &mut PgConnection, hash: &[u8]) -> std::result::Result<(), Error> {
    let used = sqlx::query!("DELETE FROM password_links WHERE token_hash = $1 AND expires_at > now()", hash)
        .execute(connection)
        .await?
        .rows_affected();
    if used == 0 { Err(Error::Refused(Box::new(IdentityError::InvalidCode))) } else { Ok(()) }
}

impl Identity {
    /// Issues a link for `account`, in place of an earlier issued one.
    pub async fn make_password_link(&self, account: Uuid, creator: &str) -> Result<PasswordLink> {
        let link = PasswordLink::new(None)?;
        let (instance, tenant) = self.account_owner(account).await?;
        let (hash, expires_at) = (link.token.hash(), link.expires_at);
        let keep = inline(move |connection: &mut PgConnection, events: &[Event]| {
            let hash = hash.clone();
            Box::pin(async move {
                project(connection, events).await?;
                store(connection, account, false, &hash, expires_at).await
            }) as InlineFuture<'_>
        });
        self.events
            .execute_with(
                instance,
                tenant,
                &account.to_string(),
                creator,
                |state: &Account| {
                    existing(state)?;
                    with_login(state)?;
                    if !state.active {
                        return Err(IdentityError::Refused("the account is deactivated".into()));
                    }
                    Ok(vec![link.event()])
                },
                keep,
            )
            .await
            .map_err(|error| address_error(error, None, "address"))?;
        Ok(link)
    }

    /// Issues a link in the name of an administrator, who holds everything the account holds, to be sent to the
    /// account's confirmed contact address; the administrator does not see it.
    pub async fn admin_password_link(&self, admin: &Admin, account: Uuid) -> Result<LinkToSend> {
        let identity = self.over_account(admin, account).await?;
        let Some(email) = self.contact_email(account).await? else {
            return Err(IdentityError::Refused("the account has no confirmed contact address".into()));
        };
        if self.reads_mail_of(account, &email).await? {
            let refused = "the contact address is a mailbox the account reads itself: a link sent there would let any \
                           program that reads its mail set the password; confirm an address elsewhere";
            return Err(IdentityError::Refused(refused.into()));
        }
        let link = identity.make_password_link(account, &admin.creator()).await?;
        let (_, tenant) = self.account_owner(account).await?;
        let (_, language) = self.account_language(account).await?;
        Ok(LinkToSend { account, tenant, email, language, link })
    }

    /// Whether mail to `email` arrives where the account reads it: at an address of its own, at a group it is a member
    /// of, or in a mailbox it has a grant for. What other servers or filters send on is not known here.
    async fn reads_mail_of(&self, account: Uuid, email: &str) -> Result<bool> {
        Ok(sqlx::query_scalar!(
            // Mail to `alice+news@…` arrives at `alice@…`.
            r#"SELECT EXISTS (
                 SELECT 1 FROM addresses ad
                 WHERE ad.address = regexp_replace(lower(trim($2)), '^([^+@]+)\+[^@]*@', '\1@')
                   AND (ad.account_id = $1
                     OR ad.group_id IN (SELECT group_id FROM group_members WHERE account_id = $1)
                     OR EXISTS (SELECT 1 FROM mail_access ma WHERE ma.owner_id = ad.account_id
                         AND (ma.grantee_account = $1 OR ma.grantee_group IN
                             (SELECT group_id FROM group_members WHERE account_id = $1))))
               ) AS "reads!""#,
            account,
            email,
        )
        .fetch_one(self.pool())
        .await?)
    }

    /// Whether some tenant of the instance lets people ask for a link – all the login UI may know before it knows who
    /// asks.
    pub async fn password_links_offered(&self, instance: Uuid) -> Result<bool> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM tenants WHERE instance_id = $1 AND active AND password_reset) AS "offered!""#,
            instance,
        )
        .fetch_one(self.pool())
        .await?)
    }

    /// Counts a request from `client`; refuses when there were too many. Independent of the name asked for.
    pub async fn count_password_link_request(&self, instance: Uuid, client: Option<IpAddr>) -> Result<()> {
        let Some(address) = client else { return Ok(()) };
        let key = format!("password-link-request:{}", address_key(address));
        self.count_request(instance, &key, PER_ADDRESS).await
    }

    /// The link for the account `login` names, if it may have one. The caller has answered the request already and
    /// tells nobody the result. No event records it: strangers would write the account's history.
    pub async fn request_password_link(&self, instance: Uuid, login: &str) -> Result<Option<LinkToSend>> {
        let Some(account) = self.find_login(instance, login).await? else { return Ok(None) };
        let row = sqlx::query!(
            r#"SELECT a.tenant_id, a.email AS "email!"
               FROM accounts a JOIN tenants t ON t.id = a.tenant_id
               JOIN account_passwords p ON p.account_id = a.id
               WHERE a.id = $1 AND a.kind = 'person' AND a.active AND a.email_verified AND a.email IS NOT NULL
                 AND t.active AND t.password_reset"#,
            account,
        )
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else { return Ok(None) };
        if self.reads_mail_of(account, &row.email).await? {
            return Ok(None);
        }
        // For the account, whichever of its names was used.
        let key = format!("password-link-request:{}", name_key(&account.to_string()));
        match self.count_request(instance, &key, PER_ACCOUNT).await {
            Err(IdentityError::TooManyAttempts { .. }) => return Ok(None),
            other => other?,
        }
        let link =
            PasswordLink { token: Token::generate(LINK_PREFIX)?, expires_at: Timestamp::now() + REQUESTED_LIFETIME };
        let mut tx = self.pool().begin().await?;
        // Still the address the link goes to: a change of it, which ends the links, waits for this or came first.
        let same = sqlx::query_scalar!(
            "SELECT id FROM accounts WHERE id = $1 AND active AND email_verified AND email = $2 FOR UPDATE",
            account,
            row.email,
        )
        .fetch_optional(&mut *tx)
        .await?;
        if same.is_none() {
            return Ok(None);
        }
        store(&mut tx, account, true, &link.token.hash(), link.expires_at).await?;
        tx.commit().await?;
        let (_, language) = self.account_language(account).await?;
        Ok(Some(LinkToSend { account, tenant: row.tenant_id, email: row.email, language, link }))
    }

    /// Sets the password of the account whose link `token` belongs to, ends the link, every session, every app's
    /// login and every app password of the account, and returns the account. A token that is wrong, used, too old or of a deactivated account
    /// is the one [`IdentityError::InvalidCode`].
    pub async fn set_password_by_link(
        &self,
        instance: Uuid,
        token: &str,
        new: &str,
        client: Option<IpAddr>,
    ) -> Result<AccountInfo> {
        let keys: Vec<_> = client
            .map(|address| (format!("password-link:{}", address_key(address)), PER_ADDRESS))
            .into_iter()
            .collect();
        let attempt = self.begin_attempt(instance, &keys).await?;
        // The hash of 256 random bits: looking it up tells nothing by timing. Before the costly password hash.
        let hash = token::hash(token.trim());
        let found = sqlx::query_scalar!(
            "SELECT l.account_id FROM password_links l
             JOIN accounts a ON a.id = l.account_id JOIN tenants t ON t.id = a.tenant_id
             WHERE l.token_hash = $1 AND l.expires_at > now() AND a.active AND t.active AND t.instance_id = $2
               AND (t.password_reset OR NOT l.requested)",
            hash,
            instance,
        )
        .fetch_optional(self.pool())
        .await;
        // One right link does not make up for the wrong ones of the same address.
        self.settle(attempt, if matches!(found, Ok(None)) { Outcome::Failed } else { Outcome::Undecided }).await?;
        let account = found?.ok_or(IdentityError::InvalidCode)?;
        let new = zeroize::Zeroizing::new(new.to_owned());
        let rules = self.password_rules_of(account).await?;
        let password = crate::account::blocking(move || rules.hash(&new)).await?;
        self.store_password(account, password, Some(hash), None, Keep::default(), CREATOR).await?;
        self.account(account).await
    }

    /// Removes links whose time ran out.
    pub async fn prune_password_links(&self) -> Result<u64> {
        Ok(sqlx::query!("DELETE FROM password_links WHERE expires_at <= now()")
            .execute(self.pool())
            .await?
            .rows_affected())
    }
}
