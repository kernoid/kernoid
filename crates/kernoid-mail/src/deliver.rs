// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delivery of incoming mail (KPR 0002, 9.2 and 9.4): who an address belongs to, and storing a message for an
//! account – unless it is a duplicate – where its Sieve script says.

use std::collections::{BTreeSet, HashMap};

use bytes::Bytes;
use kernoid_core::policy::kernoid::names;
use kernoid_mime::header::{is_called, without_fields};
use kernoid_store::policies::Policies;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    Failure, Imported, Keyword, Mail, MailError, MailboxInfo, NewEmail, NewMailbox, Result, Role,
    outbox::Once,
    scripts::{self, Target},
};

/// Deliveries with a Message-ID the account received this many days ago or later are skipped (`mail_deliveries`).
const DUPLICATE_DAYS: i32 = 7;

/// What an address of an incoming message is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recipient {
    Account {
        account: Uuid,
        tenant: Uuid,
    },
    /// A distribution list: its active members.
    Group {
        group: Uuid,
        tenant: Uuid,
        members: Vec<Uuid>,
    },
    /// The account or its tenant is deactivated.
    Disabled,
    /// A domain kernoid serves, but nobody has the address.
    Unknown,
    /// An SRS address of a message kernoid forwarded (KPR 0002, 10.6): a bounce to it goes on to the original
    /// sender, through the queue of `tenant`.
    Forwarded {
        to: String,
        tenant: Uuid,
    },
    /// Not a domain of kernoid's: it does not relay.
    NotLocal,
}

/// The envelope of a delivery, and what the checks found.
#[derive(Debug, Clone, Copy)]
pub struct Delivery<'a> {
    /// `MAIL FROM`, empty for bounces.
    pub from: &'a str,
    /// The recipient's address as the sender gave it (with a subaddress, if any).
    pub to: &'a str,
    /// The spam filter or DMARC put it in Junk, unless the script files it elsewhere.
    pub junk: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivered {
    Stored(Imported),
    /// The account received it already (KPR 0002, 9.4).
    Duplicate,
    /// The account's script discarded it.
    Discarded,
}

/// What became of a message for all of its recipients here ([`Mail::deliver_to_all`]).
#[derive(Debug, Default)]
pub struct Arrival {
    /// The accounts it was stored for, now.
    pub stored: Vec<Uuid>,
    /// Somebody has it: stored now or before, or as their script had it.
    pub taken: bool,
    /// Who cannot get it, and why: trying again soon would change nothing.
    pub failed: Vec<Failure>,
    /// The first of these reasons.
    pub refusal: Option<MailError>,
    /// The first failure that may go away: whoever gave the message is to give it again, and who has it skips it then.
    pub error: Option<MailError>,
}

/// What a delivery is known by: its `Message-ID`, and for what a script sent on the address it went to.
fn delivery_key(message_id: &str, redirected_to: Option<&str>) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(message_id.as_bytes());
    if let Some(address) = redirected_to {
        hash.update(b"\0");
        hash.update(address.as_bytes());
    }
    hash.finalize().to_vec()
}

/// Records a delivery in the transaction that makes it; `false` if it was made before, by whoever was faster.
pub(crate) async fn first(tx: &mut PgConnection, account: Uuid, key: &[u8]) -> Result<bool> {
    let recorded = sqlx::query!(
        "INSERT INTO mail_deliveries (account_id, key) VALUES ($1, $2)
         ON CONFLICT (account_id, key) DO UPDATE SET at = now()
             WHERE mail_deliveries.at <= now() - make_interval(days => $3)",
        account,
        key,
        DUPLICATE_DAYS,
    )
    .execute(tx)
    .await?;
    Ok(recorded.rows_affected() > 0)
}

/// A message without `Return-Path`, which only the final delivery writes (RFC 5321, 4.4).
pub(crate) fn without_return_path(raw: Bytes) -> Bytes {
    let is_return_path = |field: &[u8]| is_called(field, "Return-Path");
    // Most messages have none, and keep their bytes.
    let kept = without_fields(&raw, is_return_path);
    if kept.len() == raw.len() { raw } else { Bytes::from(kept) }
}

/// `local+detail@domain` → `local@domain`; lower case.
pub fn without_subaddress(address: &str) -> String {
    let address = address.to_lowercase();
    match address.rsplit_once('@') {
        Some((local, domain)) => match local.split_once('+') {
            Some((base, _)) if !base.is_empty() => format!("{base}@{domain}"),
            _ => address,
        },
        None => address,
    }
}

/// The IMAP system flags a script may set, as JMAP keywords; other flags are keywords as they are.
fn keyword(flag: &str) -> Option<Keyword> {
    let keyword = match flag.to_ascii_lowercase().as_str() {
        "\\seen" => Keyword::SEEN.to_owned(),
        "\\flagged" => Keyword::FLAGGED.to_owned(),
        "\\answered" => Keyword::ANSWERED.to_owned(),
        "\\draft" => Keyword::DRAFT.to_owned(),
        "\\deleted" | "\\recent" => return None,
        other => other.to_owned(),
    };
    Keyword::parse(&keyword).ok()
}

/// Each mailbox's path: the names from the top, joined with `/`.
fn paths(mailboxes: &[MailboxInfo]) -> HashMap<String, Uuid> {
    let by_id: HashMap<Uuid, &MailboxInfo> = mailboxes.iter().map(|mailbox| (mailbox.id, mailbox)).collect();
    mailboxes
        .iter()
        .map(|mailbox| {
            let mut names = vec![mailbox.name.as_str()];
            let mut parent = mailbox.parent_id;
            while let Some(id) = parent {
                let Some(up) = by_id.get(&id) else { break };
                names.push(up.name.as_str());
                parent = up.parent_id;
            }
            names.reverse();
            (names.join("/"), mailbox.id)
        })
        .collect()
}

impl Mail {
    /// Who `address` (lower case, the domain in ASCII) belongs to.
    pub async fn resolve_recipient(&self, address: &str) -> Result<Recipient> {
        let address = without_subaddress(address);
        let row = sqlx::query!(
            r#"SELECT ad.account_id, ad.group_id, ad.tenant_id, t.active AS tenant_active, a.active AS "account_active?",
                      (EXISTS (SELECT 1 FROM account_services s WHERE s.account_id = ad.account_id AND s.service = 'mail' AND s.state = 'on')
                       AND NOT 'mail' = ANY(t.services_off)) AS "has_mail!"
               FROM addresses ad JOIN tenants t ON t.id = ad.tenant_id LEFT JOIN accounts a ON a.id = ad.account_id
               WHERE ad.address = $1"#,
            address,
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            let domain = address.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
            if let Some(tenant) = self.domain_tenant(domain).await? {
                if address.starts_with("srs0=")
                    && let Some(to) = crate::srs::reverse(&self.srs_secret().await?, &address, crate::srs::today())
                {
                    return Ok(Recipient::Forwarded { to, tenant });
                }
                return Ok(Recipient::Unknown);
            }
            return Ok(Recipient::NotLocal);
        };
        if !row.tenant_active {
            return Ok(Recipient::Disabled);
        }
        match (row.account_id, row.group_id) {
            // An account without the service `mail` has no mailbox (KPR 0003, 4).
            (Some(_), _) if !row.has_mail => Ok(Recipient::Unknown),
            (Some(account), _) if row.account_active == Some(true) => {
                Ok(Recipient::Account { account, tenant: row.tenant_id })
            }
            (Some(_), _) => Ok(Recipient::Disabled),
            (None, Some(group)) => {
                let members = sqlx::query_scalar!(
                    "SELECT m.account_id FROM group_members m JOIN accounts a ON a.id = m.account_id
                       JOIN tenants t ON t.id = a.tenant_id
                     WHERE m.group_id = $1 AND a.active AND NOT 'mail' = ANY(t.services_off)
                       AND EXISTS (SELECT 1 FROM account_services s WHERE s.account_id = a.id AND s.service = 'mail' AND s.state = 'on')
                     ORDER BY m.account_id",
                    group,
                )
                .fetch_all(&self.pool)
                .await?;
                Ok(if members.is_empty() {
                    Recipient::Unknown
                } else {
                    Recipient::Group { group, tenant: row.tenant_id, members }
                })
            }
            (None, None) => Ok(Recipient::Unknown),
        }
    }

    /// The tenant whose verified domain `domain` (lower case, ASCII) is, if any.
    async fn domain_tenant(&self, domain: &str) -> Result<Option<Uuid>> {
        Ok(sqlx::query_scalar!("SELECT tenant_id FROM tenant_domains WHERE domain = $1 AND verified", domain)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// The installation's SRS secret (KPR 0002, 10.6), made at its first use.
    pub(crate) async fn srs_secret(&self) -> Result<Vec<u8>> {
        if let Some(secret) = sqlx::query_scalar!("SELECT secret FROM srs_secret").fetch_optional(&self.pool).await? {
            return Ok(secret);
        }
        let secret: [u8; 32] = kernoid_crypt::secret::random().expect("the system's random source");
        sqlx::query!("INSERT INTO srs_secret (secret) VALUES ($1) ON CONFLICT (id) DO NOTHING", &secret[..])
            .execute(&self.pool)
            .await?;
        // Another process may have made it first: theirs counts.
        Ok(sqlx::query_scalar!("SELECT secret FROM srs_secret").fetch_one(&self.pool).await?)
    }

    /// The SRS address under which kernoid forwards mail of `sender` from `domain` today; `None` if `sender` is no
    /// address.
    pub async fn srs_forward(&self, sender: &str, domain: &str) -> Result<Option<String>> {
        Ok(crate::srs::forward(&self.srs_secret().await?, sender, domain, crate::srs::today()))
    }

    /// A bounce to an SRS address, sent on to the original sender (KPR 0002, 10.6) – with an empty sender, as
    /// bounces go.
    pub async fn forward_bounce(&self, tenant: Uuid, to: &str, raw: Bytes) -> Result<Uuid> {
        let recipients = [to.to_lowercase()];
        self.enqueue(crate::Outgoing {
            tenant,
            account: None,
            from: "",
            recipients: &recipients,
            failed: &[],
            raw,
            lifetime: self.limits.queue_lifetime,
        })
        .await
    }

    /// Has the queue tell `from`, whose message came from outside, who of its recipients did not get it; `account` is
    /// one of them.
    pub async fn tell_sender(&self, account: Uuid, from: &str, failed: &[Failure], raw: Bytes) -> Result<()> {
        let tenant = self.account_tenant(account).await?;
        let lifetime = self.limits.queue_lifetime;
        self.enqueue(crate::Outgoing { tenant, account: None, from, recipients: &[], failed, raw, lifetime }).await?;
        Ok(())
    }

    /// Whether `account` received – or sent on – the delivery `key` in the last days.
    async fn delivered_before(&self, account: Uuid, key: &[u8]) -> Result<bool> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM mail_deliveries WHERE account_id = $1 AND key = $2
                              AND at > now() - make_interval(days => $3)) AS "before!""#,
            account,
            key,
            DUPLICATE_DAYS,
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Forgets deliveries older than kernoid looks for; returns how many.
    pub async fn forget_deliveries(&self, limit: i64) -> Result<usize> {
        let gone = sqlx::query!(
            "DELETE FROM mail_deliveries WHERE (account_id, key) IN
                 (SELECT account_id, key FROM mail_deliveries WHERE at <= now() - make_interval(days => $1) LIMIT $2)",
            DUPLICATE_DAYS,
            limit,
        )
        .execute(&self.pool)
        .await?;
        Ok(gone.rows_affected() as usize)
    }

    /// Delivers a message to everybody it is for: `to` are the addresses, each with the accounts it stands for. One
    /// account that cannot take it keeps nobody else from getting it; an account in several addresses gets it once.
    pub async fn deliver_to_all(&self, from: &str, to: &[(&str, &[Uuid])], raw: &Bytes, junk: bool) -> Arrival {
        let mut arrival = Arrival::default();
        let mut seen = BTreeSet::new();
        for (address, accounts) in to {
            for account in *accounts {
                if !seen.insert(*account) {
                    continue;
                }
                match self.deliver(*account, raw.clone(), Delivery { from, to: address, junk }).await {
                    Ok(delivered) => {
                        arrival.taken = true;
                        if matches!(delivered, Delivered::Stored(_)) {
                            arrival.stored.push(*account);
                        }
                    }
                    Err(error) if error.is_temporary() => {
                        tracing::warn!(%error, %account, "delivering a message");
                        arrival.error.get_or_insert(error);
                    }
                    Err(error) => {
                        tracing::info!(%error, %account, "an account cannot take a message");
                        let (code, reason) = match &error {
                            MailError::OverQuota => (552, "552 5.2.2 The mailbox is full"),
                            MailError::TooLarge { .. } => (552, "552 5.3.4 The message is too big"),
                            _ => (550, "550 5.2.0 The mailbox could not take the message"),
                        };
                        if !arrival.failed.iter().any(|failure| failure.recipient == *address) {
                            arrival.failed.push(Failure {
                                recipient: (*address).to_owned(),
                                remote: None,
                                reason: reason.into(),
                                code: Some(code),
                            });
                        }
                        arrival.refusal.get_or_insert(error);
                    }
                }
            }
        }
        arrival
    }

    /// Whether `domain` (lower case, ASCII) is a verified domain of a tenant: mail for it is kernoid's.
    pub async fn serves_domain(&self, domain: &str) -> Result<bool> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM tenant_domains WHERE domain = $1 AND verified) AS "served!""#,
            domain,
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Whether the account has no room left for a message of `size` bytes.
    pub async fn over_quota(&self, account: Uuid, size: u64) -> Result<bool> {
        let (used, quota) = self.quota(account).await?;
        Ok(quota.is_some_and(|quota| used.saturating_add(size) > quota))
    }

    /// Stores an incoming message for `account`: skipped if it is a duplicate, else where the account's active Sieve
    /// script puts it – the inbox (or Junk) without one.
    ///
    /// This is the final delivery (RFC 5321, 4.4): the message stored begins with one `Return-Path`, the envelope's
    /// sender. One brought along is no longer true and is left out, for the script and what it sends on as well.
    pub async fn deliver(&self, account: Uuid, raw: Bytes, delivery: Delivery<'_>) -> Result<Delivered> {
        let raw = without_return_path(raw);
        let message_id = kernoid_mime::Message::parse_headers(&raw[..])
            .and_then(|message| message.message_id())
            .filter(|id| !id.is_empty());
        let key = message_id.as_deref().map(|id| delivery_key(id, None));
        if let Some(key) = &key
            && self.delivered_before(account, key).await?
        {
            return Ok(Delivered::Duplicate);
        }

        let mailboxes = self.mailboxes(account).await?;
        let mut paths = paths(&mailboxes);
        let role = |role: Role| mailboxes.iter().find(|mailbox| mailbox.role == Some(role)).map(|mailbox| mailbox.id);
        let inbox = role(Role::Inbox).ok_or(MailError::NotFound("the inbox"))?;
        let keep = if delivery.junk { role(Role::Junk).unwrap_or(inbox) } else { inbox };

        let outcome = match self.active_sieve_script(account).await? {
            None => scripts::Outcome { targets: vec![(Target::Keep, Vec::new())], ..scripts::Outcome::default() },
            Some(script) => {
                let (raw, from, to) = (raw.clone(), delivery.from.to_owned(), delivery.to.to_owned());
                let names: Vec<String> = paths.keys().cloned().collect();
                tokio::task::spawn_blocking(move || scripts::run(&script, &raw, &from, &to, &names))
                    .await
                    .unwrap_or_else(|_| scripts::Outcome {
                        targets: vec![(Target::Keep, Vec::new())],
                        ..scripts::Outcome::default()
                    })
            }
        };
        if !outcome.skipped.is_empty() {
            tracing::info!(%account, skipped = ?outcome.skipped, "Sieve actions kernoid does not carry out were skipped");
        }
        // The vacation response answers after the account's script – not junk, nor what the script threw away.
        let mut outcome = outcome;
        if !delivery.junk
            && !outcome.targets.is_empty()
            && let Some(script) = self.vacation_response(account).await?.script(jiff::Timestamp::now())
        {
            let (raw, from, to) = (raw.clone(), delivery.from.to_owned(), delivery.to.to_owned());
            let names: Vec<String> = paths.keys().cloned().collect();
            let answer = tokio::task::spawn_blocking(move || scripts::run(&script, &raw, &from, &to, &names))
                .await
                .unwrap_or_default();
            outcome.sends.extend(answer.sends.into_iter().filter(|send| send.vacation));
        }
        // What the script sends on goes into the queue before the message counts as delivered – it may be the only
        // place it goes to. When the delivery is tried again, what was sent on already is not sent again.
        for send in &outcome.sends {
            // Passed on outside the tenant only where that is allowed (KPR 0027, 5.4); otherwise it stays here.
            if !send.vacation && !Box::pin(self.may_forward(account, &send.to)).await? {
                tracing::info!(%account, "mail is not passed on outside the tenant here; keeping it");
                outcome.targets.push((Target::Keep, Vec::new()));
                continue;
            }
            let redirect = message_id.as_deref().map(|id| delivery_key(id, Some(&send.to.to_lowercase())));
            match self.script_send(account, &raw, delivery, send, redirect).await {
                Ok(()) => {}
                Err(error) if send.vacation => {
                    tracing::warn!(%error, %account, "a Sieve script's reply could not be queued");
                }
                Err(error) if error.is_temporary() => return Err(error),
                // Where it was to go it cannot go: the message is kept (RFC 5228, 2.10.6).
                Err(error) => {
                    tracing::warn!(%error, %account, "a message could not be sent on; keeping it");
                    outcome.targets.push((Target::Keep, Vec::new()));
                }
            }
        }
        if outcome.targets.is_empty() {
            if let Some(key) = &key {
                let mut tx = self.pool.begin().await?;
                first(&mut tx, account, key).await?;
                tx.commit().await?;
            }
            return Ok(Delivered::Discarded);
        }

        let mut mailbox_ids = BTreeSet::new();
        let mut keywords = BTreeSet::new();
        for (target, flags) in outcome.targets {
            let mailbox = match target {
                Target::Keep => keep,
                Target::Folder { name, create } => match paths.get(&name) {
                    Some(id) => *id,
                    None if create => match self.create_path(account, &name, &mut paths).await {
                        Ok(id) => {
                            paths.insert(name, id);
                            id
                        }
                        Err(error) if error.is_temporary() => return Err(error),
                        // A name no mailbox may have – perhaps made of the message's subject – is an error of the
                        // script as well.
                        Err(error) => {
                            tracing::info!(%error, %account, "a Sieve script's mailbox could not be made; keeping");
                            keep
                        }
                    },
                    // A missing mailbox is an error of the script: the message is kept (RFC 5228, 4.1).
                    None => keep,
                },
            };
            mailbox_ids.insert(mailbox);
            keywords.extend(flags.iter().filter_map(|flag| keyword(flag)));
        }
        let email = NewEmail {
            mailbox_ids: mailbox_ids.into_iter().collect(),
            keywords: keywords.into_iter().collect(),
            received_at: None,
        };
        let mut stored = format!("Return-Path: <{}>\r\n", delivery.from).into_bytes();
        stored.extend_from_slice(&raw);
        let arrival = self.encrypt_on_arrival(account, Bytes::from(stored)).await?;
        let imported =
            self.import(account, arrival.raw, email, arrival.encrypted_summary, None, key.as_deref()).await?;
        Ok(imported.map_or(Delivered::Duplicate, Delivered::Stored))
    }

    /// Whether mail of the account may be passed on to `address`: one of its tenant's own domains, or any where
    /// `mail.forwarding` allows it.
    async fn may_forward(&self, account: Uuid, address: &str) -> Result<bool> {
        if Policies::of_store(&self.pool, account).await?.is(names::MAIL_FORWARDING) {
            return Ok(true);
        }
        let domain = address.rsplit_once('@').map(|(_, domain)| domain.to_lowercase()).unwrap_or_default();
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM tenant_domains d JOIN accounts a ON a.tenant_id = d.tenant_id
                              WHERE a.id = $1 AND d.domain = $2 AND d.verified) AS "own!""#,
            account,
            domain,
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Queues what a script sends (KPR 0002, 10.6): a redirect with the original sender rewritten by SRS into an
    /// address of the account's domain (an empty sender stays empty), a vacation reply with an empty one – once per
    /// sender in its `:days`.
    async fn script_send(
        &self,
        account: Uuid,
        raw: &Bytes,
        delivery: Delivery<'_>,
        send: &scripts::Send,
        redirect: Option<Vec<u8>>,
    ) -> Result<()> {
        let redirect = redirect.filter(|_| !send.vacation);
        if let Some(key) = &redirect
            && self.delivered_before(account, key).await?
        {
            return Ok(());
        }
        if let Some((key, seconds)) = &send.once {
            let fresh = sqlx::query_scalar!(
                r#"INSERT INTO sieve_vacation_sent (account_id, key, expires_at)
                   VALUES ($1, $2, now() + make_interval(secs => $3))
                   ON CONFLICT (account_id, key) DO UPDATE SET expires_at = EXCLUDED.expires_at
                       WHERE sieve_vacation_sent.expires_at < now()
                   RETURNING 1 AS "sent!""#,
                account,
                key,
                *seconds as f64,
            )
            .fetch_optional(&self.pool)
            .await?;
            if fresh.is_none() {
                return Ok(());
            }
        }
        let tenant = sqlx::query_scalar!("SELECT tenant_id FROM mail_accounts WHERE account_id = $1", account)
            .fetch_one(&self.pool)
            .await?;
        let own = without_subaddress(delivery.to);
        let own_domain = own.rsplit_once('@').map(|(_, domain)| domain).unwrap_or_default();
        let rewritten = if delivery.from.is_empty() {
            String::new()
        } else {
            self.srs_forward(delivery.from, own_domain).await?.unwrap_or_else(|| own.clone())
        };
        let (from, message) = match (&send.message, send.vacation) {
            (Some(reply), true) => ("", Bytes::from(reply.clone())),
            _ => (rewritten.as_str(), raw.clone()),
        };
        let recipients = [send.to.to_lowercase()];
        let outgoing = crate::Outgoing {
            tenant,
            account: Some(account),
            from,
            recipients: &recipients,
            failed: &[],
            raw: message,
            lifetime: self.limits.queue_lifetime,
        };
        self.enqueue_once(outgoing, redirect.as_deref().map(|key| Once::Delivery(account, key))).await?;
        Ok(())
    }

    /// Creates the mailboxes of `path` that do not exist yet; returns the last one.
    async fn create_path(&self, account: Uuid, path: &str, paths: &mut HashMap<String, Uuid>) -> Result<Uuid> {
        let mut parent = None;
        let mut current = String::new();
        for name in path.split('/') {
            if !current.is_empty() {
                current.push('/');
            }
            current.push_str(name);
            let id = match paths.get(&current) {
                Some(id) => *id,
                None => {
                    let new = NewMailbox {
                        parent_id: parent,
                        name: name.to_owned(),
                        is_subscribed: true,
                        ..NewMailbox::default()
                    };
                    let id = self.create_mailbox(account, new).await?;
                    paths.insert(current.clone(), id);
                    id
                }
            };
            parent = Some(id);
        }
        parent.ok_or_else(|| MailError::Invalid("an empty mailbox name".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subaddresses_and_flags() {
        assert_eq!(without_subaddress("Alice+News@Firma.example"), "alice@firma.example");
        assert_eq!(without_subaddress("+x@firma.example"), "+x@firma.example");
        assert_eq!(keyword("\\Seen").map(|k| k.as_str().to_owned()).as_deref(), Some("$seen"));
        assert_eq!(keyword("\\Deleted"), None);
        assert_eq!(keyword("Work").map(|k| k.as_str().to_owned()).as_deref(), Some("work"));
    }
}
