// SPDX-License-Identifier: AGPL-3.0-or-later
//! Submission (KPR 0002, 10.1): accounts log in over TLS (`AUTH PLAIN`, `AUTH LOGIN`) with an app password – or
//! their password, if they need no second factor – and send as one of their own addresses, or of an account they may
//! send as (12.2). Local recipients get the message at once; everyone else through the queue, which signs it with
//! DKIM on the way out.

use bytes::Bytes;
use kernoid_accounts::{Identity, IdentityError};
use kernoid_mail::{MailError, Outgoing, Recipient};
use kernoid_mail::sending::LimitError;
use crate::proto::{AUTH_LOGIN, AUTH_OAUTHBEARER, AUTH_PLAIN, AUTH_XOAUTH2, MailFrom as ProtoMailFrom, RcptTo, RequestReceiver};

use crate::session::{MailFrom, Rcpt, Session, State, normalize};

/// What a submission listener needs besides the MX.
#[derive(Clone)]
pub struct Submission {
    pub identity: Identity,
    /// Port 465: TLS from the start; otherwise `STARTTLS` (port 587).
    pub implicit_tls: bool,
    /// How long the queue tries outgoing mail.
    pub queue_lifetime: jiff::SignedDuration,
}

impl std::fmt::Debug for Submission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Submission").field("implicit_tls", &self.implicit_tls).finish_non_exhaustive()
    }
}

/// Where an `AUTH` exchange stands.
#[derive(Debug, Clone)]
pub(crate) enum Sasl {
    Plain,
    LoginUser,
    LoginPassword(String),
    /// `OAUTHBEARER` or `XOAUTH2`: an access token of kernoid with the scope `mail`.
    Bearer,
}

fn decode(line: &[u8]) -> Option<String> {
    let line = std::str::from_utf8(line).ok()?.trim();
    let bytes = kernoid_codec::base64::STANDARD.decode(line).ok()?;
    String::from_utf8(bytes).ok()
}

/// Whether `account` may send as `address`: one of its own, of an account it may send as (KPR 0002, 12.2), or of a
/// group that lets its members send as it (10.1).
async fn is_own(mail: &kernoid_mail::Mail, account: uuid::Uuid, address: &str) -> bool {
    match mail.resolve_recipient(address).await {
        Ok(Recipient::Account { account: owner, .. }) if owner == account => true,
        Ok(Recipient::Account { account: owner, .. }) => {
            mail.access(account, owner).await.is_ok_and(|access| access.send_as)
        }
        Ok(Recipient::Group { group, .. }) => mail.may_send_as_group(account, group).await.unwrap_or(false),
        _ => false,
    }
}

/// `authzid NUL authcid NUL password` (RFC 4616); an authzid must be the authcid or empty.
fn plain(token: &str) -> Option<(String, String)> {
    let mut parts = token.split('\0');
    let (authzid, user, password) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || (!authzid.is_empty() && authzid != user) {
        return None;
    }
    Some((user.to_owned(), password.to_owned()))
}

impl Session {
    /// Starts `AUTH`; the state to read the client's next line in, if the exchange goes on.
    pub(crate) async fn auth(&mut self, mechanism: u64, initial: String) -> Option<State> {
        if self.tls.is_none() {
            self.reply("538 5.7.11 Encryption required for requested authentication mechanism");
            return None;
        }
        if self.account.is_some() {
            self.reply("503 5.5.1 Already authenticated");
            return None;
        }
        match mechanism {
            AUTH_PLAIN if initial.is_empty() => {
                self.reply("334 ");
                Some(State::Sasl(Sasl::Plain, Vec::new()))
            }
            AUTH_PLAIN => {
                match decode(initial.as_bytes()).and_then(|token| plain(&token)) {
                    Some((user, password)) => self.login(&user, &password).await,
                    None => self.reply("501 5.5.2 Invalid AUTH PLAIN response"),
                }
                None
            }
            AUTH_LOGIN if initial.is_empty() => {
                self.reply("334 VXNlcm5hbWU6");
                Some(State::Sasl(Sasl::LoginUser, Vec::new()))
            }
            AUTH_LOGIN => match decode(initial.as_bytes()) {
                Some(user) => {
                    self.reply("334 UGFzc3dvcmQ6");
                    Some(State::Sasl(Sasl::LoginPassword(user), Vec::new()))
                }
                None => {
                    self.reply("501 5.5.2 Invalid AUTH LOGIN response");
                    None
                }
            },
            AUTH_OAUTHBEARER | AUTH_XOAUTH2 if initial.is_empty() => {
                self.reply("334 ");
                Some(State::Sasl(Sasl::Bearer, Vec::new()))
            }
            AUTH_OAUTHBEARER | AUTH_XOAUTH2 => {
                let decoded = kernoid_codec::base64::STANDARD.decode(initial.trim()).ok();
                self.bearer(decoded.as_deref()).await;
                None
            }
            _ => {
                self.reply("504 5.5.4 Mechanism not supported; use PLAIN, LOGIN, OAUTHBEARER or XOAUTH2");
                None
            }
        }
    }

    /// An `OAUTHBEARER` or `XOAUTH2` response, decoded.
    async fn bearer(&mut self, response: Option<&[u8]>) {
        let Some(submission) = self.inner.submission.clone() else { return };
        match response.and_then(kernoid_accounts::app_password::sasl_bearer) {
            Some((user, token)) => {
                let result = submission.identity.token_login(&token, user.as_deref()).await;
                self.logged_in(result);
            }
            None => self.reply("501 5.5.2 Invalid AUTH response"),
        }
    }

    /// A line of the `AUTH` exchange; the state to go on in.
    pub(crate) async fn sasl(&mut self, step: Sasl, line: &[u8]) -> State {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line == b"*" {
            self.reply("501 5.7.0 Authentication cancelled");
            return State::Request(RequestReceiver::default());
        }
        if matches!(step, Sasl::Bearer) {
            let decoded = kernoid_codec::base64::STANDARD.decode(line.trim_ascii()).ok();
            self.bearer(decoded.as_deref()).await;
            return State::Request(RequestReceiver::default());
        }
        match (step, decode(line)) {
            (Sasl::Plain, Some(token)) => match plain(&token) {
                Some((user, password)) => self.login(&user, &password).await,
                None => self.reply("501 5.5.2 Invalid AUTH PLAIN response"),
            },
            (Sasl::LoginUser, Some(user)) => {
                self.reply("334 UGFzc3dvcmQ6");
                return State::Sasl(Sasl::LoginPassword(user), Vec::new());
            }
            (Sasl::LoginPassword(user), Some(password)) => self.login(&user, &password).await,
            (Sasl::Bearer, _) | (_, None) => self.reply("501 5.5.2 Invalid base64"),
        }
        State::Request(RequestReceiver::default())
    }

    async fn login(&mut self, user: &str, password: &str) {
        let Some(submission) = self.inner.submission.clone() else { return };
        let result = submission.identity.mail_login(user, password, Some(self.remote)).await;
        self.logged_in(result);
    }

    fn logged_in(&mut self, result: Result<kernoid_accounts::account::AccountInfo, IdentityError>) {
        match result {
            Ok(account) => {
                self.account = Some(account);
                self.reply("235 2.7.0 Authentication successful");
            }
            Err(IdentityError::TooManyAttempts { .. }) => self.reply("454 4.7.0 Too many attempts, try again later"),
            Err(IdentityError::AccountDeactivated) => self.reply("535 5.7.8 The account is deactivated"),
            Err(IdentityError::InvalidCredentials) => self.reply("535 5.7.8 Authentication credentials invalid"),
            Err(error) => {
                tracing::warn!(%error, "checking a mail login");
                self.reply("454 4.7.0 Temporary authentication failure");
            }
        }
    }

    pub(crate) async fn submission_mail_from(&mut self, from: ProtoMailFrom) {
        if self.helo.is_none() {
            self.reply("503 5.5.1 Polite people say EHLO first");
            return;
        }
        let Some(account) = self.account.as_ref().map(|account| account.id) else {
            self.reply("530 5.7.0 Authentication required");
            return;
        };
        if self.mail_from.is_some() {
            self.reply("503 5.5.1 Multiple MAIL commands are not allowed");
            return;
        }
        if from.size > self.inner.settings.max_message_size {
            self.reply("552 5.3.4 Message too big for system");
            return;
        }
        // The login may be long ago.
        match self.inner.mail.may_use_mail(account).await {
            Ok(true) => {}
            Ok(false) => {
                self.reply("550 5.7.1 This account may no longer send mail");
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "checking an account that sends");
                self.reply("451 4.3.0 Temporary failure, try again later");
                return;
            }
        }
        let Some(address) = normalize(&from.address) else {
            self.reply("553 5.7.1 Send as one of your own addresses");
            return;
        };
        if !is_own(&self.inner.mail, account, &address).await {
            self.reply("553 5.7.1 Send as one of your own addresses");
            return;
        }
        let domain = address.rsplit_once('@').map(|(_, domain)| domain.to_owned()).unwrap_or_default();
        self.mail_from = Some(MailFrom { address, domain, size: from.size, spf: None });
        self.reply("250 2.1.0 OK");
    }

    pub(crate) async fn submission_rcpt_to(&mut self, to: RcptTo) {
        if self.mail_from.is_none() {
            self.reply("503 5.5.1 MAIL is required first");
            return;
        }
        if self.rcpts.len() >= self.inner.settings.max_recipients {
            self.reply("452 4.5.3 Too many recipients");
            return;
        }
        let Some(address) = normalize(&to.address) else {
            self.reply("501 5.1.3 Bad recipient address syntax");
            return;
        };
        if self.rcpts.iter().any(|rcpt| rcpt.address == address) {
            self.reply("250 2.1.5 OK");
            return;
        }
        let (accounts, remote) = match self.inner.mail.resolve_recipient(&address).await {
            Ok(Recipient::Account { account, .. }) => (vec![account], false),
            Ok(Recipient::Group { members, .. }) => (members, false),
            Ok(Recipient::NotLocal) => (Vec::new(), true),
            Ok(Recipient::Disabled) => {
                self.reply("550 5.2.1 Mailbox disabled");
                return;
            }
            // An SRS address takes bounces from other servers only.
            Ok(Recipient::Unknown | Recipient::Forwarded { .. }) => {
                if let Some(account) = &self.account {
                    self.inner.mail.count_refused(account.id, 1).await;
                }
                self.reply("550 5.1.1 Mailbox does not exist");
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "resolving a recipient");
                self.reply("451 4.3.0 Temporary failure, try again later");
                return;
            }
        };
        self.rcpts.push(Rcpt { address, accounts, remote, bounce_to: None });
        self.reply("250 2.1.5 OK");
    }

    /// The message of a logged-in account: its `From` checked, completed, delivered locally and queued for the rest.
    pub(crate) async fn finish_submission(&mut self) -> String {
        let raw = std::mem::take(&mut self.message);
        let (Some(account), Some(from), Some(submission)) = (
            self.account.clone(),
            self.mail_from.as_ref().map(|from| from.address.clone()),
            self.inner.submission.clone(),
        ) else {
            return "503 5.5.1 MAIL is required first".into();
        };
        if let Err(reply) = crate::message::refuse_header(&raw) {
            return reply;
        }
        let Some(message) = kernoid_mime::Message::parse_headers(&raw[..]) else {
            return "550 5.6.0 The message could not be parsed".into();
        };
        let senders: Vec<String> = message
            .from()
            .map(|from| from.mailboxes().filter_map(|addr| addr.address()).map(str::to_lowercase).collect())
            .unwrap_or_default();
        if senders.is_empty() {
            return "550 5.6.0 The message has no From".into();
        }
        for sender in &senders {
            if !is_own(&self.inner.mail, account.id, sender).await {
                return format!("550 5.7.1 You may not send as {sender}");
            }
        }
        let has_date = message.date().is_some();
        let has_message_id = message.message_id().is_some();
        drop(message);
        if let Err(reply) = crate::message::scan(&self.inner.mail, &[account.id], &[], &raw).await {
            return reply;
        }

        match self.inner.mail.count_sent(account.id, self.rcpts.len()).await {
            Ok(()) => {}
            // The message stays with the client, which tries again.
            Err(MailError::Sending(LimitError::Refused(refusal))) => {
                return if refusal.blocked {
                    "451 4.7.1 Sending is blocked for this account for now; ask your administrator".into()
                } else {
                    "451 4.7.1 You have sent as much as you may for now, try again later".into()
                };
            }
            Err(error) => {
                tracing::warn!(%error, "counting a submitted message");
                return "451 4.3.0 Temporary failure, try again later".into();
            }
        }

        let hostname = &self.inner.settings.hostname;
        let helo = self.helo.clone().unwrap_or_default();
        let mut full = format!(
            "Received: from {helo} ([{remote}])\r\n\tby {hostname} (kernoid) with ESMTPSA;\r\n\t{date}\r\n",
            remote = self.remote,
            date = crate::message::date_now(),
        );
        if !has_date {
            full.push_str(&format!("Date: {}\r\n", crate::message::date_now()));
        }
        if !has_message_id {
            full.push_str(&format!("Message-ID: <{}@{hostname}>\r\n", uuid::Uuid::now_v7()));
        }
        let mut full = full.into_bytes();
        full.extend_from_slice(&raw);
        let full = Bytes::from(full);

        // Local recipients first: when they fail for now, nothing is queued yet, and the retry skips who has it.
        let to: Vec<(&str, &[uuid::Uuid])> = self
            .rcpts
            .iter()
            .filter(|rcpt| !rcpt.remote)
            .map(|rcpt| (rcpt.address.as_str(), rcpt.accounts.as_slice()))
            .collect();
        let arrival = self.inner.mail.deliver_to_all(&from, &to, &full, false).await;
        // The sender is logged in and may use its `From` (KPR 0002, 10.1).
        if let Some(groupware) = &self.inner.groupware {
            for recipient in &arrival.stored {
                groupware.receive_imip(*recipient, &full, true).await;
            }
        }
        if arrival.error.is_some() {
            return "451 4.3.0 Temporary failure, try again later".into();
        }
        let remote: Vec<String> =
            self.rcpts.iter().filter(|rcpt| rcpt.remote).map(|rcpt| rcpt.address.clone()).collect();
        if let Some(refusal) = &arrival.refusal
            && !arrival.taken
            && remote.is_empty()
        {
            return match refusal {
                MailError::OverQuota => "452 4.2.2 The recipient's mailbox is full, try again later".into(),
                MailError::TooLarge { .. } => "552 5.3.4 Message too big for system".into(),
                _ => "550 5.2.0 The mailbox could not take the message".into(),
            };
        }
        // Who cannot get it is told to the sender by a bounce, like those whose servers refuse it.
        if !remote.is_empty() || !arrival.failed.is_empty() {
            let outgoing = Outgoing {
                tenant: account.tenant,
                account: Some(account.id),
                from: &from,
                recipients: &remote,
                failed: &arrival.failed,
                raw: full,
                lifetime: submission.queue_lifetime,
            };
            if let Err(error) = self.inner.mail.enqueue(outgoing).await {
                tracing::warn!(%error, "queueing a submitted message");
                return "451 4.3.0 Temporary failure, try again later".into();
            }
        }
        "250 2.0.0 Message accepted".into()
    }
}

#[cfg(test)]
mod tests {
    use super::plain;

    #[test]
    fn plain_tokens() {
        assert_eq!(plain("\0alice@firma.example\0secret"), Some(("alice@firma.example".into(), "secret".into())));
        assert_eq!(
            plain("alice@firma.example\0alice@firma.example\0secret").map(|(u, _)| u).as_deref(),
            Some("alice@firma.example")
        );
        assert_eq!(plain("bob@firma.example\0alice@firma.example\0secret"), None, "acting as someone else");
        assert_eq!(plain("only-one-part"), None);
    }
}
