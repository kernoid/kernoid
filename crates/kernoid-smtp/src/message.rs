// SPDX-License-Identifier: AGPL-3.0-or-later
//! What happens to a message once its data is read (KPR 0002, 9.3 and 9.4). On the MX: the loop check, DKIM, ARC
//! and DMARC with kernoid's `auth` (SPF and iprev were checked with `MAIL FROM` and `EHLO`), a refusal for DMARC
//! `p=reject`, the malware scan, the basic spam filter, and then the headers kernoid adds in front – `Received`
//! (RFC 5321, 4.4), `Authentication-Results` (RFC 8601), `Received-SPF` (RFC 7208, 9.1) and `X-Spam-Status`. The
//! message goes to every recipient's account at once – there is no queue for incoming mail, and `250` means stored.

use std::collections::BTreeSet;

use bytes::Bytes;
use kernoid_mail::MailError;
use uuid::Uuid;

use crate::{
    auth::{
        DkimResult, DmarcResult, IprevResult, SpfOutput, SpfResult, arc, dkim,
        dmarc::{self, Policy},
        message::Message,
        results::{AuthenticationResults, received_spf},
        spf::SpfParameters,
    },
    session::Session,
    spam::{self, Signals},
};

/// Checks a message for malware before it is accepted (`Mail::scan_message`); the reply that refuses it.
pub(crate) async fn scan(
    mail: &kernoid_mail::Mail,
    accounts: &[uuid::Uuid],
    tenants: &[uuid::Uuid],
    raw: &[u8],
) -> Result<(), String> {
    let content = Bytes::copy_from_slice(raw);
    match mail.scan_message(accounts, tenants, &content).await {
        Ok(()) => Ok(()),
        Err(MailError::Refused(kernoid_store::scan::Refused::Infected(name))) => {
            let name: String = name.chars().filter(|c| !c.is_control()).collect();
            Err(format!("554 5.7.1 Rejected: the message contains malware ({name})"))
        }
        Err(MailError::Refused(kernoid_store::scan::Refused::Unavailable)) => {
            Err("451 4.7.1 The message could not be checked for malware, try again later".into())
        }
        Err(error) => {
            tracing::warn!(%error, "scanning a message for malware");
            Err("451 4.3.0 Temporary failure, try again later".into())
        }
    }
}

/// The longest header section taken, in bytes: far more than any program writes, and little enough to read everything in
/// it more than once.
const MAX_HEADER: usize = 1024 * 1024;

/// Domains in `From` that are checked; a message naming more is refused.
const MAX_FROM_DOMAINS: usize = 10;

/// The reply to a message whose header section kernoid does not take: too long, or not with one `From` (RFC 5322, 3.6) –
/// programs show one of several, and not the same one that was checked.
pub(crate) fn refuse_header(raw: &[u8]) -> Result<(), String> {
    if header_end(raw) > MAX_HEADER {
        return Err("552 5.3.4 The header of the message is too long".into());
    }
    let message = Message::parse(raw);
    if message.all("From").count() > 1 {
        return Err("550 5.6.0 The message has more than one From header".into());
    }
    Ok(())
}

/// What the checks found about a message on the MX.
struct Checked {
    /// The headers to put in front of the message, with their line ends.
    headers: String,
    junk: bool,
    dmarc_pass: bool,
    /// SPF shows that the envelope's sender is who it says: a bounce to it reaches whoever sent the message.
    sender_shown: bool,
}

impl Session {
    /// The response to `DATA` (or the last `BDAT`): the message read goes in, by MX or by submission.
    pub(crate) async fn finish(&mut self) -> String {
        if self.inner.submission.is_some() {
            self.finish_submission().await
        } else {
            self.finish_message().await
        }
    }

    /// Checks, scores and delivers the message read.
    pub(crate) async fn finish_message(&mut self) -> String {
        let raw = without_own_results(&std::mem::take(&mut self.message), &self.inner.settings.hostname);
        if self.mail_from.is_none() || self.rcpts.is_empty() {
            return "503 5.5.1 RCPT is required first".into();
        }
        let checked = match self.check(&raw).await {
            Ok(checked) => checked,
            Err(reply) => return reply,
        };

        let accounts: Vec<Uuid> = self.rcpts.iter().flat_map(|rcpt| rcpt.accounts.iter().copied()).collect();
        let tenants: Vec<Uuid> =
            self.rcpts.iter().filter_map(|rcpt| rcpt.bounce_to.as_ref().map(|(_, tenant)| *tenant)).collect();
        if let Err(reply) = scan(&self.inner.mail, &accounts, &tenants, &raw).await {
            return reply;
        }

        let mut full = checked.headers.into_bytes();
        full.extend_from_slice(&raw);
        let full = Bytes::from(full);
        let from = self.mail_from.as_ref().map(|from| from.address.clone()).unwrap_or_default();
        let mail = &self.inner.mail;

        let to: Vec<(&str, &[Uuid])> =
            self.rcpts.iter().map(|rcpt| (rcpt.address.as_str(), rcpt.accounts.as_slice())).collect();
        let arrival = mail.deliver_to_all(&from, &to, &full, checked.junk).await;
        // Invitations count only when the `From` is shown to be the sender's (KPR 0004, 7).
        if let Some(groupware) = &self.inner.groupware {
            for account in &arrival.stored {
                groupware.receive_imip(*account, &full, checked.dmarc_pass).await;
            }
        }
        // The sending server tries again; whoever has it by then skips it as a duplicate.
        if arrival.error.is_some() {
            return "451 4.3.0 Temporary failure, try again later".into();
        }
        if let Some(refusal) = &arrival.refusal {
            // Somebody has the message and somebody cannot get it: one reply cannot say both. A bounce does – but only
            // to a sender who sent it, not to whom a forger names; else the sending server is told to try again.
            let told = arrival.taken && checked.sender_shown && !checked.junk && !from.is_empty();
            if !told {
                return match refusal {
                    MailError::OverQuota => "452 4.2.2 Mailbox full, try again later".into(),
                    MailError::TooLarge { .. } => "552 5.3.4 Message too big for system".into(),
                    _ => "550 5.2.0 The mailbox could not take the message".into(),
                };
            }
            let account = to
                .iter()
                .find(|(address, _)| arrival.failed.iter().any(|failure| failure.recipient == *address))
                .and_then(|(_, accounts)| accounts.first());
            if let Some(account) = account
                && let Err(error) = mail.tell_sender(*account, &from, &arrival.failed, full.clone()).await
            {
                tracing::warn!(%error, "queueing a bounce");
                return "451 4.3.0 Temporary failure, try again later".into();
            }
        }
        // Last, as it is not known again when the message is given again.
        for (to, tenant) in self.rcpts.iter().filter_map(|rcpt| rcpt.bounce_to.as_ref()) {
            if let Err(error) = mail.forward_bounce(*tenant, to, full.clone()).await {
                tracing::warn!(%error, "sending a bounce on to the original sender");
                return "451 4.3.0 Temporary failure, try again later".into();
            }
        }
        "250 2.0.0 Message accepted for delivery".into()
    }

    /// The checks of KPR 0002, 9.3 on `raw`: the headers to add, or the reply that refuses the message.
    async fn check(&mut self, raw: &[u8]) -> Result<Checked, String> {
        let settings = &self.inner.settings;
        let hostname = settings.hostname.as_str();
        refuse_header(raw)?;
        let message = Message::parse(raw);
        if message.headers.is_empty() {
            return Err("550 5.6.0 The message could not be parsed".into());
        }
        if message.all("Received").count() >= settings.max_received {
            return Err("554 5.4.6 Too many Received headers, the message is looping".into());
        }
        let Some(mail_from) = self.mail_from.as_ref() else {
            return Err("503 5.5.1 MAIL is required first".into());
        };
        let helo = self.helo.clone().unwrap_or_default();
        let dns = &self.inner.dns;
        let spf_params = SpfParameters::mail_from(self.remote, &helo, hostname, &mail_from.address);
        let spf = mail_from.spf.clone().unwrap_or_else(|| SpfOutput::new(mail_from.domain.clone()));

        let dkim = dkim::verify(dns, &message).await;
        let arc = arc::verify(dns, &message).await;
        let from_domains: BTreeSet<String> = message.from_domains().into_iter().collect();
        if from_domains.len() > MAX_FROM_DOMAINS {
            return Err("550 5.6.0 The message names too many senders".into());
        }
        let from_domains: Vec<String> = from_domains.into_iter().collect();
        let dmarc = dmarc::verify(dns, &from_domains, &mail_from.domain, &spf, &dkim).await;
        let dmarc_result = dmarc.result();
        let dmarc_failed = dmarc_result == DmarcResult::Fail;
        if dmarc_failed && dmarc.policy() == Policy::Reject {
            return Err("550 5.7.1 Rejected by the sender's DMARC policy".into());
        }
        // The sender's domain asks to refuse what fails, and DNS does not say whether this does.
        if dmarc_result == DmarcResult::TempError && dmarc.policy() == Policy::Reject {
            return Err("451 4.7.0 The sender could not be checked, try again later".into());
        }

        let header_from = message.first_from_address().to_lowercase();
        let dmarc_pass = dmarc_result == DmarcResult::Pass;
        // Whether any of the domains named is kernoid's own, with nothing to show for it.
        let mut spoofs_local_domain = false;
        for domain in from_domains.iter().filter(|domain| !domain.is_empty() && !dmarc_pass) {
            let shown = spf.result() == SpfResult::Pass && mail_from.domain.eq_ignore_ascii_case(domain)
                || dkim.iter().any(|output| {
                    output.result() == &DkimResult::Pass
                        && output.signature().is_some_and(|signature| signature.domain.eq_ignore_ascii_case(domain))
                });
            spoofs_local_domain |= !shown && self.inner.mail.serves_domain(domain).await.unwrap_or(false);
        }
        let headers_of = |name: &str| message.first(name).is_some();
        let signals = Signals {
            spf_mail_from: Some(spf.result()),
            spf_ehlo: self.spf_ehlo.as_ref().map(SpfOutput::result),
            dkim: dkim.iter().map(|output| output.result().clone()).collect(),
            dmarc: Some(dmarc_result),
            iprev: self.iprev.as_ref().map(|iprev| iprev.result.clone()),
            has_message_id: headers_of("Message-ID"),
            has_date: headers_of("Date"),
            has_from: !header_from.is_empty(),
            spoofs_local_domain,
        };
        let verdict = spam::score(&signals);
        let junk = verdict.is_spam(settings.junk_score) || (dmarc_failed && dmarc.policy() == Policy::Quarantine);

        let mut results = AuthenticationResults::new(hostname);
        if let Some(iprev) = &self.iprev {
            results = results.with_iprev_result(iprev, self.remote);
        }
        let results = results
            .with_spf_result(&spf, &spf_params)
            .with_dkim_results(&dkim)
            .with_arc_result(&arc, self.remote)
            .with_dmarc_result(&dmarc);
        let mut headers = self.received(&helo);
        headers.push_str(&results.to_header());
        headers.push_str(&received_spf(&spf, &spf_params));
        headers.push_str(&verdict.header(settings.junk_score));
        Ok(Checked { headers, junk, dmarc_pass, sender_shown: spf.result() == SpfResult::Pass })
    }

    /// The `Received` header of the MX (RFC 5321, 4.4): the client's name and address, and how it came.
    fn received(&self, helo: &str) -> String {
        let name = match &self.iprev {
            Some(iprev) if iprev.result == IprevResult::Pass => {
                iprev.ptr.as_ref().and_then(|names| names.first()).map(|name| name.trim_end_matches('.').to_owned())
            }
            _ => None,
        };
        let name = name.unwrap_or_else(|| "unknown".into());
        let helo: String = helo.chars().filter(|c| !c.is_control() && !matches!(c, '(' | ')')).collect();
        let mut header = format!("Received: from {helo} ({name} [{}])\r\n", self.remote);
        let protocol = match &self.tls {
            Some(tls) => {
                header.push_str(&format!("\t(using {tls})\r\n"));
                "ESMTPS"
            }
            None => "ESMTP",
        };
        header.push_str(&format!(
            "\tby {} (kernoid) with {protocol};\r\n\t{}\r\n",
            self.inner.settings.hostname,
            date_now()
        ));
        header
    }
}

/// The message without `Authentication-Results` headers that claim kernoid's host name – only kernoid may write
/// those (RFC 8601, 5).
pub(crate) fn without_own_results(raw: &[u8], hostname: &str) -> Vec<u8> {
    let body_start = header_end(raw);
    let (header, body) = raw.split_at(body_start);
    let mut kept = Vec::with_capacity(raw.len());
    // Field by field: a line and those that continue it.
    let mut field = 0;
    let mut position = 0;
    let mut keep = |field: &[u8]| {
        if !is_own_result(field, hostname) {
            kept.extend_from_slice(field);
        }
    };
    for line in header.split_inclusive(|byte| *byte == b'\n') {
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            keep(&header[field..position]);
            field = position;
        }
        position += line.len();
    }
    keep(&header[field..]);
    kept.extend_from_slice(body);
    kept
}

/// Where the header section ends: after its empty line, or at the end of a message without a body.
fn header_end(raw: &[u8]) -> usize {
    let mut position = 0;
    for line in raw.split_inclusive(|byte| *byte == b'\n') {
        position += line.len();
        if line == b"\r\n" || line == b"\n" {
            return position - line.len();
        }
    }
    raw.len()
}

/// Whether a header field – all its lines – is an `Authentication-Results` whose authserv-id is `hostname`, or whose
/// authserv-id cannot be read: another program might read `hostname` there.
fn is_own_result(field: &[u8], hostname: &str) -> bool {
    let Some(colon) = field.iter().position(|byte| *byte == b':') else { return false };
    let (name, value) = field.split_at(colon);
    if !name.trim_ascii().eq_ignore_ascii_case(b"Authentication-Results") {
        return false;
    }
    authserv_id(&String::from_utf8_lossy(&value[1..]))
        .is_none_or(|id| id.is_empty() || id.trim_end_matches('.').eq_ignore_ascii_case(hostname))
}

/// The authserv-id a field value starts with (RFC 8601, 2.2): a token or a quoted string, after any white space, line
/// breaks and comments; `None` if a comment or a quoted string does not end.
fn authserv_id(value: &str) -> Option<String> {
    let mut chars = value.chars().peekable();
    let mut depth = 0usize;
    while let Some(c) = chars.peek().copied() {
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            '\\' if depth > 0 => {
                chars.next();
            }
            _ if depth > 0 || c.is_whitespace() || c.is_control() => {}
            _ => break,
        }
        chars.next();
    }
    if depth > 0 {
        return None;
    }
    let mut id = String::new();
    if chars.next_if_eq(&'"').is_some() {
        loop {
            match chars.next()? {
                '"' => return Some(id.trim().to_owned()),
                '\\' => id.push(chars.next()?),
                c => id.push(c),
            }
        }
    }
    id.extend(chars.take_while(|c| !c.is_whitespace() && !c.is_control() && !matches!(c, ';' | '(')));
    Some(id)
}

/// Now as the date of a header (RFC 5322, 3.3), in UTC with the offset `+0000`.
pub(crate) fn date_now() -> String {
    jiff::Timestamp::now().strftime("%a, %d %b %Y %H:%M:%S +0000").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_claiming_this_host_are_removed_with_their_continuations() {
        let raw = b"Received: from a\r\nAuthentication-Results: MX.kernoid.example;\r\n\tdkim=pass header.d=bank.example\r\n\
                    Authentication-Results: mx.other.example; spf=pass\r\nSubject: hi\r\n\r\n\
                    Authentication-Results: mx.kernoid.example; in the body stays\r\n";
        let cleaned = String::from_utf8(without_own_results(raw, "mx.kernoid.example")).unwrap();
        assert!(!cleaned.contains("bank.example"));
        assert!(cleaned.contains("Authentication-Results: mx.other.example; spf=pass\r\n"));
        assert!(cleaned.starts_with("Received: from a\r\nAuthentication-Results: mx.other"));
        assert!(cleaned.ends_with("\r\n\r\nAuthentication-Results: mx.kernoid.example; in the body stays\r\n"));
        // A message with headers only, and one where the id has no separator.
        let raw = b"Authentication-Results: mx.kernoid.example\r\nSubject: x\r\n";
        assert_eq!(without_own_results(raw, "mx.kernoid.example"), b"Subject: x\r\n");
        let raw = b"Authentication-Results: mx.kernoid.example.evil; dkim=pass\r\n\r\nx";
        assert_eq!(without_own_results(raw, "mx.kernoid.example"), raw);
    }

    #[test]
    fn results_claiming_this_host_are_found_however_they_are_written() {
        for id in [
            "\r\n mx.kernoid.example; dmarc=pass",
            "(c) mx.kernoid.example; dmarc=pass",
            " (a (nested \\) one)\r\n\t) mx.kernoid.example 1; dmarc=pass",
            " \"mx.kernoid.example\"; dmarc=pass",
            " \"mx.kern\\oid.example\"; dmarc=pass",
            " MX.Kernoid.example.(x); dmarc=pass",
            " (never closed mx.kernoid.example; dmarc=pass",
            " ; dmarc=pass",
        ] {
            let raw = format!("Subject: hi\r\nAuthentication-Results:{id}\r\n\theader.from=bank.example\r\nTo: a@b.example\r\n\r\nx");
            let kept = without_own_results(raw.as_bytes(), "mx.kernoid.example");
            assert_eq!(String::from_utf8(kept).unwrap(), "Subject: hi\r\nTo: a@b.example\r\n\r\nx", "{id}");
        }
        let raw = b"Authentication-Results: (mx.kernoid.example) mx.other.example; spf=pass\r\n\r\nx";
        assert_eq!(without_own_results(raw, "mx.kernoid.example"), raw);
    }

    #[test]
    fn long_headers_and_a_second_from_are_refused() {
        assert_eq!(refuse_header(b"From: a@b.example\r\nSubject: x\r\n\r\nFrom: c@d.example\r\n"), Ok(()));
        let twice = refuse_header(b"From: a@b.example\r\nfrom: c@d.example\r\n\r\nx").unwrap_err();
        assert!(twice.starts_with("550 5.6.0"), "{twice}");
        let long = [b"From: a@b.example\r\nX: ".as_slice(), &vec![b'x'; MAX_HEADER], b"\r\n\r\nx"].concat();
        assert!(refuse_header(&long).unwrap_err().starts_with("552 5.3.4"));
        let body = [b"From: a@b.example\r\n\r\n".as_slice(), &vec![b'x'; 2 * MAX_HEADER]].concat();
        assert_eq!(refuse_header(&body), Ok(()));
    }

    #[test]
    fn dates_are_written_as_rfc_5322_has_them() {
        let date = date_now();
        assert!(date.ends_with(" +0000"), "{date}");
        assert!(
            kernoid_mime::Message::parse_headers(format!("Date: {date}\r\n\r\n").as_bytes())
                .and_then(|message| message.date())
                .is_some()
        );
    }
}
