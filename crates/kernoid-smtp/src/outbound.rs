// SPDX-License-Identifier: AGPL-3.0-or-later
//! Delivering the queue (KPR 0002, 10.2 and 10.4): a worker leases the due recipients of one domain, finds the route
//! (the relay, or the domain's MX hosts), delivers each message in one connection, and records every recipient's
//! result – delivered, again later, or failed for good with a bounce to the sender.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use jiff::Timestamp;
use kernoid_mail::{Delivery, Failure, Leased, Mail, MailError, Outgoing, Recipient, Unreported};
use kernoid_passport::outbound::Reach;
use rustls::pki_types::ServerName;
use tokio_util::sync::CancellationToken;

use crate::{
    Dns,
    client::{self, Client, ClientError},
    dsn,
};

/// How long a worker holds the recipients it took.
const LEASE: jiff::SignedDuration = jiff::SignedDuration::from_mins(10);
/// How often it says that it still has them, while a slow server takes its time.
const RENEW: Duration = Duration::from_secs(3 * 60);
/// Recipients taken at once.
const BATCH: i64 = 100;
/// Domains delivered to at the same time, each over one connection: a server that does not answer holds up its own mail
/// only.
const DOMAINS: usize = 20;
/// How often the worker looks for due mail when it found none.
const POLL: Duration = Duration::from_secs(15);

/// A server to hand all mail for other servers to (`[smtp.relay]`).
#[derive(Clone)]
pub struct Relay {
    pub host: String,
    pub port: u16,
    /// TLS from the start (port 465) instead of `STARTTLS`.
    pub implicit_tls: bool,
    pub credentials: Option<(String, String)>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay").field("host", &self.host).field("port", &self.port).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct OutboundSettings {
    /// The name kernoid says `EHLO` with.
    pub hostname: String,
    /// The port of other mail servers: 25; tests use another.
    pub port: u16,
    pub relay: Option<Relay>,
    pub timeout: Duration,
    /// Whether mail servers at private addresses may be reached – only where the installation trusts its senders – and
    /// whether MTA-STS policies are fetched through the environment's proxy. Mail itself never goes through one.
    pub reach: Reach,
}

impl OutboundSettings {
    pub fn from_config(smtp: &kernoid_config::Smtp, outbound: &kernoid_config::Outbound) -> Self {
        Self {
            hostname: smtp.hostname.trim_end_matches('.').to_lowercase(),
            port: 25,
            relay: smtp.relay.as_ref().map(|relay| Relay {
                host: relay.host.clone(),
                port: relay.port,
                implicit_tls: relay.implicit_tls,
                credentials: relay.username.clone().map(|username| {
                    (username, relay.password.as_ref().map(|p| p.expose().to_owned()).unwrap_or_default())
                }),
            }),
            timeout: std::time::Duration::from_secs(smtp.timeout_seconds),
            reach: Reach {
                allow_private: outbound.allow_private_networks,
                trust_proxy: outbound.trust_proxy,
            },
        }
    }
}

/// When to try again after `attempts` failed tries: 2, 5, 15 and 30 minutes, then hourly, then every four hours.
pub fn retry_after(attempts: i32) -> jiff::SignedDuration {
    match attempts {
        ..=1 => jiff::SignedDuration::from_mins(2),
        2 => jiff::SignedDuration::from_mins(5),
        3 => jiff::SignedDuration::from_mins(15),
        4 => jiff::SignedDuration::from_mins(30),
        5..=8 => jiff::SignedDuration::from_hours(1),
        _ => jiff::SignedDuration::from_hours(4),
    }
}

/// How a hop is reached.
#[derive(Debug, Clone)]
enum Tls {
    /// `STARTTLS` if offered, the certificate unchecked; plain text otherwise (RFC 7435).
    Opportunistic,
    /// TLS with a certificate valid for the host – MX hosts of an MTA-STS policy in `enforce` mode.
    Verified,
    /// The same for the relay, whose CA may be the operator's own.
    Relay,
    /// TLS with a certificate matching the host's signed TLSA records; `names` for DANE-TA.
    Dane { tlsa: crate::dane::Tlsa, names: Vec<String> },
}

#[derive(Clone)]
struct Hop {
    host: String,
    addresses: Vec<SocketAddr>,
    implicit_tls: bool,
    tls: Tls,
    credentials: Option<(String, String)>,
}

impl std::fmt::Debug for Hop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hop")
            .field("host", &self.host)
            .field("addresses", &self.addresses)
            .field("implicit_tls", &self.implicit_tls)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
enum RouteError {
    Permanent(String),
    Temporary(String),
}

#[derive(Debug, Clone)]
enum Outcome {
    Delivered,
    Retry(String),
    Failed(Failure),
}

struct Inner {
    settings: OutboundSettings,
    mail: Mail,
    dns: Dns,
    /// Opens the DKIM keys; without, mail leaves unsigned.
    main: Option<kernoid_store::MainKeys>,
}

/// The worker that delivers the queue.
#[derive(Clone)]
pub struct Outbound(Arc<Inner>);

impl std::fmt::Debug for Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbound").field("settings", &self.0.settings).finish_non_exhaustive()
    }
}

impl Outbound {
    pub fn new(settings: OutboundSettings, mail: Mail, dns: Dns, main: Option<kernoid_store::MainKeys>) -> Self {
        Self(Arc::new(Inner { settings, mail, dns, main }))
    }

    /// The message with the DKIM signatures of its `From` domain prepended, if kernoid has keys for it (KPR 0002, 10.3).
    async fn signed(&self, raw: bytes::Bytes) -> bytes::Bytes {
        let Some(main) = &self.0.main else { return raw };
        let domain = kernoid_mime::Message::parse_headers(&raw[..])
            .and_then(|message| {
                message.from().and_then(|from| from.first().and_then(|addr| addr.address().map(str::to_owned)))
            })
            .and_then(|address| address.rsplit_once('@').map(|(_, domain)| domain.to_lowercase()));
        let Some(domain) = domain else { return raw };
        match crate::dkim::sign(self.0.mail.pool(), main, &domain, &raw).await {
            Ok(signatures) if signatures.is_empty() => raw,
            Ok(signatures) => {
                let mut signed = signatures.concat().into_bytes();
                signed.extend_from_slice(&raw);
                bytes::Bytes::from(signed)
            }
            Err(error) => {
                tracing::warn!(%error, %domain, "DKIM signing failed; sending unsigned");
                raw
            }
        }
    }

    /// The resolver and its caches – tests put records into them.
    pub fn dns(&self) -> &Dns {
        &self.0.dns
    }

    /// Delivers what is due until `stop`.
    pub async fn run(self, stop: CancellationToken) {
        let mut running = Running::default();
        loop {
            // What became due meanwhile goes out while others are still waited for.
            if !stop.is_cancelled()
                && let Err(error) = self.start_due(&mut running).await
            {
                tracing::warn!(%error, "delivering the queue failed; trying again later");
            }
            if let Err(error) = self.tell_senders().await {
                tracing::warn!(%error, "telling senders what could not be delivered; trying again later");
            }
            tokio::select! {
                Some(_) = running.next() => {}
                () = stop.cancelled(), if running.is_empty() || !stop.is_cancelled() => {
                    if running.is_empty() {
                        return;
                    }
                }
                () = tokio::time::sleep(POLL) => {}
            }
        }
    }

    /// Delivers every recipient that is due now, and tells the senders what failed; returns how many recipients were
    /// handled.
    pub async fn deliver_due(&self) -> Result<usize, MailError> {
        let mut running = Running::default();
        let mut handled = 0;
        loop {
            self.start_due(&mut running).await?;
            match running.next().await {
                Some(recipients) => handled += recipients,
                None => break,
            }
        }
        self.tell_senders().await?;
        Ok(handled)
    }

    /// Starts delivering to the domains with due mail, as many as there is room for.
    async fn start_due(&self, running: &mut Running) -> Result<(), MailError> {
        while running.tasks.len() < DOMAINS {
            let busy: Vec<String> = running.domains.values().cloned().collect();
            let Some(batch) = self.0.mail.lease_due(LEASE, BATCH, &busy).await? else { break };
            let (this, domain) = (self.clone(), batch.domain.clone());
            let task = running.tasks.spawn(async move {
                let count = batch.recipients.len();
                this.deliver_batch(&batch.domain, batch.recipients).await;
                count
            });
            running.domains.insert(task.id(), domain);
        }
        Ok(())
    }

    /// Delivers to one domain, and says from time to time that it still does.
    async fn deliver_batch(&self, domain: &str, recipients: Vec<Leased>) {
        let Some(lease) = recipients.first().map(|recipient| recipient.lease) else { return };
        let renewing = async {
            loop {
                tokio::time::sleep(RENEW).await;
                if let Err(error) = self.0.mail.renew_lease(lease, LEASE).await {
                    tracing::warn!(%error, "holding on to recipients being delivered");
                }
            }
        };
        tokio::select! {
            () = self.deliver_to(domain, recipients) => {}
            () = renewing => {}
        }
    }

    async fn deliver_to(&self, domain: &str, recipients: Vec<Leased>) {
        let mut by_message: BTreeMap<uuid::Uuid, Vec<Leased>> = BTreeMap::new();
        for recipient in recipients {
            by_message.entry(recipient.message).or_default().push(recipient);
        }
        match self.routes(domain).await {
            Err(RouteError::Permanent(reason)) => {
                let outcomes = by_message.into_values().flatten().map(|recipient| {
                    let failure = Failure {
                        recipient: recipient.address.clone(),
                        remote: None,
                        reason: reason.clone(),
                        code: None,
                    };
                    (recipient, Outcome::Failed(failure))
                });
                self.record(outcomes.collect()).await;
            }
            Err(RouteError::Temporary(reason)) => self.put_off(by_message.into_values().flatten(), &reason).await,
            Ok(hops) => self.deliver_over(&hops, by_message).await,
        }
    }

    async fn put_off(&self, recipients: impl Iterator<Item = Leased>, reason: &str) {
        self.record(recipients.map(|recipient| (recipient, Outcome::Retry(reason.to_owned()))).collect()).await;
    }

    /// Opens a session over the first hop that answers and delivers every message through it. Each message's results are
    /// recorded before the next one is sent.
    async fn deliver_over(&self, hops: &[Hop], messages: BTreeMap<uuid::Uuid, Vec<Leased>>) {
        let mut last_error = String::from("no mail server could be reached");
        for hop in hops {
            let Some(mut client) = self.open(hop, &mut last_error).await else { continue };
            let mut messages = messages.into_iter();
            while let Some((id, recipients)) = messages.next() {
                let tenant = recipients[0].tenant;
                let raw = match self.0.mail.outbound_message(tenant, id).await {
                    Ok(raw) => self.signed(raw).await,
                    Err(error) => {
                        let reason = format!("the message could not be read: {error}");
                        self.put_off(recipients.into_iter(), &reason).await;
                        continue;
                    }
                };
                match self.send(&mut client, &hop.host, &raw, recipients).await {
                    Ok(results) => self.record(results).await,
                    // The connection is gone: the others wait for the next one.
                    Err((results, error)) => {
                        self.record(results).await;
                        let reason = format!("{}: {error}", hop.host);
                        self.put_off(messages.flat_map(|(_, recipients)| recipients), &reason).await;
                        return;
                    }
                }
            }
            client.quit().await;
            return;
        }
        self.put_off(messages.into_values().flatten(), &last_error).await;
    }

    /// One message over an open session. On a broken connection, the recipients not done yet come back with the
    /// error as `Err`.
    async fn send(
        &self,
        client: &mut Client,
        host: &str,
        raw: &[u8],
        recipients: Vec<Leased>,
    ) -> Result<Vec<(Leased, Outcome)>, (Vec<(Leased, Outcome)>, String)> {
        let failed = |recipient: &Leased, error: &ClientError| -> Outcome {
            if error.is_permanent() {
                let code = match error {
                    ClientError::Reply(response) => Some(response.code),
                    _ => None,
                };
                Outcome::Failed(Failure {
                    recipient: recipient.address.clone(),
                    remote: Some(host.to_owned()),
                    reason: error.to_string(),
                    code,
                })
            } else {
                Outcome::Retry(format!("{host}: {error}"))
            }
        };
        let from = recipients[0].envelope_from.clone();
        let utf8 = !from.is_ascii() || recipients.iter().any(|r| !r.address.is_ascii());
        if let Err(error) = client.mail_from(&from, raw.len(), utf8).await {
            let broken = !matches!(error, ClientError::Reply(_));
            let results = recipients.iter().map(|r| (r.clone(), failed(r, &error))).collect();
            return if broken { Err((results, error.to_string())) } else { self.reset(client, results).await };
        }
        let mut accepted = Vec::new();
        let mut results = Vec::new();
        for recipient in recipients {
            match client.rcpt_to(&recipient.address).await {
                Ok(response) if (200..300).contains(&response.code) => accepted.push(recipient),
                Ok(response) => {
                    let error = ClientError::Reply(response);
                    let outcome = failed(&recipient, &error);
                    results.push((recipient, outcome));
                }
                Err(error) => {
                    let reason = error.to_string();
                    results.extend(accepted.into_iter().map(|r| (r, Outcome::Retry(reason.clone()))));
                    let outcome = Outcome::Retry(format!("{host}: {reason}"));
                    results.push((recipient, outcome));
                    return Err((results, reason));
                }
            }
        }
        if accepted.is_empty() {
            return self.reset(client, results).await;
        }
        match client.data(raw).await {
            Ok(response) if (200..300).contains(&response.code) => {
                results.extend(accepted.into_iter().map(|r| (r, Outcome::Delivered)));
                Ok(results)
            }
            Ok(response) => {
                let error = ClientError::Reply(response);
                results.extend(accepted.iter().map(|r| (r.clone(), failed(r, &error))));
                self.reset(client, results).await
            }
            Err(error) => {
                let reason = error.to_string();
                results.extend(accepted.iter().map(|r| (r.clone(), failed(r, &error))));
                Err((results, reason))
            }
        }
    }

    async fn reset(
        &self,
        client: &mut Client,
        results: Vec<(Leased, Outcome)>,
    ) -> Result<Vec<(Leased, Outcome)>, (Vec<(Leased, Outcome)>, String)> {
        match client.rset().await {
            Ok(()) => Ok(results),
            Err(error) => Err((results, error.to_string())),
        }
    }

    /// A ready session with `hop`: greeted, `EHLO` said, TLS up where it is to be, logged in for the relay.
    async fn open(&self, hop: &Hop, last_error: &mut String) -> Option<Client> {
        for address in &hop.addresses {
            match self.open_at(hop, *address, true).await {
                Ok(client) => return Some(client),
                // Whatever keeps opportunistic TLS from starting: once more in plain text (RFC 7435).
                Err(ClientError::Tls(error)) if matches!(hop.tls, Tls::Opportunistic) && !hop.implicit_tls => {
                    tracing::info!(host = %hop.host, %error, "TLS failed; delivering without");
                    match self.open_at(hop, *address, false).await {
                        Ok(client) => return Some(client),
                        Err(error) => *last_error = format!("{}: {error}", hop.host),
                    }
                }
                Err(error) => *last_error = format!("{}: {error}", hop.host),
            }
        }
        None
    }

    async fn open_at(&self, hop: &Hop, address: SocketAddr, use_tls: bool) -> Result<Client, ClientError> {
        let settings = &self.0.settings;
        let mut client = Client::connect(address, settings.timeout).await?;
        let name = ServerName::try_from(hop.host.clone()).map_err(|error| ClientError::Tls(error.to_string()))?;
        let config = match &hop.tls {
            Tls::Verified => client::verified_tls()?,
            Tls::Relay => client::relay_tls()?,
            Tls::Opportunistic => client::unverified_tls(),
            // The certificate against the TLSA records, during the handshake.
            Tls::Dane { tlsa, names } => crate::dane::Verifier::new(tlsa.clone(), names.clone()).config(),
        };
        if hop.implicit_tls {
            client = client.into_tls(config.clone(), name.clone()).await?.0;
        }
        client.greeting().await?;
        let ehlo = client.ehlo(&settings.hostname).await?;
        if !hop.implicit_tls {
            let offered = ehlo.has_capability(crate::proto::EXT_START_TLS);
            let required = !matches!(hop.tls, Tls::Opportunistic);
            if offered && (use_tls || required) {
                // `STARTTLS` refused, no answer to the handshake, a connection that ends in it: all are TLS that
                // failed, not a server that cannot be reached.
                let failed = |error: ClientError| match error {
                    ClientError::Tls(_) => error,
                    error => ClientError::Tls(format!("STARTTLS: {error}")),
                };
                client = client.start_tls(config, name).await.map_err(failed)?.0;
                client.ehlo(&settings.hostname).await.map_err(failed)?;
            } else if required {
                return Err(ClientError::Tls(format!("{} offers no STARTTLS", hop.host)));
            }
        }
        if let Some((username, password)) = &hop.credentials {
            client.auth_plain(username, password).await?;
        }
        Ok(client)
    }

    /// Where mail for `domain` goes.
    async fn routes(&self, domain: &str) -> Result<Vec<Hop>, RouteError> {
        let settings = &self.0.settings;
        if let Some(relay) = &settings.relay {
            let addresses = self.addresses(&relay.host, relay.port).await;
            if addresses.is_empty() {
                return Err(RouteError::Temporary(format!("the relay {} has no address", relay.host)));
            }
            return Ok(vec![Hop {
                host: relay.host.clone(),
                addresses,
                implicit_tls: relay.implicit_tls,
                tls: Tls::Relay,
                credentials: relay.credentials.clone(),
            }]);
        }
        let dns = &self.0.dns;
        let hosts: Vec<String> = match dns.mx(domain).await {
            Ok(records) if records.is_empty() => vec![domain.to_owned()],
            Ok(mut records) => {
                records.sort_by_key(|mx| mx.preference);
                let hosts: Vec<String> =
                    records.iter().map(|mx| mx.exchange.trim_end_matches('.').to_lowercase()).collect();
                // A null MX (RFC 7505): the domain takes no mail.
                if hosts.iter().all(String::is_empty) {
                    return Err(RouteError::Permanent(format!("{domain} accepts no mail (null MX)")));
                }
                hosts.into_iter().filter(|host| !host.is_empty()).collect()
            }
            Err(crate::dns::DnsError::NxDomain) => {
                return Err(RouteError::Permanent(format!("the domain {domain} does not exist")));
            }
            // No MX records: the domain itself is the mail server (RFC 5321, 5.1).
            Err(crate::dns::DnsError::NoRecords) => vec![domain.to_owned()],
            Err(error) => return Err(RouteError::Temporary(format!("looking up the MX of {domain}: {error}"))),
        };
        // What the domain publishes about TLS: DANE for signed MX records, else an MTA-STS policy.
        let policy = crate::mta_sts::lookup(dns, self.0.mail.pool(), settings.reach, domain).await;
        let dnssec = match &dns.dnssec {
            Some(resolver) => match crate::dane::mx_security(resolver, domain).await {
                crate::dane::MxSecurity::Signed => {
                    dns.validates.store(true, Ordering::Relaxed);
                    Some(resolver)
                }
                crate::dane::MxSecurity::Unsigned => None,
                crate::dane::MxSecurity::Unknown(error) => {
                    if dns.validates.load(Ordering::Relaxed) || crate::dane::validates(resolver).await {
                        dns.validates.store(true, Ordering::Relaxed);
                        return Err(RouteError::Temporary(error));
                    }
                    tracing::warn!("the name servers of this system do not allow DNSSEC to be validated: no DANE");
                    None
                }
            },
            None => None,
        };
        let mut hops = Vec::new();
        let mut refused = None;
        for host in hosts {
            let mut tls = Tls::Opportunistic;
            if let Some(resolver) = dnssec {
                match crate::dane::lookup(resolver, &host, 25).await {
                    crate::dane::TlsaLookup::Secure(tlsa) => {
                        tls = Tls::Dane { tlsa, names: vec![host.clone(), domain.to_owned()] };
                    }
                    crate::dane::TlsaLookup::Unusable(error) => {
                        refused = Some(format!("{host}: TLSA records unusable: {error}"));
                        continue;
                    }
                    crate::dane::TlsaLookup::None => {}
                }
            }
            if matches!(tls, Tls::Opportunistic)
                && let Some(policy) = policy.as_ref().filter(|policy| policy.enforced())
            {
                if !policy.allows(&host) {
                    refused = Some(format!("{host} is not named by the MTA-STS policy of {domain}"));
                    continue;
                }
                tls = Tls::Verified;
            }
            let addresses = self.addresses(&host, settings.port).await;
            if !addresses.is_empty() {
                hops.push(Hop { host, addresses, implicit_tls: false, tls, credentials: None });
            }
        }
        if hops.is_empty() {
            let reason = refused.unwrap_or_else(|| format!("the mail servers of {domain} have no address"));
            return Err(RouteError::Temporary(reason));
        }
        Ok(hops)
    }

    /// The addresses of `host` that may be reached.
    async fn addresses(&self, host: &str, port: u16) -> Vec<SocketAddr> {
        let dns = &self.0.dns;
        let ips: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => dns.ips(host, 4).await.unwrap_or_default(),
        };
        ips.into_iter()
            .filter(|ip| self.0.settings.reach.allow_private || kernoid_passport::outbound::is_public(*ip))
            .map(|ip| SocketAddr::new(ip, port))
            .collect()
    }

    /// Writes each recipient's result, and removes messages that are done. Of what failed the senders are told next
    /// ([`Outbound::tell_senders`]).
    async fn record(&self, outcomes: Vec<(Leased, Outcome)>) {
        let mail = &self.0.mail;
        let mut messages = std::collections::BTreeMap::new();
        for (recipient, outcome) in outcomes {
            // What happened, for whoever runs kernoid: the recipient's domain only, never the address.
            let domain = recipient.address.rsplit_once('@').map_or("", |(_, domain)| domain).to_owned();
            let (_, refused) =
                messages.entry(recipient.message).or_insert_with(|| (recipient.envelope_from.clone(), 0usize));
            let result = match outcome {
                Outcome::Delivered => {
                    tracing::info!(%domain, message = %recipient.message, "delivered");
                    mail.outbound_delivered(&recipient).await
                }
                Outcome::Retry(reason) => {
                    let next: Timestamp = Timestamp::now() + retry_after(recipient.attempts + 1);
                    if next > recipient.expires_at {
                        tracing::warn!(%domain, message = %recipient.message, %reason, "gave up; bouncing");
                        let failure = Failure {
                            recipient: recipient.address.clone(),
                            remote: None,
                            reason: format!("gave up after trying for days: {reason}"),
                            code: None,
                        };
                        mail.outbound_failed(&recipient, &failure).await
                    } else {
                        tracing::info!(%domain, message = %recipient.message, attempt = recipient.attempts + 1, %reason, "delivery deferred");
                        mail.outbound_retry(&recipient, &reason, next).await
                    }
                }
                Outcome::Failed(failure) => {
                    tracing::warn!(%domain, message = %recipient.message, reason = %failure.reason, "delivery failed; bouncing");
                    // What another server refused, not what could not be reached.
                    *refused += usize::from(failure.code.is_some_and(|code| code >= 500));
                    mail.outbound_failed(&recipient, &failure).await
                }
            };
            match result {
                Ok(true) => {}
                Ok(false) => tracing::warn!(%domain, message = %recipient.message, "somebody else took this recipient"),
                Err(error) => tracing::warn!(%error, "recording a delivery result"),
            }
        }
        for (message, (from, refused)) in messages {
            if refused > 0 {
                mail.count_refused_of(message, &from, refused).await;
            }
            if let Err(error) = mail.outbound_finish(message).await {
                tracing::warn!(%error, "removing a delivered message");
            }
        }
    }

    /// Tells the senders of messages which recipients failed. What cannot be told now is told later: the message stays
    /// until then.
    async fn tell_senders(&self) -> Result<(), MailError> {
        let mail = &self.0.mail;
        while let Some(unreported) = mail.next_unreported(LEASE).await? {
            if !unreported.failures.is_empty() {
                match self.bounce(&unreported).await {
                    Ok(()) => {}
                    Err(error) if unreported.hopeless => {
                        tracing::warn!(%error, message = %unreported.message, "a bounce could not be sent for days; giving up");
                    }
                    Err(error) => {
                        tracing::warn!(%error, message = %unreported.message, "sending a bounce; trying again later");
                        continue;
                    }
                }
                mail.outbound_reported(&unreported).await?;
            }
            mail.outbound_finish(unreported.message).await?;
        }
        Ok(())
    }

    /// Tells the sender which recipients failed – in their inbox if the sender is local, else through the queue.
    async fn bounce(&self, unreported: &Unreported) -> Result<(), MailError> {
        let sender = unreported.envelope_from.as_str();
        // Bounces are never bounced.
        if sender.is_empty() {
            return Ok(());
        }
        let mail = &self.0.mail;
        let original = match mail.outbound_message(unreported.tenant, unreported.message).await {
            Ok(original) => original,
            // Without the message's headers the sender still learns who did not get it.
            Err(MailError::Blob(kernoid_store::BlobError::NotFound)) => bytes::Bytes::new(),
            Err(error) => return Err(error),
        };
        let hostname = &self.0.settings.hostname;
        // The same when it is made again: whoever got it before a crash skips it as a duplicate.
        let id = format!("{}.{}.bounce@{hostname}", unreported.message, unreported.reported);
        let bounce = bytes::Bytes::from(dsn::bounce(hostname, &id, sender, &original, &unreported.failures));
        let delivery = Delivery { from: "", to: sender, junk: false };
        match mail.resolve_recipient(sender).await? {
            Recipient::Account { account, .. } => {
                mail.deliver(account, bounce, delivery).await?;
            }
            Recipient::NotLocal => {
                mail.enqueue(Outgoing {
                    tenant: unreported.tenant,
                    account: None,
                    from: "",
                    recipients: &[sender.to_owned()],
                    failed: &[],
                    raw: bounce,
                    lifetime: jiff::SignedDuration::from_hours(24 * 5),
                })
                .await?;
            }
            // Forwarded mail: the first bounce is this one, and it goes to who sent the message (KPR 0002, 10.6).
            Recipient::Forwarded { to, tenant } => {
                mail.forward_bounce(tenant, &to, bounce).await?;
            }
            // Sent in the name of a group, or of somebody who takes no mail any more: to the account that sent it.
            Recipient::Group { .. } | Recipient::Disabled | Recipient::Unknown => {
                let domain = sender.rsplit_once('@').map_or("", |(_, domain)| domain);
                let Some(account) = unreported.account else {
                    tracing::info!(%domain, message = %unreported.message, "a bounce has no one to go to");
                    return Ok(());
                };
                match mail.deliver(account, bounce, delivery).await {
                    Ok(_) => {}
                    Err(error) if error.is_temporary() || matches!(error, MailError::OverQuota) => return Err(error),
                    Err(error) => {
                        tracing::info!(%error, %domain, message = %unreported.message, "a bounce has no one to go to");
                    }
                }
            }
        }
        Ok(())
    }
}

/// The domains being delivered to.
#[derive(Default)]
struct Running {
    /// Each comes back with the number of recipients it handled.
    tasks: tokio::task::JoinSet<usize>,
    domains: std::collections::HashMap<tokio::task::Id, String>,
}

impl Running {
    fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Waits for one to end; `None` if none runs.
    async fn next(&mut self) -> Option<usize> {
        let ended = self.tasks.join_next_with_id().await?;
        let (id, handled) = match ended {
            Ok((id, handled)) => (id, handled),
            Err(error) => {
                tracing::error!(%error, "delivering to a domain");
                (error.id(), 0)
            }
        };
        self.domains.remove(&id);
        Some(handled)
    }
}
