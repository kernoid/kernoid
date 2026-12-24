// SPDX-License-Identifier: AGPL-3.0-or-later
//! Web Push (KPR 0019, 10.2): what JMAP's push subscriptions (`kernoid_jmap::push`) are sent through. A message is
//! encrypted for the device by `kernoid_crypt::ece` – `aes128gcm` of RFC 8188 with the keys of RFC 8291 – and the
//! request signed with the instance's VAPID key (RFC 8292, ES256). The worker ([`WebPush::run`]) wakes a subscription
//! when a store its account reaches changes – its own, or one shared with it; the URL is the device's push service,
//! reached through
//! `kernoid_passport::outbound` (HTTPS, public addresses). A subscription the push service no longer knows (404, 410)
//! is removed; when the push service cannot be reached or cannot take a message now, the device is woken again later.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::StreamExt;
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kernoid_crypt::jose::{self, Algorithm, SigningKey};
use kernoid_jmap::{
    Jmap,
    push::{self, Due, Pusher, Target},
    states::{EMAIL_DELIVERY, NOTIFICATION, Reach as Stores, States},
};
use kernoid_passport::outbound::Reach;
use kernoid_platform::jobs::kernoid_jobs::Backoff;
use kernoid_store::{
    MainKeys, PgPool, Purpose,
    rewrap::{Again, Place, Sealed},
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::jmap::Callers;

/// How long a push service keeps a message for a device that is away (seconds).
const TTL: &str = "86400";
/// How long changes are gathered before they are sent: a burst of changes wakes a device once.
const GATHER: Duration = Duration::from_secs(2);
/// Accounts whose devices are woken at once: a push service that answers slowly holds up only its own.
const AT_ONCE: usize = 16;

/// How long a device waits whose push service could not take a wake-up: 5 seconds, doubling, at most ten minutes …
const BACKOFF: Backoff =
    Backoff { base: Duration::from_secs(5), factor: 2.0, max: Duration::from_secs(600), jitter: 0.0 };
/// … and so often. What it was not told stays noted: the next change, and the next start, tell it.
const ATTEMPTS: u32 = 10;
/// How long a verification waits between its attempts.
const VERIFY_AGAIN: [Duration; 3] = [Duration::from_secs(5), Duration::from_secs(30), Duration::from_secs(120)];

#[derive(Debug, thiserror::Error)]
pub enum PushError {
    /// Not now: no connection, 408, 429 or 5xx.
    #[error("the push service is not available: {0}")]
    Unavailable(String),
    #[error("the push service no longer knows the subscription")]
    Gone,
    #[error("{0}")]
    Refused(String),
    #[error("the database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("a key: {0}")]
    Key(String),
    #[error("the account: {0}")]
    Account(#[from] kernoid_accounts::IdentityError),
    #[error("the states: {0}")]
    States(#[from] kernoid_jmap::SessionError),
}

/// The VAPID key of an instance.
struct Vapid {
    /// ES256 on P-256 (RFC 8292, 3.2).
    key: SigningKey,
    /// The public key, base64url: what the browser's subscription names and `k=` says.
    public: String,
    /// Whom the push service may contact (`sub`): the instance's primary domain.
    contact: Option<String>,
}

/// Sends push messages; one per process.
#[derive(Clone)]
pub struct WebPush {
    pool: PgPool,
    main: MainKeys,
    client: kernoid_http::Client,
    allow_private: bool,
    keys: Arc<Mutex<HashMap<Uuid, Arc<Vapid>>>>,
}

impl std::fmt::Debug for WebPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebPush").finish_non_exhaustive()
    }
}

fn context(instance: Uuid) -> Vec<u8> {
    format!("kernoid web push key {instance}").into_bytes()
}

impl WebPush {
    pub fn new(pool: PgPool, main: MainKeys, reach: Reach) -> Self {
        Self {
            pool,
            main,
            client: kernoid_passport::outbound::client_without_redirects(reach),
            allow_private: reach.allow_private,
            keys: Arc::default(),
        }
    }

    /// The instance's VAPID key, made the first time.
    async fn vapid(&self, instance: Uuid) -> Result<Arc<Vapid>, PushError> {
        if let Some(found) = self.keys.lock().expect("the keys").get(&instance) {
            return Ok(found.clone());
        }
        let stored = sqlx::query!("SELECT private_sealed FROM web_push_keys WHERE instance_id = $1", instance)
            .fetch_optional(&self.pool)
            .await?;
        let sealed = match stored {
            Some(row) => row.private_sealed,
            None => {
                let key = SigningKey::generate(Algorithm::Es256).map_err(|error| PushError::Key(error.to_string()))?;
                let sealed = self
                    .main
                    .seal_secret(Purpose::WebPushKey, &context(instance), key.to_pkcs8())
                    .map_err(|error| PushError::Key(error.to_string()))?;
                // Two processes may make one at once: the first stays.
                sqlx::query!(
                    "INSERT INTO web_push_keys (instance_id, private_sealed, public_key) VALUES ($1, $2, $3)
                     ON CONFLICT (instance_id) DO NOTHING",
                    instance,
                    sealed,
                    &key.public_key().point(),
                )
                .execute(&self.pool)
                .await?;
                sqlx::query_scalar!("SELECT private_sealed FROM web_push_keys WHERE instance_id = $1", instance)
                    .fetch_one(&self.pool)
                    .await?
            }
        };
        let (pkcs8, _) =
            self.main.open_secret(&context(instance), &sealed).map_err(|error| PushError::Key(error.to_string()))?;
        let key = SigningKey::from_pkcs8(&pkcs8).map_err(|error| PushError::Key(error.to_string()))?;
        if key.algorithm() != Algorithm::Es256 {
            return Err(PushError::Key("the VAPID key is not an ECDSA P-256 key".into()));
        }
        let contact = sqlx::query_scalar!(
            "SELECT domain FROM instance_domains WHERE instance_id = $1 ORDER BY is_primary DESC, domain LIMIT 1",
            instance,
        )
        .fetch_optional(&self.pool)
        .await?
        .map(|domain| format!("https://{domain}"));
        let vapid = Arc::new(Vapid { public: URL_SAFE_NO_PAD.encode(key.public_key().point()), key, contact });
        self.keys.lock().expect("the keys").insert(instance, vapid.clone());
        Ok(vapid)
    }

    async fn instance_of_account(&self, account: Uuid) -> Result<Uuid, PushError> {
        Ok(sqlx::query_scalar!(
            "SELECT t.instance_id FROM accounts a JOIN tenants t ON t.id = a.tenant_id WHERE a.id = $1",
            account,
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// Sends `payload` to `target`.
    pub async fn send(&self, target: &Target, payload: &Value, urgency: &str) -> Result<(), PushError> {
        self.send_as(target, payload, urgency, None).await
    }

    /// With a topic the push service keeps only the newest message of it for a device that is away (RFC 8030, 5.4).
    async fn send_as(
        &self,
        target: &Target,
        payload: &Value,
        urgency: &str,
        topic: Option<&str>,
    ) -> Result<(), PushError> {
        let url = url::Url::parse(&target.url).map_err(|error| PushError::Refused(error.to_string()))?;
        kernoid_passport::outbound::check_url(&url, self.allow_private).map_err(PushError::Refused)?;
        let vapid = self.vapid(self.instance_of_account(target.account).await?).await?;
        let token = vapid_token(&vapid, &url, jiff::Timestamp::now())?;
        let mut request = self
            .client
            .post(url)
            .header("TTL", TTL)
            .header("Urgency", urgency)
            .header("authorization", format!("vapid t={token}, k={}", vapid.public));
        if let Some(topic) = topic {
            request = request.header("Topic", topic);
        }
        let plaintext = serde_json::to_vec(payload).map_err(|error| PushError::Refused(error.to_string()))?;
        request = match &target.keys {
            Some((public, auth)) => {
                let body = kernoid_crypt::ece::encrypt(public, auth, &plaintext)
                    .map_err(|error| PushError::Key(error.to_string()))?;
                request
                    .header("content-encoding", "aes128gcm")
                    .header("content-type", "application/octet-stream")
                    .body(body)
            }
            // Without keys the push service gets the JSON as it is (RFC 8620, 7.2).
            None => request.header("content-type", "application/json").body(plaintext),
        };
        let response = request.send().await.map_err(|error| PushError::Unavailable(error.to_string()))?;
        match response.status().as_u16() {
            200..=299 => Ok(()),
            404 | 410 => Err(PushError::Gone),
            status @ (408 | 429 | 500..=599) => Err(PushError::Unavailable(format!("it answered {status}"))),
            status => Err(PushError::Refused(format!("the push service answered {status}"))),
        }
    }

    /// Sends and forgets a subscription the push service no longer knows. False: not sent, but worth another attempt.
    async fn deliver(&self, target: &Target, payload: &Value, urgency: &str, topic: Option<&str>) -> bool {
        match self.send_as(target, payload, urgency, topic).await {
            Ok(()) => {}
            Err(error @ PushError::Unavailable(_)) => {
                tracing::info!(%error, subscription = %target.id, "a push was not sent, it is tried again");
                return false;
            }
            Err(PushError::Gone) => {
                if let Err(error) = push::remove(&self.pool, target.id).await {
                    tracing::warn!(%error, "removing a push subscription");
                }
            }
            Err(error) => tracing::info!(%error, subscription = %target.id, "a push was not sent"),
        }
        true
    }

    /// Sends `message` to the subscriptions of `account` that want `kind` – no types, or this one among them.
    pub async fn tell(&self, account: Uuid, kind: &str, message: &Value, urgency: &str) -> sqlx::Result<()> {
        for target in self.wanting(account, kind).await? {
            self.deliver(&target, message, urgency, None).await;
        }
        Ok(())
    }

    /// Like [`WebPush::tell`], for a message that says all an older one of its kind said: a device that was away gets
    /// the newest alone, and one that is sent twice once. False: some device was not told, and may be later.
    async fn tell_newest(&self, account: Uuid, kind: &str, message: &Value, urgency: &str) -> sqlx::Result<bool> {
        let mut told = true;
        for target in self.wanting(account, kind).await? {
            let topic = topic(target.id, kind, urgency);
            told &= self.deliver(&target, message, urgency, Some(&topic)).await;
        }
        Ok(told)
    }

    /// The subscriptions of `account` that want `kind`.
    async fn wanting(&self, account: Uuid, kind: &str) -> sqlx::Result<Vec<Target>> {
        let wants = |types: &Option<Vec<String>>| types.as_ref().is_none_or(|types| types.iter().any(|t| t == kind));
        Ok(push::due(&self.pool, account)
            .await?
            .into_iter()
            .filter(|due| wants(&due.types))
            .map(|due| due.target)
            .collect())
    }

    /// Wakes the devices of whoever reaches an account that changed, until `stop`. At the start, and when changes
    /// were missed, every subscription is compared with what is now.
    pub async fn run(self, events: kernoid_store::feed::Feed, jmap: Jmap, callers: Callers, stop: CancellationToken) {
        use tokio::sync::broadcast::error::{RecvError, TryRecvError};
        let mut changes = events.subscribe();
        let mut cleaned = tokio::time::Instant::now();
        let mut missed = true;
        // Whose devices were not all told, how often that was tried, and when to try again.
        let mut again: HashMap<Uuid, (u32, tokio::time::Instant)> = HashMap::new();
        loop {
            let mut changed = HashSet::new();
            if !missed {
                let next = again.values().map(|(_, at)| *at).min();
                let first = tokio::select! {
                    () = stop.cancelled() => return,
                    received = changes.recv() => Some(received),
                    () = tokio::time::sleep_until(next.unwrap_or_else(tokio::time::Instant::now)), if next.is_some() => None,
                };
                match first {
                    Some(Ok(account)) => _ = changed.insert(account),
                    Some(Err(RecvError::Lagged(_))) => missed = true,
                    Some(Err(RecvError::Closed)) => return,
                    None => {}
                }
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(GATHER) => {}
                }
            }
            loop {
                match changes.try_recv() {
                    Ok(account) => _ = changed.insert(account),
                    Err(TryRecvError::Lagged(_)) => missed = true,
                    Err(TryRecvError::Empty | TryRecvError::Closed) => break,
                }
            }
            missed |= changed.contains(&kernoid_store::feed::EVERY_ACCOUNT);
            match self.whom(&changed, std::mem::take(&mut missed)).await {
                Ok(mut whom) => {
                    // Whoever waits for another attempt is looked at for all it reaches: what it missed may be anywhere.
                    let now = tokio::time::Instant::now();
                    whom.extend(again.iter().filter(|(_, (_, at))| *at <= now).map(|(account, _)| (*account, None)));
                    let left: Vec<(Uuid, bool)> = futures_util::stream::iter(whom)
                        .map(|(account, changed)| {
                            let (this, jmap, callers) = (&self, &jmap, &callers);
                            async move {
                                let told = match this.wake(jmap, callers, account, changed.as_ref()).await {
                                    Ok(told) => told,
                                    Err(error) => {
                                        tracing::warn!(%error, %account, "push");
                                        true
                                    }
                                };
                                (account, told)
                            }
                        })
                        .buffer_unordered(AT_ONCE)
                        .collect()
                        .await;
                    for (account, told) in left {
                        let attempts = again.remove(&account).map_or(0, |(attempts, _)| attempts) + 1;
                        if !told && attempts < ATTEMPTS {
                            let at = tokio::time::Instant::now() + BACKOFF.delay(attempts, 0.0);
                            again.insert(account, (attempts, at));
                        }
                    }
                }
                Err(error) => tracing::warn!(%error, "push: whom to wake"),
            }
            if cleaned.elapsed() > Duration::from_secs(3600) {
                cleaned = tokio::time::Instant::now();
                if let Err(error) = push::clean_up(&self.pool).await {
                    tracing::warn!(%error, "removing expired push subscriptions");
                }
            }
        }
    }

    /// Whose subscriptions to look at, and for which changed accounts – none: for all they reach.
    async fn whom(
        &self,
        changed: &HashSet<Uuid>,
        everybody: bool,
    ) -> Result<BTreeMap<Uuid, Option<BTreeSet<Uuid>>>, PushError> {
        if everybody {
            return Ok(push::everybody(&self.pool).await?.into_iter().map(|account| (account, None)).collect());
        }
        let mut whom: BTreeMap<Uuid, Option<BTreeSet<Uuid>>> = BTreeMap::new();
        for account in changed {
            for recipient in push::recipients(&self.pool, *account).await? {
                whom.entry(recipient).or_default().get_or_insert_default().insert(*account);
            }
        }
        Ok(whom)
    }

    /// Wakes the devices of `account` for what moved in the accounts `changed`, or in all it reaches. False: a push service
    /// could not take a message now.
    async fn wake(
        &self,
        jmap: &Jmap,
        callers: &Callers,
        account: Uuid,
        changed: Option<&BTreeSet<Uuid>>,
    ) -> Result<bool, PushError> {
        let mut told = true;
        // Another process, or a change of the subscription, may come in between: then once more, with what is noted now.
        for _ in 0..5 {
            let due = push::due(&self.pool, account).await?;
            if due.is_empty() {
                return Ok(true);
            }
            let Some(caller) = callers.by_id(account).await? else { return Ok(true) };
            let reach = jmap.heard(&caller).await?;
            let unknown: BTreeSet<Uuid> = due.iter().flat_map(|due| reach.beyond(&due.sent)).collect();
            let only = changed.map(|changed| changed | &unknown);
            // `Notification` is pushed by the notices themselves, as their kind and the account's choices say.
            let now = jmap.states(&reach, only.as_ref()).await?.without_type(NOTIFICATION);
            let mut again = false;
            for due in &due {
                match self.wake_one(jmap, due, &reach, &now, changed).await? {
                    Woken::Told => {}
                    Woken::Moved => again = true,
                    Woken::Unavailable => told = false,
                }
            }
            if !again {
                return Ok(told);
            }
        }
        Ok(told)
    }

    async fn wake_one(
        &self,
        jmap: &Jmap,
        due: &Due,
        reach: &Stores,
        now: &States,
        changed: Option<&BTreeSet<Uuid>>,
    ) -> Result<Woken, PushError> {
        // An account that came into sight without changing is noted, not told.
        let mut quiet = reach.beyond(&due.sent);
        if let Some(changed) = changed {
            quiet.retain(|account| !changed.contains(account));
        }
        let moved = jmap.moved(due.target.account, now, &due.sent).await?;
        let change = moved.without(&quiet).of_types(due.types.as_deref());
        if change.is_empty() && quiet.is_empty() {
            return Ok(Woken::Told);
        }
        let mut sent = due.sent.clone();
        sent.update(now.clone(), reach);
        if !push::claim(&self.pool, due, &sent).await? {
            return Ok(Woken::Moved);
        }
        if !change.is_empty() {
            let urgency = if change.names(EMAIL_DELIVERY) { "high" } else { "normal" };
            if !self.deliver(&due.target, &change.change(), urgency, None).await {
                // It was not told after all. If another process told it something since, that one said this as well.
                let noted = Due { sent, ..due.clone() };
                push::claim(&self.pool, &noted, &due.sent).await?;
                return Ok(Woken::Unavailable);
            }
        }
        Ok(Woken::Told)
    }
}

/// What became of a subscription looked at.
enum Woken {
    /// It knows what there is to know.
    Told,
    /// It was told something else meanwhile, and has to be read again.
    Moved,
    /// The push service could not take the message now.
    Unavailable,
}

impl Pusher for WebPush {
    fn verify(&self, target: Target, verification: Value) {
        let this = self.clone();
        tokio::spawn(async move {
            for wait in VERIFY_AGAIN {
                if this.deliver(&target, &verification, "normal", None).await {
                    return;
                }
                tokio::time::sleep(wait).await;
            }
            this.deliver(&target, &verification, "normal", None).await;
        });
    }

    fn server_key(&self, tenant: Uuid) -> futures_util::future::BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let instance = sqlx::query_scalar!("SELECT instance_id FROM tenants WHERE id = $1", tenant)
                .fetch_one(&self.pool)
                .await
                .ok()?;
            match self.vapid(instance).await {
                Ok(vapid) => Some(vapid.public.clone()),
                Err(error) => {
                    tracing::warn!(%error, "the VAPID key");
                    None
                }
            }
        })
    }
}

/// Notifications' pushes (KPR 0019, 2): a `StateChange` of the type `Notification` to the account's subscriptions
/// that want it (no types, or `Notification` among them).
impl kernoid_platform::notify::Pusher for WebPush {
    fn push<'a>(
        &'a self,
        recipient: &'a str,
        state: &'a str,
        urgency: kernoid_platform::notify::policy::Urgency,
    ) -> futures_util::future::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let Ok(account) = Uuid::parse_str(recipient) else { return Ok(()) };
            let change = json!({
                "@type": "StateChange",
                "changed": { account.to_string(): { "Notification": state } },
            });
            let urgency = match urgency {
                kernoid_platform::notify::policy::Urgency::Low => "low",
                kernoid_platform::notify::policy::Urgency::Normal => "normal",
                kernoid_platform::notify::policy::Urgency::High | kernoid_platform::notify::policy::Urgency::Urgent => {
                    "high"
                }
            };
            match self.tell_newest(account, NOTIFICATION, &change, urgency).await {
                Ok(true) => Ok(()),
                Ok(false) => Err("a push service is not available".into()),
                Err(error) => Err(error.to_string()),
            }
        })
    }
}

/// The topic of a message to a subscription: at most 32 characters of base64url (RFC 8030, 5.4) that tell the push
/// service nothing. A message that is not urgent does not take the place of one that is.
fn topic(subscription: Uuid, kind: &str, urgency: &str) -> String {
    // The id of a subscription is known to its account alone.
    let hash = kernoid_crypt::secret::keyed(subscription.as_bytes(), format!("topic {kind} {urgency}").as_bytes());
    URL_SAFE_NO_PAD.encode(&hash[..24])
}

/// The VAPID token (RFC 8292, 2): a JWT signed with ES256 for the push service's origin, valid for 12 hours.
fn vapid_token(vapid: &Vapid, url: &url::Url, now: jiff::Timestamp) -> Result<String, PushError> {
    let mut claims = json!({
        "aud": url.origin().ascii_serialization(),
        "exp": now.as_second() + 12 * 3600,
    });
    if let Some(contact) = &vapid.contact {
        claims["sub"] = json!(contact);
    }
    // The header as written since the first release – its own order of members, signed as these bytes.
    jose::sign_raw(&vapid.key, r#"{"typ":"JWT","alg":"ES256"}"#, claims.to_string().as_bytes())
        .map_err(|error| PushError::Key(error.to_string()))
}

/// The Web Push keys of instances, as something the main key seals.
pub fn under_main_key(pool: &PgPool) -> Place {
    Place::rows(
        pool,
        Purpose::WebPushKey,
        |pool| async move {
            let rows = sqlx::query!("SELECT instance_id, private_sealed FROM web_push_keys").fetch_all(&pool).await?;
            Ok(rows
                .into_iter()
                .map(|row| Sealed {
                    key: row.instance_id,
                    context: context(row.instance_id),
                    sealed: row.private_sealed,
                })
                .collect())
        },
        |pool, again: Again<Uuid>| async move {
            Ok(sqlx::query!(
                "UPDATE web_push_keys SET private_sealed = $2 WHERE instance_id = $1 AND private_sealed = $3",
                again.key,
                again.new,
                again.old
            )
            .execute(&pool)
            .await?
            .rows_affected())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(text: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(text).unwrap()
    }

    #[test]
    fn a_topic_is_one_per_subscription_kind_and_urgency() {
        let (one, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let first = topic(one, NOTIFICATION, "normal");
        assert_eq!(first, topic(one, NOTIFICATION, "normal"));
        // RFC 8030, 5.4: at most 32 characters of base64url.
        assert_eq!(first.len(), 32);
        assert!(first.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)));
        for another in
            [topic(other, NOTIFICATION, "normal"), topic(one, "Email", "normal"), topic(one, NOTIFICATION, "high")]
        {
            assert_ne!(first, another);
        }
    }

    #[test]
    fn a_vapid_token_names_the_origin_and_verifies() {
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let public = key.public_key().point();
        let vapid = Vapid { public: URL_SAFE_NO_PAD.encode(&public), key, contact: Some("https://mail.test".into()) };
        let url = url::Url::parse("https://push.example.net/wpush/v2/abc").unwrap();
        let token = vapid_token(&vapid, &url, jiff::Timestamp::from_second(1_000_000).unwrap()).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        let claims: Value = serde_json::from_slice(&b64(parts[1])).unwrap();
        assert_eq!(claims, json!({ "aud": "https://push.example.net", "exp": 1_043_200, "sub": "https://mail.test" }));
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED, &public)
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &b64(parts[2]))
            .unwrap();
    }

    /// The VAPID header on the wire – pinned before JOSE moved to kernoid-crypt (2026-12-20); keep. ES256 signs with a
    /// random nonce: header and claims are compared, the signature verified (the key of RFC 7515, A.3).
    #[test]
    fn the_vapid_token_stays_as_it_was() {
        let point = [
            &[4][..],
            &b64("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"),
            &b64("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"),
        ]
        .concat();
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
        let key = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &b64("jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"),
            &point,
        )
        .unwrap();
        let url = url::Url::parse("https://push.example.net:8443/wpush/v2/abc").unwrap();
        for (contact, expected) in [(Some("https://mail.test".to_owned()), WITH_CONTACT), (None, WITHOUT_CONTACT)] {
            let pkcs8 = key.to_pkcs8v1().unwrap();
            let key = SigningKey::from_pkcs8(pkcs8.as_ref()).unwrap();
            let vapid = Vapid { public: URL_SAFE_NO_PAD.encode(&point), key, contact };
            let token = vapid_token(&vapid, &url, jiff::Timestamp::from_second(1_800_000_000).unwrap()).unwrap();
            let (input, signature) = token.rsplit_once('.').unwrap();
            assert_eq!(input, expected);
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED, &point)
                .verify(input.as_bytes(), &b64(signature))
                .unwrap();
        }
    }

    const WITH_CONTACT: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL3B1c2guZXhhbXBsZS5uZXQ6ODQ0MyIsImV4cCI6MTgwMDA0MzIwMCwic3ViIjoiaHR0cHM6Ly9tYWlsLnRlc3QifQ";
    const WITHOUT_CONTACT: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL3B1c2guZXhhbXBsZS5uZXQ6ODQ0MyIsImV4cCI6MTgwMDA0MzIwMH0";
}
