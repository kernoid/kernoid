// SPDX-License-Identifier: AGPL-3.0-or-later
//! Web Push (KPR 0007, 3.2): what JMAP's push subscriptions (`kernoid_jmap::push`) are sent through. A message is
//! encrypted for the device – `aes128gcm` of RFC 8188 with the keys of RFC 8291 – and the request signed with the
//! instance's VAPID key (RFC 8292, ES256). The worker ([`WebPush::run`]) wakes a subscription when its account's mail
//! changes; the URL is the device's push service, reached through `kernoid_passport::outbound` (HTTPS, public addresses).
//! A subscription the push service no longer knows (404, 410) is removed.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, ECDH_P256, PrivateKey, UnparsedPublicKey},
    error::Unspecified,
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kernoid_jmap::push::{self, Due, Pusher, Target};
use kernoid_store::{MainKeys, PgPool};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// The record size written into the header; a push message is one record.
const RECORD_SIZE: u32 = 4096;
/// How long a push service keeps a message for a device that is away (seconds).
const TTL: &str = "86400";
/// How long changes are gathered before they are sent: a burst of changes wakes a device once.
const GATHER: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error)]
pub enum PushError {
    #[error("the push service no longer knows the subscription")]
    Gone,
    #[error("{0}")]
    Refused(String),
    #[error("the database: {0}")]
    Database(#[from] sqlx::Error),
    #[error("a key: {0}")]
    Key(String),
}

/// The VAPID key of an instance.
struct Vapid {
    key: EcdsaKeyPair,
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
    client: reqwest::Client,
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
    pub fn new(pool: PgPool, main: MainKeys, allow_private: bool) -> Self {
        Self {
            pool,
            main,
            client: kernoid_passport::outbound::client_without_redirects(allow_private),
            allow_private,
            keys: Arc::default(),
        }
    }

    /// The instance's VAPID key, made the first time.
    async fn vapid(&self, instance: Uuid) -> Result<Arc<Vapid>, PushError> {
        if let Some(found) = self.keys.lock().expect("the keys").get(&instance) {
            return Ok(found.clone());
        }
        let key_error = |error: Unspecified| PushError::Key(error.to_string());
        let stored = sqlx::query!("SELECT private_sealed FROM web_push_keys WHERE instance_id = $1", instance)
            .fetch_optional(&self.pool)
            .await?;
        let sealed = match stored {
            Some(row) => row.private_sealed,
            None => {
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                    .map_err(key_error)?;
                let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
                    .map_err(|error| PushError::Key(error.to_string()))?;
                let sealed = self
                    .main
                    .seal_secret(&context(instance), pkcs8.as_ref())
                    .map_err(|error| PushError::Key(error.to_string()))?;
                // Two processes may make one at once: the first stays.
                sqlx::query!(
                    "INSERT INTO web_push_keys (instance_id, private_sealed, public_key) VALUES ($1, $2, $3)
                     ON CONFLICT (instance_id) DO NOTHING",
                    instance,
                    sealed,
                    key.public_key().as_ref(),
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
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
            .map_err(|error| PushError::Key(error.to_string()))?;
        let contact = sqlx::query_scalar!(
            "SELECT domain FROM instance_domains WHERE instance_id = $1 ORDER BY is_primary DESC, domain LIMIT 1",
            instance,
        )
        .fetch_optional(&self.pool)
        .await?
        .map(|domain| format!("https://{domain}"));
        let vapid = Arc::new(Vapid { public: URL_SAFE_NO_PAD.encode(key.public_key().as_ref()), key, contact });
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
        let url = url::Url::parse(&target.url).map_err(|error| PushError::Refused(error.to_string()))?;
        kernoid_passport::outbound::check_url(&url, self.allow_private).map_err(PushError::Refused)?;
        let vapid = self.vapid(self.instance_of_account(target.account).await?).await?;
        let token = vapid_token(&vapid, &url, jiff::Timestamp::now())?;
        let mut request = self
            .client
            .post(url)
            .header("TTL", TTL)
            .header("Urgency", urgency)
            .header(reqwest::header::AUTHORIZATION, format!("vapid t={token}, k={}", vapid.public));
        let plaintext = serde_json::to_vec(payload).map_err(|error| PushError::Refused(error.to_string()))?;
        request = match &target.keys {
            Some((public, auth)) => {
                let mut salt = [0u8; 16];
                SystemRandom::new().fill(&mut salt).map_err(|error| PushError::Key(error.to_string()))?;
                let sender = PrivateKey::generate(&ECDH_P256).map_err(|error| PushError::Key(error.to_string()))?;
                let body = encrypt(public, auth, &sender, salt, &plaintext)
                    .map_err(|error| PushError::Key(error.to_string()))?;
                request
                    .header(reqwest::header::CONTENT_ENCODING, "aes128gcm")
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(body)
            }
            // Without keys the push service gets the JSON as it is (RFC 8620, 7.2).
            None => request.header(reqwest::header::CONTENT_TYPE, "application/json").body(plaintext),
        };
        let response = request.send().await.map_err(|error| PushError::Refused(error.without_url().to_string()))?;
        match response.status().as_u16() {
            200..=299 => Ok(()),
            404 | 410 => Err(PushError::Gone),
            status => Err(PushError::Refused(format!("the push service answered {status}"))),
        }
    }

    /// Sends and forgets a subscription the push service no longer knows.
    async fn deliver(&self, target: &Target, payload: &Value, urgency: &str) {
        match self.send(target, payload, urgency).await {
            Ok(()) => {}
            Err(PushError::Gone) => {
                if let Err(error) = push::remove(&self.pool, target.id).await {
                    tracing::warn!(%error, "removing a push subscription");
                }
            }
            Err(error) => tracing::info!(%error, subscription = %target.id, "a push was not sent"),
        }
    }

    /// Wakes the subscriptions of accounts whose mail changed, until `stop`.
    pub async fn run(self, events: kernoid_mail::MailEvents, mail: kernoid_mail::Mail, stop: CancellationToken) {
        let mut changes = events.subscribe();
        let mut cleaned = tokio::time::Instant::now();
        loop {
            let first = tokio::select! {
                () = stop.cancelled() => return,
                received = changes.recv() => received,
            };
            let mut accounts = HashSet::new();
            match first {
                Ok(account) => {
                    accounts.insert(account);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(GATHER) => {}
            }
            while let Ok(account) = changes.try_recv() {
                accounts.insert(account);
            }
            for account in accounts {
                if let Err(error) = self.wake(&mail, account).await {
                    tracing::warn!(%error, %account, "push");
                }
            }
            if cleaned.elapsed() > Duration::from_secs(3600) {
                cleaned = tokio::time::Instant::now();
                if let Err(error) = push::clean_up(&self.pool).await {
                    tracing::warn!(%error, "removing expired push subscriptions");
                }
            }
        }
    }

    async fn wake(&self, mail: &kernoid_mail::Mail, account: Uuid) -> Result<(), PushError> {
        let due = push::due(&self.pool, account).await?;
        if due.is_empty() {
            return Ok(());
        }
        let state = match mail.state(account).await {
            Ok(state) => state.to_string(),
            // An account without mail store (yet): nothing to say.
            Err(_) => return Ok(()),
        };
        let inbox = push::inbox_uid(&self.pool, account).await?;
        for subscription in due {
            self.wake_one(&subscription, account, &state, inbox).await?;
        }
        Ok(())
    }

    async fn wake_one(&self, due: &Due, account: Uuid, state: &str, inbox: Option<i64>) -> Result<(), PushError> {
        let Some(change) = push::change_for(due, account, state, inbox) else {
            return Ok(());
        };
        if !push::claim(&self.pool, due, state, inbox).await? {
            return Ok(());
        }
        let delivery = change["changed"][account.to_string()].get("EmailDelivery").is_some();
        self.deliver(&due.target, &change, if delivery { "high" } else { "normal" }).await;
        Ok(())
    }
}

impl Pusher for WebPush {
    fn verify(&self, target: Target, verification: Value) {
        let this = self.clone();
        tokio::spawn(async move { this.deliver(&target, &verification, "normal").await });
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
            let due = push::due(&self.pool, account).await.map_err(|error| error.to_string())?;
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
            for subscription in due {
                if subscription.types.as_ref().is_none_or(|types| types.iter().any(|t| t == "Notification")) {
                    self.deliver(&subscription.target, &change, urgency).await;
                }
            }
            Ok(())
        })
    }
}

/// The VAPID token (RFC 8292, 2): a JWT signed with ES256 for the push service's origin, valid for 12 hours.
fn vapid_token(vapid: &Vapid, url: &url::Url, now: jiff::Timestamp) -> Result<String, PushError> {
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let mut claims = json!({
        "aud": url.origin().ascii_serialization(),
        "exp": now.as_second() + 12 * 3600,
    });
    if let Some(contact) = &vapid.contact {
        claims["sub"] = json!(contact);
    }
    let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
    let input = format!("{header}.{claims}");
    let signature =
        vapid.key.sign(&SystemRandom::new(), input.as_bytes()).map_err(|error| PushError::Key(error.to_string()))?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref())))
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> hmac::Tag {
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    for part in parts {
        context.update(part);
    }
    context.sign()
}

/// `plaintext` encrypted for a device (RFC 8291, 3.4; RFC 8188, 2): one record, its header with the salt and the
/// sender's public key.
fn encrypt(
    device_public: &[u8],
    auth_secret: &[u8],
    sender: &PrivateKey,
    salt: [u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, Unspecified> {
    let sender_public = sender.compute_public_key()?;
    let sender_public = sender_public.as_ref();
    // One record: the plaintext, the delimiter and the tag must fit.
    if plaintext.len() + 1 + 16 > RECORD_SIZE as usize - 86 {
        return Err(Unspecified);
    }
    let ecdh = agreement::agree(sender, UnparsedPublicKey::new(&ECDH_P256, device_public), Unspecified, |secret| {
        Ok(secret.to_vec())
    })?;
    // HKDF with SHA-256 as RFC 8291 writes it out; every output is at most one block.
    let prk_key = hmac_sha256(auth_secret, &[&ecdh]);
    let ikm = hmac_sha256(prk_key.as_ref(), &[b"WebPush: info\0", device_public, sender_public, &[1]]);
    let prk = hmac_sha256(&salt, &[ikm.as_ref()]);
    let cek = hmac_sha256(prk.as_ref(), &[b"Content-Encoding: aes128gcm\0", &[1]]);
    let nonce = hmac_sha256(prk.as_ref(), &[b"Content-Encoding: nonce\0", &[1]]);
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &cek.as_ref()[..16])?);
    let mut record = plaintext.to_vec();
    record.push(2);
    let nonce = Nonce::try_assume_unique_for_key(&nonce.as_ref()[..12])?;
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut record)?;
    let mut body = Vec::with_capacity(86 + record.len());
    body.extend_from_slice(&salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(u8::try_from(sender_public.len()).map_err(|_| Unspecified)?);
    body.extend_from_slice(sender_public);
    body.extend_from_slice(&record);
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(text: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(text.replace(' ', "")).unwrap()
    }

    /// RFC 8291, Section 5 and Appendix A.
    #[test]
    fn encrypts_as_the_rfc_example() {
        let sender =
            PrivateKey::from_private_key(&ECDH_P256, &b64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")).unwrap();
        let device_public =
            b64("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4");
        let salt: [u8; 16] = b64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = encrypt(
            &device_public,
            &b64("BTBZMqHH6r4Tts7J_aSIgg"),
            &sender,
            salt,
            b"When I grow up, I want to be a watermelon",
        )
        .unwrap();
        // The header and the ciphertext of Appendix A, one after the other.
        let mut expected = b64(concat!(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml",
            "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
        ));
        expected.extend(b64("8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"));
        assert_eq!(URL_SAFE_NO_PAD.encode(&body), URL_SAFE_NO_PAD.encode(&expected));
    }

    #[test]
    fn a_vapid_token_names_the_origin_and_verifies() {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let public = key.public_key().as_ref().to_vec();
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
        let key = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &b64("jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"),
            &point,
        )
        .unwrap();
        let url = url::Url::parse("https://push.example.net:8443/wpush/v2/abc").unwrap();
        for (contact, expected) in [(Some("https://mail.test".to_owned()), WITH_CONTACT), (None, WITHOUT_CONTACT)] {
            let pkcs8 = key.to_pkcs8v1().unwrap();
            let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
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
