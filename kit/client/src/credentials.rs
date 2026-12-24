// SPDX-License-Identifier: MIT
//! A wallet's steps over the network (KPR 0022, 11): reading a verifier's request (OpenID4VP 1.0, by reference, also
//! with `request_uri_method=post`), sending the response, and receiving credentials an issuer offers (OpenID4VCI 1.0,
//! the pre-authorized code flow with DPoP). What is checked and built – the request object, the query, what is shown,
//! the proofs – is kernoid-credentials'; this module only carries it. The URLs it follows must be HTTPS (plain HTTP
//! only to this machine, `kernoid_credentials::secure_url`); it follows no redirects.
//!
//! OPEN: the authorization code flow (with PAR and PKCE), wallet attestations (OAuth attestation-based client
//! authentication), deferred issuance, mdoc – see KPR 0022, Open questions.

use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use kernoid_credentials::{
    holder::Held,
    openid4vci::{self, Offer, PRE_AUTHORIZED},
    openid4vp::{ReceivedRequest, VpToken, form_decode, form_encode, read_request},
    secure_url,
    trust::Anchors,
    well_known,
};
use kernoid_crypt::jose::SigningKey;
use kernoid_http::Kind;
use serde_json::{Value, json};

use crate::{Error, Result};

/// The largest document a wallet reads from a verifier or issuer.
const MAX_BODY: usize = 1 << 20;

/// A wallet's connection to verifiers and issuers.
#[derive(Debug, Clone)]
pub struct Wallet {
    http: kernoid_http::Client,
    /// The access certificate authorities whose verifiers the wallet talks to (KPR 0022, 9.3).
    anchors: Anchors,
}

/// What an issuer gave for one configuration.
pub struct Received {
    pub configuration_id: String,
    pub format: String,
    /// The credentials, each with the holder key it is bound to – a key of its own, so that two presentations are not
    /// linked by a key (KPR 0022, 11.2).
    pub credentials: Vec<(String, SigningKey)>,
    /// For the notification endpoint, if the issuer wants one.
    pub notification_id: Option<String>,
}

impl std::fmt::Debug for Received {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Received")
            .field("configuration_id", &self.configuration_id)
            .field("format", &self.format)
            .field("notification_id", &self.notification_id)
            .finish_non_exhaustive()
    }
}

/// An issuer's endpoints, from its metadata and its authorization server's.
#[derive(Debug, Clone, PartialEq)]
pub struct Issuer {
    pub credential_issuer: String,
    pub metadata: Value,
    pub token_endpoint: String,
    pub credential_endpoint: String,
    pub nonce_endpoint: Option<String>,
    pub notification_endpoint: Option<String>,
}

impl Issuer {
    /// The configuration `id` of the metadata.
    pub fn configuration(&self, id: &str) -> Option<&Value> {
        self.metadata.get("credential_configurations_supported").and_then(|c| c.get(id))
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn random() -> String {
    kernoid_crypt::secret::token_of(16).expect("the system's random numbers")
}

fn protocol(what: impl Into<String>) -> Error {
    Error::Protocol(what.into())
}

/// `application/x-www-form-urlencoded`, encoded as kernoid-credentials reads it.
fn form<K: AsRef<str>, V: AsRef<str>>(
    request: kernoid_http::RequestBuilder,
    pairs: &[(K, V)],
) -> kernoid_http::RequestBuilder {
    let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_ref(), v.as_ref())).collect();
    request.header("content-type", "application/x-www-form-urlencoded").body(form_encode(&pairs))
}

fn checked(url: &str) -> Result<&str> {
    if secure_url(url) { Ok(url) } else { Err(protocol(format!("not HTTPS: {url}"))) }
}

/// The query of a URI with a custom scheme (`openid4vp://?…`, `openid-credential-offer://?…`), or of an HTTPS link.
fn query_of(uri: &str) -> Result<BTreeMap<String, String>> {
    let query = uri.split_once('?').map(|(_, q)| q).ok_or_else(|| protocol("no query"))?;
    let query = query.split('#').next().unwrap_or(query);
    form_decode(query).map_err(|e| protocol(e.to_string()))
}

impl Wallet {
    /// A wallet trusting verifiers whose access certificates chain to `anchors`.
    pub fn new(anchors: Anchors, user_agent: &str) -> Result<Self> {
        let http = kernoid_http::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .user_agent(user_agent)
            .build()?;
        Ok(Self { http, anchors })
    }

    async fn body(response: kernoid_http::Response) -> Result<(u16, Option<String>, String)> {
        let status = response.status().as_u16();
        let nonce = response.headers().get("dpop-nonce").map(String::from);
        let text = response.text(MAX_BODY).await.map_err(|error| match error.kind() {
            Kind::TooLarge => protocol("answer too large"),
            Kind::Decode => protocol("answer not UTF-8"),
            _ => error.into(),
        })?;
        Ok((status, nonce, text))
    }

    async fn get_json(&self, url: &str) -> Result<Value> {
        let response = self.http.get(checked(url)?).header("accept", "application/json").send().await?;
        let (status, _, text) = Self::body(response).await?;
        if status != 200 {
            return Err(Error::Status(status, None));
        }
        serde_json::from_str(&text).map_err(|_| protocol(format!("not JSON: {url}")))
    }

    // ---- OpenID4VP ----

    /// Reads the request of an authorization request URI (`openid4vp://?client_id=…&request_uri=…`): fetches the
    /// request object – with `request_uri_method=post` by POST with the wallet's metadata and a nonce of its own –
    /// and checks it with [`read_request`]. Requests by value and unsigned requests are refused (KPR 0022, 5.1).
    pub async fn request(&self, uri: &str) -> Result<ReceivedRequest> {
        let query = query_of(uri)?;
        let client_id = query.get("client_id").ok_or_else(|| protocol("client_id"))?;
        if query.contains_key("request") {
            return Err(protocol("requests by value are not taken"));
        }
        let request_uri = checked(query.get("request_uri").ok_or_else(|| protocol("request_uri"))?)?;
        let (jwt, wallet_nonce) = match query.get("request_uri_method").map(String::as_str) {
            None | Some("get") => {
                let response = self.http.get(request_uri).header("accept", "application/oauth-authz-req+jwt").send();
                let (status, _, text) = Self::body(response.await?).await?;
                if status != 200 {
                    return Err(Error::Status(status, None));
                }
                (text, None)
            }
            Some("post") => {
                let nonce = random();
                let metadata = json!({
                    "vp_formats_supported": kernoid_credentials::openid4vp::formats_supported(),
                    "client_id_prefixes_supported": ["x509_hash", "x509_san_dns"],
                    "request_object_signing_alg_values_supported": ["ES256", "ES384", "ES512", "EdDSA"],
                });
                let form_pairs = [("wallet_metadata", metadata.to_string()), ("wallet_nonce", nonce.clone())];
                let response =
                    form(self.http.post(request_uri).header("accept", "application/oauth-authz-req+jwt"), &form_pairs)
                        .send()
                        .await?;
                let (status, _, text) = Self::body(response).await?;
                if status != 200 {
                    return Err(Error::Status(status, None));
                }
                (text, Some(nonce))
            }
            Some(_) => return Err(protocol("request_uri_method")),
        };
        read_request(jwt.trim(), client_id, &self.anchors, wallet_nonce.as_deref(), now())
            .map_err(|e| protocol(e.to_string()))
    }

    /// Builds the response of `request` with `chosen` (one held credential per query id, as the user chose –
    /// [`kernoid_credentials::holder::candidates`]) and posts it to the verifier. Returns the verifier's
    /// `redirect_uri`, if it sent one, for the app to open.
    pub async fn respond(&self, request: &ReceivedRequest, chosen: &BTreeMap<String, &Held>) -> Result<Option<String>> {
        let token =
            kernoid_credentials::holder::present(request, chosen, now()).map_err(|e| protocol(e.to_string()))?;
        self.send(request, &token).await
    }

    /// Posts a `vp_token` (or, with an empty one, the refusal `access_denied`) to the request's `response_uri`.
    pub async fn send(&self, request: &ReceivedRequest, token: &VpToken) -> Result<Option<String>> {
        let uri = checked(request.response_uri.as_deref().ok_or_else(|| protocol("no response_uri"))?)?;
        let pairs: Vec<(String, String)> = if token.is_empty() {
            let mut f = vec![("error".to_string(), "access_denied".to_string())];
            if let Some(s) = &request.state {
                f.push(("state".into(), s.clone()));
            }
            f
        } else {
            request.respond(token).map_err(|e| protocol(e.to_string()))?
        };
        let response = form(self.http.post(uri), &pairs).send().await?;
        let (status, _, text) = Self::body(response).await?;
        if status != 200 {
            return Err(Error::Status(status, None));
        }
        let answer: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok(answer.get("redirect_uri").and_then(Value::as_str).filter(|u| secure_url(u)).map(String::from))
    }

    /// Declines `request`: tells the verifier `access_denied`.
    pub async fn decline(&self, request: &ReceivedRequest) -> Result<Option<String>> {
        self.send(request, &VpToken::new()).await
    }

    // ---- OpenID4VCI ----

    /// Reads a credential offer URI (`openid-credential-offer://?credential_offer=…` or `credential_offer_uri=…`).
    pub async fn offer(&self, uri: &str) -> Result<Offer> {
        let query = query_of(uri)?;
        let value = match (query.get("credential_offer"), query.get("credential_offer_uri")) {
            (Some(offer), None) => serde_json::from_str(offer).map_err(|_| protocol("credential_offer"))?,
            (None, Some(by_reference)) => self.get_json(by_reference).await?,
            _ => return Err(protocol("one of credential_offer and credential_offer_uri")),
        };
        Offer::from_json(&value).map_err(|e| protocol(e.to_string()))
    }

    /// The issuer's metadata and the endpoints of its authorization server (RFC 8414; the issuer itself when it
    /// names none).
    pub async fn issuer(&self, credential_issuer: &str) -> Result<Issuer> {
        let url = openid4vci::metadata_url(credential_issuer).ok_or_else(|| protocol("credential_issuer"))?;
        let metadata = self.get_json(&url).await?;
        if metadata.get("credential_issuer").and_then(Value::as_str) != Some(credential_issuer) {
            return Err(protocol("the metadata names another issuer"));
        }
        let endpoint = |name: &str| -> Result<Option<String>> {
            match metadata.get(name).and_then(Value::as_str) {
                None => Ok(None),
                Some(u) => checked(u).map(|u| Some(u.to_string())),
            }
        };
        let credential_endpoint = endpoint("credential_endpoint")?.ok_or_else(|| protocol("credential_endpoint"))?;
        let nonce_endpoint = endpoint("nonce_endpoint")?;
        let notification_endpoint = endpoint("notification_endpoint")?;
        let server = metadata
            .get("authorization_servers")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or(credential_issuer)
            .to_string();
        let server_metadata = self
            .get_json(&well_known(&server, "oauth-authorization-server").ok_or_else(|| protocol("server"))?)
            .await?;
        if server_metadata.get("issuer").and_then(Value::as_str) != Some(server.as_str()) {
            return Err(protocol("the authorization server's metadata names another issuer"));
        }
        let token_endpoint = server_metadata
            .get("token_endpoint")
            .and_then(Value::as_str)
            .map(checked)
            .transpose()?
            .ok_or_else(|| protocol("token_endpoint"))?
            .to_string();
        Ok(Issuer {
            credential_issuer: credential_issuer.into(),
            metadata,
            token_endpoint,
            credential_endpoint,
            nonce_endpoint,
            notification_endpoint,
        })
    }

    /// Posts with a DPoP proof (RFC 9449), once more with the server's nonce when it asks for one.
    async fn with_dpop(
        &self,
        dpop_key: &SigningKey,
        url: &str,
        access_token: Option<&str>,
        build: impl Fn(kernoid_http::RequestBuilder) -> kernoid_http::RequestBuilder,
    ) -> Result<(u16, String)> {
        let mut nonce: Option<String> = None;
        for _ in 0..2 {
            let proof = openid4vci::dpop(dpop_key, "POST", url, now(), &random(), access_token, nonce.as_deref());
            let mut request = build(self.http.post(url)).header("dpop", proof);
            if let Some(t) = access_token {
                request = request.header("authorization", format!("DPoP {t}"));
            }
            let (status, new_nonce, text) = Self::body(request.send().await?).await?;
            let asks = (status == 400 || status == 401)
                && (text.contains("use_dpop_nonce") || new_nonce.is_some() && nonce.is_none());
            if asks && let Some(n) = new_nonce.filter(|_| nonce.is_none()) {
                nonce = Some(n);
                continue;
            }
            return Ok((status, text));
        }
        Err(protocol("DPoP nonce refused"))
    }

    /// Receives the credentials of `offer` by its pre-authorized code (with `tx_code` if the offer asks for one),
    /// `copies` of each configuration, each bound to a new key: token with DPoP, a nonce, proofs, the credential
    /// endpoint.
    pub async fn redeem(&self, offer: &Offer, tx_code: Option<&str>, copies: usize) -> Result<Vec<Received>> {
        let (code, wants_tx) = offer.pre_authorized.as_ref().ok_or_else(|| protocol("no pre-authorized code"))?;
        if wants_tx.is_some() != tx_code.is_some() {
            return Err(protocol("tx_code"));
        }
        if copies == 0 {
            return Err(protocol("no copies"));
        }
        let issuer = self.issuer(&offer.credential_issuer).await?;
        let dpop_key =
            SigningKey::generate(kernoid_crypt::jose::Algorithm::Es256).map_err(|e| protocol(e.to_string()))?;
        let mut pairs = vec![("grant_type", PRE_AUTHORIZED.to_string()), ("pre-authorized_code", code.clone())];
        if let Some(t) = tx_code {
            pairs.push(("tx_code", t.into()));
        }
        let (status, text) = self.with_dpop(&dpop_key, &issuer.token_endpoint, None, |r| form(r, &pairs)).await?;
        let token: Value = serde_json::from_str(&text).map_err(|_| protocol("token response"))?;
        if status != 200 {
            let detail = token.get("error").and_then(Value::as_str).map(String::from);
            return Err(Error::Status(status, detail));
        }
        let access_token =
            token.get("access_token").and_then(Value::as_str).ok_or_else(|| protocol("access_token"))?.to_string();
        let mut received = Vec::new();
        for id in &offer.configuration_ids {
            let configuration = issuer.configuration(id).ok_or_else(|| protocol(format!("configuration {id}")))?;
            let format = configuration.get("format").and_then(Value::as_str).unwrap_or_default().to_string();
            let nonce = match &issuer.nonce_endpoint {
                Some(url) => {
                    let response = self.http.post(url).send().await?;
                    let (status, _, text) = Self::body(response).await?;
                    if status != 200 {
                        return Err(Error::Status(status, None));
                    }
                    let n: Value = serde_json::from_str(&text).map_err(|_| protocol("nonce response"))?;
                    n.get("c_nonce").and_then(Value::as_str).map(String::from)
                }
                None => None,
            };
            let nonce = nonce.ok_or_else(|| protocol("the issuer gives no nonce"))?;
            let keys = (0..copies)
                .map(|_| SigningKey::generate(kernoid_crypt::jose::Algorithm::Es256))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| protocol(e.to_string()))?;
            let proofs: Vec<String> =
                keys.iter().map(|k| openid4vci::proof(k, &issuer.credential_issuer, &nonce, now(), None)).collect();
            let body = json!({"credential_configuration_id": id, "proofs": {"jwt": proofs}});
            let (status, text) =
                self.with_dpop(&dpop_key, &issuer.credential_endpoint, Some(&access_token), |r| r.json(&body)).await?;
            let answer: Value = serde_json::from_str(&text).map_err(|_| protocol("credential response"))?;
            if status != 200 {
                let detail = answer.get("error").and_then(Value::as_str).map(String::from);
                return Err(Error::Status(status, detail));
            }
            if answer.get("transaction_id").is_some() {
                return Err(protocol("deferred issuance is not supported"));
            }
            let credentials = answer
                .get("credentials")
                .and_then(Value::as_array)
                .ok_or_else(|| protocol("credentials"))?
                .iter()
                .map(|c| c.get("credential").and_then(Value::as_str).map(String::from))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| protocol("credential"))?;
            if credentials.len() != keys.len() {
                return Err(protocol("not one credential per proof"));
            }
            let credentials = credentials.into_iter().zip(keys).collect();
            received.push(Received {
                configuration_id: id.clone(),
                format,
                credentials,
                notification_id: answer.get("notification_id").and_then(Value::as_str).map(String::from),
            });
        }
        Ok(received)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_of_links() {
        let q = query_of("openid4vp://?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Fv.example%2Fr%2F1").unwrap();
        assert_eq!(q["client_id"], "x509_hash:abc");
        assert_eq!(q["request_uri"], "https://v.example/r/1");
        assert!(query_of("openid4vp://").is_err());
        assert!(checked("http://v.example/r").is_err());
    }
}
