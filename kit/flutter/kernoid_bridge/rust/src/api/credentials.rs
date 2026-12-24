// SPDX-License-Identifier: MIT
//! Digital credentials for Dart (KPR 0022, 11): the credentials a device holds, kept sealed in one file under a key
//! the app keeps in the system's key store (`KeyStore` of kernoid_shell – on Android too); receiving them from an
//! issuer's offer, reading a verifier's request, showing the person what each candidate would reveal, and answering
//! with only that. The checks are kernoid-credentials', the network steps the SDK's (`kernoid_client::credentials`).
//! Holder keys are software keys inside the sealed file – no secure element, no wallet attestation; credentials that
//! require either (a person identification data) are out of reach (KPR 0022, 11.3).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;

use flutter_rust_bridge::frb;

use kernoid_client::credentials::Wallet;
use kernoid_credentials::{
    holder::{self, Held},
    openid4vp::ReceivedRequest,
    trust::Anchors,
};
use kernoid_spaces::vault::sealed;

use super::kernoid::{KernoidError, run};

fn failed(message: impl Into<String>) -> KernoidError {
    KernoidError { unauthorized: false, message: message.into() }
}

/// A credential as Dart shows it; the claims and the issuer's display metadata as JSON.
#[derive(Debug, Clone)]
pub struct HeldCredential {
    pub id: String,
    pub format: String,
    pub credential_type: String,
    pub issuer: String,
    pub claims_json: String,
    pub display_json: String,
}

/// One credential the verifier asks for, and the held ones that answer it with what each would reveal.
#[derive(Debug, Clone)]
pub struct RequestedCredential {
    pub query_id: String,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub credential_id: String,
    /// Exactly the claims the response would carry (JSON).
    pub shows_json: String,
}

/// A verifier's request as the person sees it.
#[derive(Debug, Clone)]
pub struct PresentationRequest {
    /// For [`CredentialWallet::present`] and [`CredentialWallet::decline`].
    pub handle: String,
    /// The subject of the verifier's access certificate.
    pub verifier: String,
    pub client_id: String,
    /// What the verifier says about itself and its purpose (`verifier_info`, JSON) – its registration, if it sent one.
    pub verifier_info_json: String,
    pub requested: Vec<RequestedCredential>,
}

/// The credentials of this device and its connection to issuers and verifiers.
#[frb(opaque)]
pub struct CredentialWallet {
    wallet: Wallet,
    path: PathBuf,
    key: [u8; 32],
    held: Mutex<Vec<Held>>,
    pending: Mutex<HashMap<String, ReceivedRequest>>,
}

impl std::fmt::Debug for CredentialWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialWallet")
            .field("wallet", &self.wallet)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn shown(h: &Held) -> HeldCredential {
    HeldCredential {
        id: h.id.clone(),
        format: h.format.clone(),
        credential_type: h.credential_type.clone(),
        issuer: h.issuer.clone(),
        claims_json: h.claims.to_string(),
        display_json: h.display.to_string(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl CredentialWallet {
    /// Opens the credentials sealed in `path` under `key` (32 bytes, from the key store; a new file if none is there),
    /// trusting verifiers whose access certificates chain to `access_anchors` (DER).
    #[frb(sync)]
    pub fn open(path: String, key: Vec<u8>, access_anchors: Vec<Vec<u8>>) -> Result<Self, KernoidError> {
        let key: [u8; 32] = key.try_into().map_err(|_| failed("the key is not 32 bytes"))?;
        let path = PathBuf::from(path);
        let held: Vec<Held> = match std::fs::read(&path) {
            Ok(bytes) => {
                let plain = sealed::open(&key, &bytes).map_err(|e| failed(e.to_string()))?;
                serde_json::from_slice(&plain).map_err(|e| failed(e.to_string()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(failed(e.to_string())),
        };
        let anchors = Anchors::new(&access_anchors).map_err(|e| failed(e.to_string()))?;
        let wallet =
            Wallet::new(anchors, concat!("kernoid-bridge/", env!("CARGO_PKG_VERSION"))).map_err(KernoidError::from)?;
        Ok(Self { wallet, path, key, held: Mutex::new(held), pending: Mutex::new(HashMap::new()) })
    }

    fn save(&self, held: &[Held]) -> Result<(), KernoidError> {
        let plain = serde_json::to_vec(held).map_err(|e| failed(e.to_string()))?;
        let next = self.path.with_extension("next");
        std::fs::write(&next, sealed::seal(&self.key, &plain)).map_err(|e| failed(e.to_string()))?;
        std::fs::rename(&next, &self.path).map_err(|e| failed(e.to_string()))
    }

    /// The credentials held.
    #[frb(sync)]
    pub fn list(&self) -> Vec<HeldCredential> {
        self.held.lock().expect("held").iter().map(shown).collect()
    }

    /// Forgets a credential, and with it its key.
    #[frb(sync)]
    pub fn remove(&self, id: String) -> Result<(), KernoidError> {
        let mut held = self.held.lock().expect("held");
        let before = held.clone();
        held.retain(|h| h.id != id);
        if let Err(e) = self.save(&held) {
            *held = before;
            return Err(e);
        }
        Ok(())
    }

    /// Receives the credentials an offer link names (`openid-credential-offer://…`), with the transaction code the
    /// issuer sent apart, if the offer asks for one; a key of their own for each.
    pub async fn receive(
        &self,
        offer_uri: String,
        tx_code: Option<String>,
    ) -> Result<Vec<HeldCredential>, KernoidError> {
        let wallet = self.wallet.clone();
        let got = run(async move {
            let offer = wallet.offer(&offer_uri).await?;
            wallet.redeem(&offer, tx_code.as_deref(), 1).await
        })
        .await?;
        let mut new = Vec::new();
        for r in got {
            for (c, key) in r.credentials {
                let id = hex(&kernoid_base::random::<16>());
                let held = match r.format.as_str() {
                    kernoid_credentials::vc::FORMAT => Held::from_sd_jwt_vc(&id, &c, &key, serde_json::Value::Null)
                        .map_err(|e| failed(e.to_string()))?,
                    kernoid_credentials::mdoc::FORMAT => {
                        Held::from_mdoc(&id, &c, &key, serde_json::Value::Null).map_err(|e| failed(e.to_string()))?
                    }
                    other => {
                        return Err(failed(format!(
                            "{}: credentials of the format {other} are not kept",
                            r.configuration_id
                        )));
                    }
                };
                new.push(held);
            }
        }
        let mut held = self.held.lock().expect("held");
        let mut all = held.clone();
        all.extend(new.iter().cloned());
        self.save(&all)?;
        *held = all;
        Ok(new.iter().map(shown).collect())
    }

    /// Reads a verifier's request (`openid4vp://…`) and what each held credential would show for it.
    pub async fn request(&self, uri: String) -> Result<PresentationRequest, KernoidError> {
        let wallet = self.wallet.clone();
        let received = run(async move { wallet.request(&uri).await }).await?;
        let held = self.held.lock().expect("held").clone();
        let candidates = holder::candidates(&received, &held);
        let requested = received
            .query
            .credentials
            .iter()
            .map(|q| RequestedCredential {
                query_id: q.id.clone(),
                candidates: candidates
                    .get(&q.id)
                    .into_iter()
                    .flatten()
                    .map(|h| Candidate {
                        credential_id: h.id.clone(),
                        shows_json: holder::would_show(h, q).to_string(),
                    })
                    .collect(),
            })
            .collect();
        let handle = hex(&kernoid_base::random::<16>());
        let shown = PresentationRequest {
            handle: handle.clone(),
            verifier: received.verifier.clone(),
            client_id: received.client_id.clone(),
            verifier_info_json: serde_json::Value::Array(received.verifier_info.clone()).to_string(),
            requested,
        };
        self.pending.lock().expect("pending").insert(handle, received);
        Ok(shown)
    }

    /// Answers a request with the credentials the person chose (query id → credential id); the verifier's
    /// `redirect_uri`, if it gave one, for the app to open.
    pub async fn present(&self, handle: String, chosen: Vec<(String, String)>) -> Result<Option<String>, KernoidError> {
        let request = self.pending.lock().expect("pending").remove(&handle).ok_or_else(|| failed("no such request"))?;
        let held = self.held.lock().expect("held").clone();
        let wallet = self.wallet.clone();
        run(async move {
            let mut picked = BTreeMap::new();
            for (query, id) in &chosen {
                let h = held
                    .iter()
                    .find(|h| &h.id == id)
                    .ok_or_else(|| kernoid_client::Error::Protocol(format!("no credential {id}")))?;
                picked.insert(query.clone(), h);
            }
            wallet.respond(&request, &picked).await
        })
        .await
    }

    /// Declines a request: the verifier hears `access_denied`.
    pub async fn decline(&self, handle: String) -> Result<Option<String>, KernoidError> {
        let request = self.pending.lock().expect("pending").remove(&handle).ok_or_else(|| failed("no such request"))?;
        let wallet = self.wallet.clone();
        run(async move { wallet.decline(&request).await }).await
    }
}
