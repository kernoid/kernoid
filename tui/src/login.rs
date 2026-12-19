// SPDX-License-Identifier: AGPL-3.0-or-later
//! Logging in as a device (RFC 8628, `--device`): the app shows a code, the person enters it on kernoid's login page
//! on any other device – with a passkey, a second factor, whatever the account needs – and the app gets tokens of
//! kernoid's apps. The refresh token is kept in the system's key store (the service [`SERVICE`], the server's origin
//! as the account), so that the next start needs no code; kernoid rotates it, so it is kept again after every
//! renewal, which runs in the background before the access token ends.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kernoid_client::{Client, Options, oidc};

use crate::system;

/// The key store's service of the kept login.
pub const SERVICE: &str = "kernoid-tui-login";

/// The login kept for `origin`, if any.
pub fn kept(origin: &str) -> Option<oidc::Saved> {
    let bytes = system::get_secret(SERVICE, origin).ok().flatten()?;
    serde_json::from_slice(&bytes).ok()
}

/// Keeps what renews `tokens` for `origin`.
pub fn keep(origin: &str, tokens: &oidc::Tokens) -> Result<(), String> {
    let Some(saved) = tokens.saved() else { return Ok(()) };
    let bytes = serde_json::to_vec(&saved).map_err(|error| error.to_string())?;
    system::set_secret(SERVICE, origin, &bytes)
}

/// Forgets the login kept for `origin` – after the server refused it.
pub fn forget(origin: &str) {
    let _ = system::set_secret(SERVICE, origin, b"");
}

/// Tokens for `origin`: renewed from the kept login, or – when there is none or the server no longer takes it – by
/// a device login, whose code and page `show` tells the person.
pub async fn tokens(
    origin: &str,
    options: &Options,
    show: impl Fn(&oidc::DeviceLogin),
) -> Result<oidc::Tokens, String> {
    if let Some(saved) = kept(origin) {
        match oidc::refresh(&saved.tokens(), options).await {
            Ok(tokens) => {
                keep(origin, &tokens)?;
                return Ok(tokens);
            }
            Err(kernoid_client::Error::Unauthorized) => forget(origin),
            Err(error) => return Err(format!("{origin}: {error}")),
        }
    }
    let login = oidc::begin_device(origin, options).await.map_err(|error| format!("{origin}: {error}"))?;
    show(&login);
    let tokens = oidc::wait_device(&login, options).await.map_err(|error| match error {
        kernoid_client::Error::Method { kind, .. } if kind == "access_denied" => "the login was declined".to_owned(),
        kernoid_client::Error::Method { kind, .. } if kind == "expired_token" => {
            "the code expired before the login was finished".to_owned()
        }
        error => format!("{origin}: {error}"),
    })?;
    keep(origin, &tokens)?;
    Ok(tokens)
}

/// Renews the client's access token a minute before it ends, as long as the app runs, and keeps each new refresh
/// token. Once the server refuses, the kept login is forgotten and the client's calls fail as logged out.
pub fn renew_in_background(client: Client, mut tokens: oidc::Tokens, origin: String, options: Options) {
    crate::RUNTIME.spawn(async move {
        loop {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
            let wait = tokens.expires_at.saturating_sub(now).saturating_sub(60).max(10);
            tokio::time::sleep(Duration::from_secs(wait)).await;
            match oidc::refresh(&tokens, &options).await {
                Ok(new) => {
                    client.set_access_token(&new.access_token);
                    let _ = keep(&origin, &new);
                    tokens = new;
                }
                Err(kernoid_client::Error::Unauthorized) => {
                    forget(&origin);
                    return;
                }
                // Not reached: try again in a while.
                Err(_) => tokens.expires_at = now + 120,
            }
        }
    });
}
