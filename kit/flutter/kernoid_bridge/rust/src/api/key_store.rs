// SPDX-License-Identifier: MIT
//! The system's key store for Dart (`KeyStore` of kernoid_shell): kept logins and the keys of vaults, by key – the
//! SDK's `kernoid_client::keystore` (the Keychain on macOS and iOS, the Credential Manager on Windows, the Secret
//! Service elsewhere). Android's Keystore is reached from Java in kernoid_native; these functions answer with an error
//! there.
//!
//! The service of every entry is the name of the app's executable (`kernoid`, or a program's), so that two apps on
//! the kit never read each other's logins in a key store a user's apps share (Secret Service, Credential Manager,
//! macOS's login keychain). The calls block – a prompt to unlock the Secret Service waits for the person – and run on
//! flutter_rust_bridge's threads, not on the runtime.

use std::sync::LazyLock;

use kernoid_client::keystore;

use super::kernoid::KernoidError;

/// The key store's service of this app: the executable's name.
static SERVICE: LazyLock<String> = LazyLock::new(|| {
    std::env::current_exe()
        .ok()
        .and_then(|path| path.file_stem().map(|stem| stem.to_string_lossy().into_owned()))
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| "kernoid".to_owned())
});

fn failed(message: String) -> KernoidError {
    KernoidError { unauthorized: false, message }
}

/// What is kept under `key`, if anything.
pub fn key_store_read(key: String) -> Result<Option<String>, KernoidError> {
    match keystore::get(&SERVICE, &key).map_err(failed)? {
        Some(bytes) => String::from_utf8(bytes).map(Some).map_err(|_| failed(format!("{key}: not text"))),
        None => Ok(None),
    }
}

/// Keeps `value` under `key`, replacing what was there.
pub fn key_store_write(key: String, value: String) -> Result<(), KernoidError> {
    keystore::set(&SERVICE, &key, value.as_bytes()).map_err(failed)
}

/// Forgets what is kept under `key` – nothing kept is no error.
pub fn key_store_delete(key: String) -> Result<(), KernoidError> {
    keystore::delete(&SERVICE, &key).map_err(failed)
}
