// SPDX-License-Identifier: MIT
//! The system's key store, in kernoid's own code (the feature `keystore`): secrets kept by a service and an account –
//! the Keychain on macOS and iOS (through security-framework), the Credential Manager on Windows (through
//! windows-sys), the Secret Service over D-Bus elsewhere on Unix (kernoid's own client, [`dbus`]). Android's Keystore
//! is reached from Java, not from here: there the functions answer with an error.
//!
//! kernoid's terminal app and kernoid's apps (through the bridge of the kit) keep their logins and the keys of their
//! vaults here. The calls block – a prompt to unlock the Secret Service can wait for the person –, so call them off an
//! async runtime's threads (`spawn_blocking`).
//!
//! The only unsafe code of the crate is here, in the Windows part – calls of the C interface of the Credential
//! Manager, each with what it relies on.

#[cfg(all(unix, not(target_os = "android")))]
pub mod dbus;

/// The secret kept for `service` and `account`, if there is one.
pub fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
    store::get(service, account)
}

/// Keeps `secret` for `service` and `account`, replacing what was there.
pub fn set(service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
    store::set(service, account, secret)
}

/// Forgets the secret kept for `service` and `account` – none is no error.
pub fn delete(service: &str, account: &str) -> Result<(), String> {
    store::delete(service, account)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod store {
    use security_framework::passwords::{
        PasswordOptions, delete_generic_password_options, generic_password, set_generic_password_options,
    };

    /// errSecItemNotFound.
    const NOT_FOUND: i32 = -25300;

    fn error(error: security_framework::base::Error) -> String {
        format!("the Keychain: {error}")
    }

    pub fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        match generic_password(PasswordOptions::new_generic_password(service, account)) {
            Ok(secret) => Ok(Some(secret)),
            Err(error) if error.code() == NOT_FOUND => Ok(None),
            Err(other) => Err(error(other)),
        }
    }

    /// On macOS an item of the login keychain – the data protection keychain would need a signing team's
    /// entitlement. On iOS an item of this device only, readable after the first unlock (also for work in the
    /// background): it is written anew, since an update cannot change how an item is protected.
    pub fn set(service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
        #[cfg(target_os = "ios")]
        {
            use security_framework::access_control::{ProtectionMode, SecAccessControl};
            delete(service, account)?;
            let mut options = PasswordOptions::new_generic_password(service, account);
            let protection = SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
                0,
            )
            .map_err(error)?;
            options.set_access_control(protection);
            set_generic_password_options(secret, options).map_err(error)
        }
        #[cfg(not(target_os = "ios"))]
        set_generic_password_options(secret, PasswordOptions::new_generic_password(service, account)).map_err(error)
    }

    pub fn delete(service: &str, account: &str) -> Result<(), String> {
        match delete_generic_password_options(PasswordOptions::new_generic_password(service, account)) {
            Ok(()) => Ok(()),
            Err(other) if other.code() == NOT_FOUND => Ok(()),
            Err(other) => Err(error(other)),
        }
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios", target_os = "android"))))]
mod store {
    use super::dbus::Secrets;
    use std::collections::BTreeMap;

    /// The attributes of an item: the service and the account, as other programs name them.
    fn attributes(service: &str, account: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("service".to_owned(), service.to_owned()), ("username".to_owned(), account.to_owned())])
    }

    pub fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        Secrets::open()?.get(&attributes(service, account)).map_err(|error| format!("the Secret Service: {error}"))
    }

    pub fn set(service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
        Secrets::open()?
            .set(&format!("{service} ({account})"), &attributes(service, account), secret)
            .map_err(|error| format!("the Secret Service: {error}"))
    }

    pub fn delete(service: &str, account: &str) -> Result<(), String> {
        Secrets::open()?.delete(&attributes(service, account)).map_err(|error| format!("the Secret Service: {error}"))
    }
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "the Credential Manager is a C interface; each call says what it relies on")]
mod store {
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW, CredWriteW,
    };

    /// A string as Windows takes it: UTF-16, ended by a zero.
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The name of a credential: `account.service`.
    fn target(service: &str, account: &str) -> Vec<u16> {
        wide(&format!("{account}.{service}"))
    }

    pub fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>, String> {
        let name = target(service, account);
        let mut credential: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `name` is a zero-ended UTF-16 string that lives through the call; `credential` is written by the
        // call when it succeeds.
        let found = unsafe { CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) };
        if found == 0 {
            // SAFETY: reads the calling thread's last error, nothing else.
            let error = unsafe { GetLastError() };
            return if error == ERROR_NOT_FOUND {
                Ok(None)
            } else {
                Err(format!("the Credential Manager: error {error}"))
            };
        }
        // SAFETY: the call succeeded, so `credential` points to a credential whose blob has `CredentialBlobSize`
        // bytes (or is null when there are none); it is freed with `CredFree` once copied, and not used after.
        unsafe {
            let blob = (*credential).CredentialBlob;
            let size = (*credential).CredentialBlobSize as usize;
            let secret = if blob.is_null() { Vec::new() } else { std::slice::from_raw_parts(blob, size).to_vec() };
            CredFree(credential.cast());
            Ok(Some(secret))
        }
    }

    pub fn set(service: &str, account: &str, secret: &[u8]) -> Result<(), String> {
        let mut name = target(service, account);
        let mut user = wide(account);
        let mut blob = secret.to_vec();
        let size = u32::try_from(blob.len()).map_err(|_| "a secret too large".to_owned())?;
        // SAFETY: an all-zero CREDENTIALW is valid (null pointers, no attributes); the fields set below point into
        // `name`, `user` and `blob`, which live through the call. The call copies what it keeps.
        let written = unsafe {
            let mut credential: CREDENTIALW = std::mem::zeroed();
            credential.Type = CRED_TYPE_GENERIC;
            credential.TargetName = name.as_mut_ptr();
            credential.UserName = user.as_mut_ptr();
            credential.CredentialBlobSize = size;
            credential.CredentialBlob = blob.as_mut_ptr();
            credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
            CredWriteW(&credential, 0)
        };
        if written == 0 {
            // SAFETY: reads the calling thread's last error, nothing else.
            return Err(format!("the Credential Manager: error {}", unsafe { GetLastError() }));
        }
        Ok(())
    }

    pub fn delete(service: &str, account: &str) -> Result<(), String> {
        let name = target(service, account);
        // SAFETY: `name` is a zero-ended UTF-16 string that lives through the call.
        if unsafe { CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
            // SAFETY: reads the calling thread's last error, nothing else.
            let error = unsafe { GetLastError() };
            if error != ERROR_NOT_FOUND {
                return Err(format!("the Credential Manager: error {error}"));
            }
        }
        Ok(())
    }
}

/// Android keeps its secrets through the Keystore, reached from Java (the kit's `kernoid_native`).
#[cfg(target_os = "android")]
mod store {
    const NONE: &str = "on Android the key store is reached from Java (kernoid_native)";

    pub fn get(_: &str, _: &str) -> Result<Option<Vec<u8>>, String> {
        Err(NONE.into())
    }

    pub fn set(_: &str, _: &str, _: &[u8]) -> Result<(), String> {
        Err(NONE.into())
    }

    pub fn delete(_: &str, _: &str) -> Result<(), String> {
        Err(NONE.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real key store of this computer – run by hand with `KERNOID_TEST_KEY_STORE=1` (macOS may ask to allow it).
    /// It leaves nothing behind.
    #[test]
    fn the_key_store() {
        if std::env::var_os("KERNOID_TEST_KEY_STORE").is_none() {
            return;
        }
        let (service, account) = ("kernoid-client test", "test@kernoid.invalid");
        set(service, account, b"one").unwrap();
        assert_eq!(get(service, account).unwrap().as_deref(), Some(b"one".as_slice()));
        set(service, account, b"two").unwrap();
        assert_eq!(get(service, account).unwrap().as_deref(), Some(b"two".as_slice()));
        assert_eq!(get(service, "nobody@kernoid.invalid").unwrap(), None);
        delete(service, account).unwrap();
        assert_eq!(get(service, account).unwrap(), None);
        delete(service, account).unwrap();
    }
}
