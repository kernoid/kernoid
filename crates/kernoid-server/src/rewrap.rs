// SPDX-License-Identifier: AGPL-3.0-or-later
//! Everything kernoid has sealed under the main key (KPR 0001, 6): one list, which `kernoid keys status` counts and
//! `kernoid keys rewrap` seals again after the main key changed.

use kernoid_platform::privacy::Privacy;
use kernoid_store::{
    MainKeys, PgPool, Purpose,
    rewrap::{Place, RewrapError, Tally},
};

/// Where the things sealed for `purpose` lie; none where only programs without kernoid keep any. Sealing something new
/// takes a purpose, and this does not compile before it says where that lies.
fn places(purpose: Purpose, db: &PgPool, main: &MainKeys, privacy: &Privacy) -> Vec<Place> {
    let of_privacy = || privacy.under_main_key().into_iter().filter(|place| place.purpose() == purpose).collect();
    match purpose {
        Purpose::TenantKey => vec![kernoid_store::under_main_key(db, main)],
        Purpose::Webhook => vec![kernoid_accounts::webhooks::under_main_key(db, main)],
        Purpose::Totp => vec![kernoid_accounts::mfa::under_main_key(db)],
        Purpose::SigningKey => vec![kernoid_passport::keys::under_main_key(db)],
        Purpose::SamlKey => vec![
            #[cfg(feature = "saml")]
            kernoid_passport::federation::saml_keys_under_main_key(db),
        ],
        Purpose::ProviderSecret => vec![kernoid_passport::federation::secrets_under_main_key(db)],
        Purpose::ScimTarget => vec![kernoid_passport::provisioning::settings::under_main_key(db)],
        Purpose::CredentialKey => vec![
            #[cfg(feature = "eudi")]
            kernoid_passport::credentials::keys::under_main_key(db),
        ],
        Purpose::CredentialTransaction => vec![
            #[cfg(feature = "eudi")]
            kernoid_passport::credentials::verifier::under_main_key(db),
        ],
        Purpose::DkimKey => vec![
            #[cfg(feature = "data")]
            kernoid_smtp::dkim::under_main_key(db),
        ],
        Purpose::TlsKey => vec![crate::acme::keys_under_main_key(db), crate::acme::next_keys_under_main_key(db)],
        Purpose::AcmeAccount => vec![crate::acme::accounts_under_main_key(db)],
        Purpose::WebPushKey => vec![
            #[cfg(feature = "data")]
            crate::web_push::under_main_key(db),
        ],
        Purpose::Notice => vec![crate::notify::under_main_key(db)],
        // The list holds a copy of the secret as it is sealed: it comes after it, as in `Purpose::ALL`.
        Purpose::PrivacySecret | Purpose::ErasedList => of_privacy(),
        // Tenant keys seal the subject keys here, and privacy's objects are kernoid's: `Privacy::rewrap` seals both
        // again for a program without kernoid.
        Purpose::SubjectKey | Purpose::PrivacyObject => Vec::new(),
    }
}

/// Counts, purpose by purpose, what is sealed with which main key.
pub async fn count(db: &PgPool, main: &MainKeys, privacy: &Privacy) -> Result<Vec<(Purpose, Tally)>, RewrapError> {
    each(db, main, privacy, false).await
}

/// Seals everything a previous main key sealed again with the current one – `owner` is the owner of the schema: the
/// runtime role may not change keys. What no configured key opens is left as it is and counted; the rest goes on.
pub async fn seal_again(
    owner: &PgPool,
    main: &MainKeys,
    privacy: &Privacy,
) -> Result<Vec<(Purpose, Tally)>, RewrapError> {
    each(owner, main, privacy, true).await
}

async fn each(
    db: &PgPool,
    main: &MainKeys,
    privacy: &Privacy,
    again: bool,
) -> Result<Vec<(Purpose, Tally)>, RewrapError> {
    let mut tallies = Vec::new();
    for purpose in Purpose::ALL {
        let places = places(*purpose, db, main, privacy);
        if places.is_empty() {
            continue;
        }
        let mut tally = Tally::default();
        for place in places {
            tally += if again { place.seal_again(main).await? } else { place.count(main).await? };
        }
        tallies.push((*purpose, tally));
    }
    Ok(tallies)
}
