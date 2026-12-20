// SPDX-License-Identifier: MIT
//! Wallet attestation (KPR 0022, 10.3): OAuth 2.0 Attestation-Based Client Authentication
//! (draft-ietf-oauth-attestation-based-client-auth-12). A **client attestation** is a JWT a wallet's provider (the
//! attester) signs about one instance of its wallet – `sub` the client identifier, `cnf.jwk` a key the instance
//! holds –; the wallet proves it holds that key with a **PoP** JWT for the authorization server (`aud`), or – in the
//! combined mode – with the DPoP proof of the same request, whose key must then be the attested one.
//!
//! The attester's key comes only from `x5c`, checked to anchors the caller trusts (`trust`); a key in the token
//! alone is never taken. Pure functions: the caller keeps the PoP's `jti` against replay and gives the time.

use serde_json::{Map, Value, json};

use crate::trust::{Anchors, TrustError, check_chain};
use kernoid_crypt::jose::{self, Algorithm, JoseError, Jws, PublicKey, SigningKey, jwt};

/// The header that carries the client attestation.
pub const ATTESTATION_HEADER: &str = "OAuth-Client-Attestation";
/// The header that carries its proof of possession.
pub const POP_HEADER: &str = "OAuth-Client-Attestation-PoP";
/// The `typ` of a client attestation.
pub const ATTESTATION_TYP: &str = "oauth-client-attestation+jwt";
/// The `typ` of its proof of possession.
pub const POP_TYP: &str = "oauth-client-attestation-pop+jwt";
/// The token endpoint authentication method with a PoP JWT.
pub const METHOD: &str = "attest_jwt_client_auth";
/// The method in the combined mode, the DPoP proof standing in for the PoP JWT.
pub const METHOD_DPOP: &str = "attest_jwt_client_auth_dpop";

/// Why an attestation or its proof is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttestationError {
    #[error("JOSE: {0}")]
    Jose(#[from] JoseError),
    #[error("the attester: {0}")]
    Trust(#[from] TrustError),
    #[error("claims: {0}")]
    Claims(#[from] jwt::ClaimError),
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// The attestation is older than the caller takes.
    #[error("the attestation is not fresh enough")]
    NotFresh,
    /// The client identifier of the request is not the attested one.
    #[error("the client identifier is not the attested one")]
    ClientId,
    /// The proof was not made with the attested key.
    #[error("the proof is not made with the attested key")]
    Key,
}

impl AttestationError {
    /// The OAuth `error` value of a refusal (draft-12, 7.4).
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFresh => "use_fresh_attestation",
            _ => "invalid_client_attestation",
        }
    }
}

type Result<T> = std::result::Result<T, AttestationError>;

/// What a client attestation must satisfy.
#[derive(Debug, Clone, Copy)]
pub struct AttestationCheck<'a> {
    /// The attesters' certification authorities.
    pub anchors: &'a Anchors,
    pub algorithms: &'a [Algorithm],
    pub now: i64,
    pub leeway: i64,
    /// How old (`iat`) an attestation may be, in seconds.
    pub max_age: i64,
}

/// A client attestation that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    /// `sub`: the client identifier of the wallet.
    pub client_id: String,
    /// `cnf.jwk`: the key the wallet instance holds.
    pub key: PublicKey,
    /// The attester – the subject of the certificate that signed.
    pub attester: String,
    /// `exp`.
    pub expires: i64,
}

/// Checks a client attestation (draft-12, 4 and 7.1): `typ`, the attester's chain in `x5c` to `anchors`, the
/// signature with an allowed algorithm, `sub`, `exp`, `iat` within `max_age`, `nbf`, and a public key in `cnf.jwk`.
pub fn check_attestation(token: &str, check: &AttestationCheck<'_>) -> Result<Attested> {
    let jws = Jws::decode(token)?;
    if jws.typ() != Some(ATTESTATION_TYP) {
        return Err(AttestationError::Malformed("typ"));
    }
    let x5c = jws.x5c()?;
    if x5c.is_empty() {
        return Err(AttestationError::Malformed("x5c"));
    }
    let trusted = check_chain(&x5c, check.anchors, kernoid_codec::time::Time::from_unix(check.now))?;
    jws.verify(&trusted.key, check.algorithms)?;
    let claims = jws.claims()?;
    jwt::check(
        &claims,
        &jwt::Expected { issuer: None, audience: None, now: check.now, leeway: check.leeway, require_expiry: true },
    )?;
    let client_id = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(AttestationError::Malformed("sub"))?;
    let iat = claims.get("iat").and_then(Value::as_i64).ok_or(AttestationError::Malformed("iat"))?;
    if iat < check.now - check.max_age {
        return Err(AttestationError::NotFresh);
    }
    let jwk = claims.get("cnf").and_then(|c| c.get("jwk")).ok_or(AttestationError::Malformed("cnf"))?;
    // Refuses private members (KPR 0022, 3.2).
    let key = PublicKey::from_jwk(jwk)?;
    let expires = claims.get("exp").and_then(Value::as_i64).ok_or(AttestationError::Malformed("exp"))?;
    Ok(Attested { client_id: client_id.into(), key, attester: trusted.subject(), expires })
}

/// What a PoP JWT must satisfy.
#[derive(Debug, Clone, Copy)]
pub struct PopCheck<'a> {
    /// The authorization server's issuer identifier: `aud`.
    pub audience: &'a str,
    /// The server's challenge, when it gave one.
    pub challenge: Option<&'a str>,
    pub algorithms: &'a [Algorithm],
    pub now: i64,
    pub leeway: i64,
    /// How old (`iat`) a PoP may be, in seconds.
    pub max_age: i64,
}

/// Checks a client attestation's PoP JWT (draft-12, 5.1 and 7.2) with the attested key: `typ`, the signature, `aud`,
/// `iat` within `max_age`, `nbf`, the challenge; gives `jti` for the caller's replay check.
pub fn check_pop(token: &str, attested: &Attested, check: &PopCheck<'_>) -> Result<String> {
    let jws = Jws::decode(token)?;
    if jws.typ() != Some(POP_TYP) {
        return Err(AttestationError::Malformed("typ"));
    }
    jws.verify(&attested.key, check.algorithms).map_err(|_| AttestationError::Key)?;
    let claims = jws.claims()?;
    jwt::check(
        &claims,
        &jwt::Expected {
            issuer: None,
            audience: Some(check.audience),
            now: check.now,
            leeway: check.leeway,
            require_expiry: false,
        },
    )?;
    let iat = claims.get("iat").and_then(Value::as_i64).ok_or(AttestationError::Malformed("iat"))?;
    if iat < check.now - check.max_age {
        return Err(AttestationError::Malformed("iat"));
    }
    if let Some(challenge) = check.challenge
        && claims.get("challenge").and_then(Value::as_str) != Some(challenge)
    {
        return Err(AttestationError::Malformed("challenge"));
    }
    // A PoP of an earlier draft names the client in `iss`: then it must be the attested one.
    if let Some(iss) = claims.get("iss")
        && iss.as_str() != Some(attested.client_id.as_str())
    {
        return Err(AttestationError::ClientId);
    }
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|j| !j.is_empty())
        .ok_or(AttestationError::Malformed("jti"))?;
    Ok(jti.into())
}

impl Attested {
    /// The `client_id` of a request, when given, must be the attested one (draft-12, 7.1 and 7.5).
    pub fn check_client_id(&self, client_id: Option<&str>) -> Result<()> {
        match client_id {
            Some(id) if id != self.client_id => Err(AttestationError::ClientId),
            _ => Ok(()),
        }
    }

    /// The combined mode (draft-12, 7.3): the DPoP proof's key – by its thumbprint – must be the attested key.
    pub fn check_dpop_key(&self, thumbprint: &[u8]) -> Result<()> {
        if self.key.thumbprint() == thumbprint { Ok(()) } else { Err(AttestationError::Key) }
    }
}

/// A client attestation an attester makes – for wallets' providers and tests.
pub fn attestation(
    attester: &SigningKey,
    x5c: &[Vec<u8>],
    client_id: &str,
    wallet_key: &PublicKey,
    iat: i64,
    exp: i64,
) -> String {
    let mut header = Map::new();
    header.insert("typ".into(), ATTESTATION_TYP.into());
    header
        .insert("x5c".into(), x5c.iter().map(|c| kernoid_codec::base64::STANDARD.encode(c)).collect::<Vec<_>>().into());
    let claims = json!({"sub": client_id, "iat": iat, "exp": exp, "cnf": {"jwk": wallet_key.to_jwk()}});
    jose::sign(attester, header, &claims)
}

/// The PoP JWT a wallet makes with its attested key for the authorization server `audience`.
pub fn pop(wallet_key: &SigningKey, audience: &str, jti: &str, iat: i64, challenge: Option<&str>) -> String {
    let mut header = Map::new();
    header.insert("typ".into(), POP_TYP.into());
    let mut claims = json!({"aud": audience, "jti": jti, "iat": iat});
    if let Some(c) = challenge {
        claims["challenge"] = c.into();
    }
    jose::sign(wallet_key, header, &claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestCa;

    const NOW: i64 = 1_800_000_000;
    const AS: &str = "https://login.example/credentials/t";

    fn attester() -> (TestCa, SigningKey, Vec<u8>) {
        let ca = TestCa::new("Wallet provider CA");
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let leaf = ca.issue("Wallet provider", &key.public_key(), &[]);
        (ca, key, leaf)
    }

    fn check<'a>(anchors: &'a Anchors) -> AttestationCheck<'a> {
        AttestationCheck { anchors, algorithms: Algorithm::DEFAULT, now: NOW, leeway: 60, max_age: 3600 }
    }

    fn pop_check() -> PopCheck<'static> {
        PopCheck { audience: AS, challenge: None, algorithms: Algorithm::DEFAULT, now: NOW, leeway: 60, max_age: 300 }
    }

    #[test]
    fn an_attested_wallet_proves_its_key() {
        let (ca, attester_key, leaf) = attester();
        let anchors = Anchors::new(&[ca.certificate()]).unwrap();
        let wallet = SigningKey::generate(Algorithm::Es256).unwrap();
        let token = attestation(&attester_key, &[leaf], "wallet-1", &wallet.public_key(), NOW - 10, NOW + 3600);
        let attested = check_attestation(&token, &check(&anchors)).unwrap();
        assert_eq!(attested.client_id, "wallet-1");
        assert_eq!(attested.key, wallet.public_key());
        assert!(attested.attester.contains("Wallet provider"));
        assert_eq!(check_pop(&pop(&wallet, AS, "j1", NOW, None), &attested, &pop_check()).unwrap(), "j1");
        attested.check_client_id(Some("wallet-1")).unwrap();
        attested.check_client_id(None).unwrap();
        assert_eq!(attested.check_client_id(Some("other")), Err(AttestationError::ClientId));
        attested.check_dpop_key(&wallet.public_key().thumbprint()).unwrap();
    }

    #[test]
    fn what_is_refused() {
        let (ca, attester_key, leaf) = attester();
        let anchors = Anchors::new(&[ca.certificate()]).unwrap();
        let wallet = SigningKey::generate(Algorithm::Es256).unwrap();
        let good =
            |iat, exp| attestation(&attester_key, std::slice::from_ref(&leaf), "w", &wallet.public_key(), iat, exp);

        // An attester the anchors do not know.
        let (other_ca, other_key, other_leaf) = attester();
        let foreign = attestation(&other_key, &[other_leaf], "w", &wallet.public_key(), NOW, NOW + 60);
        assert!(matches!(check_attestation(&foreign, &check(&anchors)), Err(AttestationError::Trust(_))));
        drop(other_ca);
        // No x5c: a key in the token alone is never taken.
        let mut header = Map::new();
        header.insert("typ".into(), ATTESTATION_TYP.into());
        let bare = jose::sign(
            &attester_key,
            header,
            &json!({"sub": "w", "iat": NOW, "exp": NOW + 60,
            "cnf": {"jwk": wallet.public_key().to_jwk()}}),
        );
        assert!(check_attestation(&bare, &check(&anchors)).is_err());
        // Expired, too old, wrong typ.
        assert!(matches!(
            check_attestation(&good(NOW - 10, NOW - 100), &check(&anchors)),
            Err(AttestationError::Claims(_))
        ));
        assert_eq!(check_attestation(&good(NOW - 7200, NOW + 60), &check(&anchors)), Err(AttestationError::NotFresh));
        assert_eq!(AttestationError::NotFresh.code(), "use_fresh_attestation");
        let pop_as_attestation = pop(&attester_key, AS, "j", NOW, None);
        assert!(check_attestation(&pop_as_attestation, &check(&anchors)).is_err());
        // A private key in cnf.
        let mut header = Map::new();
        header.insert("typ".into(), ATTESTATION_TYP.into());
        header.insert("x5c".into(), vec![kernoid_codec::base64::STANDARD.encode(&leaf)].into());
        let mut jwk = wallet.public_key().to_jwk();
        jwk["d"] = "AAAA".into();
        let private =
            jose::sign(&attester_key, header, &json!({"sub": "w", "iat": NOW, "exp": NOW + 60, "cnf": {"jwk": jwk}}));
        assert!(check_attestation(&private, &check(&anchors)).is_err());

        let attested = check_attestation(&good(NOW, NOW + 60), &check(&anchors)).unwrap();
        // A PoP of another key, for another audience, too old, without jti, of the wrong challenge or client.
        let stranger = SigningKey::generate(Algorithm::Es256).unwrap();
        assert_eq!(check_pop(&pop(&stranger, AS, "j", NOW, None), &attested, &pop_check()), Err(AttestationError::Key));
        assert!(check_pop(&pop(&wallet, "https://other.example", "j", NOW, None), &attested, &pop_check()).is_err());
        assert!(check_pop(&pop(&wallet, AS, "j", NOW - 3600, None), &attested, &pop_check()).is_err());
        assert!(check_pop(&pop(&wallet, AS, "", NOW, None), &attested, &pop_check()).is_err());
        let challenged = PopCheck { challenge: Some("c1"), ..pop_check() };
        assert!(check_pop(&pop(&wallet, AS, "j", NOW, Some("c2")), &attested, &challenged).is_err());
        check_pop(&pop(&wallet, AS, "j", NOW, Some("c1")), &attested, &challenged).unwrap();
        let mut header = Map::new();
        header.insert("typ".into(), POP_TYP.into());
        let wrong_iss = jose::sign(&wallet, header, &json!({"iss": "x", "aud": AS, "jti": "j", "iat": NOW}));
        assert_eq!(check_pop(&wrong_iss, &attested, &pop_check()), Err(AttestationError::ClientId));
        assert_eq!(attested.check_dpop_key(&stranger.public_key().thumbprint()), Err(AttestationError::Key));
    }
}
