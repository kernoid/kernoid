// SPDX-License-Identifier: AGPL-3.0-or-later
//! JSON Web Tokens signed with RS256 (RFC 7515/7519), the algorithm every OpenID provider must offer – through
//! kernoid-crypt's `jose`.

use kernoid_crypt::jose::{self, Algorithm, Jws, PublicKey, SigningKey};
use serde_json::{Map, Value};

use crate::Result;

/// `header.payload.signature`, each part base64url without padding.
pub(crate) fn sign(key: &SigningKey, kid: &str, claims: &Value) -> Result<String> {
    sign_typed(key, kid, "JWT", claims)
}

/// A JWT with its own type (`typ`): `at+jwt` for access tokens (RFC 9068), `logout+jwt` for logout tokens.
pub(crate) fn sign_typed(key: &SigningKey, kid: &str, typ: &str, claims: &Value) -> Result<String> {
    if key.algorithm() != Algorithm::Rs256 {
        return Err(crate::OidcError::Internal("signing keys are RS256".into()));
    }
    let mut header = Map::new();
    header.insert("typ".into(), typ.into());
    header.insert("kid".into(), kid.into());
    Ok(jose::sign(key, header, claims))
}

/// The `kid` in the header of a JWT, without checking anything else.
pub(crate) fn key_id(token: &str) -> Option<String> {
    Jws::header_of(token).ok()?.get("kid")?.as_str().map(str::to_owned)
}

/// The claims of an RS256 JWT of the type `typ` whose signature verifies with `jwk`.
pub(crate) fn verify_typed(jwk: &Value, token: &str, typ: &str) -> Option<Value> {
    let header = Jws::header_of(token).ok()?;
    if !header.get("typ").and_then(Value::as_str).is_some_and(|found| found.eq_ignore_ascii_case(typ)) {
        return None;
    }
    verify(jwk, token)
}

/// The claims of an RS256 JWT whose signature verifies with `jwk` (an RSA public key as published in the JWKS).
pub(crate) fn verify(jwk: &Value, token: &str) -> Option<Value> {
    let key = PublicKey::from_jwk(jwk).ok()?;
    let jws = Jws::decode(token).ok()?;
    jws.verify(&key, &[Algorithm::Rs256]).ok()?;
    jws.claims().ok().map(Value::Object)
}

/// Seconds of clock skew between the processes of one installation that the checks of its own tokens accept.
const LEEWAY: i64 = 60;

/// Whether expiry counts when a token of this instance comes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expiry {
    /// `exp` is required and must not have passed – access tokens.
    Checked,
    /// `exp` is not looked at – an ID token as `id_token_hint`, which OpenID Connect RP-Initiated Logout 1.0, 2 lets
    /// the provider accept after it expired. The claim is left out of what [`jose::jwt::check`] sees, so that it is
    /// neither required nor compared; issuer, `nbf` and `iat` are checked as for any token.
    Ignored,
}

/// The registered claims of a token this instance signed, through kernoid-crypt's [`jose::jwt::check`]: the issuer
/// must be `issuer`; `exp` as `expiry` says; `nbf` and `iat` must not lie ahead – each with [`LEEWAY`].
pub(crate) fn check_own(claims: &Value, issuer: &str, expiry: Expiry, now: i64) -> bool {
    let Some(claims) = claims.as_object() else { return false };
    let expected = jose::jwt::Expected {
        issuer: Some(issuer),
        audience: None,
        now,
        leeway: LEEWAY,
        require_expiry: expiry == Expiry::Checked,
    };
    match expiry {
        Expiry::Checked => jose::jwt::check(claims, &expected).is_ok(),
        Expiry::Ignored => {
            let mut without = claims.clone();
            without.remove("exp");
            jose::jwt::check(&without, &expected).is_ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        encoding::AsDer,
        rand::SystemRandom,
        rsa::{KeyPair, KeySize},
        signature::{KeyPair as _, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey},
    };
    use kernoid_codec::base64::URL_SAFE_NO_PAD;
    use serde_json::json;

    use super::*;

    /// An RSA key of aws-lc-rs and the same key as kernoid-crypt's.
    fn rsa() -> (KeyPair, SigningKey) {
        let key = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let signing = SigningKey::from_pkcs8(key.as_der().unwrap().as_ref()).unwrap();
        (key, signing)
    }

    #[test]
    fn signed_and_verifiable() {
        let (key, signing) = rsa();
        let token = sign(&signing, "kid-1", &json!({ "sub": "alice" })).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header, json!({ "alg": "RS256", "typ": "JWT", "kid": "kid-1" }));
        let public = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key.public_key().as_ref());
        let message = format!("{}.{}", parts[0], parts[1]);
        public.verify(message.as_bytes(), &URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        assert!(public.verify(b"something else", &URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).is_err());

        let jwk = json!({
            "kty": "RSA",
            "n": URL_SAFE_NO_PAD.encode(key.public_key().modulus().big_endian_without_leading_zero()),
            "e": URL_SAFE_NO_PAD.encode(key.public_key().exponent().big_endian_without_leading_zero()),
        });
        assert_eq!(key_id(&token).as_deref(), Some("kid-1"));
        assert_eq!(verify(&jwk, &token), Some(json!({ "sub": "alice" })));
        let (_, other) = rsa();
        assert_eq!(verify(&jwk, &sign(&other, "kid-1", &json!({ "sub": "alice" })).unwrap()), None);
        let mut tampered = token.clone();
        tampered.replace_range(parts[0].len() + 1..parts[0].len() + 2, "X");
        assert_eq!(verify(&jwk, &tampered), None);
    }

    /// Tokens on the wire – pinned before JOSE moved to kernoid-crypt (2026-12-20); keep. RS256 (PKCS #1 v1.5) is
    /// deterministic: the whole token is compared.
    #[test]
    fn tokens_on_the_wire_stay_as_they_were() {
        use aws_lc_rs::signature::RSA_PKCS1_SHA256;
        let (key, signing) = rsa();
        let claims = json!({ "sub": "alice", "iss": "https://login.example", "aud": ["a", "b"], "exp": 1_800_000_000 });
        let reference = |typ: &str| {
            let header = format!(r#"{{"alg":"RS256","kid":"0190a","typ":"{typ}"}}"#);
            let payload = r#"{"aud":["a","b"],"exp":1800000000,"iss":"https://login.example","sub":"alice"}"#;
            let input = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(payload));
            let mut signature = vec![0; key.public_modulus_len()];
            key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input.as_bytes(), &mut signature).unwrap();
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
        };
        assert_eq!(sign(&signing, "0190a", &claims).unwrap(), reference("JWT"));
        assert_eq!(sign_typed(&signing, "0190a", "at+jwt", &claims).unwrap(), reference("at+jwt"));
        assert_eq!(sign_typed(&signing, "0190a", "logout+jwt", &claims).unwrap(), reference("logout+jwt"));
    }

    #[test]
    fn own_tokens_are_checked_through_jose() {
        const ISS: &str = "https://login.example";
        let now = 1_800_000_000;
        let ok = json!({ "iss": ISS, "iat": now - 10, "exp": now + 300 });
        assert!(check_own(&ok, ISS, Expiry::Checked, now));
        assert!(check_own(&ok, ISS, Expiry::Ignored, now));
        // Refused either way: another issuer, none, `iat` or `nbf` ahead beyond the leeway, times that are no
        // numbers, claims that are no object.
        for claims in [
            json!({ "iss": "https://other.example", "exp": now + 300 }),
            json!({ "exp": now + 300 }),
            json!({ "iss": ISS, "exp": now + 300, "iat": now + LEEWAY + 1 }),
            json!({ "iss": ISS, "exp": now + 300, "nbf": now + LEEWAY + 1 }),
            json!({ "iss": ISS, "exp": now + 300, "iat": "now" }),
            json!([ISS]),
        ] {
            assert!(!check_own(&claims, ISS, Expiry::Checked, now), "{claims}");
            assert!(!check_own(&claims, ISS, Expiry::Ignored, now), "{claims}");
        }
        // Expiry: required and checked for access tokens, with the leeway – not looked at for hints.
        let expired = json!({ "iss": ISS, "iat": now - 3600, "exp": now - LEEWAY - 1 });
        let within = json!({ "iss": ISS, "iat": now - 3600, "exp": now - LEEWAY });
        let without = json!({ "iss": ISS, "iat": now - 3600 });
        let odd = json!({ "iss": ISS, "exp": "tomorrow" });
        assert!(!check_own(&expired, ISS, Expiry::Checked, now));
        assert!(check_own(&within, ISS, Expiry::Checked, now));
        assert!(!check_own(&without, ISS, Expiry::Checked, now));
        assert!(!check_own(&odd, ISS, Expiry::Checked, now));
        for claims in [&expired, &within, &without, &odd] {
            assert!(check_own(claims, ISS, Expiry::Ignored, now), "{claims}");
        }
    }
}
