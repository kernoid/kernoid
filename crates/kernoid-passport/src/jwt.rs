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
}
