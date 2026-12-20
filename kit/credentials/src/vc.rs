// SPDX-License-Identifier: MIT
//! SD-JWT VC (KPR 0022, 4.2 and 4.5): credentials of the format `dc+sd-jwt` – issuing, and verifying with the
//! issuer's key from `x5c` or from issuer metadata.

use kernoid_base::time::Time;
use serde_json::{Map, Value};

use crate::{
    jose::{Algorithm, JoseError, PublicKey, SigningKey},
    path,
    sdjwt::{Binding, Builder, Path, SdJwt, SdJwtError, Step},
    status::Reference,
    trust::{Anchors, TrustError, check_chain},
};

/// The JOSE `typ` and the format's name in OpenID4VP and OpenID4VCI.
pub const FORMAT: &str = "dc+sd-jwt";

/// Claims that must not be selectively disclosable.
const PLAIN: &[&str] = &["iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "status", "aka_vcts"];

/// Why a credential is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VcError {
    #[error("SD-JWT: {0}")]
    SdJwt(#[from] SdJwtError),
    #[error("JOSE: {0}")]
    Jose(#[from] JoseError),
    #[error("trust: {0}")]
    Trust(#[from] TrustError),
    /// A claim the format requires or forbids.
    #[error("claim: {0}")]
    Claim(&'static str),
    /// Not valid at the time.
    #[error("not valid at this time")]
    Time,
    /// No key of the issuer verifies it.
    #[error("no issuer key")]
    IssuerKey,
}

type Result<T> = std::result::Result<T, VcError>;

/// What a credential is made of.
#[derive(Debug, Clone)]
pub struct Issue<'a> {
    pub iss: &'a str,
    pub vct: &'a str,
    pub iat: i64,
    pub exp: Option<i64>,
    /// The holder's key, put in `cnf.jwk`.
    pub holder: Option<&'a PublicKey>,
    pub status: Option<Reference>,
    /// The other claims, as fully disclosed.
    pub claims: Map<String, Value>,
    /// Which of them are selectively disclosable.
    pub disclosable: Vec<Path>,
    /// The issuer's certificate chain (DER, leaf first, no anchor) for `x5c`; or a `kid` for issuer metadata.
    pub x5c: Vec<Vec<u8>>,
    pub kid: Option<&'a str>,
    pub decoys: usize,
}

/// Issues an SD-JWT VC; the result ends in `~`.
pub fn issue(key: &SigningKey, credential: Issue<'_>) -> Result<String> {
    let mut claims = credential.claims;
    for name in PLAIN {
        if claims.contains_key(*name) {
            return Err(VcError::Claim("a reserved claim among the others"));
        }
    }
    if credential.disclosable.iter().any(|p| matches!(p.first(), Some(Step::Name(n)) if PLAIN.contains(&n.as_str()))) {
        return Err(VcError::Claim("a reserved claim made disclosable"));
    }
    claims.insert("iss".into(), credential.iss.into());
    claims.insert("vct".into(), credential.vct.into());
    claims.insert("iat".into(), credential.iat.into());
    if let Some(exp) = credential.exp {
        claims.insert("exp".into(), exp.into());
    }
    if let Some(holder) = credential.holder {
        claims.insert("cnf".into(), serde_json::json!({"jwk": holder.to_jwk()}));
    }
    if let Some(status) = &credential.status {
        claims.insert("status".into(), status.to_claim());
    }
    let mut builder = Builder::new(claims).header("typ", FORMAT.into()).decoys(credential.decoys);
    if !credential.x5c.is_empty() {
        use base64::Engine as _;
        let list: Vec<Value> =
            credential.x5c.iter().map(|c| base64::engine::general_purpose::STANDARD.encode(c).into()).collect();
        builder = builder.header("x5c", list.into());
    }
    if let Some(kid) = credential.kid {
        builder = builder.header("kid", kid.into());
    }
    for path in credential.disclosable {
        builder = builder.disclosable(path);
    }
    Ok(builder.sign(key)?.serialize())
}

/// Where the issuer's key comes from.
#[derive(Debug, Clone, Copy)]
pub enum IssuerKeys<'a> {
    /// `x5c`, checked to these anchors (HAIP's way).
    X5c(&'a Anchors),
    /// The keys of issuer metadata the caller fetched and checked with [`check_issuer_metadata`].
    Jwks(&'a [PublicKey]),
}

/// How to verify.
#[derive(Debug, Clone)]
pub struct Policy<'a> {
    pub algorithms: &'a [Algorithm],
    /// Unix seconds.
    pub now: i64,
    pub leeway: i64,
    /// The types accepted; empty for any.
    pub vct_values: &'a [String],
    /// Required key binding; `None` when none is required.
    pub binding: Option<Binding<'a>>,
}

/// A verified SD-JWT VC.
#[derive(Debug, Clone)]
pub struct Verified {
    pub vct: String,
    pub iss: String,
    /// With `x5c`: the leaf's subject – the issuer as the certificate names it.
    pub issuer_subject: Option<String>,
    /// Every claim disclosed, with the format's own.
    pub claims: Map<String, Value>,
    pub disclosed: Vec<Path>,
    pub status: Option<Reference>,
    pub key_binding: Option<Map<String, Value>>,
}

/// Verifies an SD-JWT VC (with its KB-JWT when the policy requires one).
pub fn verify(text: &str, keys: IssuerKeys<'_>, policy: &Policy<'_>) -> Result<Verified> {
    let sd = SdJwt::parse(text)?;
    if sd.issuer_jwt().typ() != Some(FORMAT) {
        return Err(VcError::Claim("typ is not dc+sd-jwt"));
    }
    let (key, issuer_subject) = match keys {
        IssuerKeys::X5c(anchors) => {
            let trusted = check_chain(&sd.issuer_jwt().x5c()?, anchors, Time::from_unix(policy.now))?;
            let subject = trusted.subject();
            (trusted.key, Some(subject))
        }
        IssuerKeys::Jwks(keys) => {
            let jws = sd.issuer_jwt();
            let key = keys.iter().find(|k| jws.verify(k, policy.algorithms).is_ok()).ok_or(VcError::IssuerKey)?.clone();
            (key, None)
        }
    };
    let verified = sd.verify(&key, policy.algorithms, policy.binding.as_ref())?;
    for path in &verified.disclosed {
        if let [Step::Name(name)] = path.as_slice()
            && PLAIN.contains(&name.as_str())
        {
            return Err(VcError::Claim("a reserved claim was disclosable"));
        }
    }
    let claims = verified.claims;
    let text_claim = |name| claims.get(name).and_then(Value::as_str).map(String::from);
    let vct = text_claim("vct").ok_or(VcError::Claim("vct"))?;
    let iss = text_claim("iss").ok_or(VcError::Claim("iss"))?;
    if !policy.vct_values.is_empty() && !policy.vct_values.contains(&vct) {
        return Err(VcError::Claim("vct not accepted"));
    }
    if let Some(aka) = claims.get("aka_vcts") {
        let list = aka.as_array().ok_or(VcError::Claim("aka_vcts"))?;
        if list.iter().any(|v| v.as_str() == Some(vct.as_str())) {
            return Err(VcError::Claim("aka_vcts contains vct"));
        }
    }
    let number =
        |name| claims.get(name).map(|v| v.as_i64().ok_or(VcError::Claim("a time is not a number"))).transpose();
    if number("exp")?.is_some_and(|exp| exp + policy.leeway <= policy.now)
        || number("nbf")?.is_some_and(|nbf| nbf - policy.leeway > policy.now)
        || number("iat")?.is_some_and(|iat| iat - policy.leeway > policy.now)
    {
        return Err(VcError::Time);
    }
    let status = claims.get("status").map(Reference::from_claim).transpose().map_err(|_| VcError::Claim("status"))?;
    Ok(Verified {
        vct,
        iss,
        issuer_subject,
        claims,
        disclosed: verified.disclosed,
        status,
        key_binding: verified.key_binding,
    })
}

/// The URL of the issuer metadata of `iss` (`/.well-known/jwt-vc-issuer` between host and path).
pub fn issuer_metadata_url(iss: &str) -> Result<String> {
    let rest = iss.strip_prefix("https://").ok_or(VcError::Claim("iss is not https"))?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    if host.is_empty() || host.contains(['?', '#']) || path.contains(['?', '#']) {
        return Err(VcError::Claim("iss"));
    }
    let path = path.trim_end_matches('/');
    Ok(if path.is_empty() {
        format!("https://{host}/.well-known/jwt-vc-issuer")
    } else {
        format!("https://{host}/.well-known/jwt-vc-issuer/{path}")
    })
}

/// What issuer metadata gives: the keys, or where to fetch them.
#[derive(Debug, Clone)]
pub enum IssuerMetadata {
    Jwks(Vec<PublicKey>),
    JwksUri(String),
}

/// Checks issuer metadata fetched for `iss`: `issuer` equals `iss`, exactly one of `jwks` and `jwks_uri`.
pub fn check_issuer_metadata(metadata: &Value, iss: &str) -> Result<IssuerMetadata> {
    if metadata.get("issuer").and_then(Value::as_str) != Some(iss) {
        return Err(VcError::Claim("metadata issuer"));
    }
    match (metadata.get("jwks"), metadata.get("jwks_uri")) {
        (Some(jwks), None) => Ok(IssuerMetadata::Jwks(keys_of(jwks)?)),
        (None, Some(Value::String(uri))) if uri.starts_with("https://") => Ok(IssuerMetadata::JwksUri(uri.clone())),
        _ => Err(VcError::Claim("metadata needs exactly one of jwks and jwks_uri")),
    }
}

/// The keys of a JWK set; keys of unknown types are skipped, as RFC 7517, 5 asks.
pub fn keys_of(jwks: &Value) -> Result<Vec<PublicKey>> {
    let keys = jwks.get("keys").and_then(Value::as_array).ok_or(VcError::Claim("jwks"))?;
    Ok(keys.iter().filter_map(|k| PublicKey::from_jwk(k).ok()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{status, testing::TestCa};
    use serde_json::json;

    fn credential(ca: &TestCa, issuer: &SigningKey, holder: &PublicKey) -> String {
        let leaf = ca.issue("Issuer", &issuer.public_key(), &[]);
        issue(
            issuer,
            Issue {
                iss: "https://issuer.example",
                vct: "https://issuer.example/credentials/membership",
                iat: 1_800_001_000,
                exp: Some(1_800_005_000),
                holder: Some(holder),
                status: Some(status::Reference { index: 3, uri: "https://issuer.example/status/1".into() }),
                claims: json!({"tenant": "Example e.V.", "roles": ["board", "member"]}).as_object().unwrap().clone(),
                disclosable: vec![path!["tenant"], path!["roles", 0], path!["roles", 1]],
                x5c: vec![leaf],
                kid: None,
                decoys: 2,
            },
        )
        .unwrap()
    }

    #[test]
    fn issue_present_verify_with_x5c() {
        let ca = TestCa::new("Test anchor");
        let issuer = SigningKey::generate(Algorithm::Es256).unwrap();
        let holder = SigningKey::generate(Algorithm::Es256).unwrap();
        let text = credential(&ca, &issuer, &holder.public_key());
        let shown = SdJwt::parse(&text)
            .unwrap()
            .present(&[path!["roles", 1]], Some((&holder, "x509_hash:abc", "n1", 1_800_001_500)))
            .unwrap();
        let anchors = Anchors::new(&[ca.certificate()]).unwrap();
        let binding = Binding {
            audience: "x509_hash:abc",
            nonce: "n1",
            now: 1_800_001_500,
            max_age: 300,
            leeway: 30,
            algorithms: Algorithm::DEFAULT,
        };
        let policy = Policy {
            algorithms: Algorithm::DEFAULT,
            now: 1_800_001_500,
            leeway: 30,
            vct_values: &[],
            binding: Some(binding),
        };
        let v = verify(&shown, IssuerKeys::X5c(&anchors), &policy).unwrap();
        assert_eq!(v.claims["roles"], json!(["member"]));
        assert!(!v.claims.contains_key("tenant"));
        assert_eq!(v.issuer_subject.as_deref(), Some("CN=Issuer"));
        assert_eq!(v.status.unwrap().index, 3);
        // Expired, of another type, to other anchors: refused.
        let late = Policy { now: 1_800_006_000, binding: None, ..policy.clone() };
        assert!(verify(&text, IssuerKeys::X5c(&anchors), &late).is_err());
        let types = ["other".to_string()];
        let other = Policy { vct_values: &types, binding: None, ..policy.clone() };
        assert_eq!(verify(&text, IssuerKeys::X5c(&anchors), &other).unwrap_err(), VcError::Claim("vct not accepted"));
        let stranger = Anchors::new(&[TestCa::new("Other").certificate()]).unwrap();
        assert!(matches!(
            verify(&text, IssuerKeys::X5c(&stranger), &Policy { binding: None, ..policy.clone() }),
            Err(VcError::Trust(_))
        ));
        // Through issuer metadata.
        let keys = [issuer.public_key()];
        let plain = Policy { binding: None, ..policy };
        assert!(verify(&text, IssuerKeys::Jwks(&keys), &plain).is_ok());
    }

    #[test]
    fn reserved_claims_and_metadata() {
        let issuer = SigningKey::generate(Algorithm::Es256).unwrap();
        let bad = Issue {
            iss: "https://i.example",
            vct: "t",
            iat: 0,
            exp: None,
            holder: None,
            status: None,
            claims: json!({"exp": 1}).as_object().unwrap().clone(),
            disclosable: vec![],
            x5c: vec![],
            kid: None,
            decoys: 0,
        };
        assert!(issue(&issuer, bad.clone()).is_err());
        let bad = Issue { claims: Map::new(), disclosable: vec![path!["vct"]], ..bad };
        assert!(issue(&issuer, bad).is_err());
        assert_eq!(
            issuer_metadata_url("https://example.com").unwrap(),
            "https://example.com/.well-known/jwt-vc-issuer"
        );
        assert_eq!(
            issuer_metadata_url("https://example.com/tenant/1/").unwrap(),
            "https://example.com/.well-known/jwt-vc-issuer/tenant/1"
        );
        assert!(issuer_metadata_url("http://example.com").is_err());
        let jwks = json!({"keys": [issuer.public_key().to_jwk()]});
        assert!(
            matches!(check_issuer_metadata(&json!({"issuer": "https://i", "jwks": jwks}), "https://i"), Ok(IssuerMetadata::Jwks(k)) if k.len() == 1)
        );
        assert!(check_issuer_metadata(&json!({"issuer": "https://x", "jwks": jwks}), "https://i").is_err());
        assert!(
            check_issuer_metadata(
                &json!({"issuer": "https://i", "jwks": jwks, "jwks_uri": "https://i/k"}),
                "https://i"
            )
            .is_err()
        );
    }
}
