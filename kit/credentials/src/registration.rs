// SPDX-License-Identifier: MIT
//! Registration certificates of relying parties and what a verifier says of itself (KPR 0022, 9.3).
//!
//! A **registration certificate** states what a relying party registered to ask wallets for: ETSI TS 119 475 V1.2.1,
//! 5.2 makes it a JWT of `typ` `rc-wrp+jwt` (or a CWT, `rc-wrp+cwt`, which kernoid does not read), signed by a
//! provider of registration certificates with its chain in `x5c`, whose claims name the party (`sub`, `name`), its
//! purposes and – in `credentials`, in the shape of DCQL's credential queries – the credentials and claims it may ask
//! for. A verifier sends it by value in OpenID4VP's `verifier_info` (OpenID4VP 1.0, 5.1 and 5.11), as ETSI TS 119
//! 472-2 V1.3.1, 6.3.2.2 profiles it: `{"format": "registration_cert", "data": <base64url of the certificate as
//! serialized>}`, without `credential_ids`; beside it the registrar's dataset, `{"format": "registrar_dataset",
//! "data": {…}}`.
//!
//! The verifier obtains its certificate and only sends it; [`RegistrationCertificate::beyond`] tells it – and a
//! wallet – which parts of a query ask for more than was registered. A wallet checks the signature to the registrars
//! it trusts with [`RegistrationCertificate::verify`].

use serde_json::{Map, Value, json};

use crate::dcql::{CredentialQuery, Element, Query};
use crate::trust::{Anchors, TrustError, check_chain};
use kernoid_codec::base64::URL_SAFE_NO_PAD;
use kernoid_crypt::jose::{Algorithm, JoseError, Jws, jwt};

/// The `typ` of a registration certificate as JWT (ETSI TS 119 475 V1.2.1, 5.2.2).
pub const TYP: &str = "rc-wrp+jwt";
/// The `format` of a registration certificate in `verifier_info` (ETSI TS 119 472-2 V1.3.1, 6.3.2.2, RO-15).
pub const FORMAT_CERTIFICATE: &str = "registration_cert";
/// The `format` of the registrar's dataset in `verifier_info` (ETSI TS 119 472-2 V1.3.1, 6.3.2.2, RO-04).
pub const FORMAT_DATASET: &str = "registrar_dataset";
/// The members the registrar's dataset must have (ETSI TS 119 472-2 V1.3.1, 6.3.2.2, RO-06 to RO-11).
pub const DATASET_MEMBERS: [&str; 6] =
    ["identifier", "srvDescription", "registryURI", "intendedUseIdentifier", "purpose", "policyURI"];
/// A registration certificate is at most this large (bytes of the JWT).
pub const MAX_SIZE: usize = 64 * 1024;

/// Why a registration certificate or a dataset is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistrationError {
    #[error("JOSE: {0}")]
    Jose(#[from] JoseError),
    #[error("the registrar: {0}")]
    Trust(#[from] TrustError),
    #[error("claims: {0}")]
    Claims(#[from] jwt::ClaimError),
    #[error("malformed: {0}")]
    Malformed(&'static str),
}

type Result<T> = std::result::Result<T, RegistrationError>;

/// A credential the certificate registers: a format, the types (`vct_values` or `doctype_value`) and, when it names
/// any, the claims – without claims, it declares none in particular (ETSI TS 119 475 V1.2.1, B.2.9).
#[derive(Debug, Clone, PartialEq)]
pub struct Registered {
    pub format: String,
    pub vct_values: Vec<String>,
    pub doctype_value: Option<String>,
    pub claims: Option<Vec<Vec<Element>>>,
}

/// A registration certificate as read – its structure; its signature is [`RegistrationCertificate::verify`]'s.
#[derive(Debug, Clone)]
pub struct RegistrationCertificate {
    /// The JWT as given.
    pub jwt: String,
    /// `sub`: the relying party's identifier.
    pub subject: String,
    /// `name`: its trade name, when given.
    pub name: Option<String>,
    /// `exp`, when given.
    pub expires: Option<i64>,
    /// `credentials`: what it may ask for – `None` when the certificate names none (it registers no presentation).
    pub credentials: Option<Vec<Registered>>,
    pub claims: Map<String, Value>,
}

fn path(value: &Value) -> Result<Vec<Element>> {
    let list = value.as_array().filter(|l| !l.is_empty()).ok_or(RegistrationError::Malformed("a claim's path"))?;
    list.iter()
        .map(|e| match e {
            Value::String(s) => Ok(Element::Name(s.clone())),
            Value::Number(n) => {
                n.as_u64().map(|i| Element::Index(i as usize)).ok_or(RegistrationError::Malformed("a path index"))
            }
            Value::Null => Ok(Element::All),
            _ => Err(RegistrationError::Malformed("a path element")),
        })
        .collect()
}

fn registered(value: &Value) -> Result<Registered> {
    let o = value.as_object().ok_or(RegistrationError::Malformed("a registered credential"))?;
    let format = o.get("format").and_then(Value::as_str).ok_or(RegistrationError::Malformed("format"))?;
    let meta = o.get("meta").and_then(Value::as_object).ok_or(RegistrationError::Malformed("meta"))?;
    let vct_values = match meta.get("vct_values") {
        None => Vec::new(),
        Some(v) => v
            .as_array()
            .ok_or(RegistrationError::Malformed("vct_values"))?
            .iter()
            .map(|v| v.as_str().map(String::from).ok_or(RegistrationError::Malformed("vct_values")))
            .collect::<Result<_>>()?,
    };
    let doctype_value = match meta.get("doctype_value") {
        None => None,
        Some(v) => Some(v.as_str().ok_or(RegistrationError::Malformed("doctype_value"))?.to_owned()),
    };
    let claims = match o.get("claim") {
        None => None,
        Some(list) => Some(
            list.as_array()
                .ok_or(RegistrationError::Malformed("claim"))?
                .iter()
                .map(|c| path(c.get("path").unwrap_or(&Value::Null)))
                .collect::<Result<_>>()?,
        ),
    };
    Ok(Registered { format: format.into(), vct_values, doctype_value, claims })
}

/// Whether `registered` – a path the certificate names – covers `asked`: the same length, each element the same or
/// `null` (every element) in the registered path.
fn covers(registered: &[Element], asked: &[Element]) -> bool {
    registered.len() == asked.len() && registered.iter().zip(asked).all(|(r, a)| *r == Element::All || r == a)
}

impl Registered {
    /// Whether this registration answers a credential query: the same format and every type the query takes
    /// registered.
    fn answers(&self, q: &CredentialQuery) -> bool {
        self.format == q.format
            && q.vct_values.iter().all(|v| self.vct_values.contains(v))
            && (q.doctype_value.is_none() || q.doctype_value == self.doctype_value)
    }
}

fn text(path: &[Element]) -> String {
    let parts: Vec<String> = path
        .iter()
        .map(|e| match e {
            Element::Name(n) => n.clone(),
            Element::Index(i) => i.to_string(),
            Element::All => "*".into(),
        })
        .collect();
    parts.join("/")
}

impl RegistrationCertificate {
    /// Reads a registration certificate (a JWT, compact): `typ` `rc-wrp+jwt`, a chain in `x5c`, claims with `sub` and
    /// `iat`, and `credentials` in DCQL's shape when present. Its signature is not checked here.
    pub fn read(jwt: &str) -> Result<Self> {
        let jwt = jwt.trim();
        if jwt.len() > MAX_SIZE {
            return Err(RegistrationError::Malformed("too large"));
        }
        let jws = Jws::decode(jwt)?;
        if jws.typ() != Some(TYP) {
            return Err(RegistrationError::Malformed("typ"));
        }
        if jws.x5c()?.is_empty() {
            return Err(RegistrationError::Malformed("x5c"));
        }
        let claims = jws.claims()?;
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(RegistrationError::Malformed("sub"))?
            .to_owned();
        claims.get("iat").and_then(Value::as_i64).ok_or(RegistrationError::Malformed("iat"))?;
        let expires = match claims.get("exp") {
            None => None,
            Some(e) => Some(e.as_i64().ok_or(RegistrationError::Malformed("exp"))?),
        };
        let credentials = match claims.get("credentials") {
            None => None,
            Some(list) => Some(
                list.as_array()
                    .ok_or(RegistrationError::Malformed("credentials"))?
                    .iter()
                    .map(registered)
                    .collect::<Result<_>>()?,
            ),
        };
        let name = claims.get("name").and_then(Value::as_str).map(String::from);
        Ok(Self { jwt: jwt.into(), subject, name, expires, credentials, claims })
    }

    /// Checks the signature – the chain in `x5c` to `anchors`, the registrars a wallet trusts – and the times;
    /// gives the registrar, the subject of the certificate that signed.
    pub fn verify(&self, anchors: &Anchors, algorithms: &[Algorithm], now: i64, leeway: i64) -> Result<String> {
        let jws = Jws::decode(&self.jwt)?;
        let x5c = jws.x5c()?;
        let trusted = check_chain(&x5c, anchors, kernoid_codec::time::Time::from_unix(now))?;
        jws.verify(&trusted.key, algorithms)?;
        jwt::check(&self.claims, &jwt::Expected { issuer: None, audience: None, now, leeway, require_expiry: false })?;
        Ok(trusted.subject())
    }

    /// What `query` asks beyond the registration: each credential query no registered credential answers (by its
    /// id), and each claim a registered credential does not name (`<id>: <path>`). Empty when everything asked for is
    /// registered – a certificate that names no credentials registers none.
    pub fn beyond(&self, query: &Query) -> Vec<String> {
        let mut out = Vec::new();
        let registered = self.credentials.as_deref().unwrap_or_default();
        for q in &query.credentials {
            let fitting: Vec<&Registered> = registered.iter().filter(|r| r.answers(q)).collect();
            if fitting.is_empty() {
                out.push(q.id.clone());
                continue;
            }
            // A registration without claims declares no particular ones: every claim is within it.
            if fitting.iter().any(|r| r.claims.is_none()) {
                continue;
            }
            for c in &q.claims {
                let named = fitting.iter().any(|r| r.claims.iter().flatten().any(|p| covers(p, &c.path)));
                if !named {
                    out.push(format!("{}: {}", q.id, text(&c.path)));
                }
            }
        }
        out
    }

    /// The certificate as an entry of `verifier_info`: base64url of the JWT's bytes, for every credential of the
    /// request (no `credential_ids`).
    pub fn verifier_info(&self) -> Value {
        json!({"format": FORMAT_CERTIFICATE, "data": URL_SAFE_NO_PAD.encode(self.jwt.as_bytes())})
    }

    /// The registration certificate among a request's `verifier_info`, if it sends one; an entry of the format that
    /// does not read is an error, other formats are passed over (OpenID4VP 1.0, 5.11).
    pub fn from_verifier_info(entries: &[Value]) -> Option<Result<Self>> {
        let entry = entries.iter().find(|e| e.get("format").and_then(Value::as_str) == Some(FORMAT_CERTIFICATE))?;
        Some((|| {
            let data = entry.get("data").and_then(Value::as_str).ok_or(RegistrationError::Malformed("data"))?;
            let bytes = URL_SAFE_NO_PAD.decode(data).map_err(|_| RegistrationError::Malformed("data: base64url"))?;
            let jwt = String::from_utf8(bytes).map_err(|_| RegistrationError::Malformed("data: not a JWT"))?;
            Self::read(&jwt)
        })())
    }
}

/// The registrar's dataset as an entry of `verifier_info` (ETSI TS 119 472-2 V1.3.1, 6.3.2.2, RO-03 to RO-12): an
/// object with at least the members of [`DATASET_MEMBERS`], `srvDescription` and `purpose` non-empty arrays of
/// `{lang, value}`.
pub fn dataset_info(data: &Value) -> Result<Value> {
    let o = data.as_object().filter(|o| !o.is_empty()).ok_or(RegistrationError::Malformed("the dataset"))?;
    for member in DATASET_MEMBERS {
        if !o.contains_key(member) {
            return Err(RegistrationError::Malformed("a member of the dataset is missing"));
        }
    }
    for member in ["srvDescription", "purpose"] {
        let ok = o[member].as_array().is_some_and(|l| {
            !l.is_empty()
                && l.iter().all(|s| {
                    s.get("lang").and_then(Value::as_str).is_some() && s.get("value").and_then(Value::as_str).is_some()
                })
        });
        if !ok {
            return Err(RegistrationError::Malformed("srvDescription and purpose are lists of lang and value"));
        }
    }
    for member in ["identifier", "registryURI", "intendedUseIdentifier", "policyURI"] {
        if !o[member].as_str().is_some_and(|s| !s.is_empty()) {
            return Err(RegistrationError::Malformed("identifier, registryURI, intendedUseIdentifier, policyURI"));
        }
    }
    Ok(json!({"format": FORMAT_DATASET, "data": data}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestCa;
    use kernoid_crypt::jose::{self, SigningKey};

    const NOW: i64 = 1_800_000_000;

    fn certificate(claims: Value) -> (TestCa, String) {
        let ca = TestCa::new("Registrar CA");
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let leaf = ca.issue("Registrar", &key.public_key(), &[]);
        let mut header = Map::new();
        header.insert("typ".into(), TYP.into());
        header.insert("x5c".into(), vec![kernoid_codec::base64::STANDARD.encode(&leaf)].into());
        (ca, jose::sign(&key, header, &claims))
    }

    /// ETSI TS 119 475 V1.2.1, annex C's example, shortened.
    fn example() -> Value {
        json!({
            "name": "Example Company", "sub": "LEIXG-529900T8BM49AURSDO55", "country": "DE",
            "registry_uri": "https://registrar.example", "iat": NOW - 10, "exp": NOW + 3600,
            "purpose": [{"lang": "en-US", "value": "Required for checking the minimum age"}],
            "credentials": [
                {"format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:de:1"]},
                 "claim": [{"path": ["age_equal_or_over", "18"]}]},
                {"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
                 "claim": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}]}
            ]
        })
    }

    fn query(value: Value) -> Query {
        Query::parse(&value).unwrap()
    }

    #[test]
    fn a_certificate_says_what_may_be_asked() {
        let (ca, jwt) = certificate(example());
        let rc = RegistrationCertificate::read(&jwt).unwrap();
        assert_eq!(rc.subject, "LEIXG-529900T8BM49AURSDO55");
        assert_eq!(rc.name.as_deref(), Some("Example Company"));
        let anchors = Anchors::new(&[ca.certificate()]).unwrap();
        assert!(rc.verify(&anchors, Algorithm::DEFAULT, NOW, 60).unwrap().contains("Registrar"));

        let within = query(json!({"credentials": [
            {"id": "age", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:de:1"]},
             "claims": [{"path": ["age_equal_or_over", "18"]}]},
            {"id": "m", "format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"},
             "claims": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}]}
        ]}));
        assert!(rc.beyond(&within).is_empty());
        let more = query(json!({"credentials": [
            {"id": "age", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:eudi:pid:de:1"]},
             "claims": [{"path": ["age_equal_or_over", "18"]}, {"path": ["family_name"]}]},
            {"id": "other", "format": "dc+sd-jwt", "meta": {"vct_values": ["urn:other"]}}
        ]}));
        assert_eq!(rc.beyond(&more), vec!["age: family_name".to_owned(), "other".to_owned()]);

        // In verifier_info and back.
        let info = rc.verifier_info();
        assert_eq!(info["format"], FORMAT_CERTIFICATE);
        assert!(info.get("credential_ids").is_none());
        let again =
            RegistrationCertificate::from_verifier_info(&[json!({"format": "x", "data": 1}), info]).unwrap().unwrap();
        assert_eq!(again.jwt, jwt);
        assert!(RegistrationCertificate::from_verifier_info(&[json!({"format": "x"})]).is_none());
        assert!(
            RegistrationCertificate::from_verifier_info(&[json!({"format": FORMAT_CERTIFICATE, "data": "!!"})])
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn what_is_refused() {
        // Another registrar, expired, wrong typ, no sub, no x5c, credentials not in DCQL's shape.
        let (_, jwt) = certificate(example());
        let other = TestCa::new("Other CA");
        let anchors = Anchors::new(&[other.certificate()]).unwrap();
        let rc = RegistrationCertificate::read(&jwt).unwrap();
        assert!(matches!(rc.verify(&anchors, Algorithm::DEFAULT, NOW, 60), Err(RegistrationError::Trust(_))));
        let (ca, expired) = certificate(json!({"sub": "x", "iat": NOW - 100, "exp": NOW - 50}));
        let anchors = Anchors::new(&[ca.certificate()]).unwrap();
        assert!(RegistrationCertificate::read(&expired).unwrap().verify(&anchors, Algorithm::DEFAULT, NOW, 0).is_err());
        for claims in [
            json!({"iat": NOW}),
            json!({"sub": "", "iat": NOW}),
            json!({"sub": "x"}),
            json!({"sub": "x", "iat": NOW, "credentials": {}}),
            json!({"sub": "x", "iat": NOW, "credentials": [{"format": "dc+sd-jwt"}]}),
            json!({"sub": "x", "iat": NOW, "credentials": [{"format": "f", "meta": {}, "claim": [{"path": []}]}]}),
            json!({"sub": "x", "iat": NOW, "credentials": [{"format": "f", "meta": {}, "claim": [{"path": [true]}]}]}),
        ] {
            let (_, jwt) = certificate(claims.clone());
            assert!(RegistrationCertificate::read(&jwt).is_err(), "{claims}");
        }
        let key = SigningKey::generate(Algorithm::Es256).unwrap();
        let mut header = Map::new();
        header.insert("typ".into(), TYP.into());
        assert!(RegistrationCertificate::read(&jose::sign(&key, header, &json!({"sub": "x", "iat": NOW}))).is_err());
        let mut header = Map::new();
        header.insert("typ".into(), "JWT".into());
        assert!(RegistrationCertificate::read(&jose::sign(&key, header, &json!({"sub": "x", "iat": NOW}))).is_err());
        // A certificate without credentials registers none.
        let (_, bare) = certificate(json!({"sub": "x", "iat": NOW}));
        let q = query(json!({"credentials": [{"id": "a", "format": "dc+sd-jwt", "meta": {"vct_values": ["v"]}}]}));
        assert_eq!(RegistrationCertificate::read(&bare).unwrap().beyond(&q), vec!["a".to_owned()]);
    }

    #[test]
    fn the_registrars_dataset() {
        let data = json!({
            "identifier": "LEIXG-1", "srvDescription": [{"lang": "en", "value": "Shop"}],
            "registryURI": "https://registrar.example/api", "intendedUseIdentifier": "use-1",
            "purpose": [{"lang": "en", "value": "Age check"}], "policyURI": "https://shop.example/privacy"
        });
        let entry = dataset_info(&data).unwrap();
        assert_eq!(entry["format"], FORMAT_DATASET);
        assert!(entry.get("credential_ids").is_none());
        for member in DATASET_MEMBERS {
            let mut wrong = data.clone();
            wrong.as_object_mut().unwrap().remove(member);
            assert!(dataset_info(&wrong).is_err(), "{member}");
        }
        let mut wrong = data.clone();
        wrong["purpose"] = json!([]);
        assert!(dataset_info(&wrong).is_err());
        wrong["purpose"] = json!(["Age check"]);
        assert!(dataset_info(&wrong).is_err());
        assert!(dataset_info(&json!({})).is_err());
    }
}
