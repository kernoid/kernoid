// SPDX-License-Identifier: MIT
//! Time stamps after RFC 3161 with the profile of RFC 5816: the request, the reply, the token and its check
//! (KPR 0015, 1).

use std::fmt;

use crate::{
    cms::{CmsError, SignedData},
    der::{self, DerError, Oid, tag, write},
    ocsp,
    time::Time,
    x509::{self, CertError, Certificate, ChainError, Crl, Hash, Revoked},
};

/// id-ct-TSTInfo.
pub const TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";

/// The media type of a request (RFC 3161, 3.4).
pub const QUERY_MEDIA_TYPE: &str = "application/timestamp-query";
/// The media type of a reply.
pub const REPLY_MEDIA_TYPE: &str = "application/timestamp-reply";

/// Why a time stamp is refused – each step of KPR 0015, 1.3 its own reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Not DER of what it should be.
    #[error("not DER: {0}")]
    Der(#[from] DerError),
    /// The reply's status is not granted: the status and its text, if any.
    #[error("the TSA refused: status {code}{}", text.as_deref().map(|t| format!(" ({t})")).unwrap_or_default())]
    Status {
        /// The status.
        code: u64,
        /// Its text, if any.
        text: Option<String>,
    },
    /// A reply without a token.
    #[error("the reply holds no token")]
    NoToken,
    /// The token is no valid `SignedData` of one signer, or the signed attributes are wrong (step 2 and 4).
    #[error("the token: {0}")]
    Cms(#[from] CmsError),
    /// The content is not a `TSTInfo`.
    #[error("the token's content is not a TSTInfo")]
    NotTstInfo,
    /// A certificate or an algorithm refused.
    #[error(transparent)]
    Certificate(#[from] CertError),
    /// The imprint is not over the target (step 3).
    #[error("the time stamp is of another object")]
    Imprint,
    /// The nonce is not the request's (step 3).
    #[error("the nonce is not the request's")]
    Nonce,
    /// The policy is not the one asked for (step 3).
    #[error("the policy is not the one asked for")]
    Policy,
    /// The signer may not sign time stamps (step 6).
    #[error("the signer's certificate is not for time stamping alone")]
    Usage,
    /// The signer's certificate was not valid at `genTime` (step 6).
    #[error("the signer's certificate was not valid at {0}")]
    Expired(Time),
    /// No chain to a trust anchor (step 7).
    #[error("{0}")]
    Chain(#[from] ChainError),
    /// A certificate of the chain was revoked.
    #[error("{0} was revoked at {1}")]
    Revoked(String, Time),
    /// Revocation data in the package that cannot be read.
    #[error("revocation data that cannot be read: {0}")]
    Revocation(String),
    /// The time stamp is later than the time the report is made for.
    #[error("the time stamp says {0}, after the time of the check")]
    Future(Time),
}

/// Why asking a TSA failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StampError {
    /// The transport failed.
    #[error("the request failed: {0}")]
    Transport(#[from] TransportError),
    /// The reply or its token is refused.
    #[error(transparent)]
    Token(#[from] TokenError),
}

/// Why a transport could not deliver a request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TransportError(pub String);

/// How requests reach a TSA: HTTP `POST` with a media type, the reply's body back – a device's HTTP client, kernoid's
/// `outbound`, a recording in tests.
pub trait Transport {
    /// Posts `body` as `media_type` to `url` and returns the reply's body; a reply that is not a success is an error.
    fn post(&self, url: &str, media_type: &str, body: &[u8]) -> Result<Vec<u8>, TransportError>;
}

/// A Time-Stamping Authority as the operator configures it: where to ask, the anchors its chain must end in, and the
/// policy it must stamp under, if one.
#[derive(Debug, Clone)]
pub struct Tsa {
    /// The URL to post requests to.
    pub url: String,
    /// Its trust anchors.
    pub anchors: Vec<Certificate>,
    /// The policy to ask for, if the TSA requires one.
    pub policy: Option<Oid>,
}

/// A request (RFC 3161, 2.4.1): version 1, the imprint, a policy if one, a nonce, `certReq` true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The hash function of the imprint.
    pub hash: Hash,
    /// The imprint: the hash of the object.
    pub imprint: Vec<u8>,
    /// The policy asked for, if any.
    pub policy: Option<Oid>,
    /// The nonce.
    pub nonce: u64,
}

impl Request {
    /// A request for SHA-256 of `target` with a random nonce of 64 bits.
    pub fn new(target: &[u8], policy: Option<Oid>) -> Self {
        let nonce = u64::from_be_bytes(kernoid_base::random::<8>());
        Request { hash: Hash::Sha256, imprint: Hash::Sha256.digest(target), policy, nonce }
    }

    /// Its DER.
    pub fn to_der(&self) -> Vec<u8> {
        let imprint = message_imprint(self.hash, &self.imprint);
        let mut parts = vec![write::integer(1), imprint];
        if let Some(policy) = &self.policy {
            parts.push(write::oid(policy));
        }
        parts.push(write::integer(self.nonce));
        parts.push(write::boolean(true));
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        write::sequence(&parts)
    }
}

fn message_imprint(hash: Hash, digest: &[u8]) -> Vec<u8> {
    // The parameters as NULL, as OpenSSL writes them and every TSA takes them (RFC 5754, 2 allows both).
    write::sequence(&[&write::sequence(&[&write::oid(&hash.oid()), &write::null()]), &write::octets(digest)])
}

/// The accuracy of a time stamp, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accuracy(pub u64);

/// What a TSA attests: `TSTInfo` (RFC 3161, 2.4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TstInfo {
    /// The TSA's policy.
    pub policy: Oid,
    /// The imprint's hash function.
    pub hash: Hash,
    /// The imprint.
    pub imprint: Vec<u8>,
    /// The serial number's content octets.
    pub serial: Vec<u8>,
    /// The time.
    pub gen_time: Time,
    /// The accuracy, if it says.
    pub accuracy: Option<Accuracy>,
    /// The nonce's content octets, if any.
    pub nonce: Option<Vec<u8>>,
}

impl TstInfo {
    /// Reads `TSTInfo`.
    pub fn read(bytes: &[u8]) -> Result<Self, TokenError> {
        let info = der::parse(bytes)?;
        let mut fields = info.sequence()?;
        if fields.read()?.u64()? != 1 {
            return Err(DerError::Invalid("TSTInfo version").into());
        }
        let policy = fields.read()?.oid()?;
        let mut imprint = fields.read()?.sequence()?;
        let hash = Hash::from_algorithm(&imprint.read()?)?;
        let digest = imprint.read()?.octets()?.to_vec();
        imprint.finish()?;
        if digest.len() != hash.len() {
            return Err(TokenError::Imprint);
        }
        let serial = fields.expect(tag::INTEGER)?.integer_bytes()?.to_vec();
        let gen_time = fields.expect(tag::GENERALIZED_TIME)?.time()?;
        let accuracy = match fields.optional(tag::SEQUENCE)? {
            Some(accuracy) => Some(read_accuracy(accuracy)?),
            None => None,
        };
        if let Some(ordering) = fields.optional(tag::BOOLEAN)?
            && !ordering.boolean()?
        {
            return Err(DerError::Invalid("ordering FALSE written").into());
        }
        let nonce = fields.optional(tag::INTEGER)?.map(|n| n.integer_bytes().map(<[u8]>::to_vec)).transpose()?;
        fields.optional(tag::context_constructed(0))?;
        fields.optional(tag::context_constructed(1))?;
        fields.finish()?;
        Ok(TstInfo { policy, hash, imprint: digest, serial, gen_time, accuracy, nonce })
    }

    /// The latest time the object existed by: `genTime` plus the accuracy.
    pub fn latest(&self) -> Time {
        self.gen_time.plus_micros(self.accuracy.map_or(0, |a| a.0))
    }
}

fn read_accuracy(accuracy: der::Tlv<'_>) -> Result<Accuracy, TokenError> {
    let mut fields = accuracy.sequence()?;
    let seconds = fields.optional(tag::INTEGER)?.map(|t| t.u64()).transpose()?.unwrap_or(0);
    let part = |t: der::Tlv<'_>| -> Result<u64, TokenError> {
        let n = der::Tlv::unsigned(t.integer_bytes()?)?;
        if !(1..=999).contains(&n) {
            return Err(DerError::Invalid("Accuracy").into());
        }
        Ok(n)
    };
    let millis = fields.optional(tag::context(0))?.map(part).transpose()?.unwrap_or(0);
    let micros = fields.optional(tag::context(1))?.map(part).transpose()?.unwrap_or(0);
    fields.finish()?;
    Ok(Accuracy(seconds.saturating_mul(1_000_000).saturating_add(millis * 1000).saturating_add(micros)))
}

/// A time-stamp token, read: the `ContentInfo` it is, its `SignedData` and its `TSTInfo` – not to be believed before
/// [`Timestamp::check`].
#[derive(Clone)]
pub struct Timestamp {
    token: Vec<u8>,
    signed: SignedData,
    info: TstInfo,
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Timestamp({})", self.info.gen_time)
    }
}

impl PartialEq for Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.token == other.token
    }
}

impl Eq for Timestamp {}

/// What a checked time stamp establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamped {
    /// `genTime`.
    pub time: Time,
    /// `genTime` plus the accuracy: the object existed no later than this.
    pub latest: Time,
    /// The TSA's certificate's subject.
    pub tsa: String,
    /// The subject of the anchor its chain ends in.
    pub anchor: String,
    /// The SHA-256 fingerprint of that anchor, hex.
    pub anchor_fingerprint: String,
    /// What the revocation data said.
    pub revocation: Revocation,
}

/// What is known of the revocation of a chain's certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// The data carried says none of them was revoked – a CRL or an OCSP response for each, the times of their
    /// information given (a CRL's `thisUpdate`, a response's).
    NotRevoked(Vec<Time>),
    /// Not for each of them was there data: not checked.
    Unknown,
    /// Revoked after the stamp, for a reason that leaves it standing.
    RevokedLater(Time),
}

impl Timestamp {
    /// Reads a token: a `ContentInfo` with a `SignedData` of `id-ct-TSTInfo`.
    pub fn read(token: &[u8]) -> Result<Self, TokenError> {
        let signed = SignedData::read(token)?;
        if !signed.content_type().is(TST_INFO) {
            return Err(TokenError::NotTstInfo);
        }
        let info = TstInfo::read(signed.content())?;
        Ok(Timestamp { token: token.to_vec(), signed, info })
    }

    /// Reads a reply (RFC 3161, 2.4.2): granted (0) or granted with modifications (1), and its token.
    pub fn from_reply(reply: &[u8]) -> Result<Self, TokenError> {
        let resp = der::parse(reply)?;
        let mut fields = resp.sequence()?;
        let mut status = fields.read()?.sequence()?;
        let code = status.read()?.u64()?;
        let text = match status.optional(tag::SEQUENCE)? {
            Some(list) => Some(
                list.contents()?
                    .all()?
                    .iter()
                    .map(|t| t.expect(tag::UTF8_STRING).and_then(|t| t.text()))
                    .collect::<Result<Vec<_>, _>>()?
                    .join("; "),
            ),
            None => None,
        };
        status.optional(tag::BIT_STRING)?;
        status.finish()?;
        if code > 1 {
            return Err(TokenError::Status { code, text });
        }
        let token = fields.optional(tag::SEQUENCE)?.ok_or(TokenError::NoToken)?;
        fields.finish()?;
        Timestamp::read(token.raw)
    }

    /// The token's DER.
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// What the TSA attests – not to be believed before [`Timestamp::check`].
    pub fn info(&self) -> &TstInfo {
        &self.info
    }

    /// The certificates the token carries.
    pub fn certificates(&self) -> &[Certificate] {
        self.signed.certificates()
    }

    /// Whether the imprint is over `target`, with the imprint's hash function.
    pub fn is_of(&self, target: &[u8]) -> bool {
        self.info.hash.digest(target) == self.info.imprint
    }

    /// Checks the token after KPR 0015, 1.3 for `target`: the imprint (3), the signed attributes and the signature (4,
    /// 5), the signer's certificate (6) and its chain to one of `anchors` (7) at `genTime`, with the certificates the
    /// token carries and `more`; then the revocation data (CRLs or OCSP responses, DER) for each certificate of the
    /// chain but the anchor. A time stamp later than `now` is refused.
    pub fn check(
        &self,
        target: &[u8],
        anchors: &[Certificate],
        more: &[Certificate],
        revocation: &[Vec<u8>],
        now: Time,
    ) -> Result<Stamped, TokenError> {
        if !self.is_of(target) {
            return Err(TokenError::Imprint);
        }
        let signer = self.signed.signer(more)?;
        self.signed.verify(signer)?;
        if !signer.is_time_stamping() {
            return Err(TokenError::Usage);
        }
        let at = self.info.gen_time;
        if !signer.valid_at(at) {
            return Err(TokenError::Expired(at));
        }
        if at > now {
            return Err(TokenError::Future(at));
        }
        let pool: Vec<Certificate> = self.signed.certificates().iter().chain(more).cloned().collect();
        let chain = x509::chain(signer, &pool, anchors, at)?;
        let anchor = chain.last().expect("a chain ends in an anchor");
        let revocation = check_revocation(&chain, revocation, &pool, at)?;
        Ok(Stamped {
            time: at,
            latest: self.info.latest(),
            tsa: signer.subject().to_string(),
            anchor: anchor.subject().to_string(),
            anchor_fingerprint: kernoid_codec::hex::encode(anchor.fingerprint()),
            revocation,
        })
    }
}

/// Every certificate of `chain` but the anchor against the revocation data given: a CRL issued by its issuer or an
/// OCSP response of the issuer or its responder that knows it must be there for each, or the result is
/// [`Revocation::Unknown`]; a revocation at or before `at`, or for a reason that may mean the key was compromised,
/// refuses the time stamp – whichever of the data says so.
fn check_revocation(
    chain: &[Certificate],
    data: &[Vec<u8>],
    pool: &[Certificate],
    at: Time,
) -> Result<Revocation, TokenError> {
    let mut crls = Vec::new();
    let mut responses = Vec::new();
    for bytes in data {
        if ocsp::is_response(bytes) {
            responses.push(ocsp::Response::read(bytes).map_err(|e| TokenError::Revocation(e.to_string()))?);
        } else {
            crls.push(Crl::read(bytes).map_err(|e| TokenError::Revocation(e.to_string()))?);
        }
    }
    let mut issued = Vec::new();
    let mut later = None;
    let mut complete = true;
    for pair in chain.windows(2) {
        let (certificate, issuer) = (&pair[0], &pair[1]);
        // What each piece of data says: whether revoked, and the time its information is from.
        let mut said: Vec<(Option<Revoked>, Time)> = crls
            .iter()
            .filter(|crl| crl.issued_by(issuer))
            .map(|crl| (crl.revoked(certificate.serial()), crl.this_update()))
            .collect();
        for response in &responses {
            match response.status_of(certificate, issuer, pool) {
                Some((ocsp::Status::Good, time)) => said.push((None, time)),
                Some((ocsp::Status::Revoked(revoked), time)) => said.push((Some(revoked), time)),
                Some((ocsp::Status::Unknown, _)) | None => {}
            }
        }
        if said.is_empty() {
            complete = false;
            continue;
        }
        for revoked in said.iter().filter_map(|(revoked, _)| *revoked) {
            if revoked.date <= at || !revoked.leaves_earlier_standing() {
                return Err(TokenError::Revoked(certificate.subject().to_string(), revoked.date));
            }
            later = Some(later.map_or(revoked.date, |l: Time| l.min(revoked.date)));
        }
        issued.push(said.iter().map(|(_, time)| *time).max().expect("one at least"));
    }
    Ok(match (later, complete) {
        (Some(date), _) => Revocation::RevokedLater(date),
        (None, true) => Revocation::NotRevoked(issued),
        (None, false) => Revocation::Unknown,
    })
}

/// Asks `tsa` for a time stamp of `target` (SHA-256 of it) and checks the reply: the request's imprint, nonce and
/// policy, then everything of [`Timestamp::check`] against the TSA's anchors – at the reply's `genTime`, which a
/// fresh token cannot be later than.
pub fn stamp(tsa: &Tsa, target: &[u8], transport: &dyn Transport) -> Result<Timestamp, StampError> {
    let request = Request::new(target, tsa.policy.clone());
    let reply = transport.post(&tsa.url, QUERY_MEDIA_TYPE, &request.to_der())?;
    Ok(accept(&request, &reply, tsa, target)?)
}

/// Checks a reply to `request` – what [`stamp`] does once the reply is there.
pub fn accept(request: &Request, reply: &[u8], tsa: &Tsa, target: &[u8]) -> Result<Timestamp, TokenError> {
    let timestamp = Timestamp::from_reply(reply)?;
    let info = timestamp.info();
    if info.hash != request.hash || info.imprint != request.imprint {
        return Err(TokenError::Imprint);
    }
    let nonce = der::parse(&write::integer(request.nonce))?.integer_bytes()?.to_vec();
    if info.nonce.as_deref() != Some(nonce.as_slice()) {
        return Err(TokenError::Nonce);
    }
    if let Some(policy) = request.policy.as_ref().or(tsa.policy.as_ref())
        && info.policy != *policy
    {
        return Err(TokenError::Policy);
    }
    timestamp.check(target, &tsa.anchors, &[], &[], info.gen_time)?;
    Ok(timestamp)
}
