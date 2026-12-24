// SPDX-License-Identifier: MIT
//! S3 and S3-compatible object storage (Garage, MinIO, Ceph): kernoid's own small client over kernoid-http – requests
//! signed with AWS Signature Version 4 (header authentication, the payload's SHA-256 signed too), `PutObject`,
//! `GetObject` with ranges, `HeadObject`, `DeleteObject`, `ListObjectsV2`, `CopyObject` – in parts with
//! `UploadPartCopy` above 5 GiB, which S3 does not copy in one request – and multipart uploads. Presigned URLs (query
//! authentication) let others `GET` an object, or `PUT` one whose SHA-256 is fixed by the signature
//! (`x-amz-checksum-sha256`), straight from and to the storage. Written from AWS's documentation of these operations
//! and of Signature Version 4.
//!
//! **Addressing:** an endpoint of one's own (self-hosted storage) is addressed by path, `<endpoint>/<bucket>/<key>`;
//! AWS by the bucket's own host, `https://<bucket>.s3.<region>.amazonaws.com/<key>` – by path if the bucket's name has
//! a dot, which a certificate of `*.s3.<region>.amazonaws.com` does not cover, or cannot stand in a host at all. Presigned URLs may name another address
//! than the client's own requests go to ([`S3Config::public_endpoint`]): the one others reach the storage at, by path
//! or by the bucket's host. A signature covers the host and the path, so the URLs work only there – and only if
//! whatever stands before the storage hands on both as they came.
//!
//! **TLS** is rustls on AWS-LC with the system's trust store, post-quantum key exchange preferred (KPR 0006, 2); plain
//! HTTP only with `allow_http`. Redirects are not followed. Requests that fail on the way, or with 500, 502, 503 or 504,
//! are tried again twice – except completing a multipart upload, which is not idempotent.

use std::{fmt, ops::Range, sync::Arc, time::Duration};

use bytes::Bytes;
use futures_util::{StreamExt, stream};
use hmac::{Hmac, KeyInit, Mac};
use kernoid_http::{Method, Response, Status, Url};
use sha2::{Digest, Sha256};

use super::{Body, BoxFuture, ObjectError, Objects, PresignedPut, Upload};
use crate::{PublicEndpoint, S3Config};

/// SHA-256 of nothing: the payload of requests without a body.
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The largest document read: a listing's page, an error. Objects themselves come as streams.
const MAX_DOCUMENT: usize = 16 << 20;

/// The payload of presigned requests: the signature does not cover the bytes.
const UNSIGNED: &str = "UNSIGNED-PAYLOAD";

/// The longest a presigned URL may be valid: seven days (Signature Version 4).
const PRESIGN_LONGEST: u64 = 7 * 24 * 60 * 60;

/// Objects longer than this are copied in parts: S3 copies at most 5 GiB in one `CopyObject`.
const COPY_AT_ONCE: u64 = 5 << 30;

/// The size of a part of a copy in parts – larger if an object would need more than S3's 10,000 parts.
const COPY_PART: u64 = 1 << 30;

/// How many parts of a copy are copied at the same time.
const COPY_PARALLEL: usize = 4;

/// How often a request is tried, and how long to wait before each further try.
const RETRIES: [Duration; 2] = [Duration::from_millis(200), Duration::from_millis(1000)];

/// An S3 bucket.
#[derive(Clone)]
pub struct S3Objects {
    inner: Arc<Inner>,
}

struct Inner {
    client: kernoid_http::Client,
    config: S3Config,
    /// Where requests go.
    address: Address,
    /// Where presigned URLs lead, if elsewhere.
    public: Option<Address>,
}

/// An address of the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Address {
    /// `scheme://host[:port]`.
    origin: String,
    /// The value of the `Host` header: the host, and the port unless it is the scheme's.
    host: String,
    /// The path before a key's: `/<bucket>` (with the endpoint's own path before it) by path, empty by host.
    root: String,
}

impl Address {
    /// The address of `bucket` at `endpoint` – by path, or (`by_host`) at the bucket's own host below the endpoint's.
    /// `what` names the endpoint in errors.
    fn new(what: &str, endpoint: &str, bucket: &str, by_host: bool, allow_http: bool) -> Result<Self, ObjectError> {
        let invalid = |message: &str| ObjectError::Invalid(format!("{what} {message}"));
        let url = Url::parse(endpoint).map_err(|error| invalid(&format!("is no URL: {error}")))?;
        match url.scheme() {
            "https" => {}
            "http" if allow_http => {}
            "http" => return Err(invalid("is plain HTTP, which `allow_http` does not allow")),
            _ => return Err(invalid("is neither HTTPS nor HTTP")),
        }
        if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() || url.password().is_some() {
            return Err(invalid("has a query, a fragment or credentials"));
        }
        let mut host = url.host_str().ok_or_else(|| invalid("has no host"))?.to_owned();
        if by_host {
            if url.domain().is_none() {
                return Err(invalid("is an IP address, below which a bucket has no host of its own"));
            }
            if !is_host_name(bucket) {
                return Err(invalid(&format!("cannot have the bucket {bucket:?} as a host below it")));
            }
            host = format!("{bucket}.{host}");
        }
        if let Some(port) = url.port() {
            host = format!("{host}:{port}");
        }
        let own_path = url.path().trim_end_matches('/');
        let root = if by_host { own_path.to_owned() } else { format!("{own_path}/{}", encode(bucket, false)) };
        Ok(Address { origin: format!("{}://{host}", url.scheme()), host, root })
    }

    /// The canonical path of `key`, or of the bucket.
    fn path(&self, key: Option<&str>) -> Result<String, ObjectError> {
        let Some(key) = key else { return Ok(format!("{}/", self.root)) };
        // `.` and `..` would be taken away by the URL; an empty key names the bucket.
        if key.is_empty() || key.split('/').any(|part| part == "." || part == "..") {
            return Err(ObjectError::Invalid(format!("the key {key:?} cannot be sent")));
        }
        Ok(format!("{}/{}", self.root, encode(key, true)))
    }
}

/// Whether a bucket's name can stand in a host: labels of 1 to 63 lower-case letters, digits and inner hyphens.
fn is_host_name(bucket: &str) -> bool {
    bucket.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

impl fmt::Debug for S3Objects {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Objects")
            .field("address", &self.inner.address)
            .field("public", &self.inner.public)
            .field("config", &self.inner.config)
            .finish()
    }
}

/// What a request sends besides its method.
struct Request<'a> {
    method: Method,
    /// The key, or none for the bucket.
    key: Option<&'a str>,
    /// Query parameters, not yet encoded.
    query: Vec<(&'a str, String)>,
    /// Further headers to sign and send, names in lower case.
    headers: Vec<(&'static str, String)>,
    body: Bytes,
    retry: bool,
}

impl<'a> Request<'a> {
    fn new(method: Method, key: Option<&'a str>) -> Self {
        Request { method, key, query: Vec::new(), headers: Vec::new(), body: Bytes::new(), retry: true }
    }
}

impl S3Objects {
    /// A client of the bucket `config` names.
    pub fn new(config: &S3Config) -> Result<Self, ObjectError> {
        let invalid = |message: &str| ObjectError::Invalid(message.to_owned());
        if config.bucket.is_empty() || config.bucket.contains('/') {
            return Err(invalid("the bucket's name is empty or has a slash"));
        }
        let new = |what: &str, endpoint: &str, by_host: bool| {
            Address::new(what, endpoint, &config.bucket, by_host, config.allow_http)
        };
        let address = match &config.endpoint {
            Some(endpoint) => new("the endpoint", endpoint, false)?,
            None => {
                let aws = format!("https://s3.{}.amazonaws.com", config.region);
                new("AWS's endpoint", &aws, !config.bucket.contains('.') && is_host_name(&config.bucket))?
            }
        };
        let public = match &config.public_endpoint {
            None => None,
            Some(PublicEndpoint::Path(endpoint)) => Some(new("the public endpoint", endpoint, false)?),
            Some(PublicEndpoint::VirtualHost(endpoint)) => Some(new("the public endpoint", endpoint, true)?),
        };
        let client = kernoid_http::Client::builder()
            .user_agent(concat!("kernoid-blob/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .https_only(!config.allow_http)
            .build()
            .map_err(|error| ObjectError::Invalid(format!("the HTTP client: {error}")))?;
        Ok(S3Objects { inner: Arc::new(Inner { client, config: config.clone(), address, public }) })
    }
}

impl Inner {
    /// A presigned URL of `method` on `key`, valid for `expires` from `date` (`%Y%m%dT%H%M%SZ`), the request to carry
    /// `headers` (names in lower case) besides `host`.
    fn presign(
        &self,
        method: &str,
        key: &str,
        expires: Duration,
        headers: &[(&str, String)],
        date: &str,
    ) -> Result<String, ObjectError> {
        let seconds = expires.as_secs();
        if !(1..=PRESIGN_LONGEST).contains(&seconds) {
            return Err(ObjectError::Invalid(format!("a presigned URL is valid for 1 to {PRESIGN_LONGEST} seconds")));
        }
        let address = self.public.as_ref().unwrap_or(&self.address);
        let path = address.path(Some(key))?;
        Ok(presigned_url(&self.config, &address.origin, &address.host, date, method, &path, seconds, headers))
    }

    /// The length of the object under `key`.
    async fn size(&self, key: &str) -> Result<u64, ObjectError> {
        let response = self.expect(&Request::new(Method::HEAD, Some(key)), &[Status::OK]).await?;
        response
            .headers()
            .get("content-length")
            .and_then(|length| length.parse().ok())
            .ok_or_else(|| ObjectError::Service { status: 200, message: "no Content-Length".into() })
    }

    /// The value of `x-amz-copy-source` naming `key` in the bucket.
    fn copy_source(&self, key: &str) -> Result<String, ObjectError> {
        self.address.path(Some(key))?;
        Ok(format!("/{}/{}", encode(&self.config.bucket, false), encode(key, true)))
    }

    /// Starts a multipart upload of `key` and returns its id.
    async fn start_upload(&self, key: &str) -> Result<String, ObjectError> {
        let mut request = Request::new(Method::POST, Some(key));
        request.query = vec![("uploads", String::new())];
        let body = self.text(&request).await?;
        element(&body, "UploadId").ok_or_else(|| ObjectError::Service { status: 200, message: "no UploadId".into() })
    }

    /// Joins the parts of the upload `id` of `key`, their ETags in order.
    async fn complete_upload(&self, key: &str, id: &str, tags: &[String]) -> Result<(), ObjectError> {
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (index, tag) in tags.iter().enumerate() {
            xml.push_str(&format!("<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>", index + 1, escape(tag)));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let mut request = Request { body: Bytes::from(xml), retry: false, ..Request::new(Method::POST, Some(key)) };
        request.query = vec![("uploadId", id.to_owned())];
        self.text(&request).await.map(drop)
    }

    /// Gives the upload `id` of `key` up.
    async fn abort_upload(&self, key: &str, id: &str) -> Result<(), ObjectError> {
        let mut request = Request::new(Method::DELETE, Some(key));
        request.query = vec![("uploadId", id.to_owned())];
        match self.expect(&request, &[Status::NO_CONTENT, Status::OK]).await {
            Ok(_) | Err(ObjectError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Copies the `size` bytes under `from` to `to` in parts of `part` bytes (`UploadPartCopy`), a few at a time; given
    /// up if a part fails.
    async fn copy_in_parts(&self, from: &str, to: &str, size: u64, part: u64) -> Result<(), ObjectError> {
        let source = self.copy_source(from)?;
        let id = self.start_upload(to).await?;
        let copied = {
            let (source, id) = (&source, &id);
            let mut parts = futures_util::stream::iter(copy_ranges(size, part).into_iter().enumerate())
                .map(|(index, range)| async move {
                    let mut request = Request::new(Method::PUT, Some(to));
                    request.query = vec![("partNumber", (index + 1).to_string()), ("uploadId", id.clone())];
                    request.headers = vec![
                        ("x-amz-copy-source", source.clone()),
                        ("x-amz-copy-source-range", format!("bytes={}-{}", range.start, range.end - 1)),
                    ];
                    let body = self.text(&request).await?;
                    element(&body, "ETag").ok_or_else(|| ObjectError::Service {
                        status: 200,
                        message: "a copied part without ETag".into(),
                    })
                })
                .buffered(COPY_PARALLEL);
            let mut tags = Vec::new();
            let mut failed = None;
            while let Some(tag) = parts.next().await {
                match tag {
                    Ok(tag) => tags.push(tag),
                    Err(error) => {
                        failed = Some(error);
                        break;
                    }
                }
            }
            match failed {
                None => Ok(tags),
                Some(error) => Err(error),
            }
        };
        let joined = match copied {
            Ok(tags) => self.complete_upload(to, &id, &tags).await,
            Err(error) => Err(error),
        };
        if joined.is_err() {
            let _ = self.abort_upload(to, &id).await;
        }
        joined
    }

    /// Sends `request`, signed, and tries it again if it failed on the way or the service was busy.
    async fn send(&self, request: &Request<'_>) -> Result<Response, ObjectError> {
        let path = self.address.path(request.key)?;
        let mut query: Vec<(String, String)> =
            request.query.iter().map(|(name, value)| (encode(name, false), encode(value, false))).collect();
        query.sort();
        let query = query.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("&");
        let origin = &self.address.origin;
        let url = if query.is_empty() { format!("{origin}{path}") } else { format!("{origin}{path}?{query}") };
        let payload = if request.body.is_empty() { EMPTY.to_owned() } else { hex(&Sha256::digest(&request.body)) };
        let mut attempt = 0;
        loop {
            let date = now();
            let mut headers: Vec<(&str, String)> = vec![
                ("host", self.address.host.clone()),
                ("x-amz-content-sha256", payload.clone()),
                ("x-amz-date", date.clone()),
            ];
            headers.extend(request.headers.iter().map(|(name, value)| (*name, value.clone())));
            headers.sort();
            let authorization =
                authorization(&self.config, &date, request.method.as_str(), &path, &query, &headers, &payload);
            let mut builder = self.client.request(request.method.clone(), &url).header("authorization", authorization);
            for (name, value) in headers.iter().filter(|(name, _)| *name != "host") {
                builder = builder.header(name, value);
            }
            if !request.body.is_empty() || request.method == Method::PUT || request.method == Method::POST {
                builder = builder.body(request.body.clone());
            }
            let result = builder.send().await;
            let again = request.retry
                && attempt < RETRIES.len()
                && match &result {
                    Ok(response) => matches!(response.status().as_u16(), 500 | 502 | 503 | 504),
                    Err(error) => !error.is_request(),
                };
            if !again {
                return result.map_err(|error| ObjectError::Transport(error.to_string()));
            }
            tokio::time::sleep(RETRIES[attempt]).await;
            attempt += 1;
        }
    }

    /// Sends `request` and returns the response if its status is one of `expected`.
    async fn expect(&self, request: &Request<'_>, expected: &[Status]) -> Result<Response, ObjectError> {
        let response = self.send(request).await?;
        if expected.contains(&response.status()) { Ok(response) } else { Err(failed(response).await) }
    }

    /// Sends `request` and returns the body of a 200 – which may still carry an error (S3 says so for `CopyObject` and
    /// `CompleteMultipartUpload`).
    async fn text(&self, request: &Request<'_>) -> Result<String, ObjectError> {
        let response = self.expect(request, &[Status::OK]).await?;
        let body = response.text(MAX_DOCUMENT).await.map_err(|error| ObjectError::Transport(error.to_string()))?;
        if body.contains("<Error>") {
            return Err(ObjectError::Service { status: 200, message: error_message(&body) });
        }
        Ok(body)
    }
}

/// The error a response that is not one of the expected says.
async fn failed(response: Response) -> ObjectError {
    let status = response.status();
    refusal(status, &response.text(MAX_DOCUMENT).await.unwrap_or_default())
}

/// What an answer with `status` and `body` that is not one of the expected means. Not every 404 is an object that is not
/// there: where the bucket is missing nothing can be said about it – and deleting it did not work.
fn refusal(status: Status, body: &str) -> ObjectError {
    if status == Status::NOT_FOUND && element(body, "Code").as_deref() != Some("NoSuchBucket") {
        return ObjectError::NotFound;
    }
    ObjectError::Service { status: status.as_u16(), message: error_message(body) }
}

/// S3's code and message from an error document, or the start of whatever it is.
fn error_message(body: &str) -> String {
    match (element(body, "Code"), element(body, "Message")) {
        (Some(code), Some(message)) => format!("{code}: {message}"),
        (Some(code), None) => code,
        _ => body.chars().take(200).collect(),
    }
}

impl Objects for S3Objects {
    fn put(&self, key: &str, bytes: Bytes) -> BoxFuture<'_, Result<(), ObjectError>> {
        let key = key.to_owned();
        Box::pin(async move {
            let request = Request { body: bytes, ..Request::new(Method::PUT, Some(&key)) };
            self.inner.expect(&request, &[Status::OK]).await.map(drop)
        })
    }

    fn get(&self, key: &str, range: Option<Range<u64>>) -> BoxFuture<'_, Result<Body, ObjectError>> {
        let key = key.to_owned();
        Box::pin(async move {
            let mut request = Request::new(Method::GET, Some(&key));
            if let Some(range) = &range {
                if range.start >= range.end {
                    return Err(ObjectError::Invalid(format!("the range {range:?} is empty")));
                }
                request.headers.push(("range", format!("bytes={}-{}", range.start, range.end - 1)));
            }
            let expected = if range.is_some() { Status::PARTIAL_CONTENT } else { Status::OK };
            let response = self.inner.expect(&request, &[expected]).await?;
            let body = stream::try_unfold(response, |mut response| async move {
                let part = response.chunk().await.map_err(|error| ObjectError::Transport(error.to_string()))?;
                Ok(part.map(|part| (part, response)))
            });
            Ok(Box::pin(body) as Body)
        })
    }

    fn head(&self, key: &str) -> BoxFuture<'_, Result<u64, ObjectError>> {
        let key = key.to_owned();
        Box::pin(async move { self.inner.size(&key).await })
    }

    fn delete(&self, key: &str) -> BoxFuture<'_, Result<(), ObjectError>> {
        let key = key.to_owned();
        Box::pin(async move {
            let request = Request::new(Method::DELETE, Some(&key));
            match self.inner.expect(&request, &[Status::NO_CONTENT, Status::OK]).await {
                Ok(_) | Err(ObjectError::NotFound) => Ok(()),
                Err(error) => Err(error),
            }
        })
    }

    fn list(&self, prefix: &str) -> BoxFuture<'_, Result<Vec<String>, ObjectError>> {
        let prefix = prefix.to_owned();
        Box::pin(async move {
            let (mut keys, mut token) = (Vec::new(), None::<String>);
            loop {
                let mut request = Request::new(Method::GET, None);
                request.query = vec![("list-type", "2".into()), ("prefix", prefix.clone())];
                if let Some(token) = token.take() {
                    request.query.push(("continuation-token", token));
                }
                let body = self.inner.text(&request).await?;
                keys.extend(elements(&body, "Key"));
                match element(&body, "NextContinuationToken") {
                    Some(next) if element(&body, "IsTruncated").as_deref() == Some("true") => token = Some(next),
                    _ => break,
                }
            }
            keys.sort();
            Ok(keys)
        })
    }

    fn copy(&self, from: &str, to: &str) -> BoxFuture<'_, Result<(), ObjectError>> {
        let (from, to) = (from.to_owned(), to.to_owned());
        Box::pin(async move {
            let source = self.inner.copy_source(&from)?;
            let size = self.inner.size(&from).await?;
            if size > COPY_AT_ONCE {
                return self.inner.copy_in_parts(&from, &to, size, COPY_PART).await;
            }
            let mut request = Request::new(Method::PUT, Some(&to));
            request.headers.push(("x-amz-copy-source", source));
            self.inner.text(&request).await.map(drop)
        })
    }

    fn upload(&self, key: &str) -> BoxFuture<'_, Result<Box<dyn Upload>, ObjectError>> {
        let key = key.to_owned();
        Box::pin(async move {
            let id = self.inner.start_upload(&key).await?;
            Ok(Box::new(S3Upload { inner: self.inner.clone(), key, id, parts: Vec::new() }) as Box<dyn Upload>)
        })
    }

    fn presign_get(&self, key: &str, expires: Duration) -> Result<Option<String>, ObjectError> {
        self.inner.presign("GET", key, expires, &[], &now()).map(Some)
    }

    fn presign_put(
        &self,
        key: &str,
        sha256: &[u8; 32],
        expires: Duration,
    ) -> Result<Option<PresignedPut>, ObjectError> {
        let headers = [("x-amz-checksum-sha256", base64(sha256))];
        let url = self.inner.presign("PUT", key, expires, &headers, &now())?;
        let headers = headers.into_iter().map(|(name, value)| (name.to_owned(), value)).collect();
        Ok(Some(PresignedPut { url, headers }))
    }
}

/// Now, as Signature Version 4 writes it.
fn now() -> String {
    jiff::Timestamp::now().strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// The ranges of a copy of `size` bytes in parts of `part` bytes – or larger ones, so that there are at most 10,000.
fn copy_ranges(size: u64, part: u64) -> Vec<Range<u64>> {
    let part = part.max(size.div_ceil(10_000)).max(1);
    (0..size.div_ceil(part)).map(|index| index * part..((index + 1) * part).min(size)).collect()
}

/// A multipart upload: its id and the ETags of the parts sent.
struct S3Upload {
    inner: Arc<Inner>,
    key: String,
    id: String,
    parts: Vec<String>,
}

impl Upload for S3Upload {
    fn part(&mut self, bytes: Bytes) -> BoxFuture<'_, Result<(), ObjectError>> {
        Box::pin(async move {
            let number = self.parts.len() + 1;
            let mut request = Request { body: bytes, ..Request::new(Method::PUT, Some(&self.key)) };
            request.query = vec![("partNumber", number.to_string()), ("uploadId", self.id.clone())];
            let response = self.inner.expect(&request, &[Status::OK]).await?;
            let tag = response
                .headers()
                .get("etag")
                .ok_or_else(|| ObjectError::Service { status: 200, message: "a part without ETag".into() })?;
            self.parts.push(tag.to_owned());
            Ok(())
        })
    }

    fn complete(self: Box<Self>) -> BoxFuture<'static, Result<(), ObjectError>> {
        Box::pin(async move {
            let joined = self.inner.complete_upload(&self.key, &self.id, &self.parts).await;
            if joined.is_err() {
                // Its parts would stay, invisible and paid for.
                let _ = self.inner.abort_upload(&self.key, &self.id).await;
            }
            joined
        })
    }

    fn abort(self: Box<Self>) -> BoxFuture<'static, Result<(), ObjectError>> {
        Box::pin(async move { self.inner.abort_upload(&self.key, &self.id).await })
    }
}

/// The `Authorization` header of Signature Version 4: `headers` sorted, names in lower case, `query` canonical.
fn authorization(
    config: &S3Config,
    date: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, String)],
    payload: &str,
) -> String {
    let names = signed_names(headers);
    let canonical = canonical_request(method, path, query, headers, payload);
    let scope = scope(config, date);
    let signature = signature(config, date, &canonical);
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
        config.access_key_id
    )
}

/// A presigned URL (query authentication of Signature Version 4): `method` on `path` at `origin`, whose host is
/// `host`, valid for `seconds` from `date`; the request to carry `extra` headers (names in lower case) besides `host`.
#[allow(clippy::too_many_arguments)]
fn presigned_url(
    config: &S3Config,
    origin: &str,
    host: &str,
    date: &str,
    method: &str,
    path: &str,
    seconds: u64,
    extra: &[(&str, String)],
) -> String {
    let mut headers: Vec<(&str, String)> = vec![("host", host.to_owned())];
    headers.extend(extra.iter().map(|(name, value)| (*name, value.clone())));
    headers.sort();
    let names = signed_names(&headers);
    let mut query: Vec<(String, String)> = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential", format!("{}/{}", config.access_key_id, scope(config, date))),
        ("X-Amz-Date", date.to_owned()),
        ("X-Amz-Expires", seconds.to_string()),
        ("X-Amz-SignedHeaders", names),
    ]
    .into_iter()
    .map(|(name, value)| (encode(name, false), encode(&value, false)))
    .collect();
    query.sort();
    let query = query.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("&");
    let canonical = canonical_request(method, path, &query, &headers, UNSIGNED);
    let signature = signature(config, date, &canonical);
    format!("{origin}{path}?{query}&X-Amz-Signature={signature}")
}

/// The names of `headers`, joined as `SignedHeaders`.
fn signed_names(headers: &[(&str, String)]) -> String {
    headers.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(";")
}

/// The canonical request: `headers` sorted, names in lower case, `query` canonical.
fn canonical_request(method: &str, path: &str, query: &str, headers: &[(&str, String)], payload: &str) -> String {
    let mut canonical = format!("{method}\n{path}\n{query}\n");
    for (name, value) in headers {
        canonical.push_str(&format!("{name}:{}\n", value.trim()));
    }
    canonical.push_str(&format!("\n{}\n{payload}", signed_names(headers)));
    canonical
}

/// The credential scope of the day of `date`.
fn scope(config: &S3Config, date: &str) -> String {
    format!("{}/{}/s3/aws4_request", &date[..8], config.region)
}

/// The signature of `canonical`, a canonical request, at `date`.
fn signature(config: &S3Config, date: &str, canonical: &str) -> String {
    let day = &date[..8];
    let to_sign =
        format!("AWS4-HMAC-SHA256\n{date}\n{}\n{}", scope(config, date), hex(&Sha256::digest(canonical.as_bytes())));
    let mut key = hmac(format!("AWS4{}", config.secret_access_key).as_bytes(), day.as_bytes());
    for part in [config.region.as_str(), "s3", "aws4_request"] {
        key = hmac(&key, part.as_bytes());
    }
    hex(&hmac(&key, to_sign.as_bytes()))
}

/// Base64 with padding (RFC 4648, section 4), as `x-amz-checksum-sha256` takes it.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                out.push(ALPHABET[(n >> shift & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// URI-encodes as Signature Version 4 asks: every byte but `A-Z a-z 0-9 - _ . ~` (and `/` in a path).
fn encode(text: &str, path: bool) -> String {
    use kernoid_codec::percent::{self, NOT_UNRESERVED};
    percent::encode(text, &if path { NOT_UNRESERVED.remove(b'/') } else { NOT_UNRESERVED })
}

/// The text of every element `<name>…</name>` in `xml`, unescaped – S3's answers have no attributes on the elements
/// read here, and no CDATA.
fn elements(xml: &str, name: &str) -> Vec<String> {
    let (open, close) = (format!("<{name}>"), format!("</{name}>"));
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else { break };
        found.push(unescape(&after[..end]));
        rest = &after[end + close.len()..];
    }
    found
}

fn element(xml: &str, name: &str) -> Option<String> {
    elements(xml, name).into_iter().next()
}

/// XML's five entities and character references.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else { break };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .map(|hex| u32::from_str_radix(hex, 16))
                .or_else(|| entity.strip_prefix('#').map(str::parse))
                .and_then(Result::ok)
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> S3Config {
        S3Config::new("examplebucket", "us-east-1", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    }

    /// AWS's example of signing a GET request in the Authorization header (Signature Version 4 for S3).
    #[test]
    fn signs_as_aws_documents() {
        let headers = vec![
            ("host", "examplebucket.s3.amazonaws.com".to_owned()),
            ("range", "bytes=0-9".to_owned()),
            ("x-amz-content-sha256", EMPTY.to_owned()),
            ("x-amz-date", "20130524T000000Z".to_owned()),
        ];
        let header = authorization(&example(), "20130524T000000Z", "GET", "/test.txt", "", &headers, EMPTY);
        assert_eq!(
            header,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    /// AWS's example of a presigned GET (query authentication, Signature Version 4 for S3).
    #[test]
    fn presigns_as_aws_documents() {
        let url = presigned_url(
            &example(),
            "https://examplebucket.s3.amazonaws.com",
            "examplebucket.s3.amazonaws.com",
            "20130524T000000Z",
            "GET",
            "/test.txt",
            86400,
            &[],
        );
        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256\
             &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
             &X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\
             &X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
    }

    #[test]
    fn presigned_uploads_fix_the_checksum() {
        let store = S3Objects::new(&example()).unwrap();
        let hash: [u8; 32] = Sha256::digest(b"").into();
        let put = store.presign_put("sha256/e3/x", &hash, Duration::from_secs(900)).unwrap().unwrap();
        let checksum = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        assert_eq!(put.headers, [("x-amz-checksum-sha256".to_owned(), checksum.to_owned())]);
        assert!(put.url.starts_with("https://examplebucket.s3.us-east-1.amazonaws.com/sha256/e3/x?X-Amz-Algorithm="));
        assert!(put.url.contains("&X-Amz-Expires=900&X-Amz-SignedHeaders=host%3Bx-amz-checksum-sha256&"));
        // The same signature as the request's own would be, the checksum header among the signed ones.
        let date = put.url.split("X-Amz-Date=").nth(1).unwrap()[..16].to_owned();
        let again = store.inner.presign(
            "PUT",
            "sha256/e3/x",
            Duration::from_secs(900),
            &[("x-amz-checksum-sha256", checksum.to_owned())],
            &date,
        );
        assert_eq!(again.unwrap(), put.url);
        let other = store.inner.presign(
            "PUT",
            "sha256/e3/x",
            Duration::from_secs(900),
            &[("x-amz-checksum-sha256", base64(&[1; 32]))],
            &date,
        );
        assert_ne!(other.unwrap(), put.url);

        let get = store.presign_get("a b", Duration::from_secs(60)).unwrap().unwrap();
        assert!(get.starts_with("https://examplebucket.s3.us-east-1.amazonaws.com/a%20b?"), "{get}");
        assert!(!get.contains("EXAMPLEKEY"));
        for wrong in [Duration::ZERO, Duration::from_millis(999), Duration::from_secs(PRESIGN_LONGEST + 1)] {
            assert!(matches!(store.presign_get("a", wrong), Err(ObjectError::Invalid(_))));
        }
        assert!(store.presign_get("a", Duration::from_secs(PRESIGN_LONGEST)).is_ok());
        assert!(matches!(store.presign_get("a/../b", Duration::from_secs(60)), Err(ObjectError::Invalid(_))));
    }

    /// RFC 4648, section 10.
    #[test]
    fn a_missing_bucket_is_not_a_missing_object() {
        let error = |code: &str| format!("<Error><Code>{code}</Code><Message>gone</Message></Error>");
        let of = |status, body: &str| refusal(status, body);
        assert_eq!(of(Status::NOT_FOUND, &error("NoSuchKey")), ObjectError::NotFound);
        assert_eq!(of(Status::NOT_FOUND, &error("NoSuchUpload")), ObjectError::NotFound);
        // The answer to a HEAD has no body.
        assert_eq!(of(Status::NOT_FOUND, ""), ObjectError::NotFound);
        let message = "NoSuchBucket: gone".to_owned();
        assert_eq!(of(Status::NOT_FOUND, &error("NoSuchBucket")), ObjectError::Service { status: 404, message });
        assert!(matches!(of(Status::FORBIDDEN, ""), ObjectError::Service { status: 403, .. }));
    }

    #[test]
    fn writes_base64() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
    }

    #[test]
    fn copies_in_parts_of_at_most_ten_thousand() {
        assert_eq!(copy_ranges(10, 4), [0..4, 4..8, 8..10]);
        assert_eq!(copy_ranges(8, 4), [0..4, 4..8]);
        let large = 6 << 30;
        let ranges = copy_ranges(large, COPY_PART);
        assert_eq!((ranges.len(), ranges[5].clone()), (6, (5 << 30)..large));
        let huge = 5u64 << 40;
        let ranges = copy_ranges(huge, COPY_PART);
        assert!(ranges.len() <= 10_000 && ranges.last().unwrap().end == huge);
        assert!(ranges.iter().all(|range| range.end - range.start <= 5 << 30));
        assert!(ranges.windows(2).all(|pair| pair[0].end == pair[1].start));
    }

    #[test]
    fn addresses_by_path_or_by_host() {
        let aws = S3Objects::new(&example()).unwrap();
        assert_eq!(
            (aws.inner.address.origin.as_str(), aws.inner.address.root.as_str()),
            ("https://examplebucket.s3.us-east-1.amazonaws.com", "")
        );
        let dotted = S3Objects::new(&S3Config { bucket: "a.b".into(), ..example() }).unwrap();
        assert_eq!(
            (dotted.inner.address.origin.as_str(), dotted.inner.address.root.as_str()),
            ("https://s3.us-east-1.amazonaws.com", "/a.b")
        );
        // Such buckets are older than the rule for their names.
        let old = S3Objects::new(&S3Config { bucket: "Old_Bucket".into(), ..example() }).unwrap();
        assert_eq!(old.inner.address.root, "/Old_Bucket");
        let own = S3Config { endpoint: Some("http://localhost:3900/".into()), allow_http: true, ..example() };
        let own = S3Objects::new(&own).unwrap();
        assert_eq!(
            (own.inner.address.host.as_str(), own.inner.address.root.as_str()),
            ("localhost:3900", "/examplebucket")
        );
        assert_eq!(own.inner.address.path(Some("a b/ü")).unwrap(), "/examplebucket/a%20b/%C3%BC");
        assert!(own.inner.address.path(Some("a/../b")).is_err());
        let plain = S3Config { endpoint: Some("http://localhost:3900".into()), ..example() };
        assert!(matches!(S3Objects::new(&plain), Err(ObjectError::Invalid(_))));
        assert!(!format!("{own:?}").contains("EXAMPLEKEY"));
    }

    #[test]
    fn presigned_urls_lead_to_the_public_endpoint() {
        let inside = S3Config { endpoint: Some("http://garage:3900".into()), allow_http: true, ..example() };
        let with = |public| S3Objects::new(&S3Config { public_endpoint: Some(public), ..inside.clone() });
        let minute = Duration::from_secs(60);
        let hash = [7; 32];
        for (public, at, host) in [
            (
                PublicEndpoint::Path("https://S3.example.org/".into()),
                "https://s3.example.org/examplebucket/a%20b",
                "s3.example.org",
            ),
            (
                PublicEndpoint::Path("https://example.org:8443/storage".into()),
                "https://example.org:8443/storage/examplebucket/a%20b",
                "example.org:8443",
            ),
            (
                PublicEndpoint::VirtualHost("https://s3.example.org".into()),
                "https://examplebucket.s3.example.org/a%20b",
                "examplebucket.s3.example.org",
            ),
            (
                PublicEndpoint::VirtualHost("https://s3.example.org:8443".into()),
                "https://examplebucket.s3.example.org:8443/a%20b",
                "examplebucket.s3.example.org:8443",
            ),
        ] {
            let store = with(public).unwrap();
            // The store's own requests stay inside.
            assert_eq!(store.inner.address.origin, "http://garage:3900");
            let get = store.presign_get("a b", minute).unwrap().unwrap();
            let put = store.presign_put("a b", &hash, minute).unwrap().unwrap();
            for (method, url, headers) in [("GET", get, vec![]), ("PUT", put.url, put.headers)] {
                assert!(url.starts_with(&format!("{at}?X-Amz-Algorithm=")), "{url}");
                // The signature is that of a request to this host and path, and of no other.
                let (unsigned, signed) = url.split_once("&X-Amz-Signature=").unwrap();
                let date = &unsigned.split("X-Amz-Date=").nth(1).unwrap()[..16];
                let path = Url::parse(&url).unwrap().path().to_owned();
                let signature_for = |host: &str| {
                    let mut signing = vec![("host", host.to_owned())];
                    signing.extend(headers.iter().map(|(name, value): &(String, String)| (&**name, value.clone())));
                    let query = unsigned.split_once('?').unwrap().1;
                    let canonical = canonical_request(method, &path, query, &signing, UNSIGNED);
                    signature(&store.inner.config, date, &canonical)
                };
                assert_eq!(signed, signature_for(host));
                assert_ne!(signed, signature_for("garage:3900"));
            }
        }
    }

    #[test]
    fn public_endpoints_are_checked() {
        let refused = |config: S3Config, why: &str| match S3Objects::new(&config) {
            Err(ObjectError::Invalid(message)) => {
                assert!(message.starts_with("the public endpoint") && message.contains(why), "{message}")
            }
            other => panic!("{why}: {other:?}"),
        };
        let path = |url: &str| S3Config { public_endpoint: Some(PublicEndpoint::Path(url.into())), ..example() };
        let host = |url: &str| S3Config { public_endpoint: Some(PublicEndpoint::VirtualHost(url.into())), ..example() };
        for config in [path, host] {
            refused(config("s3.example.org"), "no URL");
            refused(config("http://s3.example.org"), "plain HTTP");
            refused(config("ftp://s3.example.org"), "neither HTTPS nor HTTP");
            refused(config("https://s3.example.org/?x=1"), "a query");
            refused(config("https://s3.example.org/#x"), "a fragment");
            refused(config("https://key:secret@s3.example.org"), "credentials");
            refused(config("https://:secret@s3.example.org"), "credentials");
            let plain = S3Config { allow_http: true, ..config("http://s3.localhost:3900") };
            assert!(S3Objects::new(&plain).is_ok());
        }
        assert!(S3Objects::new(&path("https://192.0.2.1:3900")).is_ok());
        refused(host("https://192.0.2.1:3900"), "IP address");
        refused(host("https://[2001:db8::1]"), "IP address");
        for bucket in ["Upper", "under_score", "-hyphen", "hyphen-", "a..b", "a@b", "a:b", &"x".repeat(64)] {
            refused(S3Config { bucket: bucket.to_owned(), ..host("https://s3.example.org") }, "as a host");
            assert!(S3Objects::new(&S3Config { bucket: bucket.to_owned(), ..path("https://s3.example.org") }).is_ok());
        }
        assert!(S3Objects::new(&S3Config { bucket: "a.b".into(), ..host("https://s3.example.org") }).is_ok());
    }

    #[test]
    fn reads_s3s_answers() {
        let listing = "<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>a&amp;b</Key></Contents>\
                       <Contents><Key>c&#x20;d&#33;</Key></Contents><NextContinuationToken>t/1=</NextContinuationToken>\
                       </ListBucketResult>";
        assert_eq!(elements(listing, "Key"), ["a&b", "c d!"]);
        assert_eq!(element(listing, "NextContinuationToken").as_deref(), Some("t/1="));
        let error = "<Error><Code>NoSuchKey</Code><Message>The key does not exist</Message></Error>";
        assert_eq!(error_message(error), "NoSuchKey: The key does not exist");
        assert_eq!(unescape("x &unknown; y &"), "x &unknown; y &");
    }

    /// Against real object storage, e.g. Garage from deploy/compose; ignored unless asked for, as `scripts/s3-check.sh`
    /// does:
    ///
    /// KERNOID_TEST_S3=http://localhost:3900 KERNOID_TEST_S3_REGION=garage KERNOID_TEST_S3_BUCKET=kernoid \
    /// KERNOID_TEST_S3_KEY=… KERNOID_TEST_S3_SECRET=… cargo test -p kernoid-blob --features s3 -- --ignored
    ///
    /// With KERNOID_TEST_S3_PUBLIC_PATH=http://127.0.0.1:3900 and KERNOID_TEST_S3_PUBLIC_HOST=http://s3.localhost:3900
    /// (the storage's root domain; at 127.0.0.1) also presigned URLs that lead elsewhere than the store's own requests.
    #[tokio::test]
    #[ignore = "needs S3-compatible object storage"]
    async fn against_real_object_storage() {
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name}"));
        let config = S3Config {
            endpoint: Some(var("KERNOID_TEST_S3")),
            allow_http: true,
            ..S3Config::new(
                var("KERNOID_TEST_S3_BUCKET"),
                var("KERNOID_TEST_S3_REGION"),
                var("KERNOID_TEST_S3_KEY"),
                var("KERNOID_TEST_S3_SECRET"),
            )
        };
        let store = S3Objects::new(&config).unwrap();
        let prefix = format!("kernoid-blob-test-{}", crate::hex_suffix());
        super::super::tests::behaves(&store, &prefix).await;

        // Presigned: read and write without the credentials; S3 refuses bytes that do not have the checksum.
        let plain = kernoid_http::Client::builder().build().unwrap();
        let key = format!("{prefix}/presigned");
        let bytes = Bytes::from_static(b"straight from the storage");
        let hash: [u8; 32] = Sha256::digest(&bytes).into();
        let put = store.presign_put(&key, &hash, Duration::from_secs(300)).unwrap().unwrap();
        let mut wrong = plain.put(&put.url).body("other bytes");
        let mut right = plain.put(&put.url).body(bytes.clone());
        for (name, value) in &put.headers {
            (wrong, right) = (wrong.header(name, value), right.header(name, value));
        }
        assert!(!wrong.send().await.unwrap().status().is_success(), "bytes without the checksum were taken");
        assert_eq!(store.head(&key).await, Err(ObjectError::NotFound));
        assert!(right.send().await.unwrap().status().is_success());
        let get = store.presign_get(&key, Duration::from_secs(300)).unwrap().unwrap();
        let fetched = plain.get(&get).send().await.unwrap();
        assert!(fetched.status().is_success());
        assert_eq!(fetched.bytes(1 << 20).await.unwrap(), bytes);
        store.delete(&key).await.unwrap();

        // The same through a public endpoint, by path and by the bucket's host.
        let endpoints = [
            std::env::var("KERNOID_TEST_S3_PUBLIC_PATH").ok().map(PublicEndpoint::Path),
            std::env::var("KERNOID_TEST_S3_PUBLIC_HOST").ok().map(PublicEndpoint::VirtualHost),
        ];
        for public in endpoints.into_iter().flatten() {
            let store = S3Objects::new(&S3Config { public_endpoint: Some(public), ..config.clone() }).unwrap();
            let put = store.presign_put(&key, &hash, Duration::from_secs(300)).unwrap().unwrap();
            let get = store.presign_get(&key, Duration::from_secs(300)).unwrap().unwrap();
            assert!(!get.starts_with(&store.inner.address.origin), "{get}");
            let host = Url::parse(&get).unwrap().host_str().unwrap().to_owned();
            let client = kernoid_http::Client::builder().resolve(&host, std::net::Ipv4Addr::LOCALHOST.into());
            let client = client.build().unwrap();
            let mut request = client.put(&put.url).body(bytes.clone());
            for (name, value) in &put.headers {
                request = request.header(name, value);
            }
            assert!(request.send().await.unwrap().status().is_success(), "{host}");
            assert_eq!(store.read(&key).await.unwrap(), bytes, "where the store itself finds it");
            assert_eq!(client.get(&get).send().await.unwrap().bytes(1 << 20).await.unwrap(), bytes);
            store.delete(&key).await.unwrap();
        }

        // Verified writes: what is not as announced leaves nothing, neither an object nor an upload begun.
        let blobs = Arc::new(crate::ObjectBlobs::with_handle(
            Arc::new(store.clone()),
            &prefix,
            tokio::runtime::Handle::current(),
        ));
        let long = Bytes::from((0..(17u32 << 20) + 3).map(|i| (i % 251) as u8).collect::<Vec<u8>>());
        let (long_hash, size) = (crate::Sha256Hash::of(&long), long.len() as u64);
        for (bytes, hash, size, kept) in [
            (Bytes::new(), crate::Sha256Hash::of(b""), 0, true),
            (long.clone(), long_hash, size, true),
            (long.clone(), crate::Sha256Hash::of(b"other"), size, false),
            (long.clone(), long_hash, size - 1, false),
            (long.clone(), long_hash, size + 1, false),
        ] {
            blobs.remove_async(&hash).await.unwrap();
            let body = futures_util::stream::iter([Ok::<_, String>(bytes)]);
            let stored = crate::put_stream_verified(blobs.clone(), &hash, size, body).await;
            assert_eq!(stored.is_ok(), kept, "{stored:?}");
            assert_eq!(blobs.size_async(&hash).await.unwrap(), kept.then_some(size));
            blobs.remove_async(&hash).await.unwrap();
        }
        assert!(store.list(&format!("{prefix}/")).await.unwrap().is_empty());
        let mut uploads = Request::new(Method::GET, None);
        uploads.query = vec![("uploads", String::new()), ("prefix", format!("{prefix}/"))];
        assert!(elements(&store.inner.text(&uploads).await.unwrap(), "UploadId").is_empty());

        // A copy in parts (UploadPartCopy), as for objects above 5 GiB – here in parts of 5 MiB, S3's least.
        let long: Vec<u8> = (0..(11 << 20) + 3).map(|i: u32| (i % 251) as u8).collect();
        let (from, to) = (format!("{prefix}/long"), format!("{prefix}/long-copy"));
        store.put(&from, Bytes::from(long.clone())).await.unwrap();
        store.inner.copy_in_parts(&from, &to, long.len() as u64, 5 << 20).await.unwrap();
        assert!(store.read(&to).await.unwrap() == long[..]);
        for key in [from, to] {
            store.delete(&key).await.unwrap();
        }

        let wrong = S3Objects::new(&S3Config { secret_access_key: "wrong".into(), ..config }).unwrap();
        assert!(matches!(wrong.list("x").await, Err(ObjectError::Service { status: 403, .. })));
    }
}
