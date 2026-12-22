<!-- SPDX-License-Identifier: MIT -->
# kernoid-http

kernoid's one HTTP client: HTTP/1.1 (RFC 9110, RFC 9112) on tokio and rustls. The SDK, the terminal app, the apps and
the server send their requests with it.

```rust,no_run
# async fn example() -> kernoid_http::Result<()> {
use std::time::Duration;

let client = kernoid_http::Client::builder()
    .user_agent("example/1.0")
    .connect_timeout(Duration::from_secs(10))
    .timeout(Duration::from_secs(60))
    .build()?;
let answer = client.get("https://kernoid.dev/").header("accept", "text/html").send().await?;
println!("{}: {} bytes", answer.status(), answer.bytes(1 << 20).await?.len());
# Ok(())
# }
```

- **Strict framing.** Answers a client and a proxy could read differently are refused, not guessed at: a length beside
  `Transfer-Encoding`, lengths that differ, codings but `chunked`, lines that do not end in CR LF, folded lines, spaces
  before a field's colon, heads over 64 KiB. A body that breaks off is an error, never a short body. Header fields and
  targets with control characters are not sent.
- **Bodies as they come**, both ways: `Response::chunk` reads on when the last piece is used up, `Body::reader` is read
  no faster than the server takes it. The answer is read while the request is still being sent, so a server may refuse
  early. `bytes`, `text` and `json` (feature `json`) take the most bytes they may read.
- **Connections kept** for 45 seconds, 16 for an origin, 128 in all, and watched meanwhile. Only an idempotent request
  whose body can be sent again is sent a second time, and only if a connection kept from before broke before the server
  said anything.
- **Time limits** for connecting, for silence, and for the whole exchange with its body – none unless set.
- **Redirects** are followed only when asked for, up to a number: never from HTTPS to HTTP, never with a body to another
  origin, and without any field that could be a credential there.
- **Public addresses only** (`public_only`), for requests to where someone else says (server-side request forgery):
  HTTPS, and no address that is private, local, reserved or hides another – checked in the URL, in what the name
  resolves to, on the connection made, and again for every redirect. `is_public` is that rule alone.
- **Proxies** as the environment names them (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`): a tunnel by
  `CONNECT`, for plain HTTP the request itself. Not for this machine, and not with `public_only`, since the proxy
  would resolve the name – unless `trust_proxy` leaves the check of resolved addresses to it: then still only HTTPS,
  and no URL that itself names a private address or `localhost`. No SOCKS.
- **TLS** 1.2 and 1.3 by rustls on AWS-LC, the post-quantum key exchange X25519MLKEM768 preferred, certificates checked
  by the operating system (rustls-platform-verifier) – or a `rustls::ClientConfig` of one's own.

What it does not do: HTTP/2 and HTTP/3 (no peer of kernoid needs them; Apple's APNs would), compressed answers (it asks
for none and hands on what comes), cookies, `Referer`, upgrades (WebSocket).
