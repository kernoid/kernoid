<!-- SPDX-License-Identifier: MIT -->
# kernoid-embed

A folder – a built web app – embedded into a program: the binary carries every file, and answers requests from them.
No procedural macro; without the feature `axum` no dependency.

```toml
[package]
# The build is part of the package, though git ignores it.
include = ["/Cargo.toml", "/README.md", "/build.rs", "/src/**", "/web/**"]

[dependencies]
kernoid-embed = { version = "0.13.1", features = ["axum"] }

[build-dependencies]
kernoid-embed = "0.13.1"
```

`build.rs` names the folder, relative to the crate; it has to lie in the crate for the package on crates.io to carry it:

```rust,ignore
fn main() {
    kernoid_embed::build::folder("web", "web");
}
```

The program has it as a `Folder`, and answers with `Web`:

```rust,ignore
use axum::{http::{HeaderMap, Uri}, response::Response};
use kernoid_embed::{Folder, Web};

static WEB: Folder = kernoid_embed::folder!("web");

const POLICY: &str = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

async fn web_app(uri: Uri, headers: HeaderMap) -> Response {
    Web::new(&WEB, POLICY).answer(uri.path(), &headers)
}
// Router::new().nest("/api/v1", api).fallback(web_app)
```

What `Web` answers:

| Path | Answer |
|---|---|
| a file of the folder | the file, with its media type – texts as UTF-8 (`text/html; charset=utf-8`) |
| below `assets/`, not there | 404: a page of another version asks for it, and must not keep the app's page in its place |
| any other | `index.html`: the app finds its way from the address |
| any, when there was no build | a page that says so, or yours (`not_built`) |

Files below `assets/`, which carry a hash in their name (Vite's default), are kept for a year; everything else is asked
for every time and answered 304 when its `ETag` is still the same. Every answer has the Content-Security-Policy given,
`nosniff` and no referrer.

- **A page changed on its way out** – a nonce, the path the app lies below –: `Web::page(|html| …)`. It has no `ETag`.
- **Single files:** `WEB.get("logo.svg")`, `WEB.iter()`.
- **Without the build** the program still compiles, the folder is empty and Cargo shows a warning. A folder that has files
  but no `index.html` is none of a web app; `Web` treats it as not built.
- **After a new build of the web app** Cargo compiles the crate again: files are embedded in debug builds, too, never
  read at run time.
- Hidden files are left out.

In kernoid's kit: MIT ([LICENSE](LICENSE)), so that programs under any licence may use it; kernoid's server is AGPL-3.0.
It depends on no other crate of kernoid.
