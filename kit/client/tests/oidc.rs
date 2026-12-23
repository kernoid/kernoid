// SPDX-License-Identifier: MIT
//! Renewing a login: only a server that says so ends it.

#[allow(dead_code, reason = "the server's helpers serve other tests too")]
mod support;

use kernoid_client::{
    Error, Options,
    oidc::{Tokens, refresh},
};
use serde_json::json;
use support::{Answer, Server};

#[tokio::test(flavor = "multi_thread")]
async fn only_an_invalid_grant_ends_a_login() {
    let answers = [
        ("grant", 400, json!({ "error": "invalid_grant" }).to_string()),
        // kernoid's own problem, without its database; a proxy's page.
        ("problem", 503, json!({ "type": "about:blank", "status": 503, "detail": "try again" }).to_string()),
        ("proxy", 502, "<html>Bad Gateway</html>".to_owned()),
        ("client", 401, json!({ "error": "invalid_client" }).to_string()),
    ];
    let server = Server::start(move |request| {
        let (_, status, body) = answers.iter().find(|(path, ..)| request.path == format!("/{path}")).unwrap();
        Answer { status: *status, headers: Vec::new(), body: body.clone().into_bytes() }
    });
    let ask = async |path: &str| {
        let tokens = Tokens {
            access_token: "a".into(),
            refresh_token: Some("r".into()),
            expires_at: 0,
            token_endpoint: format!("{}/{path}", server.origin),
            client_id: "c".into(),
            revocation_endpoint: None,
        };
        refresh(&tokens, &Options::default()).await.unwrap_err()
    };
    assert!(matches!(ask("grant").await, Error::Unauthorized));
    assert!(matches!(ask("problem").await, Error::Status(503, Some(detail)) if detail == "try again"));
    assert!(matches!(ask("proxy").await, Error::Status(502, None)));
    assert!(matches!(ask("client").await, Error::Method { kind, .. } if kind == "invalid_client"));
}
