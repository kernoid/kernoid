// SPDX-License-Identifier: AGPL-3.0-or-later
//! JMAP over WebSocket (RFC 8887) at `/jmap/ws`, subprotocol `jmap`: requests and their responses on one connection,
//! and – after `WebSocketPushEnable` – a `StateChange` with the current states and whenever some of them moved
//! (`jmap_watch`, as for the event stream), of the types it names. The caller logs in as for HTTP; with the session cookie only from a
//! page of the instance (`cookie::from_own_page`).

use std::time::Duration;

use axum::{
    extract::{
        State,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt, stream::SplitSink};
use kernoid_jmap::{Caller, Jmap};
use kernoid_store::feed::Feed;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::{
    AppState, Client, Problem,
    instance::of_request,
    jmap::{Callers, JmapCaller},
    jmap_watch::Watcher,
};

/// What a client sends (RFC 8887, 4.3).
enum Incoming {
    Request {
        id: Option<Value>,
        body: Vec<u8>,
    },
    /// The types to hear of; none: all.
    PushEnable(Option<Vec<String>>),
    PushDisable,
    Invalid(&'static str),
}

fn incoming(text: &str) -> Incoming {
    let Ok(Value::Object(mut object)) = serde_json::from_str::<Value>(text) else {
        return Incoming::Invalid("not a JSON object");
    };
    match object.remove("@type").as_ref().and_then(Value::as_str) {
        Some("Request") => {
            let id = object.remove("id");
            Incoming::Request { id, body: serde_json::to_vec(&Value::Object(object)).unwrap_or_default() }
        }
        // `pushState` resumes a push; the first StateChange names every state, so it is not needed.
        Some("WebSocketPushEnable") => match object.remove("dataTypes") {
            None | Some(Value::Null) => Incoming::PushEnable(None),
            Some(types) => match serde_json::from_value(types) {
                Ok(types) => Incoming::PushEnable(Some(types)),
                Err(_) => Incoming::Invalid("dataTypes is a list of types or null"),
            },
        },
        Some("WebSocketPushDisable") => Incoming::PushDisable,
        _ => Incoming::Invalid("an unknown @type"),
    }
}

pub(crate) async fn upgrade(
    State(state): State<AppState>,
    JmapCaller(caller, _): JmapCaller,
    headers: HeaderMap,
    client: Option<axum::Extension<Client>>,
    stopping: Option<axum::Extension<CancellationToken>>,
    socket: WebSocketUpgrade,
) -> Response {
    let Some(jmap) = state.jmap.clone() else {
        return Problem::new(StatusCode::NOT_FOUND).detail("no mail here").into_response();
    };
    if !headers.contains_key(header::AUTHORIZATION) {
        let instance = of_request(&state.identity, client.as_ref().map(|client| &client.0)).await.ok().flatten();
        if !instance.is_some_and(|instance| crate::cookie::from_own_page(&state, &headers, &instance)) {
            return Problem::new(StatusCode::FORBIDDEN)
                .detail("a WebSocket with the cookie only from a page of the instance")
                .into_response();
        }
    }
    let callers = Callers::new(state.identity.clone(), state.services);
    let stopping = stopping.unwrap_or_default().0;
    socket
        .protocols(["jmap"])
        .on_upgrade(move |socket| serve(socket, jmap, callers, caller, state.mail_events, stopping))
}

async fn serve(
    socket: WebSocket,
    jmap: Jmap,
    callers: Callers,
    mut caller: Caller,
    events: Option<Feed>,
    stopping: CancellationToken,
) {
    let (mut sender, mut receiver) = socket.split();
    let mut watcher: Option<Watcher> = None;
    let mut ping = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            () = stopping.cancelled() => {
                let going = CloseFrame { code: close_code::AWAY, reason: Default::default() };
                let _ = sender.send(Message::Close(Some(going))).await;
                return;
            }
            message = receiver.next() => {
                let text = match message {
                    Some(Ok(Message::Text(text))) => text,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                    Some(Ok(_)) => continue,
                };
                let answer = match incoming(text.as_str()) {
                    Incoming::Request { id, body } if body.len() <= kernoid_jmap::MAX_SIZE_REQUEST => {
                        // Every request is one of its own: with the account and the login as they are now.
                        caller = match callers.again(&caller).await {
                            Ok(Some(caller)) => caller,
                            Ok(None) => return hang_up(&mut sender).await,
                            Err(error) => {
                                tracing::warn!(%error, "JMAP over WebSocket: who is calling");
                                return;
                            }
                        };
                        match jmap.api(&caller, &body).await {
                            Ok(response) => {
                                let mut response = serde_json::to_value(response).unwrap_or_default();
                                response["@type"] = json!("Response");
                                if let Some(id) = id {
                                    response["requestId"] = id;
                                }
                                Some(response)
                            }
                            Err(error) => {
                                let mut problem = serde_json::to_value(error.problem()).unwrap_or_default();
                                problem["@type"] = json!("RequestError");
                                if let Some(id) = id {
                                    problem["requestId"] = id;
                                }
                                Some(problem)
                            }
                        }
                    }
                    Incoming::Request { id, .. } => {
                        let mut problem = serde_json::to_value(kernoid_jmap::RequestError::Limit("maxSizeRequest").problem()).unwrap_or_default();
                        problem["@type"] = json!("RequestError");
                        if let Some(id) = id {
                            problem["requestId"] = id;
                        }
                        Some(problem)
                    }
                    // The watcher's first change is every state.
                    Incoming::PushEnable(types) => {
                        watcher = events.as_ref().map(|events| {
                            Watcher::new(jmap.clone(), callers.clone(), caller.clone(), events, types)
                        });
                        None
                    }
                    Incoming::PushDisable => {
                        watcher = None;
                        None
                    }
                    Incoming::Invalid(why) => Some(json!({
                        "@type": "RequestError",
                        "type": "urn:ietf:params:jmap:error:notRequest",
                        "status": 400,
                        "detail": why,
                    })),
                };
                if let Some(answer) = answer
                    && sender.send(Message::Text(answer.to_string().into())).await.is_err()
                {
                    return;
                }
            }
            changed = async { match watcher.as_mut() { Some(watcher) => watcher.next().await, None => std::future::pending().await } } => {
                match changed {
                    Some(change) => {
                        if sender.send(Message::Text(change.to_string().into())).await.is_err() {
                            return;
                        }
                    }
                    // The login ended, or the account may no longer use JMAP.
                    None => return hang_up(&mut sender).await,
                }
            }
            _ = ping.tick() => {
                if watcher.is_none() && matches!(callers.again(&caller).await, Ok(None)) {
                    return hang_up(&mut sender).await;
                }
                if sender.send(Message::Ping(Default::default())).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// The caller is not logged in any more.
async fn hang_up(sender: &mut SplitSink<WebSocket, Message>) {
    let reason = CloseFrame { code: close_code::POLICY, reason: "the login ended".into() };
    let _ = sender.send(Message::Close(Some(reason))).await;
}
