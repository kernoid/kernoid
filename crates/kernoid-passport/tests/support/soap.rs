// SPDX-License-Identifier: AGPL-3.0-or-later
//! The other side's logout address without a browser: keeps what it is sent, and answers what a test says.

use std::sync::{Arc, Mutex};

/// What a service answers to a SOAP message, and what it was sent.
pub struct Soap {
    pub address: String,
    pub received: Arc<Mutex<Vec<String>>>,
    pub answer: Arc<Mutex<String>>,
}

pub async fn soap() -> Soap {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/soap", listener.local_addr().unwrap());
    let (received, answer) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(String::new())));
    let (keep, say) = (received.clone(), answer.clone());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            loop {
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                request.extend_from_slice(&buffer[..read]);
                if read == 0 || request.ends_with(b"</soap:Envelope>") {
                    break;
                }
            }
            let request = String::from_utf8(request).unwrap();
            let id = request.split(" ID=\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
            keep.lock().unwrap().push(request);
            let body = say.lock().unwrap().replace("{id}", &id);
            let answer = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/xml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    Soap { address, received, answer }
}
