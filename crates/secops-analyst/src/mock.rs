//! An in-process stand-in for an OpenAI-compatible model server, for tests:
//! it records every request and answers with canned completions, streamed as
//! server-sent events when the request asks for streaming. It binds 127.0.0.1
//! only and speaks just enough HTTP/1.1 for reqwest.

use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// One canned answer.
#[derive(Debug, Clone)]
pub enum Reply {
    /// A completion; streamed in a few pieces or sent whole, as the request asks.
    Text(String),
    /// An error status with a body.
    Status(u16, String),
    /// A redirect to another URL, which the client must not follow.
    Redirect(String),
}

/// A request as the mock received it.
#[derive(Debug, Clone)]
pub struct Captured {
    pub path: String,
    /// Header names lowercased.
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

impl Captured {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    /// Every message's content, joined, for assertions on what the model saw.
    pub fn prompt(&self) -> String {
        self.body["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| m["content"].as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

pub struct MockModel {
    /// Base URL to configure, `http://127.0.0.1:<port>/v1`.
    pub url: String,
    /// The origin to allowlist.
    pub origin: String,
    requests: Arc<Mutex<Vec<Captured>>>,
    task: JoinHandle<()>,
}

impl Drop for MockModel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockModel {
    /// Starts the mock; replies are used in order and the last one repeats.
    pub async fn start(replies: Vec<Reply>) -> MockModel {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let port = listener.local_addr().expect("mock address").port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs = requests.clone();
        let replies = Arc::new(replies);
        let task = tokio::spawn(async move {
            let mut n = 0usize;
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let reply = replies
                    .get(n.min(replies.len().saturating_sub(1)))
                    .cloned()
                    .unwrap_or(Reply::Text(String::new()));
                n += 1;
                let reqs = reqs.clone();
                tokio::spawn(async move {
                    let _ = serve(sock, reply, reqs).await;
                });
            }
        });
        MockModel {
            url: format!("http://127.0.0.1:{port}/v1"),
            origin: format!("http://127.0.0.1:{port}"),
            requests,
            task,
        }
    }

    pub fn requests(&self) -> Vec<Captured> {
        self.requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

async fn serve(
    mut sock: TcpStream,
    reply: Reply,
    reqs: Arc<Mutex<Vec<Captured>>>,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let head_end = loop {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let path = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or("")
        .to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = sock.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body: Value = serde_json::from_slice(&buf[head_end..(head_end + len).min(buf.len())])
        .unwrap_or(Value::Null);
    let stream = body["stream"].as_bool().unwrap_or(false);
    let model = body["model"].as_str().unwrap_or("mock").to_owned();
    reqs.lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(Captured {
            path,
            headers,
            body,
        });
    match reply {
        Reply::Status(code, text) => {
            let b = json!({"error": {"message": text}}).to_string();
            let r = format!(
                "HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            );
            sock.write_all(r.as_bytes()).await?;
        }
        Reply::Redirect(to) => {
            let r = format!(
                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(r.as_bytes()).await?;
        }
        Reply::Text(text) if !stream => {
            let b = json!({
                "id": "cmpl-mock", "object": "chat.completion", "model": model,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
            })
            .to_string();
            let r = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            );
            sock.write_all(r.as_bytes()).await?;
        }
        Reply::Text(text) => {
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
            )
            .await?;
            let chars: Vec<char> = text.chars().collect();
            let step = chars.len().div_ceil(3).max(1);
            sock.write_all(
                format!(
                    "data: {}\n\n",
                    json!({"model": model, "choices": [{"index": 0, "delta": {"role": "assistant"}}]})
                )
                .as_bytes(),
            )
            .await?;
            for piece in chars.chunks(step) {
                let piece: String = piece.iter().collect();
                let ev =
                    json!({"model": model, "choices": [{"index": 0, "delta": {"content": piece}}]});
                sock.write_all(format!("data: {ev}\n\n").as_bytes()).await?;
                sock.flush().await?;
            }
            let fin = json!({"model": model, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]});
            let usage = json!({"model": model, "choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}});
            sock.write_all(format!("data: {fin}\n\ndata: {usage}\n\ndata: [DONE]\n\n").as_bytes())
                .await?;
        }
    }
    sock.shutdown().await
}
