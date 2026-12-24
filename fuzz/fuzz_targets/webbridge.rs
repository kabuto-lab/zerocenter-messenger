#![no_main]
//! Webbridge over its only public entry: `serve` on loopback. Real handshake
//! and token, then fuzzed frames. One thread, so coverage belongs to the input.
//! The node behind the bridge is a stub that drops every command.
use futures::{SinkExt, StreamExt};
use libfuzzer_sys::fuzz_target;
use me55_fuzz::split;
use std::cell::RefCell;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
use tokio_tungstenite::WebSocketStream;

const TOKEN: &str = "4242424242424242424242424242424242424242424242424242424242424242";
type Client = WebSocketStream<TcpStream>;

struct Bridge {
    runtime: Runtime,
    port: u16,
    client: Option<Client>,
    sent: u32,
    _events: mpsc::Sender<ME55_messenger::core::GuiEvent>,
}

impl Bridge {
    fn new() -> Self {
        std::env::set_var("ME55_WEBBRIDGE_TOKEN", TOKEN);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (events, event_rx) = mpsc::channel(4);
        let port = runtime.block_on(async {
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            let (commands, mut command_rx) = mpsc::channel(16);
            tokio::spawn(async move { while command_rx.recv().await.is_some() {} });
            tokio::spawn(async move {
                ME55_messenger::webbridge::serve(port, commands, event_rx)
                    .await
                    .unwrap()
            });
            tokio::task::yield_now().await;
            port
        });
        Self {
            runtime,
            port,
            client: None,
            sent: 0,
            _events: events,
        }
    }
}
async fn socket(port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.set_nodelay(true).unwrap();
    // RST on close: no TIME_WAIT, the port range is not exhausted.
    #[allow(deprecated)]
    stream.set_linger(Some(Duration::ZERO)).unwrap();
    stream
}
/// `None`: the bridge refused. Only allowed while the previous client is leaving.
async fn connect(port: u16, first: Message) -> Option<Client> {
    let mut request = format!("ws://127.0.0.1:{port}/")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", "null".parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::client_async(request, socket(port).await)
        .await
        .ok()?;
    ws.send(first).await.ok()?;
    match ws.next().await? {
        Ok(Message::Text(t)) if t.contains("authenticated") => Some(ws),
        _ => None,
    }
}

thread_local!(static BRIDGE: RefCell<Bridge> = RefCell::new(Bridge::new()));

fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = split(data) else {
        return;
    };
    BRIDGE.with_borrow_mut(|bridge| {
        let Bridge {
            runtime,
            port,
            client,
            sent,
            ..
        } = bridge;
        let port = *port;
        runtime.block_on(async {
            if mode >= 250 {
                // First frame from the fuzzer: must never authenticate.
                *client = None;
                let text = String::from_utf8_lossy(data).into_owned();
                if !text.contains(TOKEN) {
                    assert!(connect(port, Message::Text(text)).await.is_none());
                }
                return;
            }
            // The bridge allows 64 requests a second per connection, and one
            // input sends up to 8.
            if *sent > 64 - 8 {
                *client = None;
            }
            let mut tries = 0;
            while client.is_none() {
                *client = connect(
                    port,
                    Message::Text(format!(
                        "{{\"type\":\"authenticate\",\"token\":\"{TOKEN}\"}}"
                    )),
                )
                .await;
                *sent = 0;
                tries += 1;
                assert!(tries < 2000, "bridge no longer accepts its owner");
                tokio::task::yield_now().await;
            }
            // 0x1e separates frames: uploads need several requests in a row.
            for frame in data.split(|b| *b == 0x1e).take(8) {
                let ws = client.as_mut().unwrap();
                *sent += 1;
                let text = String::from_utf8_lossy(frame).into_owned();
                let big = text.len() > 64 * 1024;
                let answer = async {
                    ws.send(Message::Text(text)).await.ok()?;
                    ws.next().await
                };
                match tokio::time::timeout(Duration::from_secs(8), answer)
                    .await
                    .expect("bridge hangs")
                {
                    Some(Ok(Message::Text(reply))) => {
                        let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
                        assert!(reply["ok"].is_boolean());
                    }
                    _ => {
                        assert!(big, "bridge dropped a request within limits");
                        *client = None;
                        return;
                    }
                }
            }
        });
    });
});
