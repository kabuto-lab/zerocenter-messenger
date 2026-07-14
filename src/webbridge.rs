//! WebSocket command bridge — the non-Tauri GUI transport.
//!
//! The Tauri frontend (`src/gui/app.rs`) drives the node through an
//! `invoke` handler backed by the `NodeCommand` channel. Tauri isn't
//! available on every target we want a GUI on (notably Ubuntu Touch,
//! whose click packages ship a plain Lomiri WebView). This module exposes
//! the **exact same command surface** over a localhost WebSocket, so an
//! unmodified `dist/index.html` — with a ~40-line JS shim that reimplements
//! `window.__TAURI__.core.invoke` / `.event.listen` on top of a WebSocket —
//! works with no changes to the frontend logic.
//!
//! ## Wire protocol (JSON text frames)
//!
//! Request  (client → node): `{"id": <any>, "method": "<name>", "params": {…}}`
//! Response (node → client): `{"id": <same>, "ok": true,  "result": <value>}`
//!                       or  `{"id": <same>, "ok": false, "error": "<msg>"}`
//! Event    (node → client): `{"event": "dm-received", "payload": <value>}`
//!
//! `method` names and `params` keys match the Tauri commands one-for-one
//! (both camelCase — as the webview sends — and snake_case are accepted).
//!
//! ## Scope / security
//!
//! Binds `127.0.0.1` only: the bridge is a local IPC channel between the
//! WebView and the node in the SAME app sandbox, never a network service.
//! It carries plaintext commands/replies, exactly as Tauri IPC does in the
//! desktop/Android builds — the E2EE boundary is on the libp2p wire, not
//! here. Do NOT bind a routable address.

use anyhow::Result;
use futures::{SinkExt, StreamExt};
use libp2p::PeerId;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

use crate::core::{GuiEvent, NodeCommand};

/// Run the bridge until the listener errors. Binds `127.0.0.1:<port>`,
/// fans node-side [`GuiEvent`]s to every connected client, and dispatches
/// each client request to the node command channel.
pub async fn serve(
    port: u16,
    cmd_tx: mpsc::Sender<NodeCommand>,
    mut gui_event_rx: mpsc::Receiver<GuiEvent>,
) -> Result<()> {
    // One broadcast channel fans the single node event stream out to all
    // live WebSocket clients (normally just the one WebView).
    let (evt_tx, _) = broadcast::channel::<String>(128);
    {
        let evt_tx = evt_tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = gui_event_rx.recv().await {
                let msg = match ev {
                    GuiEvent::DmReceived { peer } => {
                        json!({ "event": "dm-received", "payload": peer })
                    }
                    GuiEvent::GroupMessageReceived { group_id, sender } => json!({
                        "event": "group-msg-received",
                        "payload": { "group_id": group_id, "sender": sender }
                    }),
                };
                // Err just means no clients are connected yet; drop it.
                let _ = evt_tx.send(msg.to_string());
            }
        });
    }

    let addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&addr).await?;
    info!("webbridge listening on ws://{addr}");

    loop {
        let (stream, _peer) = listener.accept().await?;
        let cmd_tx = cmd_tx.clone();
        let evt_rx = evt_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, cmd_tx, evt_rx).await {
                warn!("webbridge connection closed: {e}");
            }
        });
    }
}

/// Serve one WebSocket client: interleave inbound requests (→ dispatch) and
/// outbound node events (→ push) on the single socket.
async fn handle_conn(
    stream: TcpStream,
    cmd_tx: mpsc::Sender<NodeCommand>,
    mut evt_rx: broadcast::Receiver<String>,
) -> Result<()> {
    let ws = tokio_tungstenite::accept_async(stream).await?;
    let (mut write, mut read) = ws.split();

    loop {
        tokio::select! {
            incoming = read.next() => {
                let Some(msg) = incoming else { break };
                match msg? {
                    Message::Text(txt) => {
                        let resp = dispatch(&cmd_tx, &txt).await;
                        write.send(Message::Text(resp)).await?;
                    }
                    Message::Ping(p) => write.send(Message::Pong(p)).await?,
                    Message::Close(_) => {
                        // Echo the close so the client sees a clean handshake.
                        let _ = write.send(Message::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
            evt = evt_rx.recv() => {
                match evt {
                    Ok(payload) => write.send(Message::Text(payload)).await?,
                    // Lagged: a slow client missed events; keep going.
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    Ok(())
}

/// Parse one request frame and return the serialized response frame.
async fn dispatch(cmd_tx: &mpsc::Sender<NodeCommand>, txt: &str) -> String {
    let req: Value = match serde_json::from_str(txt) {
        Ok(v) => v,
        Err(e) => return json!({ "id": Value::Null, "ok": false, "error": format!("bad json: {e}") }).to_string(),
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match handle_method(cmd_tx, method, &params).await {
        Ok(result) => json!({ "id": id, "ok": true, "result": result }).to_string(),
        Err(e) => json!({ "id": id, "ok": false, "error": e }).to_string(),
    }
}

// ── param helpers ───────────────────────────────────────────────────────

/// First present key (accepts camelCase or snake_case) as a `&str`.
fn pstr<'a>(params: &'a Value, keys: &[&str]) -> Result<&'a str, String> {
    for k in keys {
        if let Some(s) = params.get(*k).and_then(Value::as_str) {
            return Ok(s);
        }
    }
    Err(format!("missing string param (one of {keys:?})"))
}

fn parse_peer(params: &Value, keys: &[&str]) -> Result<PeerId, String> {
    pstr(params, keys)?
        .parse::<PeerId>()
        .map_err(|e| format!("invalid peer id: {e}"))
}

fn parse_gid(params: &Value, keys: &[&str]) -> Result<crate::protocol::GroupId, String> {
    let s = pstr(params, keys)?;
    let bytes = hex::decode(s.trim()).map_err(|e| format!("group id must be 64 hex chars: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("group id must be 32 bytes (64 hex chars); got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Send a query `NodeCommand` carrying a oneshot reply, await it, and
/// serialize the reply to JSON.
async fn query<T, F>(cmd_tx: &mpsc::Sender<NodeCommand>, build: F) -> Result<Value, String>
where
    T: serde::Serialize,
    F: FnOnce(oneshot::Sender<T>) -> NodeCommand,
{
    let (tx, rx) = oneshot::channel();
    cmd_tx.send(build(tx)).await.map_err(|e| e.to_string())?;
    let val = rx.await.map_err(|e| e.to_string())?;
    serde_json::to_value(val).map_err(|e| e.to_string())
}

/// Fire-and-forget `NodeCommand` (no reply channel); resolves to `null`.
async fn fire(cmd_tx: &mpsc::Sender<NodeCommand>, cmd: NodeCommand) -> Result<Value, String> {
    cmd_tx.send(cmd).await.map_err(|e| e.to_string())?;
    Ok(Value::Null)
}

// ── method dispatch ─────────────────────────────────────────────────────

async fn handle_method(
    cmd_tx: &mpsc::Sender<NodeCommand>,
    method: &str,
    params: &Value,
) -> Result<Value, String> {
    match method {
        "get_peer_id" => query(cmd_tx, NodeCommand::QueryPeerId).await,
        "get_contacts" => query(cmd_tx, NodeCommand::QueryContacts).await,
        "get_groups" => query(cmd_tx, NodeCommand::QueryGroups).await,

        "get_messages" => {
            let peer = parse_peer(params, &["contact", "peerId", "peer_id"])?;
            query(cmd_tx, |reply| NodeCommand::QueryMessages(peer, reply)).await
        }
        "get_group_messages" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            query(cmd_tx, |reply| NodeCommand::QueryGroupMessages(gid, reply)).await
        }

        "send_message" => {
            let peer = parse_peer(params, &["recipient", "peerId", "peer_id"])?;
            let content = pstr(params, &["content"])?.to_string();
            fire(cmd_tx, NodeCommand::Send(peer, content)).await
        }
        "send_group_message" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            let content = pstr(params, &["content"])?.to_string();
            fire(cmd_tx, NodeCommand::GroupSend(gid, content)).await
        }

        "add_contact" => {
            let peer = parse_peer(params, &["peerId", "peer_id"])?;
            let alias = params
                .get("alias")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let (tx, rx) = oneshot::channel();
            cmd_tx
                .send(NodeCommand::AddContact { peer_id: peer, alias, reply: tx })
                .await
                .map_err(|e| e.to_string())?;
            rx.await.map_err(|e| e.to_string())?.map(|_| Value::Null)
        }
        "delete_contact" => {
            let peer = parse_peer(params, &["peerId", "peer_id"])?;
            let (tx, rx) = oneshot::channel();
            cmd_tx
                .send(NodeCommand::DeleteContact { peer_id: peer, reply: tx })
                .await
                .map_err(|e| e.to_string())?;
            rx.await.map_err(|e| e.to_string())?.map(|_| Value::Null)
        }

        "create_group" => {
            let name = pstr(params, &["name"])?.to_string();
            let members = params
                .get("members")
                .and_then(Value::as_array)
                .ok_or_else(|| "members must be an array".to_string())?
                .iter()
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| "member must be a string".to_string())
                        .and_then(|s| s.parse::<PeerId>().map_err(|e| format!("invalid member peer id: {e}")))
                })
                .collect::<Result<Vec<PeerId>, String>>()?;
            fire(cmd_tx, NodeCommand::GroupCreate(name, members)).await
        }
        "add_group_member" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            let peer = parse_peer(params, &["peerId", "peer_id"])?;
            fire(cmd_tx, NodeCommand::GroupAdd(gid, peer)).await
        }
        "remove_group_member" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            let peer = parse_peer(params, &["peerId", "peer_id"])?;
            fire(cmd_tx, NodeCommand::GroupRemove(gid, peer)).await
        }
        "leave_group" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            fire(cmd_tx, NodeCommand::GroupLeave(gid)).await
        }

        other => Err(format!("unknown method '{other}'")),
    }
}
