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
//! The one exception is `send_voice_message`: a recording does not fit into one
//! request, so it is uploaded in parts, see `webbridge_voice.rs`.
//!
//! ## Scope / security
//!
//! Binds `127.0.0.1` only: the bridge is a local IPC channel between the
//! WebView and the node in the SAME app sandbox, never a network service.
//! It carries plaintext commands/replies, exactly as Tauri IPC does in the
//! desktop/Android builds — the E2EE boundary is on the libp2p wire, not
//! here. Do NOT bind a routable address.
//! A private per-process ME55_WEBBRIDGE_TOKEN is required. Only the supported
//! file:// shell (Origin: null) can negotiate; its first frame authenticates
//! before commands or events. The token is never part of a URL or log.

use anyhow::Result;
use futures::{SinkExt, StreamExt};
use libp2p::PeerId;
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tracing::{info, warn};

use crate::core::{GuiEvent, NodeCommand};
use crate::voice_ipc;

#[path = "webbridge_auth.rs"]
mod auth;
use auth::BridgeAuth;

#[path = "webbridge_voice.rs"]
mod voice;
use voice::Uploads;

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// How long one command may take, as in the Tauri windows. A busy disk alone can
/// hold it for many seconds; then the page gets an error and stays connected.
const REPLY_LIMIT: Duration = Duration::from_secs(30);
const MAX_REQUESTS_PER_SECOND: u32 = 64;

/// Run the bridge until the listener errors. Binds `127.0.0.1:<port>`,
/// fans node-side [`GuiEvent`]s to every connected client, and dispatches
/// each client request to the node command channel.
pub async fn serve(
    port: u16,
    cmd_tx: mpsc::Sender<NodeCommand>,
    mut gui_event_rx: mpsc::Receiver<GuiEvent>,
) -> Result<()> {
    let auth = Arc::new(BridgeAuth::from_environment()?);
    let connection_slots = Arc::new(Semaphore::new(4));
    let active_client = Arc::new(Semaphore::new(1));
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
                    GuiEvent::VoiceProgress { client_id, voice_id, sent_parts, total_parts } => json!({
                        "event": "voice-send-progress",
                        "payload": { "client_id": client_id, "voice_id": voice_id,
                            "sent_parts": sent_parts, "total_parts": total_parts }
                    }),
                    // The page learns of it from `dm-received`.
                    GuiEvent::VoiceReceived { .. } => continue,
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
        let Ok(slot) = connection_slots.clone().try_acquire_owned() else { continue; };
        let cmd_tx = cmd_tx.clone();
        let evt_rx = evt_tx.subscribe();
        let auth = auth.clone();
        let active_client = active_client.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if handle_conn(stream, cmd_tx, evt_rx, auth, active_client, REPLY_LIMIT).await.is_err() {
                // Protocol errors may contain frames. Never log a token or a
                // plaintext command/history through an error's Display value.
                warn!("webbridge connection closed or rejected");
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
    auth: Arc<BridgeAuth>,
    active_client: Arc<Semaphore>,
    reply_limit: Duration,
) -> Result<()> {
    let config = WebSocketConfig {
        max_message_size: Some(MAX_REQUEST_BYTES), max_frame_size: Some(MAX_REQUEST_BYTES),
        write_buffer_size: 4096, max_write_buffer_size: 2 * MAX_RESPONSE_BYTES,
        ..Default::default()
    };
    let mut ws = tokio::time::timeout(Duration::from_secs(3),
        tokio_tungstenite::accept_hdr_async_with_config(stream, auth::BridgeOrigin, Some(config))).await??;
    let frame = tokio::time::timeout(Duration::from_secs(3), ws.next()).await?
        .ok_or_else(|| anyhow::anyhow!("bridge authentication missing"))??;
    let Message::Text(frame) = frame else { anyhow::bail!("bridge authentication required"); };
    let auth_frame: Value = serde_json::from_str(&frame).map_err(|_| anyhow::anyhow!("invalid authentication frame"))?;
    anyhow::ensure!(auth_frame.get("type").and_then(Value::as_str) == Some("authenticate")
        && auth_frame.get("token").and_then(Value::as_str).is_some_and(|token| auth.accepts(token)),
        "bridge authentication rejected");
    let _active = active_client.try_acquire_owned().map_err(|_| anyhow::anyhow!("bridge already has a client"))?;
    ws.send(Message::Text("{\"authenticated\":true}".into())).await?;
    let (mut write, mut read) = ws.split();
    let mut pace = Pace { window: tokio::time::Instant::now(), requests: 0 };
    let mut uploads = Uploads::default();
    // Requests that came while the node was busy with an earlier one.
    let mut waiting = VecDeque::<Request>::new();

    loop {
        if let Some(request) = waiting.pop_front() {
            let resp = if request.expired(reply_limit) { None } else {
                let work = dispatch(&cmd_tx, &mut uploads, &request.text);
                let mut work = Box::pin(tokio::time::timeout_at(request.arrived + reply_limit, work));
                loop {
                    tokio::select! {
                        // Reading first: a flood is counted as it arrives, however
                        // slowly this machine answers it.
                        biased;
                        // Also notices that the page is gone, so that the next
                        // one does not find the only place taken.
                        incoming = read.next(), if waiting.len() < MAX_REQUESTS_PER_SECOND as usize => {
                            match incoming {
                                None | Some(Ok(Message::Close(_))) => {
                                    // What the page asked for before it closed still
                                    // goes to the node, only the answers do not matter.
                                    use futures::FutureExt;
                                    let _ = work.now_or_never();
                                    for request in waiting.iter().filter(|request| !request.expired(reply_limit)) {
                                        let _ = dispatch(&cmd_tx, &mut uploads, &request.text).now_or_never();
                                    }
                                    return Ok(());
                                }
                                Some(Ok(Message::Text(txt))) => { pace.count()?; waiting.push_back(Request::new(txt)); }
                                Some(other) => { other?; }
                            }
                        }
                        resp = &mut work => break resp.ok(),
                    }
                }
            };
            // The node may still finish a command it was given, so the page must not
            // take this for a refusal and repeats it under the same number.
            let resp = resp.unwrap_or_else(|| {
                let id = serde_json::from_str::<Value>(&request.text).ok().and_then(|req| req.get("id").cloned());
                json!({ "id": id, "ok": false, "error": "node command reply timed out" }).to_string()
            });
            anyhow::ensure!(resp.len() <= MAX_RESPONSE_BYTES, "bridge response limit exceeded");
            write.send(Message::Text(resp)).await?;
            continue;
        }
        let upload_deadline = uploads.next_deadline();
        tokio::select! {
            incoming = read.next() => {
                let Some(msg) = incoming else { break };
                match msg? {
                    Message::Text(txt) => { pace.count()?; waiting.push_back(Request::new(txt)); }
                    Message::Ping(p) => write.send(Message::Pong(p)).await?,
                    Message::Close(_) => {
                        // Echo the close so the client sees a clean handshake.
                        let _ = write.send(Message::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
            // An abandoned upload must not wait for the next request to be freed.
            _ = tokio::time::sleep_until(upload_deadline.unwrap_or(pace.window)), if upload_deadline.is_some() => {
                uploads.expire(tokio::time::Instant::now());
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

/// One request of the page and when it came: the page counts its own time from
/// sending, so the wait behind other requests is part of the limit.
struct Request {
    text: String,
    arrived: tokio::time::Instant,
}

impl Request {
    fn new(text: String) -> Self {
        Self { text, arrived: tokio::time::Instant::now() }
    }

    /// Nothing is begun in the last sixth of the time either: the page would
    /// hardly get the answer, and could not tell what became of the command.
    fn expired(&self, limit: Duration) -> bool {
        self.arrived.elapsed() >= limit - limit / 6
    }
}

/// Requests are counted when they arrive, not when their turn comes.
struct Pace {
    window: tokio::time::Instant,
    requests: u32,
}

impl Pace {
    fn count(&mut self) -> Result<()> {
        if self.window.elapsed() >= Duration::from_secs(1) {
            self.window = tokio::time::Instant::now();
            self.requests = 0;
        }
        self.requests += 1;
        anyhow::ensure!(self.requests <= MAX_REQUESTS_PER_SECOND, "bridge request rate exceeded");
        Ok(())
    }
}

#[cfg(test)]
#[path = "webbridge_tests.rs"]
mod tests;

/// Parse one request frame and return the serialized response frame.
async fn dispatch(cmd_tx: &mpsc::Sender<NodeCommand>, uploads: &mut Uploads, txt: &str) -> String {
    let req: Value = match serde_json::from_str(txt) {
        Ok(v) => v,
        Err(e) => return json!({ "id": Value::Null, "ok": false, "error": format!("bad json: {e}") }).to_string(),
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    let now = tokio::time::Instant::now();
    let result = match method {
        "voice_upload_begin" => uploads.begin(&params, now),
        "voice_upload_part" => uploads.part(&params, now),
        "voice_upload_finish" => match uploads.finish(&params, now) {
            Ok(voice) => query_result(cmd_tx, |reply| NodeCommand::SendVoiceStored(voice, reply)).await,
            Err(e) => Err(e),
        },
        _ => handle_method(cmd_tx, method, &params).await,
    };
    match result {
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

/// Like [`query`] for commands whose reply can itself be an error.
/// The number the page gives to a command that must not be carried out twice.
fn request_number(params: &Value) -> Result<Option<[u8; 16]>, String> {
    params.get("requestId").or_else(|| params.get("request_id")).filter(|v| !v.is_null())
        .map(|v| voice_ipc::parse_client_id(v.as_str().unwrap_or_default())).transpose()
}

async fn query_result<T, F>(cmd_tx: &mpsc::Sender<NodeCommand>, build: F) -> Result<Value, String>
where
    T: serde::Serialize,
    F: FnOnce(oneshot::Sender<Result<T, String>>) -> NodeCommand,
{
    let (tx, rx) = oneshot::channel();
    cmd_tx.send(build(tx)).await.map_err(|e| e.to_string())?;
    let val = rx.await.map_err(|e| e.to_string())??;
    serde_json::to_value(val).map_err(|e| e.to_string())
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
        "get_node_status" => query(cmd_tx, NodeCommand::QueryStatus).await,
        "get_delivery_status" | "retry_message" => {
            let history_id = params.get("historyId").or_else(|| params.get("history_id"))
                .and_then(Value::as_i64).filter(|id| *id > 0)
                .ok_or_else(|| "Invalid history ID".to_string())?;
            if method == "get_delivery_status" {
                let (tx, rx) = oneshot::channel();
                cmd_tx.send(NodeCommand::QueryDeliveryStatus(history_id, tx)).await.map_err(|e| e.to_string())?;
                let snapshot = rx.await.map_err(|e| e.to_string())??;
                serde_json::to_value(snapshot).map_err(|e| e.to_string())
            } else {
                let (tx, rx) = oneshot::channel();
                cmd_tx.send(NodeCommand::RetryDm(history_id, tx)).await.map_err(|e| e.to_string())?;
                rx.await.map_err(|e| e.to_string())??;
                Ok(Value::Null)
            }
        }

        "get_message_page" => {
            let peer = parse_peer(params, &["contact", "peerId", "peer_id"])?;
            let timestamp = params.get("beforeTimestamp").or_else(|| params.get("before_timestamp")).and_then(Value::as_i64);
            let row_id = params.get("beforeId").or_else(|| params.get("before_id")).and_then(Value::as_i64);
            if timestamp.is_some() != row_id.is_some() { return Err("Incomplete history cursor".into()); }
            let (tx, rx) = oneshot::channel();
            cmd_tx.send(NodeCommand::QueryMessagePage(peer, timestamp.zip(row_id), tx)).await.map_err(|e| e.to_string())?;
            let rows = rx.await.map_err(|e| e.to_string())??;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }

        "get_messages" => {
            let peer = parse_peer(params, &["contact", "peerId", "peer_id"])?;
            query(cmd_tx, |reply| NodeCommand::QueryMessages(peer, reply)).await
        }
        "get_group_messages" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            query(cmd_tx, |reply| NodeCommand::QueryGroupMessages(gid, reply)).await
        }
        "get_group_message_page" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            let timestamp = params.get("beforeTimestamp").or_else(|| params.get("before_timestamp")).and_then(Value::as_i64);
            let row_id = params.get("beforeId").or_else(|| params.get("before_id")).and_then(Value::as_i64);
            if timestamp.is_some() != row_id.is_some() { return Err("Incomplete history cursor".into()); }
            let (reply, response) = oneshot::channel();
            cmd_tx.send(NodeCommand::QueryGroupMessagePage(gid, timestamp.zip(row_id), reply)).await.map_err(|e| e.to_string())?;
            serde_json::to_value(response.await.map_err(|e| e.to_string())??).map_err(|e| e.to_string())
        }

        "send_message" => {
            let peer = parse_peer(params, &["recipient", "peerId", "peer_id"])?;
            let content = pstr(params, &["content"])?.to_string();
            if let Some(request) = request_number(params)? {
                return query_result(cmd_tx, |reply| NodeCommand::SendOnce(request, crate::core::voice_api::VoiceChat::Direct(peer), content, reply)).await;
            }
            let (tx, rx) = oneshot::channel();
            cmd_tx.send(NodeCommand::SendStored(peer, content, tx)).await.map_err(|e| e.to_string())?;
            let id = rx.await.map_err(|e| e.to_string())??;
            Ok(json!(id))
        }
        "send_group_message" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            let content = pstr(params, &["content"])?.to_string();
            if let Some(request) = request_number(params)? {
                return query_result(cmd_tx, |reply| NodeCommand::SendOnce(request, crate::core::voice_api::VoiceChat::Group(gid), content, reply)).await;
            }
            let (reply, response) = oneshot::channel();
            cmd_tx.send(NodeCommand::GroupSendStored(gid, content, reply)).await.map_err(|e| e.to_string())?;
            response.await.map_err(|e| e.to_string())?.map(|_| Value::Null)
        }

        "get_voice_blob" => {
            let id = voice_ipc::parse_voice_id(pstr(params, &["voiceId", "voice_id"])?)?;
            let (reply, response) = oneshot::channel();
            cmd_tx.send(NodeCommand::QueryVoiceBlob(id, reply)).await.map_err(|e| e.to_string())?;
            let blob = response.await.map_err(|e| e.to_string())??;
            Ok(json!({ "mime": blob.codec.mime(), "bytes_b64": voice_ipc::base64_encode(&blob.bytes) }))
        }
        "retry_voice" => {
            let id = voice_ipc::parse_voice_id(pstr(params, &["voiceId", "voice_id"])?)?;
            query_result(cmd_tx, |reply| NodeCommand::RetryVoice(id, reply)).await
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
        "get_display_name" => query_result(cmd_tx, NodeCommand::QueryDisplayName).await,
        "set_display_name" => {
            let name = pstr(params, &["name"])?.to_string();
            query_result(cmd_tx, |reply| NodeCommand::SetDisplayName(name, reply)).await
        }
        "get_safety" => {
            let peer = parse_peer(params, &["peerId", "peer_id"])?;
            query_result(cmd_tx, |reply| NodeCommand::QuerySafety(peer, reply)).await
        }
        "set_verified" => {
            let peer = parse_peer(params, &["peerId", "peer_id"])?;
            let number = params.get("safetyNumber").or_else(|| params.get("safety_number"))
                .and_then(Value::as_str).map(str::to_string);
            query_result(cmd_tx, |reply| NodeCommand::SetVerified(peer, number, reply)).await
        }
        // The bridge has no backup commands, whatever the build can do.
        "backup_status" => Ok(json!(crate::storage::backup::BackupStatus::default())),
        "get_app_info" => Ok(json!(crate::core::app_info::AppInfo::current(false))),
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
            let request = request_number(params)?;
            let (reply, response) = oneshot::channel();
            cmd_tx.send(NodeCommand::GroupCreateStored(name, members, request, reply)).await.map_err(|e| e.to_string())?;
            response.await.map_err(|e| e.to_string())?.map(|_| Value::Null)
        }
        "add_group_member" | "remove_group_member" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            let peer = parse_peer(params, &["peerId", "peer_id"])?;
            let (reply, response) = oneshot::channel();
            cmd_tx.send(NodeCommand::GroupMembershipStored { group_id: gid, peer_id: peer,
                adding: method == "add_group_member", reply }).await.map_err(|e| e.to_string())?;
            response.await.map_err(|e| e.to_string())?.map(|_| Value::Null)
        }
        "leave_group" => {
            let gid = parse_gid(params, &["groupId", "group_id"])?;
            let (reply, response) = oneshot::channel();
            cmd_tx.send(NodeCommand::GroupLeaveStored(gid, reply)).await.map_err(|e| e.to_string())?;
            response.await.map_err(|e| e.to_string())?.map(|_| Value::Null)
        }

        other => Err(format!("unknown method '{other}'")),
    }
}
