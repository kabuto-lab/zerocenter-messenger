use super::*;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{header::ORIGIN, HeaderValue};

#[tokio::test]
async fn group_api_waits_for_commit_and_propagates_storage_failure() {
    for (method, params) in [
        ("create_group", json!({"name":"team","members":[]})),
        ("send_group_message", json!({"groupId":hex::encode([1;32]),"content":"test"})),
        ("leave_group", json!({"groupId":hex::encode([1;32])})),
    ] {
        for committed in [false,true] {
            let (commands, mut receiver) = mpsc::channel(1);
            let params = params.clone();
            let request = tokio::spawn(async move { handle_method(&commands, method, &params).await });
            let command = tokio::time::timeout(Duration::from_secs(2),receiver.recv()).await.unwrap().unwrap();
            assert!(!request.is_finished(), "enqueue alone must not acknowledge {method}");
            let reply = match command {
                NodeCommand::GroupCreateStored(_,_,_,reply) |
                NodeCommand::GroupSendStored(_,_,reply) |
                NodeCommand::GroupLeaveStored(_,reply) => reply,
                _ => panic!("group API did not use a durable command"),
            };
            reply.send(if committed { Ok(()) } else { Err("synthetic storage failure".into()) }).unwrap();
            let result = request.await.unwrap();
            if committed { assert_eq!(result.unwrap(),Value::Null); }
            else { assert_eq!(result.unwrap_err(),"synthetic storage failure"); }
        }
    }
}

#[tokio::test]
async fn group_page_cursor_is_complete_and_forwarded_to_node() {
    let (legacy_commands, mut legacy_receiver) = mpsc::channel(1);
    let legacy_params = json!({"groupId":hex::encode([1;32])});
    let legacy_request = tokio::spawn(async move {handle_method(&legacy_commands,"get_group_messages",&legacy_params).await});
    match legacy_receiver.recv().await.unwrap() {
        NodeCommand::QueryGroupMessages(_,reply) => { reply.send(vec![]).unwrap(); }
        _ => panic!("legacy group API must retain its latest-500 command"),
    }
    assert_eq!(legacy_request.await.unwrap().unwrap(),json!([]));
    let (commands, mut receiver) = mpsc::channel(1);
    let params = json!({"groupId":hex::encode([1;32]),"beforeTimestamp":123});
    assert!(handle_method(&commands,"get_group_message_page",&params).await.is_err());
    assert!(receiver.try_recv().is_err());
    let params = json!({"groupId":hex::encode([1;32]),"beforeTimestamp":123,"beforeId":456});
    let request = tokio::spawn(async move {handle_method(&commands,"get_group_message_page",&params).await});
    match receiver.recv().await.unwrap() {
        NodeCommand::QueryGroupMessagePage(_,cursor,reply) => {
            assert_eq!(cursor,Some((123,456)));
            reply.send(Err("synthetic unreadable history".into())).unwrap();
        }
        _ => panic!("wrong history command"),
    }
    assert_eq!(request.await.unwrap().unwrap_err(),"synthetic unreadable history");
}

struct Bridge {
    url: String,
    commands: mpsc::Receiver<NodeCommand>,
    events: broadcast::Sender<String>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn bridge() -> Bridge {
    let (cmd, commands) = mpsc::channel(32);
    bridge_to(cmd, commands, REPLY_LIMIT).await
}

/// `commands` stays with the test when it plays the node itself.
async fn bridge_to(cmd: mpsc::Sender<NodeCommand>, commands: mpsc::Receiver<NodeCommand>, limit: Duration) -> Bridge {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/", listener.local_addr().unwrap());
    let auth = Arc::new(BridgeAuth::from_hex(&hex::encode([41; 32])).unwrap());
    let active = Arc::new(Semaphore::new(1));
    let (events, _) = broadcast::channel::<String>(128);
    let source = events.clone();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (auth, active, cmd, events) = (
                auth.clone(),
                active.clone(),
                cmd.clone(),
                source.subscribe(),
            );
            tokio::spawn(async move {
                let _ = handle_conn(stream, cmd, events, auth, active, limit).await;
            });
        }
    });
    Bridge {
        url,
        commands,
        events,
        task,
    }
}

async fn connect(
    bridge: &Bridge,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let mut request = bridge.url.clone().into_client_request().unwrap();
    request
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("null"));
    tokio_tungstenite::connect_async(request).await.unwrap().0
}

async fn authenticate(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    token: &[u8; 32],
) {
    ws.send(Message::Text(
        json!({"type":"authenticate","token":hex::encode(token)}).to_string(),
    ))
    .await
    .unwrap();
}

#[test]
fn token_validation_fails_closed_and_rejects_stale_or_wrong_tokens() {
    for invalid in ["", "short", &"0".repeat(64), &"x".repeat(64)] {
        assert!(BridgeAuth::from_hex(invalid).is_err());
    }
    let auth = BridgeAuth::from_hex(&hex::encode([41; 32])).unwrap();
    assert!(auth.accepts(&hex::encode([41; 32])));
    assert!(!auth.accepts(&hex::encode([40; 32])));
    assert!(!auth.accepts(&hex::encode([42; 32])));
    assert!(!auth.accepts("invalid"));
}

#[tokio::test]
async fn hostile_missing_origin_and_query_tokens_are_rejected_at_handshake() {
    let bridge = bridge().await;
    for origin in [
        None,
        Some("https://evil.invalid"),
        Some("http://127.0.0.1:43921"),
    ] {
        let mut request = bridge.url.clone().into_client_request().unwrap();
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert(ORIGIN, HeaderValue::from_str(origin).unwrap());
        }
        assert!(tokio_tungstenite::connect_async(request).await.is_err());
    }
    let mut request = format!("{}?token=not-allowed", bridge.url)
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert(ORIGIN, HeaderValue::from_static("null"));
    assert!(tokio_tungstenite::connect_async(request).await.is_err());
}

#[tokio::test]
async fn unauthenticated_commands_and_wrong_token_never_reach_node() {
    let mut bridge = bridge().await;
    for frame in [
        json!({"id":1,"method":"get_peer_id"}),
        json!({"type":"authenticate","token":hex::encode([99;32])}),
    ] {
        let mut ws = connect(&bridge).await;
        ws.send(Message::Text(frame.to_string())).await.unwrap();
        let response = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .unwrap();
        assert!(!matches!(response, Some(Ok(Message::Text(_)))));
        assert!(bridge.commands.try_recv().is_err());
    }
}

#[tokio::test]
async fn events_wait_for_authentication_and_allowed_shell_can_query() {
    let mut bridge = bridge().await;
    let mut ws = connect(&bridge).await;
    let _ = bridge
        .events
        .send(json!({"event":"dm-received","payload":"test-peer"}).to_string());
    assert!(tokio::time::timeout(Duration::from_millis(100), ws.next())
        .await
        .is_err());
    authenticate(&mut ws, &[41; 32]).await;
    assert_eq!(
        ws.next().await.unwrap().unwrap().into_text().unwrap(),
        "{\"authenticated\":true}"
    );
    let event: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(event["event"], "dm-received");
    ws.send(Message::Text(
        json!({"id":7,"method":"get_peer_id"}).to_string(),
    ))
    .await
    .unwrap();
    match tokio::time::timeout(Duration::from_secs(2), bridge.commands.recv())
        .await
        .unwrap()
        .unwrap()
    {
        NodeCommand::QueryPeerId(reply) => reply.send("test-peer".into()).unwrap(),
        _ => panic!("wrong command"),
    }
    let reply: Value =
        serde_json::from_str(&ws.next().await.unwrap().unwrap().into_text().unwrap()).unwrap();
    assert_eq!(reply["id"], 7);
    assert_eq!(reply["result"], "test-peer");
}

#[tokio::test]
async fn second_authenticated_client_does_not_share_active_session() {
    let bridge = bridge().await;
    let mut first = connect(&bridge).await;
    authenticate(&mut first, &[41; 32]).await;
    assert!(first.next().await.unwrap().is_ok());
    let mut second = connect(&bridge).await;
    authenticate(&mut second, &[41; 32]).await;
    let response = tokio::time::timeout(Duration::from_secs(2), second.next())
        .await
        .unwrap();
    assert!(!matches!(response, Some(Ok(Message::Text(_)))));
}

#[tokio::test]
async fn oversized_authenticated_request_is_rejected_before_dispatch() {
    let mut bridge = bridge().await;
    let mut ws = connect(&bridge).await;
    authenticate(&mut ws, &[41; 32]).await;
    ws.next().await.unwrap().unwrap();
    ws.send(Message::Text("x".repeat(MAX_REQUEST_BYTES + 1)))
        .await
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap();
    assert!(!matches!(response, Some(Ok(Message::Text(_)))));
    assert!(bridge.commands.try_recv().is_err());
}

#[tokio::test]
async fn unauthenticated_socket_expires_without_receiving_events() {
    let mut bridge = bridge().await;
    let mut ws = connect(&bridge).await;
    let _ = bridge.events.send("{\"event\":\"private\"}".into());
    let result = tokio::time::timeout(Duration::from_secs(4), ws.next())
        .await
        .unwrap();
    assert!(!matches!(result, Some(Ok(Message::Text(_)))));
    assert!(bridge.commands.try_recv().is_err());
}

#[tokio::test]
async fn stalled_node_reply_has_bounded_lifetime() {
    let (cmd, commands) = mpsc::channel(32);
    let mut bridge = bridge_to(cmd, commands, Duration::from_millis(500)).await;
    let mut ws = connect(&bridge).await;
    authenticate(&mut ws, &[41; 32]).await;
    ws.next().await.unwrap().unwrap();
    ws.send(Message::Text(
        json!({"id":1,"method":"get_peer_id"}).to_string(),
    ))
    .await
    .unwrap();
    let unanswered = bridge.commands.recv().await.unwrap();
    // The page hears which request got no answer, and the bridge goes on.
    let reply = tokio::time::timeout(Duration::from_secs(6), ws.next()).await.unwrap().unwrap().unwrap();
    let reply: Value = serde_json::from_str(&reply.into_text().unwrap()).unwrap();
    assert_eq!((&reply["id"], &reply["ok"]), (&json!(1), &json!(false)));
    assert!(reply["error"].as_str().unwrap().contains("timed out"));
    drop(unanswered);
    assert!(ask(&mut ws, "unknown_method", json!({})).await.unwrap_err().contains("unknown method"));
}

#[tokio::test]
async fn requests_sent_right_before_closing_still_reach_the_node() {
    let mut bridge = bridge().await;
    let mut ws = session(&bridge).await;
    let peer = crate::Identity::generate().peer_id().to_string();
    for text in ["one", "two", "three"] {
        let frame = json!({"id": 1, "method": "send_message", "params": {"recipient": peer, "content": text}});
        ws.feed(Message::Text(frame.to_string())).await.unwrap();
    }
    ws.close(None).await.unwrap();
    for text in ["one", "two", "three"] {
        match tokio::time::timeout(Duration::from_secs(5), bridge.commands.recv()).await.unwrap().unwrap() {
            NodeCommand::SendStored(_, content, _) => assert_eq!(content, text),
            _ => panic!("wrong command"),
        }
    }
}

/// A real node whose every wait for the disk lasts `delay` longer, in a thread of
/// its own: the bridge must live on while the node is stuck.
fn node_with_slow_disk(delay: Duration) -> (tempfile::TempDir, mpsc::Sender<NodeCommand>) {
    use crate::{core::ProfileLock, crypto::keyring::DekSource, Config, Identity, P2PNode};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let (cmd, commands) = mpsc::channel(32);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async move {
            crate::storage::disk_meter::start(Duration::ZERO);
            let mut config = Config::with_profile("bridge-slow-disk").with_data_dir(path.clone()).with_port(0);
            config.disable_mdns = true;
            config.use_default_bootstraps = false;
            config.bootstrap_nodes.clear();
            config.relay_addrs.clear();
            let lock = ProfileLock::acquire(&path).unwrap();
            let mut node = P2PNode::new(config, Identity::generate(), [0; 32], DekSource::Ephemeral, lock).await.unwrap();
            node.start().await.unwrap();
            crate::storage::disk_meter::start(delay);
            let _ = node.run_with_commands(commands).await;
        });
    });
    (dir, cmd)
}

async fn patient_answer(ws: &mut Client) -> Value {
    let frame = tokio::time::timeout(Duration::from_secs(60), ws.next()).await.unwrap()
        .expect("the bridge closed the connection").unwrap();
    serde_json::from_str(&frame.into_text().unwrap()).unwrap()
}

async fn group_names(ws: &mut Client) -> Vec<String> {
    ws.send(Message::Text(json!({"id": 9, "method": "get_groups"}).to_string())).await.unwrap();
    let reply = patient_answer(ws).await;
    assert_eq!(reply["id"], 9);
    reply["result"].as_array().unwrap().iter().map(|group| group["name"].as_str().unwrap().into()).collect()
}

/// R9: on a busy disk the old bridge closed after 5 s, the node made the group all
/// the same, and pressing the button again made another one.
#[tokio::test]
async fn a_group_made_on_a_slow_disk_keeps_the_bridge_and_is_made_once() {
    let (_dir, cmd) = node_with_slow_disk(Duration::from_secs(2));
    let (_unused, commands) = mpsc::channel(1);
    let bridge = bridge_to(cmd, commands, REPLY_LIMIT).await;
    let mut ws = session(&bridge).await;
    let create = |name: &str, number: u8| Message::Text(json!({"id": 1, "method": "create_group",
        "params": {"name": name, "members": [], "requestId": hex::encode([number; 16])}}).to_string());

    let began = std::time::Instant::now();
    ws.send(create("one", 1)).await.unwrap();
    let reply = patient_answer(&mut ws).await;
    assert_eq!((&reply["id"], &reply["ok"]), (&json!(1), &json!(true)), "{reply}");
    assert!(began.elapsed() > Duration::from_secs(5), "the command was not slow: {:?}", began.elapsed());
    assert_eq!(group_names(&mut ws).await, ["one"]);

    // The answer got lost with the page; the next page repeats the request.
    ws.send(create("two", 2)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(ws);
    let mut ws = session(&bridge).await;
    ws.send(create("two", 2)).await.unwrap();
    assert_eq!(patient_answer(&mut ws).await["ok"], true);
    let mut names = group_names(&mut ws).await;
    names.sort();
    assert_eq!(names, ["one", "two"]);

    // Another number is another wish, even with the same name.
    ws.send(create("two", 3)).await.unwrap();
    assert_eq!(patient_answer(&mut ws).await["ok"], true);
    assert_eq!(group_names(&mut ws).await.len(), 3);
    ws.send(Message::Text(json!({"id": 1, "method": "create_group",
        "params": {"name": "bad", "members": [], "requestId": "zz"}}).to_string())).await.unwrap();
    assert_eq!(patient_answer(&mut ws).await["ok"], false);
}

#[tokio::test]
async fn authenticated_flood_is_closed_before_all_commands_are_processed() {
    let bridge = bridge().await;
    let mut ws = connect(&bridge).await;
    authenticate(&mut ws, &[41; 32]).await;
    ws.next().await.unwrap().unwrap();
    for id in 0..1000 {
        ws.feed(Message::Text(
            json!({"id":id,"method":"unknown_method"}).to_string(),
        ))
        .await
        .unwrap();
    }
    ws.flush().await.unwrap();
    // Only against hanging: the count below is the check, not the speed.
    let replies = tokio::time::timeout(Duration::from_secs(30), async {
        let mut count = 0;
        while let Some(Ok(Message::Text(_))) = ws.next().await {
            count += 1;
        }
        count
    })
    .await
    .unwrap();
    assert!(replies < 1000, "request rate cap was not applied");
}

// ───────────────────── Voice messages ─────────────────────

use crate::core::voice_api::{VoiceBlob, VoiceChat, VoiceDeliveryDto, VoiceDeliveryState, VoiceDto, VoiceSend};
use crate::protocol::voice::{VoiceCodec, MAX_VOICE_BYTES};
use voice::{MAX_UPLOADS, MAX_UPLOAD_TOTAL, PART_BYTES, UPLOAD_TTL};

type Client = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

/// A new session; the bridge frees the single client slot asynchronously.
/// The page gives up on a request by its own clock. What waited too long behind
/// a stuck one must not be carried out after that.
#[tokio::test]
async fn a_request_that_expired_in_the_queue_never_reaches_the_node() {
    let (cmd, commands) = mpsc::channel(32);
    let mut bridge = bridge_to(cmd, commands, Duration::from_millis(600)).await;
    let mut ws = session(&bridge).await;
    let peer = crate::Identity::generate().peer_id().to_string();
    for frame in [
        json!({"id":1,"method":"get_groups"}),
        json!({"id":2,"method":"send_message","params":{"recipient":peer,"content":"late"}}),
        json!({"id":3,"method":"voice_upload_finish","params":{"client_id":hex::encode([1; 16])}}),
    ] {
        ws.send(Message::Text(frame.to_string())).await.unwrap();
    }
    let stuck = bridge.commands.recv().await.unwrap();
    for id in 1..=3 {
        let reply = patient_answer(&mut ws).await;
        assert_eq!((&reply["id"], &reply["ok"]), (&json!(id), &json!(false)));
        assert!(reply["error"].as_str().unwrap().contains("timed out"), "{reply}");
    }
    assert!(bridge.commands.try_recv().is_err(), "an expired request was carried out");

    // The page may also leave while the expired ones are still waiting.
    drop(stuck);
    ws.send(Message::Text(json!({"id":4,"method":"get_groups"}).to_string())).await.unwrap();
    let _stuck = bridge.commands.recv().await.unwrap();
    // One in time goes to the node before the bridge forgets the page.
    ws.send(Message::Text(json!({"id":5,"method":"send_message",
        "params":{"recipient":peer,"content":"in time"}}).to_string())).await.unwrap();
    ws.close(None).await.unwrap();
    let last = tokio::time::timeout(Duration::from_secs(5), bridge.commands.recv()).await.unwrap().unwrap();
    assert!(matches!(last, NodeCommand::SendStored(_, text, _) if text == "in time"));
}

/// The answer comes too late, the text is stored all the same, and the person
/// presses the button again: the number of the request keeps it one message.
#[tokio::test]
async fn a_text_repeated_after_a_lost_answer_is_stored_once() {
    let (_dir, cmd) = node_with_slow_disk(Duration::from_secs(1));
    let (_unused, commands) = mpsc::channel(1);
    let patient = bridge_to(cmd.clone(), commands, REPLY_LIMIT).await;
    let mut ws = session(&patient).await;
    ws.send(Message::Text(json!({"id":1,"method":"create_group",
        "params":{"name":"team","members":[]}}).to_string())).await.unwrap();
    assert_eq!(patient_answer(&mut ws).await["ok"], true);
    ws.send(Message::Text(json!({"id":1,"method":"get_groups"}).to_string())).await.unwrap();
    let group = patient_answer(&mut ws).await["result"][0]["group_id"].as_str().unwrap().to_owned();
    let peer = crate::Identity::generate().peer_id().to_string();

    let (_unused, commands) = mpsc::channel(1);
    let hasty = bridge_to(cmd, commands, Duration::from_millis(300)).await;
    let mut page = session(&hasty).await;
    for (number, method, history, chat) in [
        (1u8, "send_message", "get_messages", json!({"recipient":peer,"contact":peer})),
        (2, "send_group_message", "get_group_messages", json!({"groupId":group})),
    ] {
        let send = |text: &str, number: u8| {
            let mut params = chat.clone();
            params["content"] = json!(text);
            params["requestId"] = json!(hex::encode([number; 16]));
            Message::Text(json!({"id":2,"method":method,"params":params}).to_string())
        };
        page.send(send("hello", number)).await.unwrap();
        let reply = patient_answer(&mut page).await;
        assert!(reply["error"].as_str().unwrap().contains("timed out"), "the disk was not slow: {reply}");
        ws.send(send("hello", number)).await.unwrap();
        assert_eq!(patient_answer(&mut ws).await["ok"], true);
        let count = |rows: &Value| rows["result"].as_array().unwrap().iter().filter(|m| m["content"] == "hello").count();
        let ask = Message::Text(json!({"id":3,"method":history,"params":chat}).to_string());
        ws.send(ask.clone()).await.unwrap();
        assert_eq!(count(&patient_answer(&mut ws).await), 1, "{method} made a double");

        // The same words again are another message, and a number belongs to one text.
        ws.send(send("hello", number + 10)).await.unwrap();
        assert_eq!(patient_answer(&mut ws).await["ok"], true);
        ws.send(ask).await.unwrap();
        assert_eq!(count(&patient_answer(&mut ws).await), 2);
        ws.send(send("other words", number)).await.unwrap();
        assert_eq!(patient_answer(&mut ws).await["ok"], false);
    }
}

async fn session(bridge: &Bridge) -> Client {
    for _ in 0..200 {
        let mut ws = connect(bridge).await;
        authenticate(&mut ws, &[41; 32]).await;
        if matches!(ws.next().await, Some(Ok(Message::Text(_)))) {
            return ws;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("bridge did not accept a new session");
}

async fn ask(ws: &mut Client, method: &str, params: Value) -> Result<Value, String> {
    let frame = json!({"id": 1, "method": method, "params": params}).to_string();
    assert!(frame.len() <= MAX_REQUEST_BYTES, "{method} needs {} bytes", frame.len());
    ws.send(Message::Text(frame)).await.unwrap();
    answer(ws).await
}

async fn answer(ws: &mut Client) -> Result<Value, String> {
    let frame = tokio::time::timeout(Duration::from_secs(4), ws.next()).await.unwrap().unwrap().unwrap();
    let reply: Value = serde_json::from_str(&frame.into_text().unwrap()).unwrap();
    if reply["ok"] == json!(true) { Ok(reply["result"].clone()) } else { Err(reply["error"].as_str().unwrap().into()) }
}

fn recording(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 31 % 251) as u8).collect()
}

fn begin(id: u8, size: usize) -> Value {
    json!({"chat": {"kind": "group", "id": hex::encode([7; 32])}, "client_id": hex::encode([id; 16]),
        "mime": "audio/webm;codecs=opus", "duration_ms": 300_000, "size": size})
}

fn part(id: u8, index: usize, bytes: &[u8]) -> Value {
    json!({"client_id": hex::encode([id; 16]), "index": index, "bytes_b64": voice_ipc::base64_encode(bytes)})
}

fn handle(id: u8) -> Value {
    json!({"client_id": hex::encode([id; 16])})
}

async fn upload(ws: &mut Client, id: u8, bytes: &[u8]) {
    let started = ask(ws, "voice_upload_begin", begin(id, bytes.len())).await.unwrap();
    assert_eq!(started, json!({"part_bytes": PART_BYTES}));
    let mut received = 0;
    for (index, chunk) in bytes.chunks(PART_BYTES).enumerate() {
        received += chunk.len();
        assert_eq!(ask(ws, "voice_upload_part", part(id, index, chunk)).await.unwrap(), json!({"received": received}));
    }
}

async fn next_voice(bridge: &mut Bridge) -> (VoiceSend, oneshot::Sender<Result<i64, String>>) {
    match tokio::time::timeout(Duration::from_secs(4), bridge.commands.recv()).await.unwrap().unwrap() {
        NodeCommand::SendVoiceStored(voice, reply) => (voice, reply),
        _ => panic!("wrong command"),
    }
}

#[tokio::test]
async fn largest_recording_arrives_intact_in_64_kib_requests_and_can_be_repeated() {
    let mut bridge = bridge().await;
    let mut ws = session(&bridge).await;
    let bytes = recording(MAX_VOICE_BYTES);
    // The node refuses once; the page repeats the same id and the same bytes.
    for outcome in [Err("synthetic storage failure".to_string()), Ok(77)] {
        upload(&mut ws, 5, &bytes).await;
        assert!(bridge.commands.try_recv().is_err(), "parts alone must not reach the node");
        let frame = json!({"id": 1, "method": "voice_upload_finish", "params": handle(5)});
        ws.send(Message::Text(frame.to_string())).await.unwrap();
        let (voice, reply) = next_voice(&mut bridge).await;
        assert!(voice.bytes == bytes && voice.chat == VoiceChat::Group([7; 32]));
        assert_eq!((voice.client_id, voice.codec, voice.duration_ms), ([5; 16], VoiceCodec::OpusWebm, 300_000));
        assert!(tokio::time::timeout(Duration::from_millis(50), ws.next()).await.is_err(), "acknowledged before commit");
        reply.send(outcome.clone()).unwrap();
        assert_eq!(answer(&mut ws).await, outcome.map(|id| json!(id)));
        assert!(ask(&mut ws, "voice_upload_finish", handle(5)).await.is_err(), "finished upload must be gone");
    }
}

#[tokio::test]
async fn unauthenticated_client_cannot_upload() {
    let mut bridge = bridge().await;
    for method in ["voice_upload_begin", "voice_upload_part", "voice_upload_finish", "get_voice_blob", "retry_voice"] {
        let mut ws = connect(&bridge).await;
        let frame = json!({"id": 1, "method": method, "params": begin(1, 10)});
        ws.send(Message::Text(frame.to_string())).await.unwrap();
        let response = tokio::time::timeout(Duration::from_secs(2), ws.next()).await.unwrap();
        assert!(!matches!(response, Some(Ok(Message::Text(_)))), "{method}");
        assert!(bridge.commands.try_recv().is_err());
    }
}

#[tokio::test]
async fn upload_belongs_to_its_connection_and_dies_with_it() {
    let mut bridge = bridge().await;
    let bytes = recording(PART_BYTES + 10);
    let mut first = session(&bridge).await;
    ask(&mut first, "voice_upload_begin", begin(6, bytes.len())).await.unwrap();
    ask(&mut first, "voice_upload_part", part(6, 0, &bytes[..PART_BYTES])).await.unwrap();
    drop(first);
    // The next client knows the id and still finds nothing.
    let mut second = session(&bridge).await;
    assert!(ask(&mut second, "voice_upload_part", part(6, 1, &bytes[PART_BYTES..])).await.is_err());
    assert!(ask(&mut second, "voice_upload_finish", handle(6)).await.is_err());
    assert!(bridge.commands.try_recv().is_err());
    // Starting over with the same id works.
    upload(&mut second, 6, &bytes).await;
    second.send(Message::Text(json!({"id": 1, "method": "voice_upload_finish", "params": handle(6)}).to_string())).await.unwrap();
    let (voice, reply) = next_voice(&mut bridge).await;
    assert!(voice.bytes == bytes);
    reply.send(Ok(1)).unwrap();
    assert_eq!(answer(&mut second).await, Ok(json!(1)));
}

#[tokio::test]
async fn oversized_voice_part_closes_the_connection_before_dispatch() {
    let mut bridge = bridge().await;
    let mut ws = session(&bridge).await;
    ask(&mut ws, "voice_upload_begin", begin(3, MAX_VOICE_BYTES)).await.unwrap();
    let frame = json!({"id": 1, "method": "voice_upload_part", "params": part(3, 0, &recording(MAX_REQUEST_BYTES * 3 / 4))});
    let _ = ws.send(Message::Text(frame.to_string())).await;
    let response = tokio::time::timeout(Duration::from_secs(2), ws.next()).await.unwrap();
    assert!(!matches!(response, Some(Ok(Message::Text(_)))));
    assert!(bridge.commands.try_recv().is_err());
}

#[test]
fn wrong_order_repeats_and_wrong_sizes_drop_the_upload() {
    let now = tokio::time::Instant::now();
    let bytes = recording(2 * PART_BYTES + 5);
    let parts: Vec<&[u8]> = bytes.chunks(PART_BYTES).collect();
    let no_index = json!({"client_id": hex::encode([1; 16]), "bytes_b64": voice_ipc::base64_encode(parts[1])});
    let bad_text = json!({"client_id": hex::encode([1; 16]), "index": 1, "bytes_b64": "*".repeat(PART_BYTES / 3 * 4)});
    // Each of these comes after a correct part 0.
    for (name, wrong) in [
        ("skipped", part(1, 2, parts[2])),
        ("repeated", part(1, 0, parts[0])),
        ("short", part(1, 1, &parts[1][..PART_BYTES - 3])),
        ("long", part(1, 1, &recording(PART_BYTES + 3))),
        ("empty", part(1, 1, &[])),
        ("no index", no_index),
        ("not base64", bad_text),
    ] {
        let mut uploads = Uploads::default();
        uploads.begin(&begin(1, bytes.len()), now).unwrap();
        uploads.part(&part(1, 0, parts[0]), now).unwrap();
        assert!(uploads.part(&wrong, now).is_err(), "{name}");
        assert_eq!(uploads.buffered(), 0, "{name}");
        assert!(uploads.part(&part(1, 1, parts[1]), now).is_err(), "{name}: upload must be gone");
        assert!(uploads.finish(&handle(1), now).is_err(), "{name}");
    }
    let mut uploads = Uploads::default();
    uploads.begin(&begin(1, bytes.len()), now).unwrap();
    for (index, chunk) in parts.iter().enumerate() {
        uploads.part(&part(1, index, chunk), now).unwrap();
    }
    assert!(uploads.part(&part(1, 3, &[1]), now).is_err(), "nothing fits after the last part");
    uploads.begin(&begin(1, bytes.len()), now).unwrap();
    uploads.part(&part(1, 0, parts[0]), now).unwrap();
    assert!(uploads.finish(&handle(1), now).is_err(), "unfinished recording");
    assert_eq!(uploads.buffered(), 0);
}

#[test]
fn unfinished_uploads_are_limited_in_number_size_and_time() {
    let now = tokio::time::Instant::now();
    for size in [0, MAX_VOICE_BYTES + 1] {
        assert!(Uploads::default().begin(&begin(1, size), now).is_err(), "{size}");
    }
    let mut no_size = begin(1, 1);
    no_size["size"] = json!("10");
    assert!(Uploads::default().begin(&no_size, now).is_err());

    let mut uploads = Uploads::default();
    for id in 0..MAX_UPLOADS as u8 {
        uploads.begin(&begin(id, 10), now).unwrap();
    }
    assert!(uploads.begin(&begin(99, 10), now).is_err(), "number");
    uploads.begin(&begin(0, 10), now).expect("restarting the same recording takes no extra place");

    let mut uploads = Uploads::default();
    for id in 0..(MAX_UPLOAD_TOTAL / MAX_VOICE_BYTES) as u8 {
        uploads.begin(&begin(id, MAX_VOICE_BYTES), now).unwrap();
    }
    assert!(uploads.begin(&begin(99, 1), now).is_err(), "total size");
    assert_eq!(uploads.buffered(), 0, "a declared size must not allocate");

    assert_eq!(uploads.next_deadline(), Some(now + UPLOAD_TTL));
    uploads.part(&part(0, 0, &recording(PART_BYTES)), now).unwrap();
    let late = now + UPLOAD_TTL;
    assert!(uploads.part(&part(0, 1, &recording(PART_BYTES)), late).is_err(), "expired");
    assert_eq!((uploads.buffered(), uploads.next_deadline()), (0, None));
    uploads.begin(&begin(99, 1), late).expect("expired uploads free their place");
}

#[tokio::test]
async fn voice_blob_and_retry_use_the_local_key_and_pass_errors_on() {
    for method in ["get_voice_blob", "retry_voice"] {
        for bad in [json!({}), json!({"voice_id": 42}), json!({"voice_id": "0"}), json!({"voice_id": "-4"}), json!({"voice_id": "4x"})] {
            let (commands, mut receiver) = mpsc::channel(1);
            assert!(handle_method(&commands, method, &bad).await.is_err(), "{method} {bad}");
            assert!(receiver.try_recv().is_err());
        }
        for fails in [false, true] {
            let (commands, mut receiver) = mpsc::channel(1);
            let request = tokio::spawn(async move { handle_method(&commands, method, &json!({"voice_id": "42"})).await });
            match receiver.recv().await.unwrap() {
                NodeCommand::QueryVoiceBlob(42, reply) if method == "get_voice_blob" => {
                    let blob = VoiceBlob { codec: VoiceCodec::OpusOgg, bytes: vec![0, 255, 7] };
                    let _ = reply.send(if fails { Err("synthetic".into()) } else { Ok(blob) });
                }
                NodeCommand::RetryVoice(42, reply) if method == "retry_voice" => {
                    let _ = reply.send(if fails { Err("synthetic".into()) } else { Ok(()) });
                }
                _ => panic!("wrong command for {method}"),
            }
            let expected = if method == "retry_voice" { Value::Null } else { json!({"mime": "audio/ogg;codecs=opus", "bytes_b64": "AP8H"}) };
            assert_eq!(request.await.unwrap(), if fails { Err("synthetic".into()) } else { Ok(expected) });
        }
    }
}

/// Field and state names are read by `dist/app.js` and `dist/voice.js`.
#[tokio::test]
async fn history_rows_carry_the_voice_field_the_page_reads() {
    let (commands, mut receiver) = mpsc::channel(1);
    let request = tokio::spawn(async move {
        handle_method(&commands, "get_group_message_page", &json!({"groupId": hex::encode([1; 32])})).await
    });
    let NodeCommand::QueryGroupMessagePage(_, _, reply) = receiver.recv().await.unwrap() else { panic!("wrong command") };
    let delivery = VoiceDeliveryDto {
        state: VoiceDeliveryState::NeedsUpdate, sent_parts: 3, total_parts: 11, delivered_to: 1, recipients: 2, error_code: None,
    };
    let voice = VoiceDto {
        voice_id: "42".into(), duration_ms: 7300, mime: VoiceCodec::OpusWebm.mime(), ready: true, delivery: Some(delivery),
    };
    let row = crate::core::GroupMessageDto {
        id: 9, expires_at: 2, sender: "self".into(), content: "Голосовое сообщение (0:07)".into(), timestamp: 1, is_own: true, voice: Some(voice),
    };
    reply.send(Ok(vec![row])).map_err(|_| "receiver gone").unwrap();
    assert_eq!(request.await.unwrap().unwrap()[0]["voice"], json!({
        "voice_id": "42", "duration_ms": 7300, "mime": "audio/webm;codecs=opus", "ready": true,
        "delivery": {"state": "needs_update", "sent_parts": 3, "total_parts": 11, "delivered_to": 1, "recipients": 2, "error_code": null}
    }));
    let names = [
        (VoiceDeliveryState::WaitingPeer, "waiting_peer"), (VoiceDeliveryState::Sending, "sending"),
        (VoiceDeliveryState::InMailbox, "in_mailbox"), (VoiceDeliveryState::Acknowledged, "acknowledged"),
        (VoiceDeliveryState::Failed, "failed"), (VoiceDeliveryState::Expired, "expired"),
    ];
    for (state, name) in names {
        assert_eq!(serde_json::to_value(state).unwrap(), json!(name));
    }
}

#[tokio::test]
async fn own_name_and_key_checks_reach_the_node_with_both_spellings() {
    use crate::core::safety::{SafetyDto, Verification};
    let peer = crate::Identity::generate().peer_id();
    let ask = |method: &'static str, params: Value| async move {
        let (commands, mut receiver) = mpsc::channel(1);
        let request = tokio::spawn(async move { handle_method(&commands, method, &params).await });
        let answer = |number: Option<String>, verification| Ok(SafetyDto { safety_number: number.unwrap_or_default(), verification });
        match receiver.recv().await.unwrap() {
            NodeCommand::QueryDisplayName(reply) => { let _ = reply.send(Ok(Some("Анна".into()))); }
            NodeCommand::SetDisplayName(name, reply) => { let _ = reply.send(if name == "bad" { Err("Имя".into()) } else { Ok(Some(name)) }); }
            NodeCommand::QuerySafety(asked, reply) => { assert_eq!(asked, peer); let _ = reply.send(answer(None, Verification::Changed)); }
            NodeCommand::SetVerified(asked, number, reply) => { assert_eq!(asked, peer); let _ = reply.send(answer(number, Verification::Verified)); }
            _ => panic!("wrong command for {method}"),
        }
        request.await.unwrap()
    };
    assert_eq!(ask("get_display_name", json!({})).await.unwrap(), json!("Анна"));
    assert_eq!(ask("set_display_name", json!({"name":"Олег"})).await.unwrap(), json!("Олег"));
    assert_eq!(ask("set_display_name", json!({"name":"bad"})).await.unwrap_err(), "Имя");
    let id = peer.to_string();
    assert_eq!(ask("get_safety", json!({"peerId":id})).await.unwrap()["verification"], "changed");
    for params in [json!({"peerId":id,"safetyNumber":"12"}), json!({"peer_id":id,"safety_number":"12"})] {
        assert_eq!(ask("set_verified", params).await.unwrap(), json!({"safety_number":"12","verification":"verified"}));
    }
    assert_eq!(ask("set_verified", json!({"peerId":id})).await.unwrap()["safety_number"], "");
    let (commands, _receiver) = mpsc::channel(1);
    let info = handle_method(&commands, "get_app_info", &json!({})).await.unwrap();
    assert_eq!((info["version"].as_str(), info["notifications"].as_bool()), (Some(env!("CARGO_PKG_VERSION")), Some(false)));
}
