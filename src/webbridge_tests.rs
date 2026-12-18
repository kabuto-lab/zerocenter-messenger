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
                NodeCommand::GroupCreateStored(_,_,reply) |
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/", listener.local_addr().unwrap());
    let auth = Arc::new(BridgeAuth::from_hex(&hex::encode([41; 32])).unwrap());
    let active = Arc::new(Semaphore::new(1));
    let (cmd, commands) = mpsc::channel(32);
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
                let _ = handle_conn(stream, cmd, events, auth, active).await;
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
    let mut bridge = bridge().await;
    let mut ws = connect(&bridge).await;
    authenticate(&mut ws, &[41; 32]).await;
    ws.next().await.unwrap().unwrap();
    ws.send(Message::Text(
        json!({"id":1,"method":"get_peer_id"}).to_string(),
    ))
    .await
    .unwrap();
    let unanswered = bridge.commands.recv().await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(6), ws.next())
        .await
        .unwrap();
    assert!(!matches!(result, Some(Ok(Message::Text(_)))));
    drop(unanswered);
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
    let replies = tokio::time::timeout(Duration::from_secs(3), async {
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
