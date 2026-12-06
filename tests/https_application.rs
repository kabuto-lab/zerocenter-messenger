//! F01 application acceptance: real P2PNode event loops over isolated WSS.
//! All identities, CA material, messages and DEKs belong to throwaway fixtures.
#![cfg(feature = "https-transport")]

use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};
use ME55_messenger::core::{GroupDto, MessageDto};
use ME55_messenger::crypto::keyring::DekSource;
use ME55_messenger::crypto::ratchet::{EstablishmentSuite, RatchetState};
use ME55_messenger::network::https_transport::DEFAULT_WSS_PATH;
use ME55_messenger::network::TransportPolicy;
use ME55_messenger::protocol::GroupId;
use ME55_messenger::storage::{DeliverySnapshot, DeliveryState, MessageStore};
use ME55_messenger::{Config, Identity, NodeCommand, P2PNode, ProfileLock};

const DEK: [u8; 32] = [9; 32];
const LIMIT: Duration = Duration::from_secs(45);

struct LabTls {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
}

impl LabTls {
    fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca = params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        Self {
            ca: ca.der().to_vec(),
            cert: cert.der().to_vec(),
            key: key.serialize_der(),
        }
    }
}

struct LabNode {
    peer: PeerId,
    tx: mpsc::Sender<NodeCommand>,
    dir: tempfile::TempDir,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for LabNode {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl LabNode {
    async fn spawn(name: &str, tls: &LabTls) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            profile: name.to_owned(),
            data_dir: dir.path().to_owned(),
            disable_mdns: true,
            relay_only: true,
            use_default_bootstraps: false,
            transport_policy: TransportPolicy::HttpsOnly,
            https_lab_ports: true,
            https_lab_trust_ders: vec![tls.ca.clone()],
            https_lab_server_cert_key: Some((tls.cert.clone(), tls.key.clone())),
            ..Config::default()
        };
        assert!(config.pq_mandatory);
        assert!(config.bootstrap_nodes.is_empty());
        assert!(config.effective_relays().is_empty());
        assert!(config.effective_mailbox_keepers().is_empty());
        let lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let mut node = P2PNode::new(
            config,
            Identity::generate(),
            DEK,
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        let peer = node.peer_id();
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        let task = tokio::spawn(async move {
            node.run_with_commands(rx).await.unwrap();
        });
        Self {
            peer,
            tx,
            dir,
            task,
        }
    }

    fn db(&self) -> rusqlite::Connection {
        let db = rusqlite::Connection::open(self.dir.path().join("messages.db")).unwrap();
        db.busy_timeout(Duration::from_secs(2)).unwrap();
        db
    }

    async fn command(&self, command: NodeCommand) {
        timeout(Duration::from_secs(5), self.tx.send(command))
            .await
            .unwrap()
            .unwrap();
    }

    async fn listen(&self) -> Vec<Multiaddr> {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryListenAddrs(tx)).await;
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }

    async fn address(&self) -> Multiaddr {
        timeout(LIMIT, async {
            loop {
                let addrs = self.listen().await;
                assert!(
                    addrs
                        .iter()
                        .all(|addr| addr.iter().any(|p| matches!(p, Protocol::Wss(_)))),
                    "HttpsOnly exposed a non-WSS listener"
                );
                if let Some(port) = addrs.iter().flat_map(|a| a.iter()).find_map(|p| match p {
                    Protocol::Tcp(p) => Some(p),
                    _ => None,
                }) {
                    let mut addr = Multiaddr::empty();
                    addr.push(Protocol::Dns4("localhost".into()));
                    addr.push(Protocol::Tcp(port));
                    addr.push(Protocol::Wss(DEFAULT_WSS_PATH.into()));
                    addr.push(Protocol::P2p(self.peer));
                    return addr;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("WSS listener did not become ready")
    }

    async fn peers(&self) -> Vec<PeerId> {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryConnectedPeers(tx)).await;
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }

    async fn connect(&self, other: &Self) {
        self.command(NodeCommand::Connect(other.address().await))
            .await;
        timeout(LIMIT, async {
            loop {
                if self.peers().await.contains(&other.peer)
                    && other.peers().await.contains(&self.peer)
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("authenticated WSS connection did not establish");
    }

    async fn send(&self, peer: PeerId, text: &str) -> i64 {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::SendStored(peer, text.to_owned(), tx))
            .await;
        let outbox_id = timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // SendStored returns the durable outbox ID; delivery queries use the
        // independent history ID, which diverges once an incoming row exists.
        let history_id = self
            .messages(peer)
            .await
            .into_iter()
            .find(|row| row.is_own && row.content == text)
            .expect("SendStored succeeded without committing sender history")
            .id;
        assert_eq!(self.delivery(history_id).await.outbox_id, outbox_id);
        history_id
    }

    async fn messages(&self, peer: PeerId) -> Vec<MessageDto> {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryMessages(peer, tx)).await;
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }

    async fn receive(&self, peer: PeerId, text: &str) {
        timeout(LIMIT, async {
            loop {
                if self
                    .messages(peer)
                    .await
                    .iter()
                    .any(|m| !m.is_own && m.content == text)
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("recipient application history did not commit the message");
    }

    async fn delivery(&self, id: i64) -> DeliverySnapshot {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryDeliveryStatus(id, tx)).await;
        timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap()
    }

    async fn acknowledged(&self, id: i64) -> DeliverySnapshot {
        timeout(LIMIT, async {
            loop {
                let status = self.delivery(id).await;
                if status.state == DeliveryState::Acknowledged {
                    return status;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("recipient commit ACK did not reach the sender")
    }

    fn session(&self, peer: PeerId) -> Vec<u8> {
        let bytes = MessageStore::open(self.dir.path(), DEK)
            .unwrap()
            .load_session(&peer.to_bytes())
            .unwrap()
            .unwrap();
        let state = RatchetState::from_json(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(
            state.establishment_suite(),
            EstablishmentSuite::HybridX25519MlKem768
        );
        bytes
    }

    async fn groups(&self) -> Vec<GroupDto> {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryGroups(tx)).await;
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }

    async fn first_group(&self) -> GroupId {
        timeout(LIMIT, async {
            loop {
                if let Some(group) = self.groups().await.first() {
                    return hex::decode(&group.group_id).unwrap().try_into().unwrap();
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("group onboarding did not commit")
    }

    async fn group_texts(&self, group: GroupId) -> Vec<String> {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryGroupMessages(group, tx))
            .await;
        timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .into_iter()
            .map(|m| m.content)
            .collect()
    }

    async fn group_receive(&self, group: GroupId, text: &str) {
        timeout(LIMIT, async {
            loop {
                if self.group_texts(group).await.iter().any(|m| m == text) {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("group payload did not commit to application history")
    }

    async fn empty_outbox(&self) {
        timeout(LIMIT, async {
            loop {
                let pending: i64 = self
                    .db()
                    .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get(0))
                    .unwrap();
                if pending == 0 {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("application outbox was not acknowledged");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn wss_dm_hybrid_bidirectional_ratchet_and_recipient_commit_ack() {
    let tls = LabTls::new();
    let alice = LabNode::spawn("f01-dm-a", &tls).await;
    let bob = LabNode::spawn("f01-dm-b", &tls).await;
    alice.address().await;
    alice.connect(&bob).await;

    let first = alice.send(bob.peer, "synthetic first WSS message").await;
    bob.receive(alice.peer, "synthetic first WSS message").await;
    alice.acknowledged(first).await;
    let initial = alice.session(bob.peer);
    bob.session(alice.peer);
    let reply = bob.send(alice.peer, "synthetic WSS reply").await;
    alice.receive(bob.peer, "synthetic WSS reply").await;
    bob.acknowledged(reply).await;

    // A real receiver transaction failure proves that HTTP101/Noise/transport
    // success cannot be mistaken for a recipient application commit ACK.
    bob.db().execute_batch("CREATE TRIGGER hold_f01_history BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'F01 synthetic receive failure'); END;").unwrap();
    let second = alice
        .send(bob.peer, "synthetic second ratchet message")
        .await;
    timeout(LIMIT, async {
        loop {
            if alice.delivery(second).await.error_code.as_deref() == Some("recipient_rejected") {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("receiver transaction failure did not leave delivery pending");
    let before = alice.delivery(second).await;
    assert_ne!(before.state, DeliveryState::Acknowledged);
    let wire = || -> (Vec<u8>, i64, i64) {
        alice
            .db()
            .query_row(
                "SELECT ciphertext,created_at,ttl FROM outbox WHERE is_wire_bytes=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
    };
    let original = wire();
    sleep(Duration::from_secs(6)).await;
    assert_eq!(
        wire(),
        original,
        "retry must preserve exact encrypted wire and original expiry"
    );
    assert_ne!(
        alice.delivery(second).await.state,
        DeliveryState::Acknowledged
    );
    assert_eq!(bob.messages(alice.peer).await.len(), 2);
    assert_eq!(
        bob.db()
            .query_row("SELECT COUNT(*) FROM dm_receipts", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    bob.db()
        .execute_batch("DROP TRIGGER hold_f01_history")
        .unwrap();
    bob.receive(alice.peer, "synthetic second ratchet message")
        .await;
    let after = alice.acknowledged(second).await;
    assert_eq!(after.expires_at, before.expires_at);
    assert_eq!(after.expires_at, original.1 + original.2);
    assert!(
        initial != alice.session(bob.peer),
        "established ratchet state must advance"
    );
    bob.session(alice.peer);
    alice.empty_outbox().await;
    bob.empty_outbox().await;
    for (node, peer) in [(&alice, bob.peer), (&bob, alice.peer)] {
        assert_eq!(node.messages(peer).await.len(), 3);
        assert!(node
            .listen()
            .await
            .iter()
            .all(|a| a.iter().any(|p| matches!(p, Protocol::Wss(_)))));
    }
    assert_eq!(
        bob.db()
            .query_row("SELECT COUNT(*) FROM dm_receipts", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    eprintln!("F01 PASS: bidirectional hybrid DM, second ratchet send, recipient commit ACK; failed-commit retry wire_sha256={} expiry={}", hex::encode(Sha256::digest(&original.0)), after.expires_at);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wss_cold_third_peer_onboarding_group_payload_without_history_leak() {
    let tls = LabTls::new();
    let alice = LabNode::spawn("f01-group-a", &tls).await;
    let bob = LabNode::spawn("f01-group-b", &tls).await;
    let carol = LabNode::spawn("f01-group-c", &tls).await;
    alice.connect(&bob).await;
    alice
        .command(NodeCommand::GroupCreate(
            "synthetic WSS crew".into(),
            vec![bob.peer],
        ))
        .await;
    let group = alice.first_group().await;
    alice
        .command(NodeCommand::GroupSend(
            group,
            "synthetic before onboarding".into(),
        ))
        .await;
    bob.group_receive(group, "synthetic before onboarding")
        .await;
    alice.empty_outbox().await;
    assert!(carol.groups().await.is_empty());
    assert_eq!(
        carol
            .db()
            .query_row("SELECT COUNT(*) FROM ratchet_sessions", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );

    alice.connect(&carol).await;
    bob.connect(&carol).await;
    alice
        .command(NodeCommand::GroupAdd(group, carol.peer))
        .await;
    assert_eq!(carol.first_group().await, group);
    let joined = carol.groups().await.pop().unwrap();
    assert_eq!(joined.founder, alice.peer.to_string());
    assert_eq!(joined.member_count, 3);
    assert_eq!(joined.epoch, 1);
    alice
        .command(NodeCommand::GroupSend(
            group,
            "synthetic after onboarding".into(),
        ))
        .await;
    carol
        .group_receive(group, "synthetic after onboarding")
        .await;
    bob.group_receive(group, "synthetic after onboarding").await;
    carol
        .command(NodeCommand::GroupSend(
            group,
            "synthetic cold member reply".into(),
        ))
        .await;
    alice
        .group_receive(group, "synthetic cold member reply")
        .await;
    bob.group_receive(group, "synthetic cold member reply")
        .await;
    for node in [&alice, &bob, &carol] {
        node.empty_outbox().await;
        assert_eq!(
            node.db()
                .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0,
            "group control messages leaked into DM history"
        );
        assert!(node
            .listen()
            .await
            .iter()
            .all(|a| a.iter().any(|p| matches!(p, Protocol::Wss(_)))));
    }
    assert_eq!(
        carol.group_texts(group).await,
        ["synthetic after onboarding", "synthetic cold member reply"]
    );
    for (node, peer) in [
        (&alice, carol.peer),
        (&carol, alice.peer),
        (&bob, carol.peer),
        (&carol, bob.peer),
    ] {
        node.session(peer);
    }
    eprintln!("F01 PASS: cold third peer signed onboarding epoch=1 members=3, bidirectional group payload, hybrid sessions, ACK-drained outboxes, no old-history leak");
}
