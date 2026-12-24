//! Authenticated offline RPC. Ordinary clients never promise keeper storage.
use super::*;
use crate::protocol::mailbox::{
    MailboxRequest, MailboxResponse, RejectCode, RequestBody, ResponseBody,
};

pub(super) struct PendingRpc {
    pub(super) request: MailboxRequest,
    pub(super) work: MailboxWork,
    pub(super) sent: std::time::Instant,
}
impl PendingRpc {
    pub(super) fn new(request: MailboxRequest, work: MailboxWork) -> Self {
        Self {
            request,
            work,
            sent: std::time::Instant::now(),
        }
    }
}

/// How long anything but a voice record may occupy a request slot. The protocol
/// itself waits longer, because a voice record needs it on a slow uplink.
const TEXT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) enum MailboxWork {
    Sender(i64),
    List,
    Fetch(crate::storage::FetchKey),
    Ack(crate::storage::AckTask),
    /// Any keeper request of the voice scheduler, see `voice.rs`.
    Voice(super::voice::VoiceRpc),
    VoiceFetch(crate::storage::FetchKey),
    /// Whether the copy of this job has been picked up, see `voice.rs`.
    VoiceRoom(i64),
}

impl P2PNode {
    /// All routes selected from explicit configuration or verified discovery.
    /// Route multiplicity never grants an additional keeper identity or replica.
    pub(super) fn trusted_mailbox_routes(&self) -> Result<Vec<(PeerId, Multiaddr)>> {
        use libp2p::multiaddr::Protocol;
        anyhow::ensure!(
            self.mailbox_routes.len() <= 16,
            "too many trusted mailbox routes"
        );
        let mut routes = Vec::new();
        let mut peers = HashSet::new();
        let mut addresses = HashSet::new();
        for configured in &self.mailbox_routes {
            let mut address = crate::network::bootstrap::seed_address(configured)?;
            crate::network::admission::admit_dial(
                self.config.transport_policy,
                &address,
                crate::network::admission::AdmitOpts {
                    allow_non_443: self.config.https_lab_ports,
                    privileged_ingress: false,
                },
            )?;
            let Some(Protocol::P2p(peer)) = address.pop() else {
                unreachable!()
            };
            peers.insert(peer);
            anyhow::ensure!(
                peers.len() <= 8,
                "too many trusted mailbox keeper identities"
            );
            if peer != self.peer_id() && addresses.insert((peer, address.clone())) {
                routes.push((peer, address));
            }
        }
        Ok(routes)
    }

    pub(super) fn trusted_mailbox_peers(&self) -> Result<Vec<(PeerId, Multiaddr)>> {
        let mut seen = HashSet::new();
        Ok(self
            .trusted_mailbox_routes()?
            .into_iter()
            .filter(|(peer, _)| seen.insert(*peer))
            .collect())
    }

    /// A silent keeper must not hold the slots of texts as long as it may hold
    /// the one of a voice record. A late answer is ignored.
    pub(super) fn expire_mailbox_requests(&mut self) {
        self.inflight_mailbox.retain(|_, rpc| {
            matches!(rpc.work, MailboxWork::Voice(_) | MailboxWork::VoiceFetch(_))
                || rpc.sent.elapsed() < TEXT_REQUEST_TIMEOUT
        });
    }

    pub(super) fn maintain_mailbox_sender(&mut self, swarm: &mut Swarm<Behaviour>) {
        self.expire_mailbox_requests();
        if self.inflight_mailbox.len() >= 16 {
            return;
        }
        let peers = match self.trusted_mailbox_peers() {
            Ok(peers) if !peers.is_empty() => peers,
            _ => return,
        };
        let now = unix_seconds_now();
        let Some(store) = &self.message_store else {
            return;
        };
        if let Err(e) = store.mailbox_import_prepared(32, now) {
            warn!("Cannot import offline jobs: {}", e);
            return;
        }
        let jobs = match store.mailbox_jobs_due_as(
            self.identity.keypair(),
            now,
            16,
            self.config.metadata.sealed_mailbox,
        ) {
            Ok(jobs) => jobs,
            Err(e) => {
                warn!("Cannot read offline jobs: {}", e);
                return;
            }
        };
        let own = self.peer_id().to_bytes();
        for job in jobs {
            let Ok(recipient) = PeerId::from_bytes(&job.record.recipient) else {
                continue;
            };
            if self.check_session_suite(recipient, job.suite).is_err() {
                if let Some(store) = &self.message_store {
                    let _ = store.mailbox_job_error(job.id, "pq_policy_requires_resend", true);
                }
                continue;
            }
            if job.record.sender != own {
                self.send_alias_job(&job, &peers);
                continue;
            }
            let Some(store) = &self.message_store else {
                return;
            };
            let ready: Vec<_> = peers
                .iter()
                .filter(|(peer, _)| {
                    self.inflight_mailbox
                        .values()
                        .filter(|p| p.request.keeper == peer.to_bytes())
                        .count()
                        < 4
                        && !self.inflight_mailbox.values().any(|p| {
                            p.request.keeper == peer.to_bytes()
                                && matches!(p.work,MailboxWork::Sender(id) if id==job.id)
                        })
                })
                .take(16 - self.inflight_mailbox.len())
                .cloned()
                .collect();
            if ready.is_empty() {
                break;
            }
            let Ok(Some(round)) = store.mailbox_begin_attempt(job.id, now) else {
                continue;
            };
            for (peer, address) in ready {
                let body = match store.mailbox_replica_exists(job.id, &peer.to_bytes(), now) {
                    Ok(true) if round % 2 == 1 => RequestBody::GetAck {
                        locator: crate::protocol::mailbox::DropLocator::for_record(&job.record),
                    },
                    Ok(_) => RequestBody::Put {
                        record: job.record.clone(),
                    },
                    Err(_) => {
                        let _ = store.mailbox_job_error(job.id, "invalid_keeper_receipt", true);
                        continue;
                    }
                };
                if let Ok(request) =
                    MailboxRequest::new(peer.to_bytes(), body, self.identity.keypair(), now)
                {
                    swarm.add_peer_address(peer, address);
                    let id = swarm
                        .behaviour_mut()
                        .mailbox
                        .send_request(&peer, request.clone());
                    self.voice.keeper_asked(peer);
                    self.inflight_mailbox
                        .insert(id, PendingRpc::new(request, MailboxWork::Sender(job.id)));
                }
            }
            if self.inflight_mailbox.len() >= 16 {
                break;
            }
        }
    }

    fn accept_mailbox_response(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        id: request_response::OutboundRequestId,
        response: MailboxResponse,
    ) {
        let Some(pending) = self.inflight_mailbox.remove(&id) else {
            return;
        };
        let now = unix_seconds_now();
        let valid = response
            .verify(&pending.request, &peer.to_bytes(), now)
            .is_ok();
        if let MailboxWork::Voice(rpc) = pending.work {
            self.voice_keeper_answer(swarm, peer, rpc, valid.then_some(response.body));
            return;
        }
        if let MailboxWork::VoiceRoom(job_id) = pending.work {
            self.voice_room_answer(peer, job_id, valid.then_some(response.body));
            return;
        }
        if matches!(pending.work, MailboxWork::VoiceFetch(_)) {
            self.voice_fetch_finished();
        }
        if !valid {
            return;
        }
        let MailboxWork::Sender(job_id) = pending.work else {
            self.accept_mailbox_receive_response(
                swarm,
                peer,
                pending.work,
                &pending.request,
                response,
            );
            return;
        };
        self.commit_sender_answer(peer, job_id, response.body);
    }

    /// Verified answer of a keeper about one of our offline jobs.
    pub(super) fn commit_sender_answer(&self, peer: PeerId, job_id: i64, body: ResponseBody) {
        let now = unix_seconds_now();
        let Some(store) = &self.message_store else {
            return;
        };
        let result = match body {
            ResponseBody::Stored { receipt } | ResponseBody::AlreadyStored { receipt } => {
                store.mailbox_record_replica(job_id, &receipt, &peer.to_bytes(), now)
            }
            ResponseBody::Ack { ack } => store.mailbox_finish_sender(job_id, &ack),
            ResponseBody::Rejected { code } => store.mailbox_job_error(
                job_id,
                match code {
                    RejectCode::QuotaExceeded => "keeper_quota",
                    RejectCode::RateLimited => "keeper_rate_limited",
                    RejectCode::Disabled => "keeper_disabled",
                    _ => "keeper_rejected",
                },
                false,
            ),
            _ => Ok(()),
        };
        if let Err(e) = result {
            warn!("Cannot commit keeper response from {}: {}", peer, e);
        }
    }
    pub(super) fn handle_mailbox_event(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        event: request_response::Event<MailboxRequest, MailboxResponse>,
    ) {
        match event {
            request_response::Event::Message {
                peer,
                message:
                    request_response::Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                self.accept_mailbox_response(swarm, peer, request_id, response);
                self.maintain_mailbox_receiver(swarm);
                // A new page may list voice records.
                self.voice.wake_now();
            }
            request_response::Event::OutboundFailure { peer, request_id, .. } => {
                match self.inflight_mailbox.remove(&request_id).map(|rpc| rpc.work) {
                    Some(MailboxWork::Voice(rpc)) => {
                        self.voice_keeper_answer(swarm, peer, rpc, None)
                    }
                    Some(MailboxWork::VoiceRoom(job_id)) => {
                        self.voice_room_answer(peer, job_id, None)
                    }
                    Some(MailboxWork::VoiceFetch(_)) => self.voice_fetch_finished(),
                    _ => {}
                }
            }
            event => self.handle_mailbox_request(swarm, event),
        }
    }

    fn handle_mailbox_request(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        event: request_response::Event<MailboxRequest, MailboxResponse>,
    ) {
        if let request_response::Event::Message {
            peer,
            message:
                request_response::Message::Request {
                    request, channel, ..
                },
            ..
        } = event
        {
            let now = unix_seconds_now();
            let keeper = self.peer_id().to_bytes();
            // The Noise peer is authoritative; a signature alone cannot forward a PUT.
            // Invalid requests receive no signed result and cannot mutate local state.
            if request.verify(&peer.to_bytes(), &keeper, now).is_err() {
                return;
            }
            let response = if let Some(keeper) = &mut self.mailbox_keeper {
                keeper.handle(&request, peer, self.identity.keypair(), now)
            } else {
                MailboxResponse::new(
                    &request,
                    ResponseBody::Rejected {
                        code: RejectCode::Disabled,
                    },
                    self.identity.keypair(),
                    now,
                )
            };
            if let Ok(response) = response {
                // Only fixed operation categories: no peer, record or payload
                // data. A ready receipt follows the keeper's durable commit;
                // this event does not claim delivery of the response.
                let durable_response = match &response.body {
                    ResponseBody::Stored { .. } => Some("stored"),
                    ResponseBody::AlreadyStored { .. } => Some("already_stored"),
                    ResponseBody::AckStored { .. } => Some("ack_stored"),
                    _ => None,
                };
                if let Some(response_kind) = durable_response {
                    tracing::trace!(
                        target: "me55::mailbox",
                        response_kind,
                        "durable keeper response ready"
                    );
                }
                let _ = swarm
                    .behaviour_mut()
                    .mailbox
                    .send_response(channel, response);
            }
        }
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use crate::crypto::keyring::DekSource;
    use crate::network::TransportPolicy;
    use libp2p::multiaddr::Protocol;

    fn wss(peer: PeerId, host: &str, port: u16) -> String {
        Multiaddr::empty()
            .with(Protocol::Dns4(host.into()))
            .with(Protocol::Tcp(port))
            .with(Protocol::Wss("/me55/transport/v1".into()))
            .with(Protocol::P2p(peer))
            .to_string()
    }

    async fn isolated_node() -> (tempfile::TempDir, P2PNode) {
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: directory.path().into(),
            use_default_bootstraps: false,
            disable_mdns: true,
            transport_policy: TransportPolicy::HttpsOnly,
            ..Config::default()
        };
        let lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let node = P2PNode::new(
            config,
            Identity::generate(),
            [0; 32],
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        (directory, node)
    }

    #[tokio::test]
    async fn multiple_mailbox_routes_preserve_one_replica_identity() {
        let (_directory, mut node) = isolated_node().await;
        let peer = PeerId::random();
        let first = wss(peer, "primary.example.test", 443);
        let second = wss(peer, "standby.example.test", 443);
        // Selected discovery routes may differ from the original config;
        // the original raw route must not override verified WSS selection.
        node.config.mailbox_keepers = vec![format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")];
        node.mailbox_routes = vec![
            first.clone(),
            second.clone(),
            first,
            wss(node.peer_id(), "self.example.test", 443),
        ];
        let routes = node.trusted_mailbox_routes().unwrap();
        assert_eq!(routes.len(), 2);
        assert!(routes.iter().all(|(identity, address)| {
            *identity == peer && !address.iter().any(|part| matches!(part, Protocol::P2p(_)))
        }));
        assert_eq!(
            routes[1].1.clone().with(Protocol::P2p(peer)).to_string(),
            second
        );
        assert_eq!(
            node.trusted_mailbox_peers().unwrap(),
            vec![routes[0].clone()]
        );
    }

    #[tokio::test]
    async fn mailbox_route_and_identity_limits_and_strict_policy_fail_closed() {
        let (_directory, mut node) = isolated_node().await;
        let peers: Vec<_> = (0..8).map(|_| PeerId::random()).collect();
        node.mailbox_routes = peers
            .iter()
            .flat_map(|peer| {
                [
                    wss(*peer, "primary.example.test", 443),
                    wss(*peer, "standby.example.test", 443),
                ]
            })
            .collect();
        assert_eq!(node.trusted_mailbox_routes().unwrap().len(), 16);
        assert_eq!(node.trusted_mailbox_peers().unwrap().len(), 8);
        node.mailbox_routes.push(node.mailbox_routes[0].clone());
        assert!(node.trusted_mailbox_routes().is_err());
        node.mailbox_routes = (0..9)
            .map(|_| wss(PeerId::random(), "primary.example.test", 443))
            .collect();
        assert!(node.trusted_mailbox_routes().is_err());
        let peer = peers[0];
        for invalid in [
            format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}"),
            format!("/dns4/primary.example.test/tcp/443/ws/p2p/{peer}"),
            format!("/ip4/127.0.0.1/tcp/443/wss/p2p/{peer}"),
            wss(peer, "primary.example.test", 8443),
            format!(
                "{}/p2p-circuit/p2p/{peer}",
                wss(peer, "primary.example.test", 443)
            ),
        ] {
            node.mailbox_routes = vec![wss(peer, "valid.example.test", 443), invalid];
            assert!(node.trusted_mailbox_routes().is_err());
            assert!(
                node.trusted_mailbox_peers().is_err(),
                "invalid secondary route cannot be hidden by identity dedup"
            );
        }
        node.mailbox_routes = vec![wss(peer, "localhost", 8443)];
        node.config.https_lab_ports = true;
        assert_eq!(node.trusted_mailbox_routes().unwrap().len(), 1);
        node.config.https_lab_ports = false;
        node.config.transport_policy = TransportPolicy::Legacy;
        node.mailbox_routes = vec![format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")];
        assert_eq!(node.trusted_mailbox_peers().unwrap().len(), 1);
    }
}
