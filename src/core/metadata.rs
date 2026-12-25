//! R4: node side of `protocol::metadata`: who supports the new formats, and
//! publishing at keepers under a one-time alias. See `R4_ADR.md`.
use super::*;
use crate::protocol::mailbox::{
    DropLocator, MailboxRequest, MailboxResponse, RequestBody, ResponseBody,
};
use crate::protocol::metadata;
use crate::storage::OfflineJob;
use rand::Rng;

/// Connections of aliases open at once. Each is a TLS handshake of its own.
const MAX_ALIAS_RPC: usize = 4;
/// Dial, handshakes and one record on a slow uplink.
const ALIAS_DEADLINE: Duration = Duration::from_secs(60);

pub(super) struct AliasReply {
    keeper: PeerId,
    job: i64,
    body: Option<ResponseBody>,
}

/// Exchanges in flight and the way back into the event loop.
pub(super) struct AliasRpc {
    sent: mpsc::Sender<AliasReply>,
    pub(super) replies: mpsc::Receiver<AliasReply>,
    inflight: HashSet<(PeerId, i64)>,
}

impl Default for AliasRpc {
    fn default() -> Self {
        let (sent, replies) = mpsc::channel(MAX_ALIAS_RPC);
        Self {
            sent,
            replies,
            inflight: HashSet::new(),
        }
    }
}

type AliasSwarm = Swarm<crate::network::mailbox_codec::MailboxBehaviour>;

impl P2PNode {
    /// Whether an old format of a contact shows servers more than a new one would.
    pub(super) fn hides_sizes_or_authors(&self) -> bool {
        self.config.metadata.padding || self.config.metadata.sealed_mailbox
    }
    pub(super) fn accepts_metadata(&self) -> bool {
        self.config.metadata.accept
    }

    /// Next round of the queue timer, `None` keeps the exact period.
    pub(super) fn jittered_retry(&self) -> Option<Duration> {
        self.config
            .metadata
            .jitter
            .then(|| Duration::from_millis(rand::thread_rng().gen_range(3_000..=7_000)))
    }

    /// Seconds until a keeper is asked for new messages again. The queue timer
    /// adds up to 7 s on top.
    pub(super) fn mailbox_list_pause(&self) -> i64 {
        if self.config.metadata.jitter {
            rand::thread_rng().gen_range(8..=18)
        } else {
            15
        }
    }

    pub(super) fn peer_accepts_metadata(&self, peer: &PeerId) -> bool {
        self.accepts_metadata()
            && self.message_store.as_ref().is_some_and(|store| {
                matches!(store.metadata_support(&peer.to_bytes()), Ok(Some(true)))
            })
    }

    /// `at`: when the peer said so. A lost connection or a timeout never gets
    /// here, so a relay cannot make us forget.
    pub(super) fn note_metadata_support(&mut self, peer: PeerId, supported: bool, at: i64) {
        use crate::storage::SupportChange;
        if !self.accepts_metadata() {
            return;
        }
        let Some(store) = &self.message_store else {
            return;
        };
        match store.metadata_note_support(&peer.to_bytes(), supported, at) {
            Ok(SupportChange::None) => {}
            Ok(SupportChange::Learned) => info!("{} accepts protected metadata", peer),
            Ok(SupportChange::Withdrawn) => warn!(
                "DOWNGRADE: {} no longer accepts protected metadata, back to the old format",
                peer
            ),
            Err(e) => warn!("Cannot record metadata support of {}: {}", peer, e),
        }
    }

    /// A committed message proves support if its author signed the envelope.
    pub(super) fn note_metadata_proof(
        &mut self,
        envelope: &ProtocolMessage,
        payload: &EncryptedPayload,
    ) -> Result<()> {
        if !self.accepts_metadata()
            || !(payload.kind == metadata::KIND_PADDED || metadata::announced(&envelope.payload))
        {
            return Ok(());
        }
        let (author, signed) = self.verify_envelope_author(envelope)?;
        if signed {
            let at = envelope.timestamp.min(unix_seconds_now());
            self.note_metadata_support(author, true, at);
        }
        Ok(())
    }

    /// One exchange with every keeper over connections that belong to the alias
    /// of this message. Our own connection to the keeper is not involved.
    pub(super) fn send_alias_job(&mut self, job: &OfflineJob, peers: &[(PeerId, Multiaddr)]) {
        let now = unix_seconds_now();
        let Some(store) = &self.message_store else {
            return;
        };
        let ready: Vec<_> = peers
            .iter()
            .filter(|(peer, _)| !self.alias_rpc.inflight.contains(&(*peer, job.id)))
            .take(MAX_ALIAS_RPC.saturating_sub(self.alias_rpc.inflight.len()))
            .cloned()
            .collect();
        if ready.is_empty() {
            return;
        }
        let Ok(Some(round)) = store.mailbox_begin_alias_attempt(job.id, now) else {
            return;
        };
        for (keeper, address) in ready {
            // A stored record is sent again only now and then, in case the
            // keeper lost it: every copy costs a full upload.
            let body = match store.mailbox_replica_exists(job.id, &keeper.to_bytes(), now) {
                Ok(true) if round % 8 != 7 => RequestBody::GetAck {
                    locator: DropLocator::for_record(&job.record),
                },
                Ok(_) => RequestBody::Put {
                    record: job.record.clone(),
                },
                Err(_) => {
                    let _ = store.mailbox_job_error(job.id, "invalid_keeper_receipt", true);
                    continue;
                }
            };
            let prepared = store.mailbox_alias(&job.record.drop_id).and_then(|alias| {
                let request = MailboxRequest::new(keeper.to_bytes(), body, &alias, now)?;
                Ok((self.alias_swarm(&alias)?, request))
            });
            let (swarm, request) = match prepared {
                Ok(prepared) => prepared,
                Err(e) => {
                    warn!("Cannot open an alias connection: {}", e);
                    continue;
                }
            };
            self.alias_rpc.inflight.insert((keeper, job.id));
            let (sent, job) = (self.alias_rpc.sent.clone(), job.id);
            tokio::spawn(async move {
                let exchange = alias_exchange(swarm, keeper, address, request);
                let body = match tokio::time::timeout(ALIAS_DEADLINE, exchange).await {
                    Ok(Ok(response)) => Some(response.body),
                    Ok(Err(e)) => {
                        debug!("Alias exchange with keeper {} failed: {}", keeper, e);
                        None
                    }
                    Err(_) => None,
                };
                let _ = sent.send(AliasReply { keeper, job, body }).await;
            });
        }
    }

    pub(super) fn accept_alias_reply(&mut self, reply: AliasReply) {
        self.alias_rpc.inflight.remove(&(reply.keeper, reply.job));
        if let Some(body) = reply.body {
            self.commit_sender_answer(reply.keeper, reply.job, body);
        }
    }

    /// A client with the mailbox protocol only, on the transport of this node:
    /// same policy, origin authority and revocation guard, no Identify.
    fn alias_swarm(&self, alias: &libp2p::identity::Keypair) -> Result<AliasSwarm> {
        let config = || {
            libp2p::swarm::Config::with_tokio_executor()
                .with_idle_connection_timeout(Duration::from_secs(5))
        };
        #[cfg(feature = "https-transport")]
        if self.config.transport_policy.requires_wss() {
            use crate::network::https_transport as https;
            use libp2p::Transport as _;
            let tls = https::tls_client_with_lab_trust(&self.config.https_lab_trust_ders)?;
            let transport =
                https::build_wss_noise_yamux(alias, tls).map_err(anyhow::Error::from_boxed)?;
            let transport = https::GuardedTransport::new(
                transport,
                self.config.transport_policy,
                crate::network::admission::AdmitOpts {
                    allow_non_443: self.config.https_lab_ports,
                    privileged_ingress: false,
                },
            )
            .with_authority(self.https_authority.clone())
            .boxed();
            return Ok(Swarm::new(
                crate::network::bootstrap::revocation::guard_transport(transport),
                crate::network::mailbox_codec::behaviour(),
                alias.public().to_peer_id(),
                config(),
            ));
        }
        anyhow::ensure!(
            !self.config.transport_policy.requires_wss(),
            "the HTTPS transport is not built in"
        );
        anyhow::ensure!(
            self.config.obfs_key.is_none(),
            "aliases do not support the obfuscated transport"
        );
        let swarm = SwarmBuilder::with_existing_identity(alias.clone())
            .with_tokio()
            .with_other_transport(
                |kp| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
                    use libp2p::core::muxing::StreamMuxerBox;
                    use libp2p::core::upgrade::Version;
                    use libp2p::Transport as _;
                    let tcp = libp2p::tcp::tokio::Transport::new(
                        libp2p::tcp::Config::default().nodelay(true),
                    )
                    .upgrade(Version::V1Lazy)
                    .authenticate(noise::Config::new(kp)?)
                    .multiplex(yamux::Config::default())
                    .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
                    .boxed();
                    Ok(crate::network::bootstrap::revocation::guard_transport(tcp))
                },
            )?;
        #[cfg(target_os = "android")]
        let swarm = swarm.with_dns_config(
            libp2p::dns::ResolverConfig::cloudflare(),
            libp2p::dns::ResolverOpts::default(),
        );
        #[cfg(not(target_os = "android"))]
        let swarm = swarm.with_dns()?;
        Ok(swarm
            .with_behaviour(|_| crate::network::mailbox_codec::behaviour())?
            .with_swarm_config(|_| config())
            .build())
    }
}

/// Dial, one request, a verified answer. Dropping the swarm closes the connection.
async fn alias_exchange(
    mut swarm: AliasSwarm,
    keeper: PeerId,
    address: Multiaddr,
    request: MailboxRequest,
) -> Result<MailboxResponse> {
    use libp2p::swarm::SwarmEvent;
    swarm.add_peer_address(keeper, address);
    swarm.behaviour_mut().send_request(&keeper, request.clone());
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::Behaviour(request_response::Event::Message {
                peer,
                message: request_response::Message::Response { response, .. },
                ..
            }) => {
                response.verify(&request, &peer.to_bytes(), unix_seconds_now())?;
                return Ok(response);
            }
            SwarmEvent::Behaviour(request_response::Event::OutboundFailure { error, .. }) => {
                anyhow::bail!("{error}")
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "metadata_tests.rs"]
mod tests;
