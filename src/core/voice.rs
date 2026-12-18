//! Voice delivery: which part goes to whom, when and by which route. The store
//! keeps every fact; losing this state (a restart) only loses pauses.
use super::mailbox_v2::{MailboxWork, PendingRpc};
use super::*;
use crate::core::voice_api::{
    VoiceBlob, VoiceChat, VoiceDeliveryDto, VoiceDeliveryState, VoiceSend,
};
use crate::core::voice_pacing::{
    random_pause, route, CircuitBudget, Link, Pacer, PartState, Route, Step,
    KEEPER_REQUEST_INTERVAL, VOICE,
};
use crate::network::{RejectionReason, VoiceWire};
use crate::protocol::mailbox::{
    DropLocator, MailboxRequest, RejectCode, RequestBody, ResponseBody,
};
use crate::protocol::voice as wire;
use crate::storage::{ReceiveState, VoiceCommit, VoicePartRow, VoiceReceived, VoiceTarget};
use libp2p::swarm::ConnectionId;
use std::time::Instant;

const LIFETIME_SECS: i64 = 7 * 24 * 3600;
const IDLE_ROUND: Duration = Duration::from_secs(5);
const SOON: Duration = Duration::from_secs(1);
/// Recipients that get a part over a connection at the same moment.
const MAX_LIVE: usize = 4;
/// A part that a keeper has held this long without a confirmation is offered
/// again to a recipient we are connected to.
const STALE_AFTER_SECS: i64 = 600;
/// Refusals in a row after which a recording gives way to the next one.
const MAX_REFUSALS: u8 = 3;
const HOLD: Duration = Duration::from_secs(300);
/// Downloaded parts applied in one round without touching the network.
const LOCAL_PARTS: usize = 4;

/// Sending state of one recipient: one recording, one part at a time.
struct Lane {
    file_id: i64,
    pacer: Pacer,
    /// Earliest start of the next recording.
    hold: Instant,
    refusals: u8,
    /// Keeper attempts that failed; picks the next keeper to try.
    failures: usize,
}

struct LivePart {
    peer: PeerId,
    part: VoicePartRow,
}

enum KeeperOp {
    /// First copy of a part: advances the lane.
    Store,
    Replicate,
    AskAck,
}

/// One request to a keeper on behalf of a voice part.
pub(super) struct VoiceRpc {
    peer: PeerId,
    part: VoicePartRow,
    job_id: i64,
    op: KeeperOp,
}

struct KeeperPause {
    until: Instant,
    failures: u32,
    /// Only this kind of record is refused; another one may fit.
    quota: bool,
}

pub(super) struct VoiceRuntime {
    lanes: HashMap<PeerId, Lane>,
    live: HashMap<request_response::OutboundRequestId, LivePart>,
    /// Recordings that were refused several times in a row.
    held: HashMap<(PeerId, i64), Instant>,
    circuits: HashMap<ConnectionId, (PeerId, CircuitBudget, Instant)>,
    /// What connected peers announced, also before they become contacts.
    supports: HashMap<PeerId, bool>,
    keepers: HashMap<PeerId, KeeperPause>,
    /// Last state shown to the interface. `None` until the first round.
    reported: Option<HashMap<i64, VoiceDeliveryDto>>,
    keeper_next: Instant,
    fetch_next: Instant,
    turn: u32,
    wake: Instant,
}

impl VoiceRuntime {
    pub(super) fn new() -> Self {
        let now = Instant::now();
        Self {
            lanes: HashMap::new(),
            live: HashMap::new(),
            held: HashMap::new(),
            circuits: HashMap::new(),
            supports: HashMap::new(),
            keepers: HashMap::new(),
            reported: None,
            keeper_next: now,
            fetch_next: now,
            turn: 0,
            wake: now,
        }
    }
    pub(super) fn wake(&self) -> Instant {
        self.wake
    }
    pub(super) fn wake_now(&mut self) {
        self.wake = Instant::now();
    }
    fn wake_at(&mut self, at: Instant) {
        self.wake = self.wake.min(at);
    }

    pub(super) fn connection_open(&mut self, id: ConnectionId, peer: PeerId, relayed: bool) {
        if relayed {
            let budget = CircuitBudget::default();
            self.circuits.insert(id, (peer, budget, Instant::now()));
        }
        // A new connection ends the pauses that an unreachable peer caused.
        if !matches!(
            self.lanes.get(&peer).map(|l| l.pacer.poll(Instant::now())),
            Some(Step::InFlight(_))
        ) {
            self.lanes.remove(&peer);
        }
        self.held.retain(|(held, _), _| *held != peer);
        self.wake_now();
    }
    pub(super) fn connection_closed(&mut self, id: ConnectionId) {
        self.circuits.remove(&id);
        self.wake_now();
    }
    /// Any message to or from `peer` spends the byte allowance of its circuits.
    /// libp2p does not tell which connection carries a request, so all pay.
    pub(super) fn charge(&mut self, peer: &PeerId, wire_len: usize) {
        for (owner, budget, _) in self.circuits.values_mut() {
            if owner == peer {
                budget.charge(wire_len + wire_len / 200 + 1024);
            }
        }
    }
    /// The tightest circuit to `peer`, if one of its connections is relayed.
    fn link(&self, peer: &PeerId, connected: bool, now: Instant) -> Link<'_> {
        if !connected {
            return Link::Offline;
        }
        self.circuits
            .values()
            .filter(|(owner, _, _)| owner == peer)
            .map(|(_, budget, opened)| (budget, now.duration_since(*opened)))
            .min_by_key(|(budget, age)| budget.available(*age, &VOICE))
            .map_or(Link::Direct, |(budget, age)| Link::Circuit { budget, age })
    }

    /// The part to send now, if the pauses of this recipient allow one.
    fn next_part(
        &mut self,
        peer: PeerId,
        file_id: i64,
        parts: Vec<PartState>,
        now: Instant,
    ) -> Option<u16> {
        let lane = self.lanes.entry(peer).or_insert_with(|| Lane {
            file_id,
            pacer: Pacer::resume(parts.clone(), now),
            hold: now,
            refusals: 0,
            failures: 0,
        });
        let step = lane.pacer.poll(now);
        if let Step::InFlight(_) = step {
            return None;
        }
        // Progress made elsewhere, another recording, or bytes encrypted anew.
        let current = lane.file_id == file_id
            && lane.pacer.parts().len() == parts.len()
            && lane.pacer.parts().iter().zip(&parts).all(|(old, new)| {
                old.confirmed == new.confirmed && (old.digest.is_none() || old.digest == new.digest)
            });
        if !current {
            let paused = match step {
                Step::Wait(pause) => now + pause,
                _ => now,
            };
            if lane.file_id != file_id {
                lane.refusals = 0;
            }
            lane.file_id = file_id;
            lane.pacer = Pacer::resume(parts, paused.max(lane.hold));
        }
        match lane.pacer.poll(now) {
            Step::Send(index) => Some(index as u16),
            Step::Wait(pause) => {
                self.wake_at(now + pause);
                None
            }
            Step::InFlight(_) | Step::Done => None,
        }
    }

    fn part_confirmed(&mut self, peer: PeerId, part: &VoicePartRow) {
        let now = Instant::now();
        if let Some(lane) = self.lanes.get_mut(&peer) {
            if lane.file_id == part.file_id {
                let rng = &mut rand::thread_rng();
                lane.pacer.confirmed(part.index.into(), now, rng);
                lane.hold = now + random_pause(rng);
                lane.refusals = 0;
                lane.failures = 0;
            }
        }
        self.wake_now();
    }
    fn part_failed(&mut self, peer: PeerId, part: &VoicePartRow) {
        if let Some(lane) = self.lanes.get_mut(&peer) {
            if lane.file_id == part.file_id {
                lane.pacer
                    .failed(part.index.into(), Instant::now(), &mut rand::thread_rng());
                lane.failures = lane.failures.wrapping_add(1);
            }
        }
        self.wake_now();
    }
    /// The recipient answered but could not take the part. Returns true when it
    /// has done so several times in a row.
    fn part_refused(&mut self, peer: PeerId, part: &VoicePartRow) -> bool {
        let Some(lane) = self.lanes.get_mut(&peer) else {
            return false;
        };
        if lane.file_id != part.file_id {
            return false;
        }
        lane.refusals = lane.refusals.saturating_add(1);
        lane.refusals >= MAX_REFUSALS
    }
    fn hold(&mut self, peer: PeerId, file_id: i64) {
        let now = Instant::now();
        self.held.insert((peer, file_id), now + HOLD);
        if let Some(lane) = self.lanes.get_mut(&peer) {
            lane.refusals = 0;
        }
    }

    fn keeper_ready(&self, keeper: &PeerId, now: Instant, quota_matters: bool) -> bool {
        self.keepers
            .get(keeper)
            .is_none_or(|pause| pause.until <= now || (pause.quota && !quota_matters))
    }
    fn keeper_failed(&mut self, keeper: PeerId, quota: bool) {
        let now = Instant::now();
        let pause = self.keepers.entry(keeper).or_insert(KeeperPause {
            until: now,
            failures: 0,
            quota,
        });
        let delay = Duration::from_secs((5u64 << pause.failures.min(6)).min(300));
        pause.failures = pause.failures.saturating_add(1);
        pause.quota = quota;
        pause.until = now + delay;
    }
}

/// One recording for one recipient, ready for its next part.
struct Choice {
    target: VoiceTarget,
    live: bool,
    parts: Vec<PartState>,
}

impl P2PNode {
    pub(super) fn voice_enabled(&self) -> bool {
        !self.config.voice_lab_disabled
    }
    fn voice_store(&self) -> Result<&MessageStore> {
        self.message_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Message store unavailable"))
    }

    /// Envelope and payload of a received message of either format.
    pub(super) fn open_incoming(
        &self,
        bytes: &[u8],
    ) -> Result<(ProtocolMessage, EncryptedPayload)> {
        if self.voice_enabled() {
            return wire::open_wire(bytes);
        }
        let envelope = ProtocolMessage::from_bytes(bytes)?;
        let payload = EncryptedPayload::from_bytes(&envelope.payload)?;
        Ok((envelope, payload))
    }

    // ----------------------------------------------------------- commands

    /// The answer follows the local commit. Encryption for the network and all
    /// network work happen later, in [`Self::run_voice`].
    pub(super) fn send_voice_stored(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        send: VoiceSend,
    ) -> Result<i64> {
        anyhow::ensure!(self.voice_enabled(), "Голосовые сообщения отключены");
        let me = self.peer_id().to_bytes();
        let expires_at = unix_seconds_now() + LIFETIME_SECS;
        let store = self.voice_store()?;
        let (history, created) = store.voice_queue(&me, &send, expires_at)?;
        if created {
            let peers = match send.chat {
                VoiceChat::Direct(peer) => vec![peer],
                VoiceChat::Group(group) => store
                    .group_members(&group)?
                    .iter()
                    .filter(|member| **member != me)
                    .filter_map(|member| PeerId::from_bytes(member).ok())
                    .collect(),
            };
            for peer in peers {
                if let Some(supported) = self.voice.supports.get(&peer).copied() {
                    self.note_voice_support(swarm, peer, supported);
                }
                if swarm.is_connected(&peer) {
                    // A stub for an old client is an ordinary text.
                    self.drain_outbox_for(swarm, peer);
                } else {
                    self.dial_via_relay(swarm, peer);
                }
            }
            self.bump_ui_revision();
        }
        self.voice.wake_now();
        Ok(history)
    }

    pub(super) fn query_voice_blob(&self, voice_id: i64) -> Result<VoiceBlob> {
        self.voice_store()?.voice_blob(voice_id)
    }

    pub(super) fn retry_voice(&mut self, voice_id: i64) -> Result<()> {
        self.voice_store()?.voice_retry(voice_id)?;
        self.voice.held.retain(|(_, file), _| *file != voice_id);
        self.voice.wake_now();
        Ok(())
    }

    // --------------------------------------------------------- capability

    /// `supported` comes from an authenticated Identify, or from a stream that
    /// the peer refused because it does not know the protocol.
    pub(super) fn note_voice_support(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        supported: bool,
    ) {
        if !self.voice_enabled() {
            return;
        }
        if self.voice.supports.len() >= 4096 {
            self.voice.supports.clear();
        }
        self.voice.supports.insert(peer, supported);
        let bytes = peer.to_bytes();
        let changed = self.voice_store().and_then(|store| {
            Ok(store.voice_concerns(&bytes)? && store.voice_set_capability(&bytes, supported)?)
        });
        match changed {
            Ok(true) if !supported => self.drain_outbox_for(swarm, peer),
            Ok(_) => {}
            Err(e) => warn!("Cannot record voice support of {}: {}", peer, e),
        }
        self.voice.wake_now();
    }

    // ---------------------------------------------------------- scheduler

    /// One round of the voice timer. It only starts work that is due now and
    /// sets the time of the next round.
    pub(super) fn run_voice(&mut self, swarm: &mut Swarm<Behaviour>) {
        let now = Instant::now();
        self.voice.wake = now + IDLE_ROUND;
        if !self.voice_enabled() {
            return;
        }
        self.voice.held.retain(|_, until| *until > now);
        if let Err(e) = self.voice_round(swarm, now) {
            warn!("Voice delivery round failed: {}", e);
        }
        if let Err(e) = self.voice_fetch_round(swarm, now) {
            warn!("Voice download round failed: {}", e);
        }
        if let Err(e) = self.report_voice_changes() {
            warn!("Cannot read voice delivery state: {}", e);
        }
        // Never spin, whatever the steps above asked for.
        self.voice.wake = self.voice.wake.max(now + Duration::from_millis(20));
    }

    fn voice_round(&mut self, swarm: &mut Swarm<Behaviour>, now: Instant) -> Result<()> {
        let unix = unix_seconds_now();
        let keepers = self.trusted_mailbox_peers().unwrap_or_default();
        let store = self.voice_store()?;
        store.voice_reset_stale()?;
        let mut peers: Vec<(PeerId, Vec<VoiceTarget>)> = Vec::new();
        for target in store.voice_due_targets(unix, unix - STALE_AFTER_SECS)? {
            let Ok(peer) = PeerId::from_bytes(&target.peer) else {
                continue;
            };
            match peers.iter_mut().find(|(known, _)| *known == peer) {
                Some((_, targets)) => targets.push(target),
                None => peers.push((peer, vec![target])),
            }
        }
        let mut openings = HashMap::new();
        for peer in swarm.connected_peers() {
            if let Some(part) = store.voice_pending_hello(&peer.to_bytes())? {
                openings.insert(*peer, part);
                if !peers.iter().any(|(known, _)| known == peer) {
                    peers.push((*peer, Vec::new()));
                }
            }
        }
        let mut uploads = Vec::new();
        for (peer, targets) in peers {
            if let Some(part) = openings.get(&peer) {
                // Without this part the peer can open none of the others.
                if let Err(e) = self.resend_opening(swarm, peer, part, now) {
                    warn!("Cannot resend a session opening to {}: {}", peer, e);
                }
                continue;
            }
            match self.choose_voice(swarm, peer, targets, !keepers.is_empty(), now) {
                Ok(Some(choice)) => {
                    let file_id = choice.target.file_id;
                    let parts = choice.parts.clone();
                    if choice.live && self.voice.live.len() >= MAX_LIVE {
                        continue;
                    }
                    let Some(index) = self.voice.next_part(peer, file_id, parts, now) else {
                        continue;
                    };
                    if !choice.live {
                        uploads.push((peer, choice.target, index));
                    } else if let Err(e) = self.send_live(swarm, peer, &choice.target, index, now) {
                        warn!("Cannot send a voice part to {}: {}", peer, e);
                    }
                }
                Ok(None) => {}
                Err(e) => warn!("Cannot plan voice for {}: {}", peer, e),
            }
        }
        self.voice_keeper_round(swarm, uploads, &keepers, now)
    }

    /// The first recording of this recipient that can move on, and its route.
    fn choose_voice(
        &mut self,
        swarm: &Swarm<Behaviour>,
        peer: PeerId,
        targets: Vec<VoiceTarget>,
        have_keepers: bool,
        now: Instant,
    ) -> Result<Option<Choice>> {
        let connected = swarm.is_connected(&peer);
        let me = self.peer_id().to_bytes();
        if self.voice_store()?.voice_text_waiting(&peer.to_bytes())? {
            if connected {
                self.voice.wake_at(now + SOON);
            }
            return Ok(None);
        }
        for target in targets {
            if self.voice.held.contains_key(&(peer, target.file_id)) {
                continue;
            }
            let store = self.voice_store()?;
            if let Some(group) = &target.group {
                if !store.voice_are_members(group, &me, &target.peer)? {
                    store.voice_fail(target.file_id, &target.peer, "membership_changed")?;
                    continue;
                }
            }
            let handed_over = target.acked | target.stored;
            let unsent: Vec<_> = VOICE
                .split(target.info.file_len as usize)?
                .into_iter()
                .filter(|part| handed_over & (1 << part.index) == 0)
                .collect();
            let live = match route(&VOICE, &unsent, self.voice.link(&peer, connected, now)) {
                Route::Live => true,
                Route::Keeper if have_keepers => false,
                // Nobody to leave it with: a circuit that closes at its limit
                // is opened again, part by part.
                Route::Keeper if connected => true,
                Route::Keeper => continue,
            };
            let done = if live {
                target.acked | (target.stored & !target.stale)
            } else {
                handed_over
            };
            let total = target.info.total();
            if (0..total).all(|index| done & (1 << index) != 0) {
                continue;
            }
            if let Some(group) = &target.group {
                if !store.voice_group_ready(group, &target.peer, live)? {
                    if live {
                        self.voice.wake_at(now + SOON);
                    }
                    continue;
                }
            }
            let parts = (0..total)
                .map(|index| {
                    Ok(PartState {
                        digest: store.voice_part_digest(&target, index)?,
                        confirmed: done & (1 << index) != 0,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            return Ok(Some(Choice {
                target,
                live,
                parts,
            }));
        }
        Ok(None)
    }

    /// Prepared bytes of a part. They are made once and then only repeated,
    /// unless the session or policy they were made for is gone.
    fn voice_wire(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        target: &VoiceTarget,
        index: u16,
    ) -> Result<Option<(VoicePartRow, Vec<u8>)>> {
        let me = self.peer_id().to_bytes();
        let store = self.voice_store()?;
        let row = store.voice_enqueue_part(target, index, &me, self.identity.keypair())?;
        let (content, prepared) = store.voice_outbox_content(row.outbox_id)?;
        if prepared {
            let suite = store.outbox_suite_for_wire(row.outbox_id, &content)?;
            if self.check_session_suite(peer, suite).is_ok() {
                return Ok(Some((row, content)));
            }
            self.voice_store()?.voice_reset_part(row.outbox_id)?;
            self.voice.wake_at(Instant::now() + SOON);
            return Ok(None);
        }
        store.voice_rearm(row.outbox_id)?;
        if let Some(wire) = self.prepare_queued_dm(swarm, peer, row.outbox_id, &content) {
            return Ok(Some((row, wire)));
        }
        // Waiting for keys is not a failure; a policy that forbids sending is.
        let store = self.voice_store()?;
        if let Some(row) = store.delivery_for_outbox(row.outbox_id)? {
            if row.state == crate::storage::DeliveryState::Failed {
                let code = row.error_code.as_deref().unwrap_or("prepare_failed");
                store.voice_fail(target.file_id, &target.peer, code)?;
            }
        }
        Ok(None)
    }

    fn begin_part(&mut self, peer: PeerId, index: u16, wire: &[u8], now: Instant) -> bool {
        let begun = self
            .voice
            .lanes
            .get_mut(&peer)
            .is_some_and(|lane| lane.pacer.begin(index.into(), wire, now).is_ok());
        if !begun {
            self.voice.lanes.remove(&peer);
            self.voice.wake_at(now + SOON);
        }
        begun
    }

    fn send_live(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        target: &VoiceTarget,
        index: u16,
        now: Instant,
    ) -> Result<()> {
        if let Some((part, wire)) = self.voice_wire(swarm, peer, target, index)? {
            self.transmit(swarm, peer, part, wire, now);
        }
        Ok(())
    }

    fn transmit(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        part: VoicePartRow,
        wire: Vec<u8>,
        now: Instant,
    ) {
        let Some(protocol) = swarm.behaviour_mut().voice.as_mut() else {
            return;
        };
        if !self.begin_part(peer, part.index, &wire, now) {
            return;
        }
        self.voice.charge(&peer, wire.len());
        let request = protocol.send_request(&peer, VoiceWire(wire));
        self.voice.live.insert(request, LivePart { peer, part });
    }

    /// Repeat the part that carries a session opening, also if a keeper has it.
    fn resend_opening(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        part: &VoicePartRow,
        now: Instant,
    ) -> Result<()> {
        let (wire, prepared) = self.voice_store()?.voice_outbox_content(part.outbox_id)?;
        if !prepared || self.voice.live.len() >= MAX_LIVE {
            return Ok(());
        }
        let parts = (0..=part.index)
            .map(|index| PartState {
                digest: None,
                confirmed: index != part.index,
            })
            .collect();
        if self
            .voice
            .next_part(peer, part.file_id, parts, now)
            .is_some()
        {
            self.transmit(swarm, peer, part.clone(), wire, now);
        }
        Ok(())
    }

    // ------------------------------------------------------------- answers

    pub(super) fn handle_voice_event(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        event: request_response::Event<VoiceWire, DirectMessageResponse>,
    ) {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    self.voice.charge(&peer, request.0.len());
                    let response = self.process_incoming_dm(swarm, peer, &request.0);
                    if let Some(protocol) = swarm.behaviour_mut().voice.as_mut() {
                        let _ = protocol.send_response(channel, response);
                    }
                    self.voice.wake_now();
                }
                request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    if let Some(sent) = self.voice.live.remove(&request_id) {
                        if let Err(e) = self.live_answer(&sent, response) {
                            warn!("Cannot commit a voice answer from {}: {}", peer, e);
                        }
                    }
                }
            },
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                warn!("Voice part to {} failed: {:?}", peer, error);
                if let Some(sent) = self.voice.live.remove(&request_id) {
                    self.voice.part_failed(sent.peer, &sent.part);
                }
                if matches!(
                    error,
                    request_response::OutboundFailure::UnsupportedProtocols
                ) {
                    self.note_voice_support(swarm, peer, false);
                }
            }
            request_response::Event::InboundFailure { peer, error, .. } => {
                debug!("Voice part from {} failed: {:?}", peer, error);
            }
            request_response::Event::ResponseSent { .. } => {}
        }
    }

    fn live_answer(&mut self, sent: &LivePart, response: DirectMessageResponse) -> Result<()> {
        let LivePart { peer, part } = sent;
        let bytes = peer.to_bytes();
        let reason = match response {
            DirectMessageResponse::Applied => {
                let stored = self.voice_store()?.acknowledge_outbox_dm(part.outbox_id);
                match stored {
                    Ok(()) => self.voice.part_confirmed(*peer, part),
                    Err(_) => self.voice.part_failed(*peer, part),
                }
                return stored;
            }
            DirectMessageResponse::Deferred { .. } => RejectionReason::RetryLater,
            DirectMessageResponse::Rejected { reason } => reason,
        };
        let repeated = self.voice.part_refused(*peer, part);
        self.voice.part_failed(*peer, part);
        match reason {
            RejectionReason::RetryLater | RejectionReason::Expired => {
                if repeated {
                    self.voice.hold(*peer, part.file_id);
                }
                Ok(())
            }
            // The roster or key change may still be on its way to one of us.
            RejectionReason::NotAuthorized if !repeated => {
                self.voice_store()?.voice_reset_stale().map(|_| ())
            }
            reason => self.voice_store()?.voice_rejected(part, &bytes, reason),
        }
    }

    // ------------------------------------------------------------- keepers

    /// At most one voice request to any keeper at a time, with a pause after
    /// each: first copies, then further copies, then questions about receipts.
    fn voice_keeper_round(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        uploads: Vec<(PeerId, VoiceTarget, u16)>,
        keepers: &[(PeerId, Multiaddr)],
        now: Instant,
    ) -> Result<()> {
        if keepers.is_empty()
            || self
                .inflight_mailbox
                .values()
                .any(|rpc| matches!(rpc.work, MailboxWork::Voice(_)))
        {
            return Ok(());
        }
        if now < self.voice.keeper_next {
            self.voice.wake_at(self.voice.keeper_next);
            return Ok(());
        }
        // A long queue of uploads must not silence the receipts for good.
        if self.voice.turn % 4 == 3 && self.ask_voice_ack(swarm, keepers, now)? {
            self.voice.turn += 1;
            return Ok(());
        }
        let sent = self.replicate_voice(swarm, keepers, now)?
            || self.upload_voice(swarm, uploads, keepers, now)
            || self.ask_voice_ack(swarm, keepers, now)?;
        if sent {
            self.voice.turn = self.voice.turn.wrapping_add(1);
        }
        Ok(())
    }

    fn voice_rpc(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        (keeper, address): &(PeerId, Multiaddr),
        body: RequestBody,
        rpc: VoiceRpc,
    ) -> Result<()> {
        let request = MailboxRequest::new(
            keeper.to_bytes(),
            body,
            self.identity.keypair(),
            unix_seconds_now(),
        )?;
        swarm.add_peer_address(*keeper, address.clone());
        let id = swarm
            .behaviour_mut()
            .mailbox
            .send_request(keeper, request.clone());
        let work = MailboxWork::Voice(rpc);
        self.inflight_mailbox
            .insert(id, PendingRpc { request, work });
        Ok(())
    }

    fn replicate_voice(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        keepers: &[(PeerId, Multiaddr)],
        now: Instant,
    ) -> Result<bool> {
        let unix = unix_seconds_now();
        for keeper in keepers {
            if !self.voice.keeper_ready(&keeper.0, now, true) || !self.mailbox_capacity(keeper.0) {
                continue;
            }
            let store = self.voice_store()?;
            let Some(stored) = store.voice_missing_replica(&keeper.0.to_bytes(), unix)? else {
                continue;
            };
            let job = store.mailbox_signed_job(stored.job_id, self.identity.keypair(), unix)?;
            let rpc = VoiceRpc {
                peer: PeerId::from_bytes(&job.record.recipient)?,
                part: stored.part,
                job_id: stored.job_id,
                op: KeeperOp::Replicate,
            };
            let record = job.record;
            self.voice_rpc(swarm, keeper, RequestBody::Put { record }, rpc)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn upload_voice(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        uploads: Vec<(PeerId, VoiceTarget, u16)>,
        keepers: &[(PeerId, Multiaddr)],
        now: Instant,
    ) -> bool {
        let ready: Vec<_> = keepers
            .iter()
            .filter(|(k, _)| self.voice.keeper_ready(k, now, false) && self.mailbox_capacity(*k))
            .collect();
        if ready.is_empty() {
            return false;
        }
        for (peer, target, index) in uploads {
            let failures = self.voice.lanes.get(&peer).map_or(0, |lane| lane.failures);
            let keeper = ready[failures % ready.len()];
            match self.upload_part(swarm, peer, &target, index, keeper, now) {
                Ok(true) => return true,
                Ok(false) => {}
                Err(e) => warn!("Cannot leave a voice part for {}: {}", peer, e),
            }
        }
        false
    }

    fn upload_part(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        target: &VoiceTarget,
        index: u16,
        keeper: &(PeerId, Multiaddr),
        now: Instant,
    ) -> Result<bool> {
        let Some((part, wire)) = self.voice_wire(swarm, peer, target, index)? else {
            return Ok(false);
        };
        if !self.begin_part(peer, index, &wire, now) {
            return Ok(false);
        }
        let sent = (|| {
            let job = self.voice_store()?.voice_mailbox_job(
                part.outbox_id,
                &wire,
                self.identity.keypair(),
                unix_seconds_now(),
            )?;
            let rpc = VoiceRpc {
                peer,
                part: part.clone(),
                job_id: job.id,
                op: KeeperOp::Store,
            };
            let record = job.record;
            self.voice_rpc(swarm, keeper, RequestBody::Put { record }, rpc)
        })();
        if sent.is_err() {
            self.voice.part_failed(peer, &part);
        }
        sent.map(|()| true)
    }

    fn ask_voice_ack(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        keepers: &[(PeerId, Multiaddr)],
        now: Instant,
    ) -> Result<bool> {
        let unix = unix_seconds_now();
        let store = self.voice_store()?;
        let Some(stored) = store.voice_next_poll(unix)? else {
            return Ok(false);
        };
        let mut holders = Vec::new();
        for keeper in keepers {
            if self.voice.keeper_ready(&keeper.0, now, false)
                && self.mailbox_capacity(keeper.0)
                && store.mailbox_replica_exists(stored.job_id, &keeper.0.to_bytes(), unix)?
            {
                holders.push(keeper);
            }
        }
        // Also moves the next question further away.
        let Some(attempt) = store.mailbox_begin_attempt(stored.job_id, unix)? else {
            return Ok(false);
        };
        if holders.is_empty() {
            return Ok(false);
        }
        let keeper = holders[attempt as usize % holders.len()];
        let job = store.mailbox_signed_job(stored.job_id, self.identity.keypair(), unix)?;
        let locator = DropLocator::for_record(&job.record);
        let rpc = VoiceRpc {
            peer: PeerId::from_bytes(&job.record.recipient)?,
            part: stored.part,
            job_id: stored.job_id,
            op: KeeperOp::AskAck,
        };
        self.voice_rpc(swarm, keeper, RequestBody::GetAck { locator }, rpc)?;
        Ok(true)
    }

    /// `None`: no valid answer (lost connection, timeout, bad signature).
    pub(super) fn voice_keeper_answer(
        &mut self,
        keeper: PeerId,
        rpc: VoiceRpc,
        body: Option<ResponseBody>,
    ) {
        let unix = unix_seconds_now();
        self.voice.keeper_next = Instant::now() + random_pause(&mut rand::thread_rng());
        let mut refused = None;
        let result = self.voice_store().and_then(|store| match (&rpc.op, body) {
            (
                KeeperOp::Store | KeeperOp::Replicate,
                Some(ResponseBody::Stored { receipt } | ResponseBody::AlreadyStored { receipt }),
            ) => {
                store.mailbox_record_replica(rpc.job_id, &receipt, &keeper.to_bytes(), unix)?;
                store.voice_mark_stored(rpc.part.outbox_id, unix)
            }
            (KeeperOp::AskAck, Some(ResponseBody::Ack { ack })) => {
                store.mailbox_finish_sender(rpc.job_id, &ack)
            }
            (KeeperOp::AskAck, Some(ResponseBody::NotFound)) => Ok(()),
            (_, Some(ResponseBody::Rejected { code })) => {
                refused = Some(code == RejectCode::QuotaExceeded);
                anyhow::bail!("keeper refused: {code:?}")
            }
            _ => {
                refused = Some(false);
                anyhow::bail!("no valid keeper answer")
            }
        });
        match refused {
            Some(quota) => self.voice.keeper_failed(keeper, quota),
            None => {
                self.voice.keepers.remove(&keeper);
            }
        }
        match &result {
            Ok(()) if matches!(rpc.op, KeeperOp::Store) => {
                self.voice.part_confirmed(rpc.peer, &rpc.part)
            }
            Ok(()) => self.voice.wake_now(),
            Err(e) => {
                debug!("Voice request to keeper {} failed: {}", keeper, e);
                if matches!(rpc.op, KeeperOp::Store) {
                    self.voice.part_failed(rpc.peer, &rpc.part);
                }
                self.voice.wake_now();
            }
        }
    }

    // ------------------------------------------------------------ download

    /// Voice records wait apart from text ones and arrive one at a time.
    fn voice_fetch_round(&mut self, swarm: &mut Swarm<Behaviour>, now: Instant) -> Result<()> {
        if self
            .inflight_mailbox
            .values()
            .any(|rpc| matches!(rpc.work, MailboxWork::VoiceFetch(_)))
        {
            return Ok(());
        }
        if now < self.voice.fetch_next {
            self.voice.wake_at(self.voice.fetch_next);
            return Ok(());
        }
        let keepers = self.trusted_mailbox_peers().unwrap_or_default();
        let own = self.peer_id().to_bytes();
        let unix = unix_seconds_now();
        let tasks = self
            .voice_store()?
            .mailbox_due_fetches_of(&own, unix, 16, Some(true))?;
        let mut local = 0;
        for task in tasks {
            let Some((keeper, address)) = keepers
                .iter()
                .find(|(k, _)| k.to_bytes() == task.key.keeper)
            else {
                continue;
            };
            if let Some(record) = &task.record {
                if local < LOCAL_PARTS
                    && self.voice_store()?.mailbox_fetch_attempt(&task.key, unix)?
                {
                    local += 1;
                    self.apply_mailbox_record(swarm, &task.key, record);
                }
                continue;
            }
            if !self.mailbox_capacity(*keeper)
                || !self.voice_store()?.voice_fetch_room(&task.entry.sender)?
                || !self.voice_store()?.mailbox_fetch_attempt(&task.key, unix)?
            {
                continue;
            }
            let body = RequestBody::Get {
                locator: task.entry.locator(&own),
            };
            let work = MailboxWork::VoiceFetch(task.key);
            if self.send_mailbox_receive(swarm, *keeper, address.clone(), body, work) {
                break;
            }
        }
        if local > 0 {
            // Receipts of the applied parts, and room for the next ones.
            self.maintain_mailbox_receiver(swarm);
            self.voice.wake_at(now + SOON);
        }
        Ok(())
    }

    /// The keeper counts the receipt of every part as a request of its own, so
    /// the pause leaves room for it.
    pub(super) fn voice_fetch_finished(&mut self) {
        let pause = random_pause(&mut rand::thread_rng()).max(KEEPER_REQUEST_INTERVAL * 2);
        self.voice.fetch_next = Instant::now() + pause;
        self.voice.wake_at(self.voice.fetch_next);
    }

    // ------------------------------------------------------------- receive

    /// Commit one decrypted part. `candidate` replaces the live session only
    /// after the commit, exactly as for a text.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn commit_voice_part(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        payload: &EncryptedPayload,
        plaintext: &[u8],
        candidate: Option<RatchetState>,
        branch: Option<crate::crypto::ratchet::ReceiveOnlyChain>,
        keep: bool,
        otpk_id: Option<i64>,
        expires_at: i64,
    ) -> DirectMessageResponse {
        let commit = (|| -> Result<VoiceCommit> {
            let state = match (&branch, &candidate) {
                (Some(branch), _) => branch.to_json()?,
                (None, Some(session)) => session.to_json()?.into_bytes(),
                (None, None) => anyhow::bail!("no session for a voice part"),
            };
            self.voice_store()?.commit_received_voice(
                VoiceReceived {
                    sender: &peer.to_bytes(),
                    recipient: &self.peer_id().to_bytes(),
                    payload: &wire::receipt_payload(payload)?,
                    content: plaintext,
                    kind: payload.kind,
                    state: Some(if branch.is_some() {
                        ReceiveState::Branch(&state)
                    } else {
                        ReceiveState::Active(&state)
                    }),
                    otpk_id,
                    expires_at,
                },
                self.identity.keypair(),
            )
        })();
        match commit {
            Ok(VoiceCommit::Duplicate) => DirectMessageResponse::Applied,
            Ok(VoiceCommit::Stored { ready, group }) => {
                if let (true, Some(session)) = (keep, candidate) {
                    self.sessions.insert(peer, session);
                }
                self.voice.supports.insert(peer, true);
                if ready {
                    self.emit_gui(match group {
                        None => GuiEvent::DmReceived {
                            peer: peer.to_base58(),
                        },
                        Some(group) => GuiEvent::GroupMessageReceived {
                            group_id: hex::encode(group),
                            sender: peer.to_base58(),
                        },
                    });
                }
                DirectMessageResponse::Applied
            }
            Ok(VoiceCommit::Busy) => {
                // The group key or roster may be missing; the store has noted it.
                self.maintain_group_recovery(swarm);
                DirectMessageResponse::rejected()
            }
            Ok(VoiceCommit::Invalid) => DirectMessageResponse::Rejected {
                reason: RejectionReason::InvalidContent,
            },
            Ok(VoiceCommit::NotAuthorized) => DirectMessageResponse::Rejected {
                reason: RejectionReason::NotAuthorized,
            },
            Err(e) => {
                warn!("Voice commit failed for {}: {}", peer, e);
                DirectMessageResponse::rejected()
            }
        }
    }

    // -------------------------------------------------------------- events

    /// Tell the interface about every change of a delivery, whatever caused it:
    /// a part, a keeper, a receipt, an error or the expiry.
    fn report_voice_changes(&mut self) -> Result<()> {
        let first = self.voice.reported.is_none();
        let mut known = self.voice.reported.take().unwrap_or_default();
        let mut changed = Vec::new();
        {
            let store = self.voice_store()?;
            let mut ids = store.voice_unfinished()?;
            ids.extend(known.keys().copied());
            ids.sort_unstable();
            ids.dedup();
            for id in ids {
                match store.voice_delivery_of(id)? {
                    Some(state) if known.get(&id) != Some(&state) => {
                        if state.state == VoiceDeliveryState::Acknowledged {
                            known.remove(&id);
                        } else {
                            known.insert(id, state);
                        }
                        changed.push(id);
                    }
                    Some(_) => {}
                    None => {
                        known.remove(&id);
                    }
                }
            }
        }
        self.voice.reported = Some(known);
        if first {
            return Ok(()); // The interface reads the initial state itself.
        }
        for id in changed {
            if let Some(progress) = self.voice_store()?.voice_progress(id)? {
                self.emit_gui(GuiEvent::VoiceProgress {
                    client_id: hex::encode(progress.client_id),
                    voice_id: id.to_string(),
                    sent_parts: progress.sent_parts,
                    total_parts: progress.total_parts,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "voice_tests.rs"]
mod tests;
