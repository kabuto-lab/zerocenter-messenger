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
use crate::storage::{
    KeptOpening, ReceiveState, VoiceCommit, VoicePartRow, VoiceReceived, VoiceTarget,
};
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
/// Failed connections in a row after which parts go through a keeper, until
/// the peer connects anew.
const MAX_LIVE_FAILURES: usize = 3;
/// Requests a keeper grants at once; afterwards one per
/// [`KEEPER_REQUEST_INTERVAL`]. Voice leaves some of them to texts.
const KEEPER_BURST: f64 = 16.0;
const KEEPER_REQUESTS_FOR_TEXT: f64 = 6.0;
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
    live_failures: usize,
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
    wire_len: usize,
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
    /// Requests each keeper still grants us, as we count them.
    allowance: HashMap<PeerId, (f64, Instant)>,
    /// Session openings, by outbox row, that their recipient could not take
    /// several times. Texts do not wait for them any longer.
    refused_openings: HashSet<i64>,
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
            allowance: HashMap::new(),
            refused_openings: HashSet::new(),
        }
    }
    pub(super) fn opening_is_refused(&self, outbox_id: i64) -> bool {
        self.refused_openings.contains(&outbox_id)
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
        } else if let Some(lane) = self.lanes.get_mut(&peer) {
            lane.live_failures = 0;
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
            live_failures: 0,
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
    fn live_failed(&mut self, peer: PeerId, part: &VoicePartRow) {
        if let Some(lane) = self.lanes.get_mut(&peer) {
            if lane.file_id == part.file_id {
                lane.live_failures += 1;
            }
        }
        self.part_failed(peer, part);
    }
    /// The connection does not carry our parts, somebody may be blocking them.
    fn gave_up_live(&self, peer: &PeerId) -> bool {
        let lane = self.lanes.get(peer);
        lane.is_some_and(|lane| lane.live_failures >= MAX_LIVE_FAILURES)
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
    fn allowance(&self, keeper: &PeerId, now: Instant) -> f64 {
        self.allowance
            .get(keeper)
            .map_or(KEEPER_BURST, |(left, at)| {
                let passed = now.saturating_duration_since(*at).as_secs_f64();
                (left + passed / KEEPER_REQUEST_INTERVAL.as_secs_f64()).min(KEEPER_BURST)
            })
    }
    /// Every request to a keeper counts, also those of texts.
    pub(super) fn keeper_asked(&mut self, keeper: PeerId) {
        self.keeper_asked_at(keeper, Instant::now());
    }
    fn keeper_asked_at(&mut self, keeper: PeerId, now: Instant) {
        let left = self.allowance(&keeper, now) - 1.0;
        self.allowance
            .insert(keeper, (left.max(-KEEPER_BURST), now));
    }
    /// Both directions of voice together may exceed the rate of a keeper, and
    /// then it would refuse texts as well.
    fn keeper_spares(&mut self, keeper: &PeerId, now: Instant) -> bool {
        let spares = self.allowance(keeper, now) > KEEPER_REQUESTS_FOR_TEXT;
        if !spares {
            self.wake_at(now + SOON);
        }
        spares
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

/// A part on its way to a keeper.
struct Upload {
    peer: PeerId,
    file_id: i64,
    index: u16,
    /// Not needed for a part that is already encrypted.
    target: Option<VoiceTarget>,
    prepared: Option<(VoicePartRow, Vec<u8>)>,
    wire_len: usize,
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
        if self.accepts_metadata() && crate::protocol::metadata::is_padded_wire(bytes) {
            return Ok(crate::protocol::metadata::decode_wire(bytes)?);
        }
        anyhow::ensure!(
            !crate::protocol::metadata::is_padded_wire(bytes),
            "padded messages are not accepted"
        );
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
        if !supported {
            // The peer went back to a version that cannot read the part that
            // opens the session. It has not seen it: nothing was answered.
            self.forget_unconfirmed_opening(peer);
        }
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
        for (peer, _) in store.voice_openings()? {
            let Ok(peer) = PeerId::from_bytes(&peer) else {
                continue;
            };
            if !peers.iter().any(|(known, _)| *known == peer) {
                peers.push((peer, Vec::new()));
            }
        }
        let mut uploads = Vec::new();
        for (peer, targets) in peers {
            let connected = swarm.is_connected(&peer);
            if let Some((part, stored)) = self.unanswered_opening(peer)? {
                // Without this part the peer can open none of the others.
                let direct = connected && (keepers.is_empty() || !self.voice.gave_up_live(&peer));
                if direct {
                    if let Err(e) = self.resend_opening(swarm, peer, &part, now) {
                        warn!("Cannot resend a session opening to {}: {}", peer, e);
                    }
                    continue;
                }
                if !stored {
                    match self.opening_upload(peer, &part, now) {
                        Ok(upload) => uploads.extend(upload),
                        Err(e) => warn!("Cannot leave a session opening for {}: {}", peer, e),
                    }
                    continue;
                }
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
                        uploads.push(Upload {
                            peer,
                            file_id,
                            index,
                            wire_len: VOICE.split(choice.target.info.file_len as usize)?
                                [usize::from(index)]
                            .rung
                            .wire,
                            target: Some(choice.target),
                            prepared: None,
                        });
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
        let gave_up_live = self.voice.gave_up_live(&peer);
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
                Route::Live if gave_up_live && have_keepers => false,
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
        live: bool,
    ) -> Result<Option<(VoicePartRow, Vec<u8>)>> {
        let me = self.peer_id().to_bytes();
        let store = self.voice_store()?;
        let row = store.voice_enqueue_part(target, index, &me, self.identity.keypair())?;
        if let Some(group) = &target.group {
            // Encryption may have replaced our key; it goes ahead of the part.
            if !store.voice_group_ready(group, &target.peer, live)? {
                self.kick_group_deliveries(swarm);
                self.voice.wake_at(Instant::now() + SOON);
                return Ok(None);
            }
        }
        let store = self.voice_store()?;
        let (content, prepared) = store.voice_outbox_content(row.outbox_id)?;
        if prepared {
            let allowed = self.voice_suite_allowed(peer, row.outbox_id, &content)?;
            return Ok(allowed.then_some((row, content)));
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
        let store = self.voice_store()?;
        store.voice_note_room(target.file_id, &target.peer, true)?;
        if let Some((part, wire)) = self.voice_wire(swarm, peer, target, index, true)? {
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
        if self.voice.live.len() >= MAX_LIVE {
            return Ok(());
        }
        if let Some(wire) = self.opening_wire(peer, part, now)? {
            self.transmit(swarm, peer, *part, wire, now);
        }
        Ok(())
    }

    /// The same part for the mailbox of a recipient we cannot reach.
    fn opening_upload(
        &mut self,
        peer: PeerId,
        part: &VoicePartRow,
        now: Instant,
    ) -> Result<Option<Upload>> {
        Ok(self.opening_wire(peer, part, now)?.map(|wire| Upload {
            peer,
            file_id: part.file_id,
            index: part.index,
            target: None,
            wire_len: wire.len(),
            prepared: Some((*part, wire)),
        }))
    }

    /// Prepared bytes of a session opening, if they may be sent now.
    fn opening_wire(
        &mut self,
        peer: PeerId,
        part: &VoicePartRow,
        now: Instant,
    ) -> Result<Option<Vec<u8>>> {
        let (wire, prepared) = self.voice_store()?.voice_outbox_content(part.outbox_id)?;
        if !prepared || !self.voice_suite_allowed(peer, part.outbox_id, &wire)? {
            return Ok(None);
        }
        let parts = (0..=part.index)
            .map(|index| PartState {
                digest: None,
                confirmed: index != part.index,
            })
            .collect();
        let due = self.voice.next_part(peer, part.file_id, parts, now);
        Ok(due.map(|_| wire))
    }

    /// Prepared bytes obey the PQ policy of today, not of the day they were
    /// made. A part that does not is forgotten and encrypted again. Asked right
    /// before the bytes are sent.
    fn voice_suite_allowed(&mut self, peer: PeerId, outbox_id: i64, wire: &[u8]) -> Result<bool> {
        let store = self.voice_store()?;
        let suite = store.outbox_suite_for_wire(outbox_id, wire)?;
        let opening = store.voice_pending_hello(&peer.to_bytes())?;
        let opens = opening.is_some_and(|part| part.outbox_id == outbox_id);
        if self.check_session_suite(peer, suite).is_ok() {
            if opens {
                store.voice_note_opening_sent(outbox_id)?;
            }
            return Ok(true);
        }
        if opens && !store.voice_opening_sent(outbox_id)? {
            // Nobody else has this session: the next message opens another one.
            // One that was sent stays, for the recipient would refuse a second
            // opening; it is replaced by session repair, as for texts.
            if self.forget_unconfirmed_opening(peer) {
                self.voice.wake_at(Instant::now() + SOON);
                return Ok(false);
            }
        }
        let store = self.voice_store()?;
        store.voice_reset_part(outbox_id)?;
        self.voice.wake_at(Instant::now() + SOON);
        Ok(false)
    }

    // ----------------------------------------------------- session openings

    /// A voice part that opens the session and whose arrival is not known yet,
    /// and whether a keeper has it.
    fn unanswered_opening(&self, peer: PeerId) -> Result<Option<(VoicePartRow, bool)>> {
        let store = self.voice_store()?;
        let Some(part) = store.voice_pending_hello(&peer.to_bytes())? else {
            return Ok(None);
        };
        if store.voice_opening_answered(part.outbox_id)? {
            return Ok(None);
        }
        if !self.session_unconfirmed(peer)? {
            // It writes to us in this session, or we use one that it opened.
            store.voice_opening_arrived(part.outbox_id)?;
            return Ok(None);
        }
        Ok(Some((part, store.voice_part_stored(part.outbox_id)?)))
    }

    /// We have opened the session with this peer and heard nothing in it yet.
    fn session_unconfirmed(&self, peer: PeerId) -> Result<bool> {
        let waits = |s: &RatchetState| s.is_initiator() && !s.has_received();
        if let Some(session) = self.sessions.get(&peer) {
            return Ok(waits(session));
        }
        let saved = self.voice_store()?.load_session(&peer.to_bytes())?;
        Ok(saved
            .and_then(|blob| RatchetState::from_json(std::str::from_utf8(&blob).ok()?).ok())
            .is_some_and(|session| waits(&session)))
    }

    /// Nothing encrypted for a session can be opened before its opening. Texts
    /// wait for the voice part that carries it: until the recipient answers, or,
    /// if it is away, until a keeper has the part.
    pub(super) fn texts_wait_for_opening(&self, peer: PeerId, connected: bool) -> bool {
        if !self.voice_enabled() {
            return false;
        }
        match self.unanswered_opening(peer) {
            Ok(Some((part, stored))) => {
                !self.voice.opening_is_refused(part.outbox_id)
                    && (!stored || (connected && !self.voice.gave_up_live(&peer)))
            }
            Ok(None) => false,
            Err(e) => {
                warn!("Cannot read the session opening for {}: {}", peer, e);
                false
            }
        }
    }

    /// The recipient will never open our voice part, and nothing shows that it
    /// has the session. The next message opens a new one.
    fn forget_unconfirmed_opening(&mut self, peer: PeerId) -> bool {
        let result = (|| -> Result<bool> {
            let bytes = peer.to_bytes();
            let store = self.voice_store()?;
            let Some(part) = store.voice_pending_hello(&bytes)? else {
                return Ok(false);
            };
            // An answer means that it has the session, see `live_answer`. A copy
            // in a keeper does not: a version without voice cannot open the
            // database of one with voice, so it has none of our sessions.
            if store.voice_opening_answered(part.outbox_id)? || !self.session_unconfirmed(peer)? {
                return Ok(false);
            }
            store.voice_forget_opening(&bytes, part.outbox_id)?;
            Ok(true)
        })();
        match result {
            Ok(true) => {
                self.sessions.remove(&peer);
                self.voice.lanes.remove(&peer);
                true
            }
            Ok(false) => false,
            Err(e) => {
                warn!("Cannot drop the unused session with {}: {}", peer, e);
                false
            }
        }
    }

    /// The bytes of a session opening that was refused before. Its key is spent:
    /// they are known by their receipt tag, and nothing is decrypted or written
    /// unless the content that waits here can be stored now.
    pub(super) fn repeated_opening(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        payload: &EncryptedPayload,
    ) -> Option<DirectMessageResponse> {
        let (sender, me) = (peer.to_bytes(), self.peer_id().to_bytes());
        let result = (|| -> Result<Option<(Vec<u8>, KeptOpening)>> {
            let payload = wire::receipt_payload(payload)?;
            let kept = self
                .voice_store()?
                .voice_kept_opening(&sender, &me, &payload)?;
            Ok(kept.map(|kept| (payload, kept)))
        })();
        let (payload, kept) = match result {
            Ok(found) => found?,
            Err(e) => {
                warn!("Cannot read the session opened by {}: {}", peer, e);
                return Some(DirectMessageResponse::rejected());
            }
        };
        let KeptOpening::Waiting {
            kind,
            content,
            expires_at,
        } = &kept
        else {
            return Some(Self::kept_answer(&kept));
        };
        let commit = self.voice_store().and_then(|store| {
            let commit = store.commit_received_voice(
                VoiceReceived {
                    sender: &sender,
                    recipient: &me,
                    payload: &payload,
                    content,
                    kind: *kind,
                    state: None,
                    otpk_id: None,
                    expires_at: *expires_at,
                },
                self.identity.keypair(),
            )?;
            if commit == VoiceCommit::Invalid {
                store.voice_refuse_opening(&sender, &me, &payload)?;
            }
            Ok(commit)
        });
        Some(match commit {
            Ok(VoiceCommit::Busy) => {
                self.maintain_group_recovery(swarm);
                Self::kept_answer(&kept)
            }
            commit => self.voice_commit_answer(swarm, peer, commit),
        })
    }

    /// `Deferred`: the session and the part are ours, the recording is not
    /// stored yet. Unlike `RetryLater` it proves to the sender that the session
    /// exists. `SessionReplaced`: encrypt the part again.
    fn kept_answer(kept: &KeptOpening) -> DirectMessageResponse {
        match kept {
            KeptOpening::Waiting { .. } => DirectMessageResponse::Deferred { retry_after: 5 },
            KeptOpening::Dropped => DirectMessageResponse::Rejected {
                reason: RejectionReason::SessionReplaced,
            },
            KeptOpening::Refused => DirectMessageResponse::Rejected {
                reason: RejectionReason::InvalidContent,
            },
        }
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
                        let held = self.texts_wait_for_opening(peer, true);
                        if let Some(lane) = self.voice.lanes.get_mut(&peer) {
                            lane.live_failures = 0;
                        }
                        if let Err(e) = self.live_answer(&sent, response) {
                            warn!("Cannot commit a voice answer from {}: {}", peer, e);
                        }
                        if held {
                            self.drain_outbox_for(swarm, peer);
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
                    self.voice.live_failed(sent.peer, &sent.part);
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
        self.voice.refused_openings.remove(&part.outbox_id);
        let deferred = matches!(response, DirectMessageResponse::Deferred { .. });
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
        let opening = self.voice_store()?.voice_pending_hello(&bytes)? == Some(*part);
        if opening {
            match reason {
                // Our opening was read, but leads nowhere. The next message, or
                // the same part with a newer key, opens another session.
                RejectionReason::ExpiredPrekey
                | RejectionReason::UnknownPrekeyGeneration
                | RejectionReason::PqRequired
                | RejectionReason::PqInvalidCiphertext => {
                    let code = match reason {
                        RejectionReason::PqRequired => Some("pq_required"),
                        RejectionReason::PqInvalidCiphertext => Some("pq_invalid_ciphertext"),
                        _ => None,
                    };
                    if self.forget_unconfirmed_opening(*peer) {
                        let store = self.voice_store()?;
                        match code {
                            Some(code) => store.voice_fail(part.file_id, &bytes, code)?,
                            // Neither voice nor a text may use this key again.
                            None => store.forget_prekey_bundle(&bytes)?,
                        }
                        // Not at once: the new key has to arrive first.
                        self.voice
                            .held
                            .insert((*peer, part.file_id), Instant::now() + IDLE_ROUND);
                        self.voice.wake_at(Instant::now() + IDLE_ROUND);
                        return Ok(());
                    }
                }
                // These follow the commit of the session: the recipient has it.
                RejectionReason::InvalidContent
                | RejectionReason::NotAuthorized
                | RejectionReason::SessionReplaced => {
                    self.voice_store()?.voice_opening_arrived(part.outbox_id)?
                }
                // Says nothing: the recipient may have failed to store anything.
                RejectionReason::RetryLater | RejectionReason::Expired if !deferred => {}
                _ => self
                    .voice_store()?
                    .voice_note_opening_answer(part.outbox_id)?,
            }
        }
        let repeated = self.voice.part_refused(*peer, part);
        self.voice.part_failed(*peer, part);
        match reason {
            RejectionReason::RetryLater | RejectionReason::Expired => {
                if repeated {
                    self.voice.hold(*peer, part.file_id);
                    if opening && !deferred {
                        self.voice.refused_openings.insert(part.outbox_id);
                    }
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
        uploads: Vec<Upload>,
        keepers: &[(PeerId, Multiaddr)],
        now: Instant,
    ) -> Result<()> {
        if keepers.is_empty()
            || self
                .inflight_mailbox
                .values()
                .any(|rpc| matches!(rpc.work, MailboxWork::Voice(_) | MailboxWork::VoiceRoom(_)))
        {
            return Ok(());
        }
        let keepers: Vec<_> = keepers
            .iter()
            .filter(|(keeper, _)| self.voice.keeper_spares(keeper, now))
            .cloned()
            .collect();
        if keepers.is_empty() {
            return Ok(());
        }
        let keepers = &keepers[..];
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
            || self.upload_voice(swarm, uploads, keepers, now)?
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
        work: MailboxWork,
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
        self.voice.keeper_asked(*keeper);
        self.inflight_mailbox
            .insert(id, PendingRpc::new(request, work));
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
            let peer = PeerId::from_bytes(&job.record.recipient)?;
            if !self.voice_suite_allowed(peer, stored.part.outbox_id, &job.record.wire)? {
                continue;
            }
            let rpc = VoiceRpc {
                peer,
                part: stored.part,
                job_id: stored.job_id,
                op: KeeperOp::Replicate,
                wire_len: job.record.wire.len(),
            };
            let record = job.record;
            let body = RequestBody::Put { record };
            self.voice_rpc(swarm, keeper, body, MailboxWork::Voice(rpc))?;
            return Ok(true);
        }
        Ok(false)
    }

    fn upload_voice(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        uploads: Vec<Upload>,
        keepers: &[(PeerId, Multiaddr)],
        now: Instant,
    ) -> Result<bool> {
        let ready: Vec<_> = keepers
            .iter()
            .filter(|(k, _)| self.voice.keeper_ready(k, now, false) && self.mailbox_capacity(*k))
            .collect();
        if ready.is_empty() {
            return Ok(false);
        }
        let unix = unix_seconds_now();
        for upload in uploads {
            let peer = upload.peer;
            // Voice never fills the quota that texts of the same people need.
            let store = self.voice_store()?;
            let mut roomy = Vec::new();
            for keeper in &ready {
                let id = keeper.0.to_bytes();
                if store.voice_keeper_room(&id, &peer.to_bytes(), upload.wire_len, unix)? {
                    roomy.push(*keeper);
                }
            }
            store.voice_note_room(upload.file_id, &peer.to_bytes(), !roomy.is_empty())?;
            if roomy.is_empty() {
                // Old copies hold the room. Perhaps some have been picked up.
                for keeper in &ready {
                    if self.ask_voice_room(swarm, keeper, unix)? {
                        return Ok(true);
                    }
                }
                continue;
            }
            let failures = self.voice.lanes.get(&peer).map_or(0, |lane| lane.failures);
            let keeper = roomy[failures % roomy.len()];
            match self.upload_part(swarm, upload, keeper, now) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) => warn!("Cannot leave a voice part for {}: {}", peer, e),
            }
        }
        Ok(false)
    }

    /// Ask about a copy we no longer follow (the part was encrypted anew or
    /// confirmed elsewhere): once its recipient has fetched it, its room is free.
    fn ask_voice_room(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        keeper: &(PeerId, Multiaddr),
        unix: i64,
    ) -> Result<bool> {
        let asked = self
            .voice_store()?
            .voice_forgotten_copy(&keeper.0.to_bytes(), unix)?;
        let Some((job_id, recipient, drop_id)) = asked else {
            return Ok(false);
        };
        let locator = DropLocator {
            sender: self.peer_id().to_bytes(),
            recipient,
            drop_id,
        };
        let body = RequestBody::GetAck { locator };
        self.voice_rpc(swarm, keeper, body, MailboxWork::VoiceRoom(job_id))?;
        Ok(true)
    }

    pub(super) fn voice_room_answer(
        &mut self,
        keeper: PeerId,
        job_id: i64,
        body: Option<ResponseBody>,
    ) {
        self.voice.keeper_next = Instant::now() + random_pause(&mut rand::thread_rng());
        if matches!(body, Some(ResponseBody::Ack { .. })) {
            let freed = self
                .voice_store()
                .and_then(|store| store.voice_copy_gone(&keeper.to_bytes(), job_id));
            if let Err(e) = freed {
                warn!("Cannot record free room at a keeper: {}", e);
            }
        }
        self.voice.wake_now();
    }

    fn upload_part(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        upload: Upload,
        keeper: &(PeerId, Multiaddr),
        now: Instant,
    ) -> Result<bool> {
        let (peer, index) = (upload.peer, upload.index);
        let made = match (upload.prepared, &upload.target) {
            (Some(made), _) => Some(made),
            (None, Some(target)) => self.voice_wire(swarm, peer, target, index, false)?,
            (None, None) => None,
        };
        let Some((part, wire)) = made else {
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
                part,
                job_id: job.id,
                op: KeeperOp::Store,
                wire_len: wire.len(),
            };
            let record = job.record;
            let body = RequestBody::Put { record };
            self.voice_rpc(swarm, keeper, body, MailboxWork::Voice(rpc))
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
            wire_len: job.record.wire.len(),
        };
        let body = RequestBody::GetAck { locator };
        self.voice_rpc(swarm, keeper, body, MailboxWork::Voice(rpc))?;
        Ok(true)
    }

    /// `None`: no valid answer (lost connection, timeout, bad signature).
    pub(super) fn voice_keeper_answer(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        keeper: PeerId,
        rpc: VoiceRpc,
        body: Option<ResponseBody>,
    ) {
        let unix = unix_seconds_now();
        self.voice.keeper_next = Instant::now() + random_pause(&mut rand::thread_rng());
        let connected = swarm.is_connected(&rpc.peer);
        let held = self.texts_wait_for_opening(rpc.peer, connected);
        let mut refused = None;
        let result = self.voice_store().and_then(|store| match (&rpc.op, body) {
            (
                KeeperOp::Store | KeeperOp::Replicate,
                Some(ResponseBody::Stored { receipt } | ResponseBody::AlreadyStored { receipt }),
            ) => {
                // First, for the part may have been encrypted anew meanwhile.
                let id = keeper.to_bytes();
                store.voice_copy_stored(rpc.job_id, &id, &receipt, rpc.wire_len)?;
                store.mailbox_record_replica(rpc.job_id, &receipt, &id, unix)?;
                store.voice_mark_stored(rpc.part.outbox_id, unix)
            }
            (KeeperOp::AskAck, Some(ResponseBody::Ack { ack })) => {
                store.mailbox_finish_sender(rpc.job_id, &ack)?;
                store.voice_copy_gone(&keeper.to_bytes(), rpc.job_id)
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
        if held && !self.texts_wait_for_opening(rpc.peer, connected) {
            self.drain_outbox_for(swarm, rpc.peer);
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
        let mut local = 0;
        let store = self.voice_store()?;
        for task in store.voice_due_fetches(&own, unix, LOCAL_PARTS, true)? {
            let (Some(record), true) = (
                &task.record,
                self.voice_store()?.mailbox_fetch_attempt(&task.key, unix)?,
            ) else {
                continue;
            };
            local += 1;
            self.apply_mailbox_record(swarm, &task.key, record);
        }
        let store = self.voice_store()?;
        if store.voice_fetch_make_room(unix)? {
            self.voice.wake_at(now + SOON);
        }
        for task in self
            .voice_store()?
            .voice_due_fetches(&own, unix, 16, false)?
        {
            let known = keepers
                .iter()
                .find(|(k, _)| k.to_bytes() == task.key.keeper);
            if known.is_some_and(|(keeper, _)| {
                !self.mailbox_capacity(*keeper) || !self.voice.keeper_spares(keeper, now)
            }) || !self.voice_store()?.mailbox_fetch_attempt(&task.key, unix)?
            {
                continue;
            }
            // A keeper that is not trusted any more; the attempt above has moved
            // its record out of the way.
            let Some((keeper, address)) = known else {
                continue;
            };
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
        bootstrap: bool,
    ) -> DirectMessageResponse {
        let mut kept = None;
        let commit = (|| -> Result<VoiceCommit> {
            let state = match (&branch, &candidate) {
                (Some(branch), _) => branch.to_json()?,
                (None, Some(session)) => session.to_json()?.into_bytes(),
                (None, None) => anyhow::bail!("no session for a voice part"),
            };
            let (sender, recipient) = (peer.to_bytes(), self.peer_id().to_bytes());
            let received = VoiceReceived {
                sender: &sender,
                recipient: &recipient,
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
            };
            let store = self.voice_store()?;
            let commit = store.commit_received_voice(received, self.identity.keypair())?;
            let refused = match &commit {
                VoiceCommit::Invalid => true,
                VoiceCommit::Busy | VoiceCommit::NotAuthorized => false,
                VoiceCommit::Stored { .. } | VoiceCommit::Duplicate => return Ok(commit),
            };
            if bootstrap {
                // The recording has to wait or is refused, its session is not.
                let reply = payload.x3dh_identity.as_ref().zip(payload.authored_at);
                kept = Some(store.voice_keep_opening(received, refused, reply)?);
            }
            Ok(commit)
        })();
        // Memory follows every commit of the session at once.
        let saved = kept.is_some() || matches!(commit, Ok(VoiceCommit::Stored { .. }));
        if let (true, true, Some(session)) = (saved, keep, candidate) {
            self.sessions.insert(peer, session);
        }
        match kept {
            Some(kept) if matches!(commit, Ok(VoiceCommit::Busy)) => {
                self.maintain_group_recovery(swarm);
                Self::kept_answer(&kept)
            }
            // Perhaps not a member yet: the part has to be able to come again.
            Some(KeptOpening::Dropped) => Self::kept_answer(&KeptOpening::Dropped),
            _ => self.voice_commit_answer(swarm, peer, commit),
        }
    }

    fn voice_commit_answer(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        commit: Result<VoiceCommit>,
    ) -> DirectMessageResponse {
        match commit {
            Ok(VoiceCommit::Duplicate) => DirectMessageResponse::Applied,
            Ok(VoiceCommit::Stored { ready, group }) => {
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
                    if group.is_none() {
                        let last = self
                            .voice_store()
                            .and_then(|store| store.voice_last_received(&peer.to_bytes()));
                        match last {
                            Ok(Some(voice_id)) => self.emit_gui(GuiEvent::VoiceReceived {
                                peer: peer.to_base58(),
                                voice_id,
                            }),
                            Ok(None) => {}
                            Err(e) => warn!("Received voice not found: {e}"),
                        }
                    }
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
