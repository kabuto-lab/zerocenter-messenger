//! Shape of a recorded voice message on the wire: part sizes, padding rungs,
//! pauses and the byte budget of one relay circuit.
//!
//! Arithmetic and scheduling only. Nothing here opens a connection, encrypts or
//! stores anything, and there is no streaming mode: a recording is finished
//! first, then leaves as a few ordinary messages, one at a time.
//!
//! Sizes come in three layers, do not mix them up:
//! - *frame*: part header + audio + zero padding, what the ratchet encrypts;
//! - *wire*: the finished envelope, what a keeper stores (limit 256 KiB);
//! - *live*: the RPC around the wire, what a relay circuit counts.
use crate::protocol::mailbox::MAX_WIRE;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// `max_circuit_bytes` of our relays. Counted by the relay over BOTH directions
/// and over everything inside the circuit, handshakes and ACKs included.
pub const RELAY_CIRCUIT_LIMIT: usize = 512 * 1024;
/// Never planned for voice: handshakes, key exchange, texts, pings, estimation error.
pub const RELAY_CIRCUIT_RESERVE: usize = 128 * 1024;
/// What an idle circuit spends per minute in both directions (pings, gossip).
pub const CIRCUIT_IDLE_PER_MINUTE: usize = 4 * 1024;

/// A keeper grants one requester 64 units per second and takes 60 per request.
pub const KEEPER_REQUEST_INTERVAL: Duration = Duration::from_micros(937_500);
pub const PAUSE_MIN: Duration = Duration::from_millis(1_000);
pub const PAUSE_MAX: Duration = Duration::from_millis(3_000);
// Even a run of shortest pauses stays within the keeper's rate allowance.
const _: () = assert!(PAUSE_MIN.as_micros() > KEEPER_REQUEST_INTERVAL.as_micros());
const RETRY_BASE: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(300);

/// One padding step. Every message of this step has the same size on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rung {
    pub frame: usize,
    pub wire: usize,
    /// Bytes inside a relay circuit: RPC, Noise, Yamux, stream opening and the ACK.
    pub live: usize,
}

impl Rung {
    /// For an RPC that carries the wire as plain bytes.
    pub const fn new(frame: usize, wire: usize) -> Self {
        Self {
            frame,
            wire,
            live: wire + wire.div_ceil(200) + 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// Ascending. Every part except the last one uses the largest rung.
    pub ladder: &'static [Rung],
    /// Space inside the frame taken by the part header.
    pub header: usize,
    pub max_parts: usize,
}

/// Rungs of the voice contract (V0 draft of 2026-12-18, `protocol::voice::TIERS`):
/// 16, 48 and 120 KiB on the wire. Must stay equal to the contract.
pub const VOICE: Shape = Shape {
    ladder: &[
        Rung::new(9_344, 16 * 1024),
        Rung::new(33_920, 48 * 1024),
        Rung::new(89_216, 120 * 1024),
    ],
    header: 70,
    max_parts: 12,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VoicePacingError {
    #[error("voice recording is empty")]
    Empty,
    #[error("voice recording needs too many parts")]
    TooLong,
    #[error("padding rungs do not fit the keeper record limit")]
    BadShape,
    #[error("this part is not due")]
    NotDue,
    #[error("a retry must resend the same bytes")]
    BytesChanged,
    #[error("prepared part exceeds the keeper record limit")]
    WireTooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub index: usize,
    /// Audio range `offset..offset + len` of the recording.
    pub offset: usize,
    pub len: usize,
    pub rung: Rung,
}

impl Shape {
    /// Rungs ascend, leave room for audio and fit a keeper record.
    pub fn validate(&self) -> Result<(), VoicePacingError> {
        let ascending = |w: &[Rung]| w[0].frame < w[1].frame && w[0].wire < w[1].wire;
        match (self.ladder.first(), self.ladder.last()) {
            (Some(first), Some(last))
                if first.frame > self.header
                    && last.wire <= MAX_WIRE
                    && self.ladder.windows(2).all(ascending) =>
            {
                Ok(())
            }
            _ => Err(VoicePacingError::BadShape),
        }
    }

    /// Smallest rung that holds `audio` bytes.
    pub fn rung_for(&self, audio: usize) -> Option<Rung> {
        let fits = |rung: &Rung| rung.frame >= audio.saturating_add(self.header);
        self.ladder.iter().copied().find(fits)
    }

    /// Full parts of the largest rung, then one tail on the smallest rung that fits.
    pub fn split(&self, recording: usize) -> Result<Vec<Part>, VoicePacingError> {
        self.validate()?;
        if recording == 0 {
            return Err(VoicePacingError::Empty);
        }
        let room = self.ladder[self.ladder.len() - 1].frame - self.header;
        if recording.div_ceil(room) > self.max_parts {
            return Err(VoicePacingError::TooLong);
        }
        (0..recording)
            .step_by(room)
            .enumerate()
            .map(|(index, offset)| {
                let len = room.min(recording - offset);
                let rung = self.rung_for(len).ok_or(VoicePacingError::BadShape)?;
                Ok(Part {
                    index,
                    offset,
                    len,
                    rung,
                })
            })
            .collect()
    }
}

/// Conservative account of one relay circuit. The relay publishes no counter, so
/// every message seen on the circuit, sent OR received, must be charged here.
#[derive(Clone, Debug)]
pub struct CircuitBudget {
    limit: usize,
    used: usize,
}

impl Default for CircuitBudget {
    fn default() -> Self {
        Self::new(RELAY_CIRCUIT_LIMIT)
    }
}

impl CircuitBudget {
    /// A new circuit starts from zero; never carry an account over a reconnect.
    pub fn new(limit: usize) -> Self {
        Self { limit, used: 0 }
    }
    pub fn charge(&mut self, live_bytes: usize) {
        self.used = self.used.saturating_add(live_bytes);
    }
    /// Bytes still available to voice on a circuit of this age. The reserve is
    /// not included, and neither is one part the peer may already have sent that
    /// has not arrived here yet: both ends may speak at once.
    pub fn available(&self, age: Duration, shape: &Shape) -> usize {
        let idle = CIRCUIT_IDLE_PER_MINUTE.saturating_mul(age.as_secs().div_ceil(60) as usize);
        let peer_part = shape.ladder.last().map_or(0, |rung| rung.live);
        self.limit
            .saturating_sub(RELAY_CIRCUIT_RESERVE)
            .saturating_sub(peer_part)
            .saturating_sub(idle)
            .saturating_sub(self.used)
    }
}

/// How the recipient is reachable right now.
#[derive(Clone, Copy, Debug)]
pub enum Link<'a> {
    Offline,
    /// A connection without a relay circuit in it: no byte limit.
    Direct,
    Circuit {
        budget: &'a CircuitBudget,
        age: Duration,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Live,
    /// Deposit at the keepers, over the connection to the keeper itself. That is
    /// not a circuit, so the circuit limit does not apply.
    Keeper,
}

/// Decide for the parts still unsent. A recording that does not fit the circuit
/// goes to the keeper whole, instead of tearing the circuit half way.
pub fn route(shape: &Shape, unsent: &[Part], link: Link<'_>) -> Route {
    match link {
        Link::Offline => Route::Keeper,
        Link::Direct => Route::Live,
        Link::Circuit { budget, age } => {
            let need: usize = unsent.iter().map(|p| p.rung.live).sum();
            if need <= budget.available(age, shape) {
                Route::Live
            } else {
                Route::Keeper
            }
        }
    }
}

/// Uniform, so the gaps have no common period.
pub fn random_pause<R: Rng + ?Sized>(rng: &mut R) -> Duration {
    rng.gen_range(PAUSE_MIN..=PAUSE_MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send this part now, after [`Pacer::begin`] has accepted its bytes.
    Send(usize),
    Wait(Duration),
    /// One part is on the wire; nothing to do until it is answered.
    InFlight(usize),
    Done,
}

/// What has to survive a restart for one part: the hash of the prepared bytes
/// and whether the recipient or a keeper has confirmed them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PartState {
    pub digest: Option<[u8; 32]>,
    pub confirmed: bool,
}

/// Sends the parts of one recording in order, one at a time, with a random pause
/// after every answer. Use one per recipient route and run recordings for the
/// same peer one after another.
#[derive(Clone, Debug)]
pub struct Pacer {
    parts: Vec<PartState>,
    in_flight: Option<usize>,
    not_before: Instant,
    failures: u32,
}

impl Pacer {
    pub fn new(parts: usize, now: Instant) -> Self {
        Self::resume(vec![PartState::default(); parts], now)
    }
    /// Continue after a restart. A part that was in flight is simply unconfirmed
    /// and will be offered again with its recorded hash.
    pub fn resume(parts: Vec<PartState>, now: Instant) -> Self {
        Self {
            parts,
            in_flight: None,
            not_before: now,
            failures: 0,
        }
    }
    pub fn parts(&self) -> &[PartState] {
        &self.parts
    }
    pub fn poll(&self, now: Instant) -> Step {
        if let Some(index) = self.in_flight {
            return Step::InFlight(index);
        }
        match self.parts.iter().position(|part| !part.confirmed) {
            None => Step::Done,
            Some(_) if now < self.not_before => Step::Wait(self.not_before - now),
            Some(index) => Step::Send(index),
        }
    }
    /// Call with the prepared wire right before handing it to the transport.
    /// The first call records its hash, later calls accept only the same bytes.
    pub fn begin(
        &mut self,
        index: usize,
        wire: &[u8],
        now: Instant,
    ) -> Result<(), VoicePacingError> {
        if self.poll(now) != Step::Send(index) {
            return Err(VoicePacingError::NotDue);
        }
        if wire.len() > MAX_WIRE {
            return Err(VoicePacingError::WireTooLarge);
        }
        let digest: [u8; 32] = Sha256::digest(wire).into();
        if *self.parts[index].digest.get_or_insert(digest) != digest {
            return Err(VoicePacingError::BytesChanged);
        }
        self.in_flight = Some(index);
        Ok(())
    }
    /// Late and duplicate answers are ignored: they must not shorten a pause.
    pub fn confirmed<R: Rng + ?Sized>(&mut self, index: usize, now: Instant, rng: &mut R) {
        if self.in_flight == Some(index) {
            self.in_flight = None;
            self.parts[index].confirmed = true;
            self.failures = 0;
            self.not_before = now + random_pause(rng);
        }
    }
    /// Timeout, refusal or a lost connection. The part stays first in line.
    pub fn failed<R: Rng + ?Sized>(&mut self, index: usize, now: Instant, rng: &mut R) {
        if self.in_flight == Some(index) {
            self.in_flight = None;
            let backoff = RETRY_MAX.min(RETRY_BASE * (1 << self.failures.min(6)));
            self.failures = self.failures.saturating_add(1);
            self.not_before = now + backoff + random_pause(rng);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    fn rng() -> StdRng {
        StdRng::seed_from_u64(55)
    }

    #[test]
    fn split_covers_the_recording_exactly_and_uses_only_rungs() {
        let largest = VOICE.ladder[2];
        let room = largest.frame - VOICE.header;
        let small = VOICE.ladder[0].frame - VOICE.header;
        for total in [1, small, small + 1, room - 1, room, room + 1, 5 * room + 1] {
            let parts = VOICE.split(total).unwrap();
            assert_eq!(parts.len(), total.div_ceil(room));
            let mut next = 0;
            for (index, part) in parts.iter().enumerate() {
                assert_eq!((part.index, part.offset), (index, next));
                assert!(part.len > 0 && part.len + VOICE.header <= part.rung.frame);
                assert!(VOICE.ladder.contains(&part.rung));
                next += part.len;
            }
            assert_eq!(next, total);
            assert!(parts[..parts.len() - 1].iter().all(|p| p.rung == largest));
        }
        assert_eq!(VOICE.split(small).unwrap()[0].rung, VOICE.ladder[0]);
        assert_eq!(VOICE.split(small + 1).unwrap()[0].rung, VOICE.ladder[1]);
        assert_eq!(VOICE.split(0), Err(VoicePacingError::Empty));
        // The contract's largest recording, 1 MiB, uses all twelve parts.
        assert_eq!(VOICE.split(1024 * 1024).unwrap().len(), VOICE.max_parts);
        let over = room * VOICE.max_parts + 1;
        assert_eq!(VOICE.split(over), Err(VoicePacingError::TooLong));
    }

    #[test]
    fn shapes_that_cannot_reach_a_keeper_are_refused() {
        const NO_ROOM: &[Rung] = &[Rung::new(64, 16_384)];
        const SAME_FRAME: &[Rung] = &[Rung::new(9_000, 16_384), Rung::new(9_000, 49_152)];
        const SMALLER_WIRE: &[Rung] = &[Rung::new(9_000, 49_152), Rung::new(30_000, 16_384)];
        const TOO_BIG: &[Rung] = &[Rung::new(190_000, MAX_WIRE + 1)];
        for ladder in [&[], NO_ROOM, SAME_FRAME, SMALLER_WIRE, TOO_BIG] {
            let shape = Shape { ladder, ..VOICE };
            assert_eq!(shape.split(1), Err(VoicePacingError::BadShape));
        }
    }

    #[test]
    fn a_recording_over_the_circuit_budget_goes_to_the_keeper_whole() {
        fn circuit(budget: &CircuitBudget, age: Duration) -> Link<'_> {
            Link::Circuit { budget, age }
        }
        let fresh = CircuitBudget::default();
        let age = Duration::from_secs(60);
        let part = VOICE.ladder[2];
        let fit = fresh.available(age, &VOICE) / part.live;
        assert_eq!(fit, 2, "largest parts on a fresh circuit");
        // Voice, the peer's simultaneous part and the reserve stay below the limit.
        assert!((fit + 1) * part.live + RELAY_CIRCUIT_RESERVE < RELAY_CIRCUIT_LIMIT);

        let room = part.frame - VOICE.header;
        let short = VOICE.split(fit * room).unwrap();
        let long = VOICE.split(fit * room + 1).unwrap();
        assert_eq!(route(&VOICE, &short, circuit(&fresh, age)), Route::Live);
        assert_eq!(route(&VOICE, &long, circuit(&fresh, age)), Route::Keeper);
        assert_eq!(route(&VOICE, &long, Link::Direct), Route::Live);
        assert_eq!(route(&VOICE, &short, Link::Offline), Route::Keeper);
        // Other traffic and a long idle life use the same allowance up.
        let mut used = fresh.clone();
        used.charge(part.live);
        assert_eq!(route(&VOICE, &short, circuit(&used, age)), Route::Keeper);
        let hour = Duration::from_secs(3600);
        assert_eq!(route(&VOICE, &short, circuit(&fresh, hour)), Route::Keeper);
        let mut spent = CircuitBudget::default();
        spent.charge(usize::MAX);
        assert_eq!(spent.available(age, &VOICE), 0);
    }

    #[test]
    fn pauses_are_random_and_bounded() {
        let mut rng = rng();
        let pauses: Vec<_> = (0..1000).map(|_| random_pause(&mut rng)).collect();
        assert!(pauses.iter().all(|p| (PAUSE_MIN..=PAUSE_MAX).contains(p)));
        let distinct: std::collections::HashSet<_> = pauses.iter().collect();
        assert!(distinct.len() > 990);
    }

    #[test]
    fn parts_leave_in_order_one_at_a_time_after_a_pause() {
        let (mut rng, start) = (rng(), Instant::now());
        let mut pacer = Pacer::new(2, start);
        assert_eq!(pacer.poll(start), Step::Send(0));
        assert_eq!(pacer.begin(1, b"b", start), Err(VoicePacingError::NotDue));
        pacer.begin(0, b"a", start).unwrap();
        assert_eq!(pacer.poll(start), Step::InFlight(0));
        assert_eq!(pacer.begin(0, b"a", start), Err(VoicePacingError::NotDue));
        pacer.confirmed(1, start, &mut rng); // not the one in flight
        assert_eq!(pacer.poll(start), Step::InFlight(0));
        pacer.confirmed(0, start, &mut rng);
        let Step::Wait(pause) = pacer.poll(start) else {
            panic!("no pause after a confirmed part");
        };
        assert!((PAUSE_MIN..=PAUSE_MAX).contains(&pause));
        assert_eq!(pacer.begin(1, b"b", start), Err(VoicePacingError::NotDue));
        pacer.confirmed(0, start + pause, &mut rng); // duplicate answer
        let later = start + pause;
        assert_eq!(pacer.poll(later), Step::Send(1));
        pacer.begin(1, b"b", later).unwrap();
        pacer.confirmed(1, later, &mut rng);
        assert_eq!(pacer.poll(later), Step::Done);
    }

    #[test]
    fn a_retry_resends_the_same_bytes_even_after_a_restart() {
        let (mut rng, mut at) = (rng(), Instant::now());
        let mut pacer = Pacer::new(1, at);
        let mut previous = Duration::ZERO;
        for _ in 0..10 {
            pacer.begin(0, b"prepared", at).unwrap();
            pacer.failed(0, at, &mut rng);
            let Step::Wait(wait) = pacer.poll(at) else {
                panic!("no backoff");
            };
            assert!(wait >= RETRY_BASE && wait <= RETRY_MAX + PAUSE_MAX);
            assert!(wait + PAUSE_MAX > previous, "backoff must not shrink");
            previous = wait;
            at += wait;
            assert_eq!(
                pacer.begin(0, b"encrypted again", at),
                Err(VoicePacingError::BytesChanged)
            );
        }
        let mut restored = Pacer::resume(pacer.parts().to_vec(), at);
        assert_eq!(
            restored.begin(0, b"encrypted again", at),
            Err(VoicePacingError::BytesChanged)
        );
        restored.begin(0, b"prepared", at).unwrap();
        restored.confirmed(0, at, &mut rng);
        assert_eq!(
            Pacer::resume(restored.parts().to_vec(), at).poll(at),
            Step::Done
        );
        let huge = vec![0; MAX_WIRE + 1];
        assert_eq!(
            Pacer::new(1, at).begin(0, &huge, at),
            Err(VoicePacingError::WireTooLarge)
        );
    }
}
