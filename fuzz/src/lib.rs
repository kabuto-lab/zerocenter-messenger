//! Shared synthetic identities. Fixed seeds, used nowhere but in fuzzing.
use libp2p::identity::Keypair;

pub fn key(seed: u8) -> Keypair {
    Keypair::ed25519_from_bytes([seed; 32]).expect("32-byte seed")
}
pub fn peer(seed: u8) -> Vec<u8> {
    key(seed).public().to_peer_id().to_bytes()
}
/// Clock of targets whose parser takes the time as an argument.
pub const NOW: i64 = 1_800_000_000;

/// First byte selects the parser, the rest is its input.
pub fn split(data: &[u8]) -> Option<(u8, &[u8])> {
    data.split_first().map(|(mode, rest)| (*mode, rest))
}
