use crate::core::Identity;
use libp2p::identity::Keypair;

pub mod keyring;
pub mod megolm;
pub mod ratchet;
pub mod sealed;
pub mod sealed_v2;
pub mod session_repair;
pub mod x3dh;

/// Convert our identity to a libp2p keypair (already stored in Identity)
pub fn to_libp2p_keypair(identity: &Identity) -> Keypair {
    identity.keypair().clone()
}
