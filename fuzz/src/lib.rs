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

/// Keeps the input for the panic hook. On Windows MSVC a Rust panic ends the
/// process before libFuzzer writes its artifact, and the input would be lost.
/// The file name comes from `ME55_FUZZ_LAST`, default `last-panic.bin`.
pub fn remember(data: &[u8]) {
    use std::{cell::RefCell, sync::Once};
    thread_local!(static LAST: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) });
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let path = std::env::var("ME55_FUZZ_LAST").unwrap_or("last-panic.bin".into());
            let _ = LAST.try_with(|last| {
                if let Ok(last) = last.try_borrow() {
                    let _ = std::fs::write(&path, &*last);
                }
            });
            previous(info); // libFuzzer's own hook, aborts.
        }));
    });
    LAST.with_borrow_mut(|last| {
        last.clear();
        last.extend_from_slice(data);
    });
}

/// First byte selects the parser, the rest is its input.
pub fn split(data: &[u8]) -> Option<(u8, &[u8])> {
    remember(data);
    data.split_first().map(|(mode, rest)| (*mode, rest))
}
