//! HC04 placeholder — full P2PNode WSS fixture lives in-crate
//! (`network::https_transport` / node tests) because `swarm` is private.
//! This file keeps the feature-gated integration target listed for HC04 logs.
#![cfg(feature = "https-transport")]

#[test]
fn https_transport_feature_compiles_integration_crate() {
    assert_eq!(
        ME55_messenger::network::https_transport::WS_MAX_DATA_BYTES,
        1024 * 1024
    );
}
