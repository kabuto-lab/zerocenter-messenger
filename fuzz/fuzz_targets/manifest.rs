#![no_main]
//! Signed server list and the address grammar shared by DNSADDR, PEX and CLI.
use ed25519_dalek::{Signer, SigningKey};
use libfuzzer_sys::fuzz_target;
use me55_fuzz::{split, NOW};
use ME55_messenger::network::bootstrap::{client_below_floor, seed_address, verify_manifest_bytes};

fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = split(data) else {
        return;
    };
    let key = SigningKey::from_bytes(&[6; 32]);
    let pinned = key.verifying_key().to_bytes();
    match mode % 4 {
        // Signed with a synthetic key: reaches the whole parser.
        0 | 1 => {
            let signature = key.sign(data).to_bytes();
            if let Ok(manifest) = verify_manifest_bytes(data, &signature, &pinned, NOW) {
                assert!(manifest.bootstraps.len() <= 32 && manifest.https_endpoints.len() <= 16);
                for entry in &manifest.bootstraps {
                    seed_address(&entry.multiaddr).unwrap();
                }
                for endpoint in &manifest.https_endpoints {
                    endpoint.multiaddr().unwrap();
                }
                client_below_floor("0.1.0", &manifest.min_client_version);
            }
        }
        2 => {
            // Signature from the fuzzer: must never pass.
            let (signature, body) = data.split_at(data.len().min(64));
            assert!(verify_manifest_bytes(body, signature, &pinned, NOW).is_err());
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(data) {
                if let Ok(address) = seed_address(text) {
                    // Known, R8-F08: the limit counts the text as typed, and the
                    // canonical text can be longer (percent-encoding).
                    let canonical = address.to_string();
                    if canonical.len() <= 512 {
                        assert_eq!(seed_address(&canonical).unwrap(), address);
                    }
                }
                client_below_floor(text, "1.0.0");
            }
        }
    }
});
