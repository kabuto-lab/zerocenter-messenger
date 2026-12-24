#![no_main]
//! transport-settings.json as `TransportSettings::load` reads it.
use libfuzzer_sys::fuzz_target;
use ME55_messenger::core::transport_settings::TransportSettings;
use ME55_messenger::Config;

fuzz_target!(|data: &[u8]| {
    me55_fuzz::remember(data);
    let Ok(settings) = serde_json::from_slice::<TransportSettings>(data) else {
        return;
    };
    let bytes = serde_json::to_vec(&settings).unwrap();
    assert_eq!(settings, serde_json::from_slice(&bytes).unwrap());
    if settings.validate().is_ok() {
        assert!(settings.bootstraps.len() <= 16 && settings.relays.len() <= 16);
        let mut config = Config::default();
        let _ = settings.apply_to_config(&mut config);
    }
});
