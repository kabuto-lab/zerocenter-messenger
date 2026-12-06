ME55 HTTPS — intermediate F05 candidate, 2026-10-29

This is a test candidate, not a stable release or the final F09 artifact.
Source evidence: plans/HTTPS_CAMOUFLAGE/evidence/HC08_WINDOWS_ANDROID.md
Hashes: target/https-camouflage-validation/HC08/finish-20261029/windows-artifacts.json

Windows: built with gui,https-transport. Authenticode: not signed.
  PC\ME55AGUI.exe --profile hc08-test
Open Profile / connection settings to select HTTPS. Settings are stored in the
chosen profile's transport-settings.json, separately from identity and messages.
Existing profiles with no setting remain Legacy. A malformed setting fails
closed and requires an explicit repair through the settings form.

Explicit, session-only HTTPS selection (GUI settings are locked for this run):
  PC\ME55AGUI.exe --profile hc08-test --transport https-only
CLI/daemon selection:
  PC\ME55.exe --daemon --profile hc08-test --transport https-only

No live HTTPS endpoints have been published by this package yet. Without an
available signed or explicitly configured WSS ingress, HTTPS remains degraded;
it does not silently fall back to raw TCP/Scramble/QUIC. Real live acceptance and
final artifacts belong to later stages F08–F10.

Do not remove existing profiles, identity files, OS keyring entries or app data
to change transport. Select the intended existing profile explicitly when
upgrading; the hc08-test name above creates a separate test profile.
