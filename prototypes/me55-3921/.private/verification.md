> Historical evidence: this document predates the dark-green/recessed Orbit, raised Lumen, JetBrains Mono and VK icon revision. For current non-browser checks see verification-materials.md. Browser use is now forbidden by the user; see ../AGENTS.md.

# Verification notes

Preview server binds only to 127.0.0.1:43921 and whitelists the six shipped web assets. No repository documents or profile files are served.

JavaScript syntax check passed. QR SVGs were generated locally with QRCode at medium error correction and a four-module quiet zone; payloads are me55:demo:nika-3921 and me55:demo:alex-3921.

Mechanical design detector ran once. Its only finding was undersized functional text. All 8–10px UI text was raised to 11px in the correction batch.

Standalone Playwright could not start: the installed browser revision differed from the bundled runner; system Chrome forbids remote debugging. No policy was altered. Validation continues in Codex's supported in-app browser through CUA.

Browser evidence: actual host viewport 1014 × 974. Desktop variants and 390px phone container variants are inspected in the in-app browser. This is browser prototype validation, not Android device validation.

Final user-directed revision: Vector removed, Lumen and tactile graphite Orbit share one layout. Final captures use actual host viewport 1280 × 720 and 390px phone container. Confirmed in the supported browser: one-row toolbar, expanding search and name/content filtering, unread filtering, draft retained across theme changes, escaped message HTML displayed as text, offline queue transitions to network attempt, visible failed-send retry, group creation, demo QR image load and contact creation, profile edit, reduced-motion toggle, background recovery simulation. Browser console reported no errors. Conversation opening corrected to scroll after the detail pane becomes visible; last message and composer confirmed visible. Compact search trigger updates aria-expanded and returns focus on close.
