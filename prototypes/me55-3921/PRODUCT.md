# ME55 prototype context

<!-- impeccable:product-schema 1 -->

## Platform
web

## Stack
Standalone HTML, CSS and JavaScript prototypes of a Tauri 2 messenger. Android is the primary target; desktop is also required. All writes are scoped to this directory.

## Product Purpose
Explore a minimal, advanced everyday messenger imagined in the year 3921. Explicit user feedback narrowed the initial three studies to Lumen (light) and Orbit (dark) as themes of the same interface. Vector is removed. The user requested concrete prototypes before taste questions; this record uses that brief, subsequent feedback and repository evidence.

## Users
Assumption for these studies: people communicating daily with friends and small groups across Android and desktop. Audience beyond this remains undecided.

## Operating Context
Chats, conversation, groups, contact exchange via ID/QR, profile, offline and error recovery. Android needs thumb-accessible controls, safe insets, restrained depth and short purposeful motion.

## Capabilities and Constraints
Rust/libp2p/Tauri 2; direct E2EE Double Ratchet and X3DH/PQ; Megolm-style groups; relay and DHT mailbox. GUI commands in src/gui/app.rs cover contacts, messages and groups. GuiEvent currently exposes inbound message events. A local send return is not a durable recipient delivery receipt. Recipient commit ACK is not available. Android background and relay recovery remain limited. No crypto or wire modifications are required or proposed.

All people, messages, addresses, connectivity and operations in these prototypes are synthetic. No Tauri invocation, camera access, real messaging, or real profile access. Demo changes live only in this page's memory. QR must encode an explicitly synthetic identifier. Saved/queued/in-transport/error labels must never masquerade as delivered/read receipts.

## Brand Commitments
ME55. Futuristic, minimal, exceptionally convenient, subtle 3D depth and expressive motion without visual overload or sluggishness. Russian interface.

Confirmed refinement: mobile chat controls occupy one row, ordered title, All, unread icon, add, expanding search. Search expands left and replaces the other controls. Each chat row has a small name above the avatar and time beneath it; the right side shows up to three lines of larger message text. Unread counters overlap the avatar's left edge, never the preview text.

Latest material feedback (2026-10-26): the user replaced Orbit's carved neumorphism with a calm, premium, nearly black cool-green material. Depth comes from diffuse ambient light, tiny edge highlights, soft shadows and very slight elevation, without harsh inset/embossed buttons. Header and tab bar have subtle glass-like translucency. Orbit avatars are circular and 48px, unread counters are subdued, names are slightly stronger than soft previews. Exact structure, conversation content, hierarchy and Russian copy are preserved. Lumen retains its raised porcelain treatment. Both use locally bundled JetBrains Mono with Cyrillic and official VK icons; runtime loading never depends on a CDN or an installed font.

## Preview Canon

Chat-list refinement (2026-10-27): both Lumen and Orbit alternate conversation row backgrounds, lighter green first and darker green second. Section headings do not affect the sequence; search and filters restart it with the first visible conversation. Selection, hover and press preserve the alternating green base.

Never open, refresh or switch the built-in Codex browser for this work. Never automatically launch an external browser either. Give the user a normal preview link and let them open it. Use checks that do not open a browser; do not present old screenshots as evidence of the current revision. The explicit user rule is recorded in this folder's AGENTS.md and overrides skill preview defaults.

## Evidence on Hand
ENTITY.md; audit/CRYPTO.md, INVARIANTS.md and THREAT_MODEL.md; src/gui/app.rs, src/core/node.rs, dist/index.html and dist/app.js; supplied audit attachment. Existing UI uses dark translucent panels, teal glow and icon navigation. It is evidence of current functionality, not an approved visual direction.

## Product Principles
Conversation before networking detail. Explain uncertainty honestly. Keep everyday actions in predictable places. Make every concept useful on a phone. Respect reduced motion.
