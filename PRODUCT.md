# ME55

<!-- impeccable:product-schema 1 -->

## Platform
web

## Stack
Rust, libp2p, SQLite, Tauri 2 on Windows and Android; shared local HTML/CSS/JS.

## Product Purpose
An everyday Russian-language private messenger with direct and group conversations.

## Users and Operating Context
People communicating with friends and small groups on Android and desktop.
Contacts are exchanged by PeerId or QR. Messages may wait locally for a connection.

## Capabilities and Constraints
Direct E2EE, local encrypted history, durable outgoing DM queue and receiver commit
ACK. The GUI displays actual local delivery state and receiver commit acknowledgements
for DMs; acknowledgements are not read receipts. Groups retain explicit local-saved
status. Android background/process recreation still needs physical-device validation.

## Identity and Key Checks
There is no phone number or e-mail: a contact code is the PeerId, and the PeerId is
the identity key. So a contact's key never changes in place. A person with a new key
is a new, unnamed and unchecked contact, and the interface says so, more strongly when
the name matches a contact whose key was checked. The mark "Ключ проверен" stores the
safety number that was compared; it applies only while that number is still the current
one. Both devices, the interface and `ME55 safety` show the same number.
Your own name stays on this device, encrypted with the profile. Contacts see the name
they gave you. Sending it to them would change the wire format:
`plans/RELEASE_100/reports/R5_ADR.md`.

## Settings
One list, one open section: profile and contact code, connection, backup, privacy,
notifications, appearance, about. What does not exist yet says "пока нет" and has no
button. Notifications never contain message text; the sender's name is off by default.

## Interface Texts
Plain Russian. Every error says what happened and what to do; the raw text is at most a
detail, without folder names. Straight quotes and hyphens only (checked by a test).

## Brand Commitments
Approved Lumen and Orbit themes, sharing one compact layout. Lumen is raised
light porcelain; Orbit follows Telegram-dark look and feel (blue-gray panels,
Telegram blue accent). Local JetBrains Mono with Cyrillic; official VK icons. Name above avatar, time below, three-line conversation previews, unread
indicator overlapping the avatar's left edge. Compact expanding search toolbar.

## Preview Canon
Never automatically open a visible browser or Codex browser tab. Provide links.
Background automated checks may run without opening a browser interface.

## Principles
Use real profile data; preserve drafts on failure. Local saved status never means
delivered/read. Report actual node connections without claiming recipient presence.
