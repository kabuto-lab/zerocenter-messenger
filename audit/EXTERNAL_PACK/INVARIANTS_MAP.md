# Invariants: where they are enforced and what breaks them

Lines are for commit `13532c2`. The number in the last column is the section of
[INVARIANTS.md](../INVARIANTS.md).

| # | Property | Enforced at | Try to break it by | § |
|---|---|---|---|---|
| 1 | The sender of a direct envelope equals the authenticated transport peer | `src/core/node.rs:2987`, `src/core/prekey_rotation.rs:7` | Relaying somebody else's direct envelope | 2 |
| 2 | A sealed envelope is only a claim about the sender. The ratchet AEAD is the proof, nothing durable happens before it | `src/protocol/message.rs:502`, `src/core/node.rs:2928` | Any side effect or distinguishable answer before decryption (see F01) | 22, 29 |
| 3 | Envelope and ratchet metadata agree; expiry, selector, kind and all hello operands are authenticated | `src/core/prekey_rotation.rs:44`, `src/protocol/message_v2.rs:133` | Moving a field from one message to another | 40, 6 |
| 4 | A rejected ratchet message leaves the session unchanged | `src/crypto/ratchet.rs:322`, `:333` | A forged header with a large gap or a new DH key | 30 |
| 5 | At most 1000 skipped keys per session | `src/crypto/ratchet.rs:412` | Large `n` and `pn` | 5 |
| 6 | Session, receipt, one-time prekey and content are one transaction; `Applied` follows it | `src/storage/store.rs:848`, `src/storage/session_recovery.rs:538` | A failure injected between the steps, a repeated message | 8, 31 |
| 7 | Simultaneous opening gives both sides the same session and loses neither first message | `src/core/node.rs:3419`, `:3449` | Reordering, restart in the middle | 39 |
| 8 | No session without ML-KEM when the policy asks for it; a peer that once offered it cannot go back | `src/core/pq_policy.rs:28`, `src/core/node.rs:2143`, `:5128` | A stripped bundle, a hello without `ml_kem_ct` | 41, 27 |
| 9 | A prekey bundle is used only after identity signature, lifetime and low-order checks | `src/core/node.rs:2143`, `src/protocol/prekey.rs:69` | A mixed bundle from two answers | 40 |
| 10 | One one-time prekey per peer and minute, at most 4096 peers tracked | `src/core/node.rs:4829`, `:5054` | Draining the pool with many identities | 23 |
| 11 | Only the founder changes the roster, epochs go up by one | `src/storage/store.rs:1749`, `src/protocol/group.rs:531` | An old update, a gap, a second founder for the same group | 25, 36 |
| 12 | A sender key is accepted only from its member, for the current or a newer epoch, never rewound | `src/core/node.rs:5091`, `src/protocol/group.rs:556`, `src/storage/group_delivery.rs:424` | Replaying an old distribution | 24, 38 |
| 13 | A group message is bound to group, sender, epoch, generation and key | `src/protocol/group.rs:134`, `src/crypto/megolm.rs:290` | Writing as another member | 24 |
| 14 | Content waiting for a key is authenticated first and bounded: 256 in total, 32 per peer, 8 MiB | `src/storage/group_dependencies.rs:291` | Filling the waiting area as a member | 38 |
| 15 | Session repair needs signatures of both sides and never decrypts old messages again | `src/core/session_repair.rs:120`, `src/protocol/session_repair.rs:250` | Replay of a repair frame, a crossed repair | 39 |
| 16 | A keeper record is immutable, signed by its publisher; only the recipient can acknowledge | `src/protocol/mailbox.rs:147`, `:198`, `src/storage/keeper.rs:244` | Another record under the same key, a foreign acknowledgement | 42 |
| 17 | A keeper receipt is not a delivery | `src/protocol/mailbox.rs:299` | A keeper that lies about storing | 42 |
| 18 | Manifest bytes are parsed only after the signature of the pinned key | `src/network/bootstrap.rs:93`, `:566` | Another key, an older revision | 14 |
| 19 | In HTTPS mode nothing dials raw TCP, plain WS or QUIC, whoever asked for the dial | `src/network/admission.rs:216`, `src/network/https_transport/guard.rs:43` | An address learned from a peer | 37 |
| 20 | TLS client: chain, name and time by webpki, TLS 1.3 only, ALPN `http/1.1` | `vendor/libp2p-websocket/src/browser.rs:267` | A TLS 1.2 server, a wrong name | - |
| 21 | Voice: size and structure before decryption, whole recording or none | `src/protocol/voice.rs:706`, `src/network/voice.rs:96` | Crafted counts and offsets | 43 |
| 22 | Rows are encrypted under the DEK; a database of another DEK does not open | `src/storage/store.rs:634`, `:2595` | Swapping rows inside one database works by design, §11 | 9, 11 |
| 23 | One process owns a profile | `src/core/profile.rs:23` | Two processes started together | 32 |
| 24 | webbridge: exact path, Origin `null`, token compared in constant time, before any command | `src/webbridge.rs:65`, `src/webbridge_auth.rs:17` | A web page, a command before authentication | 35 |
| 25 | Foreign text never becomes markup | `dist/app.js:5`, `tauri.conf.json:27` | Contact, group or file names with markup | - |
