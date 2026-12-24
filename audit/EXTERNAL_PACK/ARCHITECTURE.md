# Architecture

ME55 is a peer to peer messenger in Rust on libp2p 0.53. There are no accounts:
the address of a person is the libp2p PeerId of an Ed25519 key made on the device.

```
 UI (Tauri webview, dist/)          Ubuntu Touch shell (webbridge, 127.0.0.1 + token)
        | invoke / events                     | WebSocket JSON
        +---------------- NodeCommand --------+
                              |
                     P2PNode, one event loop (src/core/node.rs)
        |                     |                      |
  storage (SQLite,      protocol + crypto      libp2p swarm (src/network)
  rows under DEK)       (src/protocol,         TCP or WSS, Noise, yamux,
                         src/crypto)           relay v2, DCUtR, Kad, mDNS
```

The same binary can also run as a public **relay** (`enable_relay_server`) and as a
**keeper** (`enable_mailbox_keeper`), which stores encrypted messages for people who
are offline. Ordinary clients enable neither.

## Trust boundaries

| Boundary | Who is on the other side | What protects it |
|---|---|---|
| Any libp2p stream | Anybody: identities are free | Size limits before allocation, signature or AEAD before any state change |
| Relay | The operator sees who is connected to whom and when | Content is end to end encrypted; the relay is not trusted for delivery |
| Keeper | The operator sees recipient, publisher, size, time | Signed records and receipts; two keepers when configured |
| Bootstrap manifest | HTTPS host | Ed25519 signature by an offline key pinned in the client, then expiry and revision checks |
| Webview | HTML of our own files only | CSP in `tauri.conf.json`, all foreign text goes through `esc` or `textContent` |
| webbridge | Any local process and any web page | Loopback only, Origin `null`, random 32-byte token in the first frame |
| Disk | Whoever copies the profile | Rows are ChaCha20-Poly1305 under a DEK in the OS secret store. `identity.json` is NOT encrypted at this commit |

## Protocols

| Stream | Purpose | Code |
|---|---|---|
| `/ME55/prekey/2.0.0` | Signed prekey, one-time prekey, ML-KEM key | `src/network/behaviour.rs`, `src/protocol/prekey.rs` |
| `/ME55/direct-message/8.0.0` | Envelope with a ratchet message, answer after the commit | `src/protocol/message.rs`, `message_v2.rs` |
| `/ME55/voice-message/1.0.0` | Parts of a voice recording, binary | `src/network/voice.rs`, `src/protocol/voice.rs` |
| `/ME55/group-recovery/1.0.0` | Missing group roster or key | `src/protocol/group_recovery.rs` |
| `/ME55/session-repair/3.0.0` | New session after a lost one | `src/protocol/session_repair.rs` |
| `/ME55/mailbox/1.0.0` | Put, list, get, acknowledge at a keeper | `src/protocol/mailbox.rs`, `src/network/mailbox_codec.rs` |
| `/ME55/kad/1.0.0` | Peer discovery only | `src/network/behaviour.rs` |

## Path of one message

1. The text is stored in the local outbox and history in one transaction, before
   anything touches the network.
2. No session yet: fetch the prekey bundle, verify it, X3DH plus ML-KEM-768
   encapsulation, start the Double Ratchet. The hybrid part is mandatory by default.
3. The ratchet message goes into an envelope. When the prekey of the recipient is
   known, the sender's identity is sealed for the recipient.
4. It is sent directly, through a relay circuit, or as a signed record to keepers.
   Retries resend the same bytes.
5. The recipient decrypts on a copy of the session. Session, receipt and content
   are committed together; only then the answer `Applied` leaves.
6. Only `Applied`, or a signed acknowledgement kept by a keeper, removes the message
   from the sender's queue.

## At rest

`messages.db`, schema 11, WAL. Contents, sessions, one-time secrets and group keys
are encrypted row by row under the DEK. Contact PeerIds and times are not. The DEK is
in the Windows Credential Manager, the macOS Keychain or the Android Keystore; on
Linux and Ubuntu Touch it is a file `dek.key` with mode 0600. `keeper.db` is separate
and exists only on keepers.

## Cryptography in one table

| Purpose | Primitive |
|---|---|
| Identity, signatures | Ed25519 |
| Session opening | X25519 X3DH (2 or 3 DH) with ML-KEM-768, HKDF-SHA256 |
| Messages | Double Ratchet, HMAC-SHA256 chains, ChaCha20-Poly1305 |
| Groups | Symmetric sender chains, Ed25519 per message |
| Sealed sender, at rest | X25519 + HKDF + ChaCha20-Poly1305; ChaCha20-Poly1305 |

Exact inputs and domain separators: [CRYPTO.md](../CRYPTO.md).

## Changed third-party code

`vendor/libp2p-websocket` (0.43.2) and `vendor/soketto` (0.8.1). In R8 both upstream
archives were downloaded, their SHA-256 matched the values in `README.ME55.md`, and
upstream plus `upstream.patch` gave exactly the vendored sources.
