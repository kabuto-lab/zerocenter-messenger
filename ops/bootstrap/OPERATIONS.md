# Relay and signed discovery operations

> History up to 2026-10-27. Current commands: [../RELEASE_INFRA.md](../RELEASE_INFRA.md).
> The former primary described below was compromised (HC13): its PeerId is revoked in
> the client, its VPS must be deleted, `install-keeper.sh` no longer upgrades it.

Deployment on 2026-10-27 (P12): both relay/keepers are live. Standby is
46.21.250.147:4001, PeerId
12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1, service
me55-relay@standby, unprivileged me55 account. The owner identified the Zomro
host through _EXP1 and authorized creating the node. Persistent identity/DEK
were generated on that host, mode 0600, under /var/lib/me55-standby; no
ephemeral DEK. Both services use 512 MiB, tasks 128, files 4096, UMask0077
and on-failure restart.

Installed source canonical SHA256:
33a6df189b9b7b19650fbaef19d3cfdd62191caf9c23277082a170107c3a4059.
Linux x64 binary SHA256:
33de1d7f9ce0b018ab232c86d3bd413ef61e7b2f5ae5c239c1bf8224a5c0fa1b.
Built locally in Ubuntu 24.04 WSL, rustc/cargo 1.98.1, --release --locked,
no GUI/webbridge. Versioned binary /opt/me55/versions/<source-hash>/ME55,
/opt/me55/current symlink; service template is supplied in this directory.
Stopped-consistent profile/unit backups:
standby /var/backups/me55/p12-20261027T150323Z.4Ozmdv;
primary /var/backups/me55/p12-20261027T150342Z.OGcPvT.

Public signed pair is live at
https://xn--h1aaqp8c.xn--p1ai/me55/bootstrap/manifest.json and .json.sig.
This is the ASCII IDNA form of этоии.рф; URL parser equivalence is tested.
The owner offered that existing domain; no DNS record or certificate was changed.
Only two exact nginx locations bypass the existing application login. Root and
other private paths retain authentication. Nginx backup:
/var/backups/me55/manifest-20261027T124708Z. JSON SHA256:
6eb717aa4232b10795b6436f3981e40c0c1c85a4c7b382e458499222b17f7c03.
Signed JSON includes both mailbox/1.0.0 roles (256 KiB, 7 days).
P12 publication backup: /var/backups/me55/manifest-p12-20261027T150800Z.sV1z0C.
Signature is 64 bytes; expiry 2026-11-26 12:46:42 UTC. Renew by locally signing
a fresh pair before expiry, validate and publish together; never extend a
captured old signature or copy the maintainer key onto the server.

Public key/provenance are in README.md. Private signing material stays on the
owner's workstation/offline storage, never on a public relay/container image.
The operator's offline backup remains a separate physical action.

Acceptance logs are in target/completion-validation/P10 and P12. P12 Linux
source/binary are frozen in P12; 9 Linux keeper tests passed. Live mailbox test
obtained two committed receipts, dropped the sender transport, SIGKILLed both
services and fetched unchanged data after automatic restarts (70.51 s). HTTPS
pair verified; default circuit-only DM/ACK passed again (26.10 s). Application
catch-up/commit ACK remains P13; physical 48-hour acceptance remains P24.
Actual forced-circuit DM/recipient commit ACK passed through each public relay;
two fresh default clients fetched the pinned signed manifest and exchanged DMs.
SIGKILL -> systemd restart retained PeerId/DEK; clients recovered and delivered
an immutable queued message without restarting. The live run exposed Windows
AddrInUse 10048 after reused TCP tuple loss: tcp_recovery now retries that TCP
failure once with an ephemeral source port, before Scramble/Noise. Other errors
and dial_as_listener keep their original path; no crypto fallback is introduced.

Isolated Linux CLI load tests verified two same-identity reservations and third
denial, plus 60 per-IP reservations and 61st denial. Locked libp2p-relay 0.17.2
checks existing per-peer count with > before insert, so config value 1 enforces
the intended two connections; the prior value 2 demonstrably allowed three.
verify-relay-quota.py runs only disposable local profiles and cleans them up.
Global 128/16 distributed saturation and long renewal are not claimed by these
tests. Physical client networks/OEM/background and 48-hour delivery remain P24.

Former primary (revoked), port 4001, PeerId
12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9, was verified live through
an actual circuit. Existing me55-bootstrap.service and profile are preserved:
/var/lib/me55/.local/share/ME55/relay-server. Both services are boot-enabled,
active, have the above limits, and retained PeerId/DEK. Both explicitly use
--mailbox-keeper, messages.db schema10 and keeper.db schema1.

## Checklist for future relay rollout

- A Linux x64 locked build from the final approved source snapshot, its SHA256
  and successful circuit-only tests. Windows/Android check is not a Linux binary.
- Primary and standby **separate hosts**, each with a stable, reachable TCP/4001
  address and distinct persistent PeerId. Never reuse the identity of the former
  primary. The identity of 46 is recorded above.
- Owner-approved SSH targets/change window, binary rollback version and access
  to the existing HTTPS endpoint on этоии.рф.
- A durable DEK backend supported by the headless Linux build and a backup of
  each relay profile. Never use `--allow-ephemeral-dek` for a durable deployment.

## Systemd setup

Install the supplied me55-relay@.service after checking it with the target host's
`systemd-analyze verify`. Provision a dedicated unprivileged `me55` account.
Install immutable binaries under `/opt/me55/versions/<source-hash>/ME55`, verify
their hash, and point `/opt/me55/current` at the accepted version. Do not replace
the persistent profiles with a new identity during upgrades.

46 uses `me55-relay@standby` and its StateDirectory, port 4001; a second instance on
the same host would conflict. Expose TCP/4001 only as required by
the chosen hosting/firewall policy. The service is headless and has no bridge.

Global concurrent limits are 512 reservations / 256 circuits; per-peer limits
are 2 / 4, and one source address may open 32 circuits at once. A node takes 64
incoming connections from one address (one IPv6 /64), 16 from one peer and 1024
in total; behind the HTTPS ingress the per-address limit is the one of nginx.
Idle connections of a public server are closed after 10 minutes. Each circuit has 512 KiB and 1-hour caps. libp2p also applies its
per-peer/IP request rate limiters. These are not an aggregate hourly bandwidth
guarantee against distributed identities; monitor actual host traffic and apply
an operator-approved provider/network budget. The relay is intentionally public,
not a contacts-only ACL. Its operator sees peer/timing metadata, not forwarded
application plaintext.

## Manifest and health

Create version-1 JSON with current issued_at/expires_at, an accepted SemVer floor
and 1–32 validated full seed multiaddrs. Use the real primary/standby identities.
Sign the exact bytes with `me55-tools sign`; publish the same bytes and raw
64-byte `.sig` over HTTPS together. A valid signature alone does not prove the
listed servers are reachable. Do not publish the provenance challenge JSON as a
manifest. No private key belongs in web roots, scripts or CI artifacts.

Before switching traffic, two clients on separate networks must fetch/verify the
manifest against the pinned key, obtain reservations and exchange actual DMs
through a forced circuit. Check direct/circuit routes at both ends, restart the
primary, then verify reconnect and pending recipient commit ACK via standby.
Local tests currently cover first-seed failure, relay restart and candidate
ranking; physical NAT, long reservation renewal and production load remain open.

## Rollback

Retain previous binary/hash and stopped profile backup. Binary rollback requires
compatibility with the current schema and preserves the current profile. Never
restore stale messages.db/identity state over an active identity: that can rewind
ratchet counters/receipts. If schema advanced, leave the service stopped and use
a compatible roll-forward binary. Backups are recovery evidence, not an automatic
ratchet reset. install-keeper.sh enforces this; no profile-data rollback was run
during successful P12 deployment.
Do not regenerate identity/DEK. Restore a still-valid previously signed manifest
only when its version floor permits that client; otherwise sign a fresh corrected
manifest offline. Private-key rotation requires a deliberate client trust-anchor
transition, not merely replacing a file on the server.
