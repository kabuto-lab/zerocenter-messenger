# Threats: short form

Full text: [THREAT_MODEL.md](../THREAT_MODEL.md).

| Attacker | Claimed | Not claimed |
|---|---|---|
| Watches the network | Cannot read content; past content stays closed after a later key theft | Hiding that ME55 is used, sizes and times. The WSS mode hides the protocol inside TLS, not the traffic pattern |
| Changes traffic | Cannot forge, replay or alter a message; cannot strip the post-quantum part of an established contact | Cannot be stopped from blocking traffic. First contact is as good as the way the contact ID was exchanged |
| Records now, has a quantum computer later | Content of sessions opened with ML-KEM-768 | Signatures and Noise are classical. The ML-KEM key of a device is long-term, it is not rotated |
| Any stranger with free identities | Cannot read, impersonate or change state of a conversation | Resistance to resource exhaustion of a relay or keeper is weak, see F02 to F06 in KNOWN_LIMITATIONS |
| Relay operator | Cannot read content or impersonate | Sees who connects to whom |
| Keeper operator | Cannot read or forge; cannot fake a delivery acknowledgement | Can delete or hold back records; sees recipient, publisher, size and time |
| Host of the manifest | Cannot add addresses without the offline key; an older list is refused while a newer one is stored and still valid | Can withhold updates |
| Contact | Cannot impersonate you or read other conversations | Can keep and publish what you wrote to them |
| Group member | Cannot write as another member or change the roster | Keeps messages received while a member. Removal protects only new messages |
| Copy of the profile folder | Messages, sessions and one-time secrets are closed by the DEK | `identity.json` is readable at this commit, so the thief can act as the user. On Linux the DEK lies next to the database |
| Program running as the user, root, malicious OS | Nothing | Everything |
| Web page or local program near the webbridge | Cannot use the node without the token | A local program can occupy the four connection places |
