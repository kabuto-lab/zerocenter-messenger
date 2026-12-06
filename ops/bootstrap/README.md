# Bootstrap signing key

Created on 2026-10-27 with the owner's explicit request, using the existing
`me55-tools keygen` command and OS randomness. The public key pinned in
`src/network/bootstrap.rs` is:

`bb3a2bf77ac4b9c797ca0d1db5d17c8deacb479a0de5b3e467ff94f50963977b`

SHA256 of the 32 public bytes:
`b2ae858e8733ce49326d6518d09a59cf0c338c83a063d09a2cc09313f0aafcd2`

`maintainer-public.json` is a public provenance record and random signing
challenge, not a bootstrap manifest. Its detached `.sig` proves the generated
key was usable. Verify without access to the private key:

```text
me55-tools verify --pubkey bb3a2bf77ac4b9c797ca0d1db5d17c8deacb479a0de5b3e467ff94f50963977b --in ops/bootstrap/maintainer-public.json
```

Private material is outside the repository in a directory with protected
Windows ACLs granting access only to the owner and SYSTEM. No private bytes are
included in this record, client assets, build inputs or logs. An offline backup
on separate owner-controlled storage is still required before production use.
This key signs bootstrap manifests; it does not sign APKs or EXEs.

Key creation itself did not publish a server. The later P10 deployment is
recorded in OPERATIONS.md: standby relay and the public signed manifest on
этоии.рф are live. manifest.json and manifest.json.sig are the exact published
public bytes. Primary rollout and physical acceptance have separate status.
