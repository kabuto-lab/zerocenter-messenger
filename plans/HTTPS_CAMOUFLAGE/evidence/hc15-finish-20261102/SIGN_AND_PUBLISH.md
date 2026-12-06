# Owner: sign + publish single-origin `https_endpoints` (46 only)

**Status:** SIGNED + PUBLISHED on 46 (2026-11-02 evening). Live SHA256
`88c2b55d7faddbb9207e14300dd4ec8347e74a3f0616471bb346dbf11f51ffd6`,
`https_endpoints` length **1**. Backup
`/var/backups/me55/manifest-p12-20261102T121232Z.*`. Dual-origin / 45 HTTPS
remains out of scope. Private key never copied to any VPS.

## Candidate (prepared 2026-11-02)

| Item | Value |
|---|---|
| Unsigned JSON | `plans/HTTPS_CAMOUFLAGE/evidence/hc15-finish-20261102/manifest-candidate/manifest.json` |
| Repo mirror | `ops/bootstrap/manifest-https-46-candidate.UNSIGNED.json` |
| Candidate SHA256 | `88c2b55d7faddbb9207e14300dd4ec8347e74a3f0616471bb346dbf11f51ffd6` |
| Live current SHA256 | `6eb717aa4232b10795b6436f3981e40c0c1c85a4c7b382e458499222b17f7c03` |
| `https_endpoints` | **1** — host `xn--h1aaqp8c.xn--p1ai`, PeerId `12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1`, path `/me55/transport/v1`, roles bootstrap+relay+mailbox |
| Raw bootstraps/roles | unchanged from live (still lists 45 Legacy seed; that is not a dual-HTTPS claim) |

Typed multiaddr (already verified off-box):

```text
/dns4/xn--h1aaqp8c.xn--p1ai/tcp/443/x-parity-wss/%2Fme55%2Ftransport%2Fv1/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1
```

## 1) Owner signs on a machine that already has the maintainer private key

```powershell
cd E:\__Qwen1\ME55
$Cand = "plans\HTTPS_CAMOUFLAGE\evidence\hc15-finish-20261102\manifest-candidate\manifest.json"
# OWNER_ONLY: path to existing maintainer Ed25519 private key (outside repo / never to VPS)
$Key = "PATH\TO\OWNER_MAINTAINER_PRIVATE_KEY"

.\target\release\me55-tools.exe sign --key $Key --in $Cand
# writes sibling: manifest.json.sig (exactly 64 raw bytes)

.\target\release\me55-tools.exe validate-manifest --in $Cand
```

If `me55-tools.exe` is stale, rebuild: `cargo build --release --bin me55-tools`.

## 2) Stage on 46 and publish via `update-manifest.sh` (snippet already installed)

From the signing PC (after `.sig` exists):

```powershell
$CandDir = "E:\__Qwen1\ME55\plans\HTTPS_CAMOUFLAGE\evidence\hc15-finish-20261102\manifest-candidate"
$ManSha = (Get-FileHash -Algorithm SHA256 "$CandDir\manifest.json").Hash.ToLower()
$SigSha = (Get-FileHash -Algorithm SHA256 "$CandDir\manifest.json.sig").Hash.ToLower()
"manifest=$ManSha"
"sig=$SigSha"
# expected live current (re-check on VPS before publish):
# 6eb717aa4232b10795b6436f3981e40c0c1c85a4c7b382e458499222b17f7c03

scp -i $env:USERPROFILE\.ssh\<KEY_46> `
  "$CandDir\manifest.json","$CandDir\manifest.json.sig" `
  root@46.21.250.147:/tmp/
```

On VPS `46.21.250.147` as root:

```bash
EXPECTED_CURRENT=6eb717aa4232b10795b6436f3981e40c0c1c85a4c7b382e458499222b17f7c03
# re-confirm before continuing:
sha256sum /srv/me55-bootstrap/current/manifest.json

STAGE=$(mktemp -d /tmp/me55-p12.XXXXXX)
chmod 700 "$STAGE"
install -m 0644 /tmp/manifest.json "$STAGE/manifest.json"
install -m 0644 /tmp/manifest.json.sig "$STAGE/manifest.json.sig"
MAN_SHA=$(sha256sum "$STAGE/manifest.json" | awk '{print $1}')
SIG_SHA=$(sha256sum "$STAGE/manifest.json.sig" | awk '{print $1}')
# copy update script from tree if needed:
#   /opt/me55/src-build/tree-https/ops/bootstrap/update-manifest.sh
bash /opt/me55/src-build/tree-https/ops/bootstrap/update-manifest.sh \
  "$STAGE" "$MAN_SHA" "$SIG_SHA" "$EXPECTED_CURRENT"

# public fetch/verify (from any clean resolver host):
curl -fsS https://xn--h1aaqp8c.xn--p1ai/me55/bootstrap/manifest.json | sha256sum
# must equal $MAN_SHA; https_endpoints length == 1
```

Do **not** use `publish-manifest.sh` for this update — nginx bootstrap routes are already live; `update-manifest.sh` replaces the signed pair only.

## 3) After publish (owner / ops)

- Clients with default discovery pick up the single WSS origin on next fetch.
- Dual independent HTTPS origin remains **NOT PASS** until a second hostname+cert exists (45 deferred).
- Keep previous `/srv/me55-bootstrap/versions/6eb717aa…` as rollback pair.
