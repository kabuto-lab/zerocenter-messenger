# Внешние условия (обновлено 02.11.2026 — HC15 finish)

| Условие | Статус | Факт |
|---|---|---|
| **Primary VPS** | **46.21.250.147 (Zomro)** | Owner authoritative. SSH `root` + `~/.ssh/<KEY_46>`. |
| Live edge on 46 | **UP** | nginx `/me55/transport/v1` → `127.0.0.1:19443`; TLS1.3 / 426 / 101 / Legacy Noise Identify |
| WSS+Noise E2E off-box | **PASS (single origin)** | Windows hosts DNS override → 46; Identify `12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1` — see `evidence/hc15-finish-20261102/HC15_OFFBOX_WSS_IDENTIFY.md` |
| 45.9.40.37 | **DEFERRED / DOWN** | No SSH/IR/deploy. |
| Dual independent HTTPS origin | **NOT PASS** | Out of scope; single-origin only |
| Signed `https_endpoints` publish | **DONE (single origin)** | Live SHA256 `88c2b55d…`, length 1; backup `manifest-p12-20261102T121232Z.*` |
| Browser reference capture | ABSENT | Equality NOT_TESTED — not a claim |
| External security review | OPEN | P22/P24 |
| `lost_applied_after_receiver_commit…` | OPEN flake/fail | Local re-run FAIL (~47s Applied-gate timeout) |

## Deploy gate (current)

- **Done on 46:** https-transport binary, unit drop-in (`%%2F`), nginx transport+limits, Legacy `:4001` preserved, PeerId unchanged, edge admission smoke PASS, **off-box WSS+Noise Identify PASS**.
- **Forbidden:** ops against 45; dual-origin PASS claims; browser fingerprint claims; inventing a new maintainer signing key.
- **Owner test pack:** `PUB/HTTPS_CAMOUFLAGE_FINISH/HC15-20261102/` + `TEST.md` (UI «Прямое»/«Через веб»). Dual-origin still not claimed.
