# HC14 — F09 release candidates

2026-10-29. Features: `gui,https-transport` (Windows/Android GUI) /
`https-transport` (Linux relay tools). Authenticode: not signed.

## Artifacts

Root: `PUB/HTTPS_CAMOUFLAGE_FINISH/F09-20261029/`

| Path | Notes |
|---|---|
| `PC/ME55AGUI.exe` | SHA256 `e713fa13ea903849923ff842923649e092b81cf1b72318965a9bab18252d4c86` |
| `PC/ME55.exe` | SHA256 `9276e0820d48f102608268846407017ede050980dfac891aa3dba7cdfda857a9` |
| `PC/me55-tools.exe` | SHA256 `a2d99aba2d4aedde7a6924d08a358423b5c9ef65971a023bfe0dbe365ab30b7a` |
| `ANDROID/ME55-0.1.0-f09-20261029-arm64-x86_64.apk` | ~40.9 MiB; SHA256 `edc56d8ff0fa159963315024bb49211babda063670dc876db27235edf55a236d` |
| `LINUX/` | NOT shipped — cross gcc `x86_64-linux-gnu-gcc` absent on build host (exit 101) |

Logs: `target/https-camouflage-validation/HC14/finish-20261029/`.

## Run

```
PC\ME55AGUI.exe --profile YOUR_PROFILE --transport https-only
```

Without signed `https_endpoints`, strict mode degrades honestly (no raw fallback).
Do not publish live origins until HC13 deploy gate clears.
