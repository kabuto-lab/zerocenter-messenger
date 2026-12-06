# F05 — Windows / Android runtime (HC08)

Читай `HTTPS_CAMOUFLAGE\prompts\HC08_WINDOWS_ANDROID.md`.

## Сделать

1. GUI/CLI/Android: одинаковый effective `TransportPolicy`; settings persistence
   отдельно от secrets.
2. Android: WSS dials в существующем NodeRuntime/Service; не продлевать FGS ради ping;
   honest degraded UI при `ingress_unavailable`.
3. Feature `https-transport` доходит до desktop GUI и Android (`cfg(mobile)`).
4. Сборки-кандидаты:
   - Windows: `cargo build --release --features gui,https-transport` (или project-equivalent)
   - Android: `cargo tauri android build --apk --target aarch64 x86_64 --features gui,https-transport`
5. Не трогать постоянный signing key; throwaway path ок. Скопируй в PUB с хешами.
6. Emulator/device: если offline — SOURCE_VERIFIED + blocker, не выдумывай install PASS.
7. Evidence `HC08_WINDOWS_ANDROID.md`. Затем **F06**.