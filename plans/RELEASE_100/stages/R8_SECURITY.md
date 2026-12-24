# R8 — внутренняя безопасность и пакет для внешнего аудита (волна 1)

Файлы: новый `fuzz/**`, `deny.toml`, `audit/**`, `tests/security_*.rs`. Код продукта не менять — находки описывать с воспроизведением и предлагаемым патчем.

- cargo-fuzz для всех внешних парсеров: envelope/EncryptedPayload, group control, mailbox record/RPC/codec, session repair, prekey bundle, voice parts, manifest, webbridge JSON, transport-settings. Минимум по 1 часу на цель, корпус в репозиторий, найденное — с тестом.
- `cargo audit` и `cargo deny` (лицензии, advisories, дубли) по реально активным features; vendor-патчи (libp2p-websocket, soketto) сверены с upstream.
- Red-team чтение: webbridge (токен, Origin), CSP, обработка недоверенных данных из сети, лимиты/DoS keeper и relay, восстановление ratchet, PQ downgrade.
- Пакет внешнего аудита `audit/EXTERNAL_PACK/`: архитектура, threat model, инварианты с file:line, как собрать и запустить тесты, перечень известных ограничений, без секретов. Не отправлять никому.
