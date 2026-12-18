@echo off
rem ── ME55 GUI (профиль main) + relay-VPS для авто-дозвона ──
rem Без --relay десктоп НЕ дозвонится до Android через интернет:
rem авто-дозвон берёт адреса только из этого флага (config.relay_addrs).
start "" "%~dp0target\release\ME55AGUI.exe" --profile main --no-default-bootstrap --bootstrap /ip4/46.21.250.147/tcp/4001/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1 --relay /ip4/46.21.250.147/tcp/4001/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1
